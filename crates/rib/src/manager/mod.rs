//! The [`RibManager`] actor: one tokio task that owns every Adj-RIB-In, the
//! Loc-RIB and every Adj-RIB-Out, and serves its update, query, readiness
//! and summary channels. Family distribution, graceful restart, route
//! refresh, queries and update groups live in submodules.

mod actor_turn;
#[cfg(feature = "bench-internals")]
mod bench_support;
#[cfg(feature = "bench-internals")]
pub use bench_support::{
    AdjRibOutFanoutBenchReceipt, DataplanePrefixIndexBenchReceipt, EvpnDataplaneQueryBenchReceipt,
    EvpnGroupBenchReceipt, EvpnPeerBenchReceipt, GroupCaptureBenchEvent,
    PolicyTransitionBenchReceipt, RecoveryScanReceipt, RecoveryScanSpec,
    UnicastPrefixPeersMemoryReceipt, bench_evpn_dataplane_generation_query,
    bench_evpn_dataplane_generation_snapshot, bench_recovery_capture_scan,
};
mod conditional_advertisement;
#[cfg(feature = "bench-internals")]
mod departure_probe;
#[cfg(feature = "bench-internals")]
pub use departure_probe::{SourceDepartureProbe, SourceDepartureSnapshot};
mod dampening_history;
mod denials_told;
mod distribution;
mod eor_grace;
mod eor_hold;
mod eor_sources;
mod evpn_recovery;
mod export_chains;
mod fib_restart;
mod first_group_build;
#[cfg(feature = "bench-internals")]
pub use first_group_build::authoritative_reload_build_pages;
mod first_group_order;
mod intake;
#[cfg(feature = "bench-internals")]
pub use first_group_order::source_retirement_policy_deferrals;
mod flowspec_validation;
mod graceful_restart;
mod helpers;
mod initial_member_replay;
#[cfg(feature = "bench-internals")]
pub use initial_member_replay::BenchReplayEvent;
mod lease_expiry;
mod outbound_credit;
mod outbound_owing;
mod outbound_prefix_limits;
use outbound_prefix_limits::LimitStep;
mod parked_primaries;
mod peer_lifecycle;
mod pending_session;
mod queries;
mod replacement_summaries;
use crate::PeerId;
use crate::update::Rfc1997Export;
use peer_lifecycle::{PeerUpRegistration, SessionTeardownDisposition};
use pending_session::PendingSessionMap;
use route_refresh::RefreshStale;
mod private_departure;
mod retained_suppliers;
mod retention_deadlines;
mod route_refresh;
mod selection_deferral;
mod service_opportunity;
mod slice_timing;
#[cfg(test)]
pub(crate) use slice_timing::record_work;
mod source_departure;
mod update_groups;
mod vrp_validation;
pub use vrp_validation::{NEXT_HOP_EXPIRY, NextHopUsage, NextHopVerdicts};

/// The address whose route decides, if any. A VPN-IPv6 route over an IPv4
/// core carries its IPv4 next hop as an IPv4-mapped address (RFC 4659
/// §3.2.1.2), which no IPv6 table resolves.
fn trackable_next_hop(
    origin: crate::route::RouteOrigin,
    hop: std::net::IpAddr,
) -> Option<std::net::IpAddr> {
    use std::net::IpAddr;
    let hop = hop.to_canonical();
    let link_local = match hop {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    (origin != crate::route::RouteOrigin::Local && !link_local).then_some(hop)
}

pub(crate) fn next_hop_down(
    down: &HashSet<std::net::IpAddr>,
    origin: crate::route::RouteOrigin,
    hop: std::net::IpAddr,
) -> bool {
    let Some(hop) = trackable_next_hop(origin, hop) else {
        return false;
    };
    #[cfg(test)]
    record_work("next_hop_lookups", 1);
    down.contains(&hop)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::grouped_move_work;

#[cfg(test)]
use crate::ERR_REFRESH_TIMEOUT;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use rustbgpd_policy::PolicyChain;
use rustbgpd_rpki::VrpTable;
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_telemetry::metrics::RibActorWorkUnit;
use rustbgpd_telemetry::metrics::RibInboundOvertakeSeam;
use rustbgpd_telemetry::metrics::RibPeerSeries;
use rustbgpd_telemetry::metrics::RibPolicyTransitionOutcome;
use rustbgpd_telemetry::metrics::StaleSessionMessageKind as Kind;
use rustbgpd_telemetry::metrics::StaleSessionMessageKind::{
    BgpLs, Eor, Labeled, Orf, Refresh, Rtc, Vpn,
};
use rustbgpd_wire::{Afi, BgpRole, FlowSpecRule, Ipv6Prefix, Prefix, RouteDistinguisher, Safi};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};

use crate::route::FlowSpecKey;

/// Let independent response tasks run while a synchronous actor retains
/// exclusive state ownership. Current-thread embedders remain synchronous.
///
/// Each call moves the runtime worker to another thread, and starts one when
/// none is idle. Use it for work that can be table-sized. A job that runs in
/// bounded pages keeps its worker instead: the worker's other tasks run when
/// the job yields.
fn with_executor_handoff<T>(work: impl FnOnce() -> T) -> T {
    #[cfg(test)]
    EXECUTOR_HANDOFFS.with(|handoffs| {
        let (entered, open) = handoffs.get();
        handoffs.set((entered + 1, open + 1));
    });
    let result = if tokio::runtime::Handle::try_current().is_ok_and(|handle| {
        matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        )
    }) {
        tokio::task::block_in_place(work)
    } else {
        work()
    };
    #[cfg(test)]
    EXECUTOR_HANDOFFS.with(|handoffs| {
        let (entered, open) = handoffs.get();
        handoffs.set((entered, open - 1));
    });
    result
}

#[cfg(test)]
thread_local! {
    /// Executor handoffs this thread entered, and how many are open now.
    static EXECUTOR_HANDOFFS: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
fn executor_handoffs() -> (usize, usize) {
    EXECUTOR_HANDOFFS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    static WITHDRAW_SCAN_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Yields the destination prestage and retirement branch took after a
    /// primary unit.
    static PRESTAGE_DRAIN_YIELDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn distinct_reload_visits() -> usize {
    WITHDRAW_SCAN_VISITS.get()
}

#[cfg(test)]
fn reset_distinct_reload_visits() {
    WITHDRAW_SCAN_VISITS.set(0);
}

/// Add one export batch's tally for `peer` to its neighbor's totals, one map
/// lookup per peer per batch. An empty tally touches nothing.
fn add_export_tally(
    counters: &mut HashMap<PeerId, crate::update::ExportPolicyCounters>,
    peer: PeerId,
    tally: NeighborPolicyStats,
) {
    if tally != NeighborPolicyStats::default() {
        counters.entry(peer).or_default().add(tally);
    }
}

/// Release owned temporary elements while the actor still owns readiness.
pub(crate) fn retire_vec<T>(values: &mut Vec<T>, checkpoint: &mut impl FnMut()) {
    checkpoint();
    if std::mem::needs_drop::<T>() {
        while let Some(value) = values.pop() {
            drop(value);
            checkpoint();
        }
    }
    drop(std::mem::take(values));
    checkpoint();
}

fn retire_hash_set<T, S: BuildHasher + Default>(
    values: &mut HashSet<T, S>,
    checkpoint: &mut impl FnMut(),
) {
    checkpoint();
    if std::mem::needs_drop::<T>() {
        for value in values.drain() {
            drop(value);
            checkpoint();
        }
    }
    drop(std::mem::take(values));
    checkpoint();
}

use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::AdjRibOut;
use crate::event::{RouteEvent, RouteEventType};
use crate::loc_rib::LocRib;
use crate::update::{
    ExactExportEncoder, ExactExportKey, NeighborPolicyStats, OutboundRouteUpdate,
    RibReadinessError, RibReadinessQuery, RibSummaryQuery, RibUpdate, RoutePageError,
    RoutePageVersion, RouteQueryScope,
};

#[cfg(test)]
use queries::{BMP_DUMP_CHUNK_SIZE, page_routes};

pub use conditional_advertisement::{
    ConditionEntryStatus, ConditionalAdvertiseIf, ConditionalAdvertisement,
    ConditionalAdvertisementCapture, ConditionalAdvertisementSet, ConditionalAdvertisementStatus,
};
pub use eor_grace::{EorGraceConfig, EorGracePeerConfig, EorGraceTarget, ReplayComplete};
pub use eor_sources::EOR_SOURCE_RETURN_LIMIT;
pub use fib_restart::FibRestartStatus;
use helpers::{DIRTY_RESYNC_INTERVAL, LlgrPeerConfig, gauge_val, prefix_family};
pub use selection_deferral::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};

#[cfg(any(test, feature = "bench-internals"))]
#[derive(Clone, Copy, Debug, Default)]
struct PolicyTransitionStats {
    plan_builds: usize,
    full_exact_probes: usize,
    route_shell_materializations: usize,
    actor_polls: usize,
    max_actor_slice: std::time::Duration,
    max_prefix_snapshot_poll: std::time::Duration,
    max_finalize_poll: std::time::Duration,
    max_commit_poll: std::time::Duration,
    /// Batched authoritative applies
    /// (`RibUpdate::ReplacePeerExportPoliciesAuthoritatively`) and how
    /// their members split between the shared cohort transition and the
    /// per-member fallback — the one-pass receipt for tests.
    batched_authoritative_batches: usize,
    batched_authoritative_shared_members: usize,
    batched_authoritative_fallback_members: usize,
    #[cfg(feature = "bench-internals")]
    authoritative_peer_applies: usize,
    #[cfg(feature = "bench-internals")]
    max_authoritative_peer_apply: std::time::Duration,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AuthoritativeTransitionReceipt {
    /// Residual members handed back unapplied (every sender in the forward
    /// batch; members past the budget in a paced command).
    deferred_members: usize,
    /// Members a paced command applied; 0 for every other batch.
    applied_members: usize,
    outcome: &'static str,
    classification: &'static str,
    failure_stage: &'static str,
    precondition_us: u64,
    registration_membership_us: u64,
    registered_peer_source_membership_scan_us: u64,
    policy_compare_install_us: u64,
    destination_membership_us: u64,
    cohort_partition_us: u64,
    cohort_precheck_us: u64,
    destination_build_us: u64,
    inventory_build_us: u64,
    membership_commit_us: u64,
    filtered_scope_build_us: u64,
    member_emit_state_us: u64,
    cohort_finalize_us: u64,
    fallback_regroup_us: u64,
    distribution_us: u64,
    duplicate_fallback_us: u64,
    total_us: u64,
    remainder_us: u64,
    input_peers: usize,
    present_peers: usize,
    skipped_peers: usize,
    duplicate_peers: usize,
    candidate_cohorts: usize,
    shared_cohorts: usize,
    shared_members: usize,
    fallback_members: usize,
    restore: bool,
    held_policy_members: [usize; 2],
    held_without_admitted_list: usize,
    held_list_growth_refused: usize,
    destination_ensures: usize,
    destination_builds: usize,
    destination_adoptions: usize,
    membership_moves: usize,
    inventory_announces: usize,
    inventory_withdraws: usize,
    inventory_supplements: usize,
    tombstones: usize,
    lagging_members: usize,
    filtered_scope_prefixes: usize,
    filtered_scope_member_visits: usize,
    emits_attempted: usize,
    emits_succeeded: usize,
    emits_degraded: usize,
    distribution_passes: usize,
    filtered_state_before: usize,
    filtered_state_after: usize,
    dirty_before: usize,
    dirty_after: usize,
    pending_before: usize,
    pending_after: usize,
    groups_before: usize,
    groups_after: usize,
    policy_equality_attempts: usize,
    policy_equality_equal: usize,
    policy_equality_changed: usize,
    rpol_shared_backing: usize,
    rpol_detached_backing: usize,
    detached_prefix_set_entries: usize,
    intern_candidates: usize,
    intern_hits: usize,
    intern_misses: usize,
    membership_grouped: usize,
    membership_ungrouped: usize,
}

/// Test/benchmark-only receipt from the authoritative outbound commit path.
///
/// The counters live on the production path but compile out of normal builds.
/// They prove performance fixtures reached production ingress and exact
/// export where applicable, committed one route-bearing envelope per peer,
/// and exercised the intended family-gauge writes instead of an
/// equality-suppressed no-op.
#[cfg(any(test, feature = "bench-internals"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AdjRibOutCommitStats {
    routes_received_dispatches: usize,
    routes_received_withdrawals: usize,
    exact_probe_batches: usize,
    exact_probe_candidates: usize,
    exact_probe_nonzero_encoded_lengths: usize,
    exact_probe_cache_reuses: usize,
    successful_commits: usize,
    successful_enqueues: usize,
    family_gauge_writes: usize,
    last_family_gauge_write_mask: u8,
    pristine_otc_reconcile_candidates: usize,
    private_extra_prefix_scans: usize,
    #[cfg(test)]
    local_source_withdraw_visits: usize,
    /// Announced rows the grouped commit's local-source scan visited.
    #[cfg(test)]
    local_source_scan_visits: usize,
    /// Last End-of-RIB unicast pass: prefixes recomputed, best changes,
    /// and the recompute / distribution split in nanoseconds.
    eor_unicast_affected: usize,
    eor_unicast_changed: usize,
    eor_unicast_recompute_ns: u64,
    eor_unicast_distribute_ns: u64,
    #[cfg(feature = "bench-internals")]
    eor_attr_gc_ns: u64,
    #[cfg(feature = "bench-internals")]
    eor_stale_count_ns: u64,
    #[cfg(feature = "bench-internals")]
    eor_stale_resolution_ns: u64,
    #[cfg(test)]
    metrics_handle_clones: usize,
    #[cfg(test)]
    otc_reconcile_prefix_visits: usize,
    /// Per-peer passes that built a full resync (dirty or force).
    #[cfg(test)]
    resync_builds: usize,
    /// Full resyncs for just the fixture's contiguous range of unrelated peers.
    #[cfg(test)]
    watched_resync_builds: Option<(PeerId, PeerId, usize)>,
    /// Owed-drain work: unicast and EVPN keys a drain, absorption or close
    /// flush read, the drain steps that read any, and the most one step
    /// read.
    #[cfg(test)]
    owed_drain_rows_read: usize,
    #[cfg(test)]
    owed_drain_steps: usize,
    #[cfg(test)]
    owed_drain_step_rows_max: usize,
    /// Owing peers visited by the owed-row trim and cap scans.
    #[cfg(test)]
    owed_peer_scans: usize,
    /// Proofs captured from group tables, including projection-free masks.
    #[cfg(test)]
    group_table_captures: usize,
    /// Rows those captures projected, a cohort's shared walks counted once.
    #[cfg(test)]
    group_capture_projections: usize,
    /// Control members a cohort capture checked at control-tagged rows.
    #[cfg(test)]
    group_capture_target_checks: usize,
    /// EVPN passes that logged their keys for the cursors.
    #[cfg(test)]
    owed_evpn_logs: usize,
    /// Labeled passes that logged their prefixes for the cursors.
    #[cfg(test)]
    owed_labeled_logs: usize,
    /// VPN passes that logged their RD/prefix keys for the cursors.
    #[cfg(test)]
    owed_vpn_logs: usize,
    /// Cursor steps that sized the receiver's table for the rest of the
    /// walk (an estimate made; the reserve may find room already).
    #[cfg(test)]
    walk_presizes: usize,
    /// Distinct keys collected into per-peer VPN resync enumerations.
    #[cfg(test)]
    vpn_resync_key_inserts: usize,
    /// Controlled refusal at the actual post-admission completeness seam.
    #[cfg(test)]
    fail_evpn_feed_completion: bool,
}

#[cfg(test)]
struct PermissiveTestExactExport;

#[cfg(test)]
impl crate::update::ExactExportSnapshot for PermissiveTestExactExport {
    fn owner_id(&self) -> u64 {
        0
    }

    fn generation(&self) -> u64 {
        0
    }

    fn probe_announcement(
        &self,
        _candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        Ok(crate::update::ExactExportResult {
            encoded_len: 0,
            max_len: usize::MAX,
            generation: 0,
        })
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn crate::update::ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<crate::update::ExactExportResult, crate::update::ExactExportError>>>
    {
        source.as_any().downcast_ref::<Self>()?;
        Some(
            encoded_lengths
                .iter()
                .map(|&encoded_len| {
                    Ok(crate::update::ExactExportResult {
                        encoded_len,
                        max_len: usize::MAX,
                        generation: 0,
                    })
                })
                .collect(),
        )
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
impl ExactExportEncoder for PermissiveTestExactExport {
    fn owner_id(&self) -> u64 {
        0
    }

    // As from a session, the same snapshot until the profile changes.
    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        static SNAPSHOT: std::sync::LazyLock<Arc<PermissiveTestExactExport>> =
            std::sync::LazyLock::new(|| Arc::new(PermissiveTestExactExport));
        Arc::clone(&*SNAPSHOT) as _
    }
}

#[cfg(test)]
fn permissive_test_exact_export_encoder() -> Arc<dyn ExactExportEncoder> {
    Arc::new(PermissiveTestExactExport)
}

/// Reverse index of unicast announcing peers: prefix → the peers whose
/// Adj-RIB-In currently holds at least one route for it. `FxHash` +
/// peer-fed keys: same deliberate `HashDoS` tradeoff as the route maps (see the
/// rationale block at the top of `adj_rib_in.rs`).
///
/// Maintenance contract (load-bearing): the index may OVER-count but must
/// never UNDER-count — `recompute_best` collects candidates only from the
/// indexed peers, so a missing entry would silently drop a live candidate
/// from best-path selection. Every seam that inserts a unicast route into
/// an Adj-RIB-In must call [`RibManager::register_unicast_announcer`]
/// (announce chunks, local injection, bench seeding — the only three
/// insert sites). Per-prefix removal seams (withdraw, GR/LLGR sweeps, `EoR`
/// clears, max-prefix teardown) need no eager hook: a peer that no longer
/// holds the prefix is pruned lazily by the next `recompute_best` probe.
/// Destructive peer teardown retires its incarnation epoch before recompute;
/// GR/LLGR retention deliberately preserves that epoch while routes remain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct AdjRibInEpoch(NonZeroU32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrefixAnnouncers {
    Inline(AdjRibInEpoch),
    Spill(NonZeroU32),
}

#[derive(Default)]
struct UnicastPrefixPeers {
    prefixes: crate::fast_hash::FastMap<Prefix, PrefixAnnouncers>,
    /// Entries of `prefixes`, `[IPv4, IPv6]`.
    family_lens: [usize; 2],
    spills: Vec<smallvec::SmallVec<[AdjRibInEpoch; 2]>>,
    free_spills: Vec<u32>,
    peer_epochs: HashMap<PeerId, AdjRibInEpoch>,
    epoch_peers: crate::fast_hash::FastMap<AdjRibInEpoch, PeerId>,
    next_epoch: u32,
}

impl UnicastPrefixPeers {
    fn epoch_for_peer(&mut self, peer: PeerId) -> AdjRibInEpoch {
        if let Some(&epoch) = self.peer_epochs.get(&peer) {
            return epoch;
        }
        self.next_epoch = self
            .next_epoch
            .checked_add(1)
            .expect("Adj-RIB-In epoch space exhausted");
        let epoch = AdjRibInEpoch(NonZeroU32::new(self.next_epoch).expect("epoch starts at one"));
        self.peer_epochs.insert(peer, epoch);
        self.epoch_peers.insert(epoch, peer);
        epoch
    }

    fn retire_peer(&mut self, peer: PeerId) {
        if let Some(epoch) = self.peer_epochs.remove(&peer) {
            self.epoch_peers.remove(&epoch);
        }
    }

    fn register(&mut self, peer: PeerId, prefix: Prefix) {
        let epoch = self.epoch_for_peer(peer);
        match self.prefixes.get(&prefix).copied() {
            None => {
                self.prefixes
                    .insert(prefix, PrefixAnnouncers::Inline(epoch));
                self.family_lens[usize::from(matches!(prefix, Prefix::V6(_)))] += 1;
            }
            Some(PrefixAnnouncers::Inline(existing)) if existing == epoch => {}
            Some(PrefixAnnouncers::Inline(existing)) => {
                let slot = if let Some(slot) = self.free_spills.pop() {
                    let peers = &mut self.spills[slot as usize];
                    debug_assert!(peers.is_empty());
                    peers.extend([existing, epoch]);
                    slot
                } else {
                    let slot = u32::try_from(self.spills.len())
                        .expect("unicast announcer spill slot space exhausted");
                    self.spills.push(smallvec::smallvec![existing, epoch]);
                    slot
                };
                let handle = NonZeroU32::new(slot.checked_add(1).expect("spill handle exhausted"))
                    .expect("one-based spill handle");
                self.prefixes
                    .insert(prefix, PrefixAnnouncers::Spill(handle));
            }
            Some(PrefixAnnouncers::Spill(handle)) => {
                let peers = &mut self.spills[(handle.get() - 1) as usize];
                if !peers.contains(&epoch) {
                    peers.push(epoch);
                }
            }
        }
    }

    fn remove(&mut self, prefix: &Prefix) {
        if self.prefixes.remove(prefix).is_some() {
            self.family_lens[usize::from(matches!(prefix, Prefix::V6(_)))] -= 1;
        }
    }

    fn epochs(&self, prefix: &Prefix) -> impl Iterator<Item = AdjRibInEpoch> + '_ {
        let slice: &[AdjRibInEpoch] = match self.prefixes.get(prefix) {
            None => &[],
            Some(PrefixAnnouncers::Inline(epoch)) => std::slice::from_ref(epoch),
            Some(PrefixAnnouncers::Spill(handle)) => &self.spills[(handle.get() - 1) as usize],
        };
        slice.iter().copied()
    }

    fn peers(&self, prefix: &Prefix) -> impl Iterator<Item = PeerId> + '_ {
        self.epochs(prefix)
            .filter_map(|epoch| self.epoch_peers.get(&epoch).copied())
    }

    fn prune_to_live(&mut self, prefix: &Prefix, mut live: impl FnMut(PeerId) -> bool) {
        let Some(value) = self.prefixes.get(prefix).copied() else {
            return;
        };
        let live_epoch = |epoch: &AdjRibInEpoch, live: &mut dyn FnMut(PeerId) -> bool| {
            self.epoch_peers.get(epoch).copied().is_some_and(live)
        };
        match value {
            PrefixAnnouncers::Inline(epoch) if !live_epoch(&epoch, &mut live) => {
                self.remove(prefix);
            }
            PrefixAnnouncers::Inline(_) => {}
            PrefixAnnouncers::Spill(handle) => {
                let peers = &mut self.spills[(handle.get() - 1) as usize];
                peers.retain(|epoch| live_epoch(epoch, &mut live));
                match peers.as_slice() {
                    [] => {
                        self.remove(prefix);
                        self.release_spill(handle);
                    }
                    [epoch] => {
                        self.prefixes
                            .insert(*prefix, PrefixAnnouncers::Inline(*epoch));
                        self.release_spill(handle);
                    }
                    _ => {}
                }
            }
        }
    }

    fn release_spill(&mut self, handle: NonZeroU32) {
        let slot = handle.get() - 1;
        let peers = &mut self.spills[slot as usize];
        peers.clear();
        peers.shrink_to_fit();
        self.free_spills.push(slot);
    }

    #[cfg(feature = "bench-internals")]
    fn len(&self) -> usize {
        self.prefixes.len()
    }
    #[cfg(feature = "bench-internals")]
    fn capacity(&self) -> usize {
        self.prefixes.capacity()
    }
    #[cfg(feature = "bench-internals")]
    fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

#[cfg(test)]
use helpers::{LOCAL_PEER, validate_route_rpki};

/// A peer's RT-Constrain membership (RFC 4684): the Route Targets the peer
/// declared interest in via SAFI-132 NLRI. Rebuilt whole from the peer's OWN
/// Adj-RIB-In (all paths — never the Loc-RIB best, whose tiebreak winner may
/// belong to a different peer) whenever that Adj-RIB-In mutates.
///
/// The immutable lookup tables are built once, at membership publication,
/// from one list of NLRIs: 96-bit exact Route Targets in one sorted list, and
/// the remaining short prefixes/default NLRI in a small list.
/// Cloning the handle is an `Arc` clone; lookups never copy the membership.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RtcMembership(std::sync::Arc<RtcMembershipInner>);

#[cfg(test)]
thread_local! {
    static RTC_MEMBERSHIP_ENTRIES_INSPECTED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::manager) fn reset_rtc_membership_entries_inspected() {
    RTC_MEMBERSHIP_ENTRIES_INSPECTED.with(|entries| entries.set(0));
}

#[cfg(test)]
pub(in crate::manager) fn rtc_membership_entries_inspected() -> usize {
    RTC_MEMBERSHIP_ENTRIES_INSPECTED.with(std::cell::Cell::get)
}

#[cfg(test)]
fn record_rtc_membership_entry_inspected() {
    RTC_MEMBERSHIP_ENTRIES_INSPECTED.with(|entries| entries.set(entries.get() + 1));
}

/// Whether RT-Constrain looks at `community`; it ignores all others.
///
/// RFC 7432 §7.6 makes the EVPN ES-Import RT (type 0x06, sub-type 0x02) a
/// Route Target that RT-Constrain MUST apply to. It has no two-part encoding,
/// so it needs explicit recognition here.
fn is_constrained_target(community: rustbgpd_wire::ExtendedCommunity) -> bool {
    community.route_target().is_some() || community.as_es_import_rt().is_some()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RtcMembershipInner {
    /// Peer advertised the zero-length default NLRI: interest in every RT.
    has_default: bool,
    /// Non-default `prefix_len` == 96 entries, sorted by Route Target bits
    /// and deduped; exact lookup is a binary search. Built once below.
    exact: Vec<u64>,
    /// Non-default `prefix_len` != 96 entries (short prefixes, and the
    /// invalid over-96 entries tests construct), in sorted NLRI order.
    short: Vec<rustbgpd_wire::RtcNlri>,
}

impl Default for RtcMembership {
    fn default() -> Self {
        Self::empty().clone()
    }
}

impl RtcMembership {
    fn empty() -> &'static Self {
        static EMPTY: std::sync::LazyLock<RtcMembership> = std::sync::LazyLock::new(|| {
            RtcMembership(std::sync::Arc::new(RtcMembershipInner::default()))
        });
        &EMPTY
    }

    #[cfg(test)]
    fn from_entries(has_default: bool, entries: Vec<rustbgpd_wire::RtcNlri>) -> Self {
        Self::from_entries_with_checkpoint(has_default, entries, &mut || {})
    }

    /// Split unsorted entries into the exact and the short list, and sort and
    /// dedup each, with a checkpoint per entry and comparison. The single
    /// ownership boundary: every lookup value is derived here and never
    /// mutated afterwards.
    fn from_entries_with_checkpoint(
        has_default: bool,
        entries: Vec<rustbgpd_wire::RtcNlri>,
        checkpoint: &mut impl FnMut(),
    ) -> Self {
        fn sort_and_dedup<T: Ord>(list: &mut Vec<T>, checkpoint: &mut impl FnMut()) {
            list.sort_unstable_by(|left, right| {
                checkpoint();
                left.cmp(right)
            });
            list.dedup_by(|left, right| {
                checkpoint();
                left == right
            });
        }
        let mut exact = Vec::new();
        let mut short = Vec::new();
        for entry in entries {
            checkpoint();
            if entry.prefix_len == 96 {
                exact.push(entry.route_target_bits);
            } else {
                short.push(entry);
            }
        }
        sort_and_dedup(&mut exact, checkpoint);
        sort_and_dedup(&mut short, checkpoint);
        Self(std::sync::Arc::new(RtcMembershipInner {
            has_default,
            exact,
            short,
        }))
    }

    fn is_empty(&self) -> bool {
        !self.0.has_default && self.0.exact.is_empty() && self.0.short.is_empty()
    }

    /// The entries of the filter, with the default one.
    #[cfg(test)]
    fn entry_count(&self) -> usize {
        usize::from(self.0.has_default) + self.0.exact.len() + self.0.short.len()
    }

    #[cfg(test)]
    fn shares_storage(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }

    /// Whether any of `rts` falls inside this membership. An empty
    /// membership (SAFI 132 negotiated, no interest received yet) matches
    /// nothing — the strict RFC 4684 rule, so a route with no Route Target
    /// at all only passes via the default NLRI.
    ///
    /// An ES-Import RT matches like an ordinary one, on the RT bits under the
    /// prefix alone.
    fn matches_any(&self, rts: &[rustbgpd_wire::ExtendedCommunity]) -> bool {
        self.matches_any_with_checkpoint(rts, &mut || {})
    }

    /// [`Self::matches_any`] with one checkpoint per lookup plus one for any
    /// short-prefix entry visited, for operations that answer a readiness
    /// probe. Exact entries are a binary search and never scale the checkpoint
    /// count with membership size.
    fn matches_any_with_checkpoint(
        &self,
        rts: &[rustbgpd_wire::ExtendedCommunity],
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let inner = &*self.0;
        if inner.has_default {
            return true;
        }
        for &rt in rts {
            let bits = rt.as_u64();
            if !is_constrained_target(rt) {
                continue;
            }
            checkpoint();
            let found = inner.exact.binary_search_by(|entry| {
                #[cfg(test)]
                record_rtc_membership_entry_inspected();
                entry.cmp(&bits)
            });
            if found.is_ok() {
                return true;
            }
            for nlri in &inner.short {
                checkpoint();
                #[cfg(test)]
                record_rtc_membership_entry_inspected();
                let prefix_len = u32::from(nlri.prefix_len);
                if nlri.prefix_len > 96 {
                    continue;
                }
                // A /32 membership has no RT bits and covers every Route
                // Target; the `checked_shr(64)` path yields 0 for it. The ES
                // Import RT is compared on its bits under the prefix, without
                // the origin AS.
                if (bits ^ nlri.route_target_bits)
                    .checked_shr(96 - prefix_len)
                    .unwrap_or(0)
                    == 0
                {
                    return true;
                }
            }
        }
        false
    }
}

/// The neighbors' tables, and those with VPN or labeled-unicast routes, each
/// listed when a pass first needs them. A pass that stages one key at a time
/// uses the same list for all of its keys.
struct StagingRibs<'a> {
    ribs: &'a HashMap<PeerId, AdjRibIn>,
    vpn: std::cell::OnceCell<Vec<&'a AdjRibIn>>,
    labeled: std::cell::OnceCell<Vec<&'a AdjRibIn>>,
}

#[cfg(test)]
thread_local! {
    static STAGING_LISTS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<'a> StagingRibs<'a> {
    fn new(ribs: &'a HashMap<PeerId, AdjRibIn>) -> Self {
        Self {
            ribs,
            vpn: std::cell::OnceCell::new(),
            labeled: std::cell::OnceCell::new(),
        }
    }

    fn with_vpn(&self) -> &[&'a AdjRibIn] {
        self.vpn.get_or_init(|| self.list(|rib| rib.vpn_len() > 0))
    }

    fn with_labeled(&self) -> &[&'a AdjRibIn] {
        self.labeled
            .get_or_init(|| self.list(|rib| rib.labeled_len() > 0))
    }

    fn list(&self, has_routes: impl Fn(&AdjRibIn) -> bool) -> Vec<&'a AdjRibIn> {
        #[cfg(test)]
        STAGING_LISTS_BUILT.set(STAGING_LISTS_BUILT.get() + 1);
        self.ribs.values().filter(|rib| has_routes(rib)).collect()
    }
}

/// Shared immutable inputs for VPN and labeled-unicast export staging.
struct VpnLabeledStagingContext<'a> {
    loc_rib: &'a LocRib,
    ribs: StagingRibs<'a>,
    rib_out: &'a AdjRibOut,
    peer_is_rr_client: &'a HashMap<PeerId, bool>,
    target_is_ebgp: bool,
    interpret_rfc1997: Rfc1997Export,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
    sendable: Option<&'a Vec<(Afi, Safi)>>,
    llgr: Option<&'a Vec<(Afi, Safi)>>,
    orr_ctx: Option<(&'a crate::orr::OrrTopology, &'a crate::orr::SpfResult)>,
    add_path_send_limits: Option<&'a HashMap<(Afi, Safi), u32>>,
    add_path_send_families: &'a [(Afi, Safi)],
    export_pol: Option<&'a PolicyChain>,
    force: bool,
}

#[cfg(test)]
type PrimaryUpdateHook = Arc<dyn Fn(&RibUpdate) + Send + Sync>;

/// The full pass an unbounded dataset re-evaluation takes under the test and
/// benchmark hooks.
#[cfg(any(test, feature = "bench-internals"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FullPassPath {
    /// Once per update group where the targets allow it (production).
    Group,
    /// Always the per-member full resync.
    Member,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirtyEpisode {
    since: tokio::time::Instant,
    counted_reconcile_refusal: bool,
    /// A cohort released together must not rebuild all its private tables
    /// in the next route change. Cleared with the dirty episode.
    reload_released: bool,
}

impl DirtyEpisode {
    fn start() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            counted_reconcile_refusal: false,
            reload_released: false,
        }
    }
}

/// Who owns one local EVPN route. The last daemon role to advertise owns the
/// key, and the API cannot replace or delete its route.
struct LocalEvpnOwner {
    origin: crate::update::LocalEvpnOrigin,
    /// The other daemon role and its route, if it advertised this key earlier
    /// and has not withdrawn it. The owner's withdraw restores it. API routes
    /// are never saved. Boxed because it is rare.
    displaced: Option<Box<(crate::update::LocalEvpnOrigin, crate::route::EvpnRibRoute)>>,
}

impl LocalEvpnOwner {
    const fn sole(origin: crate::update::LocalEvpnOrigin) -> Self {
        Self {
            origin,
            displaced: None,
        }
    }
}

/// Central RIB manager that owns all Adj-RIB-In, Loc-RIB, and Adj-RIB-Out state.
///
/// Runs as a single tokio task, receiving updates via an mpsc channel.
/// No `Arc<RwLock>` — all state is owned by this task.
#[cfg_attr(
    test,
    expect(
        clippy::struct_excessive_bools,
        reason = "independent test switches coexist with production event-ID exhaustion and outbound-close flags"
    )
)]
pub struct RibManager {
    ribs: HashMap<PeerId, AdjRibIn>,
    /// Global cross-peer attribute intern table (LAN-336). Owned by this
    /// task like everything else — lock-free by construction. Every route
    /// insertion seam interns `route.attributes` here BEFORE storing the
    /// route. UPDATE chunks amortize collection by displaced count
    /// and deadline; explicit teardown sweeps remain immediate.
    attr_intern: crate::attr_intern::AttrInternTable,
    /// Weak unicast, VPN, labeled, RTC and BGP-LS results, separate from the swept ingest and
    /// admitted EVPN sets. This partition cannot pin a policy generation.
    export_intern: distribution::ExportIntern,
    /// Bounded admission of single-use EVPN export outcomes into
    /// `attr_intern` once a second receiver produces an equal one.
    export_admission: distribution::ExportAdmission,
    /// Displaced unicast attribute sets (including withdrawals) and other
    /// families' replacements/removals since the last full attribute sweep.
    attr_intern_gc_displaced: usize,
    attr_intern_gc_deadline: Option<tokio::time::Instant>,
    /// See [`UnicastPrefixPeers`] for the maintenance contract.
    unicast_prefix_peers: UnicastPrefixPeers,
    loc_rib: LocRib,
    /// Wrapping equality token for the Type 1/2/3/5 Loc-RIB projection consumed
    /// by the daemon's EVPN dataplane supervisor.  Actor ownership makes the
    /// token and a materialized snapshot one atomic observation.
    evpn_dataplane_generation: u64,
    /// Exact cardinality of Type 1/2/3/5 Loc-RIB rows. Maintained at the same
    /// recompute seam as the generation token so an all-relevant table can
    /// retain the pre-existing bulk-clone fast path.
    evpn_dataplane_route_count: usize,
    /// Deterministic proof that equality/cancellation branches do not walk
    /// the Loc-RIB. Counts rows visited only by full internal snapshots.
    #[cfg(test)]
    evpn_dataplane_query_row_visits: usize,
    /// Deterministic proof that paged FIB queries use the prefix-announcer
    /// reverse index rather than walking unrelated peer RIBs.
    #[cfg(test)]
    dataplane_page_announcer_visits: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    dataplane_page_sibling_visits: std::sync::atomic::AtomicUsize,
    /// Deterministic exact-FIB cancellation injection after N visits. Zero
    /// disables the test hook.
    #[cfg(test)]
    dataplane_exact_cancel_after_visits: std::sync::atomic::AtomicUsize,
    adj_ribs_out: HashMap<PeerId, AdjRibOut>,
    /// Per-peer outbound unicast prefix admission state (ADR-0113). An entry
    /// exists only for a peer whose resolved `max_prefixes_out_ipv4` /
    /// `max_prefixes_out_ipv6` sets a limit in at least one family — a
    /// neighbor value overriding its peer group, an absent one inheriting.
    /// A peer left unlimited in both families has no entry, and clearing a
    /// peer's last family limit removes its entry again, so the unlimited
    /// export path keeps its original state shape and per-route cost.
    outbound_prefix_limits: HashMap<PeerId, outbound_prefix_limits::OutboundPrefixLimits>,
    /// Resolver tables, prepared-transaction slot, admission epoch, and
    /// coalesced family-scoped recovery intent for those limits (ADR-0113).
    outbound_limit_control: outbound_prefix_limits::OutboundLimitControl,
    outbound_peers: HashMap<PeerId, mpsc::Sender<OutboundRouteUpdate>>,
    /// The `peer` label and per-commit metric children of every registered
    /// outbound peer, bound at registration and dropped with it
    /// ([`Self::peer_series`]).
    peer_metric_series: HashMap<PeerId, Arc<RibPeerSeries>>,
    /// Outbound row credit and live whole-table operation of every peer
    /// that has registered for outbound updates, kept across `PeerDown`,
    /// collision supersede and re-registration: envelopes of an earlier
    /// session still count against the same peer (`crate::outbound_credit`).
    outbound_credit: HashMap<PeerId, outbound_credit::PeerCredit>,
    /// Fixed per-peer row credit for tests and bench builds.
    outbound_row_credit_override: Option<usize>,
    /// Notified whenever a whole-table operation's last envelope drops, so
    /// the resync tick runs work deferred behind it at the backlog cadence.
    outbound_latch_released: Arc<tokio::sync::Notify>,
    /// Daemon shutdown has begun (`RibUpdate::BeginClose`): an ordinary
    /// envelope that withdraws needs channel capacity only.
    outbound_closing: bool,
    /// The daemon is closing its sessions (`RibUpdate::CloseOutbound`): the
    /// closed channel every session has from here on, also one that registers
    /// later.
    outbound_closed: Option<mpsc::Sender<OutboundRouteUpdate>>,
    /// Entries into a private-family staging producer, so a test can prove
    /// a peer without credit stages nothing.
    #[cfg(test)]
    outbound_stagings: HashMap<PeerId, usize>,
    /// Peers owing private-family keys or whole families
    /// (`outbound_owing`), drained round-robin by the resync tick.
    owing_peers: BTreeSet<PeerId>,
    /// Ring position of the owed-key drain: the last peer it visited.
    owing_cursor: Option<PeerId>,
    /// The client whose first-table pages this turn joins, and the envelope
    /// that holds them until the turn ends, with its channel slot.
    joining_peer: Option<PeerId>,
    joined_pages: Option<Box<(mpsc::OwnedPermit<OutboundRouteUpdate>, OutboundRouteUpdate)>>,
    /// A cut shares its next turn with normal intake, including expiry drains.
    owed_resume: OwedResume,
    /// Per unicast and labeled-unicast AFI: the keys passes carried while a
    /// receiver owed the family whole, read by those receivers' cursors
    /// (`outbound_owing`).
    owed_rows: [outbound_owing::OwedRows<Prefix>; 4],
    /// The same list for EVPN, keyed by route key.
    owed_evpn_rows: outbound_owing::OwedRows<rustbgpd_wire::EvpnRouteKey>,
    /// The same lists for `VPNv4` and `VPNv6`, keyed by RD and prefix,
    /// boxed: they are idle unless a VPN receiver owes its family whole.
    owed_vpn_rows: Box<[outbound_owing::OwedRows<rustbgpd_wire::VpnRouteKey>; 2]>,
    /// Global and VPN `FlowSpec`, one shared log per negotiated family.
    owed_flowspec_rows: Box<[outbound_owing::OwedRows<outbound_owing::FlowRow>; 4]>,
    /// One shared opaque-key log per BGP-LS SAFI.
    owed_bgpls_rows: Box<[outbound_owing::OwedRows<outbound_owing::BgpLsRow>; 2]>,
    /// Receivers the owed-row cap evicted ([`Self::cap_owed_rows`]): dirty,
    /// except a group member, which the resync tick makes dirty one a tick
    /// and which keeps its debt (and a cursor no drain reads) until its
    /// resync covers it. Only the resync tick builds their
    /// resync, one receiver per unit: an ordinary pass leaves them dirty,
    /// as it does a receiver whose channel has no room, so a pass never
    /// builds a table for each receiver the cap cut loose. Cleared when the
    /// tick's resync leaves the receiver clean and wherever its owed state
    /// is dropped (a flap, a registration, a regroup).
    owed_row_evicted: HashSet<PeerId>,
    /// One set per enabled private-while-grouped cursor family. The tick
    /// owns the diff skipped by a dirty resync during selection deferral.
    held_rebuilds: [HashSet<PeerId>; outbound_owing::OwedFamily::GROUPED_CURSORS.len()],
    /// Fixed floor of every owed set's byte cap, for tests and bench builds.
    owing_theta_floor: Option<usize>,
    /// Owed keys and whole families recorded since the last read, so the
    /// oracles can scope their relaxation to logged deferrals.
    #[cfg(test)]
    owing_log: HashMap<PeerId, outbound_owing::OwingLog>,
    /// Transport session identity recorded at `PeerUp` registration,
    /// keyed like `outbound_peers`. `handle_peer_down` /
    /// `handle_peer_graceful_restart` discard a teardown whose stamped id
    /// doesn't match, so a stale collision-loser `PeerDown` (RFC 4271
    /// §6.8 overlap, processed after the winner's `PeerUp`) cannot
    /// destroy the surviving session's state. Invariant: equals the
    /// `session_id` of the LAST entry in `live_sessions[peer]` whenever a
    /// registration exists.
    outbound_session_ids: HashMap<PeerId, u64>,
    /// Every live transport session known for a peer address, in `PeerUp`
    /// arrival order (last = the active registration), bounded by
    /// [`MAX_LIVE_SESSIONS_PER_PEER`]. During the RFC 4271 §6.8 collision
    /// window two session tasks can be Established for one address and
    /// their `PeerUp`/`PeerDown` events interleave arbitrarily across the
    /// shared mpsc (per-sender FIFO only). Keeping the superseded-but-
    /// still-live session's registration material lets the manager FAIL
    /// OVER to it when the active session goes down (the symmetric
    /// interleaving `PeerUp(winner)` → `PeerUp(loser)` →
    /// `PeerDown(loser)`) instead of tearing down a peer that still has
    /// an Established session. Entries are removed by their session's own
    /// `PeerDown`/GR-down, by a replacement's `PeerUp` that names them as
    /// superseded, or by full peer teardown.
    live_sessions: HashMap<PeerId, Vec<LiveSessionRecord>>,
    /// The session whose `PeerGracefulRestart` created the peer's current
    /// GR/LLGR retention. A late `PeerDown` delivered by another session's
    /// hand-off ([`RibUpdate::LateSessionEnd`]) must not end it. Read only
    /// while retention exists, overwritten by the next accepted restart
    /// end, and removed by every full teardown of the peer (a `PeerDown`,
    /// retention expiry, deletion) and when its handle is released.
    retention_owner: HashMap<PeerId, u64>,
    /// Which session supplied each route a peer retains, recorded at every
    /// mark that makes a session's routes stale. Removed with the peer's
    /// retention and once nothing it retains is stale.
    stale_suppliers: HashMap<PeerId, retained_suppliers::StaleSuppliers>,
    /// The session the peer's latest replacement named in
    /// [`RibUpdate::PeerUp::supersedes`]. Its record is gone, and a session
    /// end it still delivers is handled as a late one. One id per peer,
    /// overwritten by the next replacement and removed when the peer's
    /// handle is released.
    superseded_session: HashMap<PeerId, u64>,
    /// Physical live-session completion options, including collision records.
    /// Zero skips receipt lookups while EVPN completion control is inactive.
    evpn_feed_receipt_count: usize,
    /// Session-stamped local role staged before `PeerUp`, so the initial
    /// Adj-RIB-Out build can enforce RFC 9234 OTC egress rules.
    pending_peer_export_context: PendingSessionMap<Option<BgpRole>>,
    /// Session-stamped negotiated-but-withheld families staged before
    /// `PeerUp` (`RibUpdate::SetPeerWithheldFamilies`).
    pending_peer_withheld_families: PendingSessionMap<Vec<crate::update::WithheldFamily>>,
    /// Session-stamped RFC 7947 §2.3.2 control-community context staged
    /// before `PeerUp` (the RS-side local ASN when the session interprets
    /// route-server control communities).
    pending_peer_rs_control: PendingSessionMap<Option<u32>>,
    /// Session-stamped exact encoder staged immediately before `PeerUp`.
    /// Keeping the handle separate from the legacy registration payload
    /// avoids making every non-transport `PeerUp` producer construct a fake
    /// wire encoder while still fencing collision losers by session id.
    pending_peer_export_encoders: PendingSessionMap<Arc<dyn ExactExportEncoder>>,
    /// Neighbor export-policy totals staged before `PeerUp`, keyed like the
    /// encoders above.
    pending_peer_export_counters: PendingSessionMap<crate::update::ExportPolicyCounters>,
    /// Session-stamped peer GR capability context staged immediately before
    /// `PeerUp`, used only by the process-start RFC 4724 selection gate.
    pending_peer_gr_context: PendingSessionMap<PeerSelectionDeferralContext>,
    /// Framing staged by `SetPeerBmpRibInPostContext` for the next `PeerUp`.
    pending_peer_bmp_in_post_context: PendingSessionMap<crate::update::PeerBmpRibInPostContext>,
    /// Accepted provenance awaiting its matching session registration.
    pending_peer_source_context: PendingSessionMap<Arc<crate::update::PeerSourceContext>>,
    /// Committed owner authority; history allocation remains absent in production.
    dampening_history: dampening_history::DampeningHistoryState,
    /// Policy identity awaiting its matching registration, before initial export.
    pending_peer_policy_context: PendingSessionMap<Option<String>>,
    /// Exact encoder owned by the active outbound registration. Every
    /// precommit pass captures one immutable snapshot from this handle and
    /// attaches that same snapshot to the outbound envelope.
    peer_export_encoders: HashMap<PeerId, Arc<dyn ExactExportEncoder>>,
    /// Sparse per-peer identities rejected by exact wire preparation. For
    /// update-group members this is the member-local overlay over the shared
    /// group table; for private peers it suppresses repeated diagnostics and
    /// withdrawals for routes that were never advertised.
    peer_unexportable: HashMap<PeerId, HashSet<ExactExportKey>>,
    /// The highest unicast outbound path ID ever refused, so a prefix's
    /// refusals can be looked up without reading a client's whole set.
    refused_path_id_max: u32,
    /// The same for VPN and labeled routes, apart so that a high rank there
    /// costs a unicast source departure nothing.
    refused_labeled_path_id_max: u32,
    #[cfg(test)]
    grouped_advertised_count_calls: std::sync::atomic::AtomicUsize,
    /// Complete EVPN feed builds started, for work regressions.
    #[cfg(test)]
    evpn_complete_feed_builds: usize,
    /// Build a complete EVPN feed even when its commit's refusal is known,
    /// as before that preflight existed: the differential's control arm.
    #[cfg(test)]
    evpn_build_refused_feeds: bool,
    /// Installed export chains, per peer and global fallback, and their
    /// published counter roster (ADR-0136).
    export_chains: export_chains::ExportChains,
    /// Families the transport can actually serialize per peer.
    peer_sendable_families: HashMap<PeerId, Vec<(Afi, Safi)>>,
    /// Advances whenever a peer joins or leaves `peer_sendable_families`, so
    /// a paged export-disposition walk detects a roster change between pages.
    outbound_roster_generation: u64,
    /// Advances whenever a registered peer's export settings change without
    /// a session reset: its outbound prefix limits, conditional
    /// advertisement gate, peer group, sendable families (and an unlocked
    /// family's Add-Path send limit) or ORF state. Folded into the
    /// export-disposition walk's policy version so a paged walk detects such
    /// a change between pages.
    export_settings_generation: u64,
    /// Negotiated families eligible for LLGR-stale export. Without both
    /// capabilities, suppress on eBGP (§4.3) and rewrite on iBGP (§4.6).
    peer_advertised_llgr_families: HashMap<PeerId, Vec<(Afi, Safi)>>,
    /// Whether each registered outbound peer is eBGP (true) or iBGP (false).
    peer_is_ebgp: HashMap<PeerId, bool>,
    /// Whether the active or GR/LLGR-retained peer is a route reflector
    /// client. Retained across graceful-restart outbound teardown because
    /// stale iBGP routes still need their source classification; overwritten
    /// at re-registration and removed by terminal peer teardown.
    peer_is_rr_client: HashMap<PeerId, bool>,
    /// Local RFC 9234 role for the active outbound registration.
    peer_local_roles: HashMap<PeerId, Option<BgpRole>>,
    /// Current RFC 9234 egress-denied disposition, indexed by peer and
    /// prefix so one-prefix churn never scans every denied route, and in
    /// prefix order so one family is read without the other.
    peer_otc_blocked: HashMap<PeerId, BTreeMap<Prefix, HashSet<u32>>>,
    /// OTC rejections waiting to ride the next reserved outbound envelope to
    /// transport's existing metric/event publisher. Every pending identity is
    /// also present in [`Self::peer_otc_blocked`].
    pending_otc_blocked: HashMap<PeerId, HashMap<(Prefix, u32), crate::route::Route>>,
    /// RFC 9107 ORR vantage per registered outbound peer (RR clients
    /// configured with `orr_vantage` only).
    peer_orr_vantage: HashMap<PeerId, IpAddr>,
    /// Cached ORR topology + per-vantage SPF state (RFC 9107), rebuilt
    /// by [`Self::recompute_orr`] at every BGP-LS mutation seam. Empty
    /// while `peer_orr_vantage` is empty (zero non-ORR cost).
    orr: Box<crate::orr::OrrState>,
    /// Topology built on demand for paged topology reads while no vantage
    /// cache exists, tagged with the table page version it was built under.
    /// Dropped when that version advances or the vantage cache takes over,
    /// so a page walk builds once and never holds a second copy.
    /// Boxed: the manager is embedded in large async fixtures.
    orr_page_topology: Option<Box<(RoutePageVersion, crate::orr::OrrTopology)>>,
    /// Counts on-demand topology builds for paged reads.
    #[cfg(test)]
    orr_page_topology_builds: usize,
    /// Local cluster ID for route reflection (RFC 4456). `None` = not an RR.
    cluster_id: Option<Ipv4Addr>,
    /// Owned by the peer manager's serialized reload, not a registration:
    /// even a reconnect during the policy walk must wait for both settings.
    export_reload_holds: BTreeSet<crate::PeerEndpoint>,
    /// Peers that failed a `try_send()` and need a full export resync.
    /// Ordered (`BTreeSet`) so the resync tick can round-robin fairly via
    /// [`Self::dirty_resync_cursor`] instead of re-drawing an arbitrary
    /// subset each tick.
    dirty_peers: BTreeSet<PeerId>,
    /// When each peer's current dirty episode began. Written when a peer
    /// enters `dirty_peers`; meaningful only while it is still there.
    dirty_since: HashMap<PeerId, DirtyEpisode>,
    /// Since when a selection hold freezes routes that a client was sent under
    /// its previous policy, for IPv4 and IPv6 unicast.
    held_policy_since: HashMap<PeerId, [Option<tokio::time::Instant>; 2]>,
    /// Ring position of the dirty-resync round-robin: the last peer
    /// attempted. Selection resumes strictly after it (wrapping), so peers
    /// whose sends keep failing cannot monopolize every tick while
    /// drainable peers starve.
    dirty_resync_cursor: Option<PeerId>,
    /// Collision-failback inbound ROUTE-REFRESH requests deferred because
    /// the surviving session's outbound channel was full. One generation
    /// per peer coalesces repeat attempts and fences delivery to the same
    /// live session that became the survivor.
    pending_inbound_refresh: BTreeMap<PeerId, u64>,
    /// Ring position for bounded pending inbound-refresh retries.
    pending_inbound_refresh_cursor: Option<PeerId>,
    /// Wall-clock budget one actor poll may spend flushing paced work —
    /// commit-kind transition polls and dirty-resync ticks — before parking
    /// for the readiness seam. A unit of paced work is cheap-to-moderate,
    /// but ~10 ms of interleaved actor work elapses between polls, so a
    /// fixed per-poll item count makes throughput scale inversely with
    /// fleet size (measured ~0.88 s of emission stagger at 700 members).
    /// Tests override this to force deterministic per-stride parking.
    flush_poll_budget: std::time::Duration,
    service_deadline: Option<tokio::time::Instant>,
    /// [`FLUSH_POLL_BUDGET`], unless a harness needs turns of a fixed size.
    service_interval: std::time::Duration,
    /// Set by the actor's poll wrapper whenever the actor future returns
    /// `Pending`, whichever `select!` branch or await caused it; consumed by
    /// the primary run budget.
    actor_suspended: Arc<AtomicBool>,
    /// Peers whose next `distribute_changes` pass must bypass the
    /// `AdjRibOut`-already-matches suppression for currently-
    /// advertised routes. Used by `RibUpdate::RefreshPeerOutbound`
    /// when an *outbound attribute surface* changes that the RIB
    /// itself cannot see — RFC 8326 `GShut` community attach toggle
    /// is the canonical case: the toggle lives on `PeerSession` and
    /// gets applied in transport's `attach_graceful_shutdown_if_enabled`,
    /// AFTER the RIB-side equality check, so the diff sees no change
    /// and would otherwise skip re-emit. The set is consumed (cleared
    /// per peer) at the end of each `distribute_changes` pass so the
    /// force is one-shot and doesn't leak into unrelated subsequent
    /// passes.
    force_outbound_peers: HashSet<PeerId>,
    /// The End-of-RIB markers each session still owes, with the holds only
    /// they own (the ORF table, RT-Constrain membership, a refused send).
    eor: eor_hold::EorObligations,
    /// Families with an outstanding enhanced route refresh response retry.
    /// Entries are never left empty: readers check the key.
    pending_refresh: HashMap<PeerId, HashSet<(Afi, Safi)>>,
    /// The deferred answers of `pending_refresh` whose convergence End-of-RIB
    /// was already queued, so the answer carries none of its own.
    pending_refresh_suppress_eor: HashSet<(PeerId, (Afi, Safi))>,
    /// The peer whose deferred refresh responses were retried last, where
    /// the next budgeted retry slice resumes.
    deferred_refresh_cursor: Option<PeerId>,
    /// Outbound registrations (initial table dumps) deferred behind queued
    /// actor work, completed one per run-loop iteration between drained
    /// mutation batches (LAN-475). Peer-keyed (deduplicated): the advance
    /// registers the peer's CURRENT last live session, so a session
    /// superseded or failed over while queued resolves to its survivor.
    pending_initial_registrations: VecDeque<PeerId>,
    initial_member_replays: Box<initial_member_replay::InitialMemberReplays>,
    first_group_build: Option<Box<first_group_build::FirstGroupBuild>>,
    /// Accepted command's readiness age, frozen reads and terminal table handoff.
    authoritative_reload: Option<Box<first_group_build::AuthoritativeReload>>,
    /// A completed registration table handed to policy, or a fresh authoritative
    /// destination awaiting its inventory verdict. Its first member adopts it;
    /// a refused unowned table transfers to bounded retirement.
    paced_policy_destination: Option<usize>,
    optional_destination_retirement: Option<Box<first_group_build::OptionalDestinationRetirement>>,
    #[cfg(any(test, feature = "history-pages"))]
    first_group_build_min_routes: usize,
    /// Stage this prefix last in a fresh join-time table, so a real
    /// route-dependent refusal can exercise an already populated inventory.
    #[cfg(test)]
    cold_build_last_prefix: Option<Prefix>,
    /// When the next `bgp_rib_outbound_registration_pending_*` sample runs.
    /// Armed one interval ahead when a registration wait starts, so a burst
    /// of `PeerUp`s shares one scan; re-armed one interval out while the last
    /// sample counted a wait; `None` once a sample counts none.
    registration_wait_sample_at: Option<tokio::time::Instant>,
    /// Loc-RIB size below which a `PeerUp` initial dump always completes
    /// inline even with queued actor work — a small dump costs microseconds,
    /// so deferring it buys nothing and only perturbs registration-timing
    /// semantics. Defaults to [`INITIAL_DUMP_DEFER_MIN_ROUTES`]; tests pin
    /// it to 0 to exercise the deferral without bulk data.
    initial_dump_defer_min_routes: usize,
    /// Active inbound enhanced route refresh windows by peer/family.
    refresh_in_progress: HashMap<PeerId, HashSet<(Afi, Safi)>>,
    /// Per-peer/per-family deadlines for active enhanced route refresh windows.
    refresh_deadlines: graceful_restart::DeadlineMap<(PeerId, Afi, Safi)>,
    /// Unicast routes still awaiting replacement during an inbound refresh.
    refresh_stale_routes: HashMap<PeerId, RefreshStale<(Prefix, u32)>>,
    /// `FlowSpec` routes still awaiting replacement during an inbound refresh.
    refresh_stale_flowspec: HashMap<PeerId, RefreshStale<crate::route::FlowSpecRouteKey>>,
    /// EVPN routes still awaiting replacement during an inbound refresh.
    refresh_stale_evpn: HashMap<PeerId, RefreshStale<rustbgpd_wire::EvpnRouteKey>>,
    /// BGP-LS routes still awaiting replacement during an inbound refresh.
    refresh_stale_bgpls: HashMap<PeerId, RefreshStale<crate::route::BgpLsRouteKey>>,
    /// VPNv4/VPNv6 routes still awaiting replacement during an inbound refresh.
    refresh_stale_vpn: HashMap<PeerId, RefreshStale<crate::route::VpnRibRouteKey>>,
    /// Labeled-unicast route keys marked stale by an in-progress RFC 7313
    /// enhanced route refresh (the SAFI 4 sibling of `refresh_stale_vpn`).
    refresh_stale_labeled: HashMap<PeerId, RefreshStale<crate::route::LabeledRibRouteKey>>,
    /// RT-Constrain routes still awaiting replacement during an inbound refresh.
    refresh_stale_rtc: HashMap<PeerId, RefreshStale<crate::route::RtcRibRouteKey>>,
    /// O(1) per-peer/per-family stale-entry counts for refresh observability.
    refresh_stale_counts: HashMap<(PeerId, Afi, Safi), usize>,
    /// Peers currently undergoing graceful restart, keyed by peer address.
    /// Value is the set of (AFI, SAFI) families still awaiting End-of-RIB.
    gr_peers: HashMap<PeerId, HashSet<(Afi, Safi)>>,
    /// Deadlines for sweeping stale routes per GR peer.
    gr_stale_deadlines: retention_deadlines::RetentionDeadlines<PeerId>,
    /// Configured End-of-RIB wait and any deadline inherited across resets.
    gr_stale_timers: HashMap<PeerId, graceful_restart::GrStaleTimer>,
    /// Peers currently in LLGR stale phase (RFC 9494), keyed by peer address.
    /// Value is the set of (AFI, SAFI) families in LLGR.
    llgr_peers: HashMap<PeerId, HashSet<(Afi, Safi)>>,
    /// Deadlines for sweeping LLGR-stale routes, per (peer, AFI, SAFI) —
    /// RFC 9494 §4.3 stale time is negotiated per family. An entry is
    /// stamped ONCE when the family enters the LLGR stale phase and
    /// deliberately survives re-establishment while routes remain
    /// LLGR-stale: the ORIGINAL Long-Lived Stale Time bounds total
    /// retention, so a reconnect-then-down never restarts the timer.
    llgr_stale_deadlines: retention_deadlines::RetentionDeadlines<(PeerId, Afi, Safi)>,
    /// Original LLST expired during replay. Fresh routes remain usable, but
    /// another reset before synchronization must withdraw them (RFC 9494 §4.2).
    llgr_expired_before_sync: HashMap<PeerId, HashSet<(Afi, Safi)>>,
    /// Configured per-peer LLGR parameters, stored on `PeerGracefulRestart`.
    llgr_peer_config: HashMap<PeerId, LlgrPeerConfig>,
    /// Effective family-local Add-Path caps, including peer Paths-Limit.
    peer_add_path_send_limits: HashMap<PeerId, HashMap<(Afi, Safi), u32>>,
    /// Route-server clients with RFC 7947 §2.3.2 per-client best-path
    /// enabled. Unicast export stages the first candidate permitted by policy
    /// and OTC egress at `path_id 0`. Negotiated Add-Path send takes precedence
    /// for its families.
    peer_per_client_best: HashSet<PeerId>,
    /// How export toward each peer treats the RFC 1997 well-known
    /// communities (config `interpret_rfc1997`, default
    /// `!route_server_client`). Read it through [`Self::rfc1997_export`].
    peer_interpret_rfc1997: HashMap<PeerId, Rfc1997Export>,
    /// Peers whose sessions interpret RFC 7947 §2.3.2 route-server
    /// control communities at export staging (config
    /// `rs_control_communities`, default `route_server_client`), mapped
    /// to the RS-side local ASN the control communities are keyed on.
    /// Enabled peers are disqualified from update-group sharing.
    peer_rs_control: HashMap<PeerId, u32>,
    /// Peer ASN, tracked for MRT `PEER_INDEX_TABLE`.
    peer_asn: HashMap<PeerId, u32>,
    /// Peer-group membership used for export policy neighbor-set matching.
    peer_group: HashMap<PeerId, String>,
    /// ADR-0137 conditional-advertisement condition tracker.
    conditional_advertisements: conditional_advertisement::ConditionalAdvertisementTracker,
    /// Process-local content version for exact peer-group planning seals.
    peer_group_version: Option<RoutePageVersion>,
    /// Peer BGP router ID, tracked for MRT `PEER_INDEX_TABLE`.
    peer_bgp_id: HashMap<PeerId, Ipv4Addr>,
    /// Families for which Add-Path Send/Both was negotiated per peer.
    peer_add_path_send_families: HashMap<PeerId, Vec<(Afi, Safi)>>,
    /// Per-peer Address-Prefix ORF filters (RFC 5291/5292), keyed by
    /// `(AFI, SAFI)`. Consulted as an additional outbound filter before export
    /// policy when distributing to the peer. Absent ⇒ no ORF constraint.
    peer_orf_filters: HashMap<PeerId, HashMap<(Afi, Safi), crate::orf::OrfFilterSet>>,
    /// Peers currently isolated from shared update-groups because their
    /// transport flagged them slow (LAN-470, `slow_peer_isolation`).
    /// Membership recomputes classify these as
    /// `GroupMembership::SlowPeer` (per-peer fallback path). Per-session
    /// state: cleared on session teardown like the ORF gate above.
    slow_isolated_peers: HashSet<PeerId>,
    slow_handoff: Option<Box<update_groups::slow_handoff::Handoff>>,
    waiting_slow: VecDeque<update_groups::slow_handoff::Request>,
    /// Per-peer RT-Constrain membership (RFC 4684) gating VPNv4/VPNv6
    /// distribution. Present (possibly empty = advertise NO VPN routes,
    /// the strict rule) from peer-up for every peer that negotiated
    /// `(IPv4, RtConstrain)`; absent ⇒ no RTC constraint. Per-session
    /// state: cleared with the rest of the outbound teardown, so a GR
    /// re-establish starts strict until the peer's interest re-arrives.
    peer_rt_membership: HashMap<PeerId, RtcMembership>,
    /// Families whose initial advertisement is gated pending the peer's first
    /// ROUTE-REFRESH (RFC 5291 §6). While a `(peer, AFI, SAFI)` is here, the
    /// initial table dump skips it; the gate is lifted on the first refresh.
    /// A peer's entry is dropped once no family remains gated
    /// (`lift_orf_gate`), so key presence means "at least one family gated".
    peer_orf_pending: HashMap<PeerId, HashSet<(Afi, Safi)>>,
    /// Peers whose last ended session's OPEN carried a Graceful Restart
    /// capability: they may still hold our routes stale and delete them at
    /// our next End-of-RIB (RFC 4724 §4.2). Set or cleared each time a
    /// session ends, and read by the next session, whose ORF-gated families
    /// then keep their initial `EoR` behind the gated table. After a planned
    /// restart also set when a helper's ORF session registers before the
    /// window ends: it may hold routes from the previous process.
    peer_may_hold_stale: HashSet<PeerId>,
    /// The [`ORF_EOR_HOLD_CAP`] deadline of a session whose ORF-gated
    /// initial `EoR` waits for the peer's refresh: armed at registration for
    /// a peer that may hold our routes stale, otherwise when the first such
    /// marker is owed behind its ORF table. Per session.
    orf_eor_hold: graceful_restart::DeadlineMap<PeerId>,
    /// Sessions whose `orf_eor_hold` cap has passed. A later initial dump or
    /// family unlock holds an ORF-gated marker for the table only when that
    /// family's refresh is already queued; any other marker goes out as it
    /// would without ORF, once the selection, RTC or grace hold that may
    /// still hold it ends. Per session.
    orf_eor_cap_passed: HashSet<PeerId>,
    /// Opt-in End-of-RIB grace windows after a planned restart, keyed by
    /// configured peer. Empty on cold starts and once each deadline passes.
    eor_grace: HashMap<EorGraceTarget, eor_grace::EorGracePeer>,
    /// Each grace window's absolute deadline, with a cached minimum so the
    /// run loop's per-turn timer probe does not scan the peers.
    eor_grace_deadlines: graceful_restart::DeadlineMap<EorGraceTarget>,
    /// Controllers whose replay-complete signals release the grace windows
    /// early, and the ones that have signalled.
    eor_replay: eor_grace::ReplayWait,
    /// Neighbors whose return our End-of-RIB waits for after a planned
    /// restart; `None` once nobody is awaited.
    eor_sources: Option<eor_sources::EorSources>,
    /// Restart recovery inputs watched by the unicast FIB reconciler.
    fib_restart: Option<fib_restart::FibObserver>,
    /// Absolute end of the planned-restart window (`None` on cold starts and
    /// once expired). Bounds [`eor_hold::EorHold::RestartInputs`] so that
    /// neither continuous unicast churn nor a long settle time can delay
    /// End-of-RIB past the restart window.
    planned_restart_deadline: Option<tokio::time::Instant>,
    /// End of the validation grace after that window, for `FlowSpec` End-of-RIB
    /// only.
    flowspec_validation_grace: Option<tokio::time::Instant>,
    /// Process-start RFC 4724 route-selection gates. `None` on cold starts.
    selection_deferral: Option<selection_deferral::SelectionDeferral>,
    /// While staging, retain explicitly requested retries, including cross-family
    /// effects such as a BGP-LS change to a unicast receiver's ORR vantage.
    selection_release_staging: Option<HashSet<PeerId>>,
    unicast_release: selection_deferral::UnicastReleases,
    release_readiness_count: Option<usize>,
    /// Route identities touched while their family's Loc-RIB was frozen.
    /// Includes withdrawals so restored rows absent from Adj-RIB-In are
    /// still removed when the gate releases.
    deferred_selection_keys: selection_deferral::DeferredSelectionKeys,
    /// Peer requests and local forced resends waiting for family convergence.
    /// Replayed after the convergence `EoR` is queued.
    selection_deferred_refresh: HashMap<(Afi, Safi), BTreeSet<PeerId>>,
    /// Local BGP autonomous system number used for RFC 6811 §2 origin
    /// validation of routes with an absent or empty `AS_PATH` (locally
    /// injected routes and received routes revalidated in the RIB).
    local_as: Option<u32>,
    /// Current RPKI VRP table for origin validation. `None` = no RPKI data.
    vrp_table: Option<Arc<VrpTable>>,
    validation_walk: Option<Box<vrp_validation::ValidationWalk>>,
    next_hop_tracking: Option<Box<vrp_validation::Tracking>>,
    down_next_hops: Option<Arc<HashSet<std::net::IpAddr>>>,
    /// The admitted table change behind an older startup release.
    waiting_validation: Option<Box<RibUpdate>>,
    /// Current ASPA table for path verification. `None` = no ASPA data.
    aspa_table: Option<Arc<rustbgpd_rpki::AspaTable>>,
    route_events_tx: broadcast::Sender<Arc<RouteEvent>>,
    /// FIB install-candidate changes: `Some(prefix)` marks one dirty
    /// prefix, `None` asks for a full reconcile. A batch over the channel
    /// bound sends one `None`. The reconciler wakes for candidate changes
    /// that keep the Loc-RIB best and therefore publish no route event.
    fib_candidate_changes_tx: broadcast::Sender<Option<Prefix>>,
    /// Incremental selected-VPN best-path key feed for the `SRv6` importer.
    /// `None` until the first subscription and dropped once no receiver
    /// remains, so a daemon without VRFs allocates nothing and sends no key.
    vpn_best_changes_tx: Option<broadcast::Sender<rustbgpd_wire::VpnRouteKey>>,
    /// The denied unicast paths that each client without a group was told of.
    /// This keeps route-level policy-filtered events transition-based instead
    /// of re-emitting on every dirty or forced outbound resync. A client of a
    /// group has its number in `denials_told` instead. Prefix buckets
    /// keep incremental refreshes independent of unrelated rejected routes.
    policy_filtered_routes: HashMap<PeerId, BTreeMap<Prefix, PolicyFilteredBucket>>,
    denials_told: denials_told::DenialsTold,
    /// The attached session's export-policy totals handle, keyed by target
    /// peer. The handle belongs to the neighbor (`PeerUp` carries it), so the
    /// totals outlive this registration; only the RIB's reference ends with
    /// the session.
    export_policy_counters: HashMap<PeerId, crate::update::ExportPolicyCounters>,
    /// Bounded recent route-event history for after-the-fact operator
    /// timeline queries. Live streaming still uses `route_events_tx`.
    route_event_history: VecDeque<Arc<RouteEvent>>,
    /// Monotonic process-local id assigned before route events are recorded in
    /// history and broadcast to live subscribers.
    next_route_event_id: u64,
    /// True after the process-local route-event id reaches `u64::MAX`.
    /// Further events keep publishing with the saturated id instead of
    /// panicking the RIB manager. This is a defense-in-depth branch: hitting
    /// it would require exhausting the entire 64-bit event space in one
    /// daemon lifetime.
    route_event_id_exhausted: bool,
    /// EVPN best-path change broadcast. Separate from
    /// `route_events_tx` because `RouteEvent` is keyed by `Prefix`
    /// (unicast-only) and EVPN consumers (the daemon's local-MAC
    /// originator) need an `EvpnRouteKey`-shaped event with the full
    /// new best path attached. ADR-0055 §5 — Gate 7c.
    evpn_events_tx: broadcast::Sender<Arc<crate::event::EvpnRouteEvent>>,
    /// Bounded recent EVPN best-path event history for after-the-fact
    /// operator timeline queries. Live streaming still uses
    /// `evpn_events_tx`.
    evpn_route_event_history: VecDeque<Arc<crate::event::EvpnRouteEvent>>,
    /// Next monotonic sequence number assigned to an entry pushed into
    /// `evpn_route_event_history` (starts at 1; `back()` has `next - 1`).
    next_evpn_route_event_seq: u64,
    /// RFC 9069 Loc-RIB BMP tap. When set, every Loc-RIB best-path
    /// change on a streamed family (unicast + VPN) is synthesized into
    /// an UPDATE PDU and sent as a `LocRibRouteMonitoring` event; `None`
    /// (no collector monitors `loc_rib`) costs one `is_some()` check
    /// per recompute.
    bmp_tx: Option<mpsc::Sender<rustbgpd_bmp::BmpEvent>>,
    bmp_loc_rib_loss: Option<Arc<tokio::sync::Notify>>,
    /// Throttles the line about dropped Loc-RIB events: while the channel is
    /// full, every best-path change drops one.
    bmp_loc_rib_drop_log: rustbgpd_telemetry::LogThrottles,
    /// Post-policy Adj-RIB-In BMP tap. When set, live accepted-route
    /// changes on unicast and VPN families are synthesized and sent as
    /// `RibInPostRouteMonitoring` events; `None` costs one `is_some()` check
    /// at each writer seam.
    bmp_in_post_tx: Option<mpsc::Sender<rustbgpd_bmp::BmpEvent>>,
    bmp_in_post_loss: Option<Arc<tokio::sync::Notify>>,
    bmp_in_post_drop_log: rustbgpd_telemetry::LogThrottles,
    /// Negotiated framing for the post-policy BMP stream of each registered
    /// session. Changes of any other neighbor are not reported.
    bmp_in_post_peers: HashMap<PeerId, crate::update::PeerBmpRibInPostContext>,
    metrics: BgpMetrics,
    rx: mpsc::Receiver<RibUpdate>,
    /// Priority channel for read-only queries (gRPC).
    query_rx: mpsc::Receiver<RibUpdate>,
    /// An inspected general head retains its lane and its position until ordinary admission.
    parked_general: Option<Box<RibUpdate>>,
    /// At most one mailbox of legacy general reads waits for a coherent view.
    release_general_reads: VecDeque<RibUpdate>,
    /// Independent primary-read bound. Startup expiry and primary closure
    /// may each admit their already queued FIFO (see `release_primary_has_room`).
    release_primary_reads: VecDeque<RibUpdate>,
    /// Dedicated type-narrow lane used only by core readiness.
    readiness_rx: Option<mpsc::Receiver<RibReadinessQuery>>,
    /// Dedicated lane for summaries with frozen replacement projections.
    summary_rx: Option<mpsc::Receiver<RibSummaryQuery>>,
    /// Source and destination groups whose members read captured summaries.
    replacement_summary_groups: Option<HashSet<usize>>,
    /// Readiness and frozen values are shared across synchronous replacement
    /// helpers. Canonical RIB state remains actor-owned.
    replacement_readiness: Option<Arc<ReplacementReadinessContext>>,
    #[cfg(test)]
    replacement_readiness_test_hook: Option<Arc<dyn Fn(&'static str) + Send + Sync>>,
    /// A check the actor loop runs after every turn (tests only).
    #[cfg(test)]
    actor_turn_check: Option<fn(&RibManager)>,
    /// Re-select and distribute every retained unicast key at GR entry, as
    /// the reference for an entry that skips unchanged ones.
    #[cfg(test)]
    full_restart_entry: bool,
    /// Rows a source's table must exceed to be taken in pages, and rows per page.
    #[cfg(any(test, feature = "history-pages"))]
    retention_page_rows: usize,
    #[cfg(test)]
    marker_retry_test_hook: Option<Arc<dyn Fn(&'static str) + Send + Sync>>,
    #[cfg(test)]
    test_replay_slots_after_accept: Option<usize>,
    #[cfg(feature = "bench-internals")]
    group_capture_observer: Option<bench_support::GroupCaptureObserver>,
    #[cfg(feature = "history-pages")]
    history_page: Option<tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>>,
    /// Runs synchronously at the start of every applied primary update.
    #[cfg(test)]
    test_primary_update_hook: Option<PrimaryUpdateHook>,
    /// Runs inside an admission, after its check for a due replay.
    #[cfg(test)]
    test_admission_hook: Option<PrimaryUpdateHook>,
    /// Rate limit of the slow actor-turn WARN.
    slow_actor_turn_log: actor_turn::SlowActorTurnLog,
    #[cfg(test)]
    replacement_readiness_receipts: Vec<ReplacementReadinessReceipt>,
    /// Large route batches that are being processed in chunks.
    pending_route_batches: VecDeque<PendingRoutesReceived>,
    source_departure: Option<Box<source_departure::SourceDeparture>>,
    /// Departure units run in the current actor turn, for poll-shape tests.
    #[cfg(test)]
    departure_units_this_turn: usize,
    /// The ingest permit of the session message being dispatched, for the
    /// batch it queues to take. Empty between dispatches.
    dispatching_ingest_permits: smallvec::SmallVec<[crate::ingest_budget::IngestPermit; 1]>,
    /// An inbound EVPN chunk's private fanout parked at a receiver boundary.
    /// The route chunk queue finishes it before any other chunk, and it
    /// survives a purge of its source's batches: a parked withdrawal must
    /// still reach the remaining receivers.
    pending_evpn_fanout: Option<distribution::PendingEvpnFanout>,
    /// Retained receive-side `FlowSpec` feasibility; empty when disabled.
    flowspec_validation: Box<flowspec_validation::ValidationState>,
    /// One explicit shared policy transition advanced by the actor itself.
    /// While present, only the dedicated type-narrow readiness lane may
    /// interleave; general queries, primary mutations, and timers remain
    /// ordered behind the final commit or fail-closed fallback handoff.
    pending_clean_policy_transition: Option<distribution::PendingCleanPolicyTransition>,
    /// Active only inside the synchronous authoritative mutation kernel.
    authoritative_source_batch: Option<distribution::AuthoritativeSourceBatch>,
    /// Attribution of the first general or summary query after a committed
    /// transition; armed by the terminal commit poll, finished by the next
    /// dispatch on any delivery path, including a frozen replacement view.
    post_commit_query_trace: Option<PostCommitQueryTrace>,
    /// In-progress unfenced staging of a prospective clean-transition
    /// destination group (`RibUpdate::PrepareExportPolicyDestination`).
    /// Advanced one budgeted slice at a time only when no ordinary
    /// mutation traffic is queued — churn keeps flowing, and keeps the
    /// staged table current, while this walk covers the snapshot.
    pending_destination_prestage: Option<distribution::DestinationPrestage>,
    /// The exact group id a COMPLETED prestage staged, recorded so every
    /// discard removes the group that was actually built (never a
    /// re-derivation from current attributes, which can drift) and so a
    /// committing cohort that resolves a different destination discards
    /// the unadopted group instead of leaking it.
    prepared_destination: Option<usize>,
    /// Identifies a completed preparation still available to an all-deferred clean batch.
    prepared_clean_batch: Option<std::num::NonZeroU64>,
    /// Inventory walked unfenced against a staged or already occupied destination.
    /// Fenced `BuildInventory` validates both live write logs before using it.
    prestaged_inventory: Option<update_groups::PrestagedTransitionInventory>,
    /// Withdrawn NLRI identities accumulated across the current distribution
    /// window. Retired only after distribution so the exact overlay can
    /// suppress any rejected-only wire withdrawal first.
    pending_exact_export_withdrawals: HashSet<ExactExportKey>,
    /// Best-path changes accumulated across the chunks of the current
    /// distribution window and distributed in a single `distribute_changes`
    /// call when the window settles. Deferring only the *distribution*
    /// coalesces a multi-chunk initial-load flood, and a run of small
    /// already-queued `RoutesReceived` messages, into one outbound batch per
    /// peer instead of one per chunk or message (RFC 4271 Appendix F.1).
    /// `recompute_best` still runs per chunk, so Loc-RIB, route events,
    /// counters and partial-progress Loc-RIB queries stay live mid-window.
    ///
    /// Window boundary, precisely: a window is one route batch plus any
    /// further unicast-only `RoutesReceived` messages that were ALREADY
    /// queued on the primary channel when the previous batch drained
    /// (`extend_distribution_window`); nothing waits for input. The window
    /// settles (flush, then exact-export retirement) when no such message is
    /// queued, when the next queued update is anything else (`PeerUp` /
    /// `PeerDown`, `EoR`, refresh, config, a primary-lane query), or when
    /// the window reaches its message, input-route, affected-prefix or
    /// elapsed bound (`DistributionWindowLimits`). Mid-window resync and
    /// marker work settle it before reading advertised state. The run loop admits
    /// other primary updates only while no route batch is queued, and a
    /// window always holds a queued batch until it settles, so the
    /// accumulator is empty whenever no route batch is queued and before
    /// any other mutation observes Adj-RIB-Out. Priority read-only
    /// *queries* DO still interleave between chunks (`drain_queries`): a
    /// `QueryAdvertised*` reading Adj-RIB-Out mid-window correctly sees
    /// pre-flush advertised state — those routes have not been advertised
    /// yet — even though Loc-RIB has advanced. That is an accurate,
    /// eventually-consistent intermediate view, not stale data:
    /// Adj-RIB-Out is "what we have sent", and we have not sent the
    /// deferred window yet. `FlowSpec` validation slices, which read the
    /// dependency invalidations that the flush publishes, wait for the
    /// window to settle; the window bounds cap that delay.
    pending_distribute_changed: HashSet<Prefix>,
    pending_distribute_affected: HashSet<Prefix>,
    /// Progress of the current distribution window against its bounds.
    distribution_window: distribution::DistributionWindow,
    distribution_window_limits: distribution::DistributionWindowLimits,
    /// Primary updates received from the channel and not yet admitted, in
    /// FIFO order. A consumer that peeks the head, to decide whether to
    /// extend a distribution window or coalesce it, leaves it here, so a
    /// message that is not consumed keeps its FIFO position.
    parked: parked_primaries::ParkedPrimaries,
    /// BGP-LS UPDATEs dispatched since one changed an ORR topology input
    /// without the cache being rebuilt for it, or one for a selection hold
    /// that began on BGP-LS; zero when the cache is current. Nonzero only
    /// while the next queued primary update is another BGP-LS UPDATE
    /// ([`Self::settle_orr_rebuild`]).
    orr_rebuild_owed_updates: u32,
    /// ADR-0137 admission cutoffs, one per run-loop timer: while a timer is
    /// due, the primary updates still admitted before it fires, which is
    /// the backlog when it was first seen due. Every admission counts,
    /// including one a distribution window coalesces, and a window does not
    /// extend past an exhausted cutoff. Sustained ingress therefore cannot
    /// postpone any of these deadlines indefinitely.
    expiry_cutoffs: ExpiryCutoffs,
    /// A drained cutoff owns every peer due at its original bound. Admit one
    /// owner per poll, resuming here after any detached departure finishes.
    stale_expiry: Option<graceful_restart::StaleExpiry>,
    /// Primary messages still ahead of a prepared first group's commit.
    /// An exhausted frontier keeps later admissions queued until publication.
    first_group_commit_remaining: Option<usize>,
    /// Inert policy requests behind the current preparation, in admission
    /// order. Bounded by the primary channel capacity.
    first_group_deferred_intents: VecDeque<RibUpdate>,
    /// The oldest observed head behind the bounded intent queue, across both lanes.
    first_group_held_head: first_group_order::HeldHead,
    /// Process-local mutation versions bound into opaque route-page tokens.
    /// A successful continuation must match the requested scope's current
    /// version; no server-side snapshots are retained.
    route_page_table_version: Option<RoutePageVersion>,
    route_page_advertised_version: Option<RoutePageVersion>,
    /// The table version published with the last unicast selection-release
    /// start or finish, IPv4 then IPv6. Either edge changes a received
    /// page's `releasing` flags without touching its rows.
    unicast_release_edges: [Option<RoutePageVersion>; 2],
    /// `FlowSpec`'s own pair: rule churn must not abort unicast or other
    /// family walks, nor unicast churn a `FlowSpec` walk. Peer, policy and
    /// group events advance both pairs.
    flowspec_page_table_version: Option<RoutePageVersion>,
    flowspec_page_advertised_version: Option<RoutePageVersion>,
    /// Test-only ingest stall (ADR-0078 fault injection). When set via
    /// [`TEST_INGEST_STALL_ENV`], the run loop sleeps this long before
    /// handling each `RoutesReceived` batch popped from the primary
    /// channel, so the channel's remaining capacity stays occupied by
    /// the session tasks' sends and the inbound backpressure path
    /// (block-never-drop, writer-owned keepalives, pending-input hold
    /// re-arm) becomes deterministically observable. `None` in
    /// production — the only cost when unset is an `is_some()` check.
    test_ingest_stall: Option<std::time::Duration>,
    /// Daemon-wide ADR-0141 lease table, shared with every injection
    /// service and the expiry task.
    injection_leases: Arc<crate::injection_lease::InjectionLeases>,
    /// ADR-0141 ownership index for `LOCAL_PEER` keys: the tag of each owned
    /// key and each owner's keys. Changed only in the RIB turn that changes
    /// the local Adj-RIB-In, and swept here on expiry, never under the
    /// shared lease-table lock.
    injected_owners:
        HashMap<crate::injection_lease::InjectedKey, crate::injection_lease::InjectionTag>,
    owner_keys: HashMap<Arc<str>, HashSet<crate::injection_lease::InjectedKey>>,
    /// Owner label values already used on the lease-expiry counter; at most
    /// [`crate::injection_lease::MAX_LIVE_OWNERS`], then `_other`.
    lease_metric_owners: HashSet<Arc<str>>,
    /// Ownership of local EVPN routes in `ribs[LOCAL_PEER]`. A local route
    /// without an entry is `Native` with nothing displaced, so ordinary
    /// local MACs cost nothing here.
    local_evpn_owners: HashMap<rustbgpd_wire::EvpnRouteKey, LocalEvpnOwner>,
    /// Test-only fail-stop probe. Captured once at construction so a live
    /// process cannot change supervision behavior by mutating its environment.
    test_panic_on_peer_up: Option<()>,
    /// Update-group fingerprint registry (slice 1): membership (group
    /// id or ungrouped reason) per registered peer. Since slice 2 the
    /// distribution path reads it: grouped peers share the staged
    /// tables in `group_ribs`; ungrouped peers keep the per-peer path.
    update_groups: update_groups::UpdateGroupRegistry,
    /// Live staged outbound tables, including memberless preparations.
    /// Ordered by group ID so a release can resume without walking retired IDs.
    group_ribs: BTreeMap<usize, update_groups::GroupRibOut>,
    /// A regrouped member's previously-advertised view (old group table
    /// minus own-sourced, or the per-peer Adj-RIB-Out) — unicast plus
    /// group-owned VPN — held until its one-shot resync diff succeeds.
    /// Transient — regroups are config-time events.
    pending_regroup_baseline: HashMap<PeerId, update_groups::RegroupBaseline>,
    /// Candidate withdrawal keys carried across a dirty regroup; admission
    /// intersects these with the member's actual admitted-key proof. Cleared
    /// on resync success.
    pending_extra_withdraws: HashMap<PeerId, update_groups::ExtraWithdraws>,
    /// Exempt (RTBH, host or injected `FlowSpec`) keys withdrawn or replaced
    /// while End-of-RIB may be held (a selection gate, replay grace or an
    /// awaited source), per receiver. A session that ends before the change
    /// reaches the peer leaves that row stale at a GR helper. Its Adj-RIB-Out
    /// no longer names it. Bounded per receiver by
    /// [`HELPER_STALE_EXEMPT_LIMIT`]; retired once nothing can hold that
    /// End-of-RIB.
    hold_exempt_withdrawn: BTreeMap<PeerId, BTreeSet<ExemptKey>>,
    /// Hold sources (a selection family, a grace window) that went away
    /// since the last retirement pass; nonzero means a carry or ledger may
    /// have become retirable. The wait for route sources starts its own pass.
    helper_stale_hold_ends: u32,
    release_helper_retirement: Option<peer_lifecycle::ReleaseHelperRetirement>,
    /// Records whose owner left before their page: the retirement lane frees
    /// what the turn's allowance did not cover.
    helper_retired: Vec<BTreeSet<ExemptKey>>,
    /// One allowance across nested distribution, resync and release passes.
    /// Outside the actor loop a standalone driver call gets one page.
    helper_rows_left: Option<usize>,
    /// Last helper to spend the page. Resume at its successor so that a
    /// busy client cannot monopolize the retry lane.
    helper_retry_after: Option<PeerId>,
    /// Exempt keys an ended session of a GR-capable peer may still
    /// hold as stale (RFC 4724 §4.2). The peer drops stale routes only at
    /// our End-of-RIB, which selection, grace or an awaited source can hold, so
    /// the next session withdraws the ones it does not advertise while it
    /// is held. Bounded by the exempt rows; retired per family once that
    /// End-of-RIB is sent or can no longer be held.
    helper_stale_exempt: BTreeMap<PeerId, HelperStaleExempt>,
    /// Actual admitted unicast/VPN keys while a member's shared desired view
    /// can advance without delivery. Exact capacity charge is capped at
    /// 64 MiB per peer and 512 MiB per daemon (provisional qualification
    /// sizing); refusal preserves existing conservative withdrawal duties.
    /// Released after recovery; healthy members retain no key proof.
    pending_group_admitted: update_groups::admitted_recovery::AdmittedRecovery,
    /// Charged EVPN history only for explicitly group-owned EVPN. Negotiated
    /// families and unicast group membership do not establish that ownership.
    evpn_recovery: update_groups::recovery_provenance::EvpnRecoveryProvenance,
    evpn_recovery_reset: Option<crate::update::EvpnRecoveryResetFn>,
    /// Unique across group recreation and paired EVPN route/input writes.
    evpn_table_stamp: u64,
    /// Last peer offered by the current pass over the marker retry ring.
    /// `None` between passes.
    evpn_marker_cursor: Option<PeerId>,
    /// Set only for the distribution pass of one paced export-policy command:
    /// keyed by the command's applied members, each one's own time in that
    /// pass once measured, read back by the command.
    paced_member_costs: Option<HashMap<PeerId, Option<std::time::Duration>>>,
    /// Tests fix the paced budget clock so members per command do not depend
    /// on host load.
    #[cfg(test)]
    paced_elapsed_for_test: Option<std::time::Duration>,
    /// Deterministic cost of each completed recompute when measuring work per paced command.
    #[cfg(test)]
    paced_recompute_for_test: Option<std::time::Duration>,
    /// Closed-cohort wire-oracle preparation only. Never configured by the daemon.
    #[cfg(feature = "bench-internals")]
    bench_evpn_group_ownership: bool,
    #[cfg(feature = "bench-internals")]
    departure_probe: Option<Arc<SourceDepartureProbe>>,
    /// Differential-oracle test hook: disqualify every peer from
    /// grouping so identical scenarios can be driven through the
    /// per-peer path (the correctness oracle) and compared against a
    /// grouped run.
    #[cfg(test)]
    test_force_ungrouped: bool,
    /// Differential-oracle and benchmark hook: which full pass an unbounded
    /// dataset re-evaluation takes, so the group-level pass can be compared
    /// against the per-member resync.
    #[cfg(any(test, feature = "bench-internals"))]
    full_pass_path: FullPassPath,
    /// Full group-table control-tag scans run by deferred-registration
    /// cohort admission (LAN-1826): the per-turn work bound.
    #[cfg(test)]
    join_cohort_tag_scans: usize,
    /// Refused-proof implicit-replacement salvage: announcements examined
    /// plus admitted local sources indexed. Linear in the batch, never a
    /// per-announcement rescan of a prefix's Add-Path siblings.
    #[cfg(test)]
    refused_replacement_salvage_visits: usize,
    /// Full-table dataset re-evaluation scans by group: an empty target set
    /// must run none.
    #[cfg(test)]
    dataset_full_table_scans: usize,
    /// Grouped VPN member emissions and clean→dirty deferral warnings:
    /// an already-dirty member must cost neither on later passes.
    #[cfg(test)]
    vpn_group_member_emits: usize,
    #[cfg(test)]
    vpn_member_deferral_warnings: usize,
    /// Per-peer family "outbound channel full" warnings, and dirty peers
    /// whose resync committed ("outbound routes resynced").
    #[cfg(test)]
    per_peer_deferral_warnings: usize,
    #[cfg(test)]
    dirty_resync_commits: usize,
    #[cfg(test)]
    test_force_exact_export_slow_path: bool,
    #[cfg(test)]
    test_exact_export_fast_path_hits: u64,
    #[cfg(test)]
    test_exact_export_full_prune_calls: u64,
    /// Adj-RIB-In tables and rows read while deciding whether rejected
    /// identities are still live.
    #[cfg(test)]
    test_exact_export_liveness_reads: u64,
    /// Received family rows visited while checking unindexed rejections.
    #[cfg(test)]
    test_exact_export_liveness_row_visits: std::sync::atomic::AtomicU64,
    /// Test/benchmark-only evidence for the explicit clean policy transition.
    #[cfg(any(test, feature = "bench-internals"))]
    policy_transition_stats: PolicyTransitionStats,
    #[cfg(test)]
    authoritative_transition_receipts: Vec<AuthoritativeTransitionReceipt>,
    /// Test/benchmark-only evidence from the authoritative outbound commit.
    #[cfg(any(test, feature = "bench-internals"))]
    adj_rib_out_commit_stats: AdjRibOutCommitStats,
}

/// Bound on `live_sessions` entries per peer address. The RFC 4271 §6.8
/// collision window realistically holds two concurrent sessions (one per
/// connection direction); the bound only guards against a pathological
/// emitter. When exceeded, the OLDEST (most-superseded) record is dropped
/// — its eventual `PeerDown` is then discarded as stale.
const MAX_LIVE_SESSIONS_PER_PEER: usize = 2;

/// Cadence of the `bgp_rib_outbound_registration_pending_*` sample while a
/// registration wait may exist.
const REGISTRATION_WAIT_SAMPLE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// A transition exceeding the former cohort wait budget is still allowed to
/// complete, but deserves an operator-visible warning and metric investigation.
const SLOW_POLICY_TRANSITION: std::time::Duration = std::time::Duration::from_secs(5);

/// Readiness stays live during bounded transition progress, but fails closed
/// once ownership is far beyond any legitimate transition receipt.
pub(in crate::manager) const MAX_HEALTHY_POLICY_TRANSITION_AGE: std::time::Duration =
    std::time::Duration::from_secs(30);

/// Limit the observation window after a committed transition. Queries
/// arriving after it do not emit a record; the interval alone cannot
/// establish whether a query was delayed by the commit.
const POST_COMMIT_QUERY_TRACE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);

/// Run-loop timers whose expiry waits only for the work queued when they
/// first fell due (ADR-0137 admission cutoff).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpiryTimer {
    RtcEor,
    Conditional,
    GrStale,
    LlgrStale,
    RefreshWindow,
    SelectionDeferral,
}

impl ExpiryTimer {
    const COUNT: usize = 6;
}

/// One admission cutoff per [`ExpiryTimer`]: `None` while the timer is not
/// due, else the loop-top time `T` it was captured at and the primary
/// updates still admitted before it fires. The backlog is everything queued
/// before `T`, so once it drains every deadline at or before `T` fires
/// together, and an admission is charged to every captured cutoff, so
/// several timers due at once each fire within the backlog present when
/// they fell due. A deadline after `T` captures its own backlog when it
/// becomes the timer's earliest; one at or before `T` (after an earlier
/// deadline's owner went away mid-drain) keeps the remaining count.
#[derive(Debug, Default)]
struct ExpiryCutoffs([Option<(tokio::time::Instant, usize)>; ExpiryTimer::COUNT]);

/// Wall-clock bound on one run of primary updates the run loop applies
/// back to back without yielding.
///
/// The run ends when the budget is spent (the loop yields) or when the actor
/// has suspended since the previous update, whichever `select!` branch or
/// await suspended it. Idle time between runs is therefore never charged: a
/// lone update after an idle gap does not yield ahead of the loop's own
/// due-timer check. A backlog sampled empty does not end the run, because a
/// producer on another worker can refill it before the receive is polled;
/// only a real `Pending` of the actor future counts.
#[derive(Debug, Default)]
struct PrimaryRunBudget {
    started: Option<std::time::Instant>,
}

impl PrimaryRunBudget {
    /// The start of the current run. A suspension recorded in `suspended`
    /// since the previous update ends the previous run; the flag is consumed.
    fn start(&mut self, now: std::time::Instant, suspended: &AtomicBool) -> std::time::Instant {
        if suspended.swap(false, Ordering::Relaxed) {
            self.started = None;
        }
        *self.started.get_or_insert(now)
    }

    /// Whether primary units have already run in this poll without a
    /// suspension since. Consumes the open run so the caller can yield once
    /// before entering a paced page.
    fn take_active(&mut self, suspended: &AtomicBool) -> bool {
        if suspended.swap(false, Ordering::Relaxed) {
            self.started = None;
        }
        self.started.take().is_some()
    }

    /// Only owed intake borrows a batch of dispatches. Hand off before
    /// another owner spends its own page budget in that same poll.
    fn take_owed_run(&mut self, manager: &RibManager) -> bool {
        matches!(manager.owed_resume, OwedResume::Ingest(_))
            && self.take_active(&manager.actor_suspended)
    }

    /// Clear the open primary run after a branch that already suspended.
    fn clear(&mut self) {
        self.started = None;
    }

    /// Account one applied update; `true` means yield before the next one.
    fn should_yield(
        &mut self,
        started: std::time::Instant,
        now: std::time::Instant,
        budget: std::time::Duration,
    ) -> bool {
        if now.duration_since(started) >= budget {
            self.started = None;
            return true;
        }
        false
    }
}

impl ExpiryCutoffs {
    /// Capture `backlog` at loop-top `now` the first time `timer`'s earliest
    /// deadline `due` is seen due, and again when its earliest deadline is
    /// later than the capture; forget it once the timer is no longer due.
    fn observe(
        &mut self,
        timer: ExpiryTimer,
        due: Option<tokio::time::Instant>,
        now: tokio::time::Instant,
        backlog: usize,
    ) {
        let cutoff = &mut self.0[timer as usize];
        match due {
            None => *cutoff = None,
            Some(deadline) if cutoff.is_none_or(|(captured_at, _)| deadline > captured_at) => {
                *cutoff = Some((now, backlog));
            }
            Some(_) => {}
        }
    }

    /// The time `timer`'s cutoff was captured at: every deadline at or
    /// before it fires once the cutoff drains.
    fn captured_at(&self, timer: ExpiryTimer) -> Option<tokio::time::Instant> {
        self.0[timer as usize].map(|(captured_at, _)| captured_at)
    }

    fn remaining(&self, timer: ExpiryTimer) -> usize {
        self.0[timer as usize].map_or(0, |(_, remaining)| remaining)
    }

    /// Whether any timer has captured the backlog it counts down.
    fn armed(&self) -> bool {
        self.0.iter().any(Option::is_some)
    }

    fn clear(&mut self, timer: ExpiryTimer) {
        self.0[timer as usize] = None;
    }

    /// Charge one primary admission to every due timer.
    fn charge(&mut self) {
        for (_, remaining) in self.0.iter_mut().flatten() {
            *remaining = remaining.saturating_sub(1);
        }
    }

    fn any_exhausted(&self) -> bool {
        self.0
            .iter()
            .flatten()
            .any(|&(_, remaining)| remaining == 0)
    }

    /// Whether due `timer` must wait for another due timer whose cutoff is
    /// already exhausted. Its branch is skipped until that timer has fired:
    /// admitting more here would run post-deadline work ahead of the
    /// exhausted timer and stretch its bound.
    fn yields(&self, timer: ExpiryTimer) -> bool {
        self.remaining(timer) > 0 && self.any_exhausted()
    }
}

/// Upper bound on holding a peer's VPN/EVPN End-of-RIB while waiting for its
/// RT-Constrain End-of-RIB. RFC 4684 §6: a speaker that delays VPN
/// advertisement until that marker "MUST limit that delay to an upper bound.
/// By default, a 60 second value should be used."
const RTC_EOR_HOLD_CAP: std::time::Duration = std::time::Duration::from_secs(60);

/// Upper bound on holding an ORF-gated family's initial End-of-RIB behind
/// the table the peer's first ROUTE-REFRESH unlocks (RFC 5291 §6), toward a
/// peer that may hold our routes stale. The same filter-wait default as
/// [`RTC_EOR_HOLD_CAP`]: a peer that never refreshes then deletes its stale
/// routes, as it would at an immediate End-of-RIB.
const ORF_EOR_HOLD_CAP: std::time::Duration = RTC_EOR_HOLD_CAP;
/// Upper bound after the restart window for `FlowSpec` validation to finish.
const FLOWSPEC_EOR_VALIDATION_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Only an interrupted owed drain may use idle time before the next
/// credit poll. Other work on the same timer keeps its retry cadence.
#[derive(Default)]
struct ResyncTick {
    backlog: bool,
    owed_cut: bool,
}

enum OwedResume {
    Wait,
    Ready,
    Ingest(std::time::Instant),
}

/// Read-ahead can use a poll without spending the queued input's turn.
enum PrimaryUnit {
    Applied,
    ReadAhead,
}

/// What an intake seam's look at the overtake lane did.
enum Overtake {
    /// A parked UPDATE passes the head.
    Admit(Box<RibUpdate>),
    /// Nothing passes, but the read-ahead hashed rows or probed tables: the
    /// seam yields before any other work.
    Read,
    /// Nothing passes and nothing was spent: strict FIFO.
    Keep,
}

/// Actor work units accounted between a transition's terminal commit poll and
/// the first general or summary query dispatched afterwards.
#[derive(Clone, Copy)]
enum PostCommitWork {
    RouteChunk,
    PrimaryUpdate,
    ResyncTick,
}

/// What the actor ran between a committed clean policy transition's terminal
/// poll and the first general or summary query it dispatches afterwards. One
/// `post-commit first general query timing` record per committed transition
/// that a general or summary query follows within [`POST_COMMIT_QUERY_TRACE_WINDOW`].
/// The historical event name is retained; `query_lane` identifies the receiver.
/// `first_query_wait_us` is wall-clock from the end of the terminal poll,
/// `busy_us` the elapsed wall time in completed units of the three instrumented
/// work classes, and `unattributed_us` the remainder, including uninstrumented
/// actor work, idle time, and scheduling delays outside those classes. A
/// synchronous owner still running at a frozen-summary or retirement dispatch
/// has not completed its work unit, so its elapsed time remains unattributed.
/// Dispatch is measured before the query handler runs, not at reply
/// completion. The two queued-query fields report lane depths at commit;
/// neither identifies whether the dispatched request itself was queued then.
struct PostCommitQueryTrace {
    since: std::time::Instant,
    member_count: usize,
    terminal_poll: std::time::Duration,
    queued_general_queries: usize,
    queued_summary_queries: usize,
    ingest_backlog: usize,
    busy: std::time::Duration,
    route_chunks: u32,
    primary_updates: u32,
    resync_ticks: u32,
}

impl PostCommitQueryTrace {
    fn record(&mut self, unit: PostCommitWork, elapsed: std::time::Duration) {
        self.busy += elapsed;
        let counter = match unit {
            PostCommitWork::RouteChunk => &mut self.route_chunks,
            PostCommitWork::PrimaryUpdate => &mut self.primary_updates,
            PostCommitWork::ResyncTick => &mut self.resync_ticks,
        };
        *counter = counter.saturating_add(1);
    }

    fn emit(self, query_lane: &'static str) {
        let wait = self.since.elapsed();
        if wait > POST_COMMIT_QUERY_TRACE_WINDOW {
            return;
        }
        let micros =
            |duration: std::time::Duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        info!(
            member_count = self.member_count,
            terminal_poll_us = micros(self.terminal_poll),
            queued_general_queries = self.queued_general_queries,
            queued_summary_queries = self.queued_summary_queries,
            query_lane,
            ingest_backlog_at_commit = self.ingest_backlog,
            first_query_wait_us = micros(wait),
            busy_us = micros(self.busy),
            unattributed_us = micros(wait.saturating_sub(self.busy)),
            route_chunks = self.route_chunks,
            primary_updates = self.primary_updates,
            resync_ticks = self.resync_ticks,
            "post-commit first general query timing"
        );
    }
}

/// A channel wake marks work pending without sharing canonical RIB state.
/// Keep this separate from the context: receiver-held wakers must not retain
/// the context that owns those receivers.
struct ReadinessWake {
    pending: AtomicBool,
}

impl Wake for ReadinessWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.pending.store(true, Ordering::Release);
    }
}

struct ReplacementReadinessContext {
    live_waiting: AtomicBool,
    wake: Arc<ReadinessWake>,
    state: Mutex<ReplacementReadiness>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadinessOwnerKind {
    /// Frozen-count work such as an initial export or route refresh.
    Replacement,
    /// An export-policy command using the same frozen-count checkpoints.
    PolicyTransition,
    /// Work that changes the Loc-RIB count: a selection-deferral release,
    /// graceful-restart sweeps, `FlowSpec` validation or a local injection.
    SelectionRelease,
    PeerTeardown,
    /// Table-sized work inside ordinary ingest. It answers under the actor
    /// loop's seam and leaves no scope receipt or capacity record. Like
    /// every owner it answers stalled once its own age, counted from the
    /// start of a pending policy transition if there is one, passes the
    /// healthy bound; the loop applies that bound to the transition only.
    /// An age inherited from a transition reports the transition's stall.
    Ingest,
}

/// Register the checkpoint wake when empty, without charging the synchronous
/// owner's Tokio task budget. The caller retains the existing per-lane cap.
fn poll_readiness_query<T>(rx: &mut mpsc::Receiver<T>, cx: &mut Context<'_>) -> Poll<Option<T>> {
    std::pin::pin!(tokio::task::unconstrained(rx.recv())).poll(cx)
}

struct ReplacementReadiness {
    summaries: Option<replacement_summaries::ReplacementSummaries>,
    #[cfg(feature = "bench-internals")]
    capacities: HashMap<&'static str, (usize, usize, usize)>,
    #[cfg(test)]
    observer: Option<Arc<dyn Fn(&'static str) + Send + Sync>>,
    rx: Option<mpsc::Receiver<RibReadinessQuery>>,
    metrics: BgpMetrics,
    count: usize,
    /// Selection release and source teardown publish completed prefix changes;
    /// replacement ownership always keeps its original frozen count.
    kind: ReadinessOwnerKind,
    /// An ingest or teardown owner begun under a pending policy transition
    /// counts that transition's age, so its stall belongs to the transition.
    transition_age: bool,
    started: tokio::time::Instant,
    /// Tokio's clock, so a test can hold the service budget still with a
    /// paused clock; outside a paused runtime it reads the system clock.
    last_service: tokio::time::Instant,
    budget: std::time::Duration,
    #[cfg(any(test, feature = "bench-internals"))]
    last_opportunity: tokio::time::Instant,
    #[cfg(any(test, feature = "bench-internals"))]
    max_gap: std::time::Duration,
    #[cfg(any(test, feature = "bench-internals"))]
    serviced: usize,
    #[cfg(feature = "bench-internals")]
    retirement: bench_support::RetirementReadiness,
}

#[cfg(test)]
#[derive(Debug)]
struct ReplacementReadinessReceipt {
    kind: ReadinessOwnerKind,
    count: usize,
    elapsed: std::time::Duration,
    max_gap: std::time::Duration,
    serviced: usize,
}

#[expect(
    clippy::ref_option,
    reason = "callbacks borrow the actor's optional shared fence handle without creating another owner"
)]
fn replacement_readiness_checkpoint_at(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    stage: &'static str,
    force: bool,
) {
    checkpoint_with_summary_reader(readiness, Some(stage), force, None);
}

#[expect(
    clippy::ref_option,
    reason = "checkpoint callers borrow the optional owner"
)]
fn checkpoint_with_summary_reader(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    stage: Option<&'static str>,
    force: bool,
    live: Option<&RibManager>,
) {
    #[cfg(test)]
    if let (Some(context), Some(stage)) = (readiness, stage) {
        let observer = context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observer
            .clone();
        if let Some(observer) = observer {
            observer(stage);
        }
    }
    #[cfg(feature = "bench-internals")]
    replacement_readiness_checkpoint_tagged(readiness, force, stage, false, live);
    #[cfg(not(feature = "bench-internals"))]
    {
        slice_timing::checkpoint(stage);
        replacement_readiness_checkpoint_untimed(readiness, force, live);
    }
}

/// The readiness checkpoint of one row checked against a deferred family's
/// gate. Test builds name its stage so a work contract can count the rows;
/// every other build takes the plain checkpoint.
#[inline]
fn gate_row_checkpoint(manager: &RibManager) {
    #[cfg(test)]
    manager.replacement_checkpoint_at(distribution::GATE_ROW_SCAN, false);
    #[cfg(not(test))]
    manager.replacement_checkpoint(false);
}

/// The readiness checkpoint of one item of a table-sized unit whose loop has
/// no stage name. Test builds name it, so a work contract can count the items
/// and the queries answered at them; every other build takes the plain
/// checkpoint, which leaves the slice stage labels as they are.
#[expect(
    clippy::ref_option,
    reason = "callbacks borrow the actor's optional shared fence handle without creating another owner"
)]
#[inline]
fn counted_checkpoint(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    stage: &'static str,
    force: bool,
) {
    #[cfg(test)]
    replacement_readiness_checkpoint_at(readiness, stage, force);
    #[cfg(not(test))]
    {
        let _ = stage;
        replacement_readiness_checkpoint(readiness, force);
    }
}

/// [`counted_checkpoint`] stage: one Loc-RIB row collected for a new update
/// group's table build.
#[cfg(test)]
const GROUP_TABLE_BUILD_ROW: &str = "group_table_build_row";
/// One Loc-RIB row collected for a new update group's table build.
#[inline]
fn group_build_row_checkpoint(manager: &RibManager) {
    #[cfg(test)]
    manager.replacement_checkpoint_at(GROUP_TABLE_BUILD_ROW, false);
    #[cfg(not(test))]
    manager.replacement_checkpoint(false);
}

/// [`counted_checkpoint`] stage: one stride of a departing member's EVPN
/// recovery ledger release.
const EVPN_RECOVERY_RETIRE: &str = "evpn_recovery_retire";

/// [`counted_checkpoint`] stage: one prefix a conditional-advertisement
/// condition rescan visits, in a range walk or in the per-prefix observation.
const CONDITION_SCAN_ROW: &str = "condition_scan_row";

/// [`counted_checkpoint`] stage: one RFC 9234 egress-denied entry of a
/// departing session, released at teardown.
const OTC_BLOCKED_RELEASE: &str = "otc_blocked_release";

/// Classify only the current helper callback, never a remembered stage or ordinal.
#[expect(clippy::ref_option, reason = "cleanup borrows its existing owner")]
fn replacement_readiness_cleanup_checkpoint(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    stage: &'static str,
    progress: crate::adj_rib_out::RetirementProgress,
) {
    #[cfg(all(test, feature = "bench-internals"))]
    if let Some(context) = readiness {
        let observer = context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observer
            .clone();
        if let Some(observer) = observer {
            observer(stage);
        }
    }
    #[cfg(feature = "bench-internals")]
    replacement_readiness_checkpoint_tagged(
        readiness,
        false,
        Some(stage),
        progress == crate::adj_rib_out::RetirementProgress::Progress,
        None,
    );
    #[cfg(not(feature = "bench-internals"))]
    {
        let _ = progress;
        replacement_readiness_checkpoint_at(readiness, stage, false);
    }
}

/// Call only on the actor while its synchronous readiness owner is held.
/// The shared handle exposes readiness and frozen values; canonical RIB
/// state remains exclusively owned by the actor.
#[cfg(not(feature = "bench-internals"))]
#[expect(
    clippy::ref_option,
    reason = "callbacks borrow the actor's optional shared fence handle without creating another owner"
)]
fn replacement_readiness_checkpoint(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    force: bool,
) {
    slice_timing::checkpoint(None);
    replacement_readiness_checkpoint_untimed(readiness, force, None);
}

// The idle checkpoint runs once per row and must stay a test-and-branch:
// keep this wrapper inline and the service body out of line, so a `None`
// readiness pays no call or stack frame.
#[cfg(not(feature = "bench-internals"))]
#[expect(
    clippy::ref_option,
    reason = "callbacks borrow the actor's optional shared fence handle without creating another owner"
)]
#[expect(
    clippy::inline_always,
    reason = "the per-row idle checkpoint must not pay a call and stack frame"
)]
#[inline(always)]
fn replacement_readiness_checkpoint_untimed(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    force: bool,
    live: Option<&RibManager>,
) {
    let Some(context) = readiness else {
        return;
    };
    #[cfg(test)]
    {
        let mut readiness = context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if force || readiness.last_service.elapsed() >= readiness.budget {
            let now = tokio::time::Instant::now();
            readiness.max_gap = readiness
                .max_gap
                .max(now.duration_since(readiness.last_opportunity));
            readiness.last_opportunity = now;
        }
    }
    service_replacement_readiness_with_origin(context, force, live);
}

#[cfg(feature = "bench-internals")]
#[expect(
    clippy::ref_option,
    reason = "callbacks borrow the actor's optional shared fence handle without creating another owner"
)]
fn replacement_readiness_checkpoint(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    force: bool,
) {
    replacement_readiness_checkpoint_tagged(readiness, force, None, false, None);
}

// Same shape as the untimed checkpoint: inline wrapper, out-of-line service.
#[cfg(feature = "bench-internals")]
#[expect(
    clippy::ref_option,
    reason = "callbacks borrow the actor's optional shared fence handle without creating another owner"
)]
#[expect(
    clippy::inline_always,
    reason = "the per-row idle checkpoint must not pay a call and stack frame"
)]
#[inline(always)]
fn replacement_readiness_checkpoint_tagged(
    readiness: &Option<Arc<ReplacementReadinessContext>>,
    force: bool,
    stage: Option<&'static str>,
    progress: bool,
    live: Option<&RibManager>,
) {
    slice_timing::checkpoint(stage);
    let Some(context) = readiness else {
        return;
    };
    // Instrumented builds measure eligible opportunities, including idle
    // checkpoints, at forced checkpoints and during a retirement capture.
    // Once armed, production idle dispatch needs no mutex or clock. A capped
    // drain retains its hint until it can rearm below.
    if force || bench_support::measure_checkpoint() {
        let mut readiness = context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = tokio::time::Instant::now();
        readiness
            .retirement
            .checkpoint(now, stage, force || !progress);
        if force || now.duration_since(readiness.last_service) >= readiness.budget {
            readiness.max_gap = readiness
                .max_gap
                .max(now.duration_since(readiness.last_opportunity));
            readiness.last_opportunity = now;
        }
    }
    service_replacement_readiness_with_origin(
        context,
        force,
        live,
        !force && progress && bench_support::retirement_body_stage(stage),
    );
}

#[cfg(test)]
fn service_replacement_readiness(context: &ReplacementReadinessContext, force: bool) {
    service_replacement_readiness_with_origin(
        context,
        force,
        None,
        #[cfg(feature = "bench-internals")]
        false,
    );
}

#[inline]
fn service_replacement_readiness_with_origin(
    context: &ReplacementReadinessContext,
    force: bool,
    live: Option<&RibManager>,
    #[cfg(feature = "bench-internals")] cleanup_body: bool,
) {
    if !(force
        || context.wake.pending.load(Ordering::Acquire)
        || (live.is_some_and(|manager| manager.replacement_summary_groups.is_some())
            && context.live_waiting.load(Ordering::Relaxed)))
    {
        return;
    }
    service_replacement_readiness_slow(
        context,
        force,
        live,
        #[cfg(feature = "bench-internals")]
        cleanup_body,
    );
}

#[cold]
#[inline(never)]
fn service_replacement_readiness_slow(
    context: &ReplacementReadinessContext,
    force: bool,
    live: Option<&RibManager>,
    #[cfg(feature = "bench-internals")] cleanup_body: bool,
) {
    let mut readiness = context
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !force && readiness.last_service.elapsed() < readiness.budget {
        return;
    }
    let started = tokio::time::Instant::now();
    // Clear before polling: a concurrent enqueue either appears in this pass
    // or wakes the flag after poll_recv registers it. Never clear after a drain.
    context.wake.pending.store(false, Ordering::Release);
    let waker = Waker::from(Arc::clone(&context.wake));
    let mut cx = Context::from_waker(&waker);
    let mut received = 0;
    for _ in 0..QUERY_BUDGET_PER_CHUNK {
        let query = match readiness.rx.as_mut() {
            Some(rx) => match poll_readiness_query(rx, &mut cx) {
                Poll::Ready(Some(query)) => query,
                Poll::Pending => break,
                Poll::Ready(None) => {
                    readiness.rx = None;
                    break;
                }
            },
            None => break,
        };
        received += 1;
        let RibReadinessQuery::LocRibCount { reply, enqueued } = query;
        // Each mechanism shares the healthy bound but reports its own cause.
        let (seam, stalled) = match readiness.kind {
            ReadinessOwnerKind::SelectionRelease => (
                "route_selection",
                RibReadinessError::SelectionReleaseStalled,
            ),
            ReadinessOwnerKind::PeerTeardown => {
                ("peer_teardown", RibReadinessError::PeerTeardownStalled)
            }
            ReadinessOwnerKind::Replacement => {
                ("policy_transition_fence", RibReadinessError::WorkStalled)
            }
            ReadinessOwnerKind::PolicyTransition => (
                "policy_transition_fence",
                RibReadinessError::PolicyTransitionStalled,
            ),
            ReadinessOwnerKind::Ingest => ("actor_loop", RibReadinessError::IngestStalled),
        };
        readiness
            .metrics
            .observe_rib_readiness_query_wait(seam, enqueued.elapsed());
        let result = if readiness.started.elapsed() < MAX_HEALTHY_POLICY_TRANSITION_AGE {
            Ok(readiness.count)
        } else if readiness.transition_age {
            Err(RibReadinessError::PolicyTransitionStalled)
        } else {
            Err(stalled)
        };
        #[cfg(feature = "bench-internals")]
        {
            let in_owner = enqueued >= readiness.retirement.entered().into_std();
            let healthy = result.is_ok();
            let delivered = reply.send(result).is_ok();
            readiness
                .retirement
                .reply(in_owner, delivered && healthy, cleanup_body);
        }
        #[cfg(not(feature = "bench-internals"))]
        let _ = reply.send(result);
        #[cfg(any(test, feature = "bench-internals"))]
        {
            readiness.serviced += 1;
        }
    }
    if received == QUERY_BUDGET_PER_CHUNK {
        // The cap can stop before an empty poll registers the next wake.
        context.wake.wake_by_ref();
    }
    if let Some(summaries) = readiness.summaries.as_mut() {
        let count = summaries.drain(&mut cx, live);
        context
            .live_waiting
            .store(summaries.waiting_for_live.is_some(), Ordering::Relaxed);
        if count == QUERY_BUDGET_PER_CHUNK {
            context.wake.wake_by_ref();
        }
        received += count;
    }
    // A close or a coalesced wake can leave no query. As before, idle passes
    // must not postpone service for the next query by advancing this clock.
    if force || received != 0 {
        readiness.last_service = started;
        #[cfg(any(test, feature = "bench-internals"))]
        {
            // A sampled build may not have measured this checkpoint; record
            // the gap that ends here before the service pass resets it.
            readiness.max_gap = readiness
                .max_gap
                .max(started.duration_since(readiness.last_opportunity));
            readiness.last_opportunity = started;
        }
    }
}

fn collect_evpn_dataplane_routes<'a>(
    rows: impl Iterator<Item = &'a crate::route::EvpnRibRoute>,
    known_generation: Option<u64>,
    current_generation: u64,
    total_rows: usize,
    relevant_rows: usize,
) -> Option<Vec<crate::route::EvpnRibRoute>> {
    if known_generation == Some(current_generation) {
        return None;
    }
    if relevant_rows == total_rows {
        return Some(rows.cloned().collect());
    }
    let mut routes = Vec::with_capacity(relevant_rows);
    routes.extend(
        rows.filter(|route| rustbgpd_wire::is_dataplane_route_type(route.route_type()))
            .cloned(),
    );
    Some(routes)
}

/// Aggregate pre-commit ownership budget for one clean policy transition:
/// still short of `CommitMembers` at this age, the transition hands the
/// cohort to the authoritative per-peer path fail-closed (LAN-886 — before
/// this budget existed, every pre-commit fallback trigger was an
/// invalidation event, so a slow-but-healthy transition fenced the actor
/// and all wire output until session teardown finally closed an outbound
/// channel). Twice the readiness bound by construction: the stalled
/// readiness verdict at [`MAX_HEALTHY_POLICY_TRANSITION_AGE`] is the early
/// warning, this handoff is the remedy.
pub(in crate::manager) const MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP: std::time::Duration =
    MAX_HEALTHY_POLICY_TRANSITION_AGE.saturating_mul(2);

/// ORF state of a still-live connection displaced during collision resolution.
/// Its initial dump resumes the same filter, gate and marker deadline on failback.
struct SuspendedOrf {
    filters: Option<HashMap<(Afi, Safi), crate::orf::OrfFilterSet>>,
    gated: Option<HashSet<(Afi, Safi)>>,
    eor_deadline: Option<tokio::time::Instant>,
    eor_cap_passed: bool,
}

/// Registration material for one live transport session of a peer
/// address, captured at `PeerUp`. Held in `RibManager::live_sessions` so
/// an outbound-registration failover can re-register a surviving session
/// (channel + negotiated metadata + initial table dump) after the active
/// session goes down during the collision window.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the independent PeerUp registration booleans"
)]
pub(super) struct LiveSessionRecord {
    session_id: u64,
    /// Routes refused at export, per family and cause (a next hop's remedy,
    /// else the error code), so their warnings stay few. Retained across live
    /// profile changes and collision failback but not a new session.
    export_refusals: Vec<((&'static str, &'static str), u64)>,
    /// Start of this session's current outbound-registration wait: its
    /// `PeerUp`, or the collision failback that handed an earlier-registered
    /// survivor the registration again. `None` once its registration installs.
    registration_wait_since: Option<tokio::time::Instant>,
    /// This waiting session must rebuild from authoritative inputs after
    /// invalidation: its policy changed mid-build, or input kept overflowing
    /// its repair log.
    registration_policy_fallback: bool,
    /// Repair-log overflows that retired this session's cold group build.
    registration_overflows: u8,
    source_context: Option<Arc<crate::update::PeerSourceContext>>,
    /// BMP post-policy Adj-RIB-In framing staged before `PeerUp` for this
    /// session, replayed when a collision failback re-registers it.
    bmp_in_post_context: Option<crate::update::PeerBmpRibInPostContext>,
    /// Interned scope of `source_context`'s interface, resolved at
    /// registration; `DEFAULT` for a numbered neighbor.
    peer_scope: crate::route::AspaContextId,
    peer_group: Option<String>,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    peer_asn: u32,
    peer_router_id: Ipv4Addr,
    export_policy: Option<PolicyChain>,
    sendable_families: Vec<(Afi, Safi)>,
    /// Negotiated families withheld from `sendable_families`, with the
    /// session's reason; each gets an empty `EoR` with the initial dump.
    withheld_families: Vec<crate::update::WithheldFamily>,
    is_ebgp: bool,
    route_reflector_client: bool,
    sole_neighbor: bool,
    local_role: Option<BgpRole>,
    orr_vantage: Option<IpAddr>,
    per_client_best: bool,
    interpret_rfc1997: Rfc1997Export,
    /// RFC 7947 §2.3.2 control-community context: the RS-side local ASN
    /// when the session interprets control communities, staged via
    /// `SetPeerRsControl` before `PeerUp`.
    rs_control_asn: Option<u32>,
    add_path_send_families: Vec<(Afi, Safi)>,
    /// Per-family Paths-Limit caps (RFC-draft Paths-Limit), one per family
    /// in `add_path_send_families`. Set from `PeerUp`, and by a family
    /// unlock, so every registration of this session, a collision failback
    /// included, starts from its exact limits.
    add_path_send_limits: HashMap<(Afi, Safi), u32>,
    /// Present only while another session owns this peer's outbound state.
    suspended_orf: Option<Box<SuspendedOrf>>,
    /// Plain refreshes of this connection's ORF-negotiated unicast families
    /// awaiting a sender. Each family needs a single response.
    registration_orf_refresh: [bool; 2],
    negotiated_orf_recv: Vec<(Afi, Safi)>,
    negotiated_llgr_families: Vec<(Afi, Safi)>,
    /// Per-family ORF WARN schedule. Lives with the session record, not the
    /// filter set: a malformed entry empties the set and reaps it, while the
    /// session still owns the warning history until it ends.
    orf_warn_counts: HashMap<(Afi, Safi), [u64; 4]>,
    gr_context: Option<PeerSelectionDeferralContext>,
    exact_export_encoder: Option<Arc<dyn ExactExportEncoder>>,
    /// This session has sent its L2VPN/EVPN End-of-RIB since the peer's
    /// Adj-RIB-In was last discarded.
    evpn_end_of_rib: bool,
    /// Failed reset admission remains in this bounded existing session record.
    evpn_recovery_reset: Option<evpn_recovery::PendingReset>,
    /// One nonblocking execution receipt, fixed lifecycle control metadata.
    evpn_recovery_reset_receipt: Option<evpn_recovery::ResetReceipt>,
    /// Bound refusal/drop diagnostics to one warning per connection episode.
    evpn_recovery_reset_retry_reported: bool,
    /// Fixed completion metadata, separate from charged recovery key storage.
    evpn_feed_completion: Option<evpn_recovery::EvpnFeedCompletion>,
    /// Actual group-owned EVPN admission, including clean deltas without keys.
    evpn_admitted_count: usize,
    group_recovery_fallback: Option<update_groups::RecoveryFallbackCause>,
    /// Initial unicast replay omitted rows behind process-start selection.
    /// Own its admitted-key proof independently of End-of-RIB replay grace.
    selection_initial_pending: bool,
    /// An omitted grouped row was admitted before this family's terminal.
    release_missing_admitted: [bool; 2],
    /// Per-family progress over the existing proof and current group after a held move.
    held_policy_page: [Option<distribution::HeldPolicyPage>; 2],
    /// This writer's full record parks its resync, but a deleted blackhole can
    /// still wait for one.
    held_policy_resync_due: bool,
    /// Per-family refresh and marker duties of this exact displaced writer.
    /// All route evidence remains inside the existing charged ledger.
    suspended_policy_duties: Option<u8>,
    /// A process-start hold retains this receiver's admitted projection.
    selection_partial_pending: [bool; 4],
    /// Every currently exportable change is admitted; only held work remains.
    selection_partial_caught_up: bool,
    /// Actual admitted UC-v4/v6 and VPN-v4/v6 path counts, then UC-v4/v6
    /// prefix counts, then UC-v4/v6 host-key path counts (`/32`, `/128`).
    /// Final batch deltas keep frozen-view gauges O(batch). A host slot is
    /// `usize::MAX` when the baseline is genuinely unobservable; it is never
    /// inferred as zero.
    selection_initial_admitted: [usize; 8],
    /// Counts remain truthful if a later bounded proof reservation refuses.
    selection_initial_admitted_valid: bool,
    /// The neighbor's export-policy totals, installed with the registration.
    export_policy_counters: crate::update::ExportPolicyCounters,
}

#[cfg(test)]
impl LiveSessionRecord {
    /// Minimal live session for direct-handler tests: counts live here, so
    /// the test does not need a full `PeerUp` registration.
    pub(super) fn test_record(
        peer_asn: u32,
        outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    ) -> Self {
        Self {
            session_id: 1,
            export_refusals: Vec::new(),
            registration_wait_since: None,
            registration_policy_fallback: false,
            registration_overflows: 0,
            source_context: None,
            bmp_in_post_context: None,
            peer_scope: crate::route::AspaContextId::DEFAULT,
            peer_group: None,
            outbound_tx,
            peer_asn,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
            export_policy: None,
            withheld_families: Vec::new(),
            sendable_families: Vec::new(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            local_role: None,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: Rfc1997Export::Enforce,
            rs_control_asn: None,
            add_path_send_families: Vec::new(),
            add_path_send_limits: std::collections::HashMap::new(),
            negotiated_orf_recv: vec![(Afi::Ipv4, Safi::Unicast)],
            suspended_orf: None,
            registration_orf_refresh: [false; 2],
            negotiated_llgr_families: Vec::new(),
            orf_warn_counts: std::collections::HashMap::new(),
            gr_context: None,
            exact_export_encoder: None,
            evpn_end_of_rib: false,
            evpn_recovery_reset: None,
            evpn_recovery_reset_receipt: None,
            evpn_recovery_reset_retry_reported: false,
            evpn_feed_completion: None,
            evpn_admitted_count: 0,
            group_recovery_fallback: None,
            selection_initial_pending: false,
            release_missing_admitted: [false; 2],
            held_policy_page: [None; 2],
            held_policy_resync_due: false,
            suspended_policy_duties: None,
            selection_partial_pending: [false; 4],
            selection_initial_admitted: [0; 8],
            selection_partial_caught_up: false,
            selection_initial_admitted_valid: false,
            export_policy_counters: crate::update::ExportPolicyCounters::default(),
        }
    }
}

/// Keys one stale-exempt set or hold ledger holds at most. Past it the
/// remaining keys stay at the helper until our End-of-RIB, as without the
/// carry.
const HELPER_STALE_EXEMPT_LIMIT: usize = 1 << 16;

/// `FlowSpec` families in [`ExemptKey`] order.
const EXEMPT_FLOWSPEC: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::Ipv6, Safi::FlowSpec),
    (Afi::Ipv4, Safi::FlowSpecVpn),
    (Afi::Ipv6, Safi::FlowSpecVpn),
];

/// A row that passes a selection hold: injected RTBH or host unicast, or an
/// injected `FlowSpec` rule. The order keeps each family's keys together:
/// IPv4 unicast, IPv6 unicast, then [`EXEMPT_FLOWSPEC`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ExemptKey {
    Unicast(Prefix, u32),
    /// Family index, rule, and whether the ended session last advertised
    /// a learned replacement. Only the carry, not the queue ledger, sets it.
    FlowSpec(u8, Arc<(Option<RouteDistinguisher>, FlowSpecRule)>, bool),
}

impl ExemptKey {
    fn family(&self) -> (Afi, Safi) {
        match self {
            Self::Unicast(prefix, _) => prefix_family(prefix),
            Self::FlowSpec(family, ..) => EXEMPT_FLOWSPEC[usize::from(*family)],
        }
    }

    /// The `FlowSpec` key, if this is one.
    fn flowspec(&self) -> Option<FlowSpecKey> {
        let Self::FlowSpec(family, rule, _) = self else {
            return None;
        };
        Some(FlowSpecKey {
            afi: EXEMPT_FLOWSPEC[usize::from(*family)].0,
            rd: rule.0,
            rule: rule.1.clone(),
        })
    }

    fn with_replacement(mut self, learned: bool) -> Self {
        if let Self::FlowSpec(_, _, replaced) = &mut self {
            *replaced = learned;
        }
        self
    }

    /// The lowest possible key of the families after `family`.
    fn past(family: (Afi, Safi)) -> Self {
        let next = match family {
            (Afi::Ipv4, Safi::Unicast) => {
                let lowest = Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0);
                return Self::Unicast(Prefix::V6(lowest), 0);
            }
            (_, Safi::Unicast) => 0,
            family => flowspec_index(family) + 1,
        };
        Self::FlowSpec(
            next,
            Arc::new((None, FlowSpecRule { components: vec![] })),
            false,
        )
    }
}

fn flowspec_index(family: (Afi, Safi)) -> u8 {
    let index = EXEMPT_FLOWSPEC.iter().position(|&known| known == family);
    u8::try_from(index.expect("a FlowSpec family")).expect("four families")
}

impl From<(Prefix, u32)> for ExemptKey {
    fn from((prefix, path_id): (Prefix, u32)) -> Self {
        Self::Unicast(prefix, path_id)
    }
}

impl From<FlowSpecKey> for ExemptKey {
    fn from(key: FlowSpecKey) -> Self {
        Self::FlowSpec(
            flowspec_index(key.family()),
            Arc::new((key.rd, key.rule)),
            false,
        )
    }
}

/// Exempt keys a GR-capable peer may hold stale from an ended session.
#[derive(Debug)]
struct HelperStaleExempt {
    /// The ended session's writer. Its withdrawals belong to a later one.
    ended: mpsc::WeakSender<OutboundRouteUpdate>,
    /// Ordered so a flush can look up one prefix's keys and step from
    /// family to family.
    keys: BTreeSet<ExemptKey>,
    /// Exclusive lower bound for the next page, even if admission removed
    /// the key. A flap starts over with the combined session history.
    after: Option<ExemptKey>,
    /// No new scan requested since the current (or last) scan began.
    /// Invalidation behind `after` requests another pass without rewinding
    /// the current one and starving its tail.
    settled: bool,
    /// Startup batches touched a carried prefix. A sealed family wakes the
    /// helper's ordinary retry independently of a sibling release.
    release_changed: [bool; 2],
    /// Families whose waiting keys an ORF gate held at the last flush.
    orf_blocked: Vec<(Afi, Safi)>,
    /// Families whose waiting keys waited at the last flush because our
    /// End-of-RIB for them was neither held nor sent: their keys wait for
    /// it to be held (a gate arms) or to go out.
    gate_blocked: Vec<(Afi, Safi)>,
}

/// Capability 70 lets us send markers. Waiting for them after a request
/// also requires capability 2, which lets us make the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EnhancedRefresh {
    #[default]
    None,
    MarkersOnly,
    Bidirectional,
}

#[derive(Clone, Debug, Default)]
struct PeerSelectionDeferralContext {
    peer_restart_state: bool,
    /// Both OPENs carried GR, even if the peer listed no families (§3).
    peer_gr_helper: bool,
    /// Zero skips the GR phase when the session is lost (RFC 9494 §4.2).
    peer_restart_time: u16,
    peer_gr_families: Vec<rustbgpd_wire::GracefulRestartFamily>,
    enhanced_refresh: EnhancedRefresh,
    /// The new OPEN's LLGR families; re-derives the LLGR promotion config of
    /// a peer that re-establishes during retention.
    peer_llgr_families: Vec<rustbgpd_wire::LlgrFamily>,
    local_llgr_stale_time: u32,
}

impl PeerSelectionDeferralContext {
    /// Whether this OPEN lets us keep the routes of `family` that the restart
    /// before it left GR-stale: it lists the family with the Forwarding State
    /// bit (RFC 4724 §4.2). The bit does not count for the next restart.
    fn keeps_gr_stale(&self, family: (Afi, Safi)) -> bool {
        self.peer_gr_families
            .iter()
            .any(|f| (f.afi, f.safi) == family && f.forwarding_preserved)
    }

    /// The same for LLGR-stale routes and the F bit (RFC 9494 §4.2).
    fn keeps_llgr_stale(&self, family: (Afi, Safi)) -> bool {
        self.peer_llgr_families
            .iter()
            .any(|f| (f.afi, f.safi) == family && f.forwarding_preserved)
    }
}

const ROUTES_RECEIVED_CHUNK_SIZE: usize = 1024;
/// Keys the FIB candidate-change broadcast channel holds. A batch with more
/// keys sends one `None` full-recovery signal instead.
pub(crate) const FIB_CANDIDATE_CHANNEL_CAPACITY: usize = 16_384;
/// Server-side hard cap on a paged route-query page — bounds per-page
/// allocation regardless of the client-requested size.
pub const ROUTE_QUERY_MAX_PAGE_SIZE: usize = 1000;
/// Most local route keys one export-disposition query may name. Every page
/// of a walk re-reads each named key's route to check the walk's fence, so
/// this bounds that per-page work beside the page size.
pub const LOCAL_ROUTE_EXPORT_MAX_KEYS: usize = 1000;

const QUERY_BUDGET_PER_CHUNK: usize = 8;
/// Production route/slot page size for strict shared-policy actor polls:
/// one physical-slot page per poll in `BuildInventory`, and the stride
/// between [`FLUSH_POLL_BUDGET`] checks in `BuildRuleVariants` and
/// `ProbeAndPrepare`.
pub(in crate::manager) const POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE: usize = 1_024;
/// Maximum route identities processed by one strict shared-policy actor poll.
#[cfg(not(test))]
pub(in crate::manager) const POLICY_TRANSITION_ROUTE_SLICE: usize =
    POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE;
/// Tiny deterministic unit used to prove multi-poll ordering in tests.
#[cfg(test)]
pub(in crate::manager) const POLICY_TRANSITION_ROUTE_SLICE: usize = 1;

pub(in crate::manager) fn policy_transition_slice_end(
    cursor: usize,
    len: usize,
    budget: usize,
) -> usize {
    (cursor + budget).min(len)
}
/// Maximum members classified by one strict shared-policy actor poll.
pub(in crate::manager) const POLICY_TRANSITION_MEMBER_SLICE: usize = 8;
/// Stride of validated members committed between wall-clock checks inside
/// one commit-kind actor poll (matches `QUERY_BUDGET_PER_CHUNK`). The poll
/// keeps flushing strides until [`FLUSH_POLL_BUDGET`] elapses, then
/// parks so the readiness lane gets its seam.
pub(in crate::manager) const COMMIT_MEMBERS_PER_POLL: usize = 8;
/// Wall-clock budget for one paced actor poll — a commit-kind member flush
/// or a dirty-resync tick. Bounds the readiness-seam latency (well under
/// the 200 ms readiness deadline) while decoupling paced throughput from
/// fleet size — a fixed 8-item poll at ~10 ms of interleaved actor work per
/// poll seam cost ~0.88 s of staggered emission at 700 members. A poll can
/// start one more page just before the budget ends. The value leaves room for
/// it: tests with 400,000 routes stayed below 25 ms.
const FLUSH_POLL_BUDGET: std::time::Duration = std::time::Duration::from_millis(20);

/// The flush budget a new manager starts with. Unit tests can force it with
/// `RUSTBGPD_TEST_FLUSH_BUDGET_US` so every update paces, which makes a test
/// barrier that only holds on a fast host fail deterministically
/// (`just test-rib-paced`). Other builds always use [`FLUSH_POLL_BUDGET`].
#[cfg(test)]
fn initial_flush_poll_budget() -> std::time::Duration {
    std::env::var("RUSTBGPD_TEST_FLUSH_BUDGET_US").map_or(FLUSH_POLL_BUDGET, |micros| {
        std::time::Duration::from_micros(
            micros
                .parse()
                .expect("RUSTBGPD_TEST_FLUSH_BUDGET_US must be whole microseconds"),
        )
    })
}

#[cfg(not(test))]
const fn initial_flush_poll_budget() -> std::time::Duration {
    FLUSH_POLL_BUDGET
}
/// Maximum deferred inbound-refresh retries in a resync-timer tick. Dirty
/// route replays poll the work budget after each complete peer instead.
const RESYNC_PEERS_PER_TICK: usize = 8;
/// Most consecutive queued BGP-LS UPDATEs that share one ORR rebuild. A feed
/// that never leaves the queue empty then still moves ORR-bound peers to the
/// new topology every this many UPDATEs, each of which costs only its own
/// selection; a convergence burst of a few tens of UPDATEs rebuilds once.
const ORR_REBUILD_COALESCE_MAX: u32 = 32;
/// Re-arm interval while a withheld dirty-resync backlog remains. Short by
/// design: the backlog is work the actor already owes, so the next slice
/// should run as soon as queued updates and queries have had a turn.
const DIRTY_RESYNC_BACKLOG_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);
// Bound deferred attribute cleanup by displaced routes and elapsed time.
const ATTR_INTERN_GC_DISPLACED_LIMIT: usize = 4096;
const ATTR_INTERN_GC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
const ROUTE_EVENT_HISTORY_CAPACITY: usize = 4096;
/// Broadcast ring capacity for selected VPN best-path keys. Holds a
/// 100,000-route initial table plus headroom; allocated only while at least
/// one subscriber exists.
pub(super) const VPN_BEST_CHANGES_CAPACITY: usize = 131_072;
/// Maximum number of EVPN best-path events retained in the process-local ring.
const EVPN_ROUTE_EVENT_HISTORY_CAPACITY: usize = 4096;
/// Maximum number of EVPN best-path events returned in a single history page so
/// wide route-target lists stay safely below default gRPC message limits.
pub const EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE: usize = 256;
/// Loc-RIB size at which a `PeerUp` initial dump is expensive enough to
/// defer behind queued actor work (LAN-475). Below this an inline dump is
/// sub-10-ms-class (measured ~2M NLRI/s staged-dump throughput at the IXP
/// receipt shape), so even a 50-peer reconnect burst serializes well under
/// a second; above it, mass-reconnect dump serialization visibly delays
/// re-announcement fan-out and the deferral engages.
const INITIAL_DUMP_DEFER_MIN_ROUTES: usize = 10_000;

fn initial_route_page_version() -> RoutePageVersion {
    let state = std::collections::hash_map::RandomState::new();
    let mut hasher = state.build_hasher();
    hasher.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| {
                u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
            }),
    );
    RoutePageVersion {
        epoch: hasher.finish(),
        generation: 0,
    }
}

/// Test-only fault injection for the ADR-0078 inbound backpressure
/// contract: milliseconds the RIB manager sleeps before handling each
/// `RoutesReceived` batch. Used by the M63 interop smoke to stall the
/// RIB against a real peer so the inbound channel fills, the session
/// task parks, and hold-timer survival is provable. Never set this in
/// production. Read once at RIB-manager construction; unset, empty,
/// zero, or unparseable values disable the stall.
const TEST_INGEST_STALL_ENV: &str = "RUSTBGPD_TEST_RIB_INGEST_STALL_MS";

/// Test-only fail-stop probe used by the daemon supervision integration test.
/// The panic occurs before any page-generation mutation for the `PeerUp`.
const TEST_PANIC_ON_PEER_UP_ENV: &str = "RUSTBGPD_TEST_RIB_PANIC_ON_PEER_UP";

fn test_panic_on_peer_up_override(env: Option<&str>) -> bool {
    match env.map(str::trim) {
        Some("1") => true,
        None => false,
        Some(_) => {
            warn!("ignoring invalid {TEST_PANIC_ON_PEER_UP_ENV} (expected 1)");
            false
        }
    }
}

/// Pure core of the [`TEST_INGEST_STALL_ENV`] override with the
/// environment value injected, so the parse rule (positive u64
/// milliseconds → stall, anything else → no stall) is unit-testable
/// without touching process-global env state.
fn test_ingest_stall_override(env: Option<&str>) -> Option<std::time::Duration> {
    let raw = env?;
    match raw.trim().parse::<u64>() {
        Ok(ms) if ms > 0 => Some(std::time::Duration::from_millis(ms)),
        Ok(_) => None,
        Err(_) => {
            warn!(
                value = %raw,
                "ignoring invalid {TEST_INGEST_STALL_ENV} (expected milliseconds as a u64)"
            );
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct PolicyFilteredRouteKey {
    pub(super) target_peer: PeerId,
    pub(super) source_peer: PeerId,
    pub(super) prefix: Prefix,
    pub(super) path_id: u32,
}

/// One prefix's retained export-policy denials toward one target. Most
/// prefixes carry a single denied source/path identity, which stays inline;
/// a set is allocated only for two or more.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub(super) enum PolicyFilteredBucket {
    One(PolicyFilteredRouteKey),
    Many(HashSet<PolicyFilteredRouteKey>),
}

impl PolicyFilteredBucket {
    #[expect(
        clippy::ref_option,
        reason = "checkpoints borrow the optional synchronous owner"
    )]
    fn update_for_prefixes(
        peer_routes: &mut BTreeMap<Prefix, Self>,
        prefixes: &HashSet<Prefix>,
        current: &HashSet<PolicyFilteredRouteKey>,
        readiness: &Option<Arc<ReplacementReadinessContext>>,
        live: Option<&RibManager>,
    ) -> Vec<PolicyFilteredRouteKey> {
        let checkpoint = || checkpoint_with_summary_reader(readiness, None, false, live);
        let allocation_checkpoint = || checkpoint_with_summary_reader(readiness, None, true, live);
        let retained_checkpoint = || {
            #[cfg(test)]
            checkpoint_with_summary_reader(
                readiness,
                Some("policy_filtered_retained"),
                false,
                live,
            );
            #[cfg(not(test))]
            checkpoint();
        };
        let refresh = |keys: &mut PolicyFilteredBucket| {
            keys.retain(
                |key| {
                    retained_checkpoint();
                    current.contains(key)
                },
                &allocation_checkpoint,
            )
        };
        // Walk the smaller side. On a tie stream the ordered history:
        // a grouped resync can pass exactly the set of retained denials.
        if prefixes.len() < peer_routes.len() {
            #[cfg(test)]
            tests::grouped_move_work::count("history probes", prefixes.len());
            for prefix in prefixes {
                retained_checkpoint();
                if peer_routes
                    .get_mut(prefix)
                    .is_some_and(|keys| !refresh(keys))
                {
                    allocation_checkpoint();
                    drop(peer_routes.remove(prefix));
                    allocation_checkpoint();
                }
            }
        } else {
            peer_routes.retain(|prefix, keys| {
                retained_checkpoint();
                !prefixes.contains(prefix) || refresh(keys)
            });
        }
        allocation_checkpoint();
        let mut incoming: Vec<_> = current.iter().inspect(|_| checkpoint()).copied().collect();
        allocation_checkpoint();
        incoming.sort_unstable_by(|left, right| {
            // The comparison count follows the set's random iteration order,
            // so tests tell it apart from work that is the same on every run.
            #[cfg(test)]
            checkpoint_with_summary_reader(readiness, Some("policy_filtered_sort"), false, live);
            #[cfg(not(test))]
            checkpoint();
            left.prefix.cmp(&right.prefix)
        });
        allocation_checkpoint();
        let mut newly_filtered = Vec::with_capacity(incoming.len());
        allocation_checkpoint();
        for group in incoming.chunk_by(|left, right| {
            checkpoint();
            left.prefix == right.prefix
        }) {
            retained_checkpoint();
            match peer_routes.entry(group[0].prefix) {
                std::collections::btree_map::Entry::Vacant(slot) if group.len() == 1 => {
                    checkpoint();
                    slot.insert(PolicyFilteredBucket::One(group[0]));
                    newly_filtered.push(group[0]);
                }
                entry => entry
                    .or_insert_with(|| PolicyFilteredBucket::Many(HashSet::new()))
                    .insert_group(
                        group,
                        &mut newly_filtered,
                        &checkpoint,
                        &allocation_checkpoint,
                    ),
            }
        }
        retire_vec(&mut incoming, &mut || checkpoint());
        newly_filtered
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &PolicyFilteredRouteKey> {
        let (one, many) = match self {
            Self::One(key) => (Some(key), None),
            Self::Many(keys) => (None, Some(keys)),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    /// Keep only identities still denied; `false` when none remain. A set
    /// left with one identity releases its allocation and stores it inline.
    fn retain(
        &mut self,
        mut keep: impl FnMut(&PolicyFilteredRouteKey) -> bool,
        allocation_checkpoint: &impl Fn(),
    ) -> bool {
        let keys = match self {
            Self::One(key) => return keep(key),
            Self::Many(keys) => keys,
        };
        keys.retain(|key| keep(key));
        if keys.len() == 1
            && let Some(&key) = keys.iter().next()
        {
            allocation_checkpoint();
            drop(std::mem::replace(self, Self::One(key)));
            allocation_checkpoint();
            return true;
        }
        !keys.is_empty()
    }

    /// Record `group` (one prefix's current denials), pushing identities not
    /// already retained. Growth allocates the exact existing-plus-incoming
    /// bound once and moves old keys between checkpoints.
    fn insert_group(
        &mut self,
        group: &[PolicyFilteredRouteKey],
        newly_filtered: &mut Vec<PolicyFilteredRouteKey>,
        checkpoint: &impl Fn(),
        allocation_checkpoint: &impl Fn(),
    ) {
        if let Self::One(key) = self
            && group.iter().all(|incoming| {
                checkpoint();
                incoming == key
            })
        {
            return;
        }
        let required = group.len().saturating_add(match self {
            Self::One(_) => 1,
            Self::Many(keys) => keys.len(),
        });
        if !matches!(self, Self::Many(keys) if keys.capacity() >= required) {
            allocation_checkpoint();
            let mut replacement = HashSet::with_capacity(required);
            allocation_checkpoint();
            match self {
                Self::One(key) => {
                    replacement.insert(*key);
                }
                Self::Many(keys) => {
                    for key in keys.drain() {
                        checkpoint();
                        replacement.insert(key);
                    }
                }
            }
            allocation_checkpoint();
            drop(std::mem::replace(self, Self::Many(replacement)));
            allocation_checkpoint();
        }
        let Self::Many(keys) = self else {
            unreachable!("growth installed a set")
        };
        for key in group.iter().copied() {
            checkpoint();
            if keys.insert(key) {
                newly_filtered.push(key);
            }
        }
    }
}

/// Move a staging walk's filtered candidates into `routes`, leaving the
/// scratch vector's buffer in place. An empty scratch vector neither allocates
/// nor drops anything, so it skips the forced checkpoints that bracket that
/// work; this is the common case on every staged prefix of every member.
fn extend_policy_filtered_routes_from_scratch(
    routes: &mut HashSet<PolicyFilteredRouteKey>,
    scratch: &mut Vec<PolicyFilteredRouteKey>,
    manager: &RibManager,
) {
    if scratch.is_empty() {
        return;
    }
    extend_policy_filtered_routes_with_checkpoint(routes, scratch.drain(..), |stage, force| {
        manager.replacement_checkpoint_at(stage, force);
    });
}

/// A prefix can contribute many rejected source/path identities. Grow an
/// empty allocation from the exact incoming identity bound, never by
/// reserving a populated set or assuming prefix cardinality is sufficient.
#[expect(
    clippy::ref_option,
    reason = "inventory work borrows its existing readiness owner"
)]
fn extend_policy_filtered_routes_with_readiness(
    routes: &mut HashSet<PolicyFilteredRouteKey>,
    incoming: impl ExactSizeIterator<Item = PolicyFilteredRouteKey>,
    readiness: &Option<Arc<ReplacementReadinessContext>>,
) {
    extend_policy_filtered_routes_with_checkpoint(routes, incoming, |stage, force| {
        replacement_readiness_checkpoint_at(readiness, stage, force);
    });
}

fn extend_policy_filtered_routes_with_checkpoint(
    routes: &mut HashSet<PolicyFilteredRouteKey>,
    mut incoming: impl ExactSizeIterator<Item = PolicyFilteredRouteKey>,
    mut checkpoint: impl FnMut(&'static str, bool),
) {
    let required = routes.len().saturating_add(incoming.len());
    if required > routes.capacity() {
        checkpoint("policy_filtered_allocation", true);
        let mut replacement = HashSet::with_capacity(required);
        checkpoint("policy_filtered_allocation", true);
        #[cfg(test)]
        let capacity = replacement.capacity();
        for key in routes.drain() {
            checkpoint("policy_filtered_rebuild", false);
            replacement.insert(key);
            #[cfg(test)]
            assert_eq!(
                replacement.capacity(),
                capacity,
                "policy-filtered inventory grew during old-key rebuild"
            );
        }
        checkpoint("policy_filtered_allocation", true);
        drop(std::mem::replace(routes, replacement));
        checkpoint("policy_filtered_allocation", true);
    }
    #[cfg(test)]
    let capacity = routes.capacity();
    for key in incoming.by_ref() {
        checkpoint("policy_filtered_input", false);
        routes.insert(key);
        #[cfg(test)]
        assert_eq!(
            routes.capacity(),
            capacity,
            "policy-filtered inventory grew during candidate insertion"
        );
    }
    checkpoint("policy_filtered_allocation", true);
    drop(incoming);
    checkpoint("policy_filtered_allocation", true);
}

#[expect(
    clippy::ref_option,
    reason = "inventory cleanup borrows its existing readiness owner"
)]
fn retire_policy_filtered_routes_with_readiness(
    routes: &mut HashSet<PolicyFilteredRouteKey>,
    readiness: &Option<Arc<ReplacementReadinessContext>>,
) {
    retire_policy_filtered_routes_with_checkpoint(routes, |row| {
        replacement_readiness_checkpoint_at(readiness, "policy_filtered_retirement", row.is_none());
    });
}

// None marks an allocation boundary (forced readiness checkpoint).
fn retire_policy_filtered_routes_with_checkpoint(
    routes: &mut HashSet<PolicyFilteredRouteKey>,
    mut checkpoint: impl FnMut(Option<&Prefix>),
) {
    checkpoint(None);
    for row in routes.drain() {
        checkpoint(Some(&row.prefix));
    }
    checkpoint(None);
    drop(std::mem::take(routes));
    checkpoint(None);
}

enum PendingRouteChunk {
    Withdrawn(Vec<(Prefix, u32)>),
    Announced(Vec<crate::route::Route>),
    FlowSpecWithdrawn(Vec<crate::route::FlowSpecKey>),
    FlowSpecAnnounced(Vec<crate::route::FlowSpecRoute>),
    EvpnWithdrawn(Vec<rustbgpd_wire::EvpnRouteKey>),
    EvpnAnnounced(Vec<crate::route::EvpnRibRoute>),
}

impl PendingRouteChunk {
    fn len(&self) -> usize {
        match self {
            Self::Withdrawn(entries) => entries.len(),
            Self::Announced(entries) => entries.len(),
            Self::FlowSpecWithdrawn(entries) => entries.len(),
            Self::FlowSpecAnnounced(entries) => entries.len(),
            Self::EvpnWithdrawn(entries) => entries.len(),
            Self::EvpnAnnounced(entries) => entries.len(),
        }
    }
}

enum PendingRoutePhase {
    Withdrawn,
    Announced,
    FlowSpecWithdrawn,
    FlowSpecAnnounced,
    EvpnWithdrawn,
    EvpnAnnounced,
    Done,
}

struct PendingRoutesReceived {
    source: crate::update::ReceivedRouteSource,
    /// Committed history eligibility fixed at admission, never re-bound later.
    dampening_source: Option<crate::dampening::DampeningSource>,
    original_unicast_withdrawals: usize,
    route_capacity_hint: usize,
    flowspec_capacity_hint: usize,
    withdrawn: std::vec::IntoIter<(Prefix, u32)>,
    announced: std::vec::IntoIter<crate::route::Route>,
    flowspec_withdrawn: std::vec::IntoIter<crate::route::FlowSpecKey>,
    flowspec_announced: std::vec::IntoIter<crate::route::FlowSpecRoute>,
    evpn_withdrawn: std::vec::IntoIter<rustbgpd_wire::EvpnRouteKey>,
    evpn_announced: std::vec::IntoIter<crate::route::EvpnRibRoute>,
    validated_with: Option<crate::update::ValidationProvenance>,
    phase: PendingRoutePhase,
    /// A chunk of this batch parked its EVPN fanout; the batch continues,
    /// or finishes its message, once [`RibManager::pending_evpn_fanout`]
    /// drains.
    fanout_parked: bool,
    /// The sending session's ingest budget for this message, returned when
    /// the batch is dropped: finished, or purged with its peer.
    ingest_permits: smallvec::SmallVec<[crate::ingest_budget::IngestPermit; 1]>,
}

impl PendingRoutesReceived {
    #[expect(
        clippy::too_many_arguments,
        reason = "RIB update messages carry every supported family as one transaction"
    )]
    fn new(
        peer: PeerId,
        announced: Vec<crate::route::Route>,
        withdrawn: Vec<(Prefix, u32)>,
        flowspec_announced: Vec<crate::route::FlowSpecRoute>,
        flowspec_withdrawn: Vec<crate::route::FlowSpecKey>,
        evpn_announced: Vec<crate::route::EvpnRibRoute>,
        evpn_withdrawn: Vec<rustbgpd_wire::EvpnRouteKey>,
        validated_with: Option<crate::update::ValidationProvenance>,
    ) -> Self {
        let route_capacity_hint = (announced.len() + withdrawn.len()).max(16);
        let flowspec_capacity_hint = (flowspec_announced.len() + flowspec_withdrawn.len()).max(4);
        Self {
            source: crate::update::ReceivedRouteSource {
                peer,
                session_id: 0,
                peer_asn: None,
                context: None,
            },
            dampening_source: None,
            original_unicast_withdrawals: 0,
            route_capacity_hint,
            flowspec_capacity_hint,
            withdrawn: withdrawn.into_iter(),
            announced: announced.into_iter(),
            flowspec_withdrawn: flowspec_withdrawn.into_iter(),
            flowspec_announced: flowspec_announced.into_iter(),
            evpn_withdrawn: evpn_withdrawn.into_iter(),
            evpn_announced: evpn_announced.into_iter(),
            validated_with,
            phase: PendingRoutePhase::Withdrawn,
            fanout_parked: false,
            ingest_permits: smallvec::SmallVec::new(),
        }
    }

    fn route_capacity_hint(&self) -> usize {
        self.route_capacity_hint
    }

    fn flowspec_capacity_hint(&self) -> usize {
        self.flowspec_capacity_hint
    }

    fn peer(&self) -> PeerId {
        self.source.peer
    }

    fn next_chunk(&mut self) -> Option<PendingRouteChunk> {
        loop {
            match self.phase {
                PendingRoutePhase::Withdrawn => {
                    let chunk: Vec<_> = self
                        .withdrawn
                        .by_ref()
                        .take(ROUTES_RECEIVED_CHUNK_SIZE)
                        .collect();
                    if chunk.is_empty() {
                        self.phase = PendingRoutePhase::Announced;
                        continue;
                    }
                    return Some(PendingRouteChunk::Withdrawn(chunk));
                }
                PendingRoutePhase::Announced => {
                    let chunk: Vec<_> = self
                        .announced
                        .by_ref()
                        .take(ROUTES_RECEIVED_CHUNK_SIZE)
                        .collect();
                    if chunk.is_empty() {
                        self.phase = PendingRoutePhase::FlowSpecWithdrawn;
                        continue;
                    }
                    return Some(PendingRouteChunk::Announced(chunk));
                }
                PendingRoutePhase::FlowSpecWithdrawn => {
                    let chunk: Vec<_> = self
                        .flowspec_withdrawn
                        .by_ref()
                        .take(ROUTES_RECEIVED_CHUNK_SIZE)
                        .collect();
                    if chunk.is_empty() {
                        self.phase = PendingRoutePhase::FlowSpecAnnounced;
                        continue;
                    }
                    return Some(PendingRouteChunk::FlowSpecWithdrawn(chunk));
                }
                PendingRoutePhase::FlowSpecAnnounced => {
                    let chunk: Vec<_> = self
                        .flowspec_announced
                        .by_ref()
                        .take(ROUTES_RECEIVED_CHUNK_SIZE)
                        .collect();
                    if chunk.is_empty() {
                        self.phase = PendingRoutePhase::EvpnWithdrawn;
                        continue;
                    }
                    return Some(PendingRouteChunk::FlowSpecAnnounced(chunk));
                }
                PendingRoutePhase::EvpnWithdrawn => {
                    let chunk: Vec<_> = self
                        .evpn_withdrawn
                        .by_ref()
                        .take(ROUTES_RECEIVED_CHUNK_SIZE)
                        .collect();
                    if chunk.is_empty() {
                        self.phase = PendingRoutePhase::EvpnAnnounced;
                        continue;
                    }
                    return Some(PendingRouteChunk::EvpnWithdrawn(chunk));
                }
                PendingRoutePhase::EvpnAnnounced => {
                    let chunk: Vec<_> = self
                        .evpn_announced
                        .by_ref()
                        .take(ROUTES_RECEIVED_CHUNK_SIZE)
                        .collect();
                    if chunk.is_empty() {
                        self.phase = PendingRoutePhase::Done;
                        continue;
                    }
                    return Some(PendingRouteChunk::EvpnAnnounced(chunk));
                }
                PendingRoutePhase::Done => return None,
            }
        }
    }

    fn has_more(&self) -> bool {
        !self.withdrawn.as_slice().is_empty()
            || !self.announced.as_slice().is_empty()
            || !self.flowspec_withdrawn.as_slice().is_empty()
            || !self.flowspec_announced.as_slice().is_empty()
            || !self.evpn_withdrawn.as_slice().is_empty()
            || !self.evpn_announced.as_slice().is_empty()
    }
}

fn log_orr_input_transition(
    previous: crate::orr::OrrInputDiagnostics,
    current: crate::orr::OrrInputDiagnostics,
) {
    match crate::orr::input_diagnostics_transition(previous, current) {
        Some(crate::orr::OrrInputTransition::ExclusionsActivated) => warn!(
            included_default = current.included_default,
            excluded_nondefault = current.excluded_nondefault,
            malformed_topology = current.malformed_topology,
            malformed_attribute_29 = current.malformed_attribute_29,
            default_with_ignored_flex_algo = current.default_with_ignored_flex_algo,
            "ORR BGP-LS exclusions became active for the supported default topology"
        ),
        Some(crate::orr::OrrInputTransition::ExclusionsCleared) => info!(
            included_default = current.included_default,
            excluded_nondefault = current.excluded_nondefault,
            malformed_topology = current.malformed_topology,
            malformed_attribute_29 = current.malformed_attribute_29,
            default_with_ignored_flex_algo = current.default_with_ignored_flex_algo,
            "one or more ORR BGP-LS exclusion categories cleared; other diagnostics remain active"
        ),
        Some(crate::orr::OrrInputTransition::FlexChanged) => info!(
            included_default = current.included_default,
            excluded_nondefault = current.excluded_nondefault,
            malformed_topology = current.malformed_topology,
            malformed_attribute_29 = current.malformed_attribute_29,
            default_with_ignored_flex_algo = current.default_with_ignored_flex_algo,
            "ORR ignored Flex-Algorithm input changed; classic default-topology metrics remain active"
        ),
        Some(crate::orr::OrrInputTransition::Cleared) => {
            info!("ORR BGP-LS input filtering is no longer active");
        }
        None => {}
    }
}

impl RibManager {
    #[cfg(test)]
    fn set_down_next_hops(&mut self, down: impl IntoIterator<Item = std::net::IpAddr>) {
        self.handle_update(RibUpdate::NextHopSnapshot {
            down: Arc::new(down.into_iter().collect()),
        });
        while self.advance_validation_walk() {}
    }

    /// Immediately reclaim unused attributes at teardown and explicit sweep seams.
    fn gc_attr_intern(&mut self) {
        self.gc_attr_intern_with_checkpoint(&mut || {});
    }

    fn gc_attr_intern_with_checkpoint(
        &mut self,
        checkpoint: &mut impl crate::adj_rib_out::RetirementCheckpoint,
    ) {
        self.attr_intern.gc_with_checkpoint(checkpoint);
        self.attr_intern_gc_displaced = 0;
        self.attr_intern_gc_deadline = None;
        self.sync_attr_intern_gauge();
    }

    /// Account deadline-triggered sweeps separately from route-chunk work.
    /// Large tables take one shard per poll; the round is due again at once.
    fn gc_attr_intern_on_timer(&mut self) {
        let started = std::time::Instant::now();
        if !self.attr_intern.gc_round_active() {
            // This round covers everything displaced up to its first page.
            // Later deaths can be in already visited shards.
            self.attr_intern_gc_displaced = 0;
        }
        if self.attr_intern.sweep_gc_page() {
            self.attr_intern_gc_deadline = match self.attr_intern_gc_displaced {
                0 => None,
                ATTR_INTERN_GC_DISPLACED_LIMIT.. => Some(tokio::time::Instant::now()),
                _ => Some(tokio::time::Instant::now() + ATTR_INTERN_GC_INTERVAL),
            };
        }
        self.sync_attr_intern_gauge();
        self.metrics
            .observe_rib_actor_work(RibActorWorkUnit::AttributeGc, started.elapsed());
    }

    /// Repeated departures owe another sweep, not a rewind of this one.
    fn begin_peer_attribute_gc_round(&mut self) {
        if self.attr_intern.gc_split() {
            self.defer_attr_gc(ATTR_INTERN_GC_DISPLACED_LIMIT);
        } else {
            self.finish_peer_attribute_gc();
        }
    }

    /// Amortize the whole-table sweep across received batches of every family
    /// without changing Arc ownership or the point at which routes become
    /// visible. At most one batch can take the displaced count over the limit
    /// before collection. EVPN export commits feed their displaced rows here
    /// too. Call it after the batch's recompute, so a sweep it triggers sees
    /// the Loc-RIB clones already dropped.
    fn defer_attr_gc(&mut self, displaced: usize) {
        if displaced == 0 {
            return;
        }
        self.attr_intern_gc_displaced = self.attr_intern_gc_displaced.saturating_add(displaced);
        let now = tokio::time::Instant::now();
        let deadline = self.arm_attr_gc();
        // Retain scans capacity, not length. A tombstone can lower the
        // current capacity, so the count can cross the limit without tying it.
        let limit = self
            .attr_intern
            .capacity()
            .min(ATTR_INTERN_GC_DISPLACED_LIMIT);
        if self.attr_intern_gc_displaced >= limit || now >= deadline {
            if self.attr_intern.gc_split() {
                self.attr_intern_gc_deadline = Some(now);
            } else {
                self.gc_attr_intern();
            }
        }
    }

    /// Schedule a sweep without running one. An earlier deadline stands.
    fn arm_attr_gc(&mut self) -> tokio::time::Instant {
        *self
            .attr_intern_gc_deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + ATTR_INTERN_GC_INTERVAL)
    }

    /// EVPN export staging interns policy output, so a committed row that
    /// replaces or removes another can leave a set only the table holds.
    /// Reclaim those on the amortized schedule receipts use, and refresh the
    /// gauge for the sets the export batch inserted.
    fn settle_export_attr_gc(&mut self, displaced: usize) {
        self.defer_attr_gc(displaced);
        self.sync_attr_intern_gauge();
    }

    /// Refresh the global intern-table gauge without sweeping. Run after
    /// insert-only batches so growth is visible at every mutation seam
    /// (a gauge a scenario never updates cannot gate anything).
    fn sync_attr_intern_gauge(&self) {
        self.metrics
            .set_rib_attr_intern_global_size(gauge_val(self.attr_intern.len()));
    }
}

/// A fixed per-peer outbound row credit for the whole test suite
/// (`RUSTBGPD_TEST_OUTBOUND_ROW_CREDIT`), so every RIB test, the oracles
/// included, can run with refusals that the default credit never reaches.
#[cfg(test)]
fn test_outbound_row_credit() -> Option<usize> {
    std::env::var("RUSTBGPD_TEST_OUTBOUND_ROW_CREDIT")
        .ok()
        .and_then(|rows| rows.parse().ok())
}

#[cfg(test)]
impl Drop for RibManager {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.scan_stale_counters(true);
        }
    }
}

impl RibManager {
    /// Create a new RIB manager with the given update channel and optional export policy.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "constructor initializes the manager's deliberately centralized actor state"
    )]
    pub fn new(
        rx: mpsc::Receiver<RibUpdate>,
        query_rx: mpsc::Receiver<RibUpdate>,
        export_policy: Option<PolicyChain>,
        cluster_id: Option<Ipv4Addr>,
        metrics: BgpMetrics,
    ) -> Self {
        let (route_events_tx, _) = broadcast::channel(4096);
        metrics.set_route_event_history_capacity(
            i64::try_from(ROUTE_EVENT_HISTORY_CAPACITY).unwrap_or(i64::MAX),
        );
        metrics.set_route_event_history_depth(0);
        // EVPN broadcast — same capacity as the unicast channel.
        // Slow EVPN subscribers receive `Lagged(_)`; the daemon's
        // originator falls back to `repoll_rib` per ADR-0054 §6's
        // level-triggered model. Capacity here only needs to ride
        // through transient bursts (mobility storms, FRR-side
        // re-advertisement on session up).
        let (evpn_events_tx, _) = broadcast::channel(4096);
        // Read the test-only ingest stall once at construction
        // (RIB-manager startup); unset in production.
        let test_ingest_stall_env = match std::env::var(TEST_INGEST_STALL_ENV) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                warn!("ignoring non-unicode {TEST_INGEST_STALL_ENV}");
                None
            }
        };
        let test_ingest_stall = test_ingest_stall_override(test_ingest_stall_env.as_deref());
        if let Some(stall) = test_ingest_stall {
            warn!(
                stall_ms = u64::try_from(stall.as_millis()).unwrap_or(u64::MAX),
                "{TEST_INGEST_STALL_ENV} active: stalling every RoutesReceived batch \
                 (ADR-0078 fault injection — test use only, never set in production)"
            );
        }
        let test_panic_on_peer_up_env = match std::env::var(TEST_PANIC_ON_PEER_UP_ENV) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                warn!("ignoring non-unicode {TEST_PANIC_ON_PEER_UP_ENV}");
                None
            }
        };
        let test_panic_on_peer_up =
            test_panic_on_peer_up_override(test_panic_on_peer_up_env.as_deref());
        if test_panic_on_peer_up {
            warn!(
                "{TEST_PANIC_ON_PEER_UP_ENV} active: panicking on PeerUp \
                 (fail-stop supervision fault injection — test use only)"
            );
        }
        let pending_group_admitted = update_groups::admitted_recovery::AdmittedRecovery::new();
        metrics.set_update_group_recovery_limit_bytes(
            i64::try_from(update_groups::admitted_recovery::PEER_LIMIT_BYTES).unwrap_or(i64::MAX),
            i64::try_from(update_groups::admitted_recovery::DAEMON_LIMIT_BYTES).unwrap_or(i64::MAX),
        );
        metrics.set_update_group_recovery_entries(0);
        metrics.set_update_group_recovery_bytes(
            i64::try_from(pending_group_admitted.bytes()).unwrap_or(i64::MAX),
        );
        metrics.set_update_group_recovery_peak_bytes(
            i64::try_from(pending_group_admitted.peak_bytes()).unwrap_or(i64::MAX),
        );
        Self {
            ribs: HashMap::new(),
            attr_intern: crate::attr_intern::AttrInternTable::new(),
            export_intern: distribution::ExportIntern::default(),
            export_admission: distribution::ExportAdmission::default(),
            attr_intern_gc_displaced: 0,
            attr_intern_gc_deadline: None,
            unicast_prefix_peers: UnicastPrefixPeers::default(),
            loc_rib: LocRib::new(),
            evpn_dataplane_generation: 0,
            evpn_dataplane_route_count: 0,
            #[cfg(test)]
            evpn_dataplane_query_row_visits: 0,
            #[cfg(test)]
            dataplane_page_announcer_visits: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            dataplane_page_sibling_visits: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            dataplane_exact_cancel_after_visits: std::sync::atomic::AtomicUsize::new(0),
            adj_ribs_out: HashMap::new(),
            outbound_prefix_limits: HashMap::new(),
            outbound_limit_control: outbound_prefix_limits::OutboundLimitControl::default(),
            outbound_peers: HashMap::new(),
            peer_metric_series: HashMap::new(),
            outbound_credit: HashMap::new(),
            // A test-only override; production sizes the credit itself.
            outbound_row_credit_override: {
                #[cfg(test)]
                let rows = test_outbound_row_credit();
                #[cfg(not(test))]
                let rows = None;
                rows
            },
            outbound_closing: false,
            outbound_closed: None,
            outbound_latch_released: Arc::default(),
            #[cfg(test)]
            outbound_stagings: HashMap::new(),
            owing_peers: BTreeSet::new(),
            owing_cursor: None,
            joining_peer: None,
            joined_pages: None,
            owed_resume: OwedResume::Wait,
            owed_rows: Default::default(),
            owed_evpn_rows: outbound_owing::OwedRows::default(),
            owed_vpn_rows: Box::default(),
            owed_flowspec_rows: Box::default(),
            owed_bgpls_rows: Box::default(),
            owed_row_evicted: HashSet::new(),
            held_rebuilds: Default::default(),
            owing_theta_floor: None,
            #[cfg(test)]
            owing_log: HashMap::new(),
            flush_poll_budget: initial_flush_poll_budget(),
            service_deadline: None,
            service_interval: FLUSH_POLL_BUDGET,
            actor_suspended: Arc::default(),
            outbound_session_ids: HashMap::new(),
            live_sessions: HashMap::new(),
            retention_owner: HashMap::new(),
            stale_suppliers: HashMap::new(),
            superseded_session: HashMap::new(),
            evpn_feed_receipt_count: 0,
            pending_peer_export_context: PendingSessionMap::default(),
            pending_peer_withheld_families: PendingSessionMap::default(),
            pending_peer_rs_control: PendingSessionMap::default(),
            pending_peer_export_encoders: PendingSessionMap::default(),
            pending_peer_export_counters: PendingSessionMap::default(),
            pending_peer_gr_context: PendingSessionMap::default(),
            pending_peer_bmp_in_post_context: PendingSessionMap::default(),
            pending_peer_source_context: PendingSessionMap::default(),
            dampening_history: dampening_history::DampeningHistoryState::default(),
            pending_peer_policy_context: PendingSessionMap::default(),
            peer_export_encoders: HashMap::new(),
            peer_unexportable: HashMap::new(),
            refused_path_id_max: 0,
            refused_labeled_path_id_max: 0,
            #[cfg(test)]
            grouped_advertised_count_calls: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            evpn_complete_feed_builds: 0,
            #[cfg(test)]
            evpn_build_refused_feeds: false,
            // ADR-0136: publishes the first roster, creating the global
            // fallback's counters.
            export_chains: export_chains::ExportChains::new(export_policy),
            peer_sendable_families: HashMap::new(),
            outbound_roster_generation: 0,
            export_settings_generation: 0,
            peer_advertised_llgr_families: HashMap::new(),
            peer_is_ebgp: HashMap::new(),
            peer_is_rr_client: HashMap::new(),
            peer_local_roles: HashMap::new(),
            peer_otc_blocked: HashMap::new(),
            pending_otc_blocked: HashMap::new(),
            peer_orr_vantage: HashMap::new(),
            orr: Box::default(),
            orr_page_topology: None,
            #[cfg(test)]
            orr_page_topology_builds: 0,
            cluster_id,
            export_reload_holds: BTreeSet::new(),
            dirty_peers: BTreeSet::new(),
            dirty_since: HashMap::new(),
            held_policy_since: HashMap::new(),
            dirty_resync_cursor: None,
            pending_inbound_refresh: BTreeMap::new(),
            pending_inbound_refresh_cursor: None,
            force_outbound_peers: HashSet::new(),
            eor: eor_hold::EorObligations::default(),
            pending_refresh: HashMap::new(),
            pending_refresh_suppress_eor: HashSet::new(),
            deferred_refresh_cursor: None,
            pending_initial_registrations: VecDeque::new(),
            initial_member_replays: Box::default(),
            first_group_build: None,
            authoritative_reload: None,
            paced_policy_destination: None,
            optional_destination_retirement: None,
            #[cfg(any(test, feature = "history-pages"))]
            first_group_build_min_routes: INITIAL_DUMP_DEFER_MIN_ROUTES,
            #[cfg(test)]
            cold_build_last_prefix: None,
            registration_wait_sample_at: None,
            initial_dump_defer_min_routes: INITIAL_DUMP_DEFER_MIN_ROUTES,
            refresh_in_progress: HashMap::new(),
            refresh_deadlines: graceful_restart::DeadlineMap::default(),
            refresh_stale_routes: HashMap::new(),
            refresh_stale_flowspec: HashMap::new(),
            refresh_stale_evpn: HashMap::new(),
            refresh_stale_bgpls: HashMap::new(),
            refresh_stale_vpn: HashMap::new(),
            refresh_stale_labeled: HashMap::new(),
            refresh_stale_rtc: HashMap::new(),
            refresh_stale_counts: HashMap::new(),
            gr_peers: HashMap::new(),
            gr_stale_deadlines: retention_deadlines::RetentionDeadlines::default(),
            gr_stale_timers: HashMap::new(),
            llgr_peers: HashMap::new(),
            llgr_stale_deadlines: retention_deadlines::RetentionDeadlines::default(),
            llgr_expired_before_sync: HashMap::new(),
            llgr_peer_config: HashMap::new(),
            peer_add_path_send_limits: HashMap::new(),
            peer_per_client_best: HashSet::new(),
            peer_interpret_rfc1997: HashMap::new(),
            peer_rs_control: HashMap::new(),
            peer_add_path_send_families: HashMap::new(),
            peer_orf_filters: HashMap::new(),
            slow_isolated_peers: HashSet::new(),
            slow_handoff: None,
            waiting_slow: VecDeque::new(),
            peer_rt_membership: HashMap::new(),
            peer_orf_pending: HashMap::new(),
            peer_may_hold_stale: HashSet::new(),
            orf_eor_hold: graceful_restart::DeadlineMap::default(),
            orf_eor_cap_passed: HashSet::new(),
            eor_grace: HashMap::new(),
            eor_grace_deadlines: graceful_restart::DeadlineMap::default(),
            eor_replay: eor_grace::ReplayWait::default(),
            eor_sources: None,
            fib_restart: None,
            planned_restart_deadline: None,
            flowspec_validation_grace: None,
            selection_deferral: None,
            selection_release_staging: None,
            unicast_release: selection_deferral::UnicastReleases::default(),
            release_readiness_count: None,
            deferred_selection_keys: selection_deferral::DeferredSelectionKeys::default(),
            selection_deferred_refresh: HashMap::new(),
            peer_asn: HashMap::new(),
            peer_group: HashMap::new(),
            conditional_advertisements:
                conditional_advertisement::ConditionalAdvertisementTracker::default(),
            peer_group_version: Some(initial_route_page_version()),
            peer_bgp_id: HashMap::new(),
            update_groups: update_groups::UpdateGroupRegistry::default(),
            group_ribs: BTreeMap::new(),
            pending_regroup_baseline: HashMap::new(),
            pending_extra_withdraws: HashMap::new(),
            hold_exempt_withdrawn: BTreeMap::new(),
            helper_stale_hold_ends: 0,
            release_helper_retirement: None,
            helper_retired: Vec::new(),
            helper_rows_left: None,
            helper_retry_after: None,
            helper_stale_exempt: BTreeMap::new(),
            pending_group_admitted,
            evpn_recovery: update_groups::recovery_provenance::EvpnRecoveryProvenance::new(),
            evpn_recovery_reset: None,
            evpn_table_stamp: 0,
            evpn_marker_cursor: None,
            paced_member_costs: None,
            #[cfg(test)]
            paced_elapsed_for_test: None,
            #[cfg(test)]
            paced_recompute_for_test: None,
            #[cfg(feature = "bench-internals")]
            bench_evpn_group_ownership: false,
            #[cfg(feature = "bench-internals")]
            departure_probe: None,
            #[cfg(test)]
            test_force_ungrouped: false,
            #[cfg(any(test, feature = "bench-internals"))]
            full_pass_path: FullPassPath::Group,
            #[cfg(test)]
            join_cohort_tag_scans: 0,
            #[cfg(test)]
            refused_replacement_salvage_visits: 0,
            #[cfg(test)]
            dataset_full_table_scans: 0,
            #[cfg(test)]
            vpn_group_member_emits: 0,
            #[cfg(test)]
            vpn_member_deferral_warnings: 0,
            #[cfg(test)]
            per_peer_deferral_warnings: 0,
            #[cfg(test)]
            dirty_resync_commits: 0,
            #[cfg(test)]
            test_force_exact_export_slow_path: false,
            #[cfg(test)]
            test_exact_export_fast_path_hits: 0,
            #[cfg(test)]
            test_exact_export_full_prune_calls: 0,
            #[cfg(test)]
            test_exact_export_liveness_reads: 0,
            #[cfg(test)]
            test_exact_export_liveness_row_visits: std::sync::atomic::AtomicU64::new(0),
            #[cfg(any(test, feature = "bench-internals"))]
            policy_transition_stats: PolicyTransitionStats::default(),
            #[cfg(test)]
            authoritative_transition_receipts: Vec::new(),
            #[cfg(any(test, feature = "bench-internals"))]
            adj_rib_out_commit_stats: AdjRibOutCommitStats::default(),
            local_as: None,
            vrp_table: None,
            validation_walk: None,
            down_next_hops: None,
            next_hop_tracking: None,
            waiting_validation: None,
            aspa_table: None,
            route_events_tx,
            // The first subscription allocates the full channel.
            fib_candidate_changes_tx: broadcast::channel(1).0,
            vpn_best_changes_tx: None,
            policy_filtered_routes: HashMap::new(),
            denials_told: denials_told::DenialsTold::default(),
            export_policy_counters: HashMap::new(),
            route_event_history: VecDeque::new(),
            next_route_event_id: 1,
            route_event_id_exhausted: false,
            evpn_events_tx,
            evpn_route_event_history: VecDeque::new(),
            next_evpn_route_event_seq: 1,
            bmp_tx: None,
            bmp_loc_rib_loss: None,
            bmp_loc_rib_drop_log: rustbgpd_telemetry::LogThrottles::default(),
            bmp_in_post_tx: None,
            bmp_in_post_loss: None,
            bmp_in_post_drop_log: rustbgpd_telemetry::LogThrottles::default(),
            bmp_in_post_peers: HashMap::new(),
            metrics,
            rx,
            query_rx,
            parked_general: None,
            release_general_reads: VecDeque::new(),
            release_primary_reads: VecDeque::new(),
            readiness_rx: None,
            summary_rx: None,
            replacement_summary_groups: None,
            replacement_readiness: None,
            #[cfg(test)]
            replacement_readiness_test_hook: None,
            #[cfg(test)]
            actor_turn_check: None,
            #[cfg(test)]
            full_restart_entry: false,
            #[cfg(any(test, feature = "history-pages"))]
            retention_page_rows: ROUTES_RECEIVED_CHUNK_SIZE,
            #[cfg(test)]
            marker_retry_test_hook: None,
            #[cfg(test)]
            test_replay_slots_after_accept: None,
            #[cfg(test)]
            test_primary_update_hook: None,
            #[cfg(test)]
            test_admission_hook: None,
            #[cfg(feature = "bench-internals")]
            group_capture_observer: None,
            #[cfg(feature = "history-pages")]
            history_page: None,
            slow_actor_turn_log: actor_turn::SlowActorTurnLog::default(),
            #[cfg(test)]
            replacement_readiness_receipts: Vec::new(),
            pending_route_batches: VecDeque::new(),
            source_departure: None,
            #[cfg(test)]
            departure_units_this_turn: 0,
            dispatching_ingest_permits: smallvec::SmallVec::new(),
            pending_evpn_fanout: None,
            flowspec_validation: Box::default(),
            pending_clean_policy_transition: None,
            authoritative_source_batch: None,
            post_commit_query_trace: None,
            pending_destination_prestage: None,
            prepared_destination: None,
            prepared_clean_batch: None,
            prestaged_inventory: None,
            pending_exact_export_withdrawals: HashSet::new(),
            pending_distribute_changed: HashSet::new(),
            pending_distribute_affected: HashSet::new(),
            distribution_window: distribution::DistributionWindow::default(),
            distribution_window_limits: distribution::DistributionWindowLimits::default(),
            expiry_cutoffs: ExpiryCutoffs::default(),
            stale_expiry: None,
            first_group_commit_remaining: None,
            first_group_deferred_intents: VecDeque::new(),
            first_group_held_head: first_group_order::HeldHead::Open,
            parked: parked_primaries::ParkedPrimaries::default(),
            orr_rebuild_owed_updates: 0,
            route_page_table_version: Some(initial_route_page_version()),
            route_page_advertised_version: Some(initial_route_page_version()),
            unicast_release_edges: [None; 2],
            flowspec_page_table_version: Some(initial_route_page_version()),
            flowspec_page_advertised_version: Some(initial_route_page_version()),
            test_ingest_stall,
            injection_leases: Arc::new(crate::injection_lease::InjectionLeases::new()),
            lease_metric_owners: HashSet::new(),
            injected_owners: HashMap::new(),
            owner_keys: HashMap::new(),
            local_evpn_owners: HashMap::new(),
            test_panic_on_peer_up: test_panic_on_peer_up.then_some(()),
        }
    }

    /// Select eager Loc-RIB prefix indexing for bounded internal dataplane
    /// pages. The mode must be chosen before the manager contains any unicast
    /// route; this avoids a synchronous index rebuild at cutover time.
    ///
    /// # Panics
    ///
    /// Panics if any Adj-RIB-In or Loc-RIB unicast route is already present.
    #[must_use]
    pub fn with_eager_dataplane_prefix_index(mut self) -> Self {
        assert!(
            self.loc_rib.is_empty() && self.ribs.is_empty(),
            "eager dataplane prefix indexing must be selected on an empty RIB manager"
        );
        assert!(
            self.loc_rib.enable_dataplane_prefix_index(),
            "eager dataplane prefix indexing requires pristine index state"
        );
        self
    }

    /// Run every unbounded dataset re-evaluation as the per-member full
    /// resync, which marks each target dirty: the mass-dirty seed of the
    /// recovery-memory harness and the cost of the fallback path.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn with_member_full_pass(mut self) -> Self {
        self.full_pass_path = FullPassPath::Member;
        self
    }

    /// Configure the local BGP ASN for RFC 6811 §2 origin validation of
    /// empty-`AS_PATH` routes (locally injected routes and RIB revalidation).
    #[must_use]
    pub fn with_local_as(mut self, local_as: u32) -> Self {
        self.local_as = Some(local_as);
        self
    }

    /// Choose whether validation states take part in unicast selection
    /// (`[rpki] rank_by_validation`). Fixed at startup, like the caches.
    ///
    /// # Panics
    ///
    /// Panics if the Loc-RIB already holds a unicast route.
    #[must_use]
    pub fn with_validation_ranking(mut self, ranking: crate::best_path::ValidationRanking) -> Self {
        self.loc_rib.set_validation_ranking(ranking);
        self
    }

    /// Install the dedicated type-narrow RIB readiness-query receiver.
    #[must_use]
    pub fn with_readiness_queries(
        mut self,
        readiness_rx: mpsc::Receiver<RibReadinessQuery>,
    ) -> Self {
        self.readiness_rx = Some(readiness_rx);
        self
    }

    /// Install nonblocking reset admission to the existing session lifecycle
    /// owner. Exhausted EVPN recovery remains unsettled until that generation
    /// leaves; successful callback admission is not a completed reset receipt.
    #[must_use]
    pub fn with_evpn_recovery_reset_handler(
        mut self,
        handler: crate::update::EvpnRecoveryResetFn,
    ) -> Self {
        self.evpn_recovery_reset = Some(handler);
        self
    }

    /// Outbound export/replacement does not change Loc-RIB cardinality. Keep that exact
    /// actor-owned invariant while readiness acknowledgements and optional
    /// frozen operator summaries interleave.
    fn with_replacement_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let installed = self.begin_replacement_readiness();
        let result = work(self);
        self.finish_readiness_owner(installed);
        result
    }

    fn begin_replacement_readiness(&mut self) -> bool {
        if let Some(pending) = &self.pending_clean_policy_transition {
            self.begin_readiness_owner_kind(pending.elapsed(), ReadinessOwnerKind::PolicyTransition)
        } else {
            self.begin_readiness_owner_kind(
                std::time::Duration::ZERO,
                ReadinessOwnerKind::Replacement,
            )
        }
    }

    fn with_export_policy_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let age = self.pending_clean_policy_transition.as_ref().map_or(
            std::time::Duration::ZERO,
            distribution::PendingCleanPolicyTransition::elapsed,
        );
        self.with_replacement_readiness_age(age, work)
    }

    fn with_replacement_readiness_age<T>(
        &mut self,
        age: std::time::Duration,
        work: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.with_readiness_owner(age, false, work)
    }

    /// Selection retains exclusive actor ownership and its existing gate/EoR
    /// order. Only its dedicated readiness lane can observe completed route
    /// mutations; replacement owners continue to use their frozen count.
    fn with_selection_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        with_executor_handoff(|| self.with_readiness_owner(std::time::Duration::ZERO, true, work))
    }

    /// End changing-count teardown before detached-table and attribute cleanup.
    fn with_peer_teardown_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        with_executor_handoff(|| self.with_peer_teardown_page_readiness(work))
    }

    /// [`Self::with_peer_teardown_readiness`] for one bounded page, which
    /// keeps its worker.
    fn with_peer_teardown_page_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let age = self.pending_clean_policy_transition.as_ref().map_or(
            std::time::Duration::ZERO,
            distribution::PendingCleanPolicyTransition::elapsed,
        );
        let installed = self.begin_readiness_owner_kind(age, ReadinessOwnerKind::PeerTeardown);
        let result = work(self);
        // An enclosing replacement freezes its count during selection. Once
        // teardown finishes, its next checkpoint must see the completed view.
        if !installed && let Some(owner) = &self.replacement_readiness {
            owner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .count = self.completed_loc_rib_count();
        }
        self.finish_readiness_owner(installed);
        result
    }

    /// Table-sized work inside ordinary ingest, which holds no owner and so
    /// leaves every checkpoint inert: take the lane for the work, so its
    /// checkpoints serve, and hand the executor off, so a probe woken by a
    /// reply can run before the actor returns. Inside an owner this adds
    /// nothing.
    fn with_ingest_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        if self.replacement_readiness.is_some() {
            return work(self);
        }
        let age = self.pending_clean_policy_transition.as_ref().map_or(
            std::time::Duration::ZERO,
            distribution::PendingCleanPolicyTransition::elapsed,
        );
        with_executor_handoff(|| {
            let installed = self.begin_readiness_owner_kind(age, ReadinessOwnerKind::Ingest);
            let result = work(self);
            self.finish_readiness_owner(installed);
            result
        })
    }

    fn with_readiness_owner<T>(
        &mut self,
        age: std::time::Duration,
        selection_release: bool,
        work: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let installed = self.begin_readiness_owner(age, selection_release);
        let result = work(self);
        self.finish_readiness_owner(installed);
        result
    }

    /// Nested work retains the existing owner's exact identity and age.
    fn begin_readiness_owner(&mut self, age: std::time::Duration, selection_release: bool) -> bool {
        self.begin_readiness_owner_kind(
            age,
            if selection_release {
                ReadinessOwnerKind::SelectionRelease
            } else {
                ReadinessOwnerKind::PolicyTransition
            },
        )
    }

    fn begin_readiness_owner_kind(
        &mut self,
        age: std::time::Duration,
        kind: ReadinessOwnerKind,
    ) -> bool {
        if self.replacement_readiness.is_some() {
            return false;
        }
        let entered = tokio::time::Instant::now();
        let started = self
            .authoritative_reload
            .as_ref()
            .map_or_else(|| entered - age, |reload| reload.started);
        self.replacement_readiness = Some(Arc::new(ReplacementReadinessContext {
            live_waiting: AtomicBool::new(false),
            wake: Arc::new(ReadinessWake {
                pending: AtomicBool::new(true),
            }),
            state: Mutex::new(ReplacementReadiness {
                summaries: None,
                #[cfg(feature = "bench-internals")]
                capacities: HashMap::new(),
                #[cfg(test)]
                observer: self.replacement_readiness_test_hook.clone(),
                rx: self.readiness_rx.take(),
                metrics: self.metrics.clone(),
                count: self.completed_loc_rib_count(),
                kind,
                transition_age: self.authoritative_reload.is_some()
                    || (self.pending_clean_policy_transition.is_some()
                        && matches!(
                            kind,
                            ReadinessOwnerKind::Ingest | ReadinessOwnerKind::PeerTeardown
                        )),
                started,
                last_service: tokio::time::Instant::now(),
                budget: self.flush_poll_budget.min(FLUSH_POLL_BUDGET),
                #[cfg(any(test, feature = "bench-internals"))]
                last_opportunity: tokio::time::Instant::now(),
                #[cfg(any(test, feature = "bench-internals"))]
                max_gap: std::time::Duration::ZERO,
                #[cfg(any(test, feature = "bench-internals"))]
                serviced: 0,
                #[cfg(feature = "bench-internals")]
                retirement: bench_support::RetirementReadiness::new(entered),
            }),
        }));
        self.replacement_checkpoint(true);
        if kind != ReadinessOwnerKind::Ingest {
            self.record_replacement_capacities();
        }
        true
    }

    /// Call after all temporary checkpoint handles have left the work frame.
    fn finish_readiness_owner(&mut self, installed: bool) {
        if !installed {
            return;
        }
        let ingest = self.replacement_readiness.as_ref().is_some_and(|context| {
            context
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .kind
                == ReadinessOwnerKind::Ingest
        });
        if !ingest {
            self.record_replacement_capacities();
        }
        self.replacement_checkpoint_at("terminal_cleanup", true);
        let context = self
            .replacement_readiness
            .take()
            .expect("replacement scope retains its readiness context");
        debug_assert_eq!(
            Arc::strong_count(&context),
            1,
            "readiness callback escaped its command frame"
        );
        let mut readiness = context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert_eq!(readiness.count, self.completed_loc_rib_count());
        self.readiness_rx = readiness.rx.take();
        #[cfg(feature = "bench-internals")]
        readiness
            .retirement
            .finish(readiness.max_gap, readiness.budget);
        #[cfg(all(feature = "bench-internals", not(test)))]
        if !ingest {
            info!(target: "replacement_readiness", count = readiness.count,
            elapsed_us = readiness.started.elapsed().as_micros(),
            max_gap_us = readiness.max_gap.as_micros(), serviced = readiness.serviced,
            "replacement readiness scope finished");
            #[cfg(all(feature = "bench-internals", not(test)))]
            for (name, (len, capacity, slots)) in &readiness.capacities {
                info!(target: "replacement_capacity", name, max_len = len, max_capacity = capacity,
                max_raw_slots = slots, "replacement capacity maximum");
            }
        }
        #[cfg(test)]
        {
            self.replacement_readiness_receipts
                .push(ReplacementReadinessReceipt {
                    kind: readiness.kind,
                    count: readiness.count,
                    elapsed: readiness.started.elapsed(),
                    max_gap: readiness.max_gap,
                    serviced: readiness.serviced,
                });
        }
    }

    /// Call only after a complete prefix mutation, before any checkpoint can
    /// answer from the new selection. Never alter a frozen replacement owner.
    fn selection_readiness_checkpoint(&self) {
        if let Some(context) = &self.replacement_readiness {
            let mut context = context
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(
                context.kind,
                ReadinessOwnerKind::Replacement | ReadinessOwnerKind::PolicyTransition
            ) {
                return;
            }
            context.count = self.completed_loc_rib_count();
        }
        self.replacement_checkpoint_at("selection_recompute", false);
    }

    fn replacement_checkpoint_at(&self, stage: &'static str, force: bool) {
        checkpoint_with_summary_reader(&self.replacement_readiness, Some(stage), force, Some(self));
    }

    fn replacement_checkpoint(&self, force: bool) {
        checkpoint_with_summary_reader(&self.replacement_readiness, None, force, Some(self));
    }

    /// Aggregate capacity evidence within the owning command, never per route.
    fn replacement_capacity(&self, name: &'static str, len: usize, capacity: usize) {
        self.replacement_storage_shape(name, len, capacity, 0);
    }

    fn replacement_storage_shape(
        &self,
        name: &'static str,
        len: usize,
        capacity: usize,
        slots: usize,
    ) {
        #[cfg(feature = "bench-internals")]
        if let Some(context) = &self.replacement_readiness {
            let mut context = context
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let maximum = context.capacities.entry(name).or_default();
            maximum.0 = maximum.0.max(len);
            maximum.1 = maximum.1.max(capacity);
            maximum.2 = maximum.2.max(slots);
        }
        #[cfg(not(feature = "bench-internals"))]
        let _ = (self, name, len, capacity, slots);
    }

    fn record_replacement_capacities(&self) {
        #[cfg(not(feature = "bench-internals"))]
        let _ = self;
        #[cfg(feature = "bench-internals")]
        if self.replacement_readiness.is_some() {
            for group in self.group_ribs.values() {
                let (len, slots, capacity) = group.table.bench_unicast_storage_shape();
                self.replacement_storage_shape("group_unicast", len, capacity, slots);
                let (len, capacity) = group.bench_otc_storage_shape();
                self.replacement_capacity("group_otc", len, capacity);
            }
            for table in self.adj_ribs_out.values() {
                let (len, slots, capacity) = table.bench_unicast_storage_shape();
                self.replacement_storage_shape("private_unicast", len, capacity, slots);
            }
            for baseline in self.pending_regroup_baseline.values() {
                self.replacement_capacity(
                    "pending_baseline",
                    baseline.unicast.len(),
                    baseline.unicast.capacity(),
                );
            }
            for pending in self.pending_otc_blocked.values() {
                self.replacement_capacity("pending_otc", pending.len(), pending.capacity());
            }
        }
    }

    /// Test-only ADR-0078 fault injection: sleep before handling a
    /// `RoutesReceived` batch popped from the primary channel. The
    /// sleep happens *after* the recv and *before* `handle_update`, so
    /// the channel's remaining slots stay occupied by session-task
    /// sends for the whole stall — exactly the saturation shape the
    /// M63 interop smoke needs. No-op (one `is_some()` check) unless
    /// [`TEST_INGEST_STALL_ENV`] was set at construction.
    async fn maybe_stall_test_ingest(&self, update: &RibUpdate) {
        if let Some(stall) = self.test_ingest_stall
            && matches!(
                update.unmetered(),
                RibUpdate::RoutesReceived { .. } | RibUpdate::WireRoutesReceived(_)
            )
        {
            debug!(
                stall_ms = u64::try_from(stall.as_millis()).unwrap_or(u64::MAX),
                "test ingest stall before RoutesReceived batch"
            );
            tokio::time::sleep(stall).await;
        }
    }

    /// Install the RFC 9069 Loc-RIB BMP tap. Called at startup by the
    /// daemon binary when at least one BMP collector monitors the
    /// `loc_rib` view; left `None` otherwise so non-monitored
    /// deployments pay nothing for PDU synthesis.
    #[must_use]
    pub fn with_bmp_tx(mut self, bmp_tx: mpsc::Sender<rustbgpd_bmp::BmpEvent>) -> Self {
        self.bmp_tx = Some(bmp_tx);
        self
    }

    /// Pair the Loc-RIB tap with the manager's out-of-band resync signal.
    #[must_use]
    pub fn with_bmp_loc_rib_loss(mut self, loss: Arc<tokio::sync::Notify>) -> Self {
        self.bmp_loc_rib_loss = Some(loss);
        self
    }

    /// Install the post-policy Adj-RIB-In BMP tap. Called at startup when
    /// at least one collector monitors `rib_in_post`; left `None` otherwise.
    #[must_use]
    pub fn with_bmp_in_post_tx(mut self, bmp_tx: mpsc::Sender<rustbgpd_bmp::BmpEvent>) -> Self {
        self.bmp_in_post_tx = Some(bmp_tx);
        self
    }

    /// Pair the post-policy Adj-RIB-In tap with its resync signal.
    #[must_use]
    pub fn with_bmp_in_post_loss(mut self, loss: Arc<tokio::sync::Notify>) -> Self {
        self.bmp_in_post_loss = Some(loss);
        self
    }

    /// Install or replace the live BMP event taps. A stream absent from the
    /// update is disconnected and releases the framing it owned; re-enabling
    /// rebuilds framing from `SetLiveBmpContext` or a new session's `PeerUp`.
    fn handle_set_bmp_sources(
        &mut self,
        loc_rib: Option<(
            mpsc::Sender<rustbgpd_bmp::BmpEvent>,
            Arc<tokio::sync::Notify>,
        )>,
        rib_in_post: Option<(
            mpsc::Sender<rustbgpd_bmp::BmpEvent>,
            Arc<tokio::sync::Notify>,
        )>,
    ) {
        let (bmp_tx, bmp_loss) = match loc_rib {
            Some((tx, loss)) => (Some(tx), Some(loss)),
            None => (None, None),
        };
        self.bmp_tx = bmp_tx;
        self.bmp_loc_rib_loss = bmp_loss;
        let (post_tx, post_loss) = match rib_in_post {
            Some((tx, loss)) => (Some(tx), Some(loss)),
            None => (None, None),
        };
        self.bmp_in_post_tx = post_tx;
        self.bmp_in_post_loss = post_loss;
        if self.bmp_in_post_tx.is_none() {
            self.bmp_in_post_peers.clear();
            self.pending_peer_bmp_in_post_context = PendingSessionMap::default();
            for sessions in self.live_sessions.values_mut() {
                for record in sessions {
                    record.bmp_in_post_context = None;
                }
            }
        }
    }

    /// Install or replace the post-policy BMP framing of an established
    /// session while post-policy monitoring is enabled. A stale or
    /// unregistered session is ignored; a displaced live session updates only
    /// its record so a collision failback restores it. A context for a
    /// session whose registration has not installed waits in that record for
    /// `register_active_session`.
    fn handle_set_live_bmp_context(
        &mut self,
        peer: PeerId,
        session_id: u64,
        context: crate::update::PeerBmpRibInPostContext,
    ) {
        if !self.bmp_in_post_wanted() {
            return;
        }
        let current = self.current_session_id(peer) == Some(session_id);
        let registered = self.outbound_session_ids.get(&peer) == Some(&session_id)
            || (self.pending_initial_registrations.contains(&peer)
                && self
                    .source_departure
                    .as_ref()
                    .is_none_or(|departure| departure.source != peer));
        let Some(record) = self.live_sessions.get_mut(&peer).and_then(|sessions| {
            sessions
                .iter_mut()
                .find(|record| record.session_id == session_id)
        }) else {
            return;
        };
        record.bmp_in_post_context = Some(context.clone());
        if current && registered {
            self.metrics.seed_bmp_rib_source_drops(&peer.label());
            self.bmp_in_post_peers.insert(peer, context);
        }
    }

    /// Install the startup-frozen RFC 4724 restarting-speaker waiter roster.
    /// Called before the actor starts; cold starts leave the gate absent.
    #[must_use]
    pub fn with_selection_deferral(mut self, config: SelectionDeferralConfig) -> Self {
        self.selection_deferral = selection_deferral::SelectionDeferral::new(config, &self.metrics);
        if self.planned_restart_deadline.is_none() {
            self.planned_restart_deadline = self
                .selection_deferral
                .as_ref()
                .and_then(selection_deferral::SelectionDeferral::deadline);
        }
        self.update_selection_inventory_index();
        self.initialize_release_peers();
        self.initialize_selection_marker_peers();
        self.publish_fib_restart();
        self
    }

    /// Seed the startup conditional-advertisement install (ADR-0137) before
    /// the actor starts, so no session can register ahead of its gate.
    /// Definitions start `pending`. Install after
    /// [`Self::with_selection_deferral`] so RFC 4724 deferral holds them.
    #[must_use]
    pub fn with_conditional_advertisements(mut self, set: ConditionalAdvertisementSet) -> Self {
        let _ = self.handle_install_conditional_advertisements(set, &[]);
        self
    }

    #[must_use]
    /// L2VPN/EVPN session counts and End-of-RIB sync, from the newest live
    /// session record per peer.
    fn evpn_sessions_sync(&self) -> crate::update::EvpnSessionsSync {
        let evpn = (Afi::L2Vpn, Safi::Evpn);
        // The newest live record is the one registration uses; an older
        // collision-window record cannot vouch for it.
        let peers: Vec<bool> = self
            .live_sessions
            .values()
            .filter_map(|sessions| sessions.last())
            .filter(|s| s.sendable_families.contains(&evpn))
            .map(|s| s.evpn_end_of_rib)
            .collect();
        // Peers retaining L2VPN/EVPN routes as GR or LLGR stale: the
        // overlay still forwards on them (ADR-0140 decision 2).
        let stale = self
            .gr_peers
            .keys()
            .chain(self.llgr_peers.keys())
            .collect::<HashSet<_>>()
            .into_iter()
            .filter(|peer| {
                self.gr_peers.get(*peer).is_some_and(|f| f.contains(&evpn))
                    || self
                        .llgr_peers
                        .get(*peer)
                        .is_some_and(|f| f.contains(&evpn))
            })
            .count();
        // GR selection deferral keeps EVPN Loc-RIB unchanged, so remote
        // Type 4 routes are not readable until it releases.
        crate::update::EvpnSessionsSync {
            established: peers.len(),
            stale,
            synced: !self.selection_deferred(evpn)
                && !peers.is_empty()
                && peers.iter().all(|&synced| synced),
        }
    }

    pub(super) fn selection_deferred(&self, family: (Afi, Safi)) -> bool {
        self.selection_deferral
            .as_ref()
            .is_some_and(|state| state.selection_deferred(family))
    }

    /// Whether any family is [`Self::selection_deferred`]: armed and not
    /// yet staged.
    pub(super) fn selection_deferred_any(&self) -> bool {
        self.selection_deferral
            .as_ref()
            .is_some_and(selection_deferral::SelectionDeferral::has_deferred_selection)
    }

    #[must_use]
    pub(super) fn selection_convergence_held(&self, family: (Afi, Safi)) -> bool {
        self.selection_deferral
            .as_ref()
            .is_some_and(|state| state.is_gated(family))
    }

    /// Whether an ORF-gated family's initial `EoR` toward `peer` waits for
    /// its gated table: the peer is a GR restarter, or it may still hold our
    /// routes stale, and the [`ORF_EOR_HOLD_CAP`] has not passed (a
    /// registration deferred past the cap dumps with no hold). A restarter
    /// completes its route selection at that `EoR` (RFC 4724 §4.1); a helper
    /// deletes the routes it still holds stale from us (§4.2).
    pub(super) fn orf_initial_eor_follows_table(&self, peer: PeerId) -> bool {
        !self.orf_eor_cap_passed.contains(&peer)
            && (self.gr_peers.contains_key(&peer) || self.peer_may_hold_stale.contains(&peer))
    }

    /// Whether `family`'s ROUTE-REFRESH from `peer` is already queued: the
    /// convergence hold deferred it, or it waits for a dirty peer's resync.
    fn orf_refresh_queued(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.selection_deferred_refresh
            .get(&family)
            .is_some_and(|queued| queued.contains(&peer))
            || self
                .pending_refresh
                .get(&peer)
                .is_some_and(|queued| queued.contains(&family))
    }

    /// Owe `family`'s initial `EoR` toward `peer` behind the table the
    /// peer's first refresh unlocks, arming the session's ORF cap if none is
    /// armed, so a peer that never refreshes still gets it. After the cap
    /// only a family whose refresh is already queued waits for its table;
    /// any other marker is owed without that hold, where only the
    /// selection, RTC or grace hold can still keep it.
    pub(super) fn defer_orf_initial_eor(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if self.orf_eor_cap_passed.contains(&peer) {
            if !self.orf_refresh_queued(peer, family) {
                self.owe_eor(peer, family);
                return;
            }
        } else if !self.orf_eor_hold.contains_key(&peer) {
            self.orf_eor_hold
                .insert(peer, tokio::time::Instant::now() + ORF_EOR_HOLD_CAP);
        }
        self.owe_eor_behind_orf_table(peer, family);
    }

    /// End `peer`'s ORF `EoR` hold at its cap: the markers of families the
    /// peer has not refreshed are released, without the table it never
    /// asked for. A family whose refresh already arrived keeps its marker
    /// for that response's table: one the convergence hold deferred, one
    /// queued for a dirty peer's resync, or one whose refused response
    /// waits for a retry (gate lifted).
    /// A selection or grace hold, or a dirty peer's resync, may still hold a
    /// released marker, as for other owed markers.
    fn release_orf_eor_hold(&mut self, peer: PeerId) {
        self.orf_eor_hold.remove(&peer);
        self.orf_eor_cap_passed.insert(peer);
        let released: Vec<(Afi, Safi)> = self
            .eor
            .families(peer)
            .filter(|&family| {
                self.eor.behind_orf_table(peer, family)
                    && !self.orf_refresh_queued(peer, family)
                    && self
                        .peer_orf_pending
                        .get(&peer)
                        .is_some_and(|gated| gated.contains(&family))
            })
            .collect();
        if released.is_empty() {
            self.refresh_eor_retry(peer);
            return;
        }
        info!(
            %peer,
            families = ?released,
            cap_secs = ORF_EOR_HOLD_CAP.as_secs(),
            "no ROUTE-REFRESH from peer within the cap — releasing its held ORF-gated End-of-RIB"
        );
        self.release_eor_orf_table(peer, released, eor_hold::EorTrigger::Release);
    }

    /// The families the RFC 4684 outbound membership gate filters.
    pub(super) fn rtc_gated_family(family: (Afi, Safi)) -> bool {
        family.1 == Safi::MplsVpn || family == (Afi::L2Vpn, Safi::Evpn)
    }

    /// `peer`'s RT membership is complete on the wire (its RT-Constrain
    /// `EoR`, or an `EoRR` closing an active window). Release the hold now,
    /// unless RT-Constrain selection is still deferred: membership is then
    /// rebuilt only when the deferral is staged or released, and the hold
    /// ends there instead, after the VPN/EVPN routes it admits.
    fn rtc_membership_complete(&mut self, peer: PeerId) {
        if self.selection_deferred(crate::route::RtcRibRouteKey::afi_safi()) {
            self.rt_membership_completed_while_deferred(peer);
        } else {
            self.release_eor_hold(
                peer,
                eor_hold::EorHold::RtMembership,
                eor_hold::EorTrigger::Release,
            );
        }
    }

    /// The nearest `EoR` hold deadline: an RFC 4684 §6 or ORF cap, a grace
    /// window, a route-source limit, or the end of the planned-restart window.
    fn next_eor_hold_deadline(&mut self) -> Option<tokio::time::Instant> {
        [
            self.eor.next_rt_membership_cap(),
            self.orf_eor_hold.min(),
            self.next_eor_grace_deadline(),
            self.next_eor_source_deadline(),
            self.planned_restart_deadline
                .filter(|_| self.flowspec_validation_enabled() || self.condition_window_open()),
            self.flowspec_validation_grace,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Expire the holds behind the shared timer whose deadline is at or
    /// before `due`, the time its cutoff was captured. The run loop drained
    /// the work queued before that time, which covers every hold due by then.
    /// Grace windows, RFC 4684 §6 caps and ORF caps after it wait for their
    /// own cutoff, so the work queued before them (such as the peer's
    /// RT-Constrain End-of-RIB or ROUTE-REFRESH) drains first.
    /// Each expiry releases its own hold only: a marker another reason
    /// still holds stays owed.
    fn expire_eor_holds(&mut self, due: tokio::time::Instant) {
        self.expire_eor_grace(due);
        self.expire_eor_sources(due);
        if self
            .planned_restart_deadline
            .is_some_and(|deadline| deadline <= due)
        {
            let followers = self.eor_followers(&eor_hold::UNICAST);
            let deadline = self.planned_restart_deadline.take().expect("due deadline");
            if self.flowspec_validation_enabled() {
                self.flowspec_validation_grace = Some(deadline + FLOWSPEC_EOR_VALIDATION_GRACE);
            }
            if !followers.is_empty() {
                self.eor.queue_released_markers(&followers);
                self.schedule_release_helper_retirement();
            }
        }
        if self
            .flowspec_validation_grace
            .take_if(|deadline| *deadline <= due)
            .is_some()
        {
            self.eor
                .queue_released_markers(&[Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::FlowSpec)));
            self.schedule_release_helper_retirement();
        }
        for peer in self.eor.rt_membership_caps_due(due) {
            info!(
                %peer,
                cap_secs = RTC_EOR_HOLD_CAP.as_secs(),
                "no RT-Constrain End-of-RIB from peer within the cap — sending held VPN/EVPN End-of-RIB"
            );
            self.release_eor_hold(
                peer,
                eor_hold::EorHold::RtMembership,
                eor_hold::EorTrigger::Release,
            );
        }
        let expired: Vec<PeerId> = self
            .orf_eor_hold
            .iter()
            .filter(|&(_, &deadline)| deadline <= due)
            .map(|(&peer, _)| peer)
            .collect();
        for peer in expired {
            self.release_orf_eor_hold(peer);
        }
    }

    /// Emit an RFC 9069 Loc-RIB Route Monitoring event. `pdu = None`
    /// (synthesis failure, already warned) is a no-op. `path_status`
    /// carries the Path Marking payload for announcements (`None` on
    /// withdrawals — a gone path has no status). Uses `try_send`
    /// — monitoring must never backpressure the RIB task; drops are
    /// counted and surfaced with a throttled warning.
    fn emit_bmp_loc_rib(
        &self,
        pdu: Option<bytes::Bytes>,
        path_status: Option<rustbgpd_bmp::BmpPathStatus>,
        timestamp: std::time::SystemTime,
    ) {
        let (Some(tx), Some(update_pdu)) = (self.bmp_tx.as_ref(), pdu) else {
            return;
        };
        if let Err(e) = tx.try_send(rustbgpd_bmp::BmpEvent::LocRibRouteMonitoring {
            update_pdu,
            timestamp,
            path_status,
        }) {
            let reason = match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => "channel_full",
                tokio::sync::mpsc::error::TrySendError::Closed(_) => "channel_closed",
            };
            self.metrics
                .record_bmp_loc_rib_source_drop("route_monitoring", reason);
            if let Some(loss) = &self.bmp_loc_rib_loss {
                loss.notify_one();
            }
            if let Some(suppressed) = self.bmp_loc_rib_drop_log.should_log(reason) {
                warn!(error = %e, suppressed, "BMP event channel full or closed, dropping Loc-RIB route monitoring");
            }
        }
    }

    /// Whether any BMP collector selected the post-policy Adj-RIB-In
    /// stream. Writer seams branch on this only when the tap is absent.
    #[must_use]
    pub(super) fn bmp_in_post_wanted(&self) -> bool {
        self.bmp_in_post_tx.is_some()
    }

    /// Per-batch emission limit: a batch larger than the BMP event channel's
    /// capacity cannot all arrive. Signal one source loss (the collector
    /// reconnects and requests a fresh table) and synthesize nothing.
    fn bmp_in_post_batch_limit(&self) -> usize {
        self.bmp_in_post_tx
            .as_ref()
            .map_or(0, mpsc::Sender::max_capacity)
    }

    /// Emit one post-policy Adj-RIB-In Route Monitoring event after the
    /// stored Adj-RIB-In has changed. The first line returns when no collector
    /// wants the stream, so callers pay one `Option::is_some()` check and
    /// allocate/iterate nothing. Call once per page or batch.
    fn emit_bmp_in_post_changes(
        &self,
        peer: PeerId,
        unicast: &[(Prefix, u32)],
        vpn: &[crate::route::VpnRibRouteKey],
    ) {
        if !self.bmp_in_post_wanted() || (unicast.is_empty() && vpn.is_empty()) {
            return;
        }
        // The table of a session starts after its registration
        // (`handle_query_bmp_in_post_dump`) and covers every earlier change.
        let Some(context) = self.bmp_in_post_peers.get(&peer) else {
            return;
        };
        let connection_id = context.connection_id;
        let batch_limit = self.bmp_in_post_batch_limit();
        if unicast.len().saturating_add(vpn.len()) > batch_limit {
            self.metrics
                .record_bmp_source_drop(&peer.label(), "batch_over_limit");
            if let Some(loss) = &self.bmp_in_post_loss {
                loss.notify_one();
            }
            if let Some(suppressed) = self.bmp_in_post_drop_log.should_log("batch_over_limit") {
                warn!(
                    %peer,
                    changes = unicast.len().saturating_add(vpn.len()),
                    limit = batch_limit,
                    suppressed,
                    "post-policy BMP batch exceeds channel capacity; signaling loss for table resync"
                );
            }
            return;
        }
        let now = std::time::SystemTime::now();
        let rib = self.ribs.get(&peer);
        for &(prefix, path_id) in unicast {
            let (afi, safi) = prefix_family(&prefix);
            let add_path = context.add_path_for(afi, safi);
            // Without Add-Path, all stored paths of a prefix share one row.
            let path_id = if add_path {
                path_id
            } else {
                rib.and_then(|rib| rib.first_path_id(&prefix))
                    .unwrap_or(path_id)
            };
            let route = rib.and_then(|rib| rib.get(&prefix, path_id));
            // A row that cannot be encoded becomes a withdrawal carrying the
            // send time, not the route receive time.
            let row = route
                .and_then(|route| {
                    crate::bmp_sync::synthesize_post_unicast_announce(
                        route,
                        context.four_octet_as,
                        add_path,
                    )
                    .map(|pdu| (pdu, route.receive_time(now)))
                })
                .or_else(|| {
                    crate::bmp_sync::synthesize_post_unicast_withdraw(
                        prefix,
                        path_id,
                        context.four_octet_as,
                        add_path,
                    )
                    .map(|pdu| (pdu, now))
                });
            if let Some((pdu, timestamp)) = row {
                self.emit_bmp_in_post_pdu(peer, connection_id, pdu, timestamp);
            }
        }
        for key in vpn {
            let (afi, safi) = key.afi_safi();
            let add_path = context.add_path_for(afi, safi);
            let first = (!add_path)
                .then(|| rib.and_then(|rib| rib.first_vpn_path_id(&key.nlri_key)))
                .flatten();
            let key = &crate::route::VpnRibRouteKey {
                nlri_key: key.nlri_key,
                path_id: first.unwrap_or(key.path_id),
            };
            let route = rib.and_then(|rib| rib.get_vpn(key));
            let row = route
                .and_then(|route| {
                    crate::bmp_sync::synthesize_post_vpn_announce(
                        route,
                        context.four_octet_as,
                        add_path,
                    )
                    .map(|pdu| (pdu, route.receive_time(now)))
                })
                .or_else(|| {
                    let nlri = rustbgpd_wire::VpnNlri {
                        labels: Vec::new(),
                        route_distinguisher: key.nlri_key.route_distinguisher,
                        prefix: key.nlri_key.prefix,
                    };
                    crate::bmp_sync::synthesize_post_vpn_withdraw(
                        &nlri,
                        key.path_id,
                        context.four_octet_as,
                        add_path,
                    )
                    .map(|pdu| (pdu, now))
                });
            if let Some((pdu, timestamp)) = row {
                self.emit_bmp_in_post_pdu(peer, connection_id, pdu, timestamp);
            }
        }
    }

    fn emit_bmp_in_post_pdu(
        &self,
        peer: PeerId,
        connection_id: u64,
        update_pdu: bytes::Bytes,
        timestamp: std::time::SystemTime,
    ) {
        let Some(tx) = self.bmp_in_post_tx.as_ref() else {
            return;
        };
        if let Err(e) = tx.try_send(rustbgpd_bmp::BmpEvent::RibInPostRouteMonitoring {
            neighbor: peer.to_raw(),
            connection_id,
            update_pdu,
            timestamp,
        }) {
            let reason = match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => "rib_in_post_channel_full",
                tokio::sync::mpsc::error::TrySendError::Closed(_) => "rib_in_post_channel_closed",
            };
            self.metrics.record_bmp_source_drop(&peer.label(), reason);
            if let Some(loss) = &self.bmp_in_post_loss {
                loss.notify_one();
            }
            if let Some(suppressed) = self.bmp_in_post_drop_log.should_log(reason) {
                warn!(error = %e, suppressed, "BMP event channel full or closed, dropping post-policy Adj-RIB-In route monitoring");
            }
        }
    }

    #[must_use]
    fn peer_has_any_add_path_send(&self, peer: PeerId) -> bool {
        self.peer_add_path_send_families
            .get(&peer)
            .is_some_and(|families| {
                families
                    .iter()
                    .any(|&family| self.add_path_send_max_for_family(peer, family) > 0)
            })
    }

    #[must_use]
    fn add_path_send_max_for_prefix(&self, peer: PeerId, prefix: &Prefix) -> u32 {
        self.add_path_send_max_for_family(peer, prefix_family(prefix))
    }

    /// Negotiated Add-Path send limit for one family; `0` when the family is
    /// not negotiated. Any nonzero limit, including one, uses nonzero wire
    /// path IDs, so only `0` proves one path per prefix.
    #[must_use]
    fn add_path_send_max_for_family(&self, peer: PeerId, family: (Afi, Safi)) -> u32 {
        self.add_path_send_max_for_family_in(peer, family, None)
    }

    /// Negotiated Add-Path send limit for one family. A waiting registration
    /// reads its record before registration installs the peer maps.
    #[must_use]
    fn add_path_send_max_for_family_in(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
        pending: Option<&LiveSessionRecord>,
    ) -> u32 {
        // The exact family map is subordinate to the negotiated Add-Path
        // send set. Keep this check ahead of the map lookup so a malformed
        // cross-crate payload can never enable Add-Path for an unnegotiated
        // family in release builds.
        let (families, limits) = match pending {
            Some(record) => (
                record.add_path_send_families.as_slice(),
                Some(&record.add_path_send_limits),
            ),
            None => (
                self.peer_add_path_send_families
                    .get(&peer)
                    .map_or(&[][..], Vec::as_slice),
                self.peer_add_path_send_limits.get(&peer),
            ),
        };
        if !families.contains(&family) {
            return 0;
        }
        limits
            .and_then(|limits| limits.get(&family))
            .copied()
            .unwrap_or(0)
    }

    /// Create the counter instance of each named peer's installed export
    /// chain (ADR-0136), compiling it if needed, at install rather than at
    /// the roster's publication or first evaluation. Policy replacements call this
    /// once membership has settled: a grouped member's per-peer chain has then
    /// been replaced by its group's already-counted handle, so a discarded
    /// chain is never compiled. Registration needs no call: its initial dump
    /// takes a counted `share()` of the installed chain, and group handles are
    /// always shares.
    fn create_installed_export_counters(&self, peers: impl IntoIterator<Item = PeerId>) {
        for peer in peers {
            if let Some(Some(chain)) = self.export_chains.get(&peer) {
                let _ = chain.hit_counters();
            }
        }
    }

    /// Publish the export roster if the installed export chains changed.
    /// Skipped while a clean transition is parked: its pre-commit phases
    /// change no committed chain, and its `CommitMembers` batches switch
    /// members that must publish together at the terminal batch.
    fn publish_export_roster(&mut self) {
        if self.pending_clean_policy_transition.is_none() {
            self.export_chains.publish_if_changed();
            #[cfg(test)]
            self.export_chains.assert_published();
        }
    }

    /// The export roster `GetPolicyStats` reads (ADR-0136). The cell closes
    /// when this manager is dropped.
    #[must_use]
    pub fn export_roster(&self) -> crate::export_roster::ExportRosterReader {
        self.export_chains.reader()
    }

    /// The daemon-wide ADR-0141 lease table. Injection services read and
    /// renew through it; the expiry task drives it with a RIB sender.
    #[must_use]
    pub fn injection_leases(&self) -> Arc<crate::injection_lease::InjectionLeases> {
        Arc::clone(&self.injection_leases)
    }

    /// How export toward `peer` treats the RFC 1997 well-known communities.
    fn rfc1997_export(&self, peer: PeerId) -> Rfc1997Export {
        self.peer_interpret_rfc1997
            .get(&peer)
            .copied()
            .unwrap_or(Rfc1997Export::RelayNoExport)
    }

    /// Resolve the export policy for a peer: per-peer if set, else global.
    fn export_policy_for(&self, peer: PeerId) -> Option<&PolicyChain> {
        self.export_chains.for_peer(peer)
    }

    /// Clear all enhanced route refresh state for a peer.
    fn clear_peer_refresh_state(&mut self, peer: PeerId) {
        self.pending_refresh.remove(&peer);
        self.pending_refresh_suppress_eor
            .retain(|(owed, _)| *owed != peer);
        self.refresh_in_progress.remove(&peer);
        self.refresh_stale_routes.remove(&peer);
        self.refresh_stale_flowspec.remove(&peer);
        self.refresh_stale_evpn.remove(&peer);
        self.refresh_stale_bgpls.remove(&peer);
        self.refresh_stale_vpn.remove(&peer);
        self.refresh_stale_labeled.remove(&peer);
        self.refresh_stale_rtc.remove(&peer);
        self.refresh_stale_counts
            .retain(|(stale_peer, _, _), _| *stale_peer != peer);
        self.refresh_deadlines
            .retain(|(stale_peer, _, _)| *stale_peer != peer);
    }

    /// Advance one scope version without ever reusing a process-local value.
    /// Generation rollover increments the epoch; exhausting both words leaves
    /// the scope disabled so continuation fails closed.
    fn advance_route_page_version(version: &mut Option<RoutePageVersion>) {
        let Some(current) = version.as_mut() else {
            return;
        };
        if let Some(next) = current.generation.checked_add(1) {
            current.generation = next;
        } else if let Some(next_epoch) = current.epoch.checked_add(1) {
            current.epoch = next_epoch;
            current.generation = 0;
        } else {
            *version = None;
        }
    }

    /// Record a change to `peer`'s unicast received rows. Call it after the
    /// turn advanced the table version, so the stamp is newer than the
    /// anchor of every page already served; see
    /// [`Self::received_anchor_current`].
    pub(super) fn stamp_received_write(&mut self, peer: PeerId) {
        let now = self.route_page_table_version;
        if let Some(rib) = self.ribs.get_mut(&peer) {
            rib.last_unicast_write = now;
        }
    }

    /// Record a unicast selection-release start or finish for `afi`, after
    /// the turn advanced the table version.
    pub(super) fn stamp_release_edge(&mut self, afi: Afi) {
        self.unicast_release_edges[usize::from(afi == Afi::Ipv6)] = self.route_page_table_version;
    }

    /// Received and best views of every family, `FlowSpec` included.
    fn advance_table_pages(&mut self) {
        self.advance_table_pages_except_flowspec();
        self.advance_flowspec_table_pages();
    }

    /// Received and best views of unicast and the non-`FlowSpec` families.
    pub(super) fn advance_table_pages_except_flowspec(&mut self) {
        Self::advance_route_page_version(&mut self.route_page_table_version);
        // A topology built under the old version can serve no further page.
        self.orr_page_topology = None;
    }

    pub(super) fn advance_flowspec_table_pages(&mut self) {
        Self::advance_route_page_version(&mut self.flowspec_page_table_version);
    }

    pub(super) fn set_peer_group(&mut self, peer: PeerId, group: Option<String>) {
        let changed = match group {
            Some(group) => {
                self.peer_group.get(&peer) != Some(&group) && {
                    self.peer_group.insert(peer, group);
                    true
                }
            }
            None => self.peer_group.remove(&peer).is_some(),
        };
        if changed {
            self.advance_export_settings();
            Self::advance_route_page_version(&mut self.peer_group_version);
            // ADR-0137: a `condition_policy` reads the source peer's group.
            let _ = self.reobserve_conditional_advertisement_source(peer);
            // A kernel table can read it too. Routes that outlived their
            // session need a new answer without a change of their own.
            if (self.ribs.get(&peer)).is_some_and(|rib| rib.unicast_lens() != [0; 2]) {
                self.wake_fib_candidates();
            }
        }
    }

    /// Record a change to a peer's export settings for paged
    /// export-disposition walks ([`Self::export_settings_generation`]).
    pub(super) fn advance_export_settings(&mut self) {
        self.export_settings_generation = self.export_settings_generation.wrapping_add(1);
    }

    /// Advertised views of every family, `FlowSpec` included.
    pub(super) fn advance_advertised_pages(&mut self) {
        self.advance_advertised_pages_except_flowspec();
        self.advance_flowspec_advertised_pages();
    }

    /// Advertised views of unicast and the non-`FlowSpec` families.
    pub(super) fn advance_advertised_pages_except_flowspec(&mut self) {
        Self::advance_route_page_version(&mut self.route_page_advertised_version);
    }

    pub(super) fn advance_flowspec_advertised_pages(&mut self) {
        Self::advance_route_page_version(&mut self.flowspec_page_advertised_version);
    }

    /// Every view of every family.
    fn advance_all_route_pages(&mut self) {
        self.advance_table_pages();
        self.advance_advertised_pages();
    }

    /// Every view of unicast and the non-`FlowSpec` families.
    pub(super) fn advance_all_route_pages_except_flowspec(&mut self) {
        self.advance_table_pages_except_flowspec();
        self.advance_advertised_pages_except_flowspec();
    }

    /// Every view of `FlowSpec`.
    pub(super) fn advance_all_flowspec_pages(&mut self) {
        self.advance_flowspec_table_pages();
        self.advance_flowspec_advertised_pages();
    }

    fn route_page_versions_snapshot(&self) -> [Option<RoutePageVersion>; 4] {
        [
            self.route_page_table_version,
            self.route_page_advertised_version,
            self.flowspec_page_table_version,
            self.flowspec_page_advertised_version,
        ]
    }

    /// Advance every version the handled event left untouched; inner
    /// selection and distribution may already have advanced some. Then
    /// restamp `peer`, the event's source: a write the handler made to its
    /// rows (stale sweeps, retention, an unlisted family removed at
    /// failback) took the table version before this advance, which a
    /// served anchor may equal.
    fn ensure_all_route_pages_advanced(
        &mut self,
        peer: PeerId,
        snapshot: [Option<RoutePageVersion>; 4],
    ) {
        if self.route_page_table_version == snapshot[0] {
            self.advance_table_pages_except_flowspec();
        }
        if self.route_page_advertised_version == snapshot[1] {
            self.advance_advertised_pages_except_flowspec();
        }
        if self.flowspec_page_table_version == snapshot[2] {
            self.advance_flowspec_table_pages();
        }
        if self.flowspec_page_advertised_version == snapshot[3] {
            self.advance_flowspec_advertised_pages();
        }
        self.stamp_received_write(peer);
    }

    fn route_page_version(
        &self,
        scope: RouteQueryScope,
    ) -> Result<RoutePageVersion, RoutePageError> {
        let version = match scope {
            RouteQueryScope::Received { .. } | RouteQueryScope::Best => {
                self.route_page_table_version
            }
            RouteQueryScope::Advertised { .. } => self.route_page_advertised_version,
        };
        version.ok_or(RoutePageError::GenerationExhausted)
    }

    /// `FlowSpec`'s version for `scope`; never the unicast or family one.
    fn flowspec_page_version(
        &self,
        scope: RouteQueryScope,
    ) -> Result<RoutePageVersion, RoutePageError> {
        let version = match scope {
            RouteQueryScope::Received { .. } | RouteQueryScope::Best => {
                self.flowspec_page_table_version
            }
            RouteQueryScope::Advertised { .. } => self.flowspec_page_advertised_version,
        };
        version.ok_or(RoutePageError::GenerationExhausted)
    }

    fn advance_route_pages_for_update(&mut self, update: &RibUpdate) {
        match update {
            // `ReplacePeerExportPolicies` stages a multi-iteration clean
            // transition whose `CommitMembers` flips group memberships and
            // export overlays. Advancing here at acceptance invalidates every
            // continuation from before the transaction; the terminal commit
            // advances again (`finish_clean_policy_transition_commit`) so a
            // page started between pre-commit polls, where general queries
            // are served from the pre-commit state, cannot continue across
            // the switch.
            RibUpdate::ReplacePeerExportPolicy { .. }
            | RibUpdate::ReplacePeerExportPolicies { .. }
            | RibUpdate::RestorePeerExportPolicies { .. }
            | RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
            | RibUpdate::ApplyPacedExportPolicies { .. }
            | RibUpdate::RestorePeerExportPoliciesAuthoritatively { .. }
            | RibUpdate::RestorePacedExportPolicies { .. }
            | RibUpdate::StageOutboundPrefixLimits { .. }
            | RibUpdate::ApplyOutboundPrefixLimits { .. }
            | RibUpdate::RestoreOutboundPrefixLimits { .. }
            | RibUpdate::ReevaluatePeerExportPolicies { .. }
            | RibUpdate::InstallConditionalAdvertisements { .. }
            | RibUpdate::RestoreConditionalAdvertisements { .. }
            | RibUpdate::RefreshPeerOutbound { .. }
            | RibUpdate::OperatorRefreshOutbound { .. }
            | RibUpdate::ReplayPeerOutbound { .. } => self.advance_advertised_pages(),
            RibUpdate::PeerUp { .. }
            | RibUpdate::PeerDeleted { .. }
            | RibUpdate::RebindPeer { .. }
            | RibUpdate::ExpireInjectionLeases { .. } => self.advance_all_route_pages(),
            // Cache updates advance at publication, only on changed pages.
            RibUpdate::InjectRoute { .. } | RibUpdate::InjectLeasedRoute { .. } => {
                self.advance_all_route_pages_except_flowspec();
            }
            // Withdrawals advance below only when they remove a local row.
            // Even a no-op re-add advances, as unicast injection does.
            RibUpdate::InjectFlowSpec { .. }
            | RibUpdate::InjectLeasedFlowSpec { .. }
            | RibUpdate::InjectGuardedFlowSpec { .. } => self.advance_all_flowspec_pages(),
            _ => {}
        }
    }

    fn completed_loc_rib_count(&self) -> usize {
        self.release_readiness_count
            .unwrap_or_else(|| self.loc_rib.total_best_routes())
    }

    /// Compatibility boundary for snapshot reads. The page opt-in covers its
    /// own empty/terminal replies. `QueryLocRibCount` uses the last complete
    /// view; neighbor RIB snapshots are served between delivery batches and
    /// wait only while a delivery batch is pending.
    fn release_fences_read(&self, update: &RibUpdate) -> bool {
        if !self.unicast_release_partial() {
            return false;
        }
        // The public envelope can be constructed directly. Classify the
        // operation dispatch will actually perform, including nested permits.
        let update = intake::operation(update);
        if update.actor_turn_kind() != rustbgpd_telemetry::metrics::RibActorTurnKind::Query {
            return false;
        }
        match update {
            RibUpdate::QueryRoutesPage {
                accept_releasing,
                filter,
                scope,
                ..
            } => {
                // A partial walk is opt-in, a partial batch is not. The
                // group's new rows can precede a member's refusal overlay.
                if matches!(scope, RouteQueryScope::Advertised { .. })
                    && self.release_delivery_pending()
                {
                    return true;
                }
                if *accept_releasing {
                    return false;
                }
                let afi = filter.as_ref().and_then(crate::update::route_query_family);
                afi.is_none_or(|afi| self.unicast_release_in_progress(afi))
            }
            RibUpdate::ExplainBestPath { prefix, .. }
            | RibUpdate::LookupBestPath { prefix, .. } => {
                self.unicast_release_in_progress(prefix_family(prefix).0)
            }
            RibUpdate::ExplainAdvertisedRoute {
                prefix,
                rd,
                labeled,
                ..
            } => {
                rd.is_none()
                    && !*labeled
                    && self.unicast_release_in_progress(prefix_family(prefix).0)
            }
            // Between batches every member was sent the rows its count names
            // or owes a resync. Inside a batch the group table is ahead.
            RibUpdate::QueryNeighborRibSnapshots { .. } => self.release_delivery_pending(),
            // Subscriptions report committed deltas and must see registrations
            // in order. The other queries here do not materialize unicast state.
            RibUpdate::SubscribeRouteEvents { .. }
            | RibUpdate::SubscribeFibCandidateChanges { .. }
            | RibUpdate::SubscribeVpnChanges { .. }
            | RibUpdate::QueryRouteEventHistory { .. }
            | RibUpdate::QueryLocRibCount { .. }
            | RibUpdate::QueryInstalledExportChain { .. }
            | RibUpdate::QueryPeerGroups { .. }
            | RibUpdate::QueryPeerGroupsVersioned { .. }
            | RibUpdate::QueryPeerRetainedStale { .. }
            | RibUpdate::QueryPeerRetention { .. }
            | RibUpdate::QueryPeerRetentions { .. }
            | RibUpdate::QueryPeerUpdateGroup { .. }
            | RibUpdate::QueryUpdateGroupSnapshot { .. }
            | RibUpdate::QueryLeasedKeys { .. }
            | RibUpdate::QueryConditionalAdvertisements { .. }
            | RibUpdate::SubscribeEvpnRouteEvents { .. }
            | RibUpdate::QueryEvpnRouteEventHistory { .. }
            | RibUpdate::QueryEvpnRoutes { .. }
            | RibUpdate::QueryEvpnRemoteMacs { .. }
            | RibUpdate::QueryEvpnRoutesPage { .. }
            | RibUpdate::QueryEvpnDataplaneRoutes { .. }
            | RibUpdate::QueryEvpnSessionsSynced { .. }
            | RibUpdate::QueryEvpnEsSnapshot { .. }
            | RibUpdate::QueryBgpLsRoutesPage { .. }
            | RibUpdate::QueryRtcRoutesPage { .. }
            | RibUpdate::QueryVpnRoutesPage { .. }
            | RibUpdate::QueryVpnBest { .. }
            | RibUpdate::QueryVpnBestPage { .. }
            | RibUpdate::ExplainVpnBestPath { .. }
            | RibUpdate::QueryLabeledRoutesPage { .. } => false,
            // Everything else reads primary state. The import-rollback
            // confirmation is handled at admission by `handle_update`: it is
            // captured there when nothing earlier is held, and fails closed
            // otherwise, so it never waits in `release_primary_reads` where a
            // later mutation could change its answer.
            _ => true,
        }
    }

    /// Replay one admitted request at the first seam where its view is complete.
    fn serve_released_read(&mut self) -> bool {
        if self.accepted_reload_build() {
            return false;
        }
        if self
            .release_primary_reads
            .front()
            .is_some_and(|q| !self.release_fences_read(q))
        {
            let query = self
                .release_primary_reads
                .pop_front()
                .expect("checked front");
            if self.release_primary_reads.is_empty() {
                self.release_primary_reads.shrink_to_fit();
            }
            self.handle_update(query);
            true
        } else if self.can_receive_first_group_general()
            && let Some(query) = self.take_released_general()
        {
            self.serve_general_query(query);
            true
        } else {
            false
        }
    }

    fn take_released_general(&mut self) -> Option<RibUpdate> {
        let head = self.release_general_reads.front()?;
        if self.release_fences_read(head) || !self.departure_read_allowed(head) {
            return None;
        }
        let query = self.release_general_reads.pop_front();
        if self.release_general_reads.is_empty() {
            self.release_general_reads.shrink_to_fit();
        }
        query
    }

    /// Drain a bounded number of pending queries from the priority channel.
    fn drain_queries(&mut self, limit: usize) {
        self.drain_query_budget(limit, false);
    }

    fn drain_query_budget(&mut self, limit: usize, after_paced_unit: bool) {
        if self.source_departure.is_some() || self.release_delivery_pending() {
            return;
        }
        self.drain_summary_queries();
        if self.accepted_reload_build() {
            return;
        }
        for _ in 0..limit {
            if !self.can_receive_first_group_general() {
                break;
            }
            if self.service_due() {
                // The service hook leaves mutations for ordinary admission after a paced unit.
                if after_paced_unit
                    && !self.expiry_cutoffs.armed()
                    && !self.dampening_history.notice_failed()
                    && self.orr_rebuild_owed_updates == 0
                    && self.pending_clean_policy_transition.is_none()
                    && self.first_group_commit_remaining != Some(0)
                    && self.release_general_reads.is_empty()
                    && let Some(head) = self
                        .parked_general
                        .take_if(|head| !Self::service_read(head))
                {
                    self.serve_general_query(*head);
                }
                break;
            }
            if let Some(query) = self.take_released_general() {
                self.serve_general_query(query);
                continue;
            }
            if self.release_general_reads.len() >= self.query_rx.max_capacity() {
                break;
            }
            let Some(query) = self.try_recv_general() else {
                break;
            };
            self.serve_general_query(query);
            if self.parked_general.is_some() {
                break;
            }
        }
    }

    fn try_recv_general(&mut self) -> Option<RibUpdate> {
        self.parked_general
            .take()
            .map(|q| *q)
            .or_else(|| self.query_rx.try_recv().ok())
    }

    async fn recv_general(
        parked: &mut Option<Box<RibUpdate>>,
        rx: &mut mpsc::Receiver<RibUpdate>,
    ) -> Option<RibUpdate> {
        match parked.take() {
            Some(query) => Some(*query),
            None => rx.recv().await,
        }
    }

    /// Serve one item received from the general query lane. Every delivery
    /// path (the bounded drains and both event-loop select arms) goes
    /// through here so the post-commit query trace is consumed by the
    /// first general query dispatched, whichever path delivers it.
    fn serve_general_query(&mut self, query: RibUpdate) {
        if matches!(
            intake::operation(&query),
            RibUpdate::ConfirmImportRollbackTeardown { .. }
        ) {
            // Ordered primary-FIFO read only: the general lane has no order
            // against the peer's lifecycle/data stream, so an answer here
            // cannot carry the proof the caller needs. Dropping the reply
            // keeps the caller's safety stop.
            debug!("dropping an import-rollback confirmation delivered on the general query lane");
            return;
        }
        if self.pending_clean_policy_transition.is_some() && !Self::service_read(&query) {
            self.parked_general = Some(Box::new(query));
            return;
        }
        // A memberless destination can still own this batch's stage.
        if !self.release_delivery_pending() {
            self.retire_abandoned_destination_prestage();
        }
        match self.first_group_intake(&query) {
            first_group_order::Intake::Apply => {}
            first_group_order::Intake::Retain => {
                self.retain_first_group_intent(query);
                return;
            }
            first_group_order::Intake::Hold => {
                self.first_group_held_head = first_group_order::HeldHead::General(Box::new(query));
                self.seal_first_group_commit_frontier();
                return;
            }
        }
        if self.release_fences_read(&query) {
            self.release_general_reads.push_back(query);
            return;
        }
        if let Some(trace) = self.post_commit_query_trace.take() {
            trace.emit("general");
        }
        self.handle_update(query);
    }

    /// Run one actor work unit, accounting its duration to the post-commit
    /// query trace while one is armed.
    fn traced<T>(&mut self, unit: PostCommitWork, work: impl FnOnce(&mut Self) -> T) -> T {
        if self.post_commit_query_trace.is_none() {
            return work(self);
        }
        let started = std::time::Instant::now();
        let out = work(self);
        if let Some(trace) = self.post_commit_query_trace.as_mut() {
            trace.record(unit, started.elapsed());
        }
        out
    }

    /// [`Self::process_next_route_chunk`] under the post-commit query trace:
    /// only a processed chunk counts, not the empty-queue probe.
    fn traced_route_chunk(&mut self) -> bool {
        if self.post_commit_query_trace.is_none() {
            return self.process_next_route_chunk();
        }
        let started = std::time::Instant::now();
        let processed = self.process_next_route_chunk();
        if processed && let Some(trace) = self.post_commit_query_trace.as_mut() {
            trace.record(PostCommitWork::RouteChunk, started.elapsed());
        }
        processed
    }

    /// Preserve the policy-transition ownership fence when a primary update
    /// acquires it: the post-update fairness drain must not admit general
    /// queries until that transition is terminal.
    fn drain_general_queries_if_unfenced(&mut self) {
        if self.pending_clean_policy_transition.is_none() {
            self.drain_queries(QUERY_BUDGET_PER_CHUNK);
        }
    }

    /// Serve one bounded general-query budget between two polls of an owned
    /// clean policy transition. Every pre-commit poll leaves committed
    /// membership, installed policy, counters, and wire state untouched, so
    /// the policy state at this seam is exactly the pre-commit generation
    /// and a read answered here is what the same read would have returned
    /// just before the transition was accepted, plus any UPDATE admitted at
    /// a sealed seam: Loc-RIB and the receivers outside the transition's two
    /// groups already hold it, the pair's tables do not. A mutation sent on the public
    /// general channel waits at its head until the transition settles.
    /// The commit phase keeps the fence: membership and counters
    /// move per batch there, and its terminal poll advances the advertised
    /// page generation before any read can observe the new state.
    fn drain_general_queries_between_transition_polls(&mut self) {
        let pre_commit = self
            .pending_clean_policy_transition
            .as_ref()
            .is_some_and(|pending| {
                !matches!(
                    pending.poll_kind(),
                    distribution::CleanPolicyTransitionPollKind::Commit
                )
            });
        if pre_commit && !self.service_due() {
            self.drain_queries(QUERY_BUDGET_PER_CHUNK);
        }
    }

    fn handle_readiness_query(
        &self,
        query: RibReadinessQuery,
        policy_transition_elapsed: Option<std::time::Duration>,
    ) {
        match query {
            RibReadinessQuery::LocRibCount { reply, enqueued } => {
                self.metrics
                    .observe_rib_readiness_query_wait("actor_loop", enqueued.elapsed());
                let elapsed = self
                    .authoritative_reload
                    .as_ref()
                    .map(|reload| reload.started.elapsed())
                    .or(policy_transition_elapsed);
                let result = match elapsed {
                    Some(elapsed) if elapsed >= MAX_HEALTHY_POLICY_TRANSITION_AGE => {
                        Err(RibReadinessError::PolicyTransitionStalled)
                    }
                    _ => Ok(self.completed_loc_rib_count()),
                };
                let _ = reply.send(result);
            }
        }
    }

    /// Answer a readiness probe from the actor loop, then yield. The reply
    /// wakes the probe's task into this worker's LIFO slot, which other
    /// workers cannot steal. Without the yield that task waits until the actor
    /// next returns `Pending`; back-to-back queued updates (a mass GR entry)
    /// can defer that for Tokio's whole cooperative budget, about 200 ms at
    /// 200 peers.
    async fn serve_readiness_query(&mut self, query: RibReadinessQuery) {
        self.handle_readiness_query(query, None);
        tokio::task::yield_now().await;
    }

    /// Service a bounded number of type-narrow readiness probes at an actor
    /// seam without admitting any ordinary query or mutation.
    fn drain_readiness_queries(&mut self, policy_transition_elapsed: Option<std::time::Duration>) {
        for _ in 0..QUERY_BUDGET_PER_CHUNK {
            let query = match self.readiness_rx.as_mut() {
                Some(rx) => match rx.try_recv() {
                    Ok(query) => query,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.readiness_rx = None;
                        break;
                    }
                },
                None => break,
            };
            self.handle_readiness_query(query, policy_transition_elapsed);
        }
    }

    /// Publish the dirty-set size and the age of its oldest episode.
    /// `dirty_since` is stamped when a peer enters the set and outlives it,
    /// so only peers still dirty count.
    fn sample_outbound_dirty_gauges(&self) {
        let convergence = self.outbound_convergence();
        self.metrics.set_rib_outbound_dirty_peers(
            i64::try_from(convergence.pending_peers).unwrap_or(i64::MAX),
        );
        self.metrics.set_rib_outbound_dirty_oldest_seconds(
            i64::try_from(convergence.oldest_pending_secs).unwrap_or(i64::MAX),
        );
        self.sample_outbound_credit_gauges();
    }

    /// Publish the registration-wait gauges at most once per second, and only
    /// while a wait may exist: a steady state with every Established session
    /// registered costs nothing here.
    fn sample_outbound_registration_wait_if_due(&mut self) {
        if self
            .registration_wait_sample_at
            .is_some_and(|at| tokio::time::Instant::now() >= at)
        {
            self.sample_outbound_registration_wait();
        }
    }

    /// Count Established sessions whose newest live-session record is not
    /// the registered outbound session, and the age of the oldest such wait.
    /// Derived from the session records rather than the deferral queue, so a
    /// registration lost from the queue stays counted and keeps ageing.
    fn sample_outbound_registration_wait(&mut self) {
        let now = tokio::time::Instant::now();
        let mut pending = 0_usize;
        let mut oldest = 0_u64;
        for (peer, sessions) in &self.live_sessions {
            let Some(record) = sessions.last() else {
                continue;
            };
            if self.outbound_session_ids.get(peer) == Some(&record.session_id) {
                continue;
            }
            pending += 1;
            if let Some(since) = record.registration_wait_since {
                oldest = oldest.max(now.saturating_duration_since(since).as_secs());
            }
        }
        self.registration_wait_sample_at =
            (pending != 0).then(|| now + REGISTRATION_WAIT_SAMPLE_INTERVAL);
        self.metrics.set_rib_outbound_registration_pending(
            i64::try_from(pending).unwrap_or(i64::MAX),
            i64::try_from(oldest).unwrap_or(i64::MAX),
        );
    }

    fn outbound_convergence(&self) -> crate::update::OutboundConvergence {
        let now = tokio::time::Instant::now();
        let mut pending_peers = self.dirty_peers.len();
        let dirty = self.dirty_peers.iter();
        let mut oldest = dirty
            .filter_map(|peer| self.dirty_since.get(peer).map(|episode| episode.since))
            .min();
        // A member whose resync reconciles in pages, or a client whose policy
        // reload does, is still pending, once even while a new dirty mark
        // waits for the pages to take it. So is a client whose policy changed
        // while a selection hold freezes what it was sent.
        let paged = self.resync_reconciles().chain(self.private_reloads());
        let paged = paged.map(|(peer, since)| (peer, since, false));
        for (peer, since, counted) in paged.chain(self.held_policies()) {
            pending_peers += usize::from(!counted && !self.dirty_peers.contains(&peer));
            oldest = Some(oldest.map_or(since, |oldest| oldest.min(since)));
        }
        crate::update::OutboundConvergence {
            pending_peers,
            oldest_pending_secs: oldest
                .map_or(0, |since| now.saturating_duration_since(since).as_secs()),
        }
    }

    /// Test and benchmark drivers advance both kinds of marker work in one tick.
    #[cfg(any(test, feature = "bench-internals"))]
    fn resync_tick_pending(&self) -> bool {
        self.resync_timer_pending() || self.marker_retry_pending() || self.marker_release_pending()
    }

    /// Whether the resync timer still has runnable work: failed outbound
    /// sends, deferred collision-failback inbound refreshes, or an ADR-0113
    /// capacity recovery that is not selection/ORF gated. Gate-blocked
    /// recovery remains queued without spinning the timer; the gate-release
    /// message makes it runnable and the next event loop turn arms this timer
    /// again.
    fn resync_timer_pending(&self) -> bool {
        self.initial_member_replays.parked() || self.data_resync_pending()
    }

    fn data_resync_pending(&self) -> bool {
        self.resync_tick_pending_unowed()
            || self.owing_runnable()
            || self.owing_latch_pending()
            || self.owed_rows_trimming()
    }

    /// [`Self::resync_timer_pending`] apart from owed keys: dirty peers and
    /// retries other than the separately timed marker ring.
    fn resync_tick_pending_unowed(&self) -> bool {
        self.dirty_peers.iter().any(|&peer| {
            self.replacement_checkpoint(false);
            self.dirty_unit_due(peer)
        }) || self.next_late_release_join().is_some()
            || !self.pending_inbound_refresh.is_empty()
            || self.helper_recheck_due()
            || self.outbound_limit_recovery_runnable()
            || self.deferred_refresh_pending()
            || self.owed_eviction_pending()
    }

    /// Whether an ORR-bound dirty peer is immediately runnable on the next
    /// resync tick (matches `begin_outbound_operation` admission so a full
    /// writer or live whole-table operation keeps the ordinary retry cadence
    /// instead of spinning at the backlog interval).
    fn orr_resync_runnable(&self) -> bool {
        if self.peer_orr_vantage.is_empty() || self.dirty_peers.is_empty() {
            return false;
        }
        self.dirty_peers.iter().any(|&peer| {
            self.peer_orr_vantage.contains_key(&peer)
                && self.dirty_unit_due(peer)
                && !self.outbound_operation_live(peer)
                && self.peer_export_encoders.contains_key(&peer)
                && self
                    .outbound_peers
                    .get(&peer)
                    .is_some_and(|tx| !tx.is_closed() && tx.capacity() > 0)
        })
    }

    /// Whether dirty `peer`'s resync is a unit the tick may run now: not
    /// one a selection gate holds after it caught up for the other
    /// families, nor an evicted receiver's inside an EVPN selection hold
    /// ([`Self::resync_unit_held`]). The hold's release makes it due.
    fn dirty_unit_due(&self, peer: PeerId) -> bool {
        !self.selection_partial_caught_up(peer)
            && !self.resync_unit_held(peer)
            && !self.held_policy_retry_parked(peer)
    }

    /// The outcome label of a resync tick that re-arms: `still_dirty` while
    /// a dirty peer or another retry waits, `owing` when only owed keys do.
    /// A parked initial-member replay is such a retry: it waits for credit.
    fn resync_rearm_outcome(&self) -> &'static str {
        if self.initial_member_replays.parked() || self.resync_tick_pending_unowed() {
            "still_dirty"
        } else {
            "owing"
        }
    }

    /// Direct tick drivers advance the data and marker lanes together.
    #[cfg(any(test, feature = "bench-internals"))]
    fn resync_dirty_peers_bounded(&mut self) -> bool {
        self.resync_dirty_peers(true).backlog
    }

    /// Run one bounded resync-timer tick. ADR-0113 recovery replays at most
    /// one peer/family; dirty peers are handed to `distribute_changes` in
    /// one-peer slices until the poll's wall-clock budget elapses.
    /// Selection round-robins from
    /// [`Self::dirty_resync_cursor`] and never re-attempts a peer within the
    /// same tick.
    ///
    /// Reports a backlog after a successful recovery slice or when dirty work
    /// was withheld without being attempted. The caller uses that result only
    /// when [`Self::resync_timer_pending`] still reports work, selecting the
    /// short backlog interval. A final successful recovery may therefore
    /// return `true` even though it drained the queue. `false` means no
    /// recovery slice completed and any still-dirty peers already failed this
    /// tick, so they wait for the ordinary retry interval.
    ///
    /// Safe to run partially: per-peer resync is idempotent — Adj-RIB-Out
    /// state and the dirty flag are committed/cleared only after a successful
    /// send, and withheld peers are not touched at all.
    fn resync_dirty_peers(&mut self, include_markers: bool) -> ResyncTick {
        let replay_woke = self.wake_initial_member_replay();
        if (replay_woke || self.initial_member_replays.parked())
            && !self.data_resync_pending()
            && !(include_markers && (self.marker_release_pending() || self.marker_retry_pending()))
        {
            return ResyncTick {
                backlog: replay_woke,
                owed_cut: false,
            };
        }
        // Owing peers keep the tick at the backlog cadence to see returned
        // credit; while none of them can progress and nothing else waits, a
        // tick is a cheap scan with no executor handoff.
        if !self.owing_peers.is_empty()
            && !self.resync_tick_pending_unowed()
            && !(include_markers && (self.marker_release_pending() || self.marker_retry_pending()))
            && !self.owing_tick_due()
            && !self.owed_rows_trimming()
        {
            // Polling for returned credit at the backlog cadence; owed work
            // that waits only on a latch keeps the ordinary interval, and
            // the latch release wakes the tick.
            return ResyncTick {
                backlog: self.owing_runnable() || replay_woke,
                owed_cut: false,
            };
        }
        // A whole member replay can outlive the tick's peer-stride budget.
        // Activate its existing interior checkpoints on every timer arm.
        let mut tick = ResyncTick::default();
        tick.backlog = self.with_resync_readiness(|manager| {
            manager.resync_dirty_peers_with_readiness(include_markers, &mut tick.owed_cut)
        }) || replay_woke
            || self.helper_page_due();
        tick
    }

    /// Resume only the interrupted lane. The shared timer remains the sole
    /// driver of dirty retries, deferred refreshes and parked replays.
    fn resume_owed_drain(&mut self) -> bool {
        self.with_resync_readiness(|manager| manager.drain_owing_bounded(std::time::Instant::now()))
    }

    async fn after_owed_cut(&mut self) {
        self.owed_resume = OwedResume::Ready;
        self.drain_readiness_queries(None);
        self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
        // A held release read can keep the service deadline expired.
        // Offer one normal general slot without releasing that read.
        if self.service_due()
            && !self.release_general_reads.is_empty()
            && self.release_general_reads.len() < self.query_rx.max_capacity()
            && !self.accepted_reload_build()
            && self.can_receive_first_group_general()
            && let Some(query) = self.try_recv_general()
        {
            if self.expiry_cutoffs.armed() && !Self::service_read(&query) {
                self.parked_general = Some(Box::new(query));
            } else {
                self.serve_general_query(query);
            }
        }
        tokio::task::yield_now().await;
    }

    fn with_resync_readiness<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let outcome = with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                // Timers can fire between the chunks of an open distribution
                // window. Its rows must be admitted before any terminal marker.
                manager.settle_distribution_window();
                work(manager)
            })
        });
        self.settle_eor_after_pass();
        // The lanes after the marker lane must not leave a marker for the
        // next tick either.
        #[cfg(test)]
        self.assert_eor_settled();
        outcome
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the tick's lanes and its dirty-unit loop share one poll budget in one actor turn"
    )]
    fn resync_dirty_peers_with_readiness(
        &mut self,
        include_markers: bool,
        owed_cut: &mut bool,
    ) -> bool {
        let late_join_waits = self.recover_late_release_join();
        // ADR-0113 capacity recovery is family-scoped and already coalesced.
        // One live peer/family is replayed per timer tick; any runnable
        // remainder keeps `resync_tick_pending` true and re-arms the timer.
        let recovered = self.drain_outbound_limit_recovery() || late_join_waits;
        self.retry_pending_inbound_refresh_bounded();
        self.flush_helper_stale_exempt(&HashSet::new());
        if include_markers {
            self.retry_eor_markers_bounded();
        }
        // Owed-key drains, refresh-only retries and the dirty slices share
        // one poll budget. Owing peers keep the tick at the backlog
        // cadence, polling for returned credit.
        let poll_start = std::time::Instant::now();
        // Each lane takes at least one unit of work per tick before it
        // checks the shared budget, so owed keys never starve the dirty
        // ring or the refresh retries behind them.
        *owed_cut = self.drain_owing_bounded(poll_start);
        let recovered = *owed_cut || recovered;
        let recovered = self.owing_runnable() || self.owed_rows_trimming() || recovered;
        let recovered = self.retry_deferred_refreshes(poll_start) || recovered;
        self.promote_evicted_receiver();
        // Peers whose outbound channel is gone can never resync: drop them
        // before selecting the slice, so a backlog of dead sessions (e.g.
        // after shutdown tore the TCP sessions down) quiesces in one cheap
        // tick — instead of burning an O(table) export pass per dead peer
        // and re-arming forever, starving the shutdown observation.
        let gone: Vec<PeerId> = self
            .dirty_peers
            .iter()
            .copied()
            .filter(|&peer| self.outbound_channel_gone(peer))
            .collect();
        for peer in gone {
            debug!(%peer, "dropping dirty peer whose outbound channel closed");
            self.drop_gone_dirty_peer(peer);
        }
        let mut attempted: HashSet<PeerId> = HashSet::new();
        loop {
            // One full-table member can consume the poll budget on its own.
            // Check after that real transaction completes so a healthy fleet
            // does not become one readiness owner older than the stall bound.
            // Cheap peers can still drain within the same poll budget.
            let ring: Vec<PeerId> = {
                let after = self
                    .dirty_peers
                    .iter()
                    .filter(|peer| match self.dirty_resync_cursor {
                        Some(cursor) => **peer > cursor,
                        None => true,
                    });
                let wrapped = self.dirty_peers.iter().filter(|peer| {
                    self.dirty_resync_cursor
                        .is_some_and(|cursor| **peer <= cursor)
                });
                after
                    .chain(wrapped)
                    .filter(|peer| !attempted.contains(*peer) && self.dirty_unit_due(**peer))
                    .take(1)
                    .copied()
                    .collect()
            };
            let Some(&last) = ring.last() else {
                // Nothing unattempted remains: any peers still dirty failed
                // their send this tick and wait for the ordinary retry.
                return recovered;
            };
            self.dirty_resync_cursor = Some(last);
            attempted.extend(ring.iter().copied());
            self.take_late_joins_for_resync(last);
            // An eligible grouped member reconciles its table in pages
            // instead of building it whole in this turn.
            let Err(fallback) = self.reconcile_grouped_resync(last) else {
                if !self.dirty_unit_remains(&attempted) {
                    return recovered;
                }
                if self.poll_budget_spent(poll_start) {
                    return true;
                }
                continue;
            };
            let selected: BTreeSet<PeerId> = ring.into_iter().collect();
            let withheld: Vec<PeerId> = self.dirty_peers.difference(&selected).copied().collect();
            // A withheld peer re-marked during this pass continues its
            // episode; keep its original start time.
            let withheld_since: Vec<_> = withheld
                .iter()
                .filter_map(|peer| self.dirty_since.get(peer).map(|since| (*peer, *since)))
                .collect();
            // A failed forced replay is also dirty. Its force bit must not
            // bypass this same peer slice; unrelated force-only work keeps
            // its existing path and scheduling.
            let withheld_force: Vec<PeerId> = withheld
                .iter()
                .copied()
                .filter(|peer| self.force_outbound_peers.remove(peer))
                .collect();
            self.dirty_peers = selected;
            // This unit is where a receiver the owed-row cap evicted is
            // built; it stays marked while it stays dirty.
            let evicted = self.owed_row_evicted.remove(&last);
            let rebuilds = self.take_due_held_rebuilds(last);
            let recovery = evicted || rebuilds.contains(&true);
            #[cfg(feature = "bench-internals")]
            self.bench_group_capture_resync_slice(last);
            let previously_counted = self.one_turn_resync_owed(last)
                || self
                    .dirty_since
                    .get(&last)
                    .is_some_and(|episode| episode.counted_reconcile_refusal);
            let released = self
                .dirty_since
                .get(&last)
                .is_some_and(|episode| episode.reload_released);
            let built =
                self.distribute_changes_without_stale_flush(recovery.then_some((last, evicted)));
            let still_dirty = self.dirty_peers.contains(&last);
            if built || !still_dirty {
                self.grouped_resync_ran(last, built, fallback.filter(|_| !previously_counted));
            }
            if still_dirty
                && (previously_counted || (built && fallback.is_some()))
                && let Some(episode) = self.dirty_since.get_mut(&last)
            {
                episode.counted_reconcile_refusal = true;
            }
            if evicted && still_dirty {
                self.owed_row_evicted.insert(last);
            }
            let ran = recovery && (!still_dirty || self.selection_partial_caught_up(last));
            // A unit that ran discharged its rebuilds, even when another
            // family's selection hold leaves the receiver dirty.
            if !ran {
                self.record_held_rebuilds(last, rebuilds);
            }
            self.dirty_peers.extend(withheld);
            self.dirty_since.extend(withheld_since);
            self.force_outbound_peers.extend(withheld_force);
            #[cfg(feature = "bench-internals")]
            self.bench_group_capture_progress(None);
            // A client that is made dirty again ahead of every tick never
            // reaches the drain above. Each resync that leaves its first
            // table to the pages is followed by one, so the restarts count
            // and end in one turn.
            if self.next_first_table() == Some(last) {
                self.take_first_table_page(last);
                self.owing_peer_step(last);
            }
            // An evicted receiver's resync is a whole table whatever the
            // poll budget says: it is the tick's last unit, so the actor
            // loop takes queued input before the next receiver's. Refused
            // before anything was built (a live whole-table operation, a
            // full channel), the unit is no backlog and the tick goes on;
            // the release of what refused it wakes the tick. Refused after
            // the build (its commit was not admitted), the unit still ends
            // the tick, and the receiver waits for the ordinary retry, as
            // any dirty peer whose send failed: a backlog re-arm would
            // rebuild its table at that cadence for as long as the refusal
            // lasts.
            if ran {
                return true;
            }
            // ORR and reload-released private resyncs can each walk the
            // entire Loc-RIB. End the tick after one build; report backlog
            // only when the peer made progress and another unit remains.
            if built && (released || self.peer_orr_vantage.contains_key(&last)) {
                if (!still_dirty || self.selection_partial_caught_up(last))
                    && self.dirty_unit_remains(&attempted)
                {
                    return true;
                }
                if still_dirty && !self.selection_partial_caught_up(last) {
                    return recovered;
                }
            }
            if recovery && built {
                return recovered;
            }
            if !self.dirty_unit_remains(&attempted) {
                return recovered;
            }
            if self.poll_budget_spent(poll_start) {
                return true;
            }
        }
    }

    /// Whether a due dirty unit this tick has not attempted remains.
    fn dirty_unit_remains(&self, attempted: &HashSet<PeerId>) -> bool {
        self.dirty_peers
            .iter()
            .any(|peer| !attempted.contains(peer) && self.dirty_unit_due(*peer))
    }

    /// Complete one deferred outbound registration (LAN-475), targeting the
    /// peer's CURRENT last live session, plus the queued same-group joiners
    /// that share its initial replay (LAN-1826,
    /// `complete_deferred_registration`). Entries whose peer no longer has a
    /// live session (torn down while queued) or whose session already
    /// registered are discarded until one real registration completes (or
    /// the queue empties). A closed outbound channel does NOT skip the
    /// registration — the synchronous path never skipped it either; its
    /// sends fail harmlessly and the session's `PeerDown` cleans up.
    fn advance_pending_initial_registration(&mut self) {
        if self.service_initial_member_replay() {
            return;
        }
        self.walk_pending_registrations(false);
    }

    /// The registration queue's walk. With `input_waits` it takes only the
    /// first client whose published table goes out in pages. A build keeps its
    /// own busy turns, and a table sent in one turn would hold that input.
    fn walk_pending_registrations(&mut self, input_waits: bool) {
        self.retire_abandoned_destination_prestage();
        // Only a walk that ends with every entry waiting records the wait.
        self.set_registration_slot_wait(false);
        // Entries waiting for a replay slot keep their place, so the oldest
        // goes first when one frees. Behind one that waits for proof budget,
        // no later paceable entry starts, even one whose table would fit.
        let mut index = 0;
        let mut slot_waits = false;
        let mut behind_budget = false;
        while let Some(&peer) = self.pending_initial_registrations.get(index) {
            let waiting = self
                .live_sessions
                .get(&peer)
                .and_then(|sessions| sessions.last())
                .is_some_and(|live| live.registration_wait_since.is_some());
            if !waiting {
                self.pending_initial_registrations.remove(index);
                self.note_replay_slot_wait(peer, None);
                continue;
            }
            if input_waits && !self.joins_in_pages(peer) {
                index += 1;
                continue;
            }
            // A replacement session or a changed export policy must retire its
            // superseded table before this peer can fall back to a full build.
            if self.registration_waits_for_first_group(peer) {
                self.requeue_pending_registration(index);
                self.advance_first_group_build();
                return;
            }
            if self.registration_waits_for_optional_destination(peer) {
                self.requeue_pending_registration(index);
                return;
            }
            if self.defer_first_group_registration(peer) {
                // Rotate the queue so another group's warm registration can
                // proceed while this cold table is being staged.
                self.requeue_pending_registration(index);
                if self.first_group_build.is_some() {
                    self.advance_first_group_build();
                }
                return;
            }
            let wait = self.replay_slot_wait(peer, behind_budget);
            self.note_replay_slot_wait(peer, wait);
            if let Some(wait) = wait {
                behind_budget |= wait == initial_member_replay::SlotWait::Budget;
                slot_waits = true;
                index += 1;
                continue;
            }
            self.pending_initial_registrations.remove(index);
            self.complete_deferred_registration(peer);
            return;
        }
        self.set_registration_slot_wait(slot_waits && !input_waits);
        self.retire_unclaimed_founder_groups();
        if self.first_group_build.is_some() {
            self.advance_first_group_build();
        }
    }

    fn requeue_pending_registration(&mut self, index: usize) {
        if let Some(peer) = self.pending_initial_registrations.remove(index) {
            self.pending_initial_registrations.push_back(peer);
        }
    }

    async fn receive_readiness_query(
        readiness_rx: &mut Option<mpsc::Receiver<RibReadinessQuery>>,
    ) -> Option<RibReadinessQuery> {
        match readiness_rx {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    /// Record one real state-machine poll. Production yields immediately after
    /// each call; the benchmark driver invokes the same advance seam
    /// synchronously and records identical phase boundaries.
    pub(in crate::manager) fn record_policy_transition_poll(
        &mut self,
        kind: distribution::CleanPolicyTransitionPollKind,
        elapsed: std::time::Duration,
    ) {
        self.metrics
            .observe_rib_policy_transition_actor_poll(kind.as_str(), elapsed);
        #[cfg(any(test, feature = "bench-internals"))]
        {
            self.policy_transition_stats.actor_polls =
                self.policy_transition_stats.actor_polls.saturating_add(1);
            self.policy_transition_stats.max_actor_slice =
                self.policy_transition_stats.max_actor_slice.max(elapsed);
            match kind {
                distribution::CleanPolicyTransitionPollKind::PrefixSnapshot => {
                    self.policy_transition_stats.max_prefix_snapshot_poll = self
                        .policy_transition_stats
                        .max_prefix_snapshot_poll
                        .max(elapsed);
                }
                distribution::CleanPolicyTransitionPollKind::Finalize => {
                    self.policy_transition_stats.max_finalize_poll =
                        self.policy_transition_stats.max_finalize_poll.max(elapsed);
                }
                distribution::CleanPolicyTransitionPollKind::Commit => {
                    self.policy_transition_stats.max_commit_poll =
                        self.policy_transition_stats.max_commit_poll.max(elapsed);
                }
                distribution::CleanPolicyTransitionPollKind::Bounded => {}
            }
        }
    }

    fn finish_policy_transition_observability(
        &self,
        outcome: RibPolicyTransitionOutcome,
        member_count: usize,
        elapsed: std::time::Duration,
    ) {
        self.metrics.set_rib_policy_transition_in_progress(false);
        self.metrics
            .set_rib_policy_transition_last_duration(elapsed);
        self.metrics.record_rib_policy_transition_outcome(outcome);
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        info!(
            outcome = outcome.as_str(),
            member_count, elapsed_ms, "RIB export-policy transition completed"
        );
    }

    fn warn_if_policy_transition_slow(
        pending: &mut distribution::PendingCleanPolicyTransition,
        member_count: usize,
    ) {
        if let Some(elapsed) = pending.take_slow_warning(SLOW_POLICY_TRANSITION) {
            warn!(
                member_count,
                elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                "RIB export-policy transition remains in progress"
            );
        }
    }

    /// While an interrupted Stage waits for its replacement session, backpressure
    /// primary reads after one mailbox. The one-shot startup timer may also drain
    /// its captured backlog (at most one mailbox and the held lookahead), so an
    /// already admitted `EoR` can win the race even with the read buffer full.
    fn release_primary_has_room(&mut self) -> bool {
        // The peer manager samples both BMP statistics every minute with a
        // reply deadline. A parked Stage must not accumulate abandoned samples.
        if self.release_primary_reads.front().is_some_and(|q| match q {
            RibUpdate::QueryBmpPeerStats { reply } => reply.is_closed(),
            RibUpdate::QueryBmpLocRibStats { reply } => reply.is_closed(),
            _ => false,
        }) {
            self.release_primary_reads.pop_front();
        }
        self.release_primary_reads.len() < self.rx.max_capacity()
            // Closing the input fixes its remaining backlog, including its
            // reserved permits. Consume it so a final queued EoR or mutation
            // can settle an admitted read before the actor observes EOF.
            || self.rx.is_closed()
            || self
                .expiry_cutoffs
                .remaining(ExpiryTimer::SelectionDeferral)
                > 0
    }

    /// Whether a fenced read answers at admission and never occupies a
    /// `release_primary_reads` slot. It still keeps earlier ordering: with
    /// earlier reads parked it replies `Unconfirmed`. Exempting only this
    /// operation from the release buffer capacity gate keeps it from parking
    /// at the FIFO head and blocking later lifecycle work.
    fn answers_at_admission(update: &RibUpdate) -> bool {
        // Direct form only: that is the envelope `handle_update` intercepts
        // and answers without queueing. A metered wrapper is not exempt.
        matches!(update, RibUpdate::ConfirmImportRollbackTeardown { .. })
    }

    /// Probe one FIFO head at saturation. Mutations, compatible reads, and the
    /// non-queueing confirmation can still proceed while only the legacy read
    /// buffer is full.
    fn can_receive_release_primary(&mut self) -> bool {
        if self.first_group_commit_remaining == Some(0) || self.first_group_replay_due() {
            return false;
        }
        if self.release_primary_has_room() {
            return true;
        }
        self.parked.peek(&mut self.rx);
        self.first_group_allows_lookahead()
            && self.parked.head().is_none_or(|update| {
                !self.release_fences_read(update) || Self::answers_at_admission(update)
            })
    }

    fn admit_primary(&mut self, primary: impl Into<intake::Primary>) -> Option<RibUpdate> {
        self.admit_fifo(primary.into())
            .map(|primary| primary.update)
    }

    fn admit_fifo(&mut self, mut primary: intake::Primary) -> Option<intake::Primary> {
        self.retire_abandoned_destination_prestage();
        if self.first_group_commit_remaining == Some(0)
            || self.first_group_replay_due()
            || (!self.release_primary_has_room()
                && self.release_fences_read(&primary.update)
                && !Self::answers_at_admission(&primary.update))
        {
            self.parked.put_classified(primary);
            return None;
        }
        #[cfg(test)]
        if let Some(hook) = &self.test_admission_hook {
            hook(&primary.update);
        }
        let input = primary.shape.map_or_else(
            || intake::Input::new(&primary.update),
            |shape| intake::Input::parked(&primary.update, shape),
        );
        let decision = self.primary_intake_for(&input);
        primary.shape = input.cached();
        match decision {
            first_group_order::Intake::Apply =>
            {
                #[cfg(test)]
                if self.input_waits_beside_fifo() {
                    slice_timing::record_work("passed_waiting_input", 1);
                }
            }
            first_group_order::Intake::Retain => {
                #[cfg(test)]
                slice_timing::record_work("waits_beside_queue", 1);
                self.charge_primary_admission();
                self.retain_first_group_intent(primary.update);
                return None;
            }
            first_group_order::Intake::Hold => {
                self.parked.put_classified(primary);
                self.hold_first_group_primary_head();
                return None;
            }
        }
        if self.validation_waits(&primary.update) {
            // Count admission against due timers now. Keep the envelope
            // (including its permit) off the FIFO until delivery finishes.
            if self.release_owns_selection() && self.waiting_validation.is_none() {
                self.charge_primary_admission();
                self.waiting_validation = Some(Box::new(primary.update));
            } else {
                self.parked.put_classified(primary);
            }
            return None;
        }
        self.charge_primary_admission();
        Some(primary)
    }

    /// The next queued primary update, the held lookahead first.
    fn try_recv_primary(&mut self) -> Option<RibUpdate> {
        self.try_recv_fifo().map(|primary| primary.update)
    }

    fn try_recv_fifo(&mut self) -> Option<intake::Primary> {
        if self.release_delivery_pending()
            || self.first_group_commit_remaining == Some(0)
            || self.first_group_replay_due()
        {
            return None;
        }
        let primary = self
            .parked
            .take_classified()
            .or_else(|| self.rx.try_recv().ok().map(Into::into))?;
        self.admit_fifo(primary)
    }

    /// Coalescers admit from lookahead directly. Like ordinary receives,
    /// they charge the message once, independently of its later route chunks.
    fn charge_primary_admission(&mut self) {
        if matches!(
            self.first_group_held_head,
            first_group_order::HeldHead::Primary
        ) {
            self.first_group_held_head = first_group_order::HeldHead::Open;
        }
        self.parked.admitted(false);
        self.expiry_cutoffs.charge();
        if let Some(remaining) = &mut self.first_group_commit_remaining {
            *remaining = remaining
                .checked_sub(1)
                .expect("primary admission past commit frontier");
        }
    }

    /// A coalescer must leave the next message for expiry or commit.
    fn primary_read_ahead_cutoff_reached(&self) -> bool {
        self.source_departure.is_some()
            || self.expiry_cutoffs.any_exhausted()
            || self.first_group_commit_remaining == Some(0)
            || self.first_group_replay_due()
    }

    /// Place commit after exactly the currently queued primary messages,
    /// including a previously peeked head. Later sends cannot extend it.
    pub(super) fn capture_first_group_commit_frontier(&mut self) {
        if self.first_group_commit_remaining.is_none() {
            self.first_group_commit_remaining = Some(self.primary_backlog());
        }
    }

    /// Place commit immediately before a noncommuting head that the owner
    /// has peeked but has not admitted. Already admitted route chunks finish.
    pub(super) fn seal_first_group_commit_frontier(&mut self) {
        self.first_group_commit_remaining = Some(0);
    }

    pub(super) fn first_group_commit_frontier_reached(&self) -> bool {
        self.first_group_commit_remaining == Some(0)
            && self.pending_route_batches.is_empty()
            && !self.distribution_window_open()
    }

    pub(super) fn clear_first_group_commit_frontier(&mut self) {
        self.first_group_commit_remaining = None;
    }

    /// The latest deadline a due `timer` may expire once its cutoff drains:
    /// the time the cutoff was captured, whose backlog holds all work queued
    /// before any deadline at or before it. `earliest` (the timer's earliest
    /// deadline) stands in when no cutoff was captured.
    fn expiry_bound(
        &self,
        timer: ExpiryTimer,
        earliest: tokio::time::Instant,
    ) -> tokio::time::Instant {
        self.expiry_cutoffs.captured_at(timer).unwrap_or(earliest)
    }

    /// Drain-first expiry for a due `timer`: run one admitted route chunk,
    /// or admit one queued update charged to the cutoffs, and return `true`
    /// so the caller re-enters the loop. Return `false`, clearing the
    /// cutoff, once only post-deadline work remains and the timer may fire.
    /// An admitted route batch always finishes first (its chunks and final
    /// distribution); batches come only from admitted updates, so this
    /// stays bounded.
    async fn drain_before_expiry(&mut self, timer: ExpiryTimer) -> bool {
        let remaining = self.expiry_cutoffs.remaining(timer);
        if (!self.pending_route_batches.is_empty() || remaining > 0)
            && self.drain_ready_updates().await
        {
            return true;
        }
        // Peeking a noncommuting head can seal the writer's frontier
        // without admitting the head. Keep its pre-deadline FIFO budget
        // while the next owner turn finishes the writer.
        if remaining > 0 && self.first_group_commit_remaining == Some(0) {
            return true;
        }
        // A waiting session end or resend request was admitted before this
        // deadline. Let it replay before the expiry, as it ran first when it
        // held the head.
        if self.seal_behind_waiting_input() {
            return true;
        }
        // The pre-deadline head still owns its FIFO position. Give the older
        // release a page here, since a due timer precedes its normal turn.
        if remaining > 0 && self.parked.head().is_some_and(|u| self.validation_waits(u)) {
            if self.validation_walk.is_none() {
                self.advance_unicast_release();
                self.drain_readiness_queries(None);
                tokio::task::yield_now().await;
            }
            return true;
        }
        self.expiry_cutoffs.clear(timer);
        false
    }

    /// Cancel-safe receive of the next primary update, the held lookahead
    /// first: the lookahead is taken only by a poll that completes.
    async fn recv_primary(
        parked: &mut parked_primaries::ParkedPrimaries,
        rx: &mut mpsc::Receiver<RibUpdate>,
    ) -> Option<intake::Primary> {
        match parked.take_classified() {
            Some(primary) => Some(primary),
            None => rx.recv().await.map(Into::into),
        }
    }

    /// Queued primary updates, including the parked ones.
    fn primary_backlog(&self) -> usize {
        self.rx.len() + self.parked.len()
    }

    /// Whether any receiver, registered or only configured, has an outbound
    /// prefix limit.
    fn outbound_limit_configured(&self) -> bool {
        self.outbound_limit_control.configured()
            || self
                .outbound_prefix_limits
                .values()
                .any(outbound_prefix_limits::OutboundPrefixLimits::configured)
    }

    /// Whether a unicast change can alter more than its own keys' export:
    /// a conditional advertisement is defined, RFC 9117 `FlowSpec`
    /// validation is enabled, or a restart's selection deferral may still
    /// hold a family. The overtake lane and a clean transition's seam
    /// ([`Self::admit_clean_transition_seam`]) both stay closed then.
    fn unicast_changes_couple_other_work(&self) -> bool {
        self.conditional_advertisements.any_defined()
            || self.flowspec_validation_enabled()
            || self
                .selection_deferral
                .as_ref()
                .is_some_and(selection_deferral::SelectionDeferral::may_hold)
    }

    /// The overtake lane: at an intake seam, remove the first parked small
    /// unicast UPDATE that may pass everything queued ahead of it
    /// ([`parked_primaries`] has the rules).
    ///
    /// The lane is closed, and nothing is read ahead, while any owner
    /// counts or holds queued primaries: an armed expiry cutoff, a captured
    /// first-group commit frontier, a first-group writer, a staged release
    /// delivery, an owed ORR rebuild, or an unfinished route batch. A Prepare
    /// waiting only for the old source slot installs no policy: routes may
    /// pass it just as they do at ordinary FIFO admission. At the
    /// drain and receive seams it also stays closed until the head has been
    /// admitted once since the last overtake.
    ///
    /// It is also closed while export depends on more than the route and its
    /// receiver's policy, because passing a message could then change what a
    /// receiver is sent:
    /// - a conditional advertisement is defined: a condition prefix gates
    ///   another prefix's export, so a session end that removes the
    ///   condition's last path is not independent of an UPDATE for the gated
    ///   prefix;
    /// - an outbound prefix limit is configured: unrelated prefixes compete
    ///   for a receiver's capped slots in arrival order;
    /// - RFC 9117 `FlowSpec` validation is enabled: a rule's feasibility
    ///   depends on covering and more-specific unicast prefixes, which
    ///   exact-prefix disjointness does not see;
    /// - a restart's selection deferral may still hold a family: a queued
    ///   `PeerUp` can arm the hold for every prefix of that family.
    ///
    /// All but the prefix limit are [`Self::unicast_changes_couple_other_work`].
    fn take_overtake(&mut self, seam: RibInboundOvertakeSeam) -> Overtake {
        #[cfg(test)]
        if self.parked.strict_fifo {
            return Overtake::Keep;
        }
        if (self.parked.head_owed() && seam != RibInboundOvertakeSeam::Departure)
            || self.expiry_cutoffs.armed()
            || self.first_group_commit_remaining.is_some()
            || matches!(
                self.first_group_held_head,
                first_group_order::HeldHead::Primary
            )
            || self
                .first_group_build
                .as_ref()
                .is_some_and(|job| !job.allows_overtake())
            || (!self.first_group_deferred_intents.is_empty()
                && (!self.source_retirement_holds_policy() || self.source_retirement_barrier()))
            || self.session_end_retained()
            || self.first_group_replay_due()
            || self.release_delivery_pending()
            || !self.release_primary_has_room()
            || self.orr_rebuild_owed_updates > 0
            || self.test_ingest_stall.is_some()
            || !self.pending_route_batches.is_empty()
            || self.unicast_changes_couple_other_work()
            || self.outbound_limit_configured()
        {
            return Overtake::Keep;
        }
        // A read-ahead that hashed rows or probed tables ends the poll even
        // without a candidate, so that work never precedes other work in it.
        let sessions = &self.live_sessions;
        let live = |peer: PeerId, session_id: u64| {
            sessions
                .get(&peer)
                .is_some_and(|records| records.iter().any(|r| r.session_id == session_id))
        };
        let large_table = self.loc_rib.len() >= INITIAL_DUMP_DEFER_MIN_ROUTES;
        let departure = self.source_departure.as_deref();
        let parked = &mut self.parked;
        let read = parked.read_ahead(&mut self.rx, &self.ribs, large_table, departure, &live);
        let keep = if read == 0 {
            Overtake::Keep
        } else {
            Overtake::Read
        };
        let Some((candidate, shape)) = self.parked.candidate(&self.ribs, departure) else {
            return keep;
        };
        // Only the ordinary alternating seams can pass a refresh. On a
        // departure seam the head may be fenced until the last page, and
        // the next UPDATE could pass it again. Recheck size at admission:
        // a parked candidate may have waited while the table shrank.
        if self.parked.crosses_refresh()
            && (seam == RibInboundOvertakeSeam::Departure || !large_table)
        {
            return keep;
        }
        if !matches!(
            self.primary_intake_for(&intake::Input::parked(candidate, shape)),
            first_group_order::Intake::Apply
        ) || self
            .source_departure
            .as_ref()
            .is_some_and(|work| !work.independent(&self.ribs, candidate, shape))
        {
            return keep;
        }
        let Some(update) = self.parked.take_candidate() else {
            return keep;
        };
        self.charge_primary_admission();
        self.parked.admitted(true);
        // No batch is pending here, so this UPDATE opens the next window:
        // mark it, so it takes in one queued message and no more.
        self.distribution_window.passed_head = true;
        self.metrics.record_rib_inbound_overtake(seam);
        Overtake::Admit(Box::new(update))
    }

    /// Apply one queued actor unit before timer or idle-only work. Returning
    /// `true` keeps that work deferred until the primary backlog is empty.
    async fn drain_ready_updates(&mut self) -> bool {
        if self.drain_primary_unit(false).is_none() {
            return false;
        }
        tokio::task::yield_now().await;
        true
    }

    /// Apply one queued primary unit (one route chunk or one message) and
    /// serve the read seams after it, without yielding; the caller decides.
    fn drain_primary_unit(&mut self, retiring: bool) -> Option<PrimaryUnit> {
        // Include the first dispatched unit in the budget, whichever owner
        // admitted it. Read-ahead alone yields but does not spend the turn.
        let started = matches!(self.owed_resume, OwedResume::Ready).then(std::time::Instant::now);
        // Finish an older route batch before receiving its following EoR or
        // other primary message. One unit per call preserves that FIFO and
        // gives operator reads their ordinary seam between units.
        // Keep previously indexed read-ahead out of a combined admission and chunk.
        let fresh_fifo = retiring
            && self.pending_route_batches.is_empty()
            && self.parked.len() <= 1
            && self.parked.indexed_rows() == 0;
        let mut unit = PrimaryUnit::Applied;
        if !self.traced_route_chunk() {
            let parked = self.first_group_deferred_intents.len();
            let cache_waited = self.waiting_validation.is_some();
            // A read-ahead that hashed rows or probed tables takes this
            // unit: it admits nothing and serves the queries below.
            let (update, read, fifo) = match self.take_overtake(RibInboundOvertakeSeam::Drain) {
                Overtake::Admit(update) => (Some((*update).into()), false, false),
                Overtake::Read => (None, true, false),
                Overtake::Keep => (self.try_recv_fifo(), false, true),
            };
            if let Some(update) = update {
                // OLD retirement shares the actor with already-admitted refresh
                // answers. With only one successor inspected, a normal FIFO
                // admission from a populated source may spend this turn on its
                // first route chunk. Its successor stays parked, so finishing
                // the chunk cannot admit a second message in this unit.
                let can_start_chunk = fresh_fifo
                    && fifo
                    && self.parked.len() <= 1
                    && self.fifo_unicast_chunk_before_barrier(&update);
                self.traced(PostCommitWork::PrimaryUpdate, |manager| {
                    manager.handle_update(update.update);
                });
                if can_start_chunk
                    && self
                        .pending_route_batches
                        .front()
                        .is_some_and(PendingRoutesReceived::has_more)
                {
                    self.traced_route_chunk();
                }
            } else if read {
                unit = PrimaryUnit::ReadAhead;
            } else if parked == self.first_group_deferred_intents.len()
                && cache_waited == self.waiting_validation.is_some()
            {
                return None;
            }
        }
        if let Some(started) = started
            && matches!(unit, PrimaryUnit::Applied)
        {
            self.owed_resume = OwedResume::Ingest(started);
        }
        let transition_elapsed = self
            .pending_clean_policy_transition
            .as_ref()
            .map(distribution::PendingCleanPolicyTransition::elapsed);
        self.drain_readiness_queries(transition_elapsed);
        // A newly accepted cohort owns the next actor turn. Its own
        // between-poll seam decides when general queries can be served.
        self.drain_general_queries_if_unfenced();
        Some(unit)
    }

    /// Process a single `RibUpdate` message: one actor turn, timed by kind
    /// into `bgp_rib_actor_turn_duration_seconds`. Every message lane
    /// (primary, general and summary queries) dispatches through here, except
    /// summaries answered from a synchronous replacement's frozen projection.
    fn handle_update(&mut self, update: RibUpdate) {
        if self.release_fences_read(&update) {
            if let RibUpdate::ConfirmImportRollbackTeardown {
                peer,
                session_id,
                reply,
            } = update
            {
                // A position-sensitive read must not wait in
                // `release_primary_reads`: later primary work may pass the
                // release before deferred reads are served, and it could
                // remove the very registration or staging this answer
                // refuses on. Capture the bounded observation here — the
                // message is the FIFO head, so only work already parked
                // ahead of it is missing — and send the captured verdict.
                // If anything earlier is parked, the position cannot be
                // attested: fail closed and never re-read later state.
                let verdict = if self.release_primary_reads.is_empty() {
                    self.import_rollback_teardown(peer, session_id)
                } else {
                    self.import_rollback_teardown_unconfirmed(peer, session_id)
                };
                let _ = reply.send(verdict);
                return;
            }
            self.release_primary_reads.push_back(update);
            return;
        }
        if self.reserve_other_policy_destination(&update) {
            self.first_group_deferred_intents.push_front(update);
            return;
        }
        if self.first_group_build.is_some() && self.first_group_writer_claim(&update) {
            self.reserve_first_group_writer(update);
            return;
        }
        let turn = actor_turn::ActorTurn::new(&update, &self.ribs);
        let started = std::time::Instant::now();
        if self.release_delivery_pending() && Self::service_read(&update) {
            // Only the delivery owner may settle markers for this pass.
            self.dispatch_update(update);
        } else {
            self.handle_update_untimed(update);
        }
        self.finish_actor_turn(turn, started.elapsed());
    }

    /// Apply one message without turn timing.
    ///
    /// The typed-family receipts, `PeerUp` and the refresh boundaries change
    /// a peer's stale routes in this turn without publishing
    /// `bgp_gr_stale_routes` themselves, so the gauge is republished here
    /// when the count moved. Unicast, `FlowSpec` and EVPN receipts are
    /// queued and republish per chunk (`process_next_route_chunk`). GR
    /// entry, the timer sweeps, End-of-RIB and teardown publish at their
    /// own sites.
    fn handle_update_untimed(&mut self, update: RibUpdate) {
        if let Some(peer) = update.session_peer()
            && !peer.is_live()
        {
            debug!(
                %peer,
                "discarding a session message that names a deleted neighbor's handle"
            );
            // The discarded message may be the one an owed rebuild waited on.
            self.settle_orr_rebuild();
            return;
        }
        // A session or profile message can end a registration's wait for a
        // replay slot without changing the queue. Unicast receipts, the bulk
        // of the input, and operator reads leave the waiters to the next
        // replay's end.
        let op = intake::operation(&update);
        if !matches!(
            op,
            RibUpdate::RoutesReceived { .. } | RibUpdate::WireRoutesReceived(_)
        ) && op.actor_turn_kind() != rustbgpd_telemetry::metrics::RibActorTurnKind::Query
        {
            self.set_registration_slot_wait(false);
        }
        // Only a following BGP-LS UPDATE may see the cache behind its inputs.
        if self.orr_rebuild_owed_updates > 0 && !matches!(op, RibUpdate::BgpLsRoutesReceived { .. })
        {
            self.rebuild_orr_and_resync();
        }
        let receipt_peer = match op {
            RibUpdate::BgpLsRoutesReceived { peer, .. }
            | RibUpdate::VpnRoutesReceived { peer, .. }
            | RibUpdate::LabeledRoutesReceived { peer, .. }
            | RibUpdate::RtcRoutesReceived { peer, .. }
            | RibUpdate::PeerUp { peer, .. }
            | RibUpdate::EndRouteRefresh { peer, .. }
            | RibUpdate::RouteRefreshTimeout { peer, .. } => Some(*peer),
            _ => None,
        };
        let before = receipt_peer.map(|peer| (peer, self.retained_stale_count(peer)));
        self.dispatch_update(update);
        self.settle_orr_rebuild();
        if let Some((peer, before)) = before {
            self.republish_gr_stale_routes_if_moved(peer, before);
        }
        self.settle_eor_after_pass();
        #[cfg(test)]
        self.assert_stale_counters_match_scan();
        #[cfg(test)]
        self.assert_orr_cache_matches_rebuild();
        #[cfg(test)]
        self.assert_eor_settled();
    }

    /// Test-only oracle: every Adj-RIB-In's maintained stale counters equal
    /// a full scan of its tables. A large table that counts no stale route is
    /// scanned in one of 16 calls, and once more when the manager is dropped.
    #[cfg(test)]
    pub(super) fn assert_stale_counters_match_scan(&self) {
        thread_local! {
            static CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        CALLS.set(CALLS.get().wrapping_add(1));
        self.scan_stale_counters(CALLS.get().is_multiple_of(16));
    }

    #[cfg(test)]
    fn scan_stale_counters(&self, all: bool) {
        for (peer, rib) in &self.ribs {
            let maintained = rib.maintained_stale_route_counts();
            if !all
                && maintained.is_empty()
                && rib.family_table_lengths().iter().sum::<usize>() > 1024
            {
                continue;
            }
            assert_eq!(
                maintained,
                rib.scanned_stale_route_counts(),
                "maintained stale counters diverged from a scan for {peer}"
            );
        }
    }

    /// Test-only oracle: with no rebuild owed, the ORR cache holds exactly the
    /// vantages that have a client, and equals one built from the current
    /// inputs.
    #[cfg(test)]
    fn assert_orr_cache_matches_rebuild(&self) {
        if self.orr_rebuild_owed_updates > 0 {
            return;
        }
        let bound: HashSet<_> = self.peer_orr_vantage.values().collect();
        let cached: HashSet<_> = self.orr.resolved.keys().collect();
        assert_eq!(bound, cached, "bound ORR vantages and cached ones");
        if bound.is_empty() {
            assert!(self.orr.is_empty() && self.orr.topology.node_count() == 0);
            return;
        }
        let fresh = self.build_orr_topology();
        let cached = &self.orr.topology;
        assert_eq!(
            (cached.node_count(), cached.link_count()),
            (fresh.node_count(), fresh.link_count()),
            "a BGP-LS input changed without an ORR rebuild"
        );
        assert_eq!(
            cached.input_diagnostics().values(),
            fresh.input_diagnostics().values()
        );
        assert!(cached.same_next_hop_lookup_with_checkpoint(&fresh, &mut || {}));
        for (vantage, resolved) in &self.orr.resolved {
            let signature = fresh
                .resolve_node(*vantage)
                .map(|node| fresh.spf_signature(&fresh.spf(node)));
            assert_eq!(*resolved, signature.is_some(), "{vantage}");
            assert_eq!(self.orr.spf.contains_key(vantage), *resolved, "{vantage}");
            assert_eq!(self.orr.signatures.get(vantage), signature.as_ref());
        }
        // No result outlives its vantage: `publish_orr_unresolved_vantages`
        // subtracts the counts.
        let resolved = self.orr.resolved.values().filter(|resolved| **resolved);
        assert_eq!(self.orr.spf.len(), resolved.count());
    }

    fn dispatch_peer_down(&mut self, peer: PeerId, session_id: u64) {
        let page_versions = self.route_page_versions_snapshot();
        match self.handle_peer_down(peer, session_id) {
            SessionTeardownDisposition::DiscardStale => return,
            SessionTeardownDisposition::FailOver => {}
            SessionTeardownDisposition::NoRegistration
            | SessionTeardownDisposition::TeardownActive => {
                self.prune_after_peer_down();
            }
        }
        self.ensure_all_route_pages_advanced(peer, page_versions);
    }

    // A departure with pending withdrawals consumes the rejection proofs
    // before pruning them on its final page.
    fn prune_after_peer_down(&mut self) {
        if self
            .source_departure
            .as_ref()
            .is_none_or(|job| job.private_only)
        {
            self.prune_exact_export_rejections();
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatcher needs one arm per RibUpdate variant"
    )]
    fn dispatch_update(&mut self, update: RibUpdate) {
        #[cfg(feature = "bench-internals")]
        self.bench_group_capture_progress(Some(&update));
        #[cfg(test)]
        if let Some(hook) = &self.test_primary_update_hook {
            hook(&update);
        }
        self.dampening_history.arm_owner_retirement();
        assert!(
            !(self.test_panic_on_peer_up.is_some() && matches!(&update, RibUpdate::PeerUp { .. })),
            "{TEST_PANIC_ON_PEER_UP_ENV} triggered before route-page generation advance"
        );
        self.advance_route_pages_for_update(&update);
        match update {
            RibUpdate::SessionRoutes { permit, routes } => {
                // A queued batch takes the permit and keeps it until its last
                // chunk, parked fan-out and settling pass are done. A message
                // applied or discarded within this turn returns it here.
                self.dispatching_ingest_permits.push(permit);
                self.dispatch_update(*routes);
                self.dispatching_ingest_permits.clear();
            }
            RibUpdate::WireRoutesReceived(batch) => self.admit_received_batch(batch, true),
            batch @ RibUpdate::RoutesReceived { .. } => {
                self.admit_received_batch(crate::update::WireRoutesReceived::new(batch, 0), false);
            }
            RibUpdate::PublishDampeningOwners {
                publication,
                owners,
                reply,
            } => {
                let result = self.dampening_history.publish(publication, owners);
                let _ = reply.send(result);
            }
            RibUpdate::PrepareDampeningEnable {
                source,
                reason,
                reply,
            } => {
                let result = self.dampening_history.prepare_enable(&source, reason);
                let _ = reply.send(result);
            }
            RibUpdate::CompleteDampeningEnable {
                receipt,
                enabled,
                reply,
            } => {
                let result = self.dampening_history.complete_enable(receipt, enabled);
                let _ = reply.send(result);
            }
            RibUpdate::BgpLsRoutesReceived {
                peer,
                session_id,
                announced,
                withdrawn,
            } => {
                if !self.stale_session_message(peer, session_id, "BgpLsRoutesReceived", BgpLs) {
                    let announced = if self.dampening_session_blocked(peer, session_id) {
                        Vec::new()
                    } else {
                        announced
                    };
                    let retired = withdrawn
                        .iter()
                        .cloned()
                        .map(ExactExportKey::BgpLs)
                        .collect::<Vec<_>>();
                    // Selection reads every Adj-RIB-In per key, and retiring
                    // a rejected withdrawn identity can walk every BGP-LS
                    // table, so the turn takes the readiness lane. The owed
                    // ORR rebuild is settled after dispatch, under its own.
                    self.with_ingest_readiness(|manager| {
                        manager.handle_bgpls_routes_received(peer, announced, withdrawn);
                        manager.retire_exact_export_rejections(retired);
                    });
                }
            }
            RibUpdate::VpnRoutesReceived {
                peer,
                session_id,
                announced,
                withdrawn,
            } => {
                if !self.stale_session_message(peer, session_id, "VpnRoutesReceived", Vpn) {
                    let announced = if self.dampening_session_blocked(peer, session_id) {
                        Vec::new()
                    } else {
                        announced
                    };
                    // As for unicast (`note_unusable_routes`): a route that
                    // cannot be used is as good as withdrawn.
                    let refusals = !self.peer_unexportable.is_empty();
                    let unusable = (announced.iter())
                        .filter(|route| refusals && !crate::srv6::vpn_eligible(route))
                        .map(crate::route::VpnRibRoute::key);
                    let retired = withdrawn
                        .iter()
                        .cloned()
                        .chain(unusable)
                        .map(ExactExportKey::Vpn)
                        .collect::<Vec<_>>();
                    self.handle_vpn_routes_received(peer, announced, withdrawn);
                    self.retire_exact_export_rejections(retired);
                }
            }
            RibUpdate::LabeledRoutesReceived {
                peer,
                session_id,
                announced,
                withdrawn,
            } => {
                if !self.stale_session_message(peer, session_id, "LabeledRoutesReceived", Labeled) {
                    let announced = if self.dampening_session_blocked(peer, session_id) {
                        Vec::new()
                    } else {
                        announced
                    };
                    let retired = withdrawn
                        .iter()
                        .copied()
                        .map(ExactExportKey::Labeled)
                        .collect::<Vec<_>>();
                    self.handle_labeled_routes_received(peer, announced, withdrawn);
                    self.retire_exact_export_rejections(retired);
                }
            }
            RibUpdate::RtcRoutesReceived {
                peer,
                session_id,
                announced,
                withdrawn,
            } => {
                if !self.stale_session_message(peer, session_id, "RtcRoutesReceived", Rtc) {
                    let announced = if self.dampening_session_blocked(peer, session_id) {
                        Vec::new()
                    } else {
                        announced
                    };
                    let retired = withdrawn
                        .iter()
                        .cloned()
                        .map(ExactExportKey::Rtc)
                        .collect::<Vec<_>>();
                    self.handle_rtc_routes_received(peer, announced, withdrawn);
                    self.retire_exact_export_rejections(retired);
                }
            }
            RibUpdate::PeerDown { peer, session_id } => self.dispatch_peer_down(peer, session_id),
            RibUpdate::LateSessionEnd(end) => {
                let stale = match *end {
                    RibUpdate::PeerDown { peer, session_id } => {
                        self.late_session_end_is_stale(peer, session_id, false)
                    }
                    RibUpdate::PeerGracefulRestart {
                        peer, session_id, ..
                    } => self.late_session_end_is_stale(peer, session_id, true),
                    _ => false,
                };
                if !stale {
                    self.handle_update_untimed(*end);
                }
            }
            RibUpdate::PeerDeleted {
                peer,
                label,
                keep_series,
            } => self.handle_peer_deleted(peer, label, keep_series),
            RibUpdate::RetireEorGraceInterface { interface } => {
                let transitions = self
                    .selection_deferral
                    .as_mut()
                    .map_or_else(Vec::new, |selection| {
                        selection.retire_interface(&interface, &self.metrics)
                    });
                self.apply_selection_deferral_transitions(
                    transitions,
                    "interface-only neighbor removed from configuration",
                );
                self.retire_eor_source_interface(&interface);
                self.retire_eor_grace_interface(interface);
            }
            RibUpdate::CaptureRetainedRedial {
                peer,
                session_id,
                boundary,
            } => {
                self.capture_retained_redial(peer, session_id, &boundary);
            }
            RibUpdate::EndRetainedThrough {
                peer,
                through,
                before_redial,
                reply,
            } => {
                let _ =
                    reply.send(self.end_retained_through(peer, through, before_redial.as_ref()));
            }
            RibUpdate::ReleasePeer { peer } => self.handle_release_peer(peer),
            RibUpdate::RebindPeer { peer, endpoint } => self.handle_rebind_peer(peer, endpoint),
            RibUpdate::PeerUp {
                peer,
                session_id,
                supersedes,
                peer_asn,
                peer_router_id,
                outbound_tx,
                export_policy,
                sendable_families,
                is_ebgp,
                route_reflector_client,
                sole_neighbor,
                orr_vantage,
                per_client_best,
                interpret_rfc1997,
                add_path_send_families,
                negotiated_orf_recv,
                negotiated_llgr_families,
            } => self.handle_peer_up(
                peer,
                PeerUpRegistration {
                    session_id,
                    supersedes,
                    peer_asn,
                    peer_router_id,
                    outbound_tx,
                    export_policy,
                    sendable_families,
                    is_ebgp,
                    route_reflector_client,
                    sole_neighbor,
                    orr_vantage,
                    per_client_best,
                    interpret_rfc1997,
                    add_path_send_families,
                    negotiated_orf_recv,
                    negotiated_llgr_families,
                },
            ),
            RibUpdate::PeerOrfUpdate {
                peer,
                session_id,
                afi,
                safi,
                when,
                groups,
                reply,
            } => {
                if self.stale_session_message(peer, session_id, "PeerOrfUpdate", Orf) {
                    let origin = if self.current_session_id(peer).is_some() {
                        "superseded"
                    } else {
                        "unregistered"
                    };
                    let _ = reply.send(Err(format!(
                        "stale ORF update from {origin} session {session_id} discarded"
                    )));
                } else {
                    self.advance_advertised_pages();
                    self.handle_peer_orf_update(peer, afi, safi, when, &groups, reply);
                }
            }
            RibUpdate::PeerSlowState {
                peer,
                session_id,
                slow,
            } => {
                if !self.stale_session_message(peer, session_id, "PeerSlowState", Kind::SlowPeer) {
                    self.handle_peer_slow_state(peer, slow);
                }
            }
            RibUpdate::PeerFamilySendable {
                peer,
                session_id,
                family,
                add_path_send_limit,
            } => self.handle_peer_family_sendable(peer, session_id, family, add_path_send_limit),
            RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id,
                export_policy,
            } => {
                self.record_session_export_policy(peer, Some(session_id), export_policy.as_ref());
            }
            RibUpdate::SetPeerPolicyContext {
                peer,
                session_id,
                peer_group,
            } => {
                let current = self
                    .live_sessions
                    .get(&peer)
                    .and_then(|sessions| sessions.last())
                    .is_some_and(|record| record.session_id == session_id);
                if let Some(record) = self.live_sessions.get_mut(&peer).and_then(|sessions| {
                    sessions
                        .iter_mut()
                        .find(|record| record.session_id == session_id)
                }) {
                    // A displaced live session retains updates for failback,
                    // but only the current session publishes installed identity.
                    record.peer_group.clone_from(&peer_group);
                    if current {
                        self.advance_advertised_pages();
                        self.handle_set_peer_policy_context(peer, peer_group);
                    }
                } else {
                    // Establishment sends this before PeerUp, while an older
                    // registration may still be active. Do not apply its stale
                    // data-message gate or mutate that registration's identity.
                    self.pending_peer_policy_context
                        .insert((peer, session_id), peer_group);
                }
            }
            RibUpdate::SetPeerSourceContext {
                peer,
                session_id,
                context,
            } => {
                // The session seeded these zero series when it started; an
                // earlier identity's deletion handled since then reaped them
                // with the rest of the label's exact-export series.
                let label = peer.label();
                self.metrics.initialize_exact_export_rejection_series(
                    &label,
                    context
                        .exact_export_families
                        .iter()
                        .filter_map(|&(afi, safi)| rustbgpd_wire::family_label(afi, safi)),
                );
                // Seed in RIB order, after any earlier deletion of this label.
                self.metrics.seed_rib_peer_event_counters(&label);
                self.pending_peer_source_context
                    .insert((peer, session_id), context);
            }
            RibUpdate::SetPeerBmpRibInPostContext {
                peer,
                session_id,
                connection_id,
                four_octet_as,
                add_path_receive_families,
                negotiated_families,
            } => {
                // A late staging message after post-policy monitoring was
                // disabled must not resurrect framing for a session.
                if self.bmp_in_post_wanted() {
                    self.pending_peer_bmp_in_post_context.insert(
                        (peer, session_id),
                        crate::update::PeerBmpRibInPostContext {
                            connection_id,
                            four_octet_as,
                            add_path_receive_families,
                            negotiated_families,
                        },
                    );
                }
            }
            RibUpdate::SetBmpSources {
                loc_rib,
                rib_in_post,
                reply,
            } => {
                self.handle_set_bmp_sources(loc_rib, rib_in_post);
                let _ = reply.send(());
            }
            RibUpdate::SetLiveBmpContext {
                peer,
                session_id,
                connection_id,
                four_octet_as,
                add_path_receive_families,
                negotiated_families,
            } => self.handle_set_live_bmp_context(
                peer,
                session_id,
                crate::update::PeerBmpRibInPostContext {
                    connection_id,
                    four_octet_as,
                    add_path_receive_families,
                    negotiated_families,
                },
            ),
            RibUpdate::SetPeerWithheldFamilies {
                peer,
                session_id,
                families,
            } => {
                self.pending_peer_withheld_families
                    .insert((peer, session_id), families);
            }
            RibUpdate::SetPeerExportContext {
                peer,
                session_id,
                local_role,
            } => {
                // This context intentionally precedes `PeerUp` so the initial
                // table build cannot race RFC 9234 enforcement. Key by session
                // id because collision-window senders can interleave.
                self.pending_peer_export_context
                    .insert((peer, session_id), local_role);
            }
            RibUpdate::SetPeerRsControl {
                peer,
                session_id,
                rs_control_asn,
            } => {
                // Staged before `PeerUp` like the role context above so the
                // initial table build already honors control communities;
                // keyed by session id against collision-window interleaving.
                self.pending_peer_rs_control
                    .insert((peer, session_id), rs_control_asn);
            }
            RibUpdate::SetPeerExportPolicyCounters {
                peer,
                session_id,
                counters,
            } => {
                self.pending_peer_export_counters
                    .insert((peer, session_id), counters);
            }
            RibUpdate::SetPeerExportEncoder {
                peer,
                session_id,
                encoder,
            } => {
                // Like the role context above, this is deliberately staged
                // before PeerUp. Collision-window senders can interleave, so
                // only the matching session consumes the handle.
                self.pending_peer_export_encoders
                    .insert((peer, session_id), encoder);
            }
            RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state,
                peer_gr_helper,
                peer_restart_time,
                peer_gr_families,
                peer_enhanced_refresh,
                peer_llgr_families,
                local_llgr_stale_time,
            } => {
                self.pending_peer_gr_context.insert(
                    (peer, session_id),
                    PeerSelectionDeferralContext {
                        peer_restart_state,
                        peer_gr_helper,
                        peer_restart_time,
                        peer_gr_families,
                        enhanced_refresh: if peer_enhanced_refresh {
                            EnhancedRefresh::Bidirectional
                        } else {
                            EnhancedRefresh::None
                        },
                        peer_llgr_families,
                        local_llgr_stale_time,
                    },
                );
            }
            RibUpdate::SetPeerEnhancedRouteRefresh { peer, session_id } => {
                if let Some(context) = self.pending_peer_gr_context.get_mut(&(peer, session_id)) {
                    context.enhanced_refresh = EnhancedRefresh::MarkersOnly;
                }
            }
            RibUpdate::InjectRoute { route, reply } => {
                self.with_selection_readiness(|manager| manager.handle_inject_route(route, reply));
            }
            RibUpdate::InjectLeasedRoute {
                route,
                owner,
                lease_seconds,
                reply,
            } => {
                self.with_selection_readiness(|manager| {
                    manager.handle_inject_leased_route(route, &owner, lease_seconds, reply);
                });
            }
            RibUpdate::WithdrawInjected {
                prefix,
                path_id,
                allow_missing,
                owner,
                override_owner,
                reply,
            } => {
                self.with_selection_readiness(|manager| {
                    if manager.handle_withdraw_injected(
                        prefix,
                        path_id,
                        allow_missing,
                        &owner,
                        override_owner,
                        reply,
                    ) {
                        manager.retire_exact_export_rejections([ExactExportKey::Unicast(
                            prefix, path_id,
                        )]);
                    }
                });
            }
            RibUpdate::ExpireInjectionLeases { leases } => {
                self.handle_expire_injection_leases(&leases);
            }
            RibUpdate::UpdateConfiguredRoutes { routes, withdrawn } => {
                self.with_peer_teardown_readiness(|manager| {
                    manager.update_configured_routes(routes, &withdrawn);
                });
            }
            RibUpdate::QueryRoutesPage {
                accept_releasing: _,
                live,
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => {
                self.handle_query_routes_page_in_mode(
                    scope,
                    filter.as_ref(),
                    after,
                    expected_version,
                    live,
                    page_size,
                    reply,
                );
            }
            RibUpdate::QueryBestRoutes { deadline, reply } => {
                self.handle_query_best_routes(deadline, reply);
            }
            RibUpdate::QueryBestRoutesPage {
                after,
                deadline,
                reply,
            } => self.handle_query_best_routes_page(after, deadline, reply),
            RibUpdate::QueryFibInstallCandidates {
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            } => {
                self.handle_query_fib_install_candidates(
                    max_paths, relax, weighted, deadline, reply,
                );
            }
            RibUpdate::QueryFibInstallCandidatesPage {
                after,
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            } => self.handle_query_fib_install_candidates_page(
                after, max_paths, relax, weighted, deadline, reply,
            ),
            RibUpdate::QueryDataplaneVersions { deadline, reply } => {
                self.handle_query_dataplane_versions(deadline, reply);
            }
            RibUpdate::QueryPeerGroupsVersioned { deadline, reply } => {
                self.handle_query_peer_groups_versioned(deadline, reply);
            }
            RibUpdate::QueryBestRoutesExact {
                prefixes,
                deadline,
                reply,
            } => {
                self.handle_query_best_routes_exact(prefixes, deadline, reply);
            }
            RibUpdate::QueryFibInstallCandidatesExact {
                prefixes,
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            } => self.handle_query_fib_install_candidates_exact(
                prefixes, max_paths, relax, weighted, deadline, reply,
            ),
            RibUpdate::QueryPeerGroups { reply } => self.handle_query_peer_groups(reply),
            RibUpdate::QueryInstalledExportChain { peer, reply } => {
                let installed = self.outbound_peers.contains_key(&peer).then(|| {
                    crate::update::InstalledExportChain {
                        chain: self
                            .export_policy_for(peer)
                            .map(PolicyChain::compiled_shared),
                        peer_interface: self.session_peer_scope(peer).peer_interface(),
                    }
                });
                if reply.send(installed).is_err() {
                    debug!("query caller dropped before receiving installed export chain");
                }
            }
            RibUpdate::ExplainBestPath {
                prefix,
                peer,
                reply,
            } => {
                self.handle_explain_best_path(prefix, peer, reply);
            }
            RibUpdate::LookupBestPath { prefix, reply } => {
                self.handle_lookup_best_path(prefix, reply);
            }
            RibUpdate::ExplainAdvertisedRoute {
                peer,
                prefix,
                rd,
                labeled,
                source,
                reply,
            } => self.handle_explain_advertised_route(peer, prefix, rd, labeled, source, reply),
            RibUpdate::QueryLeasedKeys {
                owner,
                resume,
                page_size,
                reply,
            } => {
                let page = self.leased_keys_page(&owner, resume.as_ref(), page_size);
                if reply.send(page).is_err() {
                    debug!("query caller dropped before receiving response");
                }
            }
            RibUpdate::MarkReplayComplete {
                owner,
                incarnation,
                reply,
            } => {
                let result = self.mark_replay_complete(&owner, incarnation);
                if reply.send(result).is_err() {
                    debug!("replay-complete caller dropped before receiving response");
                }
            }
            RibUpdate::QueryLocalRouteExport {
                keys,
                managed,
                resume,
                page_size,
                reply,
            } => self.handle_query_local_route_export(&keys, managed, resume, page_size, reply),
            RibUpdate::QueryLocalFlowSpecExport {
                keys,
                managed,
                resume,
                page_size,
                reply,
            } => self.handle_query_local_flowspec_export(&keys, managed, resume, page_size, reply),
            RibUpdate::SubscribeRouteEvents { reply } => {
                self.handle_subscribe_route_events(reply);
            }
            RibUpdate::SubscribeFibCandidateChanges { reply } => {
                let _ = reply.send(self.subscribe_fib_candidate_changes());
            }
            RibUpdate::QueryRouteEventHistory {
                peer,
                peer_interface,
                afi,
                prefix,
                limit,
                reply,
            } => {
                let peer = peer.map(|peer| (peer, peer_interface.as_deref()));
                self.handle_query_route_event_history(peer, afi, prefix, limit, reply);
            }
            RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                self.handle_subscribe_evpn_route_events(reply);
            }
            RibUpdate::SubscribeVpnChanges { reply } => {
                self.handle_subscribe_vpn_changes(reply);
            }
            RibUpdate::QueryEvpnRouteEventHistory {
                peer,
                peer_interface,
                route_type,
                rd,
                event_types,
                limit,
                before_seq,
                reply,
            } => {
                let page = self.handle_query_evpn_route_event_history(
                    peer.map(|peer| (peer, peer_interface.as_deref())),
                    route_type,
                    rd,
                    &event_types,
                    limit,
                    before_seq,
                );
                let _ = reply.send(page);
            }
            RibUpdate::QueryLocRibCount { reply } => self.handle_query_loc_rib_count(reply),
            RibUpdate::QueryBmpPeerStats { reply } => {
                self.handle_query_bmp_peer_stats(reply);
            }
            RibUpdate::QueryAdvertisedCount { peer, reply } => {
                self.handle_query_advertised_count(peer, reply);
            }
            RibUpdate::QueryPeerRetainedStale { peer, reply } => {
                self.handle_query_peer_retained_stale(peer, reply);
            }
            RibUpdate::QueryPeerRetention { peer, reply } => {
                let _ = reply.send(self.peer_retention(peer));
            }
            RibUpdate::ConfirmImportRollbackTeardown {
                peer,
                session_id,
                reply,
            } => {
                let verdict = self.import_rollback_teardown(peer, session_id);
                let _ = reply.send(verdict);
            }
            RibUpdate::QueryPeerRetentions { peers, reply } => {
                let _ = reply.send(
                    peers
                        .into_iter()
                        .map(|peer| self.peer_retention(peer))
                        .collect(),
                );
            }
            RibUpdate::QueryPeerUpdateGroup { peer, reply } => {
                self.handle_query_peer_update_group(peer, reply);
            }
            RibUpdate::QueryPeerOutboundState { peer, reply } => {
                self.handle_query_peer_outbound_state(peer, reply);
            }
            RibUpdate::QueryNeighborRibSnapshots {
                peers,
                comparison,
                include_retained,
                reply,
            } => {
                self.handle_query_neighbor_rib_snapshots(
                    peers,
                    comparison,
                    include_retained,
                    reply,
                );
            }
            RibUpdate::QueryOutboundConvergence { reply } => {
                let _ = reply.send(self.outbound_convergence());
            }
            RibUpdate::QueryRestartRecovery { reply } => {
                let _ = reply.send(self.restart_recovery());
            }
            RibUpdate::QueryUpdateGroupSnapshot { reply } => {
                self.handle_query_update_group_snapshot(reply);
            }
            #[cfg(test)]
            RibUpdate::TestQueryVpnAdvertised { peer, reply } => {
                self.handle_test_query_vpn_advertised(peer, reply);
            }
            #[cfg(any(test, feature = "bench-internals"))]
            RibUpdate::TestQueryOutboundHealth { reply } => {
                let group_dirty = self
                    .group_ribs
                    .values()
                    .map(|group| group.dirty_members.len())
                    .sum();
                let group_tombstones = self
                    .group_ribs
                    .values()
                    .map(|group| group.tombstones.len() + group.vpn_tombstones.len())
                    .sum();
                let _ = reply.send((
                    self.dirty_peers.len(),
                    self.force_outbound_peers.len(),
                    group_dirty,
                    group_tombstones,
                    self.pending_regroup_baseline.len(),
                    self.pending_extra_withdraws.len(),
                ));
            }
            #[cfg(feature = "history-pages")]
            RibUpdate::HistoryVpnScanPending { peer, reply } => {
                let pending = self.private_discovery_open(peer);
                let _ = reply.send(pending);
            }
            #[cfg(feature = "bench-internals")]
            RibUpdate::BenchVpnAdmissionWithCredit {
                grants,
                update,
                reply,
            } => {
                let result = (|| {
                    if !matches!(&*update, RibUpdate::VpnRoutesReceived { .. }) {
                        return Err(crate::update::RibCommandError::internal(
                            "benchmark credit requires a VPN receipt",
                        ));
                    }
                    for (grant, acknowledged) in grants {
                        grant.send(()).map_err(|()| {
                            crate::update::RibCommandError::internal("benchmark receiver closed")
                        })?;
                        // Benchmark consumers run on a separate runtime. This bounded
                        // one-shot wait prevents a retry timer stealing the granted credit.
                        acknowledged
                            .lock()
                            .map_err(|error| {
                                crate::update::RibCommandError::internal(error.to_string())
                            })?
                            .recv_timeout(std::time::Duration::from_secs(30))
                            .map_err(|error| {
                                crate::update::RibCommandError::internal(error.to_string())
                            })?
                            .map_err(crate::update::RibCommandError::internal)?;
                    }
                    self.handle_update(*update);
                    Ok(())
                })();
                let _ = reply.send(result);
            }
            #[cfg(test)]
            RibUpdate::TestQueryPeerOutboundDirty { peer, reply } => {
                let _ = reply.send(self.dirty_peers.contains(&peer));
            }
            #[cfg(test)]
            RibUpdate::TestQueryPeerOutboundOwed { peer, reply } => {
                let sort = |mut families: Vec<(Afi, Safi)>| {
                    families.sort_by_key(|&(afi, safi)| (afi as u16, safi as u8));
                    families
                };
                let sorted = |families: Option<&HashSet<(Afi, Safi)>>| {
                    sort(families.into_iter().flatten().copied().collect())
                };
                let _ = reply.send(crate::update::OutboundOwed {
                    registering: self.pending_initial_registrations.contains(&peer),
                    resync: self.dirty_peers.contains(&peer)
                        || self.force_outbound_peers.contains(&peer),
                    refresh: sorted(self.pending_refresh.get(&peer)),
                    end_of_rib: sort(self.eor_pending(peer).into_iter().collect()),
                    live_operation: self.outbound_operation_live(peer),
                    paged: self.is_initial_member_replay(peer)
                        || self.loc_rib.first_table_open(peer),
                    credit_rows: self.outbound_credit_rows(peer),
                    owed_pending: self
                        .owing(peer)
                        .map_or_else(Vec::new, outbound_owing::PeerOwing::rendered),
                    owed: self.take_owing_log(peer),
                    sweep_unread: self.sweep_unread(peer),
                    post_marker_keys: self.post_marker_keys(peer),
                });
            }
            #[cfg(test)]
            RibUpdate::TestQueryPolicyTransitionStats { reply } => {
                let stats = self.policy_transition_stats;
                let _ = reply.send((
                    stats.plan_builds,
                    stats.full_exact_probes,
                    stats.route_shell_materializations,
                    stats.max_actor_slice.as_nanos(),
                    stats.actor_polls,
                ));
            }
            #[cfg(test)]
            RibUpdate::TestQueryUncommittedPolicyTransitionGroups { reply } => {
                let count = self
                    .group_ribs
                    .values()
                    .filter(|group| group.members.is_empty())
                    .count();
                let _ = reply.send(count);
            }
            RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply } => {
                self.handle_prepare_outbound_prefix_limits(txn, config, reply);
            }
            RibUpdate::StageOutboundPrefixLimits { txn, reply } => {
                self.handle_apply_outbound_prefix_limits(txn, LimitStep::Stage, reply);
            }
            RibUpdate::ApplyOutboundPrefixLimits {
                txn,
                activate,
                reply,
            } => self.handle_apply_outbound_prefix_limits(txn, LimitStep::Finish(activate), reply),
            RibUpdate::RestoreOutboundPrefixLimits { txn, config, reply } => {
                self.handle_restore_outbound_prefix_limits(txn, config, reply);
            }
            RibUpdate::ForgetOutboundPrefixLimit { txn, owner } => {
                self.outbound_limit_control.forget(txn, &owner);
            }
            RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration,
                export_policy,
                reply,
            } => {
                self.handle_replace_peer_export_policy(
                    peer,
                    expected_registration.as_ref(),
                    export_policy,
                    reply,
                );
            }
            RibUpdate::ReplacePeerExportPolicies {
                preparation,
                replacements,
                reply,
            } => self.handle_replace_peer_export_policies(preparation, replacements, reply),
            RibUpdate::RestorePeerExportPolicies {
                replacements,
                reply,
            } => self.handle_restore_peer_export_policies(replacements, reply),
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => self.handle_replace_peer_export_policies_authoritatively(replacements, reply),
            RibUpdate::ApplyPacedExportPolicies {
                replacements,
                cost,
                reply,
            } => self.handle_apply_paced_export_policies(replacements, cost, reply),
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => self.handle_restore_peer_export_policies_authoritatively(replacements, reply),
            RibUpdate::RestorePacedExportPolicies {
                replacements,
                cost,
                reply,
            } => {
                // Never skipped on a closed reply: see the command's contract.
                let outcome = self.apply_paced_export_policies(replacements, cost, true);
                self.publish_export_roster();
                let _ = reply.send(outcome);
            }
            RibUpdate::PrepareExportPolicyDestination {
                preparation,
                peer,
                export_policy,
                reply,
            } => self.prepare_export_policy_destination(
                preparation,
                peer,
                export_policy.as_ref(),
                reply,
            ),
            RibUpdate::DiscardPreparedExportPolicyDestination { prepared_batch, .. } => {
                if let Some(batch) = prepared_batch {
                    self.settle_prepared_clean_batch(batch);
                } else {
                    self.discard_prepared_export_destination();
                }
            }
            RibUpdate::ReplayPeerOutbound {
                peer,
                session_id,
                families,
                replay,
                reply,
            } => self.handle_replay_peer_outbound(peer, session_id, families, &replay, reply),
            RibUpdate::SetExportReloadHolds { peers, reply } => {
                if peers.is_empty() {
                    // Mark the current registrations, not the ones that
                    // happened to be live when the hold began.
                    for &peer in &self.dirty_peers {
                        if self.export_reload_held(peer)
                            && let Some(episode) = self.dirty_since.get_mut(&peer)
                        {
                            episode.reload_released = true;
                        }
                    }
                    self.outbound_latch_released.notify_one();
                }
                self.export_reload_holds = peers;
                let _ = reply.send(());
            }
            RibUpdate::RefreshPeerOutbound { peer, reply, done } => {
                self.handle_refresh_peer_outbound(peer, reply, done);
            }
            RibUpdate::OperatorRefreshOutbound { peer, reply } => {
                if self.outbound_peers.contains_key(&peer) && self.owe_operator_refresh(peer) {
                    let _ = reply.send(Ok(()));
                } else {
                    self.handle_refresh_peer_outbound(peer, reply, None);
                }
            }
            RibUpdate::ReevaluatePeerExportPolicies {
                peers,
                swaps,
                reply,
            } => {
                self.handle_reevaluate_peer_export_policies(&peers, swaps.as_deref(), reply);
            }
            RibUpdate::InstallConditionalAdvertisements {
                set,
                prior_gates,
                swapping_datasets,
                reply,
            } => {
                let _ = reply.send(self.install_paired_conditional_advertisements(
                    set,
                    &swapping_datasets,
                    &prior_gates,
                ));
            }
            RibUpdate::RestoreConditionalAdvertisements { capture, reply } => {
                self.handle_restore_conditional_advertisements(capture);
                let _ = reply.send(());
            }
            RibUpdate::ReobserveConditionalAdvertisements {
                datasets,
                changed,
                reply,
            } => {
                let _ = reply.send(
                    self.handle_reobserve_conditional_advertisement_datasets(&datasets, &changed),
                );
            }
            RibUpdate::EndOfRib {
                peer,
                session_id,
                afi,
                safi,
            } => {
                if !self.stale_session_message(peer, session_id, "EndOfRib", Eor) {
                    self.advance_all_route_pages();
                    let selection_transition =
                        self.selection_deferral_end_of_rib(peer, session_id, (afi, safi));
                    self.handle_end_of_rib(peer, afi, safi);
                    if (afi, safi) == (Afi::L2Vpn, Safi::Evpn)
                        && let Some(record) =
                            self.live_sessions.get_mut(&peer).and_then(|sessions| {
                                sessions.iter_mut().find(|s| s.session_id == session_id)
                            })
                    {
                        record.evpn_end_of_rib = true;
                    }
                    // Pages that remove what the source did not send again come
                    // first, and the end of their job ends the hold.
                    if let Some(transition) = selection_transition
                        && !self.paging_source_input()
                    {
                        self.apply_selection_deferral_transitions(
                            [transition],
                            "all current-session End-of-RIB markers received",
                        );
                    }
                    if (afi, safi) == crate::route::RtcRibRouteKey::afi_safi() {
                        // Membership is complete: every RTC UPDATE before
                        // this marker has been applied and its VPN/EVPN
                        // corrective emit queued (or left to the dirty
                        // resync, which flushes after the replay). Runs
                        // after the selection transition above, which is
                        // what rebuilds membership while RTC selection was
                        // deferred.
                        self.rtc_membership_complete(peer);
                    }
                    self.eor_source_synced(peer, (afi, safi), false);
                }
            }
            RibUpdate::RouteRefreshRequest {
                peer,
                session_id,
                afi,
                safi,
                queued,
            } => {
                // Release before the replay reads the Loc-RIB: a refresh the
                // peer sends from here on needs (and gets) its own replay.
                queued.store(false, std::sync::atomic::Ordering::Release);
                if !self.stale_session_message(peer, session_id, "RouteRefreshRequest", Refresh) {
                    self.advance_advertised_pages();
                    self.handle_route_refresh_request(peer, afi, safi);
                }
            }
            RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            } => {
                if !self.stale_session_message(peer, session_id, "BeginRouteRefresh", Refresh) {
                    self.advance_all_route_pages();
                    self.handle_begin_route_refresh(peer, afi, safi);
                    if let Some(transition) =
                        self.selection_deferral_begin_route_refresh(peer, session_id, (afi, safi))
                    {
                        self.apply_selection_deferral_transitions(
                            [transition],
                            "collision-failback refresh began",
                        );
                    }
                }
            }
            RibUpdate::EndRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            } => {
                if !self.stale_session_message(peer, session_id, "EndRouteRefresh", Refresh) {
                    // A collision-failback survivor already sent its EoR;
                    // its refreshed membership ends with the EoRR that
                    // closes an active RTC refresh window. A stray or
                    // duplicate EoRR (ignored below) proves nothing.
                    let refresh_completed = self
                        .refresh_in_progress
                        .get(&peer)
                        .is_some_and(|families| families.contains(&(afi, safi)));
                    self.handle_end_route_refresh(peer, afi, safi);
                    if let Some(transition) =
                        self.selection_deferral_end_route_refresh(peer, session_id, (afi, safi))
                    {
                        self.apply_selection_deferral_transitions(
                            [transition],
                            "collision-failback survivor refresh completed",
                        );
                    }
                    // After the transition, as on the EoR path.
                    if refresh_completed {
                        if (afi, safi) == crate::route::RtcRibRouteKey::afi_safi() {
                            self.rtc_membership_complete(peer);
                        }
                        self.eor_source_synced(peer, (afi, safi), true);
                    }
                }
            }
            RibUpdate::RouteRefreshTimeout {
                peer,
                session_id,
                afi,
                safi,
            } => {
                if !self.stale_session_message(peer, session_id, "RouteRefreshTimeout", Refresh) {
                    self.finish_route_refresh(peer, afi, safi, true);
                }
            }
            RibUpdate::PeerGracefulRestart {
                peer,
                session_id,
                restart_time,
                stale_routes_time,
                gr_families,
                peer_notification_gr,
                peer_llgr_capable,
                peer_llgr_families,
                llgr_stale_time,
            } => {
                // Transport sends `PeerDown` for an end that retains nothing.
                // A direct sender's zero timer would let an already queued
                // `PeerUp` extend GR.
                if restart_time == 0 {
                    let local = if peer_llgr_capable {
                        llgr_stale_time
                    } else {
                        0
                    };
                    let (_, llgr_only) =
                        crate::update::retention_phases(0, vec![], &peer_llgr_families, local);
                    if llgr_only.is_empty() {
                        return self.dispatch_peer_down(peer, session_id);
                    }
                }
                let page_versions = self.route_page_versions_snapshot();
                if self.handle_peer_graceful_restart(
                    peer,
                    session_id,
                    restart_time,
                    stale_routes_time,
                    gr_families,
                    peer_notification_gr,
                    peer_llgr_capable,
                    peer_llgr_families,
                    llgr_stale_time,
                ) {
                    self.ensure_all_route_pages_advanced(peer, page_versions);
                }
            }
            RibUpdate::NextHopSnapshot { down } => self.start_next_hop_walk(down),
            RibUpdate::ValidationTables { update, admission } => {
                self.start_validation_walk(update, admission);
            }
            RibUpdate::InjectFlowSpec { route, reply } => self.handle_inject_flowspec(route, reply),
            RibUpdate::InjectLeasedFlowSpec {
                route,
                owner,
                lease_seconds,
                reply,
            } => self.handle_inject_leased_flowspec(route, &owner, lease_seconds, reply),
            RibUpdate::InjectGuardedFlowSpec {
                route,
                owner,
                lease_seconds,
                fence,
                reply,
            } => self.handle_inject_guarded_flowspec(route, &owner, lease_seconds, fence, reply),
            RibUpdate::WithdrawFlowSpec {
                key,
                allow_missing,
                owner,
                override_owner,
                reply,
            } => {
                let retired = ExactExportKey::FlowSpec(key.clone());
                if self.handle_withdraw_flowspec(
                    key,
                    allow_missing,
                    &owner,
                    override_owner,
                    None,
                    reply,
                ) {
                    self.retire_exact_export_rejections([retired]);
                }
            }
            RibUpdate::WithdrawGuardedFlowSpec {
                key,
                owner,
                revision,
                reply,
            } => {
                // Only a removal retires the key's export rejections; a
                // refused or absent delete changes nothing. Both run under
                // one readiness owner, as the unicast withdrawal does, so the
                // retirement's checkpoints keep answering readiness.
                let retired = ExactExportKey::FlowSpec(key.clone());
                let owner = crate::injection_lease::guarded_owner(&owner);
                self.with_selection_readiness(|manager| {
                    if manager.handle_withdraw_flowspec(
                        key,
                        true,
                        &owner,
                        false,
                        Some(revision),
                        reply,
                    ) {
                        manager.retire_exact_export_rejections([retired]);
                    }
                });
            }
            RibUpdate::BeginClose { reply } => {
                self.begin_outbound_close();
                let _ = reply.send(());
            }
            RibUpdate::CloseOutbound => self.close_outbound(),
            RibUpdate::InjectVpn { route, reply } => {
                let _ = reply.send(self.inject_vpn(*route));
            }
            RibUpdate::WithdrawVpn { key, reply } => {
                let _ = reply.send(self.withdraw_vpn(key));
            }
            RibUpdate::InjectEvpn {
                route,
                origin,
                reply,
            } => self.handle_inject_evpn(route, origin, reply),
            RibUpdate::WithdrawEvpn { key, origin, reply } => {
                self.handle_withdraw_evpn(key, origin, reply);
                self.retire_exact_export_rejections([ExactExportKey::Evpn(key)]);
            }
            RibUpdate::QueryFlowSpecRoutes { filter, reply } => {
                queries::send_flowspec_rows(self.loc_rib.iter_flowspec(), filter.as_ref(), reply);
            }
            RibUpdate::QueryAdvertisedFlowSpecRoutes {
                peer,
                filter,
                reply,
            } => {
                if let Some(rows) =
                    self.collect_advertised_flowspec(peer, filter.as_ref(), || reply.is_closed())
                {
                    let _ = reply.send(crate::update::FlowSpecQueryRows {
                        routes: rows,
                        peer_scope: crate::PeerScope::capture(),
                    });
                }
            }
            RibUpdate::QueryReceivedFlowSpecRoutes {
                peer,
                filter,
                reply,
            } => {
                self.send_received_flowspec(peer, filter.as_ref(), reply);
            }
            RibUpdate::QueryFlowSpecRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_flowspec_routes_page(
                scope,
                filter.as_ref(),
                after.as_ref(),
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::QueryReceivedFlowSpecRoutesPage {
                peer,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_received_flowspec_routes_page(
                peer,
                filter.as_ref(),
                after.as_ref(),
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::ExplainEvpnRoute {
                key,
                received_from,
                advertised_to,
                srv6_argument_companion,
                reply,
            } => {
                if !reply.is_closed() {
                    let _ = reply.send(self.explain_evpn_route(
                        key,
                        received_from,
                        advertised_to,
                        srv6_argument_companion,
                    ));
                }
            }
            RibUpdate::QueryEvpnRemoteMacs { reply } => {
                let rows = self.loc_rib.iter_evpn().filter(|route| {
                    matches!(route.route, rustbgpd_wire::EvpnRoute::MacIp(_))
                        && !self.native_mac(route)
                });
                queries::send_filtered_rows(rows, None, reply);
            }
            RibUpdate::QueryEvpnRoutes { filter, reply } => {
                queries::send_filtered_rows(self.loc_rib.iter_evpn(), filter.as_ref(), reply);
            }
            RibUpdate::QueryEvpnSessionsSynced { reply } => {
                let _ = reply.send(self.evpn_sessions_sync());
            }
            RibUpdate::QueryEvpnEsSnapshot { reply } => {
                if !reply.is_closed() {
                    let _ = reply.send(crate::update::EvpnEsSnapshot {
                        sessions: self.evpn_sessions_sync(),
                        es_routes: self.loc_rib.iter_evpn_es().cloned().collect(),
                    });
                }
            }
            RibUpdate::QueryEvpnRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_evpn_routes_page(
                scope,
                filter.as_ref(),
                after,
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::QueryVpnRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_vpn_routes_page(
                scope,
                filter.as_ref(),
                after,
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::QueryVpnBest { keys, reply } => {
                self.handle_query_vpn_best(&keys, reply);
            }
            RibUpdate::QueryVpnBestPage { after, reply } => {
                self.handle_query_vpn_best_page(after, reply);
            }
            RibUpdate::ExplainVpnBestPath { nlri_key, reply } => {
                self.handle_explain_vpn_best_path(nlri_key, reply);
            }
            RibUpdate::QueryLabeledRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_labeled_routes_page(
                scope,
                filter.as_ref(),
                after,
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::QueryBgpLsRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_bgpls_routes_page(
                scope,
                filter.as_ref(),
                after,
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::QueryRtcRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_rtc_routes_page(
                scope,
                filter.as_ref(),
                after,
                expected_version,
                page_size,
                reply,
            ),
            RibUpdate::QueryEvpnDataplaneRoutes {
                known_generation,
                reply,
            } => {
                if reply.is_closed() {
                    debug!("EVPN dataplane route query canceled before materialization");
                    return;
                }
                #[cfg(test)]
                if known_generation != Some(self.evpn_dataplane_generation) {
                    self.evpn_dataplane_query_row_visits = self
                        .evpn_dataplane_query_row_visits
                        .saturating_add(self.loc_rib.evpn_len());
                }
                let routes = collect_evpn_dataplane_routes(
                    self.loc_rib
                        .iter_evpn()
                        .filter(|route| !self.native_mac(route)),
                    known_generation,
                    self.evpn_dataplane_generation,
                    self.loc_rib.evpn_len(),
                    self.evpn_dataplane_route_count,
                );
                let _ = reply.send(crate::update::EvpnDataplaneRoutesResponse {
                    generation: self.evpn_dataplane_generation,
                    routes,
                });
            }
            RibUpdate::QueryOrrTopologyNodesPage {
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_orr_nodes_page(after, expected_version, page_size, reply),
            RibUpdate::QueryOrrTopologyLinksPage {
                after,
                expected_version,
                page_size,
                reply,
            } => self.handle_query_orr_links_page(after, expected_version, page_size, reply),
            RibUpdate::QueryOrrStatus { reply } => self.handle_query_orr_status(reply),
            RibUpdate::QueryConditionalAdvertisements { reply } => {
                let _ = reply.send(self.conditional_advertisement_status());
            }
            RibUpdate::QueryMrtSnapshotChunk { cursor, reply } => {
                self.handle_query_mrt_snapshot_chunk(cursor, reply);
            }
            RibUpdate::QueryWarmMrtSnapshot {
                views,
                budget,
                reply,
            } => {
                self.handle_query_warm_mrt_snapshot(&views, &budget, reply);
            }
            RibUpdate::QueryBmpLocRibDump {
                cursor,
                started_at,
                reply,
            } => {
                self.handle_query_bmp_loc_rib_dump(cursor, started_at, reply);
            }
            RibUpdate::QueryBmpInPostDump {
                neighbors,
                connections,
                cursor,
                reply,
            } => {
                self.handle_query_bmp_in_post_dump(&neighbors, &connections, cursor, reply);
            }
            RibUpdate::QueryBmpLocRibStats { reply } => {
                self.handle_query_bmp_loc_rib_stats(reply);
            }
        }
    }

    /// Remove sparse rejection-overlay keys whose NLRI identity no longer
    /// exists in any Adj-RIB-In or as a frozen Loc-RIB row. Lifecycle sweeps
    /// (End-of-RIB, peer down, GR, LLGR and refresh-window expiry) remove
    /// routes in bulk and then call this. One pass over the overlay computes
    /// each entry's identity once and probes each distinct identity once, so
    /// peers rejecting the same routes share the probes and the cost follows
    /// the overlay, not the table.
    fn prune_exact_export_rejections(&mut self) {
        #[cfg(test)]
        {
            self.test_exact_export_full_prune_calls += 1;
        }
        if self.peer_unexportable.is_empty() {
            return;
        }
        // The liveness probe reads the route tables only, so the overlay can
        // leave the manager for the pass.
        let overlay = std::mem::take(&mut self.peer_unexportable);
        self.prune_client_rejections(overlay);
    }

    /// Prune the sets of the clients in `overlay`, taken from
    /// `peer_unexportable`, and put them back.
    fn prune_client_rejections(&mut self, overlay: HashMap<PeerId, HashSet<ExactExportKey>>) {
        // A FlowSpec, BGP-LS or RT-Constrain identity missing at path id 0
        // is confirmed gone by walking that family's rows in every
        // Adj-RIB-In, so the whole prune (walk and overlay cleanup) takes
        // the readiness lane when one is present. Nested sections reuse the
        // outer owner.
        if overlay.values().flatten().any(|key| {
            matches!(
                key,
                ExactExportKey::FlowSpec(_) | ExactExportKey::BgpLs(_) | ExactExportKey::Rtc(_)
            )
        }) {
            self.with_ingest_readiness(|manager| manager.prune_overlay_rejections(overlay));
        } else {
            self.prune_overlay_rejections(overlay);
        }
    }

    fn prune_overlay_rejections(&mut self, mut overlay: HashMap<PeerId, HashSet<ExactExportKey>>) {
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            replacement_readiness_checkpoint_at(&readiness, "exact_rejection_retirement", false);
        };
        #[cfg(test)]
        let reads = std::cell::Cell::new(0_u64);
        let mut live = self.resolve_unindexed_export_liveness(overlay.values().flatten());
        overlay.retain(|peer, rejected| {
            checkpoint();
            rejected.retain(|key| {
                checkpoint();
                let keep = match live.entry(key.nlri_identity()) {
                    std::collections::hash_map::Entry::Occupied(probed) => *probed.get(),
                    std::collections::hash_map::Entry::Vacant(unprobed) => {
                        #[cfg(test)]
                        reads.set(reads.get() + 1);
                        let is_live = self.exact_export_nlri_is_live(unprobed.key(), &mut || {
                            #[cfg(test)]
                            reads.set(reads.get() + 1);
                            checkpoint();
                        });
                        *unprobed.insert(is_live)
                    }
                } || self.peer_owes_proofless_grouped_withdrawal(*peer, key);
                if !keep {
                    self.adjust_group_rejection(*peer, key, false, None);
                    self.unicast_release.rejections.record(*peer, key, false);
                }
                keep
            });
            if rejected.is_empty() {
                self.clear_group_rejections(*peer);
            }
            !rejected.is_empty()
        });
        self.peer_unexportable.extend(overlay);
        #[cfg(test)]
        {
            self.test_exact_export_liveness_reads += reads.get();
        }
    }

    /// Resolve liveness for unindexed families (`FlowSpec`, BGP-LS,
    /// RT-Constrain): probe each distinct identity at path id 0 first, then
    /// settle all path-0 misses in one walk per affected family under the
    /// readiness lane.
    fn resolve_unindexed_export_liveness<'a>(
        &mut self,
        keys: impl IntoIterator<Item = &'a ExactExportKey>,
    ) -> HashMap<ExactExportKey, bool> {
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            replacement_readiness_checkpoint_at(&readiness, "exact_rejection_retirement", false);
        };
        #[cfg(test)]
        let reads = std::cell::Cell::new(0_u64);
        let mut live = HashMap::new();
        let mut unresolved = [false; 3];
        for key in keys {
            let family = match key {
                ExactExportKey::FlowSpec(_) => 0,
                ExactExportKey::BgpLs(_) => 1,
                ExactExportKey::Rtc(_) => 2,
                _ => continue,
            };
            checkpoint();
            if let std::collections::hash_map::Entry::Vacant(unprobed) =
                live.entry(key.nlri_identity())
            {
                #[cfg(test)]
                reads.set(reads.get() + 1);
                let found = self.unindexed_identity_at_path_zero(unprobed.key(), &mut || {
                    #[cfg(test)]
                    reads.set(reads.get() + 1);
                    checkpoint();
                });
                unresolved[family] |= !found;
                unprobed.insert(found);
            }
        }
        if unresolved.contains(&true) {
            // The walk is table-sized, so it takes the readiness lane.
            self.with_ingest_readiness(|manager| {
                let readiness = manager.replacement_readiness.clone();
                manager.visit_unindexed_export_identities(unresolved, |identity| {
                    #[cfg(test)]
                    reads.set(reads.get() + 1);
                    replacement_readiness_checkpoint_at(
                        &readiness,
                        "exact_rejection_retirement",
                        false,
                    );
                    if let Some(found) = live.get_mut(&identity) {
                        *found = true;
                    }
                });
            });
        }
        #[cfg(test)]
        {
            self.test_exact_export_liveness_reads += reads.get();
        }
        live
    }

    #[cfg(test)]
    fn note_exact_export_row_visit(&self) {
        self.test_exact_export_liveness_row_visits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Walk the requested families whose received NLRI cannot be looked up
    /// by identity independently of its input path ID.
    fn visit_unindexed_export_identities(
        &self,
        walk: [bool; 3],
        mut visit: impl FnMut(ExactExportKey),
    ) {
        for rib in self.ribs.values() {
            // Without a path ID the probe at path id 0 has settled every rule.
            if walk[0] && rib.flowspec_add_path_seen() {
                for route in rib.iter_flowspec() {
                    #[cfg(test)]
                    self.note_exact_export_row_visit();
                    visit(ExactExportKey::FlowSpec(route.selection_key()));
                }
            }
            if walk[1] {
                for route in rib.iter_bgpls() {
                    #[cfg(test)]
                    self.note_exact_export_row_visit();
                    visit(ExactExportKey::BgpLs(route.key()).nlri_identity());
                }
            }
            if walk[2] {
                for route in rib.iter_rtc() {
                    #[cfg(test)]
                    self.note_exact_export_row_visit();
                    visit(ExactExportKey::Rtc(route.key()).nlri_identity());
                }
            }
        }
    }

    fn exact_export_nlri_is_live(
        &self,
        key: &ExactExportKey,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        match key {
            // A Loc-RIB row frozen by selection deferral still stages the
            // route to group members; its exact rejection must outlive the
            // source. Outside a hold a Loc-RIB row implies a live source.
            ExactExportKey::Unicast(prefix, _) => {
                self.loc_rib.get(prefix).is_some()
                    || self.unicast_prefix_peers.peers(prefix).any(|peer| {
                        checkpoint();
                        self.ribs.get(&peer).is_some_and(|rib| {
                            rib.iter_prefix(prefix)
                                .inspect(|_| checkpoint())
                                .any(crate::srv6::unicast_eligible)
                        })
                    })
            }
            // FlowSpec, BGP-LS and RT-Constrain have no per-NLRI index. No
            // session negotiates Add-Path for them, so a live identity is
            // found at path id 0 by key; only a miss walks the family's rows
            // for a row stored under another path id.
            ExactExportKey::FlowSpec(flowspec) => {
                self.unindexed_identity_at_path_zero(key, checkpoint)
                    || self.ribs.values().any(|rib| {
                        checkpoint();
                        rib.iter_flowspec()
                            .inspect(|_| {
                                checkpoint();
                                #[cfg(test)]
                                self.note_exact_export_row_visit();
                            })
                            .any(|route| route.selection_key() == *flowspec)
                    })
            }
            // A Loc-RIB row frozen by selection deferral still stages the
            // route to members; its exact rejection must outlive the source.
            ExactExportKey::Evpn(key) => {
                self.loc_rib.get_evpn(key).is_some()
                    || self
                        .ribs
                        .values()
                        .inspect(|_| checkpoint())
                        .any(|rib| rib.get_evpn(key).is_some())
            }
            ExactExportKey::BgpLs(_) => {
                self.unindexed_identity_at_path_zero(key, checkpoint) || {
                    let identity = key.nlri_identity();
                    self.ribs.values().any(|rib| {
                        checkpoint();
                        rib.iter_bgpls()
                            .inspect(|_| {
                                checkpoint();
                                #[cfg(test)]
                                self.note_exact_export_row_visit();
                            })
                            .any(|route| {
                                ExactExportKey::BgpLs(route.key()).nlri_identity() == identity
                            })
                    })
                }
            }
            ExactExportKey::Vpn(key) => {
                self.loc_rib.get_vpn(&key.nlri_key).is_some()
                    || self.ribs.values().any(|rib| {
                        checkpoint();
                        rib.iter_vpn_for_nlri(&key.nlri_key)
                            .inspect(|_| checkpoint())
                            .any(crate::srv6::vpn_eligible)
                    })
            }
            ExactExportKey::Labeled(key) => {
                self.loc_rib.get_labeled(&key.prefix).is_some()
                    || self
                        .ribs
                        .values()
                        .inspect(|_| checkpoint())
                        .any(|rib| rib.iter_labeled_for_prefix(&key.prefix).next().is_some())
            }
            ExactExportKey::Rtc(_) => {
                self.unindexed_identity_at_path_zero(key, checkpoint) || {
                    let identity = key.nlri_identity();
                    self.ribs.values().any(|rib| {
                        checkpoint();
                        rib.iter_rtc()
                            .inspect(|_| {
                                checkpoint();
                                #[cfg(test)]
                                self.note_exact_export_row_visit();
                            })
                            .any(|route| {
                                ExactExportKey::Rtc(route.key()).nlri_identity() == identity
                            })
                    })
                }
            }
        }
    }

    /// Whether any Adj-RIB-In stores this `FlowSpec`, BGP-LS or RT-Constrain
    /// identity at path id 0, by key. Other families answer `false`.
    fn unindexed_identity_at_path_zero(
        &self,
        key: &ExactExportKey,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        match key {
            ExactExportKey::FlowSpec(key) => {
                let exact = crate::route::FlowSpecRouteKey {
                    afi: key.afi,
                    rd: key.rd,
                    rule: key.rule.clone(),
                    path_id: 0,
                };
                self.ribs.values().any(|rib| {
                    checkpoint();
                    rib.get_flowspec(&exact).is_some()
                })
            }
            ExactExportKey::BgpLs(key) => {
                let exact = crate::route::BgpLsRouteKey {
                    path_id: 0,
                    ..key.clone()
                };
                self.ribs.values().any(|rib| {
                    checkpoint();
                    rib.get_bgpls(&exact).is_some()
                })
            }
            ExactExportKey::Rtc(key) => {
                let exact = crate::route::RtcRibRouteKey {
                    path_id: 0,
                    ..key.clone()
                };
                self.ribs.values().any(|rib| {
                    checkpoint();
                    rib.get_rtc(&exact).is_some()
                })
            }
            _ => false,
        }
    }

    /// Retire withdrawn overlay identities after distribution had the first
    /// chance to suppress a rejected-only wire withdrawal. A surviving source
    /// path keeps the overlay; the distribution pass has already refreshed its
    /// exact accept/reject state.
    fn retire_exact_export_rejections(
        &mut self,
        withdrawn: impl IntoIterator<Item = ExactExportKey>,
    ) {
        if self.peer_unexportable.is_empty() {
            return;
        }
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            replacement_readiness_checkpoint_at(&readiness, "exact_rejection_retirement", false);
        };
        let mut withdrawn = withdrawn
            .into_iter()
            .map(|key| {
                checkpoint();
                key.nlri_identity()
            })
            .collect::<HashSet<_>>();
        if withdrawn.is_empty() {
            return;
        }
        // Every withdrawal comes here, and clients can have many refusals.
        // Look the withdrawn routes up, or read a client's refusals if those
        // are fewer.
        let highest = |key: &ExactExportKey| match key {
            ExactExportKey::Unicast(..) => self.refused_path_id_max,
            ExactExportKey::Vpn(_) | ExactExportKey::Labeled(_) => self.refused_labeled_path_id_max,
            // These families have no Add-Path on export.
            _ => 0,
        };
        let lookups = withdrawn.iter().fold(0_usize, |sum, key| {
            checkpoint();
            sum.saturating_add(highest(key) as usize + 1)
        });
        let mut refused = Vec::new();
        for (&peer, rejected) in &self.peer_unexportable {
            checkpoint();
            if lookups <= distribution::refusal_read_cost(rejected) {
                for key in &withdrawn {
                    for path_id in 0..=highest(key) {
                        checkpoint();
                        let key = key.with_path_id(path_id);
                        if rejected.contains(&key) {
                            refused.push((peer, key));
                        }
                    }
                }
            } else {
                for key in rejected {
                    checkpoint();
                    if withdrawn.contains(&key.nlri_identity()) {
                        refused.push((peer, key.clone()));
                    }
                }
            }
        }
        retire_hash_set(&mut withdrawn, &mut checkpoint);
        if refused.is_empty() {
            return;
        }
        // A FlowSpec, BGP-LS or RT-Constrain identity missing at path id 0
        // is confirmed gone by walking that family's rows in every
        // Adj-RIB-In, so then the rest takes the readiness lane. The other
        // families' liveness is indexed and needs no owner.
        if refused.iter().any(|(_, key)| {
            matches!(
                key,
                ExactExportKey::FlowSpec(_) | ExactExportKey::BgpLs(_) | ExactExportKey::Rtc(_)
            )
        }) {
            self.with_ingest_readiness(|manager| manager.retire_withdrawn_rejections(refused));
        } else {
            self.retire_withdrawn_rejections(refused);
        }
    }

    /// [`Self::retire_exact_export_rejections`] for the refusals of the
    /// withdrawn routes.
    fn retire_withdrawn_rejections(&mut self, refused: Vec<(PeerId, ExactExportKey)>) {
        let mut live = self.resolve_unindexed_export_liveness(refused.iter().map(|(_, key)| key));
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            replacement_readiness_checkpoint_at(&readiness, "exact_rejection_retirement", false);
        };
        for (peer, key) in refused {
            checkpoint();
            let is_live = *live
                .entry(key.nlri_identity())
                .or_insert_with_key(|identity| {
                    #[cfg(test)]
                    let reads = std::cell::Cell::new(1_u64);
                    let is_live = self.exact_export_nlri_is_live(identity, &mut || {
                        #[cfg(test)]
                        reads.set(reads.get() + 1);
                        checkpoint();
                    });
                    #[cfg(test)]
                    {
                        self.test_exact_export_liveness_reads += reads.get();
                    }
                    is_live
                });
            if !is_live && !self.peer_owes_proofless_grouped_withdrawal(peer, &key) {
                self.set_exact_export_rejection(peer, key, false);
            }
        }
        for _ in live.drain() {
            checkpoint();
        }
    }

    /// True while a dirty peer without an admitted-key proof still owes a
    /// candidate withdrawal for `key` from shared group tombstones or regroup
    /// residue. Keeping `peer_unexportable` until that resync runs lets
    /// `try_send_and_commit_outbound_update` suppress a spurious wire
    /// withdrawal for a route the peer never received and then retire the
    /// record cleanly.
    fn peer_owes_proofless_grouped_withdrawal(&self, peer: PeerId, key: &ExactExportKey) -> bool {
        if self.pending_group_admitted.contains_key(&peer)
            || (!self.dirty_peers.contains(&peer) && self.group_recovery_fallback(peer).is_none())
        {
            return false;
        }
        match key {
            ExactExportKey::Unicast(prefix, path_id) => {
                let k = (*prefix, *path_id);
                self.grouped_member_of(peer)
                    .and_then(|gid| self.group_ribs.get(&gid))
                    .is_some_and(|g| g.dirty_members.contains(&peer) && g.tombstones.contains(&k))
                    || self
                        .pending_extra_withdraws
                        .get(&peer)
                        .is_some_and(|e| e.unicast.contains(&k))
            }
            ExactExportKey::Vpn(vpn_key) => {
                let k = vpn_key.nlri_key;
                self.vpn_grouped_member_of(peer)
                    .and_then(|gid| self.group_ribs.get(&gid))
                    .is_some_and(|g| {
                        g.dirty_members.contains(&peer) && g.vpn_tombstones.contains(&k)
                    })
                    || self
                        .pending_extra_withdraws
                        .get(&peer)
                        .is_some_and(|e| e.vpn.contains(&k))
            }
            _ => false,
        }
    }

    /// Interned scope of the active session registered at `peer`, from the
    /// accepted source context it staged. It resolves to that interface for
    /// a scoped (IPv6 link-local) neighbor and to none for numbered
    /// neighbors, an active session without one, and peers without a live
    /// session.
    pub(super) fn session_peer_scope(&self, peer: PeerId) -> crate::route::AspaContextId {
        // The active registration is the newest live record (see
        // `register_active_session`); a collision loser's scope never counts.
        self.live_sessions
            .get(&peer)
            .and_then(|records| records.last())
            .map_or(crate::route::AspaContextId::DEFAULT, |record| {
                record.peer_scope
            })
    }

    fn publish_route_event(&mut self, mut event: RouteEvent) {
        event.event_id = self.next_route_event_id;
        if let Some(next) = self.next_route_event_id.checked_add(1) {
            self.next_route_event_id = next;
        } else if !self.route_event_id_exhausted {
            self.route_event_id_exhausted = true;
            warn!(
                event_id = self.next_route_event_id,
                "route event id space exhausted; publishing future route events with \
                 the saturated id instead of panicking"
            );
        }
        if self.route_event_history.len() == ROUTE_EVENT_HISTORY_CAPACITY {
            self.route_event_history.pop_front();
        }
        let event = Arc::new(event);
        self.route_event_history.push_back(Arc::clone(&event));
        self.metrics.set_route_event_history_depth(
            i64::try_from(self.route_event_history.len()).unwrap_or(i64::MAX),
        );
        let _ = self.route_events_tx.send(event);
    }

    pub(super) fn update_policy_filtered_routes_for_prefixes(
        &mut self,
        target_peer: PeerId,
        prefixes: &HashSet<Prefix>,
        current: &HashSet<PolicyFilteredRouteKey>,
    ) {
        // The table of its group has the denied paths, see `denials_told`.
        if self.grouped_member_of(target_peer).is_some() {
            return;
        }
        if current.is_empty() && !self.policy_filtered_routes.contains_key(&target_peer) {
            return;
        }
        let readiness = &self.replacement_readiness;
        let update = |peer_routes: &mut BTreeMap<Prefix, PolicyFilteredBucket>, live| {
            PolicyFilteredBucket::update_for_prefixes(
                peer_routes,
                prefixes,
                current,
                readiness,
                live,
            )
        };
        let newly_filtered = if self.replacement_summary_groups.is_some() {
            let mut peer_routes = self
                .policy_filtered_routes
                .remove(&target_peer)
                .unwrap_or_default();
            let newly_filtered = update(&mut peer_routes, Some(self));
            if peer_routes.is_empty() {
                self.replacement_checkpoint(true);
                drop(peer_routes);
                self.replacement_checkpoint(true);
            } else {
                self.policy_filtered_routes.insert(target_peer, peer_routes);
            }
            newly_filtered
        } else {
            let peer_routes = self.policy_filtered_routes.entry(target_peer).or_default();
            let newly_filtered = update(peer_routes, None);
            if peer_routes.is_empty() {
                self.replacement_checkpoint(true);
                drop(self.policy_filtered_routes.remove(&target_peer));
                self.replacement_checkpoint(true);
            }
            newly_filtered
        };
        let mut newly_filtered = newly_filtered.into_iter();
        // Resolved only when an event is published.
        let target_peer_scope = if newly_filtered.as_slice().is_empty() {
            crate::route::AspaContextId::DEFAULT
        } else {
            self.session_peer_scope(target_peer)
        };
        for key in newly_filtered.by_ref() {
            self.replacement_checkpoint(false);
            let peer_scope = self.denial_source_scope(&key);
            self.publish_policy_filtered_key(key, peer_scope, target_peer_scope);
        }
        self.replacement_checkpoint(true);
        drop(newly_filtered);
        self.replacement_checkpoint(true);
    }

    /// The ASPA context of the route that `key` names.
    fn denial_source_scope(&self, key: &PolicyFilteredRouteKey) -> crate::route::AspaContextId {
        #[cfg(test)]
        slice_timing::record_work("denial_source_scope_lookups", 1);
        self.ribs
            .get(&key.source_peer)
            .and_then(|rib| rib.get(&key.prefix, key.path_id))
            .map_or(crate::route::AspaContextId::DEFAULT, |route| {
                route.aspa_context
            })
    }

    fn publish_policy_filtered_key(
        &mut self,
        key: PolicyFilteredRouteKey,
        peer_scope: crate::route::AspaContextId,
        target_peer_scope: crate::route::AspaContextId,
    ) {
        self.publish_route_event(RouteEvent {
            event_id: 0,
            event_type: RouteEventType::PolicyFiltered,
            prefix: key.prefix,
            peer: Some(key.source_peer.addr()),
            previous_peer: None,
            target_peer: Some(key.target_peer.addr()),
            peer_scope,
            previous_peer_scope: crate::route::AspaContextId::DEFAULT,
            target_peer_scope,
            timestamp_unix_ms: crate::event::unix_time_ms_now(),
            path_id: key.path_id,
            reason: "policy_denied".to_string(),
        });
    }

    pub(super) fn clear_policy_filtered_routes_for_peer(&mut self, target_peer: PeerId) {
        if !self.policy_filtered_routes.contains_key(&target_peer) {
            return;
        }
        with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                if let Some(mut routes) = manager.policy_filtered_routes.remove(&target_peer) {
                    while let Some((_, keys)) = routes.pop_first() {
                        manager.replacement_checkpoint_at("policy_filtered_history_cleanup", false);
                        if let PolicyFilteredBucket::Many(mut keys) = keys {
                            retire_hash_set(&mut keys, &mut || {
                                manager.replacement_checkpoint_at(
                                    "policy_filtered_history_cleanup",
                                    false,
                                );
                            });
                        }
                    }
                    manager.replacement_checkpoint_at("policy_filtered_history_cleanup", true);
                    drop(routes);
                    manager.replacement_checkpoint_at("policy_filtered_history_cleanup", true);
                }
            });
        });
    }

    fn publish_evpn_route_event(&mut self, event: crate::event::EvpnRouteEvent) {
        if self.evpn_route_event_history.len() == EVPN_ROUTE_EVENT_HISTORY_CAPACITY {
            self.evpn_route_event_history.pop_front();
        }
        let event = Arc::new(event);
        self.evpn_route_event_history.push_back(Arc::clone(&event));
        self.next_evpn_route_event_seq = self.next_evpn_route_event_seq.saturating_add(1);
        let _ = self.evpn_events_tx.send(event);
    }

    fn handle_bgpls_routes_received(
        &mut self,
        peer: PeerId,
        announced: Vec<crate::route::BgpLsRibRoute>,
        withdrawn: Vec<crate::route::BgpLsRouteKey>,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let mut affected: HashSet<crate::route::BgpLsRouteKey> = HashSet::new();
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();
        let replay = self.may_refresh_gr(peer);
        let mut refreshed = false;
        let mut displaced = 0usize;
        // An ordinary GR flag is not an input to the ORR topology.
        let mut orr_input_changed = false;

        {
            let rib = self.ribs.entry(peer).or_insert_with(|| AdjRibIn::new(peer));
            for key in withdrawn {
                let family = key.family.to_afi_safi();
                if rib.withdraw_bgpls(&key) {
                    displaced += 1;
                    affected.insert(key.clone());
                    orr_input_changed = true;
                }
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_bgpls.get_mut(&peer)
                    && stale.remove(&key)
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }

            for mut route in announced {
                let key = route.key();
                let family = route.family.to_afi_safi();
                self.attr_intern.intern(&mut route.attributes);
                orr_input_changed |= rib.get_bgpls(&key).is_none_or(|held| {
                    held.nlri != route.nlri
                        || held.attributes != route.attributes
                        || held.next_hop != route.next_hop
                        || held.peer_router_id != route.peer_router_id
                        || held.is_llgr_stale
                });
                if replay
                    && rib
                        .get_bgpls(&key)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    self.loc_rib.copy_bgpls_staleness(&route);
                    refreshed = true;
                } else {
                    affected.insert(key.clone());
                }
                displaced += usize::from(rib.insert_bgpls(route));
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_bgpls.get_mut(&peer)
                    && stale.resent(family, &key)
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }
        }

        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        if refreshed && affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.recompute_and_distribute_bgpls(&affected);
        // Settled by `handle_update_untimed` once this UPDATE is dispatched.
        if orr_input_changed && self.orr_rebuild_owed_updates == 0 {
            self.orr_rebuild_owed_updates = 1;
        }
        if displaced != 0 || !affected.is_empty() {
            self.defer_attr_gc(displaced);
            self.sync_attr_intern_gauge();
        }
    }

    fn handle_vpn_routes_received(
        &mut self,
        peer: PeerId,
        mut announced: Vec<crate::route::VpnRibRoute>,
        withdrawn: Vec<crate::route::VpnRibRouteKey>,
    ) {
        if let Some(down) = &self.down_next_hops {
            for route in &mut announced {
                route.status.set_next_hop_down(next_hop_down(
                    down,
                    route.origin_type,
                    route.next_hop,
                ));
            }
        }
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let mut affected: HashSet<crate::route::VpnRibRouteKey> = HashSet::new();
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();
        let replay = self.may_refresh_gr(peer) && !self.refreshing_next_hops();
        let mut refreshed = false;
        let mut displaced = 0usize;
        // Between two pages of a departure a stored best can be a route of the
        // departed source, which no received route may lose against.
        let source = (self.source_departure.is_none()).then_some(distribution::ReceiveSource {
            peer,
            withdraw_only: announced.is_empty(),
        });
        let bmp_in_post_keys: Vec<crate::route::VpnRibRouteKey> = if self.bmp_in_post_wanted() {
            let mut keys = withdrawn.clone();
            keys.extend(announced.iter().map(crate::route::VpnRibRoute::key));
            keys
        } else {
            Vec::new()
        };

        {
            let rib = self.ribs.entry(peer).or_insert_with(|| AdjRibIn::new(peer));
            for key in withdrawn {
                let family = key.afi_safi();
                if rib.withdraw_vpn(&key) {
                    displaced += 1;
                    affected.insert(key.clone());
                }
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_vpn.get_mut(&peer)
                    && stale.remove(&key)
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }

            for mut route in announced {
                let key = route.key();
                let family = route.afi_safi();
                // Selection finds a route's Adj-RIB-In by `route.peer`.
                debug_assert_eq!(route.peer, peer, "received route names another peer");
                self.attr_intern.intern(&mut route.attributes);
                if replay
                    && rib
                        .get_vpn(&key)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    if self.loc_rib.copy_vpn_staleness(&route) {
                        Self::publish_vpn_best_key(&mut self.vpn_best_changes_tx, route.nlri.key());
                    }
                    refreshed = true;
                } else {
                    affected.insert(key.clone());
                }
                displaced += usize::from(rib.insert_vpn(route));
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_vpn.get_mut(&peer)
                    && stale.resent(family, &key)
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }
        }

        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        if refreshed && affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.emit_bmp_in_post_changes(peer, &[], &bmp_in_post_keys);
        self.recompute_and_distribute_vpn(&affected, source, None);
        if displaced != 0 || !affected.is_empty() {
            self.defer_attr_gc(displaced);
            self.sync_attr_intern_gauge();
        }
    }

    /// Recompute the Loc-RIB VPN selection for each affected key across the
    /// current set of peer Adj-RIB-Ins, then distribute the changes to
    /// eligible peers. Shared by the receive path, peer teardown, and the
    /// GR-entry conservative withdraw so a departed peer's routes fall back
    /// to the next-best candidate (or are withdrawn downstream), mirroring
    /// the unicast/FlowSpec/EVPN/BGP-LS recompute + distribution pattern.
    fn recompute_vpn_keys(&mut self, affected: &HashSet<crate::route::VpnRibRouteKey>) {
        self.recompute_and_distribute_vpn(affected, None, None);
    }

    /// Send one changed selected VPN key to subscribers, if any. The
    /// channel is dropped when no receiver remains.
    fn publish_vpn_best_key(
        tx: &mut Option<broadcast::Sender<rustbgpd_wire::VpnRouteKey>>,
        key: rustbgpd_wire::VpnRouteKey,
    ) {
        let Some(receiver_count) = tx.as_ref().map(broadcast::Sender::receiver_count) else {
            return;
        };
        if receiver_count == 0 {
            *tx = None;
            return;
        }
        #[cfg(test)]
        crate::manager::slice_timing::record_work("vpn_best_change_keys", 1);
        let sent = tx.as_ref().is_some_and(|sender| sender.send(key).is_ok());
        if !sent {
            *tx = None;
        }
    }

    /// Send a batch of changed selected VPN keys to subscribers, if any.
    fn publish_vpn_best_keys(
        tx: &mut Option<broadcast::Sender<rustbgpd_wire::VpnRouteKey>>,
        keys: &HashSet<rustbgpd_wire::VpnRouteKey>,
    ) {
        let Some(receiver_count) = tx.as_ref().map(broadcast::Sender::receiver_count) else {
            return;
        };
        if receiver_count == 0 {
            *tx = None;
            return;
        }
        let mut closed = false;
        if let Some(sender) = tx.as_ref() {
            for key in keys {
                #[cfg(test)]
                crate::manager::slice_timing::record_work("vpn_best_change_keys", 1);
                if sender.send(*key).is_err() {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            *tx = None;
        }
    }

    fn handle_labeled_routes_received(
        &mut self,
        peer: PeerId,
        announced: Vec<crate::route::LabeledRibRoute>,
        withdrawn: Vec<crate::route::LabeledRibRouteKey>,
    ) {
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let mut affected: HashSet<crate::route::LabeledRibRouteKey> = HashSet::new();
        let mut removed_stale_counts: HashMap<(Afi, Safi), usize> = HashMap::new();
        let replay = self.may_refresh_gr(peer);
        let mut refreshed = false;
        let mut displaced = 0usize;
        let source = distribution::ReceiveSource {
            peer,
            withdraw_only: announced.is_empty(),
        };

        {
            let rib = self.ribs.entry(peer).or_insert_with(|| AdjRibIn::new(peer));
            for key in withdrawn {
                let family = key.afi_safi();
                if rib.withdraw_labeled(&key) {
                    displaced += 1;
                    affected.insert(key);
                }
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_labeled.get_mut(&peer)
                    && stale.remove(&key)
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }

            for mut route in announced {
                let key = route.key();
                let family = route.afi_safi();
                // Selection finds a route's Adj-RIB-In by `route.peer`.
                debug_assert_eq!(route.peer, peer, "received route names another peer");
                self.attr_intern.intern(&mut route.attributes);
                if replay
                    && rib
                        .get_labeled(&key)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    self.loc_rib.copy_labeled_staleness(&route);
                    refreshed = true;
                } else {
                    affected.insert(key);
                }
                displaced += usize::from(rib.insert_labeled(route));
                if active_refresh.contains(&family)
                    && let Some(stale) = self.refresh_stale_labeled.get_mut(&peer)
                    && stale.resent(family, &key)
                {
                    *removed_stale_counts.entry(family).or_default() += 1;
                }
            }
        }

        for ((afi, safi), count) in removed_stale_counts {
            self.decrement_refresh_stale_count(peer, afi, safi, count);
        }
        self.update_peer_refresh_metrics(peer);
        if refreshed && affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.recompute_and_distribute_labeled(&affected, Some(source));
        if displaced != 0 || !affected.is_empty() {
            self.defer_attr_gc(displaced);
            self.sync_attr_intern_gauge();
        }
    }

    /// Recompute the Loc-RIB labeled selection for each affected key across
    /// the current set of peer Adj-RIB-Ins, then distribute the changes to
    /// eligible peers, mirroring [`Self::recompute_vpn_keys`].
    fn recompute_labeled_keys(&mut self, affected: &HashSet<crate::route::LabeledRibRouteKey>) {
        self.recompute_and_distribute_labeled(affected, None);
    }

    /// RT-Constrain ingest (RFC 4684). Mirrors the VPN receive path; after
    /// the Adj-RIB-In mutation the peer's RT membership is rebuilt so the
    /// VPNv4/VPNv6 Adj-RIB-Out restages under the new filter.
    fn handle_rtc_routes_received(
        &mut self,
        peer: PeerId,
        announced: Vec<crate::route::RtcRibRoute>,
        withdrawn: Vec<crate::route::RtcRibRouteKey>,
    ) {
        let family = crate::route::RtcRibRouteKey::afi_safi();
        let active_refresh = self
            .refresh_in_progress
            .get(&peer)
            .is_some_and(|families| families.contains(&family));
        let mut affected: HashSet<crate::route::RtcRibRouteKey> = HashSet::new();
        let mut removed_stale = 0usize;
        let replay = self.may_refresh_gr(peer);
        let mut refreshed = false;
        let mut displaced = 0usize;

        {
            let rib = self.ribs.entry(peer).or_insert_with(|| AdjRibIn::new(peer));
            for key in withdrawn {
                if rib.withdraw_rtc(&key) {
                    displaced += 1;
                    affected.insert(key.clone());
                }
                if active_refresh
                    && let Some(stale) = self.refresh_stale_rtc.get_mut(&peer)
                    && stale.remove(&key)
                {
                    removed_stale += 1;
                }
            }
            for mut route in announced {
                let key = route.key();
                if active_refresh
                    && let Some(stale) = self.refresh_stale_rtc.get_mut(&peer)
                    && stale.resent((Afi::Ipv4, Safi::RtConstrain), &key)
                {
                    removed_stale += 1;
                }
                self.attr_intern.intern(&mut route.attributes);
                if replay
                    && rib
                        .get_rtc(&key)
                        .is_some_and(|old| old.gr_refreshed_by(&route))
                {
                    self.loc_rib.copy_rtc_staleness(&route);
                    refreshed = true;
                } else {
                    affected.insert(key);
                }
                displaced += usize::from(rib.insert_rtc(route));
            }
        }

        self.decrement_refresh_stale_count(peer, family.0, family.1, removed_stale);
        self.update_peer_refresh_metrics(peer);
        if refreshed && affected.is_empty() {
            self.advance_table_pages_except_flowspec();
        }
        self.recompute_rtc_keys(&affected);
        if displaced != 0 || !affected.is_empty() {
            self.defer_attr_gc(displaced);
            self.sync_attr_intern_gauge();
        }
        if !self.selection_deferred(family) {
            // Deriving the membership is membership-sized and a changed one
            // walks the member's group VPN table per membership entry (or
            // restages the peer), so the unit takes the readiness lane.
            self.with_ingest_readiness(|manager| {
                manager.rebuild_rtc_membership_and_restage_vpn(peer);
            });
        }
    }

    /// Rebuild `peer`'s RT-Constrain membership from its Adj-RIB-In (all
    /// paths) and route the result through [`Self::set_rt_membership`] —
    /// the corrective emit (grouped delta walk or per-peer restage) fires
    /// there iff the membership actually changed.
    fn rebuild_rtc_membership_and_restage_vpn(&mut self, peer: PeerId) {
        let membership = self.rtc_membership_from_rib(peer);
        self.set_rt_membership(peer, Some(membership));
    }

    /// THE single Φ-write function (design §2.3 / risk 1): EVERY mutation
    /// of `peer_rt_membership` routes through here, so a membership
    /// change can never be split from its corrective emit. Sites:
    ///
    /// - `rebuild_rtc_membership_and_restage_vpn` (RTC routes received,
    ///   RFC 7313 stale sweeps, GR/LLGR sweeps) → `Some(derived)`;
    /// - `register_active_session` at `PeerUp` → `Some` (empty-strict,
    ///   or GR-re-derived) / `None` (family not negotiated) — both run
    ///   BEFORE the outbound registration, so no corrective emit fires
    ///   and the Φ-filtered initial-dump replay covers delivery;
    /// - `clear_outbound_peer_state` teardown → `None` (the outbound
    ///   registration is going away; nothing to correct).
    ///
    /// Corrective emit for a changed Φ on a live registration: a member
    /// of a VPN-staging group takes the membership-delta table walk
    /// (zero policy evals, table untouched — design §2.3). For everyone
    /// else the VPN and EVPN keys are compared with the Adj-RIB-Out, or
    /// all of it is through the resync while the client is behind. An
    /// unchanged membership is a strict no-op.
    fn set_rt_membership(&mut self, peer: PeerId, membership: Option<RtcMembership>) {
        // Removing Φ is valid only before outbound registration (a new
        // session that did not negotiate RTC) or after deregistration during
        // teardown. On a live registration it would silently change the peer
        // from RT-filtered to unfiltered without a corrective VPN emission.
        // Keep this before the equality early-return so an already-absent
        // entry cannot conceal an invalid live call.
        debug_assert!(
            membership.is_some() || !self.outbound_peers.contains_key(&peer),
            "RT membership may be cleared only before outbound registration or after deregistration"
        );
        // Compare with checkpoints; publication only shares the membership
        // handle, so the prior value is never deep-copied.
        if self.same_rtc_membership(self.peer_rt_membership.get(&peer), membership.as_ref()) {
            return;
        }
        // Grouped VPN pages read the current membership even when emission defers.
        self.advance_advertised_pages_except_flowspec();
        let Some(new) = membership else {
            self.peer_rt_membership.remove(&peer);
            return;
        };
        if self.selection_release_resync_pending(peer) && self.vpn_grouped_member_of(peer).is_some()
        {
            // A membership delta cannot settle the other families release skipped.
            self.mark_outbound_dirty(peer);
        }
        let published = new.clone();
        let old = self.peer_rt_membership.insert(peer, published);
        if !self.outbound_peers.contains_key(&peer) {
            return;
        }
        // The VPN turn of a paged first table reads this membership.
        if old.as_ref().is_none_or(RtcMembership::is_empty)
            && !new.is_empty()
            && !self.preparing_initial_replay(peer)
            && self.start_private_vpn_tables(peer)
        {
            return;
        }
        // RT-Constrain filters VPN and EVPN only, so only their rows are
        // compared and sent (RFC 4684 §3.2).
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            replacement_readiness_checkpoint_at(&readiness, "selection_evpn", false);
        };
        let families = self.peer_sendable_families.get(&peer);
        let sends = |safi| families.is_some_and(|families| families.iter().any(|f| f.1 == safi));
        let (restages_vpn, sends_evpn) = (sends(Safi::MplsVpn), sends(Safi::Evpn));
        if let Some(gid) = self.vpn_grouped_member_of(peer) {
            // Absent prior membership on a live RTC registration
            // resolves to strict empty — the `rtc_export_filter` rule.
            let old = old.unwrap_or_default();
            self.apply_rtc_membership_delta_to_grouped_member(peer, gid, &old, &new);
        } else if !self.settled_for_membership_change(peer) {
            self.mark_outbound_dirty(peer);
            self.distribute_scoped_resync([peer], HashMap::new(), false);
            return;
        } else if restages_vpn {
            // A concurrent labeled join can keep VPN discovery live here.
            let families = self.restart_vpn_scans(peer);
            if !families.is_empty() {
                let mut keys: HashSet<rustbgpd_wire::VpnRouteKey> = HashSet::new();
                let sent = self.adj_ribs_out.get(&peer);
                keys.extend(
                    (self.loc_rib.iter_vpn())
                        .chain(sent.into_iter().flat_map(AdjRibOut::iter_vpn))
                        .inspect(|_| checkpoint())
                        .map(|route| route.nlri.key())
                        .filter(|key| families.contains(&outbound_owing::OwedFamily::vpn_of(key))),
                );
                self.distribute_vpn_changes(&keys, &keys, Some(&HashSet::from([peer])));
                retire_hash_set(&mut keys, &mut checkpoint);
            }
        }
        // Negotiated RTC excludes EVPN group ownership even when UC/VPN
        // remain grouped, so the VPN delta walk does not cover EVPN:
        // restage its private view under the new Φ. Future grouped RTC
        // needs OLD Φ capture before publication and separate qualification.
        // A dirty peer's pending resync already does. A dormant startup
        // can have advertised rows before the first waiter arms; release
        // restages that frozen private inventory under the current Φ.
        if sends_evpn
            && !self.dirty_peers.contains(&peer)
            && !self.selection_deferred((Afi::L2Vpn, Safi::Evpn))
        {
            let mut keys: HashSet<rustbgpd_wire::EvpnRouteKey> = HashSet::new();
            let sent = self.adj_ribs_out.get(&peer);
            keys.extend(
                (self.loc_rib.iter_evpn())
                    .chain(sent.into_iter().flat_map(AdjRibOut::iter_evpn))
                    .inspect(|_| checkpoint())
                    .map(crate::route::EvpnRibRoute::key),
            );
            // No winner changed, so no pass logged these keys: under
            // a cursor they join this receiver's own owed set.
            self.distribute_evpn_keys_to_peer(peer, &keys, &mut checkpoint);
            retire_hash_set(&mut keys, &mut checkpoint);
        }
    }

    /// Derive `peer`'s RT-Constrain membership from its Adj-RIB-In (all
    /// paths, stale included — GR-preserved interest keeps filtering VPN
    /// advertisements through the restart window). Shared by the rebuild
    /// seam above and the GR re-establish path in
    /// `register_active_session`.
    ///
    /// Collection is reserved from the RTC table size, and the sort and
    /// dedup checkpoint per comparison.
    fn rtc_membership_from_rib(&self, peer: PeerId) -> RtcMembership {
        let mut has_default = false;
        let rib = self.ribs.get(&peer);
        let mut entries: Vec<rustbgpd_wire::RtcNlri> =
            Vec::with_capacity(rib.map_or(0, AdjRibIn::rtc_len));
        self.replacement_checkpoint_at("selection_rtc_membership", false);
        if let Some(rib) = rib {
            for route in rib.iter_rtc() {
                self.replacement_checkpoint_at("selection_rtc_membership", false);
                if route.nlri.is_default() {
                    has_default = true;
                } else {
                    entries.push(route.nlri);
                }
            }
        }
        RtcMembership::from_entries_with_checkpoint(has_default, entries, &mut || {
            self.replacement_checkpoint_at("rtc_membership_sort", false);
        })
    }

    /// Membership equality with a publication checkpoint per compared entry.
    fn same_rtc_membership(
        &self,
        left: Option<&RtcMembership>,
        right: Option<&RtcMembership>,
    ) -> bool {
        match (left, right) {
            (None, None) => true,
            (Some(left), Some(right)) => {
                let mut checkpoint =
                    || self.replacement_checkpoint_at("rtc_membership_publish", false);
                left.0.has_default == right.0.has_default
                    && crate::orr::eq_with_checkpoint(
                        &left.0.exact,
                        &right.0.exact,
                        &mut checkpoint,
                    )
                    && crate::orr::eq_with_checkpoint(
                        &left.0.short,
                        &right.0.short,
                        &mut checkpoint,
                    )
            }
            _ => false,
        }
    }

    /// Recompute the Loc-RIB RT-Constrain selection for each affected key
    /// and distribute the changes, mirroring [`Self::recompute_vpn_keys`].
    fn recompute_rtc_keys(&mut self, affected: &HashSet<crate::route::RtcRibRouteKey>) {
        self.recompute_and_distribute_rtc(affected);
    }

    /// Recompute the Loc-RIB BGP-LS selection for each affected key across the
    /// current set of peer Adj-RIB-Ins.
    ///
    /// Shared by the receive path and the peer-teardown cleanup so a departed
    /// peer's routes fall back to the next-best remaining candidate (or are
    /// removed when no peer still advertises the key), mirroring the
    /// unicast/FlowSpec/EVPN recompute + distribution pattern.
    fn recompute_bgpls_keys(&mut self, affected: &HashSet<crate::route::BgpLsRouteKey>) {
        self.recompute_and_distribute_bgpls(affected);
        // An empty affected set means no BGP-LS route actually changed
        // (e.g. a withdraw of a key not held, or an empty batch), so the
        // Adj-RIB-In topology union is byte-identical and the SPF surface
        // cannot have moved — skip the topology rebuild + per-vantage SPF
        // (LAN-189). Vantage-config changes go through `bind_orr_vantage`
        // and `unbind_orr_vantage`, not this seam, so they are unaffected
        // by this guard.
        if affected.is_empty() {
            return;
        }
        // Every BGP-LS mutation seam but receive routes through here — the
        // enhanced-refresh EoRR sweep (`finish_route_refresh`), the GR
        // entry sweep (`handle_peer_graceful_restart`, recompute-then-GC
        // ordering), and BGP-LS-bearing peer teardown
        // (`clear_peer_adj_rib_in`). Receive owes the same rebuild through
        // `settle_orr_rebuild`, once per queued burst of UPDATEs.
        self.rebuild_orr_and_resync();
    }

    /// Rebuild the ORR cache now and resync the peers bound to a changed
    /// vantage. The resync marks them dirty first, so its distribution pass
    /// takes its own readiness owners.
    fn rebuild_orr_and_resync(&mut self) {
        self.orr_rebuild_owed_updates = 0;
        let changed = self.recompute_orr_owned();
        self.resync_orr_bound_peers(&changed);
    }

    /// [`Self::recompute_orr`] for a caller that may hold no readiness
    /// owner. Building the topology, one SPF per vantage and retiring the
    /// replaced cache are topology-sized, so the rebuild takes the lane for
    /// its checkpoints to serve. With no vantage and nothing cached it is a
    /// constant-time early-out and takes nothing.
    ///
    /// A rebuild still owed for received BGP-LS UPDATEs is paid first, with
    /// its resync: this call's changed set is relative to the cache it
    /// replaces, and a caller may discard it.
    pub(super) fn recompute_orr_owned(&mut self) -> HashSet<IpAddr> {
        if self.orr_rebuild_owed_updates > 0 {
            self.rebuild_orr_and_resync();
        }
        if self.peer_orr_vantage.is_empty() && self.orr.is_empty() {
            self.recompute_orr()
        } else {
            self.with_ingest_readiness(Self::recompute_orr)
        }
    }

    /// Pay an owed ORR rebuild unless the next queued primary update is
    /// another BGP-LS UPDATE: a burst of them rebuilds the topology once, at
    /// its end, instead of once per UPDATE. Selection and BGP-LS
    /// distribution are never deferred.
    ///
    /// While a rebuild is owed the actor dispatches only those queued BGP-LS
    /// UPDATEs and serves the readiness lane: `run_actor` drains them before
    /// any timer, resync tick, prestage slice, deferred registration or
    /// validation chunk, and `handle_update_untimed` rebuilds before any
    /// other update or query. So nothing that reads the cache, and no
    /// staging for an ORR-bound peer, runs against the older topology. The
    /// burst ends at [`ORR_REBUILD_COALESCE_MAX`] UPDATEs, or at once when a
    /// due timer's admission cutoff is exhausted.
    fn settle_orr_rebuild(&mut self) {
        if self.orr_rebuild_owed_updates == 0 {
            return;
        }
        if self.orr_rebuild_owed_updates < ORR_REBUILD_COALESCE_MAX
            && !self.primary_read_ahead_cutoff_reached()
        {
            self.parked.peek(&mut self.rx);
            if self.first_group_allows_lookahead()
                && matches!(
                    self.parked.head().map(intake::operation),
                    Some(RibUpdate::BgpLsRoutesReceived { .. })
                )
            {
                self.orr_rebuild_owed_updates += 1;
                return;
            }
        }
        self.rebuild_orr_and_resync();
    }

    /// Mark every established peer bound to a changed ORR vantage dirty so
    /// the bounded resync tick (`resync_dirty_peers`) restages them one peer
    /// per turn at the backlog cadence instead of walking the full Loc-RIB
    /// for all bound peers synchronously in one actor turn.
    fn resync_orr_bound_peers(&mut self, changed: &HashSet<IpAddr>) {
        if changed.is_empty() {
            return;
        }
        let bound: Vec<PeerId> = self
            .peer_orr_vantage
            .iter()
            .filter(|(peer, vantage)| {
                changed.contains(*vantage) && self.outbound_peers.contains_key(*peer)
            })
            .map(|(peer, _)| *peer)
            .collect();
        if bound.is_empty() {
            return;
        }
        // Preserve the single dirty-marking seam: ORR currently disqualifies
        // grouping, but routing through the helper also marks group state if
        // that eligibility rule changes later.
        for peer in bound {
            self.mark_outbound_dirty(peer);
        }
    }

    /// The ORR topology input: every peer's BGP-LS Adj-RIB-In, excluding
    /// families whose selection is still deferred. The vantage cache and
    /// every on-demand read share this one definition, so a read cannot
    /// change source when the vantage set empties or fills.
    pub(super) fn build_orr_topology(&self) -> crate::orr::OrrTopology {
        self.build_orr_topology_with_checkpoint(&mut || {}, &mut || {})
    }

    /// [`Self::build_orr_topology`] with `scan` called for every visited
    /// input, deferred-family exclusions included, and `build` inside the
    /// topology construction.
    fn build_orr_topology_with_checkpoint(
        &self,
        scan: &mut impl FnMut(),
        build: &mut impl FnMut(),
    ) -> crate::orr::OrrTopology {
        let mut inputs = 0_usize;
        for rib in self.ribs.values() {
            scan();
            inputs = inputs.saturating_add(rib.bgpls_len());
        }
        crate::orr::OrrTopology::build_with_checkpoint(
            // A leading `None` per RIB yields a checkpoint even for a peer
            // with no BGP-LS routes, so empty tables cannot accumulate inside
            // one `next()`.
            self.ribs
                .values()
                .flat_map(|rib| std::iter::once(None).chain(rib.iter_bgpls().map(Some)))
                .inspect(|_| scan())
                .flatten()
                .filter(|route| !self.selection_deferred(route.family.to_afi_safi())),
            inputs,
            build,
        )
    }

    /// Rebuild the cached RFC 9107 ORR state: one topology from the
    /// BGP-LS Adj-RIB-In union, one SPF per DISTINCT configured vantage
    /// IP. Returns the vantages whose next-hop cost surface changed
    /// (consumed by [`Self::resync_orr_bound_peers`] to dirty their
    /// bound peers). Early-outs with no
    /// topology build and no SPF while `peer_orr_vantage` is empty, so
    /// non-ORR deployments pay nothing on BGP-LS churn.
    ///
    /// Under a readiness owner, every unit checkpoints: the inventory scan,
    /// topology construction, lookup comparison, vantage collection and
    /// resolution, SPF, signature sorting and comparison, and retirement of
    /// the replaced state. Each collection is reserved before it fills.
    #[expect(
        clippy::too_many_lines,
        reason = "one readiness-owned rebuild keeps every ORR unit's checkpoint in view"
    )]
    pub(super) fn recompute_orr(&mut self) -> HashSet<IpAddr> {
        let readiness = self.replacement_readiness.clone();
        let mut scan = || replacement_readiness_checkpoint_at(&readiness, "orr_scan", false);
        let mut build = || replacement_readiness_checkpoint_at(&readiness, "orr_build", false);
        let mut compare = || replacement_readiness_checkpoint_at(&readiness, "orr_compare", false);
        let mut vantage_step =
            || replacement_readiness_checkpoint_at(&readiness, "orr_vantages", false);
        let mut spf_step = || replacement_readiness_checkpoint_at(&readiness, "orr_spf", false);
        let mut signature_step =
            || replacement_readiness_checkpoint_at(&readiness, "orr_signature", false);
        let mut retire = || replacement_readiness_checkpoint_at(&readiness, "orr_retire", false);
        if self.peer_orr_vantage.is_empty() {
            if !self.orr.is_empty() {
                log_orr_input_transition(
                    self.orr.topology.input_diagnostics(),
                    crate::orr::OrrInputDiagnostics::default(),
                );
                std::mem::take(&mut self.orr).retire_with(&mut retire);
            }
            self.metrics.set_orr_topology_nodes(0);
            self.metrics.set_orr_topology_links(0);
            self.metrics.set_orr_unresolved_vantages(0);
            self.metrics
                .set_orr_input_diagnostics(crate::orr::OrrInputDiagnostics::default().values());
            return HashSet::new();
        }
        // The vantage cache below now serves paged topology reads.
        if let Some(page) = self.orr_page_topology.take() {
            let (_, topology) = *page;
            topology.retire_with(&mut retire);
        }

        let topology = self.build_orr_topology_with_checkpoint(&mut scan, &mut build);
        let input_diagnostics = topology.input_diagnostics();
        log_orr_input_transition(self.orr.topology.input_diagnostics(), input_diagnostics);
        // Next-hop costs also depend on exact address ownership and covering
        // prefix advertisers/metrics, which can move without any node distance.
        let lookup_changed =
            !topology.same_next_hop_lookup_with_checkpoint(&self.orr.topology, &mut compare);
        let mut vantages = HashSet::with_capacity(self.peer_orr_vantage.len());
        vantage_step();
        #[cfg(test)]
        let reserved = vantages.capacity();
        for &vantage in self.peer_orr_vantage.values() {
            vantage_step();
            vantages.insert(vantage);
        }
        #[cfg(test)]
        crate::orr::rebuild_growth::record("orr_vantages", reserved, vantages.capacity());
        let mut changed = HashSet::with_capacity(vantages.len());
        vantage_step();
        let mut spf = HashMap::with_capacity(vantages.len());
        vantage_step();
        let mut resolved = HashMap::with_capacity(vantages.len());
        vantage_step();
        let mut signatures = HashMap::with_capacity(vantages.len());
        vantage_step();
        #[cfg(test)]
        let reserved = (
            changed.capacity(),
            spf.capacity(),
            resolved.capacity(),
            signatures.capacity(),
        );
        for vantage in vantages {
            vantage_step();
            let results = Self::orr_vantage_results(
                &self.metrics,
                &topology,
                vantage,
                self.orr.resolved.get(&vantage).copied(),
                &mut vantage_step,
                &mut spf_step,
                &mut signature_step,
            );
            resolved.insert(vantage, results.is_some());
            if let Some((result, signature)) = results {
                if lookup_changed
                    || self.orr.signatures.get(&vantage).is_none_or(|previous| {
                        !crate::orr::eq_with_checkpoint(previous, &signature, &mut signature_step)
                    })
                {
                    changed.insert(vantage);
                }
                spf.insert(vantage, result);
                signatures.insert(vantage, signature);
            } else if self.orr.spf.contains_key(&vantage) {
                // Resolved → unresolved is a change too: bound peers
                // revert to the standard best path (PR-4).
                changed.insert(vantage);
            }
        }

        let unresolved = resolved
            .values()
            .inspect(|_| vantage_step())
            .filter(|resolved| !**resolved)
            .count();
        self.metrics
            .set_orr_topology_nodes(i64::try_from(topology.node_count()).unwrap_or(i64::MAX));
        self.metrics
            .set_orr_topology_links(i64::try_from(topology.link_count()).unwrap_or(i64::MAX));
        self.metrics
            .set_orr_unresolved_vantages(i64::try_from(unresolved).unwrap_or(i64::MAX));
        self.metrics
            .set_orr_input_diagnostics(input_diagnostics.values());
        #[cfg(test)]
        {
            crate::orr::rebuild_growth::record("orr_changed", reserved.0, changed.capacity());
            crate::orr::rebuild_growth::record("orr_spf_results", reserved.1, spf.capacity());
            crate::orr::rebuild_growth::record("orr_resolved", reserved.2, resolved.capacity());
            crate::orr::rebuild_growth::record("orr_signatures", reserved.3, signatures.capacity());
        }
        std::mem::replace(
            &mut *self.orr,
            crate::orr::OrrState {
                topology,
                spf,
                resolved,
                signatures,
            },
        )
        .retire_with(&mut retire);
        changed
    }

    /// The cached results of one vantage over `topology`: one SPF and its
    /// signature, or `None` if the vantage resolves to no node.
    fn orr_vantage_results(
        metrics: &BgpMetrics,
        topology: &crate::orr::OrrTopology,
        vantage: IpAddr,
        was_resolved: Option<bool>,
        vantage_step: &mut impl FnMut(),
        spf_step: &mut impl FnMut(),
        signature_step: &mut impl FnMut(),
    ) -> Option<(crate::orr::SpfResult, crate::orr::SpfSignature)> {
        let node = topology.resolve_node_with_checkpoint(vantage, vantage_step);
        // Log once per transition (a fresh vantage counts as one).
        match (was_resolved, node.is_some()) {
            (Some(true) | None, false) => warn!(
                %vantage,
                "ORR vantage does not resolve to a BGP-LS topology node — \
                 bound peers fall back to the standard best path"
            ),
            (Some(false) | None, true) => {
                info!(%vantage, "ORR vantage resolved to a BGP-LS topology node");
            }
            (Some(true), true) | (Some(false), false) => {}
        }
        let result = topology.spf_with_checkpoint(node?, spf_step);
        metrics.record_orr_spf_run();
        let signature = topology.spf_signature_with_checkpoint(&result, signature_step);
        Some((result, signature))
    }

    /// Bind a registering peer to its ORR vantage, with the vantage's results
    /// cached before the peer's initial table reads them. A cached vantage
    /// costs nothing and a new one a single SPF over the cached topology;
    /// only the first vantage builds the topology.
    ///
    /// An owed rebuild is paid before the peer is bound, so its resync
    /// reaches only the peers bound before.
    pub(super) fn bind_orr_vantage(&mut self, peer: PeerId, vantage: IpAddr) {
        if self.orr_rebuild_owed_updates > 0 {
            self.rebuild_orr_and_resync();
        }
        self.peer_orr_vantage.insert(peer, vantage);
        if self.orr.is_empty() {
            // The changed set can only name this peer's vantage, and its
            // initial table follows.
            self.recompute_orr_owned();
        } else if !self.orr.resolved.contains_key(&vantage) {
            self.with_ingest_readiness(|manager| manager.add_orr_vantage(vantage));
        }
    }

    fn add_orr_vantage(&mut self, vantage: IpAddr) {
        let readiness = self.replacement_readiness.clone();
        let results = Self::orr_vantage_results(
            &self.metrics,
            &self.orr.topology,
            vantage,
            None,
            &mut || replacement_readiness_checkpoint_at(&readiness, "orr_vantages", false),
            &mut || replacement_readiness_checkpoint_at(&readiness, "orr_spf", false),
            &mut || replacement_readiness_checkpoint_at(&readiness, "orr_signature", false),
        );
        self.orr.resolved.insert(vantage, results.is_some());
        if let Some((spf, signature)) = results {
            self.orr.spf.insert(vantage, spf);
            self.orr.signatures.insert(vantage, signature);
        }
        self.publish_orr_unresolved_vantages();
    }

    /// End `peer`'s ORR binding. The last peer of a vantage drops that
    /// vantage's results, and the last binding the whole cache. No other
    /// vantage's costs move, so nothing is recomputed.
    pub(super) fn unbind_orr_vantage(&mut self, peer: PeerId) {
        let Some(vantage) = self.peer_orr_vantage.remove(&peer) else {
            return;
        };
        if self.peer_orr_vantage.is_empty() {
            self.recompute_orr_owned();
        } else if !self.peer_orr_vantage.values().any(|used| *used == vantage) {
            self.with_ingest_readiness(|manager| manager.drop_orr_vantage(vantage));
        }
    }

    fn drop_orr_vantage(&mut self, vantage: IpAddr) {
        self.orr.resolved.remove(&vantage);
        self.orr.spf.remove(&vantage);
        if let Some(mut signature) = self.orr.signatures.remove(&vantage) {
            let readiness = self.replacement_readiness.clone();
            retire_vec(&mut signature, &mut || {
                replacement_readiness_checkpoint_at(&readiness, "orr_retire", false);
            });
        }
        self.publish_orr_unresolved_vantages();
    }

    fn publish_orr_unresolved_vantages(&self) {
        // Each resolved vantage has one SPF result, an unresolved one has none.
        let unresolved = self.orr.resolved.len().saturating_sub(self.orr.spf.len());
        self.metrics
            .set_orr_unresolved_vantages(i64::try_from(unresolved).unwrap_or(i64::MAX));
    }

    /// Run the RIB manager event loop until the channel is closed.
    ///
    /// When dirty peers exist (from failed outbound sends), a persistent
    /// resync timer fires to retry distribution independently of both
    /// incoming mutations and non-mutating query traffic. The timer is
    /// started when `dirty_peers` transitions from empty to non-empty and
    /// reset after each retry tick; it is not recreated per loop iteration,
    /// so incoming messages cannot starve it.
    ///
    /// Every poll, and every readiness-checkpoint slice within it, is timed
    /// into `bgp_rib_actor_slice_seconds`.
    pub async fn run(self) {
        let recorder = self.metrics.rib_actor_slice_recorder();
        let suspended = Arc::clone(&self.actor_suspended);
        drop(slice_timing::TimedActor::new(self.run_actor(), recorder, suspended).await);
    }

    /// The actor loop. It returns the manager once the primary channel
    /// closes, so a test can run a segment through the real loop and keep
    /// driving the same manager afterwards.
    #[expect(
        clippy::too_many_lines,
        reason = "event loop with timer arms and query draining"
    )]
    async fn run_actor(mut self) -> Self {
        // Persistent timer: starts far in the future (disabled). Reset to
        // DIRTY_RESYNC_INTERVAL when dirty_peers becomes non-empty.
        let resync_sleep = tokio::time::sleep(DIRTY_RESYNC_INTERVAL);
        tokio::pin!(resync_sleep);
        let mut resync_armed = false;
        // A released marker has work to do now. Keep its deadline independent
        // of the ordinary resync timer, which may already be waiting on refusal.
        let marker_release_sleep = tokio::time::sleep(DIRTY_RESYNC_BACKLOG_INTERVAL);
        tokio::pin!(marker_release_sleep);
        let mut marker_release_armed = false;
        // Returning a table operation wakes the data drain. A refused marker
        // uses the ordinary retry interval even while other peers return credit.
        let marker_retry_sleep = tokio::time::sleep(DIRTY_RESYNC_INTERVAL);
        tokio::pin!(marker_retry_sleep);
        let mut marker_retry_armed = false;
        let latch_released = Arc::clone(&self.outbound_latch_released);
        let mut query_rx_open = true;
        let mut primary_run = PrimaryRunBudget::default();
        // Whether the previous iteration ran a departure turn, and the longest
        // unit the live departure has run so far.
        let mut departure_turn = false;
        // A clean transition's last poll continued: its seam may admit
        // primary UPDATEs in a turn of its own before the next poll.
        let mut transition_seam_due = false;
        let mut longest_departure_unit = std::time::Duration::ZERO;
        // Start of the primary work admitted since the last prestage slice.
        let mut prestage_primary_since: Option<std::time::Instant> = None;
        let mut release_primary_due = true;
        let mut registration_primary_due = true;
        let mut handoff_due = true;
        let mut retirement_primary_due = true;
        let mut served_attr_gc = false;
        let mut served_resync = false;
        let mut registration_search = 0;
        let mut optional_registration_due = false;

        // A deferred attribute sweep must also run when UPDATE traffic stops.
        let attr_gc_sleep = tokio::time::sleep(ATTR_INTERN_GC_INTERVAL);
        tokio::pin!(attr_gc_sleep);

        // GR stale sweep timer — reset each iteration to the nearest deadline.
        let gr_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(gr_sleep);

        // LLGR stale sweep timer — reset each iteration to the nearest deadline.
        let llgr_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(llgr_sleep);

        // Enhanced route refresh timer — reset each iteration to the nearest
        // active refresh deadline.
        let refresh_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(refresh_sleep);

        // RFC 4684 §6 VPN/EVPN End-of-RIB hold cap — reset each iteration to
        // the nearest held peer's deadline.
        let rtc_eor_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(rtc_eor_sleep);

        // RFC 4724 restarting-speaker selection-deferral timer. The roster
        // and deadline are frozen before this actor starts.
        let selection_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(selection_sleep);

        // ADR-0137 conditional-advertisement settle timer — reset each
        // iteration to the earliest armed settle deadline.
        let conditional_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(conditional_sleep);

        // Registration-wait sample: armed only while a wait may exist, so a
        // registration lost while the actor is idle still ages on the gauge.
        let registration_wait_sleep = tokio::time::sleep(std::time::Duration::from_hours(24));
        tokio::pin!(registration_wait_sleep);

        self.service_deadline = Some(tokio::time::Instant::now() + self.service_interval);
        loop {
            self.helper_rows_left = Some(crate::outbound_credit::CHUNK_ROWS);
            #[cfg(feature = "history-pages")]
            if self.first_group_build.is_some()
                && let Some(ready) = self.history_page.take()
            {
                let (resume, wait) = tokio::sync::oneshot::channel();
                if ready.send(resume).is_ok() {
                    let _ = wait.await;
                }
            }
            if self.service_due() {
                let next = tokio::time::Instant::now() + self.service_interval;
                match self.offer_paced_service_with_run(&mut primary_run) {
                    service_opportunity::PacedService::CaughtUp => {
                        self.service_deadline = Some(next);
                    }
                    service_opportunity::PacedService::MoreWork => {}
                    service_opportunity::PacedService::YieldForExpiry => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                }
            }
            // The last dispatch can have accepted a policy cohort, which yields
            // *after* its page, too late for entry.
            if self.pending_clean_policy_transition.is_some() && primary_run.take_owed_run(&self) {
                tokio::task::yield_now().await;
                continue;
            }
            if self.source_departure.is_none()
                && let Some(expiry) = self.stale_expiry.take()
            {
                self.advance_stale_expiry(expiry);
                self.drain_readiness_queries(None);
                tokio::task::yield_now().await;
                continue;
            }
            if self.source_departure.is_some() {
                // An UPDATE admitted between departure batches can lose the
                // capacity notice lane. Fail stop as the loop top does.
                if self.dampening_history.notice_failed() {
                    tracing::error!(
                        "dampening capacity disable owner unavailable; terminating RIB actor"
                    );
                    return self;
                }
                // The poll that started this departure also tore down its
                // source. Give the departure's units a poll of their own.
                if !departure_turn {
                    departure_turn = true;
                    longest_departure_unit = std::time::Duration::ZERO;
                    self.drain_readiness_queries(None);
                    #[cfg(test)]
                    if let Some(check) = self.actor_turn_check {
                        check(&self);
                    }
                    tokio::task::yield_now().await;
                    continue;
                }
                // Primary work cannot run inside a pinned unicast page.
                // Keep its units on the same budget until the page closes;
                // give the next admission or retirement a fresh poll.
                let started = source_departure::quiet_clock();
                let mut budget =
                    source_departure::QUIET_LOOP_BUDGET.min(self.remaining_poll_budget());
                let mut first = true;
                loop {
                    let unit = source_departure::quiet_clock();
                    let pinned = self.unicast_departure_open();
                    let retirement_page =
                        self.departure_input_page_due() || self.departure_private_page_due();
                    let departed = self.poll_source_departure_unit(std::mem::take(&mut first));
                    #[cfg(test)]
                    {
                        self.departure_units_this_turn += 1;
                        source_departure::charge_quiet_unit(departed);
                    }
                    if let Some(limit) = self.take_quiet_run_limit() {
                        budget = budget.min(limit);
                    }
                    let now = source_departure::quiet_clock();
                    // A primary dispatch ends the turn and says nothing about
                    // the cost of a departure unit.
                    if departed {
                        longest_departure_unit = longest_departure_unit.max(now - unit);
                    }
                    if !departed
                        || retirement_page
                        || self
                            .source_departure
                            .as_ref()
                            .is_some_and(|work| work.after.is_some())
                        || self.source_departure.is_none()
                        || self.dampening_history.notice_failed()
                        || (pinned && !self.departure_page_open())
                        || !self.departure_loop_ready()
                        || now - started + longest_departure_unit >= budget
                    {
                        break;
                    }
                }
                self.drain_readiness_queries(None);
                #[cfg(test)]
                if let Some(check) = self.actor_turn_check {
                    check(&self);
                }
                #[cfg(test)]
                {
                    self.departure_units_this_turn = 0;
                }
                tokio::task::yield_now().await;
                continue;
            }
            departure_turn = false;
            // A staged group delta must reach its members before another mutation
            // can change the shared table or membership. Yield the executor on
            // every bounded member poll; admit primary traffic at the batch seam.
            if self.release_delivery_pending() {
                self.advance_unicast_release();
                self.drain_readiness_queries(None);
                tokio::task::yield_now().await;
                continue;
            }
            // Every timer and queued-work turn ends here too.
            self.settle_eor_after_pass();
            #[cfg(test)]
            self.assert_eor_settled();
            #[cfg(test)]
            if let Some(check) = self.actor_turn_check {
                check(&self);
            }
            if self.dampening_history.notice_failed() {
                tracing::error!(
                    "dampening capacity disable owner unavailable; terminating RIB actor"
                );
                return self;
            }
            // An owed ORR rebuild waits only on the BGP-LS UPDATEs queued
            // behind it. Capture any expiry timer that first became due before
            // the loop-top `continue` so post-deadline arrivals cannot enlarge
            // its ADR-0137 cutoff, then dispatch the queued BGP-LS UPDATEs
            // before anything below (timers, the resync tick, a prestage slice,
            // a deferred registration, a validation chunk) can stage from the
            // older cache.
            if self.orr_rebuild_owed_updates > 0 {
                let deadlines = self.protocol_deadlines();
                self.observe_page_cutoffs(deadlines, tokio::time::Instant::now());
                if primary_run.take_owed_run(&self) {
                    tokio::task::yield_now().await;
                    continue;
                }
                if self.drain_ready_updates().await {
                    primary_run.clear();
                    continue;
                }
                self.rebuild_orr_and_resync();
            }
            // Publish changes from units without a policy reply. Policy commands
            // publish before their acknowledgement, and a clean transition
            // publishes only after its terminal membership batch.
            self.publish_export_roster();

            // Sample ingest-channel depth once per iteration — a gauge
            // pegged at the channel capacity on scrape means producers
            // (sessions, local originators) are parked on backpressure.
            self.metrics.set_rib_ingest_channel_depth(
                i64::try_from(self.primary_backlog()).unwrap_or(i64::MAX),
            );
            self.sample_outbound_dirty_gauges();
            self.sample_outbound_registration_wait_if_due();

            if std::mem::take(&mut transition_seam_due) && self.admit_clean_transition_seam() {
                let elapsed = self
                    .pending_clean_policy_transition
                    .as_ref()
                    .map(distribution::PendingCleanPolicyTransition::elapsed);
                self.drain_readiness_queries(elapsed);
                self.drain_general_queries_between_transition_polls();
                tokio::task::yield_now().await;
                continue;
            }
            if let Some(mut pending) = self.pending_clean_policy_transition.take() {
                // A newly owned transition supersedes any trace still armed
                // from the previous commit.
                self.post_commit_query_trace = None;
                // The type-narrow readiness lane interleaves at every poll,
                // and a bounded general-query budget between pre-commit
                // polls (see `drain_general_queries_between_transition_polls`).
                // Once the inventory is sealed, the seam after each poll
                // that continues admits queued unicast UPDATEs in a turn of
                // its own (`admit_clean_transition_seam`). Other primary
                // updates, timers, and resync work remain queued until
                // terminal commit or the fail-closed fallback handoff.
                let member_count = pending.member_count();
                Self::warn_if_policy_transition_slow(&mut pending, member_count);
                self.drain_readiness_queries(Some(pending.elapsed()));
                let kind = pending.poll_kind();
                let started = std::time::Instant::now();
                let mut terminal_reply = None;
                let mut closed_settle_batch = None;
                let mut restore_reply = None;
                let policy_transition_elapsed = self.with_replacement_readiness_age(pending.elapsed(), |manager| { match manager.advance_clean_policy_transition(pending)
                {
                    distribution::CleanPolicyTransitionAdvance::Continue(mut next) => {
                        manager.record_policy_transition_poll(kind, started.elapsed());
                        let member_count = next.member_count();
                        Self::warn_if_policy_transition_slow(&mut next, member_count);
                        let elapsed = next.elapsed();
                        manager.pending_clean_policy_transition = Some(next);
                        Some(elapsed)
                    }
                    distribution::CleanPolicyTransitionAdvance::Committed(mut done) => {
                        manager.record_policy_transition_poll(kind, started.elapsed());
                        let member_count = done.member_count();
                        Self::warn_if_policy_transition_slow(&mut done, member_count);
                        let deferred = std::mem::take(&mut done.deferred);
                        let shared = member_count - deferred.len();
                        let transition = if shared == 0 {
                            RibPolicyTransitionOutcome::FallbackHandoff
                        } else {
                            RibPolicyTransitionOutcome::Committed
                        };
                        manager.finish_policy_transition_observability(transition, member_count, done.elapsed());
                        if shared != 0
                            && let Some(id) = done.preparation.map(crate::update::CohortPreparation::id)
                        {
                            manager.prepared_clean_batch.take_if(|owner| *owner == id);
                        }
                        let batch = done.source_batch;
                        let mut deferred_prepared_batch = None;
                        let outcome = if let Some((first, exemplar)) = done.yielded() {
                            crate::update::ExportPolicyCohortOutcome::Yielded { first, exemplar }
                        } else if deferred.is_empty() {
                            crate::update::ExportPolicyCohortOutcome::Committed
                        } else {
                            deferred_prepared_batch = done
                                .preparation
                                .map(crate::update::CohortPreparation::id)
                                .filter(|id| {
                                    shared == 0
                                        && manager.prepared_clean_batch == Some(*id)
                                        && manager.completed_memberless_optional().is_some()
                                });
                            crate::update::ExportPolicyCohortOutcome::CommittedExcept {
                                peers: deferred,
                                prepared_batch: deferred_prepared_batch,
                            }
                        };
                        restore_reply = done.take_restore_commit(manager);
                        done.retire_inputs(manager);
                        let reply = done.take_reply();
                        drop(done);
                        manager.replacement_checkpoint(true);
                        if let Some(batch_id) = batch {
                            Self::record_policy_source_batch(batch_id, usize::from(shared != 0), if shared == 0 { "deferred" } else { "committed" });
                        }
                        if let Some(reply) = reply {
                            closed_settle_batch = deferred_prepared_batch;
                            terminal_reply = Some((reply, Ok(outcome)));
                        }
                        manager.post_commit_query_trace = Some(PostCommitQueryTrace {
                            since: std::time::Instant::now(),
                            member_count,
                            terminal_poll: started.elapsed(),
                            queued_general_queries: manager.query_rx.len(),
                            queued_summary_queries: manager.summary_rx.as_ref().map_or(0, mpsc::Receiver::len),
                            ingest_backlog: manager.primary_backlog(),
                            busy: std::time::Duration::ZERO,
                            route_chunks: 0,
                            primary_updates: 0,
                            resync_ticks: 0,
                        });
                        None
                    }
                    distribution::CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                        manager.note_paced_fallback(initial_member_replay::PacedJob::CleanTransition, cause, None);
                        let classified_destination = failed.classified_destination();
                        let deferred_matches_prepared = failed.deferred_matches_prepared;
                        let cleanup = failed.discard_uncommitted_transition(manager);
                        manager.record_policy_transition_poll(kind, started.elapsed());
                        let member_count = failed.member_count();
                        Self::warn_if_policy_transition_slow(&mut failed, member_count);
                        let outcome = if cleanup.is_ok() {
                            RibPolicyTransitionOutcome::FallbackHandoff
                        } else {
                            RibPolicyTransitionOutcome::FallbackCleanupError
                        };
                        manager.finish_policy_transition_observability(
                            outcome,
                            member_count,
                            failed.elapsed(),
                        );
                        if let Some(batch_id) = failed.source_batch {
                            Self::record_policy_source_batch(batch_id, 0, if cleanup.is_ok() { "handoff" } else { "failed" });
                        }
                        let preparation_id =
                            failed.preparation.map(crate::update::CohortPreparation::id);
                        let prepared_batch = cleanup
                            .is_ok()
                            .then(|| {
                                let prepared = manager.completed_memberless_optional()?;
                                (classified_destination == Some(prepared)
                                    && deferred_matches_prepared)
                                    .then_some(preparation_id)
                                    .flatten()
                                    .filter(|id| manager.prepared_clean_batch == Some(*id))
                            })
                            .flatten();
                        let reply = failed.take_reply();
                        restore_reply = failed.take_restore_handoff(&cleanup);
                        drop(failed);
                        manager.replacement_checkpoint(true);
                        if let Some(reply) = reply {
                            closed_settle_batch = preparation_id;
                            let result = cleanup.map(|()| {
                                crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                                    prepared_batch,
                                }
                            });
                            terminal_reply = Some((reply, result));
                        }
                        None
                    }
                } });
                if let Some((reply, result)) = restore_reply {
                    self.publish_export_roster();
                    let _ = reply.send(result);
                }
                if let Some((reply, result)) = terminal_reply {
                    self.publish_export_roster();
                    if reply.send(result).is_err()
                        && let Some(batch) = closed_settle_batch
                    {
                        self.settle_prepared_clean_batch(batch);
                    }
                }
                transition_seam_due = policy_transition_elapsed.is_some();
                self.drain_readiness_queries(policy_transition_elapsed);
                self.drain_general_queries_between_transition_polls();
                tokio::task::yield_now().await;
                continue;
            }

            let waiting_for_source = self.source_retirement_holds_policy();
            if waiting_for_source && self.source_retirement_barrier() {
                self.seal_first_group_commit_frontier();
            }
            let deferred_intent = self.take_first_group_deferred_intent();
            let sealed_owner = self.first_group_commit_remaining == Some(0)
                && (self.first_group_pending_writer().is_some()
                    || self.optional_destination_retirement_active());
            let mut first_group_turn = deferred_intent.is_some() || sealed_owner;
            if !first_group_turn
                && (self.validation_walk_runnable()
                    || self.flowspec_validation_runnable()
                    || self.denial_scans_runnable()
                    || self.dampening_history.retirement_pending())
                && primary_run.take_owed_run(&self)
            {
                tokio::task::yield_now().await;
                continue;
            }
            let maintenance_progress = if first_group_turn {
                false
            } else {
                let released_read = self.serve_released_read();
                // One bounded validation slice per ordinary actor turn, including
                // under sustained primary traffic. Clean transitions above retain
                // their existing ownership fence.
                let validated_unicast = self.advance_validation_walk();
                let validated_flowspec = self.process_flowspec_validation_chunk();
                let retired_dampening =
                    self.dampening_history.retire(ROUTES_RECEIVED_CHUNK_SIZE) > 0;
                let told_denials = self.advance_denial_scans();
                let progressed = validated_unicast
                    || validated_flowspec
                    || retired_dampening
                    || told_denials
                    || released_read;
                if progressed {
                    self.drain_readiness_queries(None);
                    self.drain_queries(QUERY_BUDGET_PER_CHUNK);
                    tokio::task::yield_now().await;
                }
                let release_pending = self.marker_release_pending();
                if release_pending && !marker_release_armed {
                    marker_release_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DIRTY_RESYNC_BACKLOG_INTERVAL);
                }
                marker_release_armed = release_pending;
                let retry_pending = self.marker_retry_pending();
                if retry_pending && !marker_retry_armed {
                    marker_retry_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DIRTY_RESYNC_INTERVAL);
                    // A pass the ring emptied under leaves its cursor behind.
                    self.evpn_marker_cursor = None;
                }
                marker_retry_armed = retry_pending;

                // Arm the resync timer when resync work transitions none → some.
                // Owed keys drain at the backlog cadence, including when other
                // work already armed the ordinary interval: credit returns
                // without telling the RIB, so the tick is what notices it.
                if !resync_armed && self.resync_timer_pending() {
                    let interval = if self.owing_runnable()
                        || self.initial_member_replays.parked()
                        || self.orr_resync_runnable()
                        || self.helper_page_due()
                    {
                        DIRTY_RESYNC_BACKLOG_INTERVAL
                    } else {
                        DIRTY_RESYNC_INTERVAL
                    };
                    resync_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + interval);
                    resync_armed = true;
                } else if resync_armed
                    && (self.owing_runnable()
                        || self.orr_resync_runnable()
                        || self.helper_page_due())
                {
                    let soon = tokio::time::Instant::now() + DIRTY_RESYNC_BACKLOG_INTERVAL;
                    if resync_sleep.deadline() > soon {
                        resync_sleep.as_mut().reset(soon);
                    }
                }
                progressed
            };

            // Arm the GR timer to the nearest stale deadline.
            let has_gr_timers = if let Some(deadline) = self.next_gr_deadline() {
                gr_sleep.as_mut().reset(deadline);
                true
            } else {
                false
            };

            // Arm the LLGR timer to the nearest stale deadline.
            let has_llgr_timers = if let Some(deadline) = self.next_llgr_deadline() {
                llgr_sleep.as_mut().reset(deadline);
                true
            } else {
                false
            };

            let has_refresh_timers = if let Some(deadline) = self.next_refresh_deadline() {
                refresh_sleep.as_mut().reset(deadline);
                true
            } else {
                false
            };

            let has_rtc_eor_timer = if let Some(deadline) = self.next_eor_hold_deadline() {
                rtc_eor_sleep.as_mut().reset(deadline);
                true
            } else {
                false
            };

            let has_selection_timer =
                if let Some(deadline) = self.next_selection_deferral_deadline() {
                    selection_sleep.as_mut().reset(deadline);
                    true
                } else {
                    false
                };

            let has_conditional_timer =
                if let Some(deadline) = self.next_conditional_advertisement_deadline() {
                    conditional_sleep.as_mut().reset(deadline);
                    true
                } else {
                    false
                };

            let has_attr_gc_timer = if let Some(deadline) = self.attr_intern_gc_deadline {
                attr_gc_sleep.as_mut().reset(deadline);
                true
            } else {
                false
            };

            let has_registration_wait_timer = if let Some(at) = self.registration_wait_sample_at {
                registration_wait_sleep.as_mut().reset(at);
                true
            } else {
                false
            };

            let accept_general = (query_rx_open || self.parked_general.is_some())
                && !self.accepted_reload_build()
                && self.release_general_reads.len() < self.query_rx.max_capacity()
                && self.can_receive_first_group_general();
            let tracking = self.next_hop_tracking.is_some();
            let needs_timers = tracking
                || has_attr_gc_timer
                || has_registration_wait_timer
                || resync_armed
                || marker_release_armed
                || marker_retry_armed
                || has_gr_timers
                || has_llgr_timers
                || has_refresh_timers
                || has_rtc_eor_timer
                || has_selection_timer
                || has_conditional_timer;

            if query_rx_open && self.query_rx.is_closed() {
                query_rx_open = false;
            }

            let now = tokio::time::Instant::now();
            let conditional_due = has_conditional_timer && conditional_sleep.deadline() <= now;
            let rtc_eor_due = has_rtc_eor_timer && rtc_eor_sleep.deadline() <= now;
            let gr_due = has_gr_timers && gr_sleep.deadline() <= now;
            let llgr_due = has_llgr_timers && llgr_sleep.deadline() <= now;
            let refresh_due = has_refresh_timers && refresh_sleep.deadline() <= now;
            let selection_due = has_selection_timer && selection_sleep.deadline() <= now;
            // ADR-0137: capture every due timer's admission cutoff the
            // moment it is first seen due, before any branch below drains.
            // Each due branch admits only that backlog (drain-first within
            // it) and then fires, and every admission is charged to all
            // captured cutoffs, so an update that arrives after a deadline
            // is never counted as pre-deadline work and sustained ingress
            // cannot postpone any of these timers. The branch order below
            // decides which of several due timers drains first, but once
            // any due timer's cutoff is exhausted, every timer that still
            // has room yields (its branch is skipped) until the exhausted
            // one has fired, so no branch admits post-deadline work ahead
            // of another timer's expiry.
            // Each branch below then expires the deadlines at or before the
            // time its cutoff was captured, all of whose pre-deadline work
            // that backlog covers, never a later one that passed during the
            // drain: that one captures its own cutoff on a later turn.
            let backlog = self.primary_backlog();
            for (timer, due, deadline) in [
                (ExpiryTimer::RtcEor, rtc_eor_due, rtc_eor_sleep.deadline()),
                (
                    ExpiryTimer::Conditional,
                    conditional_due,
                    conditional_sleep.deadline(),
                ),
                (ExpiryTimer::GrStale, gr_due, gr_sleep.deadline()),
                (ExpiryTimer::LlgrStale, llgr_due, llgr_sleep.deadline()),
                (
                    ExpiryTimer::RefreshWindow,
                    refresh_due,
                    refresh_sleep.deadline(),
                ),
                (
                    ExpiryTimer::SelectionDeferral,
                    selection_due,
                    selection_sleep.deadline(),
                ),
            ] {
                self.expiry_cutoffs
                    .observe(timer, due.then_some(deadline), now, backlog);
            }
            // A writer still owns execution at its sealed frontier. Observe
            // deadlines on each such turn so later sends cannot enlarge a
            // cutoff while the writer settles or its admitted intents replay.
            // Maintenance can admit a general-lane policy after the turn was
            // classified. Honor its order against expiries observed above.
            if maintenance_progress
                && self.source_retirement_holds_policy()
                && self.source_retirement_barrier()
            {
                self.seal_first_group_commit_frontier();
                first_group_turn = true;
            }
            if first_group_turn {
                if let Some(intent) = deferred_intent {
                    self.handle_update(intent);
                } else if !self.traced_route_chunk() {
                    if primary_run.take_active(&self.actor_suspended) {
                        self.drain_readiness_queries(None);
                        self.drain_general_queries_if_unfenced();
                        tokio::task::yield_now().await;
                        continue;
                    }
                    if self.optional_destination_retirement_active() {
                        self.advance_optional_destination_retirement();
                    } else {
                        self.advance_first_group_build();
                    }
                }
                primary_run.clear();
                self.drain_readiness_queries(None);
                self.drain_general_queries_if_unfenced();
                tokio::task::yield_now().await;
                continue;
            }
            let accept_primary = self.can_receive_release_primary();
            let cutoffs = &self.expiry_cutoffs;
            // A re-armed startup Stage can be parked until its deadline. Keep
            // other due timers' cutoffs when their pre-deadline FIFO is held by
            // read backpressure. Sleep until the startup timer or another
            // source can make progress instead of polling an already due timer.
            // Behind a sealed queue, a timer also waits for what is retained.
            let schedule = |timer, due: bool| {
                let waiting =
                    due && !accept_primary && (sealed_owner || cutoffs.remaining(timer) > 0);
                (due && !waiting && !cutoffs.yields(timer), !waiting)
            };
            let (rtc_eor_due, wake_rtc_eor) = schedule(ExpiryTimer::RtcEor, rtc_eor_due);
            let (conditional_due, wake_conditional) =
                schedule(ExpiryTimer::Conditional, conditional_due);
            let (gr_due, wake_gr) = schedule(ExpiryTimer::GrStale, gr_due);
            let (llgr_due, wake_llgr) = schedule(ExpiryTimer::LlgrStale, llgr_due);
            let (refresh_due, wake_refresh) = schedule(ExpiryTimer::RefreshWindow, refresh_due);
            let selection_due =
                selection_due && !sealed_owner && !cutoffs.yields(ExpiryTimer::SelectionDeferral);
            // Capture the cutoff before yielding: arrivals during the
            // handoff must not join the pre-deadline backlog.
            if (rtc_eor_due
                || conditional_due
                || gr_due
                || llgr_due
                || refresh_due
                || selection_due)
                && primary_run.take_owed_run(&self)
            {
                tokio::task::yield_now().await;
                continue;
            }
            if rtc_eor_due {
                // A queued RT-Constrain EoR releases the hold with its
                // membership applied; let it win over the cap. RFC 4684 §6
                // requires the delay to be bounded; an admitted route batch
                // finishes first, so no route from an update queued before
                // the cap lands behind the released EoR. The planned-restart
                // grace window shares this timer for the same reason: an
                // injection queued before its deadline precedes the marker.
                // Read before the drain clears the cutoff.
                let bound = self.expiry_bound(ExpiryTimer::RtcEor, rtc_eor_sleep.deadline());
                if self.drain_before_expiry(ExpiryTimer::RtcEor).await {
                    continue;
                }
                self.fire_protocol_expiry(ExpiryTimer::RtcEor, bound);
                continue;
            }
            // Let the normal admission paths run between pages. A busy
            // route batch bypasses select, so give the next page priority
            // again after one iteration.
            if !served_attr_gc
                && has_attr_gc_timer
                && attr_gc_sleep.deadline() <= now
                && primary_run.take_owed_run(&self)
            {
                tokio::task::yield_now().await;
                continue;
            }
            if !std::mem::take(&mut served_attr_gc)
                && has_attr_gc_timer
                && attr_gc_sleep.deadline() <= now
            {
                served_attr_gc = true;
                self.gc_attr_intern_on_timer();
                self.drain_readiness_queries(None);
                tokio::task::yield_now().await;
                continue;
            }
            // A whole-table operation that drained while route chunks or
            // deferred registrations kept the loop off its select below
            // pulls the tick forward here, between work units.
            if resync_armed && std::pin::pin!(latch_released.notified()).enable() {
                self.wake_initial_member_replay();
                let soon = now + DIRTY_RESYNC_BACKLOG_INTERVAL;
                if resync_sleep.deadline() > soon {
                    resync_sleep.as_mut().reset(soon);
                }
            }
            let retry_due = marker_retry_armed && marker_retry_sleep.deadline() <= now;
            let marker_due =
                retry_due || (marker_release_armed && marker_release_sleep.deadline() <= now);
            // A resync can be due again after every turn, for as long as a peer
            // has no credit. Everything below gets the turn after each tick,
            // unless the input closed: its end must not pass a due retry.
            let resync_due = (!std::mem::take(&mut served_resync) || self.rx.is_closed())
                && resync_armed
                && resync_sleep.deadline() <= now;
            // Even on a delayed wake, go through the existing expiry and
            // owner alternation below. A queued primary gets the first unit;
            // without input, offer one turn, not an entire registration.
            // On close, keep an already-due shared retry, but never start
            // another continuation ahead of the remaining input and EOF.
            if resync_due && matches!(self.owed_resume, OwedResume::Ready) && !self.rx.is_closed() {
                let no_input =
                    self.pending_route_batches.is_empty() && (!accept_primary || backlog == 0);
                if no_input {
                    self.owed_resume = OwedResume::Wait;
                }
            } else if resync_due {
                // The shared retry can become due during the intake run
                // between owed pages. Give it a fresh poll as well.
                if primary_run.take_owed_run(&self) {
                    tokio::task::yield_now().await;
                    continue;
                }
                debug!(
                    count = self.dirty_peers.len(),
                    "resync timer fired for dirty peers"
                );
                served_resync = true;
                let tick = self.traced(PostCommitWork::ResyncTick, |manager| {
                    manager.resync_dirty_peers(false)
                });
                self.owed_resume = OwedResume::Wait;
                if self.resync_timer_pending() {
                    self.metrics
                        .record_rib_dirty_resync(self.resync_rearm_outcome());
                    let interval = if tick.backlog {
                        DIRTY_RESYNC_BACKLOG_INTERVAL
                    } else {
                        DIRTY_RESYNC_INTERVAL
                    };
                    resync_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + interval);
                    if tick.owed_cut && self.owing_tick_due() && !self.rx.is_closed() {
                        self.after_owed_cut().await;
                    }
                } else {
                    self.metrics.record_rib_dirty_resync("cleared");
                    resync_armed = false;
                }
                continue;
            }
            if marker_due {
                if primary_run.take_owed_run(&self) {
                    tokio::task::yield_now().await;
                    continue;
                }
                let pass_open = self.traced(PostCommitWork::ResyncTick, |manager| {
                    manager.with_resync_readiness(|manager| {
                        if retry_due {
                            // Split the peer budget if both kinds of markers wait.
                            manager.retry_eor_markers_bounded()
                        } else {
                            manager.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
                            false
                        }
                    })
                });
                marker_release_armed = false;
                if pass_open {
                    // Due retries drain at the backlog cadence until the pass
                    // has offered every peer once.
                    marker_retry_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DIRTY_RESYNC_BACKLOG_INTERVAL);
                } else if retry_due {
                    // The next pass waits the ordinary retry interval again.
                    marker_retry_armed = false;
                }
                continue;
            }
            if conditional_due {
                // ADR-0137: expiry applies only the observation of a finished
                // batch. An open route batch, and the primary updates already
                // queued when expiry was first seen, run first so their
                // observation flush precedes it.
                let bound =
                    self.expiry_bound(ExpiryTimer::Conditional, conditional_sleep.deadline());
                if self.drain_before_expiry(ExpiryTimer::Conditional).await {
                    continue;
                }
                self.fire_protocol_expiry(ExpiryTimer::Conditional, bound);
                continue;
            }
            if gr_due {
                let bound = self.expiry_bound(ExpiryTimer::GrStale, gr_sleep.deadline());
                if self.drain_before_expiry(ExpiryTimer::GrStale).await {
                    continue;
                }
                self.fire_protocol_expiry(ExpiryTimer::GrStale, bound);
                continue;
            }
            if llgr_due {
                let bound = self.expiry_bound(ExpiryTimer::LlgrStale, llgr_sleep.deadline());
                if self.drain_before_expiry(ExpiryTimer::LlgrStale).await {
                    continue;
                }
                self.fire_protocol_expiry(ExpiryTimer::LlgrStale, bound);
                continue;
            }
            if refresh_due {
                let bound = self.expiry_bound(ExpiryTimer::RefreshWindow, refresh_sleep.deadline());
                if self.drain_before_expiry(ExpiryTimer::RefreshWindow).await {
                    continue;
                }
                self.fire_protocol_expiry(ExpiryTimer::RefreshWindow, bound);
                continue;
            }
            if selection_due {
                // A current-session EoR queued before the timer was first
                // seen due wins the all-EoR release race; one that arrives
                // after it does not count toward the expired deferral.
                if self
                    .drain_before_expiry(ExpiryTimer::SelectionDeferral)
                    .await
                {
                    continue;
                }
                self.fire_protocol_expiry(ExpiryTimer::SelectionDeferral, now);
                continue;
            }

            if self.validation_walk.is_none() && self.unicast_release_runnable() {
                if primary_run.take_owed_run(&self) {
                    tokio::task::yield_now().await;
                    continue;
                }
                if (release_primary_due || self.marker_waits_for_distribution())
                    && self.drain_ready_updates().await
                {
                    primary_run.clear();
                    release_primary_due = false;
                    continue;
                }
                primary_run.clear();
                release_primary_due = true;
                self.advance_unicast_release();
                // The next policy command can wait for a detached table to give
                // up the build slot. Free a page even if this step opened a
                // delivery: in an overflowed family every step can open one.
                if self.optional_destination_retirement_active() {
                    self.advance_optional_destination_retirement();
                }
                self.drain_readiness_queries(None);
                if !self.release_delivery_pending() {
                    self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                }
                tokio::task::yield_now().await;
                continue;
            }

            // A Prepare waiting for the old source is optional. Alternate one
            // route unit with one retirement page even under continuous ingress.
            // An effective policy command takes the sealed branch above.
            if waiting_for_source {
                prestage_primary_since = None;
                if retirement_primary_due && self.drain_ready_updates().await {
                    primary_run.clear();
                    retirement_primary_due = false;
                    continue;
                }
                if primary_run.take_active(&self.actor_suspended) {
                    self.drain_readiness_queries(None);
                    self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                    tokio::task::yield_now().await;
                    continue;
                }
                retirement_primary_due = true;
                self.advance_optional_destination_retirement();
                self.drain_readiness_queries(None);
                self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                tokio::task::yield_now().await;
                continue;
            }
            // Unfenced destination pre-staging: queued mutation traffic goes
            // first, so churn keeps flowing (and keeps already-staged
            // prefixes current) between slices. That priority is bounded:
            // once primary work has held the actor for one flush budget
            // since the last slice, the next slice runs at a route-batch
            // boundary even with updates still queued. Steady churn that
            // never empties the queue would otherwise starve the walk past
            // the caller's reply deadline and push the full staging walk
            // back under the transition fence. Readiness and a bounded
            // query budget are served every iteration, mirroring the
            // paced-flush seams.
            if self.pending_destination_prestage.is_some()
                || self.optional_destination_retirement_active()
            {
                // Interleave one primary unit (finishing any open batch) with
                // each memo page. A fresh flush budget per page would put
                // large preparations behind seconds of steady traffic.
                let cleanup_due = prestage_primary_since.is_some()
                    && self
                        .pending_destination_prestage
                        .as_ref()
                        .is_some_and(distribution::DestinationPrestage::retiring_buffers);
                let primary_since =
                    prestage_primary_since.get_or_insert_with(std::time::Instant::now);
                // Page boundaries and timer/read service can interrupt a
                // staging slice without granting a fresh primary budget.
                let continuing =
                    self.pending_route_batches.is_empty() && self.continue_prestage_slice();
                let slice_owed = self.pending_route_batches.is_empty()
                    && (cleanup_due || primary_since.elapsed() >= self.flush_poll_budget);
                let retiring = self.transition_source_retiring().is_some();
                if !continuing && !slice_owed {
                    let before = std::time::Instant::now();
                    if self.drain_primary_unit(retiring).is_some() {
                        let started = primary_run.start(before, &self.actor_suspended);
                        // Yield on the receive path's flush budget, not per
                        // unit: while other tasks saturate the workers, each
                        // yield costs far more than a unit, and the queue
                        // behind it drains at a fraction of its rate.
                        if primary_run.should_yield(
                            started,
                            std::time::Instant::now(),
                            self.flush_poll_budget,
                        ) {
                            #[cfg(test)]
                            PRESTAGE_DRAIN_YIELDS.set(PRESTAGE_DRAIN_YIELDS.get() + 1);
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                }
                if primary_run.take_active(&self.actor_suspended) {
                    self.drain_readiness_queries(None);
                    self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                    tokio::task::yield_now().await;
                    continue;
                }
                prestage_primary_since = None;
                self.drain_readiness_queries(None);
                if continuing {
                    self.advance_destination_prestage();
                } else if optional_registration_due
                    && self.registration_runnable()
                    && self.pending_route_batches.is_empty()
                {
                    self.advance_pending_initial_registration();
                    optional_registration_due = false;
                } else {
                    if self.optional_destination_retirement_active() {
                        self.advance_optional_destination_retirement();
                    } else {
                        self.advance_destination_prestage();
                    }
                    optional_registration_due = true;
                }
                self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                tokio::task::yield_now().await;
                continue;
            }
            prestage_primary_since = None;

            // Private construction alternates with queued primary work. Ordinary
            // registrations stay behind queued imports, except that a client
            // whose table goes out in pages joins after a bounded wait.
            let registering = self.first_group_build.is_some()
                || self.registration_runnable()
                || self.initial_member_replays.runnable();
            let handoff = self.slow_handoff_runnable();
            if registering || handoff {
                let boost = self.pcb_burst_due();
                if !boost
                    && !self.catch_up_unfinished()
                    && registration_primary_due
                    && self.drain_ready_updates().await
                {
                    primary_run.clear();
                    registration_primary_due = false;
                    continue;
                }
                if primary_run.take_active(&self.actor_suspended) {
                    self.drain_readiness_queries(None);
                    self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                    tokio::task::yield_now().await;
                    continue;
                }
                self.drain_readiness_queries(None);
                registration_primary_due = true;
                // Share this slot, not its page budget. A joining client
                // must not wait for another peer's private table to retire.
                if boost {
                    self.advance_first_group_build();
                } else if handoff && (!registering || handoff_due) {
                    // Finish the admitted distribution window before changing
                    // membership. Don't admit another batch ahead of this page.
                    if self.traced_route_chunk() {
                        registration_primary_due = false;
                    } else {
                        self.advance_slow_handoff();
                        handoff_due = false;
                    }
                } else {
                    handoff_due = true;
                    if !self.pending_route_batches.is_empty()
                        || (accept_primary && self.primary_backlog() > 0)
                    {
                        if !self.service_initial_member_replay() {
                            self.advance_busy_first_group(&mut registration_search);
                        }
                    } else {
                        self.advance_pending_initial_registration();
                    }
                }
                self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                tokio::task::yield_now().await;
                continue;
            }

            // Borrow only the ordinary intake slot between polls. Check the
            // live debt again: a primary unit can fence or drop a receiver.
            if !matches!(self.owed_resume, OwedResume::Wait) && !self.rx.is_closed() {
                let before = std::time::Instant::now();
                if (!self.pending_route_batches.is_empty() || (accept_primary && backlog != 0))
                    && !matches!(self.owed_resume, OwedResume::Ingest(start)
                        if before.duration_since(start) >= self.flush_poll_budget)
                    && let Some(unit) = self.drain_primary_unit(false)
                {
                    // Ingest bounds the turn across suspensions; the primary
                    // run bounds this poll. Inspection alone ends the poll
                    // without taking the first dispatch away from the FIFO.
                    let started = primary_run.start(before, &self.actor_suspended);
                    if matches!(unit, PrimaryUnit::ReadAhead)
                        || primary_run.should_yield(
                            started,
                            std::time::Instant::now(),
                            self.flush_poll_budget,
                        )
                    {
                        primary_run.clear();
                        tokio::task::yield_now().await;
                    }
                    continue;
                }
                if primary_run.take_active(&self.actor_suspended) {
                    tokio::task::yield_now().await;
                    continue;
                }
                self.owed_resume = OwedResume::Wait;
                if !resync_due && self.owing_tick_due() {
                    let cut = self.traced(PostCommitWork::ResyncTick, Self::resume_owed_drain);
                    if !self.resync_timer_pending() {
                        self.metrics.record_rib_dirty_resync("cleared");
                        resync_armed = false;
                    } else if cut && self.owing_tick_due() {
                        primary_run.clear();
                        self.after_owed_cut().await;
                    }
                    continue;
                }
            }

            if self.rx.is_closed() && primary_run.take_owed_run(&self) {
                tokio::task::yield_now().await;
                continue;
            }
            if resync_due && !self.rx.is_closed() {
                // The ordinary tick owns the retry lanes. Recheck the timer
                // rather than admitting more input through select.
                continue;
            }
            if self.traced_route_chunk() {
                primary_run.clear();
                self.drain_readiness_queries(None);
                self.drain_query_budget(QUERY_BUDGET_PER_CHUNK, true);
                tokio::task::yield_now().await;
            } else if accept_primary
                && let Some(passed) = match self.take_overtake(RibInboundOvertakeSeam::Receive) {
                    Overtake::Admit(update) => Some(Some(update)),
                    Overtake::Read => Some(None),
                    Overtake::Keep => None,
                }
            {
                if let Some(update) = passed {
                    self.traced(PostCommitWork::PrimaryUpdate, |manager| {
                        manager.handle_update(*update);
                    });
                    self.drain_general_queries_if_unfenced();
                }
                primary_run.clear();
                tokio::task::yield_now().await;
            } else if maintenance_progress {
                // Do not sleep while validation remains queued, but admit a
                // primary update between slices instead of monopolizing turns.
                if let Some(update) = self.try_recv_primary() {
                    self.traced(PostCommitWork::PrimaryUpdate, |manager| {
                        manager.handle_update(update);
                    });
                    self.drain_general_queries_if_unfenced();
                }
                // All primary admission and expiry decisions for this turn are complete.
                if self.service_due() && self.parked_general.is_some() {
                    self.drain_query_budget(1, true);
                }
            } else if needs_timers || !accept_primary {
                tokio::select! {
                    () = async { self.vpn_best_changes_tx.as_ref().expect("guarded").closed().await },
                        if self.vpn_best_changes_tx.is_some() => self.vpn_best_changes_tx = None,
                    // A saturated legacy FIFO cannot poll recv for closure.
                    // Recheck it at the ordinary retry cadence, including when
                    // every remaining sender drops while this actor is asleep.
                    () = async { tokio::time::sleep(DIRTY_RESYNC_INTERVAL).await }, if !accept_primary => {}
                    readiness = Self::receive_readiness_query(&mut self.readiness_rx) => {
                        match readiness {
                            Some(query) => self.serve_readiness_query(query).await,
                            None => self.readiness_rx = None,
                        }
                    }
                    summary = Self::receive_summary_query(&mut self.summary_rx) => {
                        match summary {
                            Some(query) => self.serve_summary_query(query),
                            None => self.summary_rx = None,
                        }
                    }
                    query = Self::recv_general(&mut self.parked_general, &mut self.query_rx), if accept_general => {
                        match query {
                            Some(q) => self.serve_general_query(q),
                            None => query_rx_open = false,
                        }
                    }
                    update = Self::recv_primary(&mut self.parked, &mut self.rx), if accept_primary => {
                        match update {
                            Some(update) => {
                                let Some(update) = self.admit_primary(update) else {
                                    continue;
                                };
                                self.maybe_stall_test_ingest(&update).await;
                                let started = primary_run
                                    .start(std::time::Instant::now(), &self.actor_suspended);
                                self.traced(PostCommitWork::PrimaryUpdate, |manager| {
                                    manager.handle_update(update);
                                });
                                self.drain_general_queries_if_unfenced();
                                // Bound one actor poll by the flush budget.
                                // Otherwise the loop drains a deep backlog up
                                // to Tokio's whole cooperative budget in one
                                // poll, and a task woken meanwhile (a readiness
                                // reply's probe) waits behind it on this
                                // worker. Yielding after every update instead
                                // measurably slowed bulk VPN ingest.
                                if primary_run.should_yield(
                                    started,
                                    std::time::Instant::now(),
                                    self.flush_poll_budget,
                                ) {
                                    tokio::task::yield_now().await;
                                }
                            }
                            None => break,
                        }
                    }
                    () = attr_gc_sleep.as_mut(), if has_attr_gc_timer => {
                        self.gc_attr_intern_on_timer();
                        served_attr_gc = true;
                        tokio::task::yield_now().await;
                    }
                    () = async { self.next_hop_tracking.as_mut().expect("guarded").wake().await }, if tracking => {}
                    () = resync_sleep.as_mut(), if resync_armed => {}
                    // Each timer only wakes the loop: expiry is applied by
                    // the due checks above, under its admission cutoff.
                    () = marker_release_sleep.as_mut(), if marker_release_armed => {}
                    () = marker_retry_sleep.as_mut(), if marker_retry_armed => {}
                    () = gr_sleep.as_mut(), if has_gr_timers && wake_gr => {}
                    () = llgr_sleep.as_mut(), if has_llgr_timers && wake_llgr => {}
                    () = refresh_sleep.as_mut(), if has_refresh_timers && wake_refresh => {}
                    () = rtc_eor_sleep.as_mut(), if has_rtc_eor_timer && wake_rtc_eor => {}
                    () = selection_sleep.as_mut(), if has_selection_timer => {}
                    () = conditional_sleep.as_mut(), if has_conditional_timer && wake_conditional => {}
                    () = registration_wait_sleep.as_mut(), if has_registration_wait_timer => {}
                    () = latch_released.notified(), if resync_armed => {
                        self.wake_initial_member_replay();
                        // A whole-table operation drained: work deferred
                        // behind it runs at the backlog cadence, not at the
                        // next full resync interval.
                        let soon = tokio::time::Instant::now() + DIRTY_RESYNC_BACKLOG_INTERVAL;
                        if resync_sleep.deadline() > soon {
                            resync_sleep.as_mut().reset(soon);
                        }
                    }
                }
            } else {
                // No timers needed — wait for a route update or query.
                tokio::select! {
                    () = async { self.vpn_best_changes_tx.as_ref().expect("guarded").closed().await },
                        if self.vpn_best_changes_tx.is_some() => self.vpn_best_changes_tx = None,
                    readiness = Self::receive_readiness_query(&mut self.readiness_rx) => {
                        match readiness {
                            Some(query) => self.serve_readiness_query(query).await,
                            None => self.readiness_rx = None,
                        }
                    }
                    summary = Self::receive_summary_query(&mut self.summary_rx) => {
                        match summary {
                            Some(query) => self.serve_summary_query(query),
                            None => self.summary_rx = None,
                        }
                    }
                    query = Self::recv_general(&mut self.parked_general, &mut self.query_rx), if accept_general => {
                        match query {
                            Some(q) => self.serve_general_query(q),
                            None => query_rx_open = false,
                        }
                    }
                    update = Self::recv_primary(&mut self.parked, &mut self.rx), if accept_primary => {
                        match update {
                            Some(update) => {
                                let Some(update) = self.admit_primary(update) else {
                                    continue;
                                };
                                self.maybe_stall_test_ingest(&update).await;
                                let started = primary_run
                                    .start(std::time::Instant::now(), &self.actor_suspended);
                                self.traced(PostCommitWork::PrimaryUpdate, |manager| {
                                    manager.handle_update(update);
                                });
                                self.drain_general_queries_if_unfenced();
                                // Same poll bound as the timer-aware wait above.
                                if primary_run.should_yield(
                                    started,
                                    std::time::Instant::now(),
                                    self.flush_poll_budget,
                                ) {
                                    tokio::task::yield_now().await;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }

            // Disarm if a message handler cleared the work (e.g. PeerDown).
            // That drain is a `cleared` outcome like a draining timer tick.
            if resync_armed && !self.resync_timer_pending() {
                self.metrics.record_rib_dirty_resync("cleared");
                resync_armed = false;
                self.owed_resume = OwedResume::Wait;
            }
        }

        // A stopped Stage can still fence one AFI. EOF means there is no
        // further primary input to settle it. Discard only ineligible heads
        // so eligible sibling reads queued behind them receive their answer.
        while !self.release_primary_reads.is_empty() || !self.release_general_reads.is_empty() {
            if !self.serve_released_read() {
                self.release_primary_reads.pop_front();
                self.release_general_reads.pop_front();
            }
            tokio::task::yield_now().await;
        }

        debug!("rib manager shutting down");
        self
    }
}
