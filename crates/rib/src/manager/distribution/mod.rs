//! Outbound distribution: evaluates export policy and the export gates for
//! changed routes, stages per-peer and update-group Adj-RIB-Out changes, and
//! commits the resulting payloads to sessions. Per-family walks live in the
//! submodules.

mod held_policy;
pub(super) use held_policy::HeldPolicyPage;

use crate::PeerId;
use crate::update::Rfc1997Export;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rustbgpd_policy::{
    PolicyAction, PolicyChain, PolicyEvaluation, RouteContext, RouteFamily, RouteType,
    evaluate_chain_with_attribution,
};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_telemetry::metrics::RibActorWorkUnit;
use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;
use rustbgpd_wire::{
    AddressPrefixOrf, Afi, BgpRole, OrfAction, OrfMatch, Prefix, RouteRefreshSubtype, Safi,
    WhenToRefresh,
};
use tracing::{debug, info, warn};

use super::conditional_advertisement::ConditionalGate;
use super::eor_hold::EorTrigger;
use super::helpers::{
    LOCAL_PEER, bgpls_route_family, bgpls_routes_equal, evpn_routes_equal, gauge_val,
    labeled_route_family, labeled_routes_equal, prefix_family, routes_equal_for_target,
    rtc_routes_equal, should_suppress_ibgp_inner, unicast_deferral_exempt, unicast_route_family,
    unicast_routes_equal, validate_route_aspa, validate_route_rpki, vpn_route_family,
    vpn_routes_equal_for_target,
};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::update_groups::admitted_recovery::{
    AdmittedKeyView, AdmittedRecovery, OnReservationRefusal, SnapshotHandle,
};
use super::update_groups::{GroupMembership, GroupRibOut, WithdrawnSlot};
use super::{
    AuthoritativeTransitionReceipt, PendingRouteChunk, PendingRoutesReceived,
    PolicyFilteredRouteKey, RibManager, UnicastPrefixPeers,
};
use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::{AdjRibOut, LocalExportSource, is_unicast_host};
use crate::attr_set::{AttrSet, has_no_advertise};
use crate::event::{RouteEvent, RouteEventType};
use crate::fast_hash::{FastMap, FastSet};
use crate::loc_rib::LocRib;
use crate::update::{
    CohortPreparation, ExactExportKey, ExplainAdvertisedRoute, ExplainDecision, ExplainReason,
    ExportGateStep, ExportGateVerdict, NeighborPolicyStats, OutboundRouteUpdate, PacedApplyOutcome,
    PacedMemberCost, PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt, RibCommandError,
    RibUpdate, SharedWithdrawals,
};

mod bgpls;
mod evpn;
pub(in crate::manager) use evpn::PendingEvpnFanout;
mod export_memo;
mod flowspec;
mod labeled;
mod moved_sources;
mod pcb_rank;
pub(super) mod release_denials;
mod release_fanout;
pub(super) mod release_pcb;
pub(super) use release_fanout::ReleaseDistribution;
use release_fanout::ReleaseMembers;
pub(in crate::manager) use release_pcb::PreparedPcbs;
// Emit-seam helpers are shared with `update_groups` (LAN-474).
mod release_selection;
pub(in crate::manager) mod rs_control;
pub(super) use release_selection::ReleaseSelection;
mod rtc;
mod unicast;
mod vpn;
#[cfg(test)]
pub(in crate::manager) use vpn::TEST_MAX_COMPARED_TARGETS;

pub(in crate::manager) use export_memo::{
    ExportAdmission, ExportIntern, ExportMemo, PrestageBuffers, TypedExport,
};
pub(in crate::manager) use unicast::{
    AddPathKeys, blackholing, exact_exportable, multipath_candidate_suppressed,
};

/// The reserved deny replaces the entire export chain. It applies even if
/// the candidate never reached policy evaluation.
pub(super) fn missing_export_policy_stop(
    chain: Option<&PolicyChain>,
) -> Option<crate::update::ExportGateStep> {
    let [policy] = chain?.policies.as_slice() else {
        return None;
    };
    let name = policy.name.as_deref()?;
    if name != rustbgpd_policy::RFC8212_MISSING_EXPORT_POLICY {
        return None;
    }
    let (code, detail) = unicast::export_deny_attribution(Some(name), name);
    Some(crate::update::ExportGateStep {
        gate: "export_policy",
        code,
        verdict: crate::update::ExportGateVerdict::Stop,
        detail,
    })
}

/// The session a received UPDATE came from, for the VPN and labeled
/// receive-path selection shortcut.
#[derive(Clone, Copy, Debug)]
pub(in crate::manager) struct ReceiveSource {
    pub(in crate::manager) peer: PeerId,
    /// The UPDATE announced nothing, so every path it changed is gone from
    /// the source's Adj-RIB-In.
    pub(in crate::manager) withdraw_only: bool,
}

/// Bounds on one cross-message distribution window. Each bound caps a
/// different cost: queued input messages and ingested routes cap the ingest
/// work (repeated churn of one prefix never grows the affected set), the
/// distinct affected prefixes cap the one coalesced pass, and the elapsed
/// time caps how long the window's first change waits for distribution.
#[derive(Clone, Copy, Debug)]
pub(in crate::manager) struct DistributionWindowLimits {
    pub(in crate::manager) messages: usize,
    pub(in crate::manager) routes: usize,
    pub(in crate::manager) affected_prefixes: usize,
    pub(in crate::manager) elapsed: std::time::Duration,
}

impl Default for DistributionWindowLimits {
    fn default() -> Self {
        Self {
            messages: 256,
            routes: 4 * super::ROUTES_RECEIVED_CHUNK_SIZE,
            affected_prefixes: super::ROUTES_RECEIVED_CHUNK_SIZE,
            elapsed: std::time::Duration::from_millis(5),
        }
    }
}

/// The most routes a window takes in while it coalesces split-UPDATE chunks
/// past its bounds: the fleet ingest bound, so the pass is no larger than
/// the one a whole message charged at most the bound produced before
/// splitting.
pub(in crate::manager) const SPLIT_WINDOW_ROUTES: usize = crate::ingest_budget::FLEET_INGEST_ROUTES;

/// Progress of the open distribution window; reset when it settles.
#[derive(Debug, Default)]
pub(in crate::manager) struct DistributionWindow {
    /// When the window's first chunk started.
    pub(in crate::manager) started: Option<std::time::Instant>,
    /// Drained input messages.
    pub(in crate::manager) messages: usize,
    /// Ingested route, withdrawal and other NLRI entries.
    pub(in crate::manager) routes: usize,
    /// Unicast displacements whose old attributes can still be in Adj-RIB-Out.
    attr_gc_displaced: usize,
    /// Ingest permits of the drained session messages, returned once the
    /// window's distribution pass has run.
    permits: Vec<crate::ingest_budget::IngestPermit>,
    /// The window was opened by an UPDATE that passed the queue's head. It
    /// takes in one queued message, the head, and then settles: the pass
    /// distributes the UPDATE with one table, not with the two that share a
    /// window in arrival order, so it stays below that pass.
    pub(in crate::manager) passed_head: bool,
    /// A chunk of a split UPDATE has drained in this window. Past the
    /// bounds, such a window also takes small messages, so another peer's
    /// UPDATE queued between chunks does not end the shared pass.
    pub(in crate::manager) holds_chunk: bool,
}

impl DistributionWindow {
    /// Whether `update` may join an open window: unicast-only route input.
    /// Every other update is a barrier the window settles before.
    fn admits(update: &RibUpdate, cached: Option<super::intake::RouteInput>) -> bool {
        let op = update.unmetered();
        matches!(
            op,
            RibUpdate::RoutesReceived { .. } | RibUpdate::WireRoutesReceived(_)
        ) && cached
            .unwrap_or_else(|| super::intake::RouteInput::inspect(op))
            .admits_unicast()
    }
}

/// Owned output channels produced by one or more unicast distribution walks.
///
/// Keeping the route, withdrawal, next-hop, and policy-filtered channels in
/// one value makes their association explicit while allowing callers to
/// retain and reuse the same backing vectors across a complete staging pass.
pub(in crate::manager) struct UnicastDistributionResult<P = PolicyFilteredRouteKey> {
    pub(in crate::manager) announce: Vec<crate::route::Route>,
    pub(in crate::manager) local_sources:
        crate::fast_hash::FastMap<(Prefix, u32), LocalExportSource>,
    pub(in crate::manager) withdraw: Vec<(Prefix, u32)>,
    pub(in crate::manager) next_hop_override: Vec<Option<rustbgpd_policy::NextHopAction>>,
    /// Inbound path IDs for received Add-Path rows, parallel to `announce`,
    /// or empty when none were staged.
    pub(in crate::manager) received_source_path_ids: Vec<u32>,
    pub(in crate::manager) policy_filtered: Vec<P>,
    /// First otherwise-permitted path skipped by private per-client best, per prefix.
    pub(in crate::manager) pcb_otc_blocked: Vec<crate::route::Route>,
    /// The exact-export snapshot Add-Path key planning probed with, if it
    /// probed: the commit reuses it, so both see one session profile.
    pub(in crate::manager) exact_export_snapshot:
        Option<Arc<dyn crate::update::ExactExportSnapshot>>,
}

impl<P> Default for UnicastDistributionResult<P> {
    fn default() -> Self {
        Self {
            announce: Vec::new(),
            local_sources: crate::fast_hash::FastMap::default(),
            withdraw: Vec::new(),
            next_hop_override: Vec::new(),
            received_source_path_ids: Vec::new(),
            policy_filtered: Vec::new(),
            pcb_otc_blocked: Vec::new(),
            exact_export_snapshot: None,
        }
    }
}

impl<P> UnicastDistributionResult<P> {
    pub(in crate::manager) fn record_local_source(
        &mut self,
        original: &crate::route::Route,
        path_id: u32,
    ) {
        if let Some(source) = LocalExportSource::from_route(original) {
            self.local_sources
                .insert((original.prefix, path_id), source);
        }
    }

    #[inline]
    pub(in crate::manager) fn push_unicast(
        &mut self,
        route: crate::route::Route,
        next_hop: Option<rustbgpd_policy::NextHopAction>,
        received_source_path_id: Option<u32>,
    ) {
        if let Some(source_path_id) = received_source_path_id {
            if self.received_source_path_ids.is_empty() && !self.announce.is_empty() {
                self.received_source_path_ids.resize(self.announce.len(), 0);
            }
            self.received_source_path_ids.push(source_path_id);
        } else if !self.received_source_path_ids.is_empty() {
            self.received_source_path_ids.push(0);
        }
        self.next_hop_override.push(next_hop);
        self.announce.push(route);
    }

    pub(in crate::manager) fn retain_unicast(
        &mut self,
        mut keep: impl FnMut(&crate::route::Route) -> bool,
    ) {
        let announce = std::mem::take(&mut self.announce);
        let actions = std::mem::take(&mut self.next_hop_override);
        let sources = std::mem::take(&mut self.received_source_path_ids);
        for (index, (route, action)) in announce.into_iter().zip(actions).enumerate() {
            if keep(&route) {
                self.push_unicast(route, action, sources.get(index).copied());
            }
        }
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        super::retire_vec(&mut self.announce, checkpoint);
        crate::adj_rib_out::release_hash_map(&mut self.local_sources, checkpoint);
        super::retire_vec(&mut self.withdraw, checkpoint);
        super::retire_vec(&mut self.next_hop_override, checkpoint);
        super::retire_vec(&mut self.received_source_path_ids, checkpoint);
        super::retire_vec(&mut self.policy_filtered, checkpoint);
        super::retire_vec(&mut self.pcb_otc_blocked, checkpoint);
    }
}

/// Maximum length-bearing wire-equivalence cohorts retained per `(group,
/// payload variant)`; total length-bearing entries per update group across all
/// payload variants are capped at `2 * MAX_SHARED_UNICAST_PROBE_COHORTS` (`16`,
/// covering 8 profiles across raw plus one rule-class variant without
/// multiplying worst-case per-group memory across arbitrary variants).
///
/// Each length-bearing entry retains one `usize` per route row (for ordinary
/// grouped distribution and initial replay), so this cap bounds per-group
/// memory rather than claiming eight covers every real profile combination in a
/// staging group.
const MAX_SHARED_UNICAST_PROBE_COHORTS: usize = 8;

/// Maximum length-less (folded-maximum-only)
/// wire-equivalence cohorts retained per `(group, payload variant)`; total
/// length-less entries per update group across all payload variants are capped
/// at `2 * MAX_CLEAN_UNICAST_PROBE_COHORTS` (`256`).
///
/// Clean and authoritative cohort transitions reuse only the single folded
/// `encoded_maximum` per profile (no per-row length vector), so each entry is
/// fixed-size metadata rather than per-row storage. A single peering-LAN
/// staging group can carry well over eight distinct export profiles
/// (`remove_private_as`, 4-byte AS, extended next hop, link-local next hop,
/// non-transitive extended communities, graceful shutdown); 128 per variant /
/// 256 per group keeps repeated profiles cached while bounding compatibility
/// scans.
const MAX_CLEAN_UNICAST_PROBE_COHORTS: usize = 128;
/// The checkpoint stage test builds give one row checked against a
/// deferred family's gate, so a work contract can count those rows.
#[cfg(test)]
pub(in crate::manager) const GATE_ROW_SCAN: &str = "gate_row_scan";
/// Test stage: one key that a private receiver's VPN staging visits.
#[cfg(test)]
pub(in crate::manager) const VPN_STAGE_KEY: &str = "vpn_stage_key";

#[cfg(test)]
thread_local! {
    /// Outbound commits on this thread that passed the O(1) action-suppression
    /// gate and may scan their unicast batch.
    pub(in crate::manager) static ACTION_SUPPRESSION_SCANS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Pointer identity of one shared unicast payload pair (`announce`,
/// `next_hop_override`), separating a group's raw payload from each rule-class
/// variant without scanning another variant's profiles.
type SharedUnicastProbePayloadKey = (usize, usize);

#[derive(Default)]
struct SharedUnicastProbeVariantCache {
    entries: Vec<SharedUnicastProbeCacheEntry>,
    length_entries: usize,
    maximum_entries: usize,
}

#[derive(Default)]
struct SharedUnicastProbeGroupCache {
    variants: HashMap<SharedUnicastProbePayloadKey, SharedUnicastProbeVariantCache>,
    total_length_entries: usize,
    total_maximum_entries: usize,
}

/// Successful exact-export probes for one update-group's shared unicast
/// payloads. Entries live for one pass only.
///
/// Pointer identity is deliberate: the group staging path builds one aligned
/// pair of `Arc` slices per payload variant (raw plus each rule-class variant)
/// and clones those exact Arcs into ordinary clean members. Content-equal
/// per-peer/resync vectors must not enter this cache. Keying by `(group_id,
/// payload_key)` isolates each variant's wire-profile budget while tracking
/// length-bearing entries (`8` per variant / `16` per group) and length-less
/// folded-maximum entries (`128` per variant / `256` per group) independently
/// so neither kind consumes the other's room.
#[derive(Default)]
pub(in crate::manager) struct SharedUnicastProbeCache {
    groups: HashMap<usize, SharedUnicastProbeGroupCache>,
    prestaged_origin: Option<(PeerId, u64, u64)>,
    /// What the pages of a reload encoded, for these shared rows and for the
    /// members' own.
    paged: Option<(
        Arc<Vec<crate::route::Route>>,
        super::update_groups::PagedEncodings,
    )>,
    /// A shared row that a member could not take. The next one tries it
    /// before it encodes them all.
    refused_row: Option<(Arc<Vec<crate::route::Route>>, usize)>,
}

/// Deferred advertised-state input for the ordinary clean grouped path.
///
/// The group delta walk is needed only when an exact-export probe rejects an
/// announcement and the member may therefore be owed a withdrawal. Keeping
/// the borrowed stage here lets the all-success path avoid both this walk and
/// the per-route key set it would otherwise allocate.
#[derive(Clone, Copy)]
pub(in crate::manager) struct LazyCleanGroupPrior<'a> {
    pub(in crate::manager) peer: PeerId,
    pub(in crate::manager) deltas: &'a [super::update_groups::GroupDelta],
}

pub(in crate::manager) fn resolve_lazy_clean_group_prior<'a>(
    eligible: bool,
    peer: PeerId,
    group_id: Option<usize>,
    staged_deltas: impl FnOnce(usize) -> Option<&'a [super::update_groups::GroupDelta]>,
) -> Option<LazyCleanGroupPrior<'a>> {
    let group_id = eligible.then_some(group_id).flatten()?;
    let deltas = staged_deltas(group_id)?;
    Some(LazyCleanGroupPrior { peer, deltas })
}

/// One-pass state shared by ordinary clean members of an update group.
pub(in crate::manager) struct SharedUnicastPrecommit<'a> {
    pub(in crate::manager) group_id: usize,
    pub(in crate::manager) probe_cache: &'a mut SharedUnicastProbeCache,
    pub(in crate::manager) lazy_group_prior: Option<LazyCleanGroupPrior<'a>>,
    pub(in crate::manager) paced_job: super::initial_member_replay::PacedJob,
}

/// A paced replay page's unicast rows, with each row's position at path ID
/// zero in the member's proof universe (the ledger's empty marker where the
/// universe lacks the key). The commit then reserves, counts and admits the
/// rows without looking any key up. The mask bit at a position tells whether
/// the member already holds the row, so a page may mix held and fresh rows.
pub(in crate::manager) struct FreshUnicast {
    pub(in crate::manager) universe: SnapshotHandle,
    /// One per announced route, in order.
    pub(in crate::manager) positions: Arc<Vec<u32>>,
}

impl FreshUnicast {
    /// The positions a key-by-key page looked up, where its proof masks a
    /// `universe` and the page `only_announces`.
    pub(in crate::manager) fn page(
        universe: Option<SnapshotHandle>,
        only_announces: bool,
        positions: Vec<u32>,
    ) -> Option<Self> {
        universe.filter(|_| only_announces).map(|universe| Self {
            universe,
            positions: positions.into(),
        })
    }
}

/// The positions of a batch's rows, while `routes` is still the
/// payload the batch arrived with and `peer`'s proof still masks the
/// universe they were resolved against. Any gate that filtered the payload
/// leaves the commit to its per-key lookups.
fn fresh_positions<'a>(
    fresh: Option<&'a (Arc<Vec<crate::route::Route>>, FreshUnicast)>,
    ledger: &AdmittedRecovery,
    peer: PeerId,
    routes: &Arc<Vec<crate::route::Route>>,
) -> Option<&'a [u32]> {
    let (given, fresh) = fresh?;
    (Arc::ptr_eq(given, routes)
        && fresh.positions.len() == routes.len()
        && ledger.masks_universe(peer, fresh.universe))
    .then_some(fresh.positions.as_slice())
}

/// The size of `peer`'s mask and overlay once it is admitted `rows`, from
/// their positions: each row it neither sourced nor holds adds one key.
#[cfg(test)]
fn shape_with_rows<'a>(
    ledger: &AdmittedRecovery,
    peer: PeerId,
    rows: impl Iterator<Item = (&'a crate::route::Route, &'a u32)>,
    source_exclusion: Option<PeerId>,
) -> Option<[usize; 2]> {
    use super::update_groups::admitted_recovery::uncounted;

    let proof = ledger.get(&peer)?;
    let mut shape = proof.shape();
    uncounted(|| {
        for (route, position) in rows {
            let key = crate::update::ExactExportKey::Unicast(route.prefix, route.path_id);
            if source_exclusion != Some(route.peer) && !proof.contains(&key) {
                let outside = proof.outside(route.prefix, fresh_position(route, *position));
                shape[usize::from(outside)] += 1;
            }
        }
    });
    Some(shape)
}

/// After a page's rows were admitted from their positions: the proof holds
/// every row the member did not source, and gained exactly the keys it
/// lacked, none of them its own, each in the universe mask or the overlay as its
/// position says. The reservation covered the page, so the apply succeeds.
#[cfg(test)]
fn assert_fresh_rows_admitted<'a>(
    ledger: &AdmittedRecovery,
    peer: PeerId,
    expected: Option<[usize; 2]>,
    applied: &Result<bool, super::update_groups::admitted_recovery::Failure>,
    rows: impl Iterator<Item = (&'a crate::route::Route, &'a u32)>,
    source_exclusion: Option<PeerId>,
) {
    use super::update_groups::admitted_recovery::uncounted;

    assert_eq!(
        applied.as_ref().ok(),
        Some(&true),
        "{peer}: fresh rows not admitted"
    );
    uncounted(|| {
        let proof = ledger.get(&peer).expect("applied proof");
        for (route, _) in rows {
            let key = crate::update::ExactExportKey::Unicast(route.prefix, route.path_id);
            // A member still holds the older row of a key that it sources now
            // until its next page withdraws it.
            let excluded = source_exclusion == Some(route.peer);
            assert!(excluded || proof.contains(&key), "{peer}: {}", route.prefix);
        }
        assert_eq!(
            proof.shape(),
            expected.expect("proof before the apply"),
            "{peer}: the mask and the overlay gained other keys than the page's"
        );
    });
}

/// A fresh row's resolved position; a row at any other path ID was not
/// resolved.
fn fresh_position(route: &crate::route::Route, position: u32) -> Option<u32> {
    (route.path_id == 0).then_some(position)
}

/// Why an outbound transaction did not reach the peer writer. The commit
/// ladder records the matching metric before returning it; callers keep the
/// peer dirty so the resync timer retries the transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::manager) enum OutboundCommitFailure {
    /// The peer writer channel was full, closed, or not registered
    /// (`bgp_outbound_route_drops_total`).
    WriterUnavailable,
    /// A fail-closed gate refused the transaction
    /// (`bgp_outbound_commit_refusals_total`).
    Refused(OutboundCommitRefusal),
}

impl OutboundCommitFailure {
    /// Bounded log token naming the cause.
    pub(in crate::manager) const fn as_str(self) -> &'static str {
        match self {
            Self::WriterUnavailable => "writer_unavailable",
            Self::Refused(reason) => reason.as_str(),
        }
    }

    /// The paced-job fallback cause for a page this failure stopped.
    pub(in crate::manager) const fn paced_fallback_cause(self) -> PacedFallbackCause {
        match self {
            Self::WriterUnavailable => PacedFallbackCause::WriterUnavailable,
            Self::Refused(OutboundCommitRefusal::OutboundCredit) => {
                PacedFallbackCause::OutboundCredit
            }
            Self::Refused(_) => PacedFallbackCause::CommitRefused,
        }
    }
}

/// One owned outbound payload at the RIB-to-session commit boundary.
///
/// Control state that changes how the payload is committed stays explicit on
/// the send-ladder methods; this value only keeps the family inventories
/// together as they move through that ladder.
///
/// Unicast announcements and next-hop overrides can only be populated through
/// [`OutboundCommitBatch::with_unicast`], which enforces their parallel-slice
/// invariant before a commit batch can be represented.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent precommit checks accompany the already assembled family payloads"
)]
pub(in crate::manager) struct OutboundCommitBatch<'a> {
    /// Private OTC diagnostics, including a skipped PCB path that shares its alternate's slot.
    pub(in crate::manager) otc_blocked: Vec<crate::route::Route>,
    pub(in crate::manager) unicast: AlignedUnicastPayload,
    pub(in crate::manager) local_sources:
        crate::fast_hash::FastMap<(Prefix, u32), LocalExportSource>,
    /// The shared plain-group staging pass already applied the group-uniform
    /// OTC egress gate to every unicast announcement in this batch.
    pub(in crate::manager) unicast_otc_prechecked: bool,
    /// A plain grouped peer refresh with no withdrawals can read its current
    /// advertised view only if an exact probe fails: neither the group table,
    /// rejection overlay nor outbound admission changes before that point.
    pub(in crate::manager) defer_grouped_refresh_prior: bool,
    /// Explicit family replay re-emits even a wire-equivalent action change.
    pub(in crate::manager) force_unicast_replay: bool,
    /// This live grouped delta has exact pre-stage admission for unheld
    /// families, and its member owes no resync of them. Initial dumps,
    /// resyncs and release pages never set it.
    pub(in crate::manager) clean_sibling_delta: bool,
    /// A resync, or the replay of one family. For which unicast families, if
    /// they are not held, it names every row that the peer should have. Every
    /// row that the peer may have to lose is in it too, or already withdrawn.
    pub(in crate::manager) complete: Option<[bool; 2]>,
    /// A refused replay page hands its exact prior to dirty recovery before enqueue.
    pub(in crate::manager) on_proof_refusal: OnReservationRefusal,
    /// Exact precommit and overlays may consult only this release page's identities.
    pub(in crate::manager) held_policy_release_page: bool,
    /// Unicast candidates came from a clean, member-scoped source-departure stage.
    pub(in crate::manager) staged_departure_group: Option<usize>,
    pub(in crate::manager) announce_source_exclusion: Option<PeerId>,
    pub(in crate::manager) shared_group_encode: Option<Arc<crate::update::SharedGroupEncode>>,
    /// Positions of a replay or release page in this member's proof.
    pub(in crate::manager) fresh_unicast: Option<FreshUnicast>,
    /// Staging's exact-export snapshot ([`UnicastDistributionResult`]); the
    /// commit probes with it rather than a fresh one.
    pub(in crate::manager) exact_export_snapshot:
        Option<Arc<dyn crate::update::ExactExportSnapshot>>,
    /// The group's shared withdrawals, used instead of `withdraw` until a
    /// member-specific gate changes them.
    pub(in crate::manager) shared_withdraw: Option<SharedWithdrawals>,
    pub(in crate::manager) withdraw: Vec<(Prefix, u32)>,
    pub(in crate::manager) end_of_rib: Vec<(Afi, Safi)>,
    pub(in crate::manager) refresh_markers: Vec<(Afi, Safi, RouteRefreshSubtype)>,
    pub(in crate::manager) flowspec_announce: Vec<crate::route::FlowSpecRoute>,
    pub(in crate::manager) departure_withdrawals: Option<&'a flowspec::DepartureWithdrawals<'a>>,
    pub(in crate::manager) flowspec_withdraw: Vec<crate::route::FlowSpecKey>,
    pub(in crate::manager) evpn_announce: Arc<Vec<crate::route::EvpnRibRoute>>,
    pub(in crate::manager) evpn_withdraw: Vec<rustbgpd_wire::EvpnRouteKey>,
    pub(in crate::manager) evpn_complete_feed: Option<super::evpn_recovery::EvpnFeedSeal>,
    pub(in crate::manager) bgpls_announce: Vec<crate::route::BgpLsRibRoute>,
    pub(in crate::manager) bgpls_withdraw: Vec<crate::route::BgpLsRouteKey>,
    pub(in crate::manager) vpn_announce: Arc<Vec<crate::route::VpnRibRoute>>,
    pub(in crate::manager) vpn_withdraw: Vec<crate::route::VpnRibRouteKey>,
    /// The group pass the VPN rows come from. What the member held before it
    /// is read only if an exact probe fails, so no other member builds a set
    /// of those keys.
    pub(in crate::manager) vpn_member_stage: Option<super::update_groups::VpnMemberStage<'a>>,
    pub(in crate::manager) labeled_announce: Vec<crate::route::LabeledRibRoute>,
    pub(in crate::manager) labeled_withdraw: Vec<crate::route::LabeledRibRouteKey>,
    pub(in crate::manager) rtc_announce: Vec<crate::route::RtcRibRoute>,
    pub(in crate::manager) rtc_withdraw: Vec<crate::route::RtcRibRouteKey>,
    /// A slot of an admitted whole-table operation. `None`: the ladder
    /// admits the batch itself, as an ordinary envelope or, for a complete
    /// EVPN feed, as a one-envelope operation.
    pub(in crate::manager) slot: Option<crate::outbound_credit::OutboundSlot>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DistributionPass {
    /// A pass that is not a route change event: a resync request (a tick
    /// slice, an explicit heal) or a feed. It builds every dirty receiver.
    Ordinary,
    /// The ingest window's route change event.
    Ingest,
    /// Any other route change event, even one whose unicast sets are empty
    /// (an End-of-RIB with nothing stale, a source with no routes going
    /// down). Like [`Self::Ingest`], it leaves a dirty grouped member's
    /// whole table to the resync tick.
    Change,
    EvictionRecovery {
        peer: PeerId,
        evicted: bool,
    },
    SelectionMarker(PeerId),
}

/// How the commit ladder admitted its envelope (`crate::outbound_credit`).
enum LadderAdmission<'a> {
    /// A reserved slot of a whole-table operation; charges no rows.
    Slot(crate::outbound_credit::OutboundSlot),
    /// An ordinary envelope; `credit` is charged its private rows.
    Ordinary {
        permit: tokio::sync::mpsc::Permit<'a, OutboundRouteUpdate>,
        credit: Option<Arc<crate::outbound_credit::OutboundCredit>>,
    },
}

/// Send an ordinary envelope charged to `credit`. A pass with more than
/// [`crate::outbound_credit::CHUNK_ROWS`] rows goes out as pieces of that
/// many rows, in phase order, when the channel takes them all now, otherwise
/// as one envelope; each piece is charged its own private rows.
pub(in crate::manager) fn enqueue_charged_outbound_update(
    sender: &tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
    permit: tokio::sync::mpsc::Permit<'_, OutboundRouteUpdate>,
    update: OutboundRouteUpdate,
    credit: &Arc<crate::outbound_credit::OutboundCredit>,
    private: crate::outbound_credit::PrivateFamilies,
) {
    enqueue_charged_outbound_update_with_reserve(sender, permit, update, credit, private, 0);
}

fn enqueue_charged_outbound_update_with_reserve(
    sender: &tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
    permit: tokio::sync::mpsc::Permit<'_, OutboundRouteUpdate>,
    mut update: OutboundRouteUpdate,
    credit: &Arc<crate::outbound_credit::OutboundCredit>,
    private: crate::outbound_credit::PrivateFamilies,
    reserve_slots: usize,
) {
    use crate::outbound_credit::{
        CHUNK_ROWS, OutboundCharge, chunk_plan, chunkable, split_by_plan,
    };
    let charge = |mut update: OutboundRouteUpdate| {
        let rows = private.rows(&update);
        if rows != 0 {
            update.credit = Some(OutboundCharge::for_update(credit, rows, &update));
        }
        update
    };
    if chunkable(&update) {
        let plan = chunk_plan(&update, CHUNK_ROWS);
        if plan.len() > 1
            && sender.capacity() >= (plan.len() - 1).saturating_add(reserve_slots)
            && let Ok(permits) = sender.try_reserve_many(plan.len() - 1)
        {
            let mut chunks = split_by_plan(update, &plan).into_iter();
            if let Some(first) = chunks.next() {
                permit.send(charge(first));
            }
            for (permit, chunk) in permits.zip(chunks) {
                permit.send(charge(chunk));
            }
            return;
        }
    }
    update = charge(update);
    permit.send(update);
}

/// Structurally aligned unicast payload for one outbound commit.
#[derive(Default)]
pub(in crate::manager) struct AlignedUnicastPayload {
    /// Unicast announcements indexed exactly like `next_hop_override`.
    announce: Arc<Vec<crate::route::Route>>,
    /// Next-hop actions indexed exactly like `announce`.
    next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    /// Inbound path IDs for received Add-Path rows, parallel to `announce`,
    /// or empty when the batch carries none.
    received_source_path_ids: Vec<u32>,
}

impl AlignedUnicastPayload {
    pub(super) fn retain_keep(&mut self, keep: &[bool], checkpoint: &mut impl FnMut()) {
        retain_aligned_unicast(
            &mut self.announce,
            &mut self.next_hop_override,
            &mut self.received_source_path_ids,
            keep,
            checkpoint,
        );
    }
}

fn retain_aligned_unicast(
    announce: &mut Arc<Vec<crate::route::Route>>,
    next_hop_override: &mut Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    received_source_path_ids: &mut Vec<u32>,
    keep: &[bool],
    checkpoint: &mut impl FnMut(),
) {
    retain_arc_vec(announce, keep, checkpoint);
    retain_arc_vec(next_hop_override, keep, checkpoint);
    let mut keep = keep.iter();
    received_source_path_ids.retain(|_| keep.next() == Some(&true));
}

/// Drop the rows that `keep` does not name. Only a vector that another owner
/// still reads is copied: a whole table never exists twice for one peer.
fn retain_arc_vec<T: Clone>(
    values: &mut Arc<Vec<T>>,
    keep: &[bool],
    checkpoint: &mut impl FnMut(),
) {
    if let Some(values) = Arc::get_mut(values) {
        let mut keep = keep.iter();
        values.retain(|_| {
            checkpoint();
            keep.next() == Some(&true)
        });
        values.shrink_to_fit();
        return;
    }
    let mut kept = Vec::with_capacity(keep.iter().filter(|keep| **keep).count());
    for (value, _) in values.iter().zip(keep).filter(|(_, keep)| {
        checkpoint();
        **keep
    }) {
        kept.push(value.clone());
    }
    retire_arc_vec(std::mem::replace(values, kept.into()), checkpoint);
}

#[cfg(test)]
mod retain_tests {
    use super::*;

    /// 1,000 rows with the same attributes, so that these count the copies.
    fn payload() -> (AlignedUnicastPayload, usize) {
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new([192, 0, 2, 0].into(), 24));
        let route = crate::test_support::make_route_with_path_id(prefix, 0);
        let rows = 1_000;
        let payload = AlignedUnicastPayload {
            announce: Arc::new(vec![route; rows]),
            next_hop_override: Arc::new(vec![None; rows]),
            received_source_path_ids: (0..1_000).collect(),
        };
        (payload, rows)
    }

    #[test]
    fn dropping_rows_copies_only_a_shared_payload() {
        for shared in [false, true] {
            let (mut payload, rows) = payload();
            let attributes = Arc::clone(&payload.announce[0].attributes);
            let other = shared.then(|| Arc::clone(&payload.announce));
            let keep: Vec<_> = (0..rows).map(|at| at != 7).collect();
            let mut most = 0;
            payload.retain_keep(&keep, &mut || {
                most = most.max(Arc::strong_count(&attributes) - 1);
            });
            assert_eq!(most > rows, shared, "{most} rows at once");
            assert_eq!(payload.announce.len(), rows - 1);
            assert_eq!(payload.next_hop_override.len(), rows - 1);
            assert_eq!(payload.received_source_path_ids[6..8], [6, 8]);
            assert!(other.is_none_or(|other| other.len() == rows));
        }
    }
}

/// Consume this owner without racing a concurrent final owner. Only the
/// owner that obtains the vector retires its elements; other owners keep
/// their immutable payload intact.
pub(in crate::manager) fn retire_arc_vec<T>(values: Arc<Vec<T>>, checkpoint: &mut impl FnMut()) {
    if let Some(mut values) = Arc::into_inner(values) {
        super::retire_vec(&mut values, checkpoint);
    } else {
        checkpoint();
    }
}

/// Shared group payloads arrive key-sorted. Preserve their allocation; a
/// private or detached view retains the existing sort before recovery proof.
pub(in crate::manager) fn sort_evpn_announcements(
    announce: &mut Arc<Vec<crate::route::EvpnRibRoute>>,
    checkpoint: &mut impl FnMut(),
) {
    if announce
        .iter()
        .inspect(|_| checkpoint())
        .map(crate::route::EvpnRibRoute::key)
        .is_sorted()
    {
        return;
    }
    if Arc::get_mut(announce).is_none() {
        let private = announce
            .iter()
            .inspect(|_| checkpoint())
            .cloned()
            .collect::<Vec<_>>()
            .into();
        retire_arc_vec(std::mem::replace(announce, private), checkpoint);
    }
    Arc::get_mut(announce)
        .expect("private payload after detachment")
        .sort_unstable_by_key(crate::route::EvpnRibRoute::key);
}

impl OutboundCommitBatch<'_> {
    /// Merge private PCB diagnostics with the separately captured pre-commit denials.
    fn take_otc_diagnostics(
        &mut self,
        mut backstop: Vec<crate::route::Route>,
    ) -> Vec<crate::route::Route> {
        if backstop.is_empty() {
            return std::mem::take(&mut self.otc_blocked);
        }
        backstop.append(&mut self.otc_blocked);
        backstop
    }

    fn unicast_withdrawals(&self) -> &[(Prefix, u32)] {
        debug_assert!(self.shared_withdraw.is_none() || self.withdraw.is_empty());
        self.shared_withdraw.as_deref().unwrap_or(&self.withdraw)
    }

    /// O(1): the batch withdraws nothing and announces only keys the member
    /// already holds, so only an exact-export overlay change is visible.
    pub(in crate::manager) fn replay_page_unchanged(&self, prior_len: usize) -> bool {
        self.unicast_withdrawals().is_empty() && self.unicast.announce.len() == prior_len
    }

    pub(in crate::manager) fn retire_with(
        &mut self,
        checkpoint: &mut impl FnMut(),
        #[cfg(test)] observer: Option<&(dyn Fn(&'static str) + Send + Sync)>,
    ) {
        checkpoint();
        #[cfg(test)]
        if let Some(observer) = observer {
            observer("batch_announce_retirement_before");
        }
        super::retire_vec(&mut self.otc_blocked, checkpoint);
        retire_arc_vec(std::mem::take(&mut self.unicast.announce), &mut || {
            #[cfg(test)]
            if let Some(observer) = observer {
                observer("batch_announce_retirement");
            }
            checkpoint();
        });
        #[cfg(test)]
        if let Some(observer) = observer {
            observer("batch_announce_retirement_after");
        }
        checkpoint();
        retire_arc_vec(
            std::mem::take(&mut self.unicast.next_hop_override),
            checkpoint,
        );
        super::retire_vec(&mut self.unicast.received_source_path_ids, checkpoint);
        checkpoint();
        crate::adj_rib_out::release_hash_map(&mut self.local_sources, checkpoint);
        super::retire_vec(&mut self.withdraw, checkpoint);
        super::retire_vec(&mut self.end_of_rib, checkpoint);
        super::retire_vec(&mut self.refresh_markers, checkpoint);
        super::retire_vec(&mut self.flowspec_announce, checkpoint);
        super::retire_vec(&mut self.flowspec_withdraw, checkpoint);
        retire_arc_vec(std::mem::take(&mut self.evpn_announce), checkpoint);
        super::retire_vec(&mut self.evpn_withdraw, checkpoint);
        drop(self.evpn_complete_feed.take());
        super::retire_vec(&mut self.bgpls_announce, checkpoint);
        super::retire_vec(&mut self.bgpls_withdraw, checkpoint);
        retire_arc_vec(std::mem::take(&mut self.vpn_announce), checkpoint);
        super::retire_vec(&mut self.vpn_withdraw, checkpoint);
        super::retire_vec(&mut self.labeled_announce, checkpoint);
        super::retire_vec(&mut self.labeled_withdraw, checkpoint);
        super::retire_vec(&mut self.rtc_announce, checkpoint);
        super::retire_vec(&mut self.rtc_withdraw, checkpoint);
        drop(self.shared_group_encode.take());
        drop(self.shared_withdraw.take());
        checkpoint();
    }

    /// Materialized rows of this batch in families `peer` holds privately; the
    /// membership lookups run only for families the batch carries.
    pub(in crate::manager) fn staged_private_rows(
        &self,
        manager: &RibManager,
        peer: PeerId,
    ) -> usize {
        let mut rows = self.otc_blocked.len()
            + self.flowspec_announce.len()
            + self.flowspec_withdraw.len()
            + self.bgpls_announce.len()
            + self.bgpls_withdraw.len()
            + self.labeled_announce.len()
            + self.labeled_withdraw.len()
            + self.rtc_announce.len()
            + self.rtc_withdraw.len();
        let unicast = self.unicast.announce.len() + self.unicast_withdrawals().len();
        // A shared staged payload already proves unicast group ownership.
        debug_assert!(self.shared_withdraw.is_none() || manager.grouped_member_of(peer).is_some());
        if unicast != 0
            && self.shared_withdraw.is_none()
            && manager.grouped_member_of(peer).is_none()
        {
            rows += unicast;
        }
        let vpn = self.vpn_announce.len() + self.vpn_withdraw.len();
        if vpn != 0 && manager.vpn_grouped_member_of(peer).is_none() {
            rows += vpn;
        }
        let evpn = self.evpn_announce.len() + self.evpn_withdraw.len();
        if evpn != 0 && manager.evpn_grouped_member_of(peer).is_none() {
            rows += evpn;
        }
        // OTC diagnostics the commit attaches retain route bodies too.
        if !manager.pending_otc_blocked.is_empty() {
            rows += manager
                .pending_otc_blocked
                .get(&peer)
                .map_or(0, HashMap::len);
        }
        rows
    }

    /// Whether this batch may be admitted while closing without credit: its
    /// private rows are withdrawals, plus announcements only of keys it also
    /// withdraws (an Add-Path move, which must not hold back the
    /// withdrawal).
    pub(in crate::manager) fn closing_admissible(
        &self,
        private: crate::outbound_credit::PrivateFamilies,
    ) -> bool {
        use crate::outbound_credit::announces_only_withdrawn_keys as moves_only;
        (!private.unicast
            || moves_only(
                &self.unicast.announce,
                |route| route.prefix,
                self.unicast_withdrawals(),
                |row| row.0,
            ))
            && moves_only(
                &self.otc_blocked,
                |route| route.prefix,
                self.unicast_withdrawals(),
                |row| row.0,
            )
            && (!private.vpn
                || moves_only(
                    &self.vpn_announce,
                    |route| route.key().nlri_key,
                    &self.vpn_withdraw,
                    |key| key.nlri_key,
                ))
            && (!private.evpn
                || moves_only(
                    &self.evpn_announce,
                    crate::route::EvpnRibRoute::key,
                    &self.evpn_withdraw,
                    Clone::clone,
                ))
            && moves_only(
                &self.flowspec_announce,
                crate::route::FlowSpecRoute::selection_key,
                &self.flowspec_withdraw,
                Clone::clone,
            )
            && moves_only(
                &self.bgpls_announce,
                |route| {
                    let key = route.key();
                    (key.family, key.nlri)
                },
                &self.bgpls_withdraw,
                |key| (key.family, key.nlri.clone()),
            )
            && moves_only(
                &self.labeled_announce,
                |route| route.key().prefix,
                &self.labeled_withdraw,
                |key| key.prefix,
            )
            && moves_only(
                &self.rtc_announce,
                |route| route.key().nlri,
                &self.rtc_withdraw,
                |key| key.nlri,
            )
    }

    #[track_caller]
    pub(in crate::manager) fn with_unicast(
        announce: Arc<Vec<crate::route::Route>>,
        next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    ) -> Self {
        Self::with_unicast_and_sources(announce, next_hop_override, Vec::new())
    }

    #[track_caller]
    pub(in crate::manager) fn with_unicast_and_sources(
        announce: Arc<Vec<crate::route::Route>>,
        next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        received_source_path_ids: Vec<u32>,
    ) -> Self {
        assert_eq!(
            announce.len(),
            next_hop_override.len(),
            "outbound unicast announcements and next-hop overrides must stay aligned"
        );
        assert!(
            received_source_path_ids.is_empty() || received_source_path_ids.len() == announce.len(),
            "outbound received source path IDs must stay aligned with unicast announcements"
        );
        Self {
            unicast: AlignedUnicastPayload {
                announce,
                next_hop_override,
                received_source_path_ids,
            },
            ..Self::default()
        }
    }
}

/// A prestaged length proof alone says nothing about OLD versus NEW.
/// Only a fenced comparison of this payload can supply a delivery verdict.
enum ProbeRows {
    Lengths(Vec<usize>),
    Maximum,
    Actions(ActionProof),
}

struct SharedUnicastProbeCacheEntry {
    announce: Arc<Vec<crate::route::Route>>,
    next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    source_snapshot: Arc<dyn crate::update::ExactExportSnapshot>,
    rows: ProbeRows,
    /// Largest encoded length, retained from the probe or computed once:
    /// the strict-cohort maximum proof consults it once per member, and
    /// re-scanning the full per-route vector per member is quadratic at
    /// fleet scale (measured ~200 ms of fenced actor wall at 700 members
    /// x 400k routes).
    encoded_maximum: usize,
}

impl SharedUnicastProbeCache {
    /// Whether the shared row that an earlier member could not take is too
    /// long for this one as well.
    fn refused_again(
        &self,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &[Option<rustbgpd_policy::NextHopAction>],
        snapshot: &dyn crate::update::ExactExportSnapshot,
    ) -> bool {
        let refused = self.refused_row.as_ref();
        refused.is_some_and(|(rows, at)| {
            if !Arc::ptr_eq(rows, announce) {
                return false;
            }
            #[cfg(test)]
            super::slice_timing::record_work("encoded_rows", 1);
            let row = crate::update::ExactExportCandidate::Unicast {
                route: &rows[*at],
                next_hop_override: next_hop_override[*at].as_ref(),
            };
            snapshot.probe_announcement(row).is_err()
        })
    }

    fn payload_key(
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    ) -> SharedUnicastProbePayloadKey {
        (
            Arc::as_ptr(announce) as usize,
            Arc::as_ptr(next_hop_override) as usize,
        )
    }

    fn entry_matches_payload(
        entry: &SharedUnicastProbeCacheEntry,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    ) -> bool {
        Arc::ptr_eq(&entry.announce, announce)
            && Arc::ptr_eq(&entry.next_hop_override, next_hop_override)
    }

    #[inline(never)]
    fn reuse_grouped_exact_export_ceiling(
        &self,
        group_id: usize,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        target: &dyn crate::update::ExactExportSnapshot,
        checkpoint: &mut impl FnMut(),
    ) -> Option<Vec<Result<crate::update::ExactExportResult, crate::update::ExactExportError>>>
    {
        let key = Self::payload_key(announce, next_hop_override);
        self.groups
            .get(&group_id)?
            .variants
            .get(&key)?
            .entries
            .iter()
            .filter_map(|entry| {
                let ProbeRows::Lengths(lengths) = &entry.rows else {
                    return None;
                };
                (lengths.len() == announce.len()
                    && Self::entry_matches_payload(entry, announce, next_hop_override))
                .then_some((entry, lengths))
            })
            .find_map(|(entry, lengths)| {
                let results = target.reuse_successful_probes_with_checkpoint(
                    entry.source_snapshot.as_ref(),
                    lengths,
                    checkpoint,
                )?;
                (results.len() == lengths.len()).then_some(results)
            })
    }

    /// Prove one strict all-success transition cohort against only its largest
    /// source message. The snapshot contract still proves wire equivalence;
    /// admitting the largest encoded length proves every shorter route fits
    /// the target ceiling without allocating `routes * peers` result vectors.
    fn reuse_grouped_exact_export_maximum(
        &self,
        group_id: usize,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        target: &dyn crate::update::ExactExportSnapshot,
    ) -> Option<Result<crate::update::ExactExportResult, crate::update::ExactExportError>> {
        self.reuse_maximum_proof(group_id, announce, next_hop_override, target)
            .map(|(result, _)| result)
    }

    fn reuse_maximum_proof(
        &self,
        group_id: usize,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        target: &dyn crate::update::ExactExportSnapshot,
    ) -> Option<(
        Result<crate::update::ExactExportResult, crate::update::ExactExportError>,
        &ProbeRows,
    )> {
        let key = Self::payload_key(announce, next_hop_override);
        self.groups
            .get(&group_id)?
            .variants
            .get(&key)?
            .entries
            .iter()
            .filter(|entry| Self::entry_matches_payload(entry, announce, next_hop_override))
            .find_map(|entry| {
                let mut results = target.reuse_successful_probes(
                    entry.source_snapshot.as_ref(),
                    &[entry.encoded_maximum],
                )?;
                (results.len() == 1).then(|| {
                    (
                        results.pop().expect("one result validated above"),
                        &entry.rows,
                    )
                })
            })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared unicast probe cache entry binds group id, shared payload arcs, snapshot, folded maximum, lengths, and checkpoint callback"
    )]
    fn store(
        &mut self,
        group_id: usize,
        announce: Arc<Vec<crate::route::Route>>,
        next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        source_snapshot: Arc<dyn crate::update::ExactExportSnapshot>,
        mut rows: ProbeRows,
        encoded_maximum: usize,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let key = Self::payload_key(&announce, &next_hop_override);
        let group = self.groups.entry(group_id).or_default();
        let has_lengths = matches!(rows, ProbeRows::Lengths(_));
        let (group_count, group_cap, variant_cap) = if has_lengths {
            (
                group.total_length_entries,
                2 * MAX_SHARED_UNICAST_PROBE_COHORTS,
                MAX_SHARED_UNICAST_PROBE_COHORTS,
            )
        } else {
            (
                group.total_maximum_entries,
                2 * MAX_CLEAN_UNICAST_PROBE_COHORTS,
                MAX_CLEAN_UNICAST_PROBE_COHORTS,
            )
        };
        if group_count >= group_cap {
            if let ProbeRows::Lengths(lengths) = &mut rows {
                super::retire_vec(lengths, checkpoint);
            }
            return false;
        }
        let variant_count = group.variants.get(&key).map_or(0, |variant| {
            if has_lengths {
                variant.length_entries
            } else {
                variant.maximum_entries
            }
        });
        if variant_count >= variant_cap {
            if let ProbeRows::Lengths(lengths) = &mut rows {
                super::retire_vec(lengths, checkpoint);
            }
            return false;
        }
        let variant = group.variants.entry(key).or_default();
        #[cfg(test)]
        super::slice_timing::record_work("prestaged_max_length_visits", 1);
        checkpoint();
        variant.entries.push(SharedUnicastProbeCacheEntry {
            announce,
            next_hop_override,
            source_snapshot,
            rows,
            encoded_maximum,
        });
        if has_lengths {
            variant.length_entries += 1;
            group.total_length_entries += 1;
        } else {
            variant.maximum_entries += 1;
            group.total_maximum_entries += 1;
        }
        true
    }
    fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        for (_, mut group) in self.groups.drain() {
            checkpoint();
            for (_, mut variant) in group.variants.drain() {
                checkpoint();
                while let Some(mut entry) = variant.entries.pop() {
                    if let ProbeRows::Lengths(lengths) = &mut entry.rows {
                        super::retire_vec(lengths, checkpoint);
                    }
                    checkpoint();
                    drop(entry);
                    checkpoint();
                }
                drop(variant);
                checkpoint();
            }
            crate::adj_rib_out::release_hash_map(&mut group.variants, checkpoint);
            drop(group);
            checkpoint();
        }
        crate::adj_rib_out::release_hash_map(&mut self.groups, checkpoint);
        self.prestaged_origin = None;
        self.paged = None;
    }
}

#[inline(never)]
pub(super) fn probe_exact_export_announcements(
    peer: PeerId,
    snapshot: &dyn crate::update::ExactExportSnapshot,
    candidates: &[crate::update::ExactExportCandidate<'_>],
    checkpoint: &mut dyn FnMut(),
) -> (
    Vec<Result<crate::update::ExactExportResult, crate::update::ExactExportError>>,
    bool,
) {
    #[cfg(test)]
    super::slice_timing::record_work("encoded_rows", candidates.len());
    let mut batch_results = snapshot.probe_announcements_with_checkpoint(candidates, checkpoint);
    let cardinality_correct = batch_results.len() == candidates.len();
    if cardinality_correct {
        return (batch_results, true);
    }
    warn!(
        %peer,
        expected = candidates.len(),
        actual = batch_results.len(),
        "exact export batch probe violated its result cardinality contract — falling back to fail-closed scalar probes"
    );
    checkpoint();
    while let Some(result) = batch_results.pop() {
        drop(result);
        checkpoint();
    }
    drop(batch_results);
    checkpoint();
    (
        candidates
            .iter()
            .copied()
            .inspect(|_| checkpoint())
            .map(|candidate| snapshot.probe_announcement(candidate))
            .collect(),
        false,
    )
}

/// Source of a Loc-RIB best route, as a best-change event reports it: the
/// peer and Add-Path id plus the receiving session's interned context, which
/// records a scoped neighbor's interface.
#[derive(Clone, Copy)]
struct BestSource {
    peer: PeerId,
    path_id: u32,
    context: crate::route::AspaContextId,
}

impl BestSource {
    fn of(route: &crate::route::Route) -> Self {
        Self {
            peer: route.peer,
            path_id: route.path_id,
            context: route.aspa_context,
        }
    }
}

/// The longest turn a paced export-policy command aims for. The EVPN reload
/// qualification bars the regroup window's `actor_poll` maximum at 300 ms.
/// The prediction uses the largest per-member cost measured so far in the
/// walk; a member heavier than any seen yet can still overshoot, which the
/// caller bounds by sending at most twice the previous command's applied
/// members. `elapsed` starts before the summary capture, so the capture
/// counts. Outside the prediction: the pass's shared work (the speculative
/// capture and update-group staging before its member loop; retirement,
/// end-of-RIB settlement and the stale-exempt flush after it), its visits to
/// other dirty or forced peers, including earlier members still replaying,
/// which is not constant, and the summary retirement and policy reclamation
/// afterwards.
pub(in crate::manager) const PACED_TURN_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(250);

type ReservedEnvelope = (
    tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>,
    OutboundRouteUpdate,
);

/// Whether a paced command starts another member. The first always runs.
/// `elapsed` covers the command so far, but not the pass its `applied`
/// members still owe, so the prediction adds their pass shares and the next
/// member's whole cost. Without an estimate (no member measured yet) only the
/// first member runs, and its measured cost becomes the estimate.
pub(in crate::manager) fn paced_admits_next(
    elapsed: std::time::Duration,
    applied: usize,
    estimate: Option<PacedMemberCost>,
) -> bool {
    if applied == 0 {
        return true;
    }
    let Some(cost) = estimate else {
        return false;
    };
    let owed = cost
        .pass_share
        .saturating_mul(u32::try_from(applied).unwrap_or(u32::MAX));
    elapsed
        .saturating_add(owed)
        .saturating_add(cost.recompute)
        .saturating_add(cost.pass_share)
        <= PACED_TURN_BUDGET
}

/// How the authoritative batch treats its residual members.
#[derive(Clone, Copy)]
enum ResidualMode {
    /// Apply every residual member in the one call: the whole-list reference
    /// the batch tests compare against. No command takes it.
    #[cfg(test)]
    All,
    /// Hand back every changed residual member unapplied (the forward
    /// batch and the rollback batch).
    DeferChanged,
    /// Apply residual members in caller order while the turn budget allows
    /// (one command of the paced walk); hand back the rest.
    Paced {
        cost: Option<PacedMemberCost>,
        started: std::time::Instant,
        restoring: bool,
    },
}

/// Pre-mutation classifier results, in command execution order. A missing
/// membership denotes a departed peer (or a command rejected at validation).
struct ReplacementPlan {
    destinations: Vec<Option<GroupMembership>>,
    receipt: AuthoritativeTransitionReceipt,
}

/// What the residual loop did, for the paced walk's reply.
#[derive(Default)]
struct ResidualOutcome {
    /// Members handed back, in caller order.
    deferred: Vec<PeerId>,
    /// Members no longer registered, in caller order.
    skipped: Vec<PeerId>,
    /// Residual members applied in this call.
    applied: usize,
    restored_sessions: Vec<PeerId>,
    /// Slowest single-member recompute.
    recompute_max: std::time::Duration,
    /// Slowest applied member's own time in the pass; `None` when the pass
    /// measured none of them.
    pass_max: Option<std::time::Duration>,
}

/// First occurrence and then each power of two. `None` means the manager has
/// no live-session record (a direct test caller); those log every time.
fn orf_warn_due(
    live_sessions: &mut HashMap<PeerId, Vec<super::LiveSessionRecord>>,
    peer: PeerId,
    family: (Afi, Safi),
    kind: crate::orf::OrfWarnKind,
) -> (bool, u64) {
    let Some(record) = live_sessions
        .get_mut(&peer)
        .and_then(|sessions| sessions.last_mut())
    else {
        return (true, 0);
    };
    let counts = record.orf_warn_counts.entry(family).or_default();
    let count = &mut counts[kind as usize];
    *count = count.saturating_add(1);
    (count.is_power_of_two(), *count)
}

/// A client's refused keys, with the highest refused VPN or labeled path ID.
type RefusedKeys<'a> = (&'a HashSet<ExactExportKey>, u32);

/// What reading all of a client's refused keys costs, in lookups. A set keeps
/// its room when keys end, and reading it passes over the empty room, about a
/// thousand places in the time of a lookup.
pub(super) fn refusal_read_cost(refused: &HashSet<ExactExportKey>) -> usize {
    refused.len() + refused.capacity() / 1024
}

/// The refused keys of the routes that a staging pass handled without
/// offering them. A refused row is not in Adj-RIB-Out, so each pass offers it
/// again for as long as the client may have it. The work is one lookup for
/// each path ID of a handled route or one for each of the client's refused
/// keys, whichever is less: the highest path ID may be another client's.
pub(super) fn stale_refusals<K: Fn(u32) -> ExactExportKey>(
    refused: Option<RefusedKeys<'_>>,
    send_limits: Option<&HashMap<(Afi, Safi), u32>>,
    handled: impl Iterator<Item = ((Afi, Safi), K)> + Clone,
    was_handled: impl Fn(&ExactExportKey) -> bool,
    offered: impl Iterator<Item = ExactExportKey>,
    checkpoint: &mut impl FnMut(),
) -> Vec<ExactExportKey> {
    let mut stale = Vec::new();
    let Some((refused, path_id_max)) = refused else {
        return stale;
    };
    let highest = |family| {
        let send_max = send_limits.and_then(|limits| limits.get(&family).copied());
        path_id_max.min(send_max.unwrap_or(0))
    };
    let mut lookups = 0;
    let fewer_refused = handled.clone().any(|(family, _)| {
        checkpoint();
        lookups += highest(family) as usize + 1;
        lookups > refusal_read_cost(refused)
    });
    if fewer_refused {
        let handled_keys = refused.iter().inspect(|_| checkpoint());
        stale.extend(handled_keys.filter(|key| was_handled(key)).cloned());
    } else {
        for (family, key_at) in handled {
            for path_id in 0..=highest(family) {
                checkpoint();
                stale.extend(Some(key_at(path_id)).filter(|key| refused.contains(key)));
            }
        }
    }
    if !stale.is_empty() {
        let offered: HashSet<_> = offered
            .inspect(|_| checkpoint())
            .filter(|key| refused.contains(key))
            .collect();
        stale.retain(|key| {
            checkpoint();
            !offered.contains(key)
        });
    }
    stale
}

/// The union of two sets. The smaller one moves into the larger, so that a
/// table load and a batch that only replaces winners copy nothing.
pub(super) fn join_sets(a: HashSet<Prefix>, b: HashSet<Prefix>) -> HashSet<Prefix> {
    let (mut large, small) = if a.len() < b.len() { (b, a) } else { (a, b) };
    large.extend(small);
    large
}

impl RibManager {
    /// Whether the member's resolved prior slot — RFC 7947 fallback
    /// included — was admitted to its wire.
    fn clean_group_prior_was_admitted(
        &self,
        peer: PeerId,
        prior: &super::update_groups::PriorGroupSlots,
    ) -> bool {
        prior
            .adv_entry_for(peer, self.rs_control_context(peer))
            .is_some_and(|entry| {
                self.clean_group_route_was_admitted(peer, entry.route, entry.source_attrs)
            })
    }

    fn clean_group_delta_was_admitted(
        &self,
        peer: PeerId,
        delta: &super::update_groups::GroupDelta,
    ) -> bool {
        if let Some(prior) = &delta.prior {
            return self.clean_group_prior_was_admitted(peer, prior);
        }
        let Some(group) = self
            .grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid))
        else {
            return false;
        };
        if group.per_client_best || delta.old_source.is_none_or(|source| source == peer) {
            return false;
        }
        let key = crate::update::ExactExportKey::Unicast(delta.prefix, delta.path_id);
        let control = self
            .peer_rs_control
            .get(&peer)
            .copied()
            .zip(self.peer_asn.get(&peer).copied());
        let (communities, large) =
            super::update_groups::source_control_input(delta.prior_source_attrs.as_ref());
        !rs_control::rs_control_suppressed(communities, large, control)
            && !self
                .peer_unexportable
                .get(&peer)
                .is_some_and(|keys| keys.contains(&key))
            && self
                .outbound_prefix_limits
                .get(&peer)
                .is_none_or(|limits| limits.admits_grouped(&delta.prefix))
    }
}

#[inline(never)]
fn materialize_clean_group_prior(
    manager: &RibManager,
    lazy: LazyCleanGroupPrior<'_>,
) -> FastSet<crate::update::ExactExportKey> {
    lazy.deltas
        .iter()
        .inspect(|_| {
            manager.replacement_checkpoint(false);
            #[cfg(test)]
            manager.replacement_checkpoint_at("group_prior_materialization", false);
        })
        .filter_map(|delta| {
            manager
                .clean_group_delta_was_admitted(lazy.peer, delta)
                .then_some(crate::update::ExactExportKey::Unicast(
                    delta.prefix,
                    delta.path_id,
                ))
        })
        .collect()
}

#[derive(Default)]
struct ExactExportOverlayDecision {
    keep: Vec<bool>,
    owed_withdrawals: HashSet<crate::update::ExactExportKey>,
    new_rejections: Vec<(
        crate::update::ExactExportKey,
        crate::update::ExactExportError,
    )>,
}

struct PreparedWithdrawal {
    permit: tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>,
    keys: SharedWithdrawals,
}

struct PreparedCleanPolicyTransitionPeer {
    peer: PeerId,
    session_id: u64,
    export_policy: Option<PolicyChain>,
    snapshot: Option<Arc<dyn crate::update::ExactExportSnapshot>>,
    sender: tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
    permit: Option<tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>>,
    withdrawal: Option<PreparedWithdrawal>,
    delivery: CleanDelivery,
    /// An rs-control member's rule envelopes when the inventory has rules.
    rules: Option<Box<PreparedRuleEnvelopes>>,
}

/// An rs-control member's share of a ruled clean inventory: the raw rows
/// without any tagged row, its RS ASN's rewritten rows minus its excluded
/// rules, and its private rows. Every permit is reserved before commit.
struct PreparedRuleEnvelopes {
    member: super::update_groups::MemberRules,
    variant_permit: Option<tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>>,
    private_announce: Arc<Vec<crate::route::Route>>,
    private_next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    /// The private rows still being rewritten, one route slice per probe
    /// stride; `None` once `private_announce` holds them all.
    private_build: Option<Box<super::update_groups::PrivateRowsBuild>>,
    private_permit: Option<tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>>,
}

impl PreparedRuleEnvelopes {
    /// Release the private rows, finished or still being rewritten, one
    /// route per checkpoint.
    fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        retire_arc_vec(std::mem::take(&mut self.private_announce), checkpoint);
        retire_arc_vec(
            std::mem::take(&mut self.private_next_hop_override),
            checkpoint,
        );
        if let Some(build) = &mut self.private_build {
            super::retire_vec(&mut build.announce, checkpoint);
            super::retire_vec(&mut build.next_hop_override, checkpoint);
        }
    }
}

/// The payload a member's clean probe walks: the raw rows, then for an
/// rs-control member of a ruled inventory its variant and private rows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanProbeTarget {
    Raw,
    Variant,
    Private,
}

/// Counts of successful encoded lengths on the optional prestaged payload. Keep
/// only distinct lengths: replacing a prefix can remove the last largest value.
/// Each sorted bucket has at most 256 scalar pairs. Valid BGP message lengths
/// occupy at most 256 buckets (including Extended Messages). Custom encoders'
/// usize values remain exact; their teardown visits each occupied high bucket.
#[derive(Default)]
struct EncodedLengthCounts {
    buckets: std::collections::BTreeMap<usize, smallvec::SmallVec<[(u8, usize); 1]>>,
}

impl EncodedLengthCounts {
    fn insert(&mut self, length: usize) {
        if length == 0 {
            return; // An empty proof and an all-zero proof both have maximum zero.
        }
        let low = length.to_le_bytes()[0];
        let bucket = self.buckets.entry(length >> 8).or_default();
        match bucket.binary_search_by_key(&low, |pair| pair.0) {
            Ok(index) => bucket[index].1 += 1,
            Err(index) => bucket.insert(index, (low, 1)),
        }
    }

    fn remove(&mut self, length: usize) {
        if length == 0 {
            return;
        }
        let high = length >> 8;
        let bucket = self.buckets.get_mut(&high).expect("retained length bucket");
        let low = length.to_le_bytes()[0];
        let index = bucket
            .binary_search_by_key(&low, |pair| pair.0)
            .expect("retained length count");
        bucket[index].1 -= 1;
        if bucket[index].1 == 0 {
            bucket.remove(index);
            if bucket.is_empty() {
                self.buckets.remove(&high);
            }
        }
    }

    fn retire_page(&mut self, budget: &mut usize) -> bool {
        while *budget > 0 && self.buckets.pop_last().is_some() {
            *budget -= 1;
        }
        self.buckets.is_empty()
    }

    fn maximum(&self) -> usize {
        self.buckets.last_key_value().map_or(0, |(&high, bucket)| {
            #[cfg(test)]
            super::slice_timing::record_work("prestaged_max_length_visits", 1);
            let &(low, _) = bucket.last().expect("nonempty retained length bucket");
            (high << 8) | usize::from(low)
        })
    }
}

/// A successful unfenced probe, aligned with the unpublished inventory vectors.
/// It holds no payload references, so row ownership can move during reconciliation.
pub(in crate::manager) struct PrestagedTransitionProbe {
    length_counts: EncodedLengthCounts,
    peer: PeerId,
    snapshot: Arc<dyn crate::update::ExactExportSnapshot>,
    pub(in crate::manager) cursor: usize,
    pub(in crate::manager) encoded_lengths: Vec<usize>,
}

impl PrestagedTransitionProbe {
    pub(in crate::manager) fn maximum_length(&self) -> usize {
        self.length_counts.maximum()
    }

    pub(in crate::manager) fn forget_length_at(&mut self, index: usize) {
        #[cfg(test)]
        super::slice_timing::record_work("prestaged_max_length_visits", 1);
        self.length_counts.remove(self.encoded_lengths[index]);
    }

    fn replace_length(&mut self, index: usize, length: usize) {
        let old = std::mem::replace(&mut self.encoded_lengths[index], length);
        #[cfg(test)]
        super::slice_timing::record_work("prestaged_max_length_visits", 1);
        if old != length {
            self.length_counts.remove(old);
            self.length_counts.insert(length);
        }
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        super::retire_vec(&mut self.encoded_lengths, checkpoint);
        while self.length_counts.buckets.pop_last().is_some() {
            checkpoint();
        }
    }

    pub(in crate::manager) fn retire_length_counts(&mut self, budget: &mut usize) -> bool {
        self.length_counts.retire_page(budget)
    }
}

pub(in crate::manager) fn reprobe_prestaged_transition_rows(
    announce: &[crate::route::Route],
    next_hop_override: &[Option<rustbgpd_policy::NextHopAction>],
    probe: &mut PrestagedTransitionProbe,
    positions: &[usize],
    checkpoint: &mut impl FnMut(),
) -> bool {
    if announce.len() != next_hop_override.len()
        || probe.cursor != announce.len()
        || probe.encoded_lengths.len() != announce.len()
        || positions.len() > super::POLICY_TRANSITION_ROUTE_SLICE
    {
        return false;
    }
    let candidates = positions
        .iter()
        .map(|&index| {
            checkpoint();
            crate::update::ExactExportCandidate::Unicast {
                route: &announce[index],
                next_hop_override: next_hop_override[index].as_ref(),
            }
        })
        .collect::<Vec<_>>();
    let (results, correct) = probe_exact_export_announcements(
        probe.peer,
        probe.snapshot.as_ref(),
        &candidates,
        checkpoint,
    );
    if !correct || results.iter().any(Result::is_err) {
        return false;
    }
    for (&index, result) in positions.iter().zip(results) {
        checkpoint();
        probe.replace_length(
            index,
            result
                .expect("all changed-row probes succeeded")
                .encoded_len,
        );
    }
    true
}

/// An in-progress unfenced staging walk for a prospective clean-transition
/// destination group (`RibUpdate::PrepareExportPolicyDestination`). Ordinary
/// distribution keeps the memberless table current between discovery pages.
pub(super) struct DestinationPrestage {
    preparation: Option<std::num::NonZeroU64>,
    pub(super) destination: usize,
    /// The current group of the preparing peer: the transition's source.
    source: usize,
    table: PrestageTable,
    /// Discovery pages and service interruptions yield without renewing the slice.
    slice_started: Option<tokio::time::Instant>,
    pub(super) inventory_complete: bool,
    peer: PeerId,
    buffers: PrestageBuffers,
    cursor: usize,
    reply:
        Option<tokio::sync::oneshot::Sender<Result<crate::update::DestinationPreparation, String>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrestageTable {
    Building,
    /// The complete memberless table stays live while its walk buffers retire.
    Discovered,
    Built,
    /// Incumbents own the maintained table. Prepare owns only the inventory and logs.
    Borrowed,
}

impl DestinationPrestage {
    fn abandoned(&self) -> bool {
        self.reply
            .as_ref()
            .is_some_and(tokio::sync::oneshot::Sender::is_closed)
    }

    pub(super) fn owned_destination(&self) -> Option<usize> {
        (self.table != PrestageTable::Borrowed).then_some(self.destination)
    }

    #[cfg(test)]
    pub(super) fn buffered_prefixes(&self) -> usize {
        self.buffers.prefixes.len()
    }

    #[cfg(test)]
    pub(super) fn discovered_memo(&self) -> Option<(usize, usize)> {
        self.retiring_buffers().then(|| self.buffers.remaining())
    }

    pub(super) fn retiring_buffers(&self) -> bool {
        self.table == PrestageTable::Discovered
    }
}

pub(super) struct AuthoritativeSourceBatch {
    id: u64,
    groups: usize,
    outcome: &'static str,
    pub(super) reload_fallback: Option<PacedFallbackCause>,
}

impl AuthoritativeSourceBatch {
    /// Reuse the completed forward or restore receipt without revisiting its peers.
    fn record(&mut self, receipt: &super::AuthoritativeTransitionReceipt) {
        self.groups = receipt.shared_cohorts;
        self.outcome = if receipt.duplicate_peers != 0 {
            "untracked"
        } else if receipt.deferred_members != 0 {
            "deferred"
        } else if receipt.shared_cohorts != 0 {
            "committed"
        } else {
            "empty"
        };
    }
}

/// One actor-owned, pre-emission clean policy transition. The RIB run loop
/// advances exactly one bounded phase step and yields before polling it again.
/// Ordinary mutation traffic remains queued until the terminal
/// `CommitMembers` batch completes, except unicast UPDATEs admitted at a
/// sealed seam ([`RibManager::admit_clean_transition_seam`]): those reach
/// Loc-RIB and every receiver outside the pair's two groups at once, and the
/// pair at commit, or before the reply on fallback, from [`OwedPairKeys`].
pub(super) struct PendingCleanPolicyTransition {
    pub(super) preparation: Option<CohortPreparation>,
    pub(super) source_batch: Option<u64>,
    replacements: Vec<PeerExportPolicyReplacement>,
    original_member_count: usize,
    pub(super) deferred: Vec<PeerId>,
    pub(super) deferred_matches_prepared: bool,
    unlimited_exemplar: Option<usize>,
    reply: Option<
        tokio::sync::oneshot::Sender<Result<crate::update::ExportPolicyCohortOutcome, String>>,
    >,
    started_at: tokio::time::Instant,
    slow_warning_emitted: bool,
    phase: Option<CleanPolicyTransitionPhase>,
    created_destination: Option<usize>,
    /// The keys admitted at sealed seams that the pair still owes. Written
    /// by [`RibManager::admit_clean_transition_seam`] (closure) and the seam
    /// window's settlement (`flush_pending_distribute`); emptied by
    /// [`RibManager::deliver_owed_pair_keys`] at the terminal commit poll or
    /// in [`Self::discard_uncommitted_transition`]. Boxed so the actor's
    /// inline size, which every future holding a manager carries, grows by
    /// one pointer.
    owed: Box<OwedPairKeys>,
    /// Set only when this transition restores a rollback
    /// ([`RibUpdate::RestorePeerExportPolicies`]); `reply` is then `None`.
    restore: Option<Box<CleanRestore>>,
}

/// A rollback restore's receipts and reply. Receipts are in execution
/// order: `NotFound` from acceptance for an unregistered member, `Deferred`
/// for every other member until the commit settles it. Dropped on a handoff.
struct CleanRestore {
    receipts: Vec<PeerExportPolicyRestoreReceipt>,
    reply: tokio::sync::oneshot::Sender<Result<crate::update::ExportPolicyRestoreOutcome, String>>,
}

/// A terminal restore reply, sent after the transition's state is retired.
pub(super) type CleanRestoreReply = (
    tokio::sync::oneshot::Sender<Result<crate::update::ExportPolicyRestoreOutcome, String>>,
    Result<crate::update::ExportPolicyRestoreOutcome, String>,
);

/// Prefixes admitted at the sealed seams of a clean transition. The pair's
/// source and destination group tables, and every member's Adj-RIB-Out
/// there, stay frozen at the sealed inventory; only receivers outside both
/// groups got the admitted change. The pair's members get one ingest pass
/// over these keys: the old group and the movers after the last member's
/// commit envelopes, or the old group before the fallback's reply.
///
/// Bounded at [`super::ROUTES_RECEIVED_CHUNK_SIZE`] affected prefixes, the
/// distribution window's own affected-prefix bound, so the owed pass is no
/// larger than one ordinary window. A head that does not fit closes intake
/// for the rest of the transition, counted once as `scan_repair_limit`.
#[derive(Default)]
struct OwedPairKeys {
    /// Prefixes whose Loc-RIB best changed: a seam window's best-changed set.
    changed: HashSet<Prefix>,
    /// Prefixes any of whose candidates changed, a superset of `changed`.
    affected: HashSet<Prefix>,
    /// Seams that admitted a message, for the transition's debug line.
    admitted: usize,
    /// First unsent peer and Prepare exemplar, only at the terminal poll.
    yielded: Option<(PeerId, PeerId)>,
    /// Why the last seam that found a queued head refused it: `barrier`,
    /// `guard` or `overflow`. An overflow closes intake: no later seam of
    /// this transition admits.
    stop: Option<&'static str>,
}

impl OwedPairKeys {
    fn closed(&self) -> bool {
        self.stop == Some("overflow")
    }
}

/// The deliberately narrow six-phase transition contract approved for the
/// shared grouped-to-grouped path. No phase before `CommitMembers` emits or
/// changes committed membership.
enum CleanPolicyTransitionPhase {
    Classify {
        cursor: usize,
        seen: HashSet<PeerId>,
        transition: Option<(usize, usize)>,
    },
    StageDestination {
        source: usize,
        destination: usize,
        prefixes: Option<Vec<Prefix>>,
        cursor: usize,
        memo: ExportMemo,
    },
    BuildInventory {
        source: usize,
        destination: usize,
        slot_limit: Option<usize>,
        cursor: usize,
        live_seen: usize,
        rs_asns: Option<Vec<u32>>,
        inventory: Box<super::update_groups::CleanPolicyTransitionInventoryBuilder>,
    },
    /// Take every rule's verdicts per cohort RS ASN, then rewrite the tagged
    /// rows once per RS ASN, both in bounded slices. Entered only when a row
    /// carries a rule and the cohort has rs-control members; otherwise the
    /// inventory goes straight to probing.
    BuildRuleVariants {
        source: usize,
        destination: usize,
        inventory: Box<super::update_groups::CleanPolicyTransitionInventory>,
        probe_cache: SharedUnicastProbeCache,
        builder: Box<super::update_groups::RuleVariantsBuilder>,
    },
    ProbeAndPrepare {
        source: usize,
        destination: usize,
        inventory: Box<super::update_groups::CleanPolicyTransitionInventory>,
        cursor: usize,
        probe_cache: SharedUnicastProbeCache,
        prepared: Vec<PreparedCleanPolicyTransitionPeer>,
        active_probe: Option<Box<CleanPolicyTransitionProbe>>,
        full_probe_count: usize,
    },
    Validate {
        source: usize,
        destination: usize,
        inventory: Box<super::update_groups::CleanPolicyTransitionInventory>,
        prepared: Vec<PreparedCleanPolicyTransitionPeer>,
        full_probe_count: usize,
    },
    /// Consume validated members in caller order without moving the unsent
    /// suffix after each stride. `cursor` counts committed members.
    ///
    /// INVARIANT: `Validate` is the last phase that may return `Fallback`.
    /// Once the first batch has emitted, later polls only `Continue` or
    /// terminate `Committed` — per-batch revalidation is deliberately absent.
    /// A transport receiver dropped mid-flush is benign: permits were
    /// reserved in `ProbeAndPrepare`, sending on a closed channel is a
    /// no-op, and the queued `PeerDown` cleans up after the fence lifts.
    CommitMembers {
        source: usize,
        destination: usize,
        inventory: Box<super::update_groups::CleanPolicyTransitionInventory>,
        prepared: std::vec::IntoIter<PreparedCleanPolicyTransitionPeer>,
        full_probe_count: usize,
        cursor: usize,
        /// One encode-once cell for the whole fanout: every member envelope
        /// across every batch carries this same cell so the first consuming
        /// session task encodes the shared inventory and the rest reuse the
        /// bytes (transport proves wire-equivalence before reusing).
        shared_encode: Arc<crate::update::SharedGroupEncode>,
        /// Read from the pair by the first batch.
        moved: Option<moved_sources::MovedSources>,
    },
}

impl CleanPolicyTransitionPhase {
    fn retire_with(&mut self, checkpoint: &mut impl FnMut(bool)) {
        checkpoint(true);
        match self {
            Self::Classify { seen, .. } => super::retire_hash_set(seen, &mut || checkpoint(false)),
            Self::StageDestination { prefixes, memo, .. } => {
                if let Some(prefixes) = prefixes {
                    super::retire_vec(prefixes, &mut || checkpoint(false));
                }
                memo.retire_with(&mut || checkpoint(false));
            }
            Self::BuildInventory {
                rs_asns, inventory, ..
            } => {
                if let Some(rs_asns) = rs_asns {
                    super::retire_vec(rs_asns, &mut || checkpoint(false));
                }
                inventory.retire_with(checkpoint);
            }
            Self::BuildRuleVariants {
                inventory,
                probe_cache,
                builder,
                ..
            } => {
                builder.retire_with(&mut || checkpoint(false));
                probe_cache.retire_with(&mut || checkpoint(false));
                inventory.retire_with(checkpoint);
            }
            Self::ProbeAndPrepare {
                inventory,
                probe_cache,
                prepared,
                ..
            } => {
                super::retire_vec(prepared, &mut || checkpoint(false));
                probe_cache.retire_with(&mut || checkpoint(false));
                inventory.retire_with(checkpoint);
            }
            Self::Validate {
                inventory,
                prepared,
                ..
            } => {
                super::retire_vec(prepared, &mut || checkpoint(false));
                inventory.retire_with(checkpoint);
            }
            Self::CommitMembers {
                inventory,
                prepared,
                ..
            } => {
                for member in prepared {
                    drop(member);
                    checkpoint(false);
                }
                inventory.retire_with(checkpoint);
            }
        }
        checkpoint(true);
    }

    /// Release the rule tables an uncommitted ruled transition built: each
    /// RS ASN's variant rows and each rs-control member's private rows,
    /// finished or still being rewritten, a route per checkpoint.
    fn retire_rule_rows(&mut self, checkpoint: &mut impl FnMut()) {
        let (inventory, prepared, active_probe) = match self {
            Self::ProbeAndPrepare {
                inventory,
                prepared,
                active_probe,
                probe_cache,
                ..
            } => {
                // The cache shares the proven variants' rows: release its
                // references first so the variants own the last ones.
                if inventory.compare_actions || !inventory.variants.variants.is_empty() {
                    probe_cache.retire_with(checkpoint);
                }
                (inventory, &mut prepared[..], active_probe.as_deref_mut())
            }
            Self::Validate {
                inventory,
                prepared,
                ..
            } => (inventory, &mut prepared[..], None),
            Self::CommitMembers {
                inventory,
                prepared,
                ..
            } => (inventory, prepared.as_mut_slice(), None),
            Self::BuildRuleVariants { builder, .. } => {
                builder.retire_with(checkpoint);
                return;
            }
            Self::Classify { .. } | Self::StageDestination { .. } | Self::BuildInventory { .. } => {
                return;
            }
        };
        let probe_rules = active_probe.and_then(|probe| probe.rules.as_deref_mut());
        let member_rules = prepared
            .iter_mut()
            .filter_map(|member| member.rules.as_deref_mut());
        for rules in probe_rules.into_iter().chain(member_rules) {
            rules.retire_with(checkpoint);
        }
        inventory.variants.retire_with(checkpoint);
    }
}

/// The phase after a sealed clean inventory: rule variants when a row
/// carries an RFC 7947 control rule and the cohort has rs-control members,
/// else straight to probing.
fn clean_inventory_ready(
    source: usize,
    destination: usize,
    inventory: Box<super::update_groups::CleanPolicyTransitionInventory>,
    probe_cache: SharedUnicastProbeCache,
    rs_asns: &[u32],
    members: usize,
    checkpoint: &mut impl FnMut(),
) -> CleanPolicyTransitionPhase {
    if inventory.classes.is_empty() || rs_asns.is_empty() {
        return CleanPolicyTransitionPhase::ProbeAndPrepare {
            source,
            destination,
            inventory,
            cursor: 0,
            probe_cache,
            prepared: Vec::with_capacity(members),
            active_probe: None,
            full_probe_count: 0,
        };
    }
    checkpoint();
    let builder = Box::new(super::update_groups::RuleVariantsBuilder::new(
        &inventory.classes,
        rs_asns,
    ));
    CleanPolicyTransitionPhase::BuildRuleVariants {
        source,
        destination,
        inventory,
        probe_cache,
        builder,
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum CleanDelivery {
    #[default]
    All,
    Masked,
    Silent,
}

/// Record the first needed row rather than a set of source peers. As soon
/// as a second source contributes, split horizon cannot hide the whole delta.
#[derive(Clone, Copy, Default)]
enum NecessaryRows {
    #[default]
    None,
    OneSource(usize),
    SeveralSources,
}

#[derive(Clone, Copy, Default)]
struct ActionProof {
    needed: NecessaryRows,
    has_silent: bool,
    differs: bool,
}

impl ActionProof {
    /// Compare only within a probe stride. The sealed source and destination
    /// do not move at seams; later UPDATEs are delivered separately.
    fn compare(
        &mut self,
        inventory: &mut super::update_groups::CleanPolicyTransitionInventory,
        old: &GroupRibOut,
        snapshot: &dyn crate::update::ExactExportSnapshot,
        range: std::ops::Range<usize>,
        mut checkpoint: impl FnMut(),
    ) {
        let frozen = inventory.action_exclusion.is_some();
        let mask = Arc::get_mut(&mut inventory.rules).expect("unpublished rule column");
        for i in range {
            checkpoint();
            let row = &inventory.announce[i];
            let silent = old
                .table
                .get(&row.prefix, row.path_id)
                .is_some_and(|prior| {
                    if !routes_equal_for_target(prior, row, old.is_ebgp) {
                        return false;
                    }
                    #[cfg(test)]
                    super::slice_timing::record_work("clean_action_comparisons", 1);
                    snapshot.unicast_next_hop_actions_equal(
                        row,
                        old.nh_override((row.prefix, row.path_id)).as_ref(),
                        inventory.next_hop_override[i].as_ref(),
                    )
                });
            if frozen {
                self.differs |= mask[i] != u32::from(silent);
            } else {
                mask[i] = u32::from(silent);
            }
            if silent {
                self.has_silent = true;
            } else {
                self.needed = match self.needed {
                    NecessaryRows::None => NecessaryRows::OneSource(i),
                    NecessaryRows::OneSource(first)
                        if inventory.announce[first].peer == row.peer =>
                    {
                        self.needed
                    }
                    _ => NecessaryRows::SeveralSources,
                };
            }
        }
    }

    fn mixed(self) -> bool {
        self.has_silent && !matches!(self.needed, NecessaryRows::None)
    }

    fn delivery(self, peer: PeerId, rows: &[crate::route::Route]) -> CleanDelivery {
        match self.needed {
            NecessaryRows::None => CleanDelivery::Silent,
            NecessaryRows::OneSource(i) if rows[i].peer == peer => CleanDelivery::Silent,
            _ if self.has_silent => CleanDelivery::Masked,
            _ => CleanDelivery::All,
        }
    }
}

struct CleanPolicyTransitionProbe {
    peer: PeerId,
    session_id: u64,
    export_policy: Option<PolicyChain>,
    snapshot: Arc<dyn crate::update::ExactExportSnapshot>,
    sender: tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
    permit: Option<tokio::sync::mpsc::OwnedPermit<OutboundRouteUpdate>>,
    rules: Option<Box<PreparedRuleEnvelopes>>,
    withdrawal: Option<PreparedWithdrawal>,
    /// An rs-control member's rules still being planned, a route slice per
    /// stride, with its ASN; its envelopes are reserved once planned.
    plan: Option<Box<(super::update_groups::MemberPlan, u32)>>,
    target: CleanProbeTarget,
    cursor: usize,
    encoded_maximum: usize,
    actions: ActionProof,
}

type CleanProbePayload = (
    Arc<Vec<crate::route::Route>>,
    Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
);

impl CleanPolicyTransitionProbe {
    fn payload(
        &self,
        inventory: &super::update_groups::CleanPolicyTransitionInventory,
    ) -> CleanProbePayload {
        match (self.target, self.rules.as_deref()) {
            (CleanProbeTarget::Variant, Some(rules)) => {
                let variant = &inventory.variants.variants[rules.member.variant];
                (
                    Arc::clone(&variant.announce),
                    Arc::clone(&variant.next_hop_override),
                )
            }
            (CleanProbeTarget::Private, Some(rules)) => (
                Arc::clone(&rules.private_announce),
                Arc::clone(&rules.private_next_hop_override),
            ),
            _ => (
                Arc::clone(&inventory.announce),
                Arc::clone(&inventory.next_hop_override),
            ),
        }
    }

    /// Move to the member's next payload; `false` once every one is proven.
    fn advance(&mut self) -> bool {
        self.cursor = 0;
        self.encoded_maximum = 0;
        self.target = match (self.target, self.rules.is_some()) {
            (CleanProbeTarget::Raw, true) => CleanProbeTarget::Variant,
            (CleanProbeTarget::Variant, true) => CleanProbeTarget::Private,
            _ => return false,
        };
        true
    }

    fn into_prepared(
        mut self,
        inventory: &super::update_groups::CleanPolicyTransitionInventory,
    ) -> Result<PreparedCleanPolicyTransitionPeer, PacedFallbackCause> {
        let delivery = if inventory.compare_actions {
            self.actions.delivery(self.peer, &inventory.announce)
        } else {
            CleanDelivery::All
        };
        if inventory.compare_actions && delivery != CleanDelivery::Silent {
            self.permit = Some(
                self.sender
                    .clone()
                    .try_reserve_owned()
                    .map_err(|_| PacedFallbackCause::WriterUnavailable)?,
            );
        }
        Ok(PreparedCleanPolicyTransitionPeer {
            delivery,
            peer: self.peer,
            session_id: self.session_id,
            export_policy: self.export_policy,
            snapshot: Some(self.snapshot),
            sender: self.sender,
            permit: self.permit,
            rules: self.rules,
            withdrawal: self.withdrawal,
        })
    }
}

pub(super) enum CleanPolicyTransitionAdvance {
    Continue(PendingCleanPolicyTransition),
    Committed(PendingCleanPolicyTransition),
    Fallback(PendingCleanPolicyTransition, PacedFallbackCause),
}

#[derive(Clone, Copy)]
pub(super) enum CleanPolicyTransitionPollKind {
    Bounded,
    PrefixSnapshot,
    Finalize,
    Commit,
}

impl CleanPolicyTransitionPollKind {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Bounded => "bounded",
            Self::PrefixSnapshot => "prefix_snapshot",
            Self::Finalize => "finalize",
            Self::Commit => "commit",
        }
    }
}

impl PendingCleanPolicyTransition {
    pub(super) fn new(
        replacements: Vec<PeerExportPolicyReplacement>,
        reply: Option<
            tokio::sync::oneshot::Sender<Result<crate::update::ExportPolicyCohortOutcome, String>>,
        >,
    ) -> Self {
        Self {
            preparation: None,
            source_batch: None,
            original_member_count: replacements.len(),
            deferred: Vec::new(),
            deferred_matches_prepared: true,
            unlimited_exemplar: None,
            replacements,
            reply,
            started_at: tokio::time::Instant::now(),
            slow_warning_emitted: false,
            phase: Some(CleanPolicyTransitionPhase::Classify {
                cursor: 0,
                seen: HashSet::new(),
                transition: None,
            }),
            created_destination: None,
            owed: Box::default(),
            restore: None,
        }
    }

    /// Restore mode at the commit: each committed member is `Restored`, and
    /// matched when its witness still names the live writer; a member
    /// handed back keeps `Deferred` and an unregistered one `NotFound`.
    pub(super) fn take_restore_commit(
        &mut self,
        manager: &RibManager,
    ) -> Option<CleanRestoreReply> {
        let CleanRestore {
            mut receipts,
            reply,
        } = *self.restore.take()?;
        let index: HashMap<PeerId, usize> = receipts
            .iter()
            .enumerate()
            .map(|(index, receipt)| (receipt.peer(), index))
            .collect();
        for replacement in &self.replacements {
            manager.replacement_checkpoint(false);
            let peer = replacement.peer;
            if let Some(&position) = index.get(&peer) {
                receipts[position] = PeerExportPolicyRestoreReceipt::Restored {
                    peer,
                    original_matched: replacement
                        .original_registration
                        .as_ref()
                        .is_some_and(|owner| manager.matches_export_registration(peer, owner)),
                };
            }
        }
        Some((
            reply,
            Ok(crate::update::ExportPolicyRestoreOutcome::Committed(
                receipts,
            )),
        ))
    }

    /// Restore mode at a handoff: the receipts are dropped, and the reply
    /// carries the cleanup's result.
    pub(super) fn take_restore_handoff(
        &mut self,
        cleanup: &Result<(), String>,
    ) -> Option<CleanRestoreReply> {
        let CleanRestore { reply, .. } = *self.restore.take()?;
        Some((
            reply,
            cleanup
                .clone()
                .map(|()| crate::update::ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore),
        ))
    }

    /// The pair once the inventory is sealed: the only phases with a seam
    /// that may admit UPDATEs.
    pub(super) fn sealed_pair(&self) -> Option<(usize, usize)> {
        match self.phase.as_ref()? {
            CleanPolicyTransitionPhase::BuildRuleVariants {
                source,
                destination,
                ..
            }
            | CleanPolicyTransitionPhase::ProbeAndPrepare {
                source,
                destination,
                ..
            }
            | CleanPolicyTransitionPhase::Validate {
                source,
                destination,
                ..
            }
            | CleanPolicyTransitionPhase::CommitMembers {
                source,
                destination,
                ..
            } => Some((*source, *destination)),
            CleanPolicyTransitionPhase::Classify { .. }
            | CleanPolicyTransitionPhase::StageDestination { .. }
            | CleanPolicyTransitionPhase::BuildInventory { .. } => None,
        }
    }

    /// At a sealed seam, owe the pair a settled window's keys and return the
    /// pair, whose members the window's pass must skip.
    fn owe_pair_keys(
        &mut self,
        changed: &HashSet<Prefix>,
        affected: &HashSet<Prefix>,
    ) -> Option<(usize, usize)> {
        let pair = self.sealed_pair()?;
        self.owed.changed.extend(changed);
        self.owed.affected.extend(affected);
        debug_assert!(self.owed.affected.len() <= super::ROUTES_RECEIVED_CHUNK_SIZE);
        Some(pair)
    }

    /// Prefixes the pair still owes, and whether intake has closed.
    #[cfg(test)]
    pub(in crate::manager) fn owed_pair_keys(&self) -> (usize, bool) {
        (self.owed.affected.len(), self.owed.closed())
    }

    pub(super) fn elapsed(&self) -> std::time::Duration {
        self.started_at.elapsed()
    }

    pub(super) fn member_count(&self) -> usize {
        self.original_member_count
    }

    pub(super) fn yielded(&self) -> Option<(PeerId, PeerId)> {
        self.owed.yielded
    }

    /// Read the same head the sealed seam refused. A closed log, a guarded
    /// seam, compensating Restore, deferred members and a second event keep
    /// the fence. Applying a history revision is a new forward change.
    /// Finish a solitary tail here: there is no further stride to save.
    fn yield_at_barrier(&mut self, manager: &RibManager, cursor: usize) -> bool {
        if self.owed.stop != Some("barrier")
            || cursor == 0
            || !matches!(self.preparation, Some(CohortPreparation::Initial(_)))
            || !self.deferred.is_empty()
        {
            return false;
        }
        let [first, second, ..] = &self.replacements[cursor..] else {
            return false;
        };
        let exemplar = match manager.parked.head().map(RibUpdate::unmetered) {
            Some(RibUpdate::PeerDown { peer, .. }) if *peer == first.peer => second.peer,
            Some(
                RibUpdate::PeerDown { .. }
                | RibUpdate::RouteRefreshRequest { .. }
                | RibUpdate::EndOfRib { .. },
            ) => first.peer,
            _ => return false,
        };
        self.owed.yielded = Some((first.peer, exemplar));
        self.original_member_count = cursor;
        for replacement in self.replacements.drain(cursor..) {
            drop(replacement);
            manager.replacement_checkpoint(false);
        }
        true
    }

    /// The parked phase's name, for per-phase work bounds in tests.
    #[cfg(test)]
    pub(in crate::manager) fn phase_name(&self) -> &'static str {
        match self.phase.as_ref() {
            Some(CleanPolicyTransitionPhase::Classify { .. }) => "classify",
            Some(CleanPolicyTransitionPhase::StageDestination { .. }) => "stage",
            Some(CleanPolicyTransitionPhase::BuildInventory { .. }) => "inventory",
            Some(CleanPolicyTransitionPhase::BuildRuleVariants { .. }) => "variants",
            Some(CleanPolicyTransitionPhase::ProbeAndPrepare { .. }) => "probe",
            Some(CleanPolicyTransitionPhase::Validate { .. }) => "validate",
            Some(CleanPolicyTransitionPhase::CommitMembers { .. }) => "commit",
            None => "none",
        }
    }

    pub(super) fn retire_inputs(&mut self, manager: &RibManager) {
        super::retire_vec(&mut self.replacements, &mut || {
            manager.replacement_checkpoint(false);
        });
        super::retire_vec(&mut self.deferred, &mut || {
            manager.replacement_checkpoint(false);
        });
        manager.replacement_checkpoint(true);
    }

    /// IDs held while classification or a later transition phase is parked.
    /// Classification may precede creation of the destination group table.
    pub(super) fn registry_group_ids(&self) -> impl Iterator<Item = usize> {
        let pair = match self.phase.as_ref() {
            Some(CleanPolicyTransitionPhase::Classify { transition, .. }) => *transition,
            Some(
                CleanPolicyTransitionPhase::StageDestination {
                    source,
                    destination,
                    ..
                }
                | CleanPolicyTransitionPhase::BuildInventory {
                    source,
                    destination,
                    ..
                }
                | CleanPolicyTransitionPhase::BuildRuleVariants {
                    source,
                    destination,
                    ..
                }
                | CleanPolicyTransitionPhase::ProbeAndPrepare {
                    source,
                    destination,
                    ..
                }
                | CleanPolicyTransitionPhase::Validate {
                    source,
                    destination,
                    ..
                }
                | CleanPolicyTransitionPhase::CommitMembers {
                    source,
                    destination,
                    ..
                },
            ) => Some((*source, *destination)),
            None => None,
        };
        pair.into_iter()
            .flat_map(|(source, destination)| [source, destination])
            .chain(self.created_destination)
    }

    pub(super) fn take_slow_warning(
        &mut self,
        threshold: std::time::Duration,
    ) -> Option<std::time::Duration> {
        let elapsed = self.elapsed();
        if elapsed < threshold || self.slow_warning_emitted {
            return None;
        }
        self.slow_warning_emitted = true;
        Some(elapsed)
    }

    pub(super) fn take_reply(
        &mut self,
    ) -> Option<
        tokio::sync::oneshot::Sender<Result<crate::update::ExportPolicyCohortOutcome, String>>,
    > {
        self.reply.take()
    }

    pub(super) fn poll_kind(&self) -> CleanPolicyTransitionPollKind {
        match self.phase.as_ref() {
            Some(
                CleanPolicyTransitionPhase::StageDestination { prefixes: None, .. }
                | CleanPolicyTransitionPhase::BuildInventory { rs_asns: None, .. },
            ) => CleanPolicyTransitionPollKind::PrefixSnapshot,
            Some(CleanPolicyTransitionPhase::Validate { .. }) => {
                CleanPolicyTransitionPollKind::Finalize
            }
            Some(CleanPolicyTransitionPhase::CommitMembers { .. }) => {
                CleanPolicyTransitionPollKind::Commit
            }
            _ => CleanPolicyTransitionPollKind::Bounded,
        }
    }

    #[cfg(test)]
    pub(super) fn in_build_inventory(&self) -> bool {
        matches!(
            self.phase.as_ref(),
            Some(CleanPolicyTransitionPhase::BuildInventory { .. })
        )
    }

    #[cfg(test)]
    pub(super) fn probe_inventory(
        &self,
    ) -> Option<&super::update_groups::CleanPolicyTransitionInventory> {
        match self.phase.as_ref() {
            Some(CleanPolicyTransitionPhase::ProbeAndPrepare { inventory, .. }) => Some(inventory),
            _ => None,
        }
    }

    /// Members committed so far, while the commit phase is parked. Test-only
    /// observation of mid-flush progress.
    #[cfg(test)]
    pub(super) fn commit_cursor(&self) -> Option<usize> {
        match self.phase.as_ref() {
            Some(CleanPolicyTransitionPhase::CommitMembers { cursor, .. }) => Some(*cursor),
            _ => None,
        }
    }

    pub(super) fn classified_destination(&self) -> Option<usize> {
        match self.phase.as_ref()? {
            CleanPolicyTransitionPhase::Classify { .. } => None,
            CleanPolicyTransitionPhase::StageDestination { destination, .. }
            | CleanPolicyTransitionPhase::BuildInventory { destination, .. } => Some(*destination),
            _ => self.sealed_pair().map(|(_, destination)| destination),
        }
    }

    /// Release prepared send permits and remove any destination created for a
    /// transition that did not commit. This terminal work completes before
    /// fallback timing is recorded or the caller receives its handoff.
    pub(super) fn discard_uncommitted_transition(
        &mut self,
        manager: &mut RibManager,
    ) -> Result<(), String> {
        let pair = self.sealed_pair();
        manager.with_replacement_readiness_age(self.elapsed(), |manager| {
        let mut unsent = None;
        if let Some(mut phase) = self.phase.take() {
            phase.retire_rule_rows(&mut || {
                manager.replacement_checkpoint_at("rs_rule_retirement", false);
            });
            if let CleanPolicyTransitionPhase::ProbeAndPrepare { inventory, .. }
                | CleanPolicyTransitionPhase::Validate { inventory, .. } = &mut phase
            {
                unsent = inventory.take_unsent_actions();
            }
            phase.retire_with(&mut |force| manager.replacement_checkpoint_at("retirement", force));
            drop(phase);
        }
        manager.replacement_checkpoint_at("retirement", true);
        manager.discard_transition_inventory(&mut self.created_destination);
        let result = if let Some(destination) = self.created_destination.take()
            && !manager.discard_uncommitted_policy_transition_group(destination)
        {
            Err(format!(
                "uncommitted policy-transition destination {destination} unexpectedly gained members"
            ))
        } else {
            Ok(())
        };
        if let Some(rows) = unsent {
            manager.retire_action_payload(rows);
        }
        manager.reclaim_unused_update_group_policies();
        // Nothing moved: the old group, and a maintained destination's own
        // members, get the keys admitted at seams under their installed
        // policy before the caller hears of the fallback.
        if let Some(pair) = pair {
            manager.deliver_owed_pair_keys(&mut self.owed, pair);
        }
        self.retire_inputs(manager);
        result
        })
    }
}

/// The last decision for an exact key in the commit. A clean grouped
/// departure has already resolved whether this candidate exists for the peer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExactOverlayChange {
    Withdrawn,
    Accepted,
    Refused,
}

fn stage_exact_export_overlay_change(
    rejected: Option<&HashSet<crate::update::ExactExportKey>>,
    changes: &mut HashMap<crate::update::ExactExportKey, ExactOverlayChange>,
    key: crate::update::ExactExportKey,
    next: ExactOverlayChange,
) -> bool {
    let original = rejected.is_some_and(|rejected| rejected.contains(&key));
    let previous = changes
        .get(&key)
        .map_or(original, |change| *change == ExactOverlayChange::Refused);
    if original == (next == ExactOverlayChange::Refused) {
        changes.remove(&key);
    } else {
        changes.insert(key, next);
    }
    previous
}

impl ExactExportOverlayDecision {
    fn reconcile(
        &mut self,
        rejected: Option<&HashSet<crate::update::ExactExportKey>>,
        changes: &mut HashMap<crate::update::ExactExportKey, ExactOverlayChange>,
        key: &crate::update::ExactExportKey,
        result: &Result<crate::update::ExactExportResult, crate::update::ExactExportError>,
        source_excluded: bool,
        previously_advertised: bool,
    ) -> bool {
        match (source_excluded, result) {
            (true, _) | (false, Ok(_)) => {
                let change = if source_excluded {
                    ExactOverlayChange::Withdrawn
                } else {
                    ExactOverlayChange::Accepted
                };
                stage_exact_export_overlay_change(rejected, changes, key.clone(), change);
                true
            }
            (false, Err(error)) => {
                let newly_rejected = !stage_exact_export_overlay_change(
                    rejected,
                    changes,
                    key.clone(),
                    ExactOverlayChange::Refused,
                );
                if newly_rejected && previously_advertised {
                    self.owed_withdrawals.insert(key.clone());
                }
                if newly_rejected {
                    self.new_rejections.push((key.clone(), error.clone()));
                }
                false
            }
        }
    }
}

#[inline(never)]
fn reconcile_exact_export_overlay(
    rejected: Option<&HashSet<crate::update::ExactExportKey>>,
    changes: &mut HashMap<crate::update::ExactExportKey, ExactOverlayChange>,
    candidate_keys: &[crate::update::ExactExportKey],
    probe_results: &[Result<crate::update::ExactExportResult, crate::update::ExactExportError>],
    source_excluded: &[bool],
    previously_advertised: &FastSet<crate::update::ExactExportKey>,
    evpn_prior: impl Fn(&rustbgpd_wire::EvpnRouteKey) -> bool,
) -> ExactExportOverlayDecision {
    debug_assert_eq!(candidate_keys.len(), source_excluded.len());
    let mut decision = ExactExportOverlayDecision::default();
    for ((key, result), &excluded) in candidate_keys
        .iter()
        .zip(probe_results)
        .zip(source_excluded)
    {
        // The keep mask is independent of prior admission. Defer UC/VPN
        // overlay/withdrawal effects until their real capture/reserve outcome
        // is known; EVPN's final gate still sees its exact filtered subset.
        let keep = if matches!(
            key,
            crate::update::ExactExportKey::Unicast(..) | crate::update::ExactExportKey::Vpn(_)
        ) {
            excluded || result.is_ok()
        } else {
            decision.reconcile(
                rejected,
                changes,
                key,
                result,
                excluded,
                previously_advertised.contains(key)
                    || matches!(key, ExactExportKey::Evpn(key)
                        if evpn_prior(key)),
            )
        };
        decision.keep.push(keep);
    }
    decision
}

/// Stable-partition `announce`, with its index-aligned `next_hop_override`,
/// so the rows `exempt` selects come first; returns how many there are.
fn exempt_first(
    announce: &mut Arc<Vec<crate::route::Route>>,
    next_hop_override: &mut Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    exempt: impl Fn(&crate::route::Route) -> bool,
    checkpoint: &mut impl FnMut(),
) -> usize {
    #[cfg(debug_assertions)]
    {
        let mut keys = HashSet::with_capacity(announce.len());
        for route in announce.iter() {
            debug_assert!(
                keys.insert((route.prefix, route.path_id)),
                "an envelope announces {} path {} twice",
                route.prefix,
                route.path_id
            );
        }
    }
    // One scan, allocating nothing, decides whether any blackholing row
    // follows an ordinary one; usually none does.
    let (mut count, mut ordinary_seen, mut out_of_order) = (0, false, false);
    for route in announce.iter() {
        checkpoint();
        if exempt(route) {
            count += 1;
            out_of_order |= ordinary_seen;
        } else {
            ordinary_seen = true;
        }
    }
    if !out_of_order {
        return count;
    }
    let flags: Vec<bool> = announce
        .iter()
        .map(|route| {
            checkpoint();
            exempt(route)
        })
        .collect();
    let aligned = next_hop_override.len() == announce.len();
    if !aligned && !next_hop_override.is_empty() {
        // Overrides are index-aligned with the routes or absent; never
        // reorder routes away from their overrides.
        return 0;
    }
    // In place: lift the blackholing rows out, in order, and splice them
    // back at the front, so the extra memory is theirs alone.
    move_to_front(Arc::make_mut(announce), &flags, checkpoint);
    if aligned {
        move_to_front(Arc::make_mut(next_hop_override), &flags, checkpoint);
    }
    count
}

/// Move the items `flags` marks to the front, keeping both groups' order.
fn move_to_front<T>(items: &mut Vec<T>, flags: &[bool], checkpoint: &mut impl FnMut()) {
    let mut at = 0;
    let lead: Vec<T> = items
        .extract_if(.., |_| {
            checkpoint();
            let flag = flags[at];
            at += 1;
            flag
        })
        .collect();
    items.splice(0..0, lead);
}

#[inline(never)]
fn enqueue_outbound_update(
    permit: tokio::sync::mpsc::Permit<'_, OutboundRouteUpdate>,
    update: OutboundRouteUpdate,
) {
    permit.send(update);
}

#[cfg(test)]
mod exempt_first_tests {
    use super::*;

    /// The selected rows move to the front in their own order, the rest
    /// keep theirs, and each next-hop override moves with its route.
    #[test]
    fn exempt_rows_lead_with_their_next_hop_overrides() {
        let prefix = |n| {
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, n),
                32,
            ))
        };
        let mut announce = Arc::new(
            (1..=5)
                .map(|n| crate::test_support::make_route_with_path_id(prefix(n), u32::from(n)))
                .collect::<Vec<_>>(),
        );
        let action = |n: u8| {
            Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(
                Ipv4Addr::new(192, 0, 2, n),
            )))
        };
        let mut overrides = Arc::new((1..=5).map(action).collect::<Vec<_>>());
        let buffer = announce.as_ptr();
        let count = exempt_first(
            &mut announce,
            &mut overrides,
            |route| route.path_id % 2 == 0,
            &mut || {},
        );
        assert_eq!(count, 2);
        assert_eq!(announce.as_ptr(), buffer, "reordered in place");
        let order: Vec<u32> = announce.iter().map(|route| route.path_id).collect();
        assert_eq!(order, [2, 4, 1, 3, 5]);
        let moved: Vec<_> = order
            .iter()
            .map(|&path_id| action(u8::try_from(path_id).unwrap()))
            .collect();
        assert_eq!(*overrides, moved);
    }

    /// Overrides that do not line up with the routes leave both untouched.
    #[test]
    fn misaligned_overrides_keep_the_envelope_order() {
        let prefix = |n| {
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, n),
                32,
            ))
        };
        let mut announce = Arc::new(
            (1..=3)
                .map(|n| crate::test_support::make_route_with_path_id(prefix(n), u32::from(n)))
                .collect::<Vec<_>>(),
        );
        let mut overrides = Arc::new(vec![None]);
        let count = exempt_first(
            &mut announce,
            &mut overrides,
            |route| route.path_id == 3,
            &mut || {},
        );
        assert_eq!(count, 0);
        let order: Vec<u32> = announce.iter().map(|route| route.path_id).collect();
        assert_eq!(order, [1, 2, 3]);
        assert_eq!(overrides.len(), 1);
    }
}

#[cfg(test)]
mod shared_unicast_probe_cache_tests {
    use std::any::Any;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::update::{
        ExactExportCandidate, ExactExportError, ExactExportResult, ExactExportSnapshot,
    };

    #[test]
    fn prestaged_length_counts_track_ties_empty_and_extended_lengths() {
        let mut counts = EncodedLengthCounts::default();
        assert_eq!(counts.maximum(), 0);
        let standard = usize::from(rustbgpd_wire::MAX_MESSAGE_LEN);
        let extended = usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN);
        let custom = usize::MAX;
        for length in [0, 64, 192, 255, 256, standard, extended, extended, custom] {
            counts.insert(length);
        }
        assert_eq!(counts.maximum(), custom);
        let mut budget = 1;
        assert!(!counts.retire_page(&mut budget));
        assert_eq!(budget, 0);
        assert_eq!(counts.maximum(), extended);
        counts.remove(extended);
        assert_eq!(counts.maximum(), extended);
        counts.remove(extended);
        for (removed, next) in [
            (standard, 256),
            (256, 255),
            (255, 192),
            (192, 64),
            (64, 0),
            (0, 0),
        ] {
            counts.remove(removed);
            assert_eq!(counts.maximum(), next);
        }
    }

    #[test]
    fn prestaged_length_retirement_charges_each_occupied_bucket_once() {
        let mut counts = EncodedLengthCounts::default();
        for length in [64, 64, 192, 255, 256, 257, 4_096, 65_535, usize::MAX] {
            counts.insert(length);
        }
        let mut budget = 3;
        assert!(!counts.retire_page(&mut budget));
        assert_eq!(budget, 0);
        assert_eq!(counts.maximum(), 257);
        let mut budget = 3;
        assert!(counts.retire_page(&mut budget));
        assert_eq!(budget, 1);
        assert_eq!(counts.maximum(), 0);
        assert!(counts.retire_page(&mut budget));
        assert_eq!(budget, 1);
    }

    struct RefusingSnapshot {
        profile: u64,
        rechecks: Arc<AtomicUsize>,
    }

    impl ExactExportSnapshot for RefusingSnapshot {
        fn owner_id(&self) -> u64 {
            self.profile
        }

        fn generation(&self) -> u64 {
            1
        }

        fn probe_announcement(
            &self,
            _candidate: ExactExportCandidate<'_>,
        ) -> Result<ExactExportResult, ExactExportError> {
            Ok(ExactExportResult {
                encoded_len: 64,
                max_len: 4_096,
                generation: 1,
            })
        }

        fn reuse_successful_probes(
            &self,
            source: &dyn ExactExportSnapshot,
            encoded_lengths: &[usize],
        ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
            self.rechecks.fetch_add(1, Ordering::Relaxed);
            let source = source.as_any().downcast_ref::<Self>()?;
            (self.profile == source.profile).then(|| {
                encoded_lengths
                    .iter()
                    .map(|&encoded_len| {
                        Ok(ExactExportResult {
                            encoded_len,
                            max_len: 4_096,
                            generation: 1,
                        })
                    })
                    .collect()
            })
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    fn store_refusing(
        cache: &mut SharedUnicastProbeCache,
        group_id: usize,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        profile: u64,
    ) -> bool {
        cache.store(
            group_id,
            Arc::clone(announce),
            Arc::clone(next_hop_override),
            Arc::new(RefusingSnapshot {
                profile,
                rechecks: Arc::new(AtomicUsize::new(0)),
            }),
            super::ProbeRows::Lengths(vec![64; announce.len()]),
            64,
            &mut || {},
        )
    }

    fn store_maximum_only(
        cache: &mut SharedUnicastProbeCache,
        group_id: usize,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        profile: u64,
    ) -> bool {
        cache.store(
            group_id,
            Arc::clone(announce),
            Arc::clone(next_hop_override),
            Arc::new(RefusingSnapshot {
                profile,
                rechecks: Arc::new(AtomicUsize::new(0)),
            }),
            super::ProbeRows::Maximum,
            64,
            &mut || {},
        )
    }

    #[test]
    fn shared_payload_cohort_storage_and_rechecks_are_strictly_bounded() {
        let announce: Arc<Vec<crate::route::Route>> = Vec::new().into();
        let next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = Vec::new().into();
        let mut cache = SharedUnicastProbeCache::default();

        let raw_key = SharedUnicastProbeCache::payload_key(&announce, &next_hop_override);
        for profile in 0..(MAX_SHARED_UNICAST_PROBE_COHORTS + 5) {
            let stored = store_refusing(
                &mut cache,
                7,
                &announce,
                &next_hop_override,
                u64::try_from(profile).unwrap(),
            );
            assert_eq!(stored, profile < MAX_SHARED_UNICAST_PROBE_COHORTS);
        }
        assert_eq!(
            cache.groups[&7].variants[&raw_key].entries.len(),
            MAX_SHARED_UNICAST_PROBE_COHORTS
        );
        // A second payload variant in the same group gets its own per-variant
        // cohort budget without colliding with the raw payload's 8 slots.
        let different_next_hop: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> =
            vec![None].into();
        let variant_key = SharedUnicastProbeCache::payload_key(&announce, &different_next_hop);
        assert!(store_refusing(
            &mut cache,
            7,
            &announce,
            &different_next_hop,
            99
        ));
        assert_eq!(cache.groups[&7].variants[&variant_key].entries.len(), 1);

        for group_id in 100..164 {
            assert!(store_refusing(
                &mut cache,
                group_id,
                &announce,
                &next_hop_override,
                u64::try_from(group_id).unwrap(),
            ));
        }
        assert_eq!(cache.groups.len(), 65);
        assert!(cache.groups.iter().all(|(group_id, group)| {
            *group_id == 7
                || (group.variants.len() == 1
                    && group
                        .variants
                        .values()
                        .all(|variant| variant.entries.len() == 1))
        }));

        let rechecks = Arc::new(AtomicUsize::new(0));
        let target = RefusingSnapshot {
            profile: u64::MAX,
            rechecks: Arc::clone(&rechecks),
        };
        assert!(
            cache
                .reuse_grouped_exact_export_ceiling(
                    7,
                    &announce,
                    &next_hop_override,
                    &target,
                    &mut || {}
                )
                .is_none()
        );
        assert_eq!(
            rechecks.load(Ordering::Relaxed),
            MAX_SHARED_UNICAST_PROBE_COHORTS,
            "an incompatible target must inspect no more than the retained cohort cap"
        );
        assert!(
            cache
                .reuse_grouped_exact_export_ceiling(
                    7,
                    &announce,
                    &different_next_hop,
                    &target,
                    &mut || {}
                )
                .is_none()
        );
        assert_eq!(
            rechecks.load(Ordering::Relaxed),
            MAX_SHARED_UNICAST_PROBE_COHORTS + 1,
            "a variant lookup must inspect only that variant's entries"
        );
        assert!(
            cache
                .reuse_grouped_exact_export_ceiling(
                    100,
                    &announce,
                    &next_hop_override,
                    &target,
                    &mut || {}
                )
                .is_none()
        );
        assert_eq!(
            rechecks.load(Ordering::Relaxed),
            MAX_SHARED_UNICAST_PROBE_COHORTS + 2,
            "a lookup must inspect only the requested group-id bucket"
        );
    }

    #[test]
    fn shared_payload_variants_per_group_are_strictly_bounded() {
        let announce: Arc<Vec<crate::route::Route>> = Vec::new().into();
        let mut cache = SharedUnicastProbeCache::default();
        let mut retained = Vec::new();
        let total_cap = 2 * MAX_SHARED_UNICAST_PROBE_COHORTS;
        for variant in 0..(total_cap + 3) {
            let nh: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> =
                vec![None; variant + 1].into();
            let stored = store_refusing(
                &mut cache,
                7,
                &announce,
                &nh,
                u64::try_from(variant).unwrap(),
            );
            assert_eq!(
                stored,
                variant < total_cap,
                "total cached entries per group must cap at 2 * MAX_SHARED_UNICAST_PROBE_COHORTS"
            );
            retained.push(nh);
        }
        assert_eq!(cache.groups[&7].total_length_entries, total_cap);
        assert_eq!(
            cache.groups[&7].variants.len(),
            total_cap,
            "the total-entries cap applies across all variants in one group bucket"
        );
        // Filling two variants to 8 profiles each reaches the 16-entry group cap
        // and rejects a third variant without leaking an empty variant entry.
        let mut two_variant_cache = SharedUnicastProbeCache::default();
        let v0: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
        let v1: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None; 2].into();
        let v2: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None; 3].into();
        for profile in 0..MAX_SHARED_UNICAST_PROBE_COHORTS {
            let p = u64::try_from(profile).unwrap();
            assert!(store_refusing(&mut two_variant_cache, 9, &announce, &v0, p));
            assert!(store_refusing(&mut two_variant_cache, 9, &announce, &v1, p));
        }
        assert_eq!(two_variant_cache.groups[&9].total_length_entries, total_cap);
        assert!(!store_refusing(
            &mut two_variant_cache,
            9,
            &announce,
            &v2,
            0
        ));
        assert_eq!(two_variant_cache.groups[&9].variants.len(), 2);
        drop(retained);
    }

    #[test]
    fn maximum_only_probe_entries_use_independent_higher_cap() {
        let announce: Arc<Vec<crate::route::Route>> = Vec::new().into();
        let v0: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
        let v1: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None; 2].into();
        let v2: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None; 3].into();
        let mut cache = SharedUnicastProbeCache::default();

        // Fill the full length-bearing budget (8 per variant, 16 per group) first.
        for profile in 0..MAX_SHARED_UNICAST_PROBE_COHORTS {
            let p = u64::try_from(profile).unwrap();
            assert!(store_refusing(&mut cache, 7, &announce, &v0, p));
            assert!(store_refusing(&mut cache, 7, &announce, &v1, p));
        }
        assert!(!store_refusing(&mut cache, 7, &announce, &v0, 999));
        assert!(!store_refusing(&mut cache, 7, &announce, &v2, 999));
        assert_eq!(cache.groups[&7].variants.len(), 2);

        // Length-less (maximum-only) entries still get their full independent
        // 128-per-variant / 256-per-group budget in the same group and variants.
        for profile in 0..(MAX_CLEAN_UNICAST_PROBE_COHORTS + 3) {
            let p = 10_000 + u64::try_from(profile).unwrap();
            assert_eq!(
                store_maximum_only(&mut cache, 7, &announce, &v0, p),
                profile < MAX_CLEAN_UNICAST_PROBE_COHORTS
            );
            assert_eq!(
                store_maximum_only(&mut cache, 7, &announce, &v1, p),
                profile < MAX_CLEAN_UNICAST_PROBE_COHORTS
            );
        }
        assert!(!store_maximum_only(&mut cache, 7, &announce, &v2, 20_000));
        assert_eq!(
            cache.groups[&7].variants.len(),
            2,
            "refused maximum-only store must not leak an empty variant entry"
        );
        assert_eq!(
            cache.groups[&7].total_length_entries,
            2 * MAX_SHARED_UNICAST_PROBE_COHORTS
        );
        assert_eq!(
            cache.groups[&7].total_maximum_entries,
            2 * MAX_CLEAN_UNICAST_PROBE_COHORTS
        );

        // Reverse order: filling maximum-only entries first must not consume
        // any of the length-bearing 8/16 room.
        let mut reverse = SharedUnicastProbeCache::default();
        for profile in 0..MAX_CLEAN_UNICAST_PROBE_COHORTS {
            let p = u64::try_from(profile).unwrap();
            assert!(store_maximum_only(&mut reverse, 3, &announce, &v0, p));
            assert!(store_maximum_only(&mut reverse, 3, &announce, &v1, p));
        }
        assert!(!store_maximum_only(&mut reverse, 3, &announce, &v0, 999));
        for profile in 0..MAX_SHARED_UNICAST_PROBE_COHORTS {
            let p = 10_000 + u64::try_from(profile).unwrap();
            assert!(store_refusing(&mut reverse, 3, &announce, &v0, p));
            assert!(store_refusing(&mut reverse, 3, &announce, &v1, p));
        }
        assert!(!store_refusing(&mut reverse, 3, &announce, &v0, 20_000));

        // Ceiling lookup must skip maximum-only entries so ordinary checks stay
        // bounded by MAX_SHARED_UNICAST_PROBE_COHORTS even when clean entries
        // share the variant bucket.
        let rechecks = Arc::new(AtomicUsize::new(0));
        let target = RefusingSnapshot {
            profile: u64::MAX,
            rechecks: Arc::clone(&rechecks),
        };
        assert!(
            cache
                .reuse_grouped_exact_export_ceiling(7, &announce, &v0, &target, &mut || {})
                .is_none()
        );
        assert_eq!(
            rechecks.load(Ordering::Relaxed),
            MAX_SHARED_UNICAST_PROBE_COHORTS
        );

        // Maximum lookup reuses matching maximum-only entries (and length-bearing
        // entries alike) and hits the 128th stored maximum-only profile.
        let hit_rechecks = Arc::new(AtomicUsize::new(0));
        let last_clean = RefusingSnapshot {
            profile: 10_000 + u64::try_from(MAX_CLEAN_UNICAST_PROBE_COHORTS - 1).unwrap(),
            rechecks: Arc::clone(&hit_rechecks),
        };
        assert_eq!(
            cache
                .reuse_grouped_exact_export_maximum(7, &announce, &v0, &last_clean)
                .expect("128th stored maximum-only profile must hit")
                .expect("reused maximum result succeeds")
                .encoded_len,
            64
        );
        assert_eq!(
            hit_rechecks.load(Ordering::Relaxed),
            MAX_SHARED_UNICAST_PROBE_COHORTS + MAX_CLEAN_UNICAST_PROBE_COHORTS
        );
        // A profile that missed the 128-entry cap does not hit.
        assert!(
            cache
                .reuse_grouped_exact_export_maximum(7, &announce, &v0, &target)
                .is_none()
        );
    }

    #[test]
    fn maximum_only_per_variant_cap_applies_below_group_cap() {
        let announce: Arc<Vec<crate::route::Route>> = Vec::new().into();
        let v0: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None].into();
        let v1: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = vec![None; 2].into();
        let mut cache = SharedUnicastProbeCache::default();

        // Fill only v0 to 128 entries (group total = 128 < 256): the 129th
        // profile on v0 must still be refused by the per-variant limit, while
        // v1 in the same group still accepts its own entries.
        for profile in 0..(MAX_CLEAN_UNICAST_PROBE_COHORTS + 2) {
            let p = u64::try_from(profile).unwrap();
            assert_eq!(
                store_maximum_only(&mut cache, 5, &announce, &v0, p),
                profile < MAX_CLEAN_UNICAST_PROBE_COHORTS
            );
        }
        assert_eq!(
            cache.groups[&5].total_maximum_entries,
            MAX_CLEAN_UNICAST_PROBE_COHORTS
        );
        assert!(store_maximum_only(&mut cache, 5, &announce, &v1, 0));
        assert_eq!(
            cache.groups[&5].total_maximum_entries,
            MAX_CLEAN_UNICAST_PROBE_COHORTS + 1
        );
    }

    #[test]
    fn clean_probe_store_counts_maximum_visits_with_and_without_lengths() {
        let visits = || {
            super::super::slice_timing::group_work()
                .get("prestaged_max_length_visits")
                .copied()
                .unwrap_or(0)
        };
        let announce: Arc<Vec<crate::route::Route>> = Vec::new().into();
        let next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>> = Vec::new().into();
        let snapshot: Arc<dyn crate::update::ExactExportSnapshot> = Arc::new(RefusingSnapshot {
            profile: 1,
            rechecks: Arc::new(AtomicUsize::new(0)),
        });

        let mut cache = SharedUnicastProbeCache::default();
        assert!(cache.prestaged_origin.is_none());

        let key = SharedUnicastProbeCache::payload_key(&announce, &next_hop_override);
        let first_max = |c: &SharedUnicastProbeCache, gid| {
            c.groups[&gid].variants[&key].entries[0].encoded_maximum
        };
        let before = visits();
        let mut checkpoints = 0;
        assert!(cache.store(
            1,
            Arc::clone(&announce),
            Arc::clone(&next_hop_override),
            Arc::clone(&snapshot),
            super::ProbeRows::Maximum,
            0,
            &mut || checkpoints += 1,
        ));
        assert_eq!(
            (visits() - before, checkpoints, first_max(&cache, 1)),
            (1, 1, 0)
        );

        let before = visits();
        checkpoints = 0;
        assert!(cache.store(
            2,
            Arc::clone(&announce),
            Arc::clone(&next_hop_override),
            Arc::clone(&snapshot),
            super::ProbeRows::Lengths(vec![192, 256, 256, 64]),
            256,
            &mut || checkpoints += 1,
        ));
        assert_eq!(
            (visits() - before, checkpoints, first_max(&cache, 2)),
            (1, 1, 256)
        );
    }

    #[test]
    fn clean_probe_advance_resets_cursor_and_maximum_at_every_target() {
        let snapshot: Arc<dyn crate::update::ExactExportSnapshot> = Arc::new(RefusingSnapshot {
            profile: 1,
            rechecks: Arc::new(AtomicUsize::new(0)),
        });
        let (sender, _rx) = tokio::sync::mpsc::channel(1);
        let mut ruled = CleanPolicyTransitionProbe {
            peer: PeerId::from_ipv4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            session_id: 1,
            export_policy: None,
            snapshot: Arc::clone(&snapshot),
            sender: sender.clone(),
            permit: None,
            withdrawal: None,
            rules: Some(Box::new(PreparedRuleEnvelopes {
                member: super::super::update_groups::MemberRules {
                    variant: 0,
                    exclusion: Arc::new(crate::update::RuleExclusion::default()),
                    private: Vec::new(),
                },
                variant_permit: None,
                private_announce: Arc::default(),
                private_next_hop_override: Arc::default(),
                private_build: None,
                private_permit: None,
            })),
            plan: None,
            target: CleanProbeTarget::Raw,
            actions: super::ActionProof::default(),
            cursor: 1024,
            encoded_maximum: 256,
        };
        assert!(ruled.advance());
        assert!(ruled.target == CleanProbeTarget::Variant);
        assert_eq!((ruled.cursor, ruled.encoded_maximum), (0, 0));

        ruled.cursor = 512;
        ruled.encoded_maximum = 192;
        assert!(ruled.advance());
        assert!(ruled.target == CleanProbeTarget::Private);
        assert_eq!((ruled.cursor, ruled.encoded_maximum), (0, 0));

        ruled.cursor = 128;
        ruled.encoded_maximum = 64;
        assert!(!ruled.advance());
        assert_eq!((ruled.cursor, ruled.encoded_maximum), (0, 0));

        let mut plain = CleanPolicyTransitionProbe {
            peer: PeerId::from_ipv4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            session_id: 2,
            export_policy: None,
            snapshot,
            sender,
            permit: None,
            withdrawal: None,
            rules: None,
            plan: None,
            target: CleanProbeTarget::Raw,
            actions: super::ActionProof::default(),
            cursor: 2048,
            encoded_maximum: 256,
        };
        assert!(!plain.advance());
        assert_eq!((plain.cursor, plain.encoded_maximum), (0, 0));
    }
}

/// RFC 9494 §4.3 export restriction: an LLGR-stale route "SHOULD NOT be
/// advertised to any neighbor from which the Long-Lived Graceful Restart
/// Capability has not been received". For an eBGP target that means
/// suppression (withdraw-if-present, the standard ineligibility shape at
/// staging). iBGP targets are NOT suppressed here — the §4.6 intra-AS
/// exception permits advertising to them with `NO_EXPORT` attached and
/// `LOCAL_PREF` zero, a per-peer attribute form applied in transport's
/// `prepare_outbound_attributes_*` beside the other per-peer rewrites
/// (`ORIGINATOR_ID`/`CLUSTER_LIST`, `GShut`).
///
/// Staleness is the locally-promoted `is_llgr_stale` flag OR a carried
/// `LLGR_STALE` community: promotion sets both, but a route *received*
/// already tagged by an upstream helper only carries the community
/// (which "MUST NOT be removed when the route is further advertised").
fn llgr_stale_export_suppressed(
    is_llgr_stale: bool,
    communities: &[u32],
    family: (Afi, Safi),
    target_is_ebgp: bool,
    llgr: Option<&Vec<(Afi, Safi)>>,
) -> bool {
    target_is_ebgp
        && !llgr.is_some_and(|families| families.contains(&family))
        && (is_llgr_stale || communities.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE))
}

/// Describe why the RFC 9494 LLGR export gate permitted a route and what wire
/// rewrite transport enforces when the route is LLGR-stale.
pub(super) fn llgr_stale_pass_detail(
    is_llgr_stale: bool,
    communities: &[u32],
    family: (Afi, Safi),
    target_is_ebgp: bool,
    llgr: Option<&Vec<(Afi, Safi)>>,
) -> String {
    let stale = is_llgr_stale || communities.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE);
    if !stale {
        return "route is not LLGR-stale".to_string();
    }
    let peer_accepts_llgr = llgr.is_some_and(|families| families.contains(&family));
    if !target_is_ebgp && !peer_accepts_llgr {
        "LLGR-stale route permitted toward non-LLGR iBGP peer; wire export keeps LLGR_STALE \
         and attaches NO_EXPORT and LOCAL_PREF 0 (RFC 9494 §4.6)"
            .to_string()
    } else {
        "LLGR-stale route permitted (peer advertised the LLGR capability); wire export keeps \
         LLGR_STALE (RFC 9494 §4.3)"
            .to_string()
    }
}

/// Adjust `ExplainAdvertisedRoute` modifications to match the RFC 9494
/// attributes transport enforces on the wire. Transport treats a route as
/// LLGR-stale when it was stale before export policy or carries `LLGR_STALE`
/// after it, so a policy that adds the community counts too. The `llgr` gate
/// in `gates` ran before policy; its detail is replaced when only the policy
/// makes the peer receive the §4.6 form.
pub(super) fn effective_explain_modifications(
    mut mods: rustbgpd_policy::RouteModifications,
    gates: &mut [crate::update::ExportGateStep],
    is_llgr_stale: bool,
    communities: &[u32],
    family: (Afi, Safi),
    target_is_ebgp: bool,
    llgr: Option<&Vec<(Afi, Safi)>>,
) -> rustbgpd_policy::RouteModifications {
    use rustbgpd_wire::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_EXPORT};
    let stale_before_policy = is_llgr_stale || communities.contains(&COMMUNITY_LLGR_STALE);
    if !stale_before_policy && !mods.communities_add.contains(&COMMUNITY_LLGR_STALE) {
        return mods;
    }
    let mut keep = |community: u32| {
        mods.communities_remove.retain(|&c| c != community);
        if !communities.contains(&community) && !mods.communities_add.contains(&community) {
            mods.communities_add.push(community);
        }
    };
    keep(COMMUNITY_LLGR_STALE);
    let peer_accepts_llgr = llgr.is_some_and(|families| families.contains(&family));
    if !target_is_ebgp && !peer_accepts_llgr {
        keep(COMMUNITY_NO_EXPORT);
        mods.set_local_pref = Some(0);
        if !stale_before_policy
            && let Some(step) = gates.iter_mut().find(|step| step.gate == "llgr")
        {
            step.detail = "export policy adds LLGR_STALE; wire export attaches NO_EXPORT and \
                           LOCAL_PREF 0 toward this non-LLGR iBGP peer (RFC 9494 §4.6)"
                .to_string();
        }
    }
    mods
}

/// RFC 1997 well-known-community export restriction. `NO_ADVERTISE`
/// means that a route "MUST NOT be advertised to any BGP peer", so the
/// source route is ineligible before export policy can remove the community,
/// and a modified route is ineligible when policy adds it. It holds toward
/// eBGP and iBGP targets alike: every supported unicast, VPN,
/// labeled-unicast, `FlowSpec`, EVPN, RT-Constrain, and BGP-LS selection shape
/// applies both checks.
///
/// The one exception is a transparent route server: a community that one
/// client sent, and that no policy of ours added, is that client's message to
/// the other clients (see [`AttrSet::relays_no_advertise`]).
pub(super) fn no_advertise_export_suppressed(
    attributes: &AttrSet,
    interpret_rfc1997: Rfc1997Export,
) -> bool {
    has_no_advertise(attributes)
        && !(interpret_rfc1997 == Rfc1997Export::RelayReceived && attributes.relays_no_advertise())
}

/// Why the check before export policy stopped a route. A receiver that takes
/// what another client sent needs the reason this route is no such case;
/// `other` is the text for every other receiver.
pub(super) fn no_advertise_stop_detail(
    interpret_rfc1997: Rfc1997Export,
    other: &'static str,
) -> &'static str {
    if interpret_rfc1997 == Rfc1997Export::RelayReceived {
        "NO_ADVERTISE was added by local policy, or the route did not come from a \
         route-server client"
    } else {
        other
    }
}

/// RFC 1997 `NO_EXPORT` / `NO_EXPORT_SUBCONFED` egress restriction: a
/// route carrying either community "MUST NOT be advertised outside a BGP
/// confederation boundary" / "outside the local AS". rustbgpd has no
/// confederation support (see the inbound `AS_CONFED_*` rejection in
/// transport), so both egress sets collapse to "all eBGP peers" and the
/// two communities are enforced identically.
///
/// SOURCE-route-only, unlike `NO_ADVERTISE`: only the check on the
/// pre-policy route runs. A policy-ADDED `NO_EXPORT` is deliberately
/// delivered on the wire — attaching `NO_EXPORT` toward a peer is a
/// standard route-server/export-policy idiom (the receiver enforces
/// it), and rustbgpd's own RFC 9494 §4.6 LLGR form attaches `NO_EXPORT`
/// post-staging in transport. A policy-REMOVED `NO_EXPORT` does not
/// bypass the restriction: the source-route check runs before export
/// policy can strip the community.
///
/// iBGP targets (including RR reflection/ORR) are never suppressed —
/// RFC 1997 permits intra-AS advertisement. `interpret_rfc1997` is the
/// per-peer honor/transparent knob (route-server clients default to
/// transparent). This gate deliberately outranks RFC 9494 LLGR export
/// eligibility: a received route already carrying `NO_EXPORT` (e.g. an
/// upstream helper's §4.6 stale form) is suppressed toward eBGP peers
/// even where the LLGR gate would pass it.
pub(super) fn no_export_export_suppressed(
    communities: &[u32],
    target_is_ebgp: bool,
    interpret_rfc1997: Rfc1997Export,
) -> bool {
    interpret_rfc1997 == Rfc1997Export::Enforce
        && target_is_ebgp
        && (communities.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT)
            || communities.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED))
}

/// RFC 9234 §5 egress rule for IPv4/IPv6 unicast: a route that already
/// carries OTC must not be propagated toward a Provider, Peer, or Route
/// Server. The local role names our side of those relationships.
/// Whether RFC 9234 OTC egress can block anything toward a session with
/// `local_role`: only toward a provider, a peer or a route server.
pub(in crate::manager) fn otc_role_blocks(local_role: Option<BgpRole>) -> bool {
    matches!(
        local_role,
        Some(BgpRole::Customer | BgpRole::Peer | BgpRole::RouteServerClient)
    )
}

pub(in crate::manager) fn otc_egress_blocked(
    route: &crate::route::Route,
    local_role: Option<BgpRole>,
) -> bool {
    // Valid network OTC is always typed; malformed type 35 is omitted before
    // the RIB. An opaque synthetic type-35 value has no OTC semantics.
    otc_role_blocks(local_role)
        && route
            .attributes
            .iter()
            .any(|attribute| attribute.only_to_customer().is_some())
}

pub(in crate::manager) fn route_type(origin: crate::route::RouteOrigin) -> RouteType {
    match origin {
        crate::route::RouteOrigin::Local => RouteType::Local,
        crate::route::RouteOrigin::Ibgp => RouteType::Internal,
        crate::route::RouteOrigin::Ebgp => RouteType::External,
    }
}

fn route_type_label(route_type: RouteType) -> &'static str {
    match route_type {
        RouteType::Local => "local_route",
        RouteType::Internal => "ibgp_route",
        RouteType::External => "ebgp_route",
    }
}

fn route_type_message(route_type: RouteType) -> &'static str {
    match route_type {
        RouteType::Local => "best route is locally originated",
        RouteType::Internal => "best route was learned from an iBGP peer",
        RouteType::External => "best route was learned from an eBGP peer",
    }
}

/// Human-readable `(AFI, SAFI)` label for explain output.
fn family_label(family: (Afi, Safi)) -> String {
    let afi = match family.0 {
        Afi::Ipv4 => "ipv4",
        Afi::Ipv6 => "ipv6",
        Afi::L2Vpn => "l2vpn",
        Afi::BgpLs => "bgpls",
        // Non-exhaustive registry enum: label future AFIs honestly.
        _ => "unrecognized",
    };
    let safi = match family.1 {
        Safi::Unicast => "unicast",
        Safi::FlowSpec => "flowspec",
        Safi::FlowSpecVpn => "flowspec_vpn",
        Safi::Multicast => "multicast",
        Safi::LabeledUnicast => "labeled_unicast",
        Safi::Evpn => "evpn",
        Safi::BgpLs => "bgpls",
        Safi::BgpLsVpn => "bgpls_vpn",
        Safi::MplsVpn => "mpls_vpn",
        Safi::RtConstrain => "rtc",
        // Non-exhaustive registry enum: label future SAFIs honestly.
        _ => "unrecognized",
    };
    format!("{afi} {safi}")
}

/// Reason code + message for a route stopped by
/// [`should_suppress_ibgp_inner`] — distinguishes the RFC 4456
/// non-client-to-non-client reflection case from plain iBGP split
/// horizon. Explain-only; inputs mirror the suppression check exactly.
fn rr_suppression_reason(
    source: PeerId,
    origin_type: crate::route::RouteOrigin,
    target_is_ebgp: bool,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
    peer_is_rr_client: &HashMap<PeerId, bool>,
) -> (&'static str, &'static str) {
    if !target_is_ebgp
        && origin_type != crate::route::RouteOrigin::Ebgp
        && cluster_id.is_some()
        && !peer_is_rr_client.get(&source).copied().unwrap_or(false)
        && !target_is_rr_client
    {
        (
            "rr_non_client_to_non_client",
            "route reflector will not reflect a non-client iBGP route to another non-client",
        )
    } else {
        (
            "ibgp_split_horizon",
            "iBGP split horizon suppresses advertisement of this route",
        )
    }
}

/// Stable export decision attribution. A Deny uses `"<policy>"` or
/// `"<policy>:<term>"` for its deciding member, where `deny_term` is the
/// deciding `.rpol` term from the evaluating walk itself
/// ([`explain_export_evaluation`]); a nonempty Permit uses the shared
/// chain-completion label and therefore has no member-term suffix. TOML
/// denying members carry no term name and render unchanged.
fn policy_label(matched_policy: Option<&str>, deny_term: Option<&str>) -> String {
    match (matched_policy, deny_term) {
        (Some(policy), Some(term)) => format!("{policy}:{term}"),
        (policy, _) => policy.unwrap_or("inline").to_string(),
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook run once right after an explain's export-policy walk, to
    /// land a dataset refresh before its deny attribution is derived.
    pub(in crate::manager) static AFTER_EXPORT_EXPLAIN_WALK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    /// Number of export-policy statement traces built on this thread.
    static EXPORT_TRACE_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::manager) fn reset_export_trace_builds() {
    EXPORT_TRACE_BUILDS.with(|count| count.set(0));
}

#[cfg(test)]
pub(in crate::manager) fn export_trace_builds() -> usize {
    EXPORT_TRACE_BUILDS.with(std::cell::Cell::get)
}

/// Export-policy walk result for an explain: the verdict, the
/// [`policy_label`], and the validation codes of a deciding deny term.
struct ExportPolicyWalk {
    result: rustbgpd_policy::PolicyResult,
    evaluation: PolicyEvaluation,
    label: String,
    deny_validation: Vec<String>,
}

/// Export-policy evaluation for an explain: the walk plus the
/// statement-level trace from the same dataset pin.
struct ExportPolicyExplain {
    result: rustbgpd_policy::PolicyResult,
    evaluation: PolicyEvaluation,
    label: String,
    deny_validation: Vec<String>,
    statements: Vec<rustbgpd_policy::StatementAttribution>,
}

/// Pin once for the entire explain, unless the conditional gate already
/// pinned this chain alongside its advertisement policies.
pub(super) fn pin_export_chain_frame(
    chain: Option<&PolicyChain>,
    existing: Option<&rustbgpd_policy::PinnedFrame>,
) -> Option<rustbgpd_policy::PinnedFrame> {
    let chain =
        chain.filter(|chain| existing.is_none() && !chain.compiled().datasets.is_empty())?;
    let [frame] = rustbgpd_policy::PinnedFrame::pin_all([chain.compiled()]);
    Some(frame)
}

/// Evaluate an export chain for explain without building its statement
/// trace. Callers that answer with a trace build it once after choosing
/// the candidate; `FlowSpec` discards the trace and never builds it.
fn evaluate_export_policy(
    export_pol: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
    frame: Option<&rustbgpd_policy::PinnedFrame>,
) -> ExportPolicyWalk {
    let Some(chain) = export_pol else {
        return ExportPolicyWalk {
            result: rustbgpd_policy::PolicyResult::permit(),
            evaluation: PolicyEvaluation {
                action: PolicyAction::Permit,
                matched_policy: None,
                eval_error: None,
            },
            label: policy_label(None, None),
            deny_validation: Vec::new(),
        };
    };
    let (result, evaluation, deny_term, tested) = chain
        .compiled()
        .evaluate_with_deny_attribution_in(ctx, frame);
    #[cfg(test)]
    if let Some(hook) = AFTER_EXPORT_EXPLAIN_WALK.take() {
        hook();
    }
    let label = policy_label(evaluation.matched_policy.as_deref(), deny_term);
    let deny_validation = tested
        .into_iter()
        .map(|dimension| match dimension {
            rustbgpd_policy::ir::ValidationDimension::Rpki => {
                format!("rpki_{}", ctx.validation_state)
            }
            rustbgpd_policy::ir::ValidationDimension::Aspa => format!("aspa_{}", ctx.aspa_state),
        })
        .collect();
    ExportPolicyWalk {
        result,
        evaluation,
        label,
        deny_validation,
    }
}

/// Build the bounded export statement trace from the same dataset pin as
/// the walk that produced `expected_action`. A mismatch is a trace/walk
/// divergence and leaves the answer without statements.
fn export_policy_trace(
    export_pol: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
    frame: Option<&rustbgpd_policy::PinnedFrame>,
    expected_action: PolicyAction,
) -> Vec<rustbgpd_policy::StatementAttribution> {
    let Some(chain) = export_pol else {
        return Vec::new();
    };
    #[cfg(test)]
    EXPORT_TRACE_BUILDS.with(|count| count.set(count.get() + 1));
    let trace = rustbgpd_policy::explain_export_chain_statements_pinned(Some(chain), ctx, frame);
    debug_assert_eq!(
        trace.action, expected_action,
        "export explain policy trace diverged from the evaluated action"
    );
    if trace.action == expected_action {
        trace.steps
    } else {
        Vec::new()
    }
}

/// Export-policy evaluation for an explain, with the deny attribution of
/// its deciding term from the same walk and dataset pin
/// (`CompiledChain::evaluate_with_deny_attribution`): the
/// [`policy_label`], and one `rpki_<state>` / `aspa_<state>` code, with the
/// route's state in `ctx`, for each validation state the term's guard
/// tests. A second walk could pin a refreshed dataset and name a different
/// term than the one that decided, so the statement trace reuses the same
/// [`PinnedFrame`](rustbgpd_policy::PinnedFrame).
fn explain_export_evaluation(
    export_pol: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
    frame: Option<&rustbgpd_policy::PinnedFrame>,
) -> ExportPolicyExplain {
    let Some(chain) = export_pol else {
        return ExportPolicyExplain {
            result: rustbgpd_policy::PolicyResult::permit(),
            evaluation: PolicyEvaluation {
                action: PolicyAction::Permit,
                matched_policy: None,
                eval_error: None,
            },
            label: policy_label(None, None),
            deny_validation: Vec::new(),
            statements: Vec::new(),
        };
    };
    let owned_frame = pin_export_chain_frame(Some(chain), frame);
    let pinned = frame.or(owned_frame.as_ref());
    let walk = evaluate_export_policy(Some(chain), ctx, pinned);
    let statements = export_policy_trace(Some(chain), ctx, pinned, walk.result.action);
    ExportPolicyExplain {
        result: walk.result,
        evaluation: walk.evaluation,
        label: walk.label,
        deny_validation: walk.deny_validation,
        statements,
    }
}

/// The consumer identity for the shared single-best export tail
/// ([`RibManager::distribute_single_best_prefix`]): a concrete peer
/// (today's per-peer path — split horizon against the peer,
/// peer-context policy fields, direct per-peer counter recording) or a
/// whole update group (shared staging — split horizon deferred to
/// member emit via the source-flip matrix, peer-context-free chain by
/// group eligibility, evaluations accumulated once and replayed per
/// member as integer adds). ONE body serves both paths: the per-peer
/// path stays the correctness oracle for the group path forever
/// (design risk 1 — parameterized, never copied).
pub(in crate::manager) enum ExportTarget<'a> {
    Peer {
        peer: PeerId,
        peer_asn: Option<u32>,
        peer_group: Option<&'a str>,
        metrics: &'a BgpMetrics,
        policy_stats: &'a mut NeighborPolicyStats,
        peer_label: &'a str,
    },
    Group {
        evals: &'a mut super::update_groups::GroupEvalAccumulator,
        local_role: Option<BgpRole>,
        otc_blocked: &'a mut Vec<crate::route::Route>,
    },
    /// Explain-only dry run of the shared staging body: behaves like
    /// `Peer` for every decision input (split horizon, policy peer
    /// context) but records NOTHING into metrics/counters — a one-shot
    /// operator query must not skew `bgp_policy_routes_total` or the
    /// per-term hit counters — and captures the gate ladder into
    /// `trace` instead. The explain handler passes scratch output
    /// vectors and never commits, so the run is fully side-effect-free.
    Explain {
        peer: PeerId,
        peer_asn: Option<u32>,
        peer_group: Option<&'a str>,
        local_role: Option<BgpRole>,
        snapshot: Option<&'a dyn crate::update::ExactExportSnapshot>,
        trace: &'a mut ExportGateTrace,
    },
}

/// Explain-only capture of one dry-run pass through the shared export
/// staging body (`distribute_single_best_prefix` / `stage_vpn_routes`).
/// Filled through [`ExportTarget::Explain`]; every field is written by
/// the same code that stages live exports, so the explanation cannot
/// drift from the real decision.
#[derive(Debug, Default)]
pub(in crate::manager) struct ExportGateTrace {
    /// Gate ladder in live evaluation order.
    pub gates: Vec<ExportGateStep>,
    /// Source peer of the selected best route (once the ladder reached it).
    pub best_peer: Option<PeerId>,
    /// Adj-RIB-In path ID of the selected unicast best route.
    pub best_path_id: Option<u32>,
    /// Route type of the selected best route.
    pub best_route_type: Option<RouteType>,
    /// Export-policy modifications of the permitting chain verdict.
    pub modifications: rustbgpd_policy::RouteModifications,
    /// Attribution label: `chain_default_permit` for Permit from a nonempty
    /// chain, or `"<policy>"` / `"<policy>:<term>"` for Deny. `None` means
    /// the chain is absent or genuinely empty.
    pub policy_label: Option<String>,
    /// Statement-level trace from the export-policy walk.
    pub statements: Vec<rustbgpd_policy::StatementAttribution>,
    /// Deny-validation codes of the export-policy evaluation
    /// (`explain_export_evaluation`).
    pub deny_validation: Vec<String>,
    /// [`policy_label`] of the latest export-policy evaluation, from the
    /// same walk as `deny_validation`; `None` without a chain. A
    /// single-best arm adopts it as `policy_label`.
    pub evaluated_label: Option<String>,
    /// Post-modification next hop the route would be staged with.
    pub staged_next_hop: Option<IpAddr>,
    /// Post-modification Add-Path identifier (always 0 on single-best).
    pub staged_path_id: u32,
    /// `true` when the staged route equals the advertised state and the
    /// live path would suppress re-announcement.
    pub suppressed_identical: bool,
    /// Full post-policy EVPN route, captured only for an exact-key dry run.
    pub staged_evpn: Option<crate::route::EvpnRibRoute>,
}

impl ExportGateTrace {
    fn push(
        &mut self,
        gate: &'static str,
        code: &'static str,
        verdict: ExportGateVerdict,
        detail: String,
    ) {
        self.gates.push(ExportGateStep {
            gate,
            code,
            verdict,
            detail,
        });
    }

    fn stop_policy_deny(&mut self, evaluation: &PolicyEvaluation) {
        let (code, detail) = unicast::export_deny_attribution(
            evaluation.matched_policy.as_deref(),
            self.policy_label.as_deref().unwrap_or_default(),
        );
        self.push("export_policy", code, ExportGateVerdict::Stop, detail);
    }

    /// Stop code of the gate that halted the ladder, if any.
    pub(in crate::manager) fn stopped(&self) -> Option<&ExportGateStep> {
        self.gates
            .iter()
            .find(|step| step.verdict == ExportGateVerdict::Stop)
    }

    pub(in crate::manager) fn decision_and_reasons(&self) -> (ExplainDecision, Vec<ExplainReason>) {
        if let Some(step) = self.stopped() {
            let decision = match step.code {
                "no_best_route" | "no_orr_candidate" => ExplainDecision::NoBestRoute,
                "family_not_sendable" => ExplainDecision::UnsupportedFamily,
                _ => ExplainDecision::Deny,
            };
            (
                decision,
                vec![ExplainReason {
                    code: step.code,
                    message: step.detail.clone(),
                }],
            )
        } else {
            let mut reasons = Vec::new();
            if let Some(route_type) = self.best_route_type {
                reasons.push(ExplainReason {
                    code: route_type_label(route_type),
                    message: route_type_message(route_type).to_string(),
                });
            }
            if let Some(label) = &self.policy_label {
                reasons.push(ExplainReason {
                    code: "policy_permitted",
                    message: format!("export policy {label:?} permitted this route"),
                });
            }
            (ExplainDecision::Advertise, reasons)
        }
    }

    /// Assemble the operator-facing explanation from a completed dry
    /// run. The legacy `reasons` list keeps its pre-ladder shape (one
    /// decisive stop reason, or route-type + policy-permit on
    /// advertise) so existing consumers see unchanged output.
    pub(in crate::manager) fn into_explain(
        self,
        peer: PeerId,
        prefix: Prefix,
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
        update_group_id: Option<u64>,
    ) -> ExplainAdvertisedRoute {
        let (decision, reasons) = self.decision_and_reasons();
        ExplainAdvertisedRoute {
            peer_scope: crate::PeerScope::capture(),
            decision,
            peer,
            prefix,
            next_hop: self.staged_next_hop,
            path_id: self.staged_path_id,
            add_path_send_max: 0,
            route_peer: self.best_peer,
            route_path_id: self.best_path_id,
            // The dry run records the source peer only; the explain answer
            // fills this.
            route_peer_interface: None,
            route_type: self.best_route_type,
            reasons,
            modifications: self.modifications,
            orr_vantage: None,
            orr_candidates: Vec::new(),
            // Only a policy_denied stop keeps the codes of its deciding term.
            deny_validation: if self.gates.iter().any(|step| step.code == "policy_denied") {
                self.deny_validation
            } else {
                Vec::new()
            },
            statements: self.statements,
            gates: self.gates,
            prefix_admission: None,
            update_group_id,
            already_advertised: self.suppressed_identical,
            rd,
            source: None,
        }
    }
}

impl<'a> ExportTarget<'a> {
    /// The peer to apply split horizon against; `None` for group
    /// staging (lifted out — applied per member at emit time; the
    /// explain dry run applies it against the member directly, which is
    /// exactly what the source-flip matrix does per member at emit).
    fn split_horizon_peer(&self) -> Option<PeerId> {
        match self {
            Self::Peer { peer, .. } | Self::Explain { peer, .. } => Some(*peer),
            Self::Group { .. } => None,
        }
    }

    /// Peer-context fields for the policy `RouteContext`. Group-staged
    /// chains never read them (`requires_peer_context` disqualifies).
    /// Returns `'a`-lived data (not `&self`-lived) so a built
    /// `RouteContext` doesn't pin the target while explain trace hooks
    /// need it mutably.
    fn ctx_peer(&self) -> (Option<IpAddr>, Option<u32>, Option<&'a str>) {
        match self {
            Self::Peer {
                peer,
                peer_asn,
                peer_group,
                ..
            }
            | Self::Explain {
                peer,
                peer_asn,
                peer_group,
                ..
            } => (Some(peer.addr()), *peer_asn, *peer_group),
            Self::Group { .. } => (None, None, None),
        }
    }

    /// Record one export-chain evaluation: directly per peer, or into
    /// the group accumulator for per-member replay. Explain dry runs
    /// record nothing — counting a one-shot operator query would skew
    /// `bgp_policy_routes_total` and the per-term hit counters.
    fn record_eval(&mut self, evaluation: &PolicyEvaluation, source: PeerId) {
        match self {
            Self::Peer {
                metrics,
                policy_stats,
                peer_label,
                ..
            } => record_export_policy_eval(metrics, policy_stats, peer_label, evaluation),
            Self::Group { evals, .. } => evals.record(evaluation, source),
            Self::Explain { .. } => {}
        }
    }

    /// Target stamped on policy-denial records; group records carry the
    /// `LOCAL_PEER` placeholder and are restamped per member.
    fn policy_filtered_target(&self) -> PeerId {
        match self {
            Self::Peer { peer, .. } | Self::Explain { peer, .. } => *peer,
            Self::Group { .. } => LOCAL_PEER,
        }
    }

    /// Evaluate the export chain for one route. Live targets take the
    /// counting walker (ADR-0096 per-term hit counters + eval totals);
    /// an explain dry run takes the IR-level non-counting evaluation so
    /// a one-shot operator query cannot skew `rbgp policy stats` — the
    /// two are pinned to agree by the policy crate's parity tests.
    ///
    /// `ctx` runs only if something reads it: a live target with no chain
    /// permits the route as it is, and the context is several attribute
    /// scans for every route and receiver.
    fn evaluate_export_chain<'r>(
        &mut self,
        export_pol: Option<&PolicyChain>,
        ctx: impl FnOnce() -> RouteContext<'r>,
    ) -> (rustbgpd_policy::PolicyResult, PolicyEvaluation) {
        if export_pol.is_none() && self.trace().is_none() {
            return (
                rustbgpd_policy::PolicyResult::permit(),
                PolicyEvaluation {
                    action: PolicyAction::Permit,
                    matched_policy: None,
                    eval_error: None,
                },
            );
        }
        #[cfg(test)]
        super::slice_timing::record_work("export_policy_context", 1);
        self.evaluate_export_chain_in(export_pol, &ctx(), None)
    }

    fn evaluate_export_chain_in(
        &mut self,
        export_pol: Option<&PolicyChain>,
        ctx: &RouteContext<'_>,
        conditional: Option<&ConditionalGate>,
    ) -> (rustbgpd_policy::PolicyResult, PolicyEvaluation) {
        match self {
            Self::Peer { .. } | Self::Group { .. } => {
                ConditionalGate::evaluate_export(conditional, export_pol, ctx)
            }
            Self::Explain { trace, .. } => {
                let ExportPolicyExplain {
                    result,
                    evaluation,
                    label,
                    deny_validation,
                    statements,
                } = explain_export_evaluation(
                    export_pol,
                    ctx,
                    conditional.and_then(ConditionalGate::export_frame),
                );
                trace.evaluated_label = export_pol.map(|_| label);
                trace.deny_validation = deny_validation;
                trace.statements = statements;
                (result, evaluation)
            }
        }
    }

    fn explain_snapshot(&self) -> Option<&dyn crate::update::ExactExportSnapshot> {
        match self {
            Self::Explain { snapshot, .. } => *snapshot,
            Self::Peer { .. } | Self::Group { .. } => None,
        }
    }

    /// Explain trace sink; `None` for live targets, making every
    /// `gate(...)` recording call a no-op on the hot path.
    fn trace(&mut self) -> Option<&mut ExportGateTrace> {
        match self {
            Self::Explain { trace, .. } => Some(trace),
            Self::Peer { .. } | Self::Group { .. } => None,
        }
    }

    fn local_role(&self) -> Option<BgpRole> {
        match self {
            Self::Group { local_role, .. } | Self::Explain { local_role, .. } => *local_role,
            Self::Peer { .. } => None,
        }
    }

    fn record_otc_blocked(&mut self, route: crate::route::Route) {
        if let Self::Group { otc_blocked, .. } = self {
            otc_blocked.push(route);
        }
    }

    /// Record one gate-ladder step (explain dry runs only). The detail
    /// closure keeps live staging free of format!/allocation cost.
    fn gate(
        &mut self,
        gate: &'static str,
        code: &'static str,
        verdict: ExportGateVerdict,
        detail: impl FnOnce() -> String,
    ) {
        if let Some(trace) = self.trace() {
            trace.push(gate, code, verdict, detail());
        }
    }
}

fn record_export_policy_eval(
    metrics: &BgpMetrics,
    stats: &mut NeighborPolicyStats,
    peer_label: &str,
    evaluation: &PolicyEvaluation,
) {
    let policy = evaluation.matched_policy.as_deref().unwrap_or("inline");
    let action = match evaluation.action {
        PolicyAction::Permit => {
            stats.export_policy_routes_permitted =
                stats.export_policy_routes_permitted.saturating_add(1);
            "permit"
        }
        PolicyAction::Deny => {
            stats.export_policy_routes_denied = stats.export_policy_routes_denied.saturating_add(1);
            "deny"
        }
    };
    metrics.record_policy_routes(peer_label, policy, "export", action);
    // LAN-301: a fail-closed deny also counts on the eval-error
    // aggregate (direction × closed error kind). Error path only.
    if let Some(error) = &evaluation.eval_error {
        metrics.record_policy_eval_error("export", error.kind.label());
    }
}

fn adj_rib_out_contains_exact_key(
    rib_out: &AdjRibOut,
    key: &crate::update::ExactExportKey,
) -> bool {
    use crate::update::ExactExportKey;
    match key {
        ExactExportKey::Unicast(prefix, path_id) => rib_out.get(prefix, *path_id).is_some(),
        ExactExportKey::FlowSpec(key) => rib_out.get_flowspec(key).is_some(),
        ExactExportKey::Evpn(key) => rib_out.get_evpn(key).is_some(),
        ExactExportKey::BgpLs(key) => rib_out.get_bgpls(key).is_some(),
        ExactExportKey::Vpn(key) => rib_out.get_vpn(key).is_some(),
        ExactExportKey::Labeled(key) => rib_out.get_labeled(key).is_some(),
        ExactExportKey::Rtc(key) => rib_out.get_rtc(key).is_some(),
    }
}

impl RibManager {
    /// Per-member eligibility for the shared clean export-policy
    /// transition. Route-server control members (RFC 7947 §2.3.2) are
    /// eligible like ordinary members: the inventory build interns each
    /// tagged row's source control set as a rule per RS ASN
    /// (`extend_clean_policy_transition_inventory`), and each member takes
    /// the shared rows its rules admit, rewritten for its RS ASN.
    pub(super) fn clean_policy_transition_peer_ready(&self, peer: PeerId) -> bool {
        self.clean_policy_member_refusal(peer).is_none()
    }

    pub(super) fn set_aside_limited_mover(&self, peer: PeerId, clean: bool) -> bool {
        self.outbound_prefix_limits.contains_key(&peer)
            && (!clean
                || self.outbound_channel_gone(peer)
                || !self.clean_policy_transition_peer_ready(peer)
                || !self.clean_admission_complete(peer))
    }

    // A retained writer may have received only part of the group's live
    // table. The advertised gauge would just read the same receipt. Use
    // the group's projection, excluding the writer's own routes. Neither
    // RS control nor per-client best is eligible for this move. Equal counts
    // are enough only because no move runs while a page of a lost source is
    // open: between the group's stage and a client's delivery, the client can
    // hold as many routes as its group, but not the same ones.
    fn complete_held_admission(&self, peer: PeerId, held: Afi) -> bool {
        if !self.retain_initial_group_admitted(peer) {
            return true;
        }
        let Some(counts) = self.initial_group_admitted_counts(peer) else {
            return false;
        };
        let live = counts[usize::from(held == Afi::Ipv4)];
        counts[usize::from(held == Afi::Ipv6)] == 0
            && self
                .initial_group_admitted(peer)
                .is_some_and(|keys| keys.len() == live)
            && self
                .grouped_member_of(peer)
                .and_then(|gid| self.group_ribs.get(&gid))
                .is_some_and(|group| group.unicast_permit_count(peer, None) == live as u64)
    }

    fn clean_policy_member_refusal(&self, peer: PeerId) -> Option<PacedFallbackCause> {
        use PacedFallbackCause as Cause;
        let sendable = self.peer_sendable_families.get(&peer);
        // A clean move bypasses the held-policy repair walk. Only the
        // marker can be outstanding: neither a frozen table nor an exact
        // record of a partial delivery may need updating behind its back.
        let no_selection_gate = sendable.is_some_and(|families| {
            families.iter().all(|&family| {
                !self.selection_deferred(family)
                    || (self
                        .live_family_beside_empty_hold(family)
                        .is_some_and(|other| families.contains(&other))
                        && !self.peer_rs_control.contains_key(&peer)
                        && self.group_recovery_fallback(peer).is_none()
                        && self.complete_held_admission(peer, family.0))
            })
        }) && !self.held_policy_pending(peer);
        let current_session = self.outbound_session_ids.get(&peer).copied();
        // Members of a per-client-best group are excluded from the ADR-0105
        // narrow fast path outright: their denials can change runner-up
        // substitution for individual receivers. Re-inclusion is demand-gated
        // (ADR-0126 Decision 8).
        let not_per_client_best_group = self
            .grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid))
            .is_none_or(|group| !group.per_client_best);
        if !self.shared_policy_transition_member_ready(peer) || !not_per_client_best_group {
            Some(Cause::IneligibleShape)
        } else if !no_selection_gate {
            Some(Cause::SelectionRelease)
        } else if !self.outbound_peers.contains_key(&peer) {
            Some(Cause::WriterUnavailable)
        } else if !self.peer_export_encoders.contains_key(&peer) {
            Some(Cause::ExactExport)
        } else if current_session.is_none()
            || self
                .live_sessions
                .get(&peer)
                .and_then(|sessions| sessions.last())
                .is_none_or(|session| Some(session.session_id) != current_session)
        {
            Some(Cause::SourceChanged)
        } else if self.dirty_peers.contains(&peer) {
            Some(Cause::AlreadyDirty)
        } else if self.force_outbound_peers.contains(&peer)
            || self.pending_refresh.contains_key(&peer)
        {
            Some(Cause::ForcedResync)
        } else if self.peer_orf_pending.contains_key(&peer)
            || self.peer_orf_filters.contains_key(&peer)
        {
            Some(Cause::OrfPending)
        } else if self.pending_regroup_baseline.contains_key(&peer)
            || self.pending_extra_withdraws.contains_key(&peer)
            || self.eor.families(peer).any(|family| {
                !self.selection_deferred(family)
                    || !sendable.is_some_and(|families| families.contains(&family))
            })
            || self.pending_otc_blocked.contains_key(&peer)
            || self.peer_unexportable.contains_key(&peer)
        {
            Some(Cause::IneligibleShape)
        } else {
            None
        }
    }

    /// The OLD group's projection is authoritative until the first install.
    /// Admission excludes encoder refusals and partial baselines. Share the
    /// common list unless split horizon or an old control rule removes a key.
    fn prepare_clean_withdrawal(
        &self,
        source: usize,
        peer: PeerId,
        sender: &tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
        withdraw: &SharedWithdrawals,
    ) -> Result<Option<PreparedWithdrawal>, PacedFallbackCause> {
        if withdraw.is_empty() {
            return Ok(None);
        }
        let group = &self.group_ribs[&source];
        let control = self.rs_control_context(peer);
        let retained = |&(prefix, path_id): &(Prefix, u32)| {
            self.replacement_checkpoint(false);
            group.member_retains(peer, &prefix, path_id, control)
        };
        let keys = if let Some(skip) = withdraw.iter().position(|key| !retained(key)) {
            let mut keys = withdraw[..skip].to_vec();
            keys.extend(withdraw[skip + 1..].iter().copied().filter(retained));
            if keys.is_empty() {
                return Ok(None);
            }
            SharedWithdrawals::from(Arc::new(keys))
        } else {
            withdraw.clone()
        };
        let permit = sender
            .clone()
            .try_reserve_owned()
            .map_err(|_| PacedFallbackCause::WriterUnavailable)?;
        Ok(Some(PreparedWithdrawal { permit, keys }))
    }

    /// Advance one bounded production step of the actor-owned transition.
    /// Every return before `CommitMembers` is pre-emission and leaves
    /// committed membership and installed policy state untouched.
    #[expect(
        clippy::too_many_lines,
        reason = "the six explicit phases stay together so ownership and no-emission transitions remain auditable"
    )]
    pub(super) fn advance_clean_policy_transition(
        &mut self,
        mut pending: PendingCleanPolicyTransition,
    ) -> CleanPolicyTransitionAdvance {
        self.with_replacement_readiness_age(pending.elapsed(), |manager| {
        let readiness = manager.replacement_readiness.clone();
        let checkpoint = || super::replacement_readiness_checkpoint(&readiness, false);
        checkpoint();

        let phase = pending
            .phase
            .take()
            .expect("pending clean transition always owns one phase");
        // Fail closed while sessions are healthy (LAN-886): every other
        // pre-commit fallback trigger is an invalidation event (session or
        // channel loss, table drift), so without a time budget a
        // slow-but-healthy transition fences the actor — and therefore all
        // wire output — until teardown finally invalidates it. Pre-commit
        // phases mutate nothing externally visible, so handing the cohort to
        // the authoritative per-peer path here is safe; `CommitMembers` is
        // exempt because its first batch may already be on a member's wire.
        if !matches!(phase, CleanPolicyTransitionPhase::CommitMembers { .. })
            && pending.elapsed() >= super::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP
        {
            warn!(
                member_count = pending.member_count(),
                elapsed_ms = u64::try_from(pending.elapsed().as_millis()).unwrap_or(u64::MAX),
                "clean export-policy transition exceeded its pre-commit ownership budget; \
                 handing the cohort to the authoritative per-peer path"
            );
            // Retain the phase until the fenced fallback cleanup retires its
            // buffers and releases every reserved outbound permit.
            pending.phase = Some(phase);
            return CleanPolicyTransitionAdvance::Fallback(pending, PacedFallbackCause::Lag);
        }
        match phase {
            CleanPolicyTransitionPhase::Classify {
                mut cursor,
                mut seen,
                mut transition,
            } => {
                // A departure can leave one registered member of an already
                // partially committed pair. Its new proof covers that survivor.
                if pending.replacements.len() < 2
                    && !matches!(pending.preparation, Some(CohortPreparation::Resume(_)))
                {
                    pending.phase = Some(CleanPolicyTransitionPhase::Classify { cursor, seen, transition });
                    return CleanPolicyTransitionAdvance::Fallback(pending, PacedFallbackCause::IneligibleShape);
                }
                // Budgeted stride loop (see the probe phase below): fixed
                // 8-member classification polls cost ~88 fenced polls at 700
                // members; stride until the poll budget elapses instead.
                let poll_start = std::time::Instant::now();
                loop {
                    checkpoint();
                    let end = (cursor + super::POLICY_TRANSITION_MEMBER_SLICE)
                        .min(pending.replacements.len());
                    for index in cursor..end {
                        checkpoint();
                        let replacement = &pending.replacements[index];
                        let peer = replacement.peer;
                        let refusal = if seen.insert(peer) {
                            if manager.set_aside_limited_mover(peer, true) {
                                pending.deferred_matches_prepared &= manager
                                    .deferred_mover_matches_prepared(
                                        peer,
                                        replacement.export_policy.as_ref(),
                                    );
                                pending.deferred.push(peer);
                                continue;
                            }
                            manager.clean_policy_member_refusal(peer)
                        } else {
                            Some(PacedFallbackCause::IneligibleShape)
                        };
                        if let Some(cause) = refusal {
                            pending.phase = Some(CleanPolicyTransitionPhase::Classify { cursor, seen, transition });
                            return CleanPolicyTransitionAdvance::Fallback(pending, cause);
                        }
                        let Some(pair) = manager.clean_policy_transition_destination(
                            replacement.peer,
                            replacement.export_policy.as_ref(),
                        ) else {
                            pending.phase = Some(CleanPolicyTransitionPhase::Classify { cursor, seen, transition });
                            return CleanPolicyTransitionAdvance::Fallback(pending, PacedFallbackCause::IneligibleShape);
                        };
                        if transition.is_some_and(|expected| expected != pair) {
                            pending.phase = Some(CleanPolicyTransitionPhase::Classify { cursor, seen, transition });
                            return CleanPolicyTransitionAdvance::Fallback(pending, PacedFallbackCause::GroupChanged);
                        }
                        transition = Some(pair);
                        let kept_index = index - pending.deferred.len();
                        if pending.unlimited_exemplar.is_none() && !manager.outbound_prefix_limits.contains_key(&peer) {
                            pending.unlimited_exemplar = Some(kept_index);
                        }
                        if kept_index != index {
                            pending.replacements.swap(kept_index, index);
                        }
                    }
                    cursor = end;
                    if cursor == pending.replacements.len()
                        || manager.poll_budget_spent(poll_start)
                    {
                        break;
                    }
                }
                if cursor < pending.replacements.len() {
                    pending.phase = Some(CleanPolicyTransitionPhase::Classify {
                        cursor,
                        seen,
                        transition,
                    });
                } else {
                    for _ in 0..pending.deferred.len() {
                        pending.replacements.pop();
                        checkpoint();
                    }
                    if pending.replacements.is_empty() {
                        // Deferred peers may still need a memberless table. None
                        // can consume a proof borrowed from a live destination.
                        manager.retire_borrowed_destination_inventory();
                        super::retire_hash_set(&mut seen, &mut || checkpoint());
                        return CleanPolicyTransitionAdvance::Committed(pending);
                    }
                    let Some((source, destination)) = transition else {
                        pending.phase = Some(CleanPolicyTransitionPhase::Classify { cursor, seen, transition });
                        return CleanPolicyTransitionAdvance::Fallback(pending, PacedFallbackCause::IneligibleShape);
                    };
                    // The cohort's destination is now known. Keep a matching
                    // keyed preparation owned so a pre-commit fallback can hand
                    // the completed table to the authoritative path; an unkeyed
                    // preparation is consumed into the transition as before,
                    // and a foreign batch ID or destination mismatch is
                    // discarded by its exact staged gid so it is never adopted.
                    let keyed_mismatch = manager.prepared_clean_batch.is_some()
                        && pending.preparation.map(CohortPreparation::id)
                            != manager.prepared_clean_batch;
                    let owns_prepared = pending
                        .preparation
                        .map(CohortPreparation::id)
                        .is_some_and(|id| manager.prepared_clean_batch == Some(id));
                    if let Some(prepared) = manager
                        .prepared_destination
                        .take_if(|gid| !owns_prepared || *gid != destination)
                        && (prepared != destination || keyed_mismatch)
                    {
                        manager.retire_prestaged_transition_inventory();
                        let _ = manager.discard_uncommitted_policy_transition_group(prepared);
                        if keyed_mismatch {
                            manager.prepared_clean_batch = None;
                        }
                    }
                    super::retire_hash_set(&mut seen, &mut || checkpoint());
                    manager.replacement_checkpoint(true);
                    pending.phase = Some(CleanPolicyTransitionPhase::StageDestination {
                        source,
                        destination,
                        prefixes: None,
                        cursor: 0,
                        memo: ExportMemo::default(),
                    });
                }
                CleanPolicyTransitionAdvance::Continue(pending)
            }
            CleanPolicyTransitionPhase::StageDestination {
                source,
                destination,
                mut prefixes,
                mut cursor,
                mut memo,
            } => {
                if prefixes.is_none() {
                    // A conflicting writer normally reserved the table before taking
                    // the fence. If classification changed, leave the old policy live
                    // and let the authoritative command acquire the destination.
                    if manager.policy_build_slot_occupied(destination)
                        && manager.group_ribs.get(&destination).is_none_or(|group| group.members.is_empty())
                    {
                        pending.phase = Some(CleanPolicyTransitionPhase::StageDestination {
                            source, destination, prefixes, cursor, memo,
                        });
                        return CleanPolicyTransitionAdvance::Fallback(pending, PacedFallbackCause::SlotBusy);
                    }
                    let exemplar = &pending.replacements[pending.unlimited_exemplar.unwrap_or(0)];
                    match manager.begin_policy_transition_group(
                        destination,
                        exemplar.peer,
                        exemplar.export_policy.as_ref(),
                    ) {
                        super::update_groups::PolicyTransitionGroupStart::Maintained => {
                            if manager
                                .group_ribs
                                .get(&destination)
                                .is_some_and(|group| group.members.is_empty())
                                && manager.prepared_destination != Some(destination)
                            {
                                // An unkeyed prepared (still unowned) destination:
                                // the transition owns its cleanup on fallback
                                // exactly like one it created itself. A keyed
                                // preparation stays in `prepared_destination` so
                                // fallback can hand the completed table forward.
                                pending.created_destination = Some(destination);
                            }
                            debug!(
                                destination,
                                maintained = true,
                                elapsed_ms = u64::try_from(pending.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                "clean policy transition entering BuildInventory"
                            );
                            pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                                source,
                                destination,
                                slot_limit: None,
                                cursor: 0,
                                live_seen: 0,
                                rs_asns: None,
                                inventory: Box::default(),
                            });
                        }
                        super::update_groups::PolicyTransitionGroupStart::Created => {
                            pending.created_destination = Some(destination);
                            prefixes = Some(Vec::new());
                            pending.phase = Some(CleanPolicyTransitionPhase::StageDestination {
                                source,
                                destination,
                                prefixes,
                                cursor,
                                memo,
                            });
                        }
                    }
                    return CleanPolicyTransitionAdvance::Continue(pending);
                }

                if !manager.stage_policy_destination_page(
                    destination, prefixes.as_mut().expect("initialized above"), &mut cursor, &mut memo,
                ) {
                    pending.phase = Some(CleanPolicyTransitionPhase::StageDestination {
                        source,
                        destination,
                        prefixes,
                        cursor,
                        memo,
                    });
                    return CleanPolicyTransitionAdvance::Continue(pending);
                }
                #[cfg(feature = "bench-internals")]
                memo.record_replacement_capacities(manager);
                memo.retire_with(&mut || manager.replacement_checkpoint_at("retirement", false));
                if let Some(prefixes) = prefixes.as_mut() {
                    super::retire_vec(prefixes, &mut || manager.replacement_checkpoint_at("retirement", false));
                }
                manager.replacement_checkpoint(true);
                debug!(
                    destination,
                    maintained = false,
                    elapsed_ms =
                        u64::try_from(pending.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "clean policy transition entering BuildInventory"
                );
                pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                    source,
                    destination,
                    slot_limit: None,
                    cursor: 0,
                    live_seen: 0,
                    rs_asns: None,
                    inventory: Box::default(),
                });
                CleanPolicyTransitionAdvance::Continue(pending)
            }
            CleanPolicyTransitionPhase::BuildInventory {
                source,
                destination,
                mut slot_limit,
                mut cursor,
                mut live_seen,
                mut rs_asns,
                mut inventory,
            } => {
                // Membership is frozen. Both dirty repair and a cold slot
                // walk can span polls, even when the cohort has no RS ASN.
                let servers = rs_asns.get_or_insert_with(|| {
                    let mut servers = pending
                        .replacements
                        .iter()
                        .inspect(|_| checkpoint())
                        .filter_map(|replacement| {
                            manager.peer_rs_control.get(&replacement.peer).copied()
                        })
                        .collect::<Vec<_>>();
                    servers.sort_unstable();
                    servers.dedup();
                    #[cfg(test)]
                    super::slice_timing::record_work(
                        "inventory_rs_asn_scans",
                        pending.replacements.len(),
                    );
                    servers
                });
                if slot_limit.is_none() {
                    let Some(outcome) =
                        manager.poll_prestaged_transition_inventory(source, destination, servers)
                    else {
                        pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                            source,
                            destination,
                            slot_limit,
                            cursor,
                            live_seen,
                            rs_asns,
                            inventory,
                        });
                        return CleanPolicyTransitionAdvance::Continue(pending);
                    };
                    match outcome {
                        super::update_groups::PrestagedInventoryOutcome::Ready(
                            prestaged,
                            probe,
                        ) => {
                            let inventory = Box::new(
                                prestaged
                                    .finish(&mut |force| manager.replacement_checkpoint(force)),
                            );
                            let probe_cache = manager.prestaged_transition_probe_cache(
                                destination,
                                &inventory,
                                probe,
                            );
                            debug!(
                                announce_len = inventory.announce.len(),
                                "clean policy transition entering ProbeAndPrepare with prestaged inventory"
                            );
                            pending.phase = Some(clean_inventory_ready(
                                source,
                                destination,
                                inventory,
                                probe_cache,
                                servers,
                                pending.replacements.len(),
                                &mut || checkpoint(),
                            ));
                            return CleanPolicyTransitionAdvance::Continue(pending);
                        }
                        super::update_groups::PrestagedInventoryOutcome::Degraded(cause) => {
                            manager.debug_refused_clean_inventory(source, destination, None);
                            pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                                source,
                                destination,
                                slot_limit,
                                cursor,
                                live_seen,
                                rs_asns,
                                inventory,
                            });
                            return CleanPolicyTransitionAdvance::Fallback(pending, cause);
                        }
                        super::update_groups::PrestagedInventoryOutcome::Unusable(cause) => {
                            if matches!(pending.preparation, Some(CohortPreparation::Resume(_))) {
                                // Never rebuild an invalidated retry inventory in one fenced turn.
                                pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                                    source,
                                    destination,
                                    slot_limit,
                                    cursor,
                                    live_seen,
                                    rs_asns,
                                    inventory,
                                });
                                return CleanPolicyTransitionAdvance::Fallback(pending, cause);
                            }
                            let Some((limit, denied)) = manager
                                .begin_clean_policy_transition_inventory(source, destination)
                            else {
                                manager.debug_refused_clean_inventory(source, destination, None);
                                pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                                    source,
                                    destination,
                                    slot_limit,
                                    cursor,
                                    live_seen,
                                    rs_asns,
                                    inventory,
                                });
                                return CleanPolicyTransitionAdvance::Fallback(
                                    pending,
                                    PacedFallbackCause::InventoryRejected,
                                );
                            };
                            manager.note_paced_fallback(PacedJob::PolicyInventory, cause, None);
                            inventory.newly_denied = denied;
                            slot_limit = Some(limit);
                            pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                                source,
                                destination,
                                slot_limit,
                                cursor,
                                live_seen,
                                rs_asns,
                                inventory,
                            });
                            return CleanPolicyTransitionAdvance::Continue(pending);
                        }
                    }
                }
                let limit = slot_limit.expect("initialized above");
                // One physical-slot page per poll, even across a sparse slab,
                // so vacant holes cannot inflate a single fenced actor turn.
                if cursor < limit {
                    checkpoint();
                    let end = super::policy_transition_slice_end(
                        cursor,
                        limit,
                        super::POLICY_TRANSITION_ROUTE_SLICE,
                    );
                    match manager.extend_clean_policy_transition_inventory(
                        source,
                        destination,
                        cursor..end,
                        limit,
                        servers,
                        &mut inventory,
                    ) {
                        Ok(seen) => {
                            live_seen += seen;
                            cursor = end;
                        }
                        Err(cause) => {
                            manager.debug_refused_clean_inventory(source, destination, None);
                            pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                                source,
                                destination,
                                slot_limit,
                                cursor,
                                live_seen,
                                rs_asns,
                                inventory,
                            });
                            return CleanPolicyTransitionAdvance::Fallback(pending, cause);
                        }
                    }
                }
                if cursor < limit {
                    pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                        source,
                        destination,
                        slot_limit,
                        cursor,
                        live_seen,
                        rs_asns,
                        inventory,
                    });
                } else {
                    // Defense-in-depth cardinality check; the pre-seal fence is
                    // the freshness guarantee across `BuildInventory` pages.
                    if manager
                        .group_ribs
                        .get(&destination)
                        .is_none_or(|dest| dest.table.len() != live_seen)
                    {
                        manager.debug_refused_clean_inventory(source, destination, None);
                        pending.phase = Some(CleanPolicyTransitionPhase::BuildInventory {
                            source,
                            destination,
                            slot_limit,
                            cursor,
                            live_seen,
                            rs_asns,
                            inventory,
                        });
                        return CleanPolicyTransitionAdvance::Fallback(
                            pending,
                            PacedFallbackCause::InventoryRejected,
                        );
                    }
                    manager.replacement_checkpoint(true);
                    if !servers.is_empty() {
                        manager
                            .group_ribs
                            .get_mut(&destination)
                            .expect("inventory checked the group")
                            .seal_empty_rs_index();
                    }
                    let inventory = Box::new(
                        inventory.finish(&mut |force| manager.replacement_checkpoint(force)),
                    );
                    debug!(
                        announce_len = inventory.announce.len(),
                        elapsed_ms =
                            u64::try_from(pending.elapsed().as_millis()).unwrap_or(u64::MAX),
                        "clean policy transition entering ProbeAndPrepare"
                    );
                    pending.phase = Some(clean_inventory_ready(
                        source,
                        destination,
                        inventory,
                        SharedUnicastProbeCache::default(),
                        servers,
                        pending.replacements.len(),
                        &mut || checkpoint(),
                    ));
                }
                CleanPolicyTransitionAdvance::Continue(pending)
            }
            CleanPolicyTransitionPhase::BuildRuleVariants {
                source,
                destination,
                mut inventory,
                probe_cache,
                mut builder,
            } => {
                // Budgeted stride loop (see the probe phase): each stride
                // takes one route slice of rules' verdicts, then rewrites one
                // route slice of raw rows into every variant.
                let poll_start = std::time::Instant::now();
                loop {
                    checkpoint();
                    if builder.verdicts < inventory.classes.len() {
                        let end = super::policy_transition_slice_end(
                            builder.verdicts,
                            inventory.classes.len(),
                            super::POLICY_TRANSITION_ROUTE_SLICE,
                        );
                        builder.take_verdicts(&inventory.classes, end, &mut || {
                            manager.replacement_checkpoint_at("rs_rule_verdicts", false);
                        });
                    } else if builder.extend(
                        &inventory.announce,
                        &inventory.next_hop_override,
                        &inventory.rules,
                        super::policy_transition_slice_end(
                            builder.cursor,
                            inventory.announce.len(),
                            super::POLICY_TRANSITION_ROUTE_SLICE,
                        ),
                        &mut || checkpoint(),
                    ) {
                        break;
                    }
                    if manager.poll_budget_spent(poll_start) {
                        pending.phase = Some(CleanPolicyTransitionPhase::BuildRuleVariants {
                            source,
                            destination,
                            inventory,
                            probe_cache,
                            builder,
                        });
                        return CleanPolicyTransitionAdvance::Continue(pending);
                    }
                }
                                inventory.variants = Box::new(builder.finish());
                pending.phase = Some(CleanPolicyTransitionPhase::ProbeAndPrepare {
                    source,
                    destination,
                    inventory,
                    cursor: 0,
                    probe_cache,
                    prepared: Vec::with_capacity(pending.replacements.len()),
                    active_probe: None,
                    full_probe_count: 0,
                });
                CleanPolicyTransitionAdvance::Continue(pending)
            }
            CleanPolicyTransitionPhase::ProbeAndPrepare {
                source,
                destination,
                mut inventory,
                mut cursor,
                mut probe_cache,
                mut prepared,
                mut active_probe,
                mut full_probe_count,
            } => {
                macro_rules! fall_back {
                    ($cause:expr) => {{
                        pending.phase = Some(CleanPolicyTransitionPhase::ProbeAndPrepare { source, destination, inventory, cursor, probe_cache, prepared, active_probe, full_probe_count });
                        return CleanPolicyTransitionAdvance::Fallback(pending, $cause);
                    }};
                }
                // Budgeted stride loop, matching the commit flush and dirty
                // resync: one stride is a POLICY_TRANSITION_ROUTE_SLICE probe
                // slice or one member classification; keep striding until the
                // poll budget elapses. The transition fence admits only the
                // read-only readiness lane between polls, so a multi-stride
                // poll observes the same frozen state as single-stride polls —
                // fewer, fatter polls shrink the fenced window that stalls
                // interleaved churn (400k routes = 391 single-slice probe
                // polls, a measured ~1.1 s of wall at 700 members).
                let poll_start = std::time::Instant::now();
                loop {
                    checkpoint();
                    if let Some(mut probe) = active_probe.take() {
                        if let Some(planning) = probe.plan.as_deref_mut() {
                            let (plan, peer_asn) = planning;
                            if inventory.variants.extend_member_plan(
                                plan,
                                *peer_asn,
                                super::POLICY_TRANSITION_ROUTE_SLICE,
                                &mut || manager.replacement_checkpoint_at("rs_member_rules", false),
                            ) {
                                let (plan, _) = *probe.plan.take().expect("matched above");
                                let (member, private_len) = inventory.variants.finish_member_plan(plan);
                                // The private rows are rewritten a route
                                // slice per stride before their probe.
                                let reserve = |rows: usize| match rows {
                                    0 => Ok(None),
                                    _ => probe.sender.clone().try_reserve_owned().map(Some),
                                };
                                let variant_rows = inventory.variants.variants[member.variant].announce.len();
                                let (Ok(variant_permit), Ok(private_permit)) =
                                    (reserve(variant_rows), reserve(private_len))
                                else {
                                    active_probe = Some(probe);
                                    fall_back!(PacedFallbackCause::WriterUnavailable);
                                };
                                probe.rules = Some(Box::new(PreparedRuleEnvelopes {
                                    member,
                                    variant_permit,
                                    private_announce: Arc::default(),
                                    private_next_hop_override: Arc::default(),
                                    private_build: (private_len > 0).then(|| {
                                        let mut build = Box::<super::update_groups::PrivateRowsBuild>::default();
                                        build.announce.reserve_exact(private_len);
                                        build.next_hop_override.reserve_exact(private_len);
                                        build
                                    }),
                                    private_permit,
                                }));
                            }
                            active_probe = Some(probe);
                            if manager.poll_budget_spent(poll_start) {
                                break;
                            }
                            continue;
                        }
                        if probe.target == CleanProbeTarget::Private
                            && let Some(rules) = probe.rules.as_deref_mut()
                            && let Some(build) = rules.private_build.as_deref_mut()
                        {
                            if inventory.variants.extend_private_rows(
                                &rules.member,
                                &inventory.announce,
                                &inventory.next_hop_override,
                                build,
                                super::POLICY_TRANSITION_ROUTE_SLICE,
                                &mut || manager.replacement_checkpoint_at("rs_private_rows", false),
                            ) {
                                let build = rules.private_build.take().expect("matched above");
                                rules.private_announce = Arc::new(build.announce);
                                rules.private_next_hop_override = Arc::new(build.next_hop_override);
                            }
                            active_probe = Some(probe);
                            if manager.poll_budget_spent(poll_start) {
                                break;
                            }
                            continue;
                        }
                        let (announce, next_hop_override) = probe.payload(&inventory);
                        // A payload's first visit: an empty one needs no proof,
                        // and a sibling's full probe of the same `Arc`s proves it.
                        let settled = probe.cursor == 0
                            && (announce.is_empty()
                                || match probe_cache.reuse_maximum_proof(
                                    destination,
                                    &announce,
                                    &next_hop_override,
                                    probe.snapshot.as_ref(),
                                ) {
                                    Some((Err(_), _)) => {
                                        active_probe = Some(probe);
                                        fall_back!(PacedFallbackCause::ExactExport);
                                    }
                                    Some((Ok(_), ProbeRows::Actions(proof))) => {
                                        probe.actions = *proof;
                                        true
                                    }
                                    Some((Ok(_), _)) => !inventory.compare_actions,
                                    None => false,
                                });
                        if !settled {
                            let end = super::policy_transition_slice_end(
                                probe.cursor,
                                announce.len(),
                                super::POLICY_TRANSITION_ROUTE_SLICE,
                            );
                            let candidates = announce[probe.cursor..end]
                                .iter().inspect(|_| checkpoint())
                                .zip(next_hop_override[probe.cursor..end].iter().inspect(|_| checkpoint()))
                                .map(|(route, next_hop_override)| {
                                    crate::update::ExactExportCandidate::Unicast {
                                        route,
                                        next_hop_override: next_hop_override.as_ref(),
                                    }
                                })
                                .collect::<Vec<_>>();
                            let (results, cardinality_correct) = probe_exact_export_announcements(
                                probe.peer,
                                probe.snapshot.as_ref(),
                                &candidates,
                                &mut || manager.replacement_checkpoint(true),
                            );
                            drop(candidates);
                            if !cardinality_correct || results.iter().inspect(|_| checkpoint()).any(Result::is_err) {
                                active_probe = Some(probe);
                                fall_back!(PacedFallbackCause::ExactExport);
                            }
                            full_probe_count = full_probe_count.saturating_add(results.len());
                            for result in results {
                                checkpoint();
                                if let Ok(accepted) = result {
                                    probe.encoded_maximum =
                                        probe.encoded_maximum.max(accepted.encoded_len);
                                }
                            }
                            if inventory.compare_actions {
                                probe.actions.compare(&mut inventory, &manager.group_ribs[&source],
                                    probe.snapshot.as_ref(), probe.cursor..end, checkpoint);
                            }
                            probe.cursor = end;
                            if probe.cursor == announce.len() && probe.target != CleanProbeTarget::Private {
                                let rows = if inventory.compare_actions {
                                    if probe.actions.mixed() {
                                        if probe.actions.differs {
                                            active_probe = Some(probe);
                                            fall_back!(PacedFallbackCause::InventoryRejected);
                                        }
                                        inventory.action_exclusion.get_or_insert_with(|| Arc::new(crate::update::RuleExclusion::every_rule()));
                                    }
                                    ProbeRows::Actions(probe.actions)
                                } else {
                                    ProbeRows::Maximum
                                };
                                if !probe_cache.store(
                                    destination,
                                    Arc::clone(&announce),
                                    next_hop_override,
                                    Arc::clone(&probe.snapshot),
                                    rows,
                                    probe.encoded_maximum,
                                    &mut || checkpoint(),
                                ) {
                                    manager.note_paced_fallback(
                                        PacedJob::CleanTransition,
                                        PacedFallbackCause::ProbeCacheCap,
                                        probe.peer,
                                    );
                                }
                            }
                        }
                        if (!settled && probe.cursor < announce.len()) || probe.advance() {
                            active_probe = Some(probe);
                        } else {
                            match probe.into_prepared(&inventory) {
                                Ok(member) => prepared.push(member),
                                Err(cause) => fall_back!(cause),
                            }
                            cursor += 1;
                        }
                    } else if cursor < pending.replacements.len() {
                        let replacement = &pending.replacements[cursor];
                        let peer = replacement.peer;
                        // A complete OLD admission only proves that key set.
                        if (!inventory.newly_permitted.is_empty() || !inventory.withdraw.is_empty())
                            && (manager.outbound_prefix_limits.contains_key(&peer)
                                || manager.retain_initial_group_admitted(peer))
                        {
                            fall_back!(PacedFallbackCause::IneligibleShape);
                        }
                        let Some(session_id) = manager.outbound_session_ids.get(&peer).copied() else {
                            fall_back!(PacedFallbackCause::SourceChanged);
                        };
                        let Some(sender) = manager.outbound_peers.get(&peer).cloned() else {
                            fall_back!(PacedFallbackCause::WriterUnavailable);
                        };
                        let export_policy = replacement.export_policy.clone();
                        let withdrawal = match manager.prepare_clean_withdrawal(source, peer, &sender, &inventory.withdraw) {
                            Ok(withdrawal) => withdrawal,
                            Err(cause) => fall_back!(cause),
                        };
                        // A withdrawal-only move still has a writer proof to
                        // revalidate. A member receiving nothing needs none.
                        let snapshot = if !inventory.announce.is_empty() || withdrawal.is_some() {
                            let Some(encoder) = manager.peer_export_encoders.get(&peer) else {
                                fall_back!(PacedFallbackCause::ExactExport);
                            };
                            let snapshot = encoder.snapshot();
                            if snapshot.owner_id() != encoder.owner_id() {
                                fall_back!(PacedFallbackCause::SourceChanged);
                            }
                            Some(snapshot)
                        } else {
                            None
                        };
                        if inventory.announce.is_empty() {
                            prepared.push(PreparedCleanPolicyTransitionPeer {
                                delivery: CleanDelivery::Silent,
                                peer,
                                session_id,
                                export_policy,
                                snapshot,
                                sender,
                                permit: None,
                                withdrawal,
                                rules: None,
                            });
                            cursor += 1;
                        } else {
                            // An action-only edit may need no writer capacity at all.
                            let permit = if inventory.compare_actions {
                                None
                            } else if let Ok(permit) = sender.clone().try_reserve_owned() {
                                Some(permit)
                            } else {
                                fall_back!(PacedFallbackCause::WriterUnavailable);
                            };
                            let snapshot = snapshot.expect("nonempty announcement payload");
                            if probe_cache.prestaged_origin.is_some_and(|(origin, owner, generation)| {
                                peer == origin && (snapshot.owner_id() != owner || snapshot.generation() != generation)
                            }) {
                                manager.note_paced_fallback(PacedJob::PolicyInventory, PacedFallbackCause::ProofState, peer);
                                probe_cache.retire_with(&mut || checkpoint());
                            }
                            // An rs-control member of a ruled inventory takes
                            // the raw rows minus every ruled row, its RS ASN's
                            // variant minus its excluded rules, and its private
                            // rows, each on its own reserved permit.
                            let rs_control = manager
                                .peer_rs_control
                                .get(&peer)
                                .copied()
                                .zip(manager.peer_asn.get(&peer).copied());
                            // Its rules are planned a route slice per
                            // stride before the raw probe starts.
                            let plan = match rs_control {
                                Some((rs_asn, peer_asn)) if !inventory.variants.variants.is_empty() => {
                                    let Some(plan) = inventory.variants.plan_member(rs_asn) else {
                                        fall_back!(PacedFallbackCause::InventoryRejected);
                                    };
                                    Some(Box::new((plan, peer_asn)))
                                }
                                _ => None,
                            };
                            debug!(
                                %peer,
                                ruled = plan.is_some(),
                                cursor,
                                full_probe_count,
                                elapsed_ms =
                                    u64::try_from(pending.elapsed().as_millis()).unwrap_or(u64::MAX),
                                "clean policy transition member probe start"
                            );
                            active_probe = Some(Box::new(CleanPolicyTransitionProbe {
                                peer,
                                session_id,
                                export_policy,
                                snapshot,
                                sender,
                                permit,
                                actions: ActionProof::default(),
                                withdrawal,
                                rules: None,
                                plan,
                                target: CleanProbeTarget::Raw,
                                cursor: 0,
                                encoded_maximum: 0,
                            }));
                        }
                    }
                    if cursor == pending.replacements.len() && active_probe.is_none() {
                        break;
                    }
                    if manager.poll_budget_spent(poll_start) {
                        break;
                    }
                }

                if cursor == pending.replacements.len() && active_probe.is_none() {
                    probe_cache.retire_with(&mut || manager.replacement_checkpoint_at("retirement", false));
                    manager.replacement_checkpoint(true);
                    debug!(
                        target: "rustbgpd_rib::clean_export_probe",
                        full_probe_count,
                        elapsed_ms =
                            u64::try_from(pending.elapsed().as_millis()).unwrap_or(u64::MAX),
                        "clean policy transition entering Validate"
                    );
                    pending.phase = Some(CleanPolicyTransitionPhase::Validate {
                        source,
                        destination,
                        inventory,
                        prepared,
                        full_probe_count,
                    });
                } else {
                    pending.phase = Some(CleanPolicyTransitionPhase::ProbeAndPrepare {
                        source,
                        destination,
                        inventory,
                        cursor,
                        probe_cache,
                        prepared,
                        active_probe,
                        full_probe_count,
                    });
                }
                CleanPolicyTransitionAdvance::Continue(pending)
            }
            CleanPolicyTransitionPhase::Validate {
                source,
                destination,
                inventory,
                prepared,
                full_probe_count,
            } => {
                let refusal = prepared.iter().inspect(|_| checkpoint()).find_map(|member| {
                    if manager.outbound_session_ids.get(&member.peer).copied() != Some(member.session_id)
                        || manager.live_sessions.get(&member.peer).and_then(|sessions| sessions.last())
                            .is_none_or(|session| session.session_id != member.session_id)
                    {
                        return Some(PacedFallbackCause::SourceChanged);
                    }
                    if !manager.outbound_peers.get(&member.peer).is_some_and(|sender| {
                        sender.same_channel(&member.sender) && !sender.is_closed()
                    }) {
                        return Some(PacedFallbackCause::WriterUnavailable);
                    }
                    if let Some(cause) = manager.clean_policy_member_refusal(member.peer) {
                        return Some(cause);
                    }
                    if !manager.clean_admission_complete(member.peer) {
                        return Some(PacedFallbackCause::IneligibleShape);
                    }
                    if manager.clean_policy_transition_destination(member.peer, member.export_policy.as_ref()) != Some((source, destination)) {
                        return Some(PacedFallbackCause::GroupChanged);
                    }
                    if member.snapshot.as_ref().is_some_and(|snapshot| {
                        manager.peer_export_encoders.get(&member.peer).is_none_or(|encoder| {
                            let current = encoder.snapshot();
                            current.owner_id() != snapshot.owner_id() || current.generation() != snapshot.generation()
                        })
                    }) {
                        return Some(PacedFallbackCause::SourceChanged);
                    }
                    let envelopes_complete = member.rules.as_deref().is_none_or(|rules| {
                        let variant = &inventory.variants.variants[rules.member.variant];
                        variant.announce.is_empty() == rules.variant_permit.is_none()
                            && rules.private_announce.is_empty() == rules.private_permit.is_none()
                    });
                    ((member.delivery == CleanDelivery::Silent) != member.permit.is_none() || !envelopes_complete)
                        .then_some(PacedFallbackCause::CommitRefused)
                });
                if let Some(cause) = refusal {
                    pending.phase = Some(CleanPolicyTransitionPhase::Validate { source, destination, inventory, prepared, full_probe_count });
                    return CleanPolicyTransitionAdvance::Fallback(pending, cause);
                }
                debug!(
                    elapsed_ms = u64::try_from(pending.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "clean policy transition entering CommitMembers"
                );
                pending.phase = Some(CleanPolicyTransitionPhase::CommitMembers {
                    source,
                    destination,
                    inventory,
                    prepared: prepared.into_iter(),
                    full_probe_count,
                    cursor: 0,
                    shared_encode: Arc::new(crate::update::SharedGroupEncode::default()),
                    moved: None,
                });
                CleanPolicyTransitionAdvance::Continue(pending)
            }
            CleanPolicyTransitionPhase::CommitMembers {
                source,
                destination,
                mut inventory,
                mut prepared,
                full_probe_count,
                cursor,
                shared_encode,
                moved,
            } => {
                // Validation happened once, in `Validate`; between these
                // batches the actor fence admits the read-only readiness lane
                // and seam UPDATEs whose pass skips both groups, so no
                // mutation can invalidate the prepared state.
                // Never fall back from here — an envelope may already be on
                // a member's wire (see the phase-level invariant comment).
                // A departure can invalidate the entire sealed vector. Release
                // unsent reservations before settling the committed prefix;
                // the normal terminal pass still pays both groups' owed keys.
                if pending.yield_at_barrier(manager, cursor) {
                    for mut member in prepared.by_ref() {
                        if let Some(rules) = &mut member.rules {
                            rules.retire_with(&mut || manager.replacement_checkpoint_at("rs_rule_retirement", false));
                        }
                        checkpoint();
                    }
                }
                // Flush stride-sized batches until the poll budget elapses.
                let poll_start = std::time::Instant::now();
                let mut flushed = 0_usize;
                let page_source = prepared.len() == manager.group_ribs[&source].members.len();
                // Reading the injected rows can take the whole poll.
                let first = moved.is_none();
                let moved =
                    moved.unwrap_or_else(|| manager.moved_sources(source, destination));
                let mut spent =
                    first && !moved.is_empty() && manager.poll_budget_spent(poll_start);
                while !spent && !prepared.as_slice().is_empty() {
                    checkpoint();
                    // Whole members, charged for changed denials, withdrawn
                    // blackholes and keys their rs-control install visits,
                    // until one route slice or COMMIT_MEMBERS_PER_POLL
                    // members, so one stride stays bounded when every member
                    // installs a large control index. A member with no install
                    // work costs nothing.
                    let mut batch = 0;
                    let mut charged = 0_usize;
                    for member in prepared.as_slice().iter().take(super::COMMIT_MEMBERS_PER_POLL) {
                        checkpoint();
                        batch += 1;
                        charged += inventory.newly_permitted.len() + inventory.withdraw.len();
                        charged += manager.withdrawn_rows(member.peer, &moved);
                        charged += moved.behind_own_rows(member.peer);
                        charged += manager.rs_control_context(member.peer).map_or(0, |rs_control| {
                            manager.group_ribs[&destination].rs_member_visits(member.peer, rs_control)
                        });
                        charged += manager.displacing_controls(member.peer).map_or(0, |controls| {
                            manager.group_ribs[&source].rs_posting_count(controls)
                        });
                        if charged >= super::POLICY_TRANSITION_ROUTE_SLICE {
                            break;
                        }
                    }
                    for member in prepared.by_ref().take(batch) {
                        checkpoint();
                        manager.commit_moved_member(
                            member.peer,
                            (source, destination),
                            page_source,
                            pending.source_batch,
                            &moved,
                            true,
                        );
                        manager.record_session_export_policy(
                            member.peer,
                            None,
                            member.export_policy.as_ref(),
                        );
                        manager.commit_clean_policy_transition_verdicts(member.peer, &inventory, destination);
                        // Preparation rejects key changes for retained writers.
                        // The next move can still use their exact counts.
                        if !manager.retain_initial_group_admitted(member.peer) {
                            manager.clear_uncounted_admitted_receipt(member.peer, true);
                        }
                        if let Some(permit) = member.permit {
                            permit.send(OutboundRouteUpdate {
                                exact_export_snapshot: member.snapshot.clone(),
                                announce_source_exclusion: Some(member.peer),
                                announce: Arc::clone(&inventory.announce),
                                next_hop_override: Arc::clone(&inventory.next_hop_override),
                                announce_rules: Arc::clone(&inventory.rules),
                                // An rs-control member takes every ruled row
                                // from its variant or private envelope.
                                announce_rule_exclusion: if member.delivery == CleanDelivery::Masked {
                                    inventory.action_exclusion.clone()
                                } else {
                                    member.rules.is_some().then(|| Arc::clone(&inventory.variants.every_rule))
                                },
                                shared_group_encode: Some(Arc::clone(&shared_encode)),
                                ..OutboundRouteUpdate::default()
                            });
                        }
                        if let Some(rules) = member.rules {
                            let variant = &inventory.variants.variants[rules.member.variant];
                            if let Some(permit) = rules.variant_permit {
                                permit.send(OutboundRouteUpdate {
                                    exact_export_snapshot: member.snapshot.clone(),
                                    announce_source_exclusion: Some(member.peer),
                                    announce: Arc::clone(&variant.announce),
                                    next_hop_override: Arc::clone(&variant.next_hop_override),
                                    announce_rules: Arc::clone(&variant.rules),
                                    announce_rule_exclusion: Some(rules.member.exclusion),
                                    shared_group_encode: Some(Arc::clone(&variant.shared_encode)),
                                    ..OutboundRouteUpdate::default()
                                });
                            }
                            if let Some(permit) = rules.private_permit {
                                permit.send(OutboundRouteUpdate {
                                    exact_export_snapshot: member.snapshot.clone(),
                                    announce_source_exclusion: Some(member.peer),
                                    announce: rules.private_announce,
                                    next_hop_override: rules.private_next_hop_override,
                                    ..OutboundRouteUpdate::default()
                                });
                            }
                        }
                        // Match the authoritative order: all announcement
                        // lanes, then the OLD-filtered withdrawal, then seam catch-up.
                        if let Some(withdrawal) = member.withdrawal {
                            withdrawal.permit.send(OutboundRouteUpdate {
                                exact_export_snapshot: member.snapshot,
                                shared_withdraw: withdrawal.keys,
                                ..OutboundRouteUpdate::default()
                            });
                        }
                        let advertised = manager
                            .grouped_advertised_unicast_lens(member.peer)
                            .unwrap_or_default();
                        crate::manager::helpers::set_adj_rib_out_prefixes(
                            &manager.peer_series(member.peer),
                            crate::manager::helpers::UNICAST_FAMILIES,
                            advertised,
                        );
                        manager.refresh_outbound_gauges(member.peer);
                    }
                    flushed += batch;
                    spent = manager.poll_budget_spent(poll_start);
                }
                if !prepared.as_slice().is_empty() {
                    pending.phase = Some(CleanPolicyTransitionPhase::CommitMembers {
                        source,
                        destination,
                        inventory,
                        prepared,
                        full_probe_count,
                        cursor: cursor + flushed,
                        shared_encode,
                        moved: Some(moved),
                    });
                    return CleanPolicyTransitionAdvance::Continue(pending);
                }

                // The peer manager may start the remainder or rollback as soon as
                // it receives the reply. Finish this cohort's output first.
                let materialized_routes = inventory.announce.len();
                manager.finish_clean_policy_transition_commit();
                if let Some(id) = pending.source_batch {
                    manager.record_policy_source_disposition(id, source, destination, pending.replacements.len());
                }
                // The clean readiness check admits no member with dirty, forced
                // or owed work, and the actor fence admits only reads and seam
                // UPDATEs whose pass skips the pair until this commit, so no
                // mover can owe a resync here. The pass below still
                // settles End-of-RIB and helper-stale withdrawals for the movers.
                debug_assert!(
                    pending.replacements.iter().all(|replacement| {
                        !manager.dirty_peers.contains(&replacement.peer)
                            && !manager.force_outbound_peers.contains(&replacement.peer)
                    }),
                    "a clean cohort mover owes a resync at commit"
                );
                manager.distribute_scoped_resync(
                    pending.replacements.iter().map(|replacement| replacement.peer),
                    HashMap::new(),
                    false,
                );
                // Both groups take the keys admitted at seams, after this
                // commit's envelopes and before the reply,
                // as the UPDATEs would have reached it once the fence lifted.
                // The source group may be detached by now; the targets come
                // from membership, never `group_ribs[&source]`.
                manager.deliver_owed_pair_keys(&mut pending.owed, (source, destination));
                debug!(
                    source_group = source,
                    destination_group = destination,
                    members = pending.replacements.len(),
                    materialized_routes,
                    full_probe_count,
                    "applied shared clean export-policy transition"
                );
                #[cfg(any(test, feature = "bench-internals"))]
                {
                    manager.policy_transition_stats.plan_builds =
                        manager.policy_transition_stats.plan_builds.saturating_add(1);
                    manager.policy_transition_stats.full_exact_probes = manager
                        .policy_transition_stats
                        .full_exact_probes
                        .saturating_add(full_probe_count);
                    manager.policy_transition_stats.route_shell_materializations = manager
                        .policy_transition_stats
                        .route_shell_materializations
                        .saturating_add(materialized_routes);
                }
                if let Some(rows) = inventory.take_unsent_actions() {
                    manager.retire_action_payload(rows);
                }
                inventory.retire_with(&mut |force| manager.replacement_checkpoint_at("retirement", force));
                drop(prepared);
                manager.replacement_checkpoint(true);
                drop(shared_encode);
                manager.replacement_checkpoint(true);
                CleanPolicyTransitionAdvance::Committed(pending)
            }
        }

        })
    }

    /// Synchronous driver used only by the benchmark seam. Production owns
    /// the same state in the actor loop and yields after every advance call.
    #[cfg(feature = "bench-internals")]
    pub(in crate::manager) fn try_clean_group_policy_transition(
        &mut self,
        replacements: &[PeerExportPolicyReplacement],
    ) -> bool {
        let (reply, _response) = tokio::sync::oneshot::channel();
        let mut pending = PendingCleanPolicyTransition::new(replacements.to_vec(), Some(reply));
        loop {
            let kind = pending.poll_kind();
            let started = std::time::Instant::now();
            match self.advance_clean_policy_transition(pending) {
                CleanPolicyTransitionAdvance::Continue(next) => {
                    self.record_policy_transition_poll(kind, started.elapsed());
                    pending = next;
                }
                CleanPolicyTransitionAdvance::Committed(done) => {
                    self.record_policy_transition_poll(kind, started.elapsed());
                    drop(done);
                    return true;
                }
                CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                    self.note_paced_fallback(PacedJob::CleanTransition, cause, None);
                    failed
                        .discard_uncommitted_transition(self)
                        .expect("benchmark fallback destination remains unowned");
                    self.record_policy_transition_poll(kind, started.elapsed());
                    return false;
                }
            }
        }
    }

    fn clean_group_route_was_admitted(
        &self,
        peer: PeerId,
        route: &crate::route::Route,
        source_attrs: Option<&Arc<crate::attr_set::AttrSet>>,
    ) -> bool {
        let (communities, large_communities) =
            super::update_groups::source_control_input(source_attrs);
        let rs_control = self
            .peer_rs_control
            .get(&peer)
            .copied()
            .zip(self.peer_asn.get(&peer).copied());
        route.peer != peer
            && !otc_egress_blocked(route, self.peer_local_roles.get(&peer).copied().flatten())
            && !rs_control::rs_control_suppressed(communities, large_communities, rs_control)
            && !self.peer_unexportable.get(&peer).is_some_and(|keys| {
                keys.contains(&crate::update::ExactExportKey::Unicast(
                    route.prefix,
                    route.path_id,
                ))
            })
            && self
                .outbound_prefix_limits
                .get(&peer)
                .is_none_or(|limits| limits.admits_grouped(&route.prefix))
    }

    /// Mark `peer` dirty after a failed per-peer family send. Returns true
    /// only when the caller should warn: a full writer channel on the
    /// clean→dirty transition. A peer that stays blocked is restaged by
    /// every pass; warning each time would flood the log while the dirty
    /// gauges and the route-drop counter already track the episode.
    pub(super) fn mark_dirty_after_family_send_failure(
        &mut self,
        peer: PeerId,
        failure: OutboundCommitFailure,
    ) -> bool {
        let newly_dirty = !self.dirty_peers.contains(&peer);
        let marked = self.mark_outbound_dirty(peer);
        if marked && newly_dirty && failure == super::outbound_credit::CREDIT_REFUSAL {
            debug!(%peer, "outbound credit exhausted — peer resyncs once it drains");
        }
        let warn = marked && newly_dirty && failure == OutboundCommitFailure::WriterUnavailable;
        #[cfg(test)]
        if warn {
            self.per_peer_deferral_warnings += 1;
        }
        warn
    }

    pub(super) fn try_send_and_commit_outbound_update(
        &mut self,
        peer: PeerId,
        batch: OutboundCommitBatch<'_>,
    ) -> Result<(), OutboundCommitFailure> {
        self.try_send_and_commit_outbound_update_with_group_prior(
            peer,
            batch,
            FastSet::default(),
            None,
        )
    }

    /// Count one failed outbound transaction under its own metric and return
    /// it, so no caller can attribute a refusal to a writer-channel drop.
    /// Whether this unicast pass changes a prefix in a family `peer`
    /// negotiated: the only pass whose credit refusal costs it a resync.
    fn unicast_pass_reaches(
        &self,
        peer: PeerId,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
    ) -> bool {
        self.peer_sendable_families
            .get(&peer)
            .is_some_and(|families| {
                best_changed.iter().chain(all_affected).any(|prefix| {
                    families.contains(&crate::manager::helpers::prefix_family(prefix))
                })
            })
    }

    // The outbound owner need not be the newest session while a replacement
    // waits for registration. A profile generation is not a new connection.
    // Causes are fixed strings, so the list stays short.
    pub(super) fn count_export_refusal(
        &mut self,
        peer: PeerId,
        family: &'static str,
        cause: &'static str,
    ) -> u64 {
        let Some(record) = self.outbound_session_ids.get(&peer).and_then(|id| {
            self.live_sessions
                .get_mut(&peer)?
                .iter_mut()
                .find(|s| s.session_id == *id)
        }) else {
            return 1;
        };
        let key = (family, cause);
        if let Some((_, count)) = record.export_refusals.iter_mut().find(|(k, _)| *k == key) {
            *count = count.saturating_add(1);
            return *count;
        }
        record.export_refusals.push((key, 1));
        1
    }

    pub(in crate::manager) fn outbound_commit_failed(
        &self,
        peer: PeerId,
        failure: OutboundCommitFailure,
    ) -> Result<bool, OutboundCommitFailure> {
        let label = peer.label();
        match failure {
            OutboundCommitFailure::WriterUnavailable => {
                #[cfg(test)]
                if self.outbound_channel_full(peer) {
                    crate::manager::grouped_move_work::count("full writer refusals", 1);
                }
                self.metrics.record_outbound_route_drop(&label);
            }
            OutboundCommitFailure::Refused(reason) => {
                self.metrics.record_outbound_commit_refusal(&label, reason);
            }
        }
        Err(failure)
    }

    fn otc_blocked_routes_by_prefix(
        &self,
        affected_prefixes: &HashSet<Prefix>,
        blocked_routes: Vec<crate::route::Route>,
        prefix_bound: usize,
    ) -> HashMap<Prefix, HashMap<u32, crate::route::Route>> {
        let mut checkpoint = || self.replacement_checkpoint(false);
        let mut counts = HashMap::<Prefix, usize>::with_capacity(prefix_bound);
        checkpoint();
        for route in &blocked_routes {
            checkpoint();
            if affected_prefixes.contains(&route.prefix) {
                *counts.entry(route.prefix).or_default() += 1;
            }
        }
        let mut blocked_by_prefix: HashMap<Prefix, HashMap<u32, crate::route::Route>> =
            HashMap::with_capacity(counts.len());
        for (prefix, count) in counts.drain() {
            checkpoint();
            blocked_by_prefix.insert(prefix, HashMap::with_capacity(count));
        }
        crate::adj_rib_out::release_hash_map(&mut counts, &mut checkpoint);
        let mut routes = blocked_routes.into_iter();
        for route in routes.by_ref() {
            checkpoint();
            if let Some(blocked) = blocked_by_prefix.get_mut(&route.prefix) {
                drop(blocked.insert(route.path_id, route));
            }
        }
        drop(routes);
        checkpoint();
        blocked_by_prefix
    }

    /// Reconcile the latest OTC disposition for exactly the prefixes evaluated
    /// by one staging pass. Newly blocked identities become pending diagnostic
    /// edges; unchanged blocked identities remain current without re-emitting.
    pub(super) fn reconcile_peer_otc_blocked(
        &mut self,
        peer: PeerId,
        affected_prefixes: &HashSet<Prefix>,
        blocked_routes: Vec<crate::route::Route>,
    ) {
        let pristine_otc_reconcile = blocked_routes.is_empty()
            && !self.peer_otc_blocked.contains_key(&peer)
            && !self.pending_otc_blocked.contains_key(&peer);
        #[cfg(any(test, feature = "bench-internals"))]
        if pristine_otc_reconcile {
            self.adj_rib_out_commit_stats
                .pristine_otc_reconcile_candidates = self
                .adj_rib_out_commit_stats
                .pristine_otc_reconcile_candidates
                .saturating_add(1);
        }
        if pristine_otc_reconcile {
            return;
        }
        let route_bound = blocked_routes.len();
        let prefix_bound = route_bound.min(affected_prefixes.len());
        let mut blocked_by_prefix =
            self.otc_blocked_routes_by_prefix(affected_prefixes, blocked_routes, prefix_bound);
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.otc_reconcile_prefix_visits = self
                .adj_rib_out_commit_stats
                .otc_reconcile_prefix_visits
                .saturating_add(affected_prefixes.len());
        }
        let readiness = self.replacement_readiness.clone();
        let mut reconcile = |current: &mut std::collections::BTreeMap<Prefix, HashSet<u32>>,
                             pending: &mut HashMap<(Prefix, u32), crate::route::Route>,
                             live: Option<&Self>| {
            let mut checkpoint =
                || super::checkpoint_with_summary_reader(&readiness, None, false, live);
            super::update_groups::ensure_map_capacity_with_checkpoint(
                pending,
                pending.len().saturating_add(route_bound),
                &mut checkpoint,
            );
            for prefix in affected_prefixes {
                checkpoint();
                let mut old = current.remove(prefix).unwrap_or_default();
                let blocked = blocked_by_prefix.remove(prefix).unwrap_or_default();
                let mut next = HashSet::with_capacity(blocked.len());
                for path_id in blocked.keys() {
                    checkpoint();
                    next.insert(*path_id);
                }
                for path_id in &old {
                    checkpoint();
                    if !next.contains(path_id) {
                        drop(pending.remove(&(*prefix, *path_id)));
                    }
                }
                let mut blocked = blocked.into_iter();
                for (path_id, route) in blocked.by_ref() {
                    checkpoint();
                    if !old.contains(&path_id) || pending.contains_key(&(*prefix, path_id)) {
                        drop(pending.insert((*prefix, path_id), route));
                    }
                }
                drop(blocked);
                checkpoint();
                super::retire_hash_set(&mut old, &mut checkpoint);
                if !next.is_empty() {
                    current.insert(*prefix, next);
                }
            }
            crate::adj_rib_out::release_hash_map(&mut blocked_by_prefix, &mut checkpoint);
        };
        // Summary rows do not consult either diagnostic ledger. Keeping this
        // peer's entries local leaves the manager readable during each update.
        if self.replacement_summary_groups.is_some() {
            let mut current = self.peer_otc_blocked.remove(&peer).unwrap_or_default();
            let mut pending = self.pending_otc_blocked.remove(&peer).unwrap_or_default();
            reconcile(&mut current, &mut pending, Some(self));
            if !current.is_empty() {
                self.peer_otc_blocked.insert(peer, current);
            }
            if !pending.is_empty() {
                self.pending_otc_blocked.insert(peer, pending);
            }
        } else {
            let current = self.peer_otc_blocked.entry(peer).or_default();
            let pending = self.pending_otc_blocked.entry(peer).or_default();
            reconcile(current, pending, None);
            if current.is_empty() {
                self.peer_otc_blocked.remove(&peer);
            }
            if pending.is_empty() {
                self.pending_otc_blocked.remove(&peer);
            }
        }
        self.replacement_checkpoint(true);
    }

    /// Suppress only action-only candidates proven wire-equivalent by the
    /// same immutable transport profile used for the final admission probe.
    /// Old group slots are borrowed from this pass, never stored per receiver.
    #[expect(
        clippy::too_many_lines,
        reason = "the common action diff resolves admitted private, regroup and shared slots before filtering an aligned payload"
    )]
    fn suppress_equivalent_unicast_actions(
        &self,
        peer: PeerId,
        batch: &mut OutboundCommitBatch<'_>,
        snapshot: &dyn crate::update::ExactExportSnapshot,
        stage: Option<&super::update_groups::GroupStageOutput>,
    ) -> bool {
        if batch.force_unicast_replay
            || self.force_outbound_peers.contains(&peer)
            || batch.unicast.announce.is_empty()
        {
            return false;
        }
        // Suppression needs an admitted old slot. A grouped member keeps no
        // private unicast slots and borrows prior group slots only when the
        // stage carries actions, so clean grouped fanout without next-hop
        // actions returns here in O(1) instead of scanning its batch.
        let private = self.adj_ribs_out.get(&peer).filter(|rib| !rib.is_empty());
        let baseline = self
            .pending_regroup_baseline
            .get(&peer)
            .filter(|base| !base.unicast.is_empty());
        // A dirty member may never have admitted a prior group slot: the group
        // table advances before the send that failed. Without a regroup
        // baseline its resync replays its current view instead (ADR-0099
        // permits idempotent announces on that recovery path).
        let clean_stage =
            stage.filter(|stage| !self.dirty_peers.contains(&peer) && stage.has_next_hop_actions);
        if private.is_none() && baseline.is_none() && clean_stage.is_none() {
            return false;
        }
        #[cfg(test)]
        ACTION_SUPPRESSION_SCANS.with(|scans| scans.set(scans.get() + 1));
        if !batch.unicast.next_hop_override.iter().any(Option::is_some)
            && !private.is_some_and(AdjRibOut::has_next_hop_overrides)
            && baseline.is_none_or(|base| base.next_hop_overrides.is_empty())
            && clean_stage.is_none()
        {
            return false;
        }
        let rs_control = self.rs_control_context(peer);
        let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
        let prior: crate::fast_hash::FastMap<_, _> = clean_stage
            .into_iter()
            .flat_map(|stage| stage.prior_slots(peer, rs_control))
            .inspect(|_| self.replacement_checkpoint(false))
            .collect();
        let keep: Vec<_> = batch
            .unicast
            .announce
            .iter()
            .zip(batch.unicast.next_hop_override.iter())
            .enumerate()
            .map(|(index, (route, new_action))| {
                self.replacement_checkpoint(false);
                let key = (route.prefix, route.path_id);
                if route.peer == LOCAL_PEER
                    && self
                        .adj_ribs_out
                        .get(&peer)
                        .and_then(|rib| rib.local_export_source(&route.prefix, route.path_id))
                        != self.exported_local_source(peer, route, &batch.local_sources)
                {
                    return true;
                }
                if route.peer != LOCAL_PEER
                    && route.path_id != 0
                    && let Some(source) = batch.unicast.received_source_path_ids.get(index).copied()
                    && private.is_some_and(|rib| {
                        rib.received_export_source(&route.prefix, route.path_id) != source
                    })
                {
                    return true;
                }
                let old = baseline
                    .and_then(|base| {
                        base.unicast
                            .get(&key)
                            .map(|old| (old, base.next_hop_overrides.get(&key)))
                    })
                    .or_else(|| {
                        private.and_then(|rib| {
                            rib.get(&key.0, key.1)
                                .map(|old| (old, rib.next_hop_override(&key.0, key.1)))
                        })
                    });
                let mut rewritten = None;
                let old = old.or_else(|| {
                    let entry = prior.get(&key)?;
                    if entry.nh == new_action.as_ref()
                        || !self.clean_group_route_was_admitted(
                            peer,
                            entry.route,
                            entry.source_attrs,
                        )
                    {
                        return None;
                    }
                    // The central comparison sees the receiver's post-control
                    // Route, just like private advertised state and baselines.
                    let (_, large) = super::update_groups::source_control_input(entry.source_attrs);
                    let mut route = entry.route.clone();
                    rs_control::rs_control_route_rewrite(&mut route, large, rs_control);
                    rewritten = Some((route, entry.nh));
                    None
                });
                let old =
                    old.or_else(|| rewritten.as_ref().map(|(route, action)| (route, *action)));
                !old.is_some_and(|(old, old_action)| {
                    old_action != new_action.as_ref()
                        && routes_equal_for_target(old, route, target_is_ebgp)
                        && snapshot.unicast_next_hop_actions_equal(
                            route,
                            old_action,
                            new_action.as_ref(),
                        )
                })
            })
            .collect();
        if keep.iter().all(|keep| *keep) {
            return false;
        }
        batch
            .unicast
            .retain_keep(&keep, &mut || self.replacement_checkpoint(false));
        batch.shared_group_encode = None;
        true
    }

    pub(super) fn try_send_and_commit_outbound_update_with_group_prior(
        &mut self,
        peer: PeerId,
        batch: OutboundCommitBatch<'_>,
        group_prior: FastSet<crate::update::ExactExportKey>,
        shared_unicast_precommit: Option<SharedUnicastPrecommit<'_>>,
    ) -> Result<(), OutboundCommitFailure> {
        self.try_send_and_commit_outbound_update_with_group_prior_and_otc_scope(
            peer,
            batch,
            group_prior,
            shared_unicast_precommit,
            None,
            None,
            None,
        )
        .map(|_| ())
    }

    /// On success, report whether the committed envelope carried any route
    /// rows after export filtering, including withdrawals.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "outbound commit validates and commits every family as one atomic send"
    )]
    pub(super) fn try_send_and_commit_outbound_update_with_group_prior_and_otc_scope(
        &mut self,
        peer: PeerId,
        mut batch: OutboundCommitBatch<'_>,
        mut group_prior: FastSet<crate::update::ExactExportKey>,
        mut shared_unicast_precommit: Option<SharedUnicastPrecommit<'_>>,
        otc_reconcile_prefixes: Option<&HashSet<Prefix>>,
        group_stage: Option<&super::update_groups::GroupStageOutput>,
        evpn_stage: Option<&super::update_groups::EvpnGroupStageOutput>,
    ) -> Result<bool, OutboundCommitFailure> {
        let readiness = self.replacement_readiness.clone();
        #[cfg(test)]
        let retirement_observer = self.replacement_readiness_test_hook.clone();
        self.replacement_checkpoint(false);

        // Positions hold for the payload as it arrived, before any gate.
        // A proofless partial admission below narrows the batch, so its
        // positions no longer describe the payload and it retires them.
        let mut fresh_unicast = batch
            .fresh_unicast
            .take()
            .filter(|_| batch.vpn_announce.is_empty() && batch.vpn_withdraw.is_empty())
            .map(|fresh| (Arc::clone(&batch.unicast.announce), fresh));
        let mut owns_refresh_prior = false;
        if batch
            .evpn_complete_feed
            .as_ref()
            .is_some_and(|seal| !self.evpn_feed_seal_is_current(peer, seal))
        {
            batch.retire_with(
                &mut || self.replacement_checkpoint(false),
                #[cfg(test)]
                retirement_observer.as_deref(),
            );
            super::retire_hash_set(&mut group_prior, &mut || self.replacement_checkpoint(false));
            return self.outbound_commit_failed(
                peer,
                OutboundCommitFailure::Refused(OutboundCommitRefusal::EvpnRecovery),
            );
        }
        #[cfg(feature = "bench-internals")]
        let bench_per_client_best_resync = self.peer_per_client_best.contains(&peer)
            && (self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer));
        // Row gating ends when selection stages; each marker waits for its own release.
        let mut unicast_deferral_exemptions = FastMap::default();
        let eligible_was_caught_up =
            if self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer) {
                self.selection_partial_caught_up(peer)
            } else {
                // If this batch makes it dirty, only its resync sends these. An
                // earlier send in this hold can have marked it caught up.
                let caught_up = !self.owes_sendable_rows(peer);
                if !caught_up {
                    self.set_selection_partial_caught_up(peer, false);
                }
                caught_up
            };
        // A private table that matches the admitted counts records the
        // actual wire. Read the proof's absence after the commit: a proof
        // refused inside it leaves the table as the only record, and counts
        // left stale would refuse a later removed-RTBH withdrawal.
        let private_admission_complete = self.private_common_admission_complete(peer);
        let held_policy_suppressed = self.filter_held_policy_release(peer, &mut batch);
        self.withdraw_replaced_local_vpn_rows(peer, &mut batch);
        self.filter_deferred_unicast_recovery(peer, &mut batch);
        let gated = batch
            .end_of_rib
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .any(|family| self.selection_peer_convergence_held(peer, *family))
            || batch
                .refresh_markers
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .any(|(afi, safi, _)| self.selection_peer_convergence_held(peer, (*afi, *safi)))
            || (self.selection_deferred_any()
                && (batch
                    .unicast
                    .announce
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|route| {
                        self.selection_deferred(prefix_family(&route.prefix))
                            // The queued change of a page can outlive its
                            // injected route. The withdrawal is queued behind it.
                            && !batch
                                .local_sources
                                .get(&(route.prefix, route.path_id))
                                .is_some_and(|source| source.deferral_exempt)
                            && !self.unicast_export_deferral_exempt(route, &mut unicast_deferral_exemptions)
                    })
                // Injected FlowSpec rules pass, and so do withdrawals. Staging
                // drops learned rules (`hold_learned_flowspec`), so one here
                // would be a selection leak.
                || batch
                    .flowspec_announce
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|route| {
                        route.peer != LOCAL_PEER
                            && self.selection_deferred(route.family())
                    })
                || ((!batch.evpn_announce.is_empty() || !batch.evpn_withdraw.is_empty())
                    && self.selection_deferred((Afi::L2Vpn, Safi::Evpn)))
                || batch
                    .bgpls_announce
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|route| self.selection_deferred(route.family.to_afi_safi()))
                || batch
                    .bgpls_withdraw
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|key| self.selection_deferred(key.family.to_afi_safi()))
                || batch
                    .vpn_announce
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|route| self.selection_deferred(route.afi_safi()))
                || batch
                    .vpn_withdraw
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|key| self.vpn_withdrawal_held(peer, key))
                || batch
                    .labeled_announce
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|route| self.selection_deferred(route.afi_safi()))
                || batch
                    .labeled_withdraw
                    .iter()
                    .inspect(|_| super::gate_row_checkpoint(self))
                    .any(|key| self.selection_deferred(key.afi_safi()))
                || ((!batch.rtc_announce.is_empty() || !batch.rtc_withdraw.is_empty())
                    && self.selection_deferred(crate::route::RtcRibRouteKey::afi_safi()))));
        if gated {
            warn!(%peer, "outbound transaction intersected an active RFC 4724 selection gate; failing closed");
            batch.retire_with(
                &mut || self.replacement_checkpoint(false),
                #[cfg(test)]
                retirement_observer.as_deref(),
            );
            super::retire_hash_set(&mut group_prior, &mut || self.replacement_checkpoint(false));
            self.replacement_checkpoint(true);
            return self.outbound_commit_failed(
                peer,
                OutboundCommitFailure::Refused(OutboundCommitRefusal::SelectionGate),
            );
        }
        let Some(tx) = self.outbound_peers.get(&peer).cloned() else {
            batch.retire_with(
                &mut || self.replacement_checkpoint(false),
                #[cfg(test)]
                retirement_observer.as_deref(),
            );
            super::retire_hash_set(&mut group_prior, &mut || self.replacement_checkpoint(false));
            self.replacement_checkpoint(true);
            return self.outbound_commit_failed(peer, OutboundCommitFailure::WriterUnavailable);
        };

        let local_role = self.peer_local_roles.get(&peer).copied().flatten();
        let role_blocks_otc = otc_role_blocks(local_role);
        let has_pcb_otc = !batch.otc_blocked.is_empty();
        // Capture backstop denials before equality suppression. Ordinary credit
        // and close admission still see the resulting wire rows and PCB skips.
        let backstop_otc = if role_blocks_otc && otc_reconcile_prefixes.is_some() {
            batch
                .unicast
                .announce
                .iter()
                .inspect(|_| self.replacement_checkpoint_at("otc_capture", false))
                .filter(|route| {
                    batch.announce_source_exclusion != Some(route.peer)
                        && otc_egress_blocked(route, local_role)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // Validate the trust boundary before consuming any durable pending
        // state (OTC diagnostics or the rejected-route overlay). A failed
        // precommit leaves those structures intact for the retry.
        let has_candidate_route_payload = has_pcb_otc
            || !batch.unicast.announce.is_empty()
            || !batch.unicast_withdrawals().is_empty()
            || !batch.flowspec_announce.is_empty()
            || batch.departure_withdrawals.is_some()
            || !batch.flowspec_withdraw.is_empty()
            || !batch.evpn_announce.is_empty()
            || !batch.evpn_withdraw.is_empty()
            || !batch.bgpls_announce.is_empty()
            || !batch.bgpls_withdraw.is_empty()
            || !batch.vpn_announce.is_empty()
            || !batch.vpn_withdraw.is_empty()
            || !batch.labeled_announce.is_empty()
            || !batch.labeled_withdraw.is_empty()
            || !batch.rtc_announce.is_empty()
            || !batch.rtc_withdraw.is_empty();
        let exact_export_snapshot = if has_candidate_route_payload {
            let Some(encoder) = self.peer_export_encoders.get(&peer) else {
                warn!(%peer, "route-bearing outbound update has no exact export encoder — refusing Adj-RIB-Out commit");
                batch.retire_with(
                    &mut || self.replacement_checkpoint(false),
                    #[cfg(test)]
                    retirement_observer.as_deref(),
                );
                super::retire_hash_set(&mut group_prior, &mut || {
                    self.replacement_checkpoint(false);
                });
                self.replacement_checkpoint(true);
                return self.outbound_commit_failed(
                    peer,
                    OutboundCommitFailure::Refused(OutboundCommitRefusal::MissingEncoder),
                );
            };
            // Add-Path key planning's snapshot, so planning and this
            // commit's probes see one profile even if the session publishes
            // a new one in between.
            Some(
                batch
                    .exact_export_snapshot
                    .take()
                    .filter(|snapshot| snapshot.owner_id() == encoder.owner_id())
                    .unwrap_or_else(|| encoder.snapshot()),
            )
        } else {
            None
        };

        let suppressed = exact_export_snapshot.as_ref().is_some_and(|snapshot| {
            self.suppress_equivalent_unicast_actions(
                peer,
                &mut batch,
                snapshot.as_ref(),
                group_stage,
            )
        });
        if (has_pcb_otc
            || suppressed
            || held_policy_suppressed
            || (batch.evpn_complete_feed.is_some() && !has_candidate_route_payload))
            && batch.unicast.announce.is_empty()
            && batch.unicast_withdrawals().is_empty()
            && batch.end_of_rib.is_empty()
            && batch.refresh_markers.is_empty()
            && batch.flowspec_announce.is_empty()
            && batch.departure_withdrawals.is_none()
            && batch.flowspec_withdraw.is_empty()
            && batch.evpn_announce.is_empty()
            && batch.evpn_withdraw.is_empty()
            && batch.bgpls_announce.is_empty()
            && batch.bgpls_withdraw.is_empty()
            && batch.vpn_announce.is_empty()
            && batch.vpn_withdraw.is_empty()
            && batch.labeled_announce.is_empty()
            && batch.labeled_withdraw.is_empty()
            && batch.rtc_announce.is_empty()
            && batch.rtc_withdraw.is_empty()
            && match otc_reconcile_prefixes {
                Some(prefixes) => {
                    !self.pending_otc_blocked.get(&peer).is_some_and(|pending| {
                        pending.keys().any(|(prefix, _)| {
                            self.replacement_checkpoint(false);
                            !prefixes.contains(prefix)
                        })
                    }) && !batch.otc_blocked.iter().chain(&backstop_otc).any(|route| {
                        self.replacement_checkpoint(false);
                        prefixes.contains(&route.prefix)
                            && (self
                                .peer_otc_blocked
                                .get(&peer)
                                .and_then(|current| current.get(&route.prefix))
                                .is_none_or(|paths| !paths.contains(&route.path_id))
                                || self.pending_otc_blocked.get(&peer).is_some_and(|pending| {
                                    pending.contains_key(&(route.prefix, route.path_id))
                                }))
                    })
                }
                None => !self.pending_otc_blocked.contains_key(&peer),
            }
        {
            // A fully suppressed envelope is a successful no-op commit. Like
            // the successful enqueue tail below, it needs no forced readiness
            // service: the suppression scan and these retires already run a
            // budgeted checkpoint per route, which serves readiness whenever
            // the budget elapses. Forcing only serves earlier.
            let complete = batch.evpn_complete_feed.take();
            let completed =
                complete.is_none_or(|seal| self.complete_evpn_feed_admitted(peer, seal, 0));
            if completed && let Some(prefixes) = otc_reconcile_prefixes {
                self.reconcile_peer_otc_blocked(
                    peer,
                    prefixes,
                    batch.take_otc_diagnostics(backstop_otc),
                );
            }

            batch.retire_with(
                &mut || self.replacement_checkpoint(false),
                #[cfg(test)]
                retirement_observer.as_deref(),
            );
            super::retire_hash_set(&mut group_prior, &mut || self.replacement_checkpoint(false));
            return if completed {
                if eligible_was_caught_up && self.selection_resync_held(peer) {
                    self.set_selection_partial_caught_up(peer, true);
                }
                Ok(false)
            } else {
                self.outbound_commit_failed(
                    peer,
                    OutboundCommitFailure::Refused(OutboundCommitRefusal::EvpnRecovery),
                )
            };
        }
        // Admission (`crate::outbound_credit`): an operation's envelope fills
        // its reserved slot; a complete EVPN feed sent outside one is its own
        // one-envelope operation; an envelope with private rows needs credit.
        // A sparse renewal seal (owned EVPN only) rides an ordinary delta.
        let admission = if self.export_reload_held(peer) {
            Err(super::outbound_credit::CREDIT_REFUSAL)
        } else if let Some(slot) = batch.slot.take() {
            Ok(LadderAdmission::Slot(slot))
        } else if batch
            .evpn_complete_feed
            .as_ref()
            .is_some_and(|seal| !seal.is_sparse_renewal())
        {
            self.begin_outbound_operation(peer, 1).map(|mut operation| {
                LadderAdmission::Slot(operation.slot().expect("one slot reserved"))
            })
        } else {
            let credit = if batch.departure_withdrawals.is_none()
                && batch.staged_private_rows(self, peer) == 0
            {
                Ok(None)
            } else {
                self.admit_ordinary_credit(peer, || {
                    batch.closing_admissible(self.private_families(peer))
                })
            };
            credit.and_then(|credit| {
                tx.try_reserve()
                    .map(|permit| LadderAdmission::Ordinary { permit, credit })
                    .map_err(|_| OutboundCommitFailure::WriterUnavailable)
            })
        };
        let admission = match admission {
            Ok(admission) => admission,
            Err(failure) => {
                if self.held_policy_retry_parked(peer)
                    && !self.refused_blackholes(peer, &batch).is_empty()
                {
                    self.set_held_policy_resync_due(peer, true);
                }
                batch.retire_with(
                    &mut || self.replacement_checkpoint(false),
                    #[cfg(test)]
                    retirement_observer.as_deref(),
                );
                super::retire_hash_set(&mut group_prior, &mut || {
                    self.replacement_checkpoint(false);
                });
                self.replacement_checkpoint(true);
                return self.outbound_commit_failed(peer, failure);
            }
        };
        let otc_reconcile = batch.take_otc_diagnostics(backstop_otc);
        // Partial admission cannot fall back to unknown OLD while selection
        // keeps ordinary rows frozen. Reserve before another family advances
        // its admission; the later reservation only sees a filtered subset.
        let mut held_proof_reserved = false;
        // A proofless partial admission: only the rows this witness proves
        // are committed, and everything else stays owed. `covered` is true
        // only when the whole refused envelope was proven already applied or
        // absent, so no duty was left behind.
        let mut held_admission_partial = false;
        let mut held_admission_covered = false;
        let mut held_admission_new_keys: Option<crate::fast_hash::FastSet<(Prefix, u32)>> = None;
        let mut held_admission_expected: Option<crate::fast_hash::FastSet<(Prefix, u32)>> = None;
        let mut withdrawals_only = false;
        let mut live_families = [false; 2];
        // Also cover ordinary sends after selection opens, and a CURRENT
        // page while the other family is still sweeping OLD. A withdrawal
        // alone does not grow the record.
        // Likewise while a client's first table goes out in pages: the record
        // alone names the rows they sent, and the release of its other family
        // is an ordinary send.
        let protect_old = self.held_policy_needs_old(peer)
            || (batch.on_proof_refusal == OnReservationRefusal::ContinueWithFallback
                && self.is_initial_member_replay(peer));
        // A paged table that stopped leaves a resync behind, and so does a
        // missed send. The rows the record names and the table no longer has
        // may be named nowhere else.
        let resync_owes = !protect_old
            && batch.on_proof_refusal == OnReservationRefusal::ContinueWithFallback
            && (self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer));
        // Without a record, a resync or a replay still settles the families
        // that are not held, as it does after the release.
        let staged_change = group_stage.is_some_and(|stage| {
            !stage.deltas.is_empty()
                || !stage.lane_deltas.is_empty()
                || !stage.rs_transitions.is_empty()
        });
        let without_record = (!protect_old)
            .then(|| self.released_without_record(peer, &mut batch, staged_change))
            .flatten();
        if (protect_old
            || (self.selection_resync_held(peer)
                && without_record.is_none()
                && !batch.held_policy_release_page
                && (self.grouped_member_of(peer).is_some()
                    || self.private_common_admission_incomplete(peer))))
            && (!batch.unicast.announce.is_empty()
                || !batch.unicast_withdrawals().is_empty()
                || !batch.vpn_announce.is_empty()
                || !batch.vpn_withdraw.is_empty())
        {
            use super::update_groups::admitted_recovery::Key;
            if let Some(proof) = self.pending_group_admitted.get(&peer) {
                let empty = proof.is_empty();
                let on_refusal = if protect_old || resync_owes {
                    OnReservationRefusal::StopBeforeSend
                } else {
                    batch.on_proof_refusal
                };
                let candidates = batch
                    .unicast
                    .announce
                    .iter()
                    .map(|route| {
                        (batch.announce_source_exclusion != Some(route.peer))
                            .then_some(Key::Unicast(route.prefix, route.path_id))
                    })
                    .chain(batch.vpn_announce.iter().map(|route| {
                        let key = route.key();
                        Some(Key::Vpn(key.nlri_key, key.path_id))
                    }));
                if empty {
                    self.prepare_empty_group_recovery_admission(peer, candidates.clone());
                }
                let known = fresh_positions(
                    fresh_unicast.as_ref(),
                    &self.pending_group_admitted,
                    peer,
                    &batch.unicast.announce,
                );
                match self.with_summary_recovery_ledger(None, |ledger, _, readiness, live| {
                    let mut checkpoint = |force| {
                        super::checkpoint_with_summary_reader(readiness, None, force, live);
                    };
                    if let Some(positions) = known {
                        return ledger.reserve_fresh_with_checkpoint(
                            peer,
                            batch
                                .unicast
                                .announce
                                .iter()
                                .zip(positions)
                                .filter(|(route, _)| {
                                    batch.announce_source_exclusion != Some(route.peer)
                                })
                                .map(|(route, position)| {
                                    (
                                        Key::Unicast(route.prefix, route.path_id),
                                        fresh_position(route, *position),
                                    )
                                }),
                            on_refusal,
                            &mut checkpoint,
                        );
                    }
                    ledger.reserve_admitted_with_checkpoint(
                        peer,
                        candidates
                            .inspect(|_| {
                                super::checkpoint_with_summary_reader(readiness, None, false, live);
                            })
                            .flatten(),
                        on_refusal,
                        &mut checkpoint,
                    )
                }) {
                    Ok(true) => held_proof_reserved = true,
                    Ok(false) => {}
                    Err(error) => {
                        // A refused page parks a resync that has not run yet
                        // and may withdraw a deleted blackhole. Once parked,
                        // it stays so: page and resync would take turns.
                        let resync_due = batch.held_policy_release_page
                            && self.dirty_peers.contains(&peer)
                            && !self.selection_partial_caught_up(peer)
                            && !self.held_policy_retry_parked(peer);
                        self.set_held_policy_resync_due(peer, resync_due);
                        self.record_group_recovery_refusal(peer, error, false);
                        let mut stop = protect_old;
                        if protect_old || resync_owes {
                            // The sweep of the old policy withdraws the other
                            // rows, but a hold does not keep a blackhole back.
                            let withdraw = if resync_owes {
                                self.recorded_withdrawals(peer, &batch)
                            } else {
                                self.refused_blackholes(peer, &batch)
                            };
                            withdrawals_only = !withdraw.is_empty();
                            if withdrawals_only {
                                // Withdrawing needs no room, and makes some. The
                                // rest of the envelope stays owed.
                                let only = OutboundCommitBatch {
                                    withdraw,
                                    ..OutboundCommitBatch::default()
                                };
                                std::mem::replace(&mut batch, only).retire_with(
                                    &mut || self.replacement_checkpoint(false),
                                    #[cfg(test)]
                                    retirement_observer.as_deref(),
                                );
                                shared_unicast_precommit = None;
                                fresh_unicast = None;
                                held_proof_reserved = true;
                                stop = false;
                            } else if resync_owes {
                                stop = !self.owe_recorded_withdrawals(peer, error);
                            }
                        }
                        if stop {
                            batch.retire_with(
                                &mut || self.replacement_checkpoint(false),
                                #[cfg(test)]
                                retirement_observer.as_deref(),
                            );
                            super::retire_hash_set(&mut group_prior, &mut || {
                                self.replacement_checkpoint(false);
                            });
                            return self.outbound_commit_failed(
                                peer,
                                OutboundCommitFailure::Refused(
                                    OutboundCommitRefusal::SelectionGate,
                                ),
                            );
                        }
                        if batch.on_proof_refusal == OnReservationRefusal::StopBeforeSend {
                            return Ok(false);
                        }
                    }
                }
            }
            if !held_proof_reserved && batch.clean_sibling_delta {
                live_families = [Afi::Ipv4, Afi::Ipv6]
                    .map(|afi| !self.selection_peer_convergence_held(peer, (afi, Safi::Unicast)));
            }
            if !held_proof_reserved {
                self.replacement_checkpoint(true);
                let mut seen = HashSet::with_capacity(batch.unicast_withdrawals().len());
                let mut withdraw = Vec::with_capacity(batch.unicast_withdrawals().len());
                // An exempt source this batch re-announces under another
                // outbound path ID moved rather than left: withdrawing its
                // old key while the announcement is refused would drop it.
                let mut moved = HashSet::new();
                for route in batch.unicast.announce.iter() {
                    self.replacement_checkpoint(false);
                    if let Some(source) =
                        self.exported_local_source(peer, route, &batch.local_sources)
                    {
                        moved.insert((route.prefix, source.path_id));
                    }
                }
                self.replacement_checkpoint(true);
                // Every other withdrawal of an exempt source (delete, expiry,
                // demotion or an export-policy deny) leaves the peer's wire.
                for &(prefix, path_id) in batch.unicast_withdrawals() {
                    self.replacement_checkpoint(false);
                    if live_families[usize::from(matches!(prefix, Prefix::V6(_)))] {
                        if group_prior.contains(&ExactExportKey::Unicast(prefix, path_id))
                            && seen.insert((prefix, path_id))
                        {
                            withdraw.push((prefix, path_id));
                        }
                        continue;
                    }
                    let source = self
                        .adj_ribs_out
                        .get(&peer)
                        .and_then(|rib| rib.local_export_source(&prefix, path_id));
                    if source.is_some_and(|source| {
                        source.deferral_exempt && !moved.contains(&(prefix, source.path_id))
                    }) && seen.insert((prefix, path_id))
                    {
                        withdraw.push((prefix, path_id));
                    }
                }
                // A refused announcement can also implicitly replace a
                // departing exempt source's key, as when a deleted Add-Path
                // rank-1 RTBH path is re-ranked by its sibling. Withdraw that
                // key only while the replacing exempt source provably keeps
                // its own admitted key, so the prefix never loses its
                // blackhole. Provenance, not the prefix index, proves it: a
                // keys-only handoff retires bodies but keeps provenance.
                #[cfg(test)]
                let mut visits = 0;
                if let Some(rib) = self.adj_ribs_out.get(&peer) {
                    let mut departures = Vec::new();
                    for route in batch.unicast.announce.iter() {
                        self.replacement_checkpoint(false);
                        #[cfg(test)]
                        {
                            visits += 1;
                        }
                        let (prefix, path_id) = (route.prefix, route.path_id);
                        let departing =
                            rib.local_export_source(&prefix, path_id)
                                .is_some_and(|old| {
                                    old.deferral_exempt && !moved.contains(&(prefix, old.path_id))
                                });
                        if !departing {
                            continue;
                        }
                        if let Some(new) =
                            self.exported_local_source(peer, route, &batch.local_sources)
                        {
                            departures.push((prefix, path_id, new.path_id));
                        }
                    }
                    if !departures.is_empty() {
                        let mut prefixes: HashSet<_> =
                            departures.iter().map(|&(prefix, _, _)| prefix).collect();
                        let mut held = HashSet::new();
                        for (&(prefix, _), source) in rib.local_export_sources() {
                            self.replacement_checkpoint(false);
                            #[cfg(test)]
                            {
                                visits += 1;
                            }
                            if source.deferral_exempt && prefixes.contains(&prefix) {
                                held.insert((prefix, source.path_id));
                            }
                        }
                        for &(prefix, path_id, replacement) in &departures {
                            self.replacement_checkpoint(false);
                            if held.contains(&(prefix, replacement))
                                && seen.insert((prefix, path_id))
                            {
                                withdraw.push((prefix, path_id));
                            }
                        }
                        super::retire_hash_set(&mut held, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_hash_set(&mut prefixes, &mut || {
                            self.replacement_checkpoint(false);
                        });
                    }
                    super::retire_vec(&mut departures, &mut || self.replacement_checkpoint(false));
                }
                #[cfg(test)]
                {
                    self.refused_replacement_salvage_visits += visits;
                }
                super::retire_hash_set(&mut moved, &mut || self.replacement_checkpoint(false));
                super::retire_hash_set(&mut seen, &mut || self.replacement_checkpoint(false));
                // A family this resync itself holds may admit a key the
                // refused proof cannot name. The witness is O(1) per
                // candidate and never scans the peer's other rows: a
                // positive is exact current-writer provenance, and a
                // negative is either the family's whole admitted receipt
                // equal to its local provenance or its host receipt equal
                // to the local host provenance. Anything else is unknown
                // and stays owed.
                let held_families = self.held_admission_unicast_families(peer);
                let mut admitted_announce = Vec::new();
                let mut admitted_actions = Vec::new();
                let mut admitted_new_keys = crate::fast_hash::FastSet::default();
                let mut admitted_sources = Vec::new();
                let mut admitted_expected = crate::fast_hash::FastSet::default();
                let mut candidate_refused = false;
                if held_families[0] || held_families[1] || live_families.contains(&true) {
                    for (index, (route, action)) in batch
                        .unicast
                        .announce
                        .iter()
                        .zip(batch.unicast.next_hop_override.iter())
                        .enumerate()
                    {
                        self.replacement_checkpoint(false);
                        if batch.announce_source_exclusion == Some(route.peer) {
                            continue;
                        }
                        let slot = usize::from(matches!(route.prefix, Prefix::V6(_)));
                        let admitted =
                            if live_families[slot] {
                                // group_prior is the admitted pre-stage view, not
                                // the group's already advanced desired table.
                                Some(group_prior.contains(&ExactExportKey::Unicast(
                                    route.prefix,
                                    route.path_id,
                                )))
                            } else if held_families[slot] {
                                #[cfg(test)]
                                super::slice_timing::record_work("held_admission_witness_key", 1);
                                self.refusal_unicast_key_admitted(peer, route.prefix, route.path_id)
                            } else {
                                None
                            };
                        match admitted {
                            Some(false) => {
                                if self.initial_group_admitted_counts(peer).is_some() {
                                    if admitted_new_keys.is_empty() {
                                        admitted_new_keys.reserve(batch.unicast.announce.len());
                                    }
                                    admitted_new_keys.insert((route.prefix, route.path_id));
                                }
                            }
                            Some(true) => {
                                if !live_families[slot]
                                    && !self.refusal_present_update_needed(
                                        peer,
                                        route,
                                        action.as_ref(),
                                        &batch,
                                        index,
                                        staged_change,
                                    )
                                {
                                    // The exact body and action already on this
                                    // writer's wire, and no missed change for
                                    // its key: no re-announcement.
                                    continue;
                                }
                            }
                            None => {
                                // The release sends all of a held family, so
                                // a change in it costs no pass now.
                                candidate_refused |=
                                    !(batch.clean_sibling_delta && held_families[slot]);
                                continue;
                            }
                        }
                        if admitted_announce.is_empty() {
                            // Reserve before the first accepted row: no later
                            // insertion copies a growing batch between checkpoints,
                            // and a retry with no accepted rows allocates nothing.
                            let bound = batch.unicast.announce.len();
                            admitted_announce.reserve_exact(bound);
                            admitted_actions.reserve_exact(bound);
                            if !batch.unicast.received_source_path_ids.is_empty() {
                                admitted_sources.reserve_exact(bound);
                            }
                            admitted_expected.reserve(bound);
                        }
                        if !admitted_expected.insert((route.prefix, route.path_id)) {
                            // One envelope names each key once.
                            continue;
                        }
                        admitted_announce.push(route.clone());
                        admitted_actions.push(action.clone());
                        if let Some(&source) = batch.unicast.received_source_path_ids.get(index) {
                            admitted_sources.push(source);
                        }
                    }
                } else if !batch.unicast.announce.is_empty()
                    || !batch.unicast_withdrawals().is_empty()
                {
                    // The batch carries unicast the resync does not hold:
                    // proving absence at this seam would bypass the ordinary
                    // admission path for a family that was never parked.
                    candidate_refused = true;
                }
                // A same-key announcement wins over a withdrawal in one
                // envelope: a backstop or overlay withdrawal must not strand
                // the blackhole this commit re-announces.
                if !admitted_expected.is_empty() {
                    withdraw.retain(|(prefix, path_id)| {
                        self.replacement_checkpoint(false);
                        !admitted_expected.contains(&(*prefix, *path_id))
                    });
                }
                // Every other duty of the refused envelope stays owed: an
                // unchanged proof is required for markers and other families.
                let other_duty = !batch.vpn_announce.is_empty()
                    || !batch.vpn_withdraw.is_empty()
                    || !batch.flowspec_announce.is_empty()
                    || !batch.flowspec_withdraw.is_empty()
                    || batch.departure_withdrawals.is_some()
                    || !batch.evpn_announce.is_empty()
                    || !batch.evpn_withdraw.is_empty()
                    || batch.evpn_complete_feed.is_some()
                    || !batch.bgpls_announce.is_empty()
                    || !batch.bgpls_withdraw.is_empty()
                    || !batch.labeled_announce.is_empty()
                    || !batch.labeled_withdraw.is_empty()
                    || !batch.rtc_announce.is_empty()
                    || !batch.rtc_withdraw.is_empty()
                    || !batch.end_of_rib.is_empty()
                    || !batch.refresh_markers.is_empty();
                let salvaged: HashSet<_> = withdraw.iter().copied().collect();
                let unproven_withdrawal = batch.unicast_withdrawals().iter().any(|key| {
                    self.replacement_checkpoint(false);
                    !salvaged.contains(key) && !admitted_expected.contains(key)
                });
                let fully_covered = !candidate_refused
                    && !other_duty
                    && !unproven_withdrawal
                    && (self.initial_group_admitted_counts(peer).is_some()
                        || (batch.clean_sibling_delta
                            && admitted_expected.iter().all(|(prefix, _)| {
                                live_families[usize::from(matches!(prefix, Prefix::V6(_)))]
                            })));
                if admitted_announce.is_empty() && withdraw.is_empty() {
                    super::retire_vec(&mut withdraw, &mut || self.replacement_checkpoint(false));
                    batch.retire_with(
                        &mut || self.replacement_checkpoint(false),
                        #[cfg(test)]
                        retirement_observer.as_deref(),
                    );
                    super::retire_hash_set(&mut group_prior, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    if fully_covered {
                        // Nothing this envelope owed is left unapplied, so the
                        // caller may settle the resync it could not prove.
                        if eligible_was_caught_up && self.selection_resync_held(peer) {
                            self.set_selection_partial_caught_up(peer, true);
                        }
                        return Ok(false);
                    }
                    return self.outbound_commit_failed(
                        peer,
                        OutboundCommitFailure::Refused(OutboundCommitRefusal::SelectionGate),
                    );
                }
                // Commit only the proven rows and salvaged withdrawals.
                // Unknown rows, unproven withdrawals, markers and other
                // families stay owed by the refused batch.
                if !admitted_new_keys.is_empty()
                    && self.initial_group_admitted_counts(peer).is_none()
                {
                    // The final receipt advances from this captured count
                    // set. Refuse before the limiter or wire state moves
                    // when new keys were admitted without one.
                    super::retire_vec(&mut withdraw, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    batch.retire_with(
                        &mut || self.replacement_checkpoint(false),
                        #[cfg(test)]
                        retirement_observer.as_deref(),
                    );
                    super::retire_hash_set(&mut group_prior, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut admitted_new_keys, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut admitted_expected, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    return self.outbound_commit_failed(
                        peer,
                        OutboundCommitFailure::Refused(OutboundCommitRefusal::SelectionGate),
                    );
                }
                let mut local_sources = crate::fast_hash::FastMap::with_capacity_and_hasher(
                    admitted_expected.len().min(batch.local_sources.len()),
                    crate::fast_hash::FastState::default(),
                );
                for key in &admitted_expected {
                    self.replacement_checkpoint(false);
                    if let Some(source) = batch.local_sources.get(key) {
                        local_sources.insert(*key, *source);
                    }
                }
                let mut refused = std::mem::replace(
                    &mut batch,
                    OutboundCommitBatch {
                        unicast: AlignedUnicastPayload {
                            announce: admitted_announce.into(),
                            next_hop_override: admitted_actions.into(),
                            received_source_path_ids: admitted_sources,
                        },
                        local_sources,
                        announce_source_exclusion: None,
                        withdraw,
                        ..OutboundCommitBatch::default()
                    },
                );
                refused.retire_with(
                    &mut || self.replacement_checkpoint(false),
                    #[cfg(test)]
                    retirement_observer.as_deref(),
                );
                shared_unicast_precommit = None;
                fresh_unicast = None;
                held_admission_partial = true;
                held_admission_covered = fully_covered;
                held_admission_new_keys = Some(admitted_new_keys);
                held_admission_expected = Some(admitted_expected);
            }
        }
        // The basis of a clean regroup's seal, which stands in for a proof.
        let evpn_clean_regroup = batch
            .evpn_complete_feed
            .as_ref()
            .and_then(|seal| seal.clean_regroup().cloned());
        if !self.reserve_evpn_recovery_admission(
            peer,
            &mut batch.evpn_announce,
            &mut batch.evpn_withdraw,
            evpn_clean_regroup.is_some(),
        ) {
            batch.retire_with(
                &mut || self.replacement_checkpoint(false),
                #[cfg(test)]
                retirement_observer.as_deref(),
            );
            super::retire_hash_set(&mut group_prior, &mut || self.replacement_checkpoint(false));
            return self.outbound_commit_failed(
                peer,
                OutboundCommitFailure::Refused(OutboundCommitRefusal::EvpnRecovery),
            );
        }
        let evpn_clean_replay = batch
            .evpn_complete_feed
            .as_ref()
            .is_some_and(super::evpn_recovery::EvpnFeedSeal::is_clean_replay);
        // Retain the existing Arc and slow-path candidate-key vector for the
        // original reservation bound; no route body or OLD proof is copied.
        let common_unicast_candidates = Arc::clone(&batch.unicast.announce);
        // Only a `LOCAL_PEER` route has a local export source. Every later
        // `announce` is a subset of this one, so a shared group emission
        // without one needs no per-row provenance scan.
        let announce_may_hold_local = !group_stage.is_some_and(|stage| {
            Arc::ptr_eq(&batch.unicast.announce, &stage.shared_announce)
                && !stage.shared_announce_has_local()
        });
        let mut common_probe_input = None;
        let OutboundCommitBatch {
            otc_blocked: _,
            unicast:
                AlignedUnicastPayload {
                    mut announce,
                    mut next_hop_override,
                    mut received_source_path_ids,
                },
            local_sources,
            unicast_otc_prechecked,
            defer_grouped_refresh_prior,
            force_unicast_replay: _,
            clean_sibling_delta: _,
            complete,
            on_proof_refusal,
            held_policy_release_page,
            staged_departure_group,
            announce_source_exclusion,
            mut shared_group_encode,
            // Taken above for this commit's probes.
            exact_export_snapshot: _,
            // Taken at entry, with the payload it describes.
            fresh_unicast: _,
            shared_withdraw,
            withdraw,
            end_of_rib,
            refresh_markers,
            mut flowspec_announce,
            mut flowspec_withdraw,
            departure_withdrawals,
            mut evpn_announce,
            mut evpn_withdraw,
            evpn_complete_feed,
            mut bgpls_announce,
            mut bgpls_withdraw,
            mut vpn_announce,
            mut vpn_withdraw,
            vpn_member_stage,
            mut labeled_announce,
            mut labeled_withdraw,
            mut rtc_announce,
            mut rtc_withdraw,
            // Taken at admission above.
            slot: _,
        } = batch;
        let mut withdraw = match shared_withdraw.as_deref() {
            Some(shared) => {
                debug_assert_eq!(withdraw, []);
                Cow::Borrowed(shared)
            }
            None => Cow::Owned(withdraw),
        };

        // A grouped member's unicast advertised state is group-owned
        // (design §2: NO per-peer unicast storage) — skip the per-peer
        // unicast commit and synthesize its gauge from the group table.
        // Same for VPN when the member's group stages VPN (non-RTC
        // groups, v2 slice 1). Other families always commit per peer.
        let grouped_unicast_count = self.grouped_advertised_count(peer);
        // Plain untagged, unrejected and unlimited emitters already resolved
        // source exclusion. Their withdrawals need no per-member prior set.
        // An rs-control member counts as untagged on a clean shared pass
        // whose priors carry no control community for its RS ASN: building
        // that set per member made a burst of N peer downs cost
        // N x members x withdrawals hash work.
        let plain_withdraws_prechecked = self
            .grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid))
            .is_some_and(|group| !group.per_client_best)
            && self.peer_rs_control.get(&peer).is_none_or(|&rs_asn| {
                shared_unicast_precommit
                    .as_ref()
                    .is_some_and(|precommit| precommit.lazy_group_prior.is_some())
                    && group_stage.is_some_and(|stage| stage.prior_untagged_for(rs_asn))
            })
            && !self.peer_unexportable.contains_key(&peer)
            && !self.outbound_prefix_limits.contains_key(&peer);
        let mut capture_refresh_prior =
            defer_grouped_refresh_prior && grouped_unicast_count.is_some() && !withdraw.is_empty();
        if grouped_unicast_count.is_some()
            && !withdraw.is_empty()
            && !plain_withdraws_prechecked
            && !self.pending_group_admitted.contains_key(&peer)
            && let Some(lazy) = shared_unicast_precommit
                .as_ref()
                .and_then(|precommit| precommit.lazy_group_prior)
        {
            group_prior.extend(materialize_clean_group_prior(self, lazy));
        }

        // Final RFC 9234 check before advertised-state commit. Per-client best
        // has also used the same predicate to choose an eligible alternate.
        if role_blocks_otc
            && !unicast_otc_prechecked
            && announce
                .iter()
                .inspect(|_| self.replacement_checkpoint_at("otc_commit", false))
                .any(|route| {
                    announce_source_exclusion != Some(route.peer)
                        && otc_egress_blocked(route, local_role)
                })
        {
            let per_client_best_member = self
                .grouped_member_of(peer)
                .and_then(|gid| self.group_ribs.get(&gid))
                .is_some_and(|group| group.per_client_best);
            debug_assert!(
                grouped_unicast_count.is_none() || per_client_best_member,
                "single-best group staging must reject OTC before its shared table commit; \
                 per-client-best group rows still pass the final egress check"
            );
            if per_client_best_member
                && !self.pending_group_admitted.contains_key(&peer)
                && let Some(lazy) = shared_unicast_precommit
                    .as_ref()
                    .and_then(|precommit| precommit.lazy_group_prior)
            {
                group_prior.extend(materialize_clean_group_prior(self, lazy));
            }
            let mut permitted = Vec::with_capacity(announce.len());
            let mut permitted_next_hops = Vec::with_capacity(next_hop_override.len());
            let mut permitted_sources = Vec::with_capacity(received_source_path_ids.len());
            // Preserve the caller's withdrawal order while making duplicate
            // detection constant-time for large policy reload/resync batches.
            let mut withdrawn_keys: HashSet<(Prefix, u32)> = withdraw
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .copied()
                .collect();
            // `announce` is a shared slice, so the permitted subset has to be
            // copied into a fresh one; blocked routes are inspected in place
            // and never cloned.
            for (index, (route, next_hop)) in announce
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .zip(
                    next_hop_override
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false)),
                )
                .enumerate()
            {
                self.replacement_checkpoint(false);
                if announce_source_exclusion == Some(route.peer) {
                    // Keep the shared slice aligned; transport suppresses
                    // this route before encoding for this member.
                    permitted.push(route.clone());
                    permitted_next_hops.push(next_hop.clone());
                    if let Some(&source) = received_source_path_ids.get(index) {
                        permitted_sources.push(source);
                    }
                } else if otc_egress_blocked(route, local_role) {
                    // Complete proof excludes virgin blocked slots. An
                    // exhausted common-family recovery uses the conservative
                    // legacy duty until that receiver settles.
                    let key = crate::update::ExactExportKey::Unicast(route.prefix, route.path_id);
                    // The check below drops the withdrawal of a refused route,
                    // which is then no longer refused.
                    if (self.admitted_outside_private_table(peer, &key, &group_prior)
                        || (self.peer_unexportable.get(&peer))
                            .is_some_and(|refused| refused.contains(&key))
                        || self
                            .adj_ribs_out
                            .get(&peer)
                            .and_then(|rib_out| rib_out.get(&route.prefix, route.path_id))
                            .is_some())
                        && withdrawn_keys.insert((route.prefix, route.path_id))
                    {
                        withdraw.to_mut().push((route.prefix, route.path_id));
                    }
                } else {
                    permitted.push(route.clone());
                    permitted_next_hops.push(next_hop.clone());
                    if let Some(&source) = received_source_path_ids.get(index) {
                        permitted_sources.push(source);
                    }
                }
            }
            announce = permitted.into();
            next_hop_override = permitted_next_hops.into();
            received_source_path_ids = permitted_sources;
            // The permitted subset is member-specific, so the group's
            // pre-encoded bytes no longer describe this envelope.
            shared_group_encode = None;
        }

        // A route rejected on an earlier pass was never advertised (or its
        // prior advertisement was withdrawn by that transition). Suppress a
        // later ordinary withdrawal for the same identity and retire the
        // sparse rejection entry. This runs before deciding whether the
        // envelope is route-bearing, so a rejected-only withdrawal needs no
        // transport snapshot or empty wire message.
        let mut overlay_changes = HashMap::new();
        let mut exact_rejections = Vec::new();
        // Without a rejected key every call below is a no-op; skip the
        // per-withdrawal hashing that each member of a pass would repeat.
        if let Some(rejected) = self
            .peer_unexportable
            .get(&peer)
            .filter(|rejected| !rejected.is_empty())
        {
            let rejected = Some(rejected);
            withdraw.to_mut().retain(|(prefix, path_id)| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::Unicast(*prefix, *path_id),
                    ExactOverlayChange::Withdrawn,
                )
            });
            flowspec_withdraw.retain(|key| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::FlowSpec(key.clone()),
                    ExactOverlayChange::Withdrawn,
                )
            });
            evpn_withdraw.retain(|key| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::Evpn(*key),
                    ExactOverlayChange::Withdrawn,
                )
            });
            bgpls_withdraw.retain(|key| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::BgpLs(key.clone()),
                    ExactOverlayChange::Withdrawn,
                )
            });
            vpn_withdraw.retain(|key| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::Vpn(key.clone()),
                    ExactOverlayChange::Withdrawn,
                )
            });
            labeled_withdraw.retain(|key| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::Labeled(*key),
                    ExactOverlayChange::Withdrawn,
                )
            });
            rtc_withdraw.retain(|key| {
                !stage_exact_export_overlay_change(
                    rejected,
                    &mut overlay_changes,
                    crate::update::ExactExportKey::Rtc(key.clone()),
                    ExactOverlayChange::Withdrawn,
                )
            });
        }

        let has_candidate_announcement_payload = !announce.is_empty()
            || !flowspec_announce.is_empty()
            || !evpn_announce.is_empty()
            || !bgpls_announce.is_empty()
            || !vpn_announce.is_empty()
            || !labeled_announce.is_empty()
            || !rtc_announce.is_empty();
        if let Some(snapshot) = exact_export_snapshot.as_ref()
            && has_candidate_announcement_payload
        {
            use crate::update::{ExactExportCandidate, ExactExportKey};

            #[cfg(feature = "bench-internals")]
            let bench_exact_started = bench_per_client_best_resync.then(std::time::Instant::now);
            let family_lengths = [
                announce.len(),
                flowspec_announce.len(),
                evpn_announce.len(),
                bgpls_announce.len(),
                vpn_announce.len(),
                labeled_announce.len(),
                rtc_announce.len(),
            ];
            // Ordinary clean update-group members receive Arc clones of one
            // shared unicast payload. A compatible target first proves the
            // cached cohort's largest successful message: monotone ceiling
            // acceptance then proves every shorter route without allocating
            // or scanning a routes-long result vector for each member. A
            // failed maximum falls back to the full cached-length vector so
            // individual rejected routes remain exact. Mixed-family
            // envelopes stay on the ordinary batch path so result ordering
            // remains unchanged.
            let has_non_unicast_payload = !flowspec_announce.is_empty()
                || !flowspec_withdraw.is_empty()
                || !evpn_announce.is_empty()
                || !evpn_withdraw.is_empty()
                || !bgpls_announce.is_empty()
                || !bgpls_withdraw.is_empty()
                || !vpn_announce.is_empty()
                || !vpn_withdraw.is_empty()
                || !labeled_announce.is_empty()
                || !labeled_withdraw.is_empty()
                || !rtc_announce.is_empty()
                || !rtc_withdraw.is_empty();
            let cache_eligible = !announce.is_empty()
                && !has_non_unicast_payload
                && shared_unicast_precommit.is_some();
            let maximum_fast_path_eligible = cache_eligible
                && (defer_grouped_refresh_prior
                    || shared_unicast_precommit
                        .as_ref()
                        .is_some_and(|precommit| precommit.lazy_group_prior.is_some()))
                && !self.peer_unexportable.contains_key(&peer);
            #[cfg(test)]
            let maximum_fast_path_eligible =
                maximum_fast_path_eligible && !self.test_force_exact_export_slow_path;
            let reused_maximum = maximum_fast_path_eligible
                .then(|| {
                    shared_unicast_precommit.as_mut().and_then(|precommit| {
                        precommit.probe_cache.reuse_grouped_exact_export_maximum(
                            precommit.group_id,
                            &announce,
                            &next_hop_override,
                            snapshot.as_ref(),
                        )
                    })
                })
                .flatten()
                .and_then(Result::ok);
            // The members of a VPN group that share one payload prove it the
            // same way, from an equal member's probes of this pass.
            let shared_vpn_stage = vpn_member_stage.filter(|member| {
                !vpn_announce.is_empty()
                    && family_lengths.iter().sum::<usize>() == vpn_announce.len()
                    && member.announces_all(&vpn_announce)
                    && !self.peer_unexportable.contains_key(&peer)
            });
            #[cfg(test)]
            let shared_vpn_stage =
                shared_vpn_stage.filter(|_| !self.test_force_exact_export_slow_path);
            let reused_maximum = reused_maximum.or_else(|| {
                shared_vpn_stage.and_then(|member| member.reuse_probe(snapshot.as_ref()))
            });
            #[cfg(any(test, feature = "bench-internals"))]
            let reused_rows = announce.len() + vpn_announce.len();
            if reused_maximum.is_some() {
                #[cfg(any(test, feature = "bench-internals"))]
                {
                    self.adj_rib_out_commit_stats.exact_probe_cache_reuses = self
                        .adj_rib_out_commit_stats
                        .exact_probe_cache_reuses
                        .saturating_add(reused_rows);
                }
            }
            let candidates = if reused_maximum.is_some() {
                Vec::new()
            } else {
                announce
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .zip(
                        next_hop_override
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false)),
                    )
                    .map(|(route, next_hop)| ExactExportCandidate::Unicast {
                        route,
                        next_hop_override: next_hop.as_ref(),
                    })
                    .chain(
                        flowspec_announce
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(ExactExportCandidate::FlowSpec),
                    )
                    .chain(
                        evpn_announce
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(ExactExportCandidate::Evpn),
                    )
                    .chain(
                        bgpls_announce
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(ExactExportCandidate::BgpLs),
                    )
                    .chain(
                        vpn_announce
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(ExactExportCandidate::Vpn),
                    )
                    .chain(
                        labeled_announce
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(ExactExportCandidate::Labeled),
                    )
                    .chain(
                        rtc_announce
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .map(ExactExportCandidate::Rtc),
                    )
                    .collect::<Vec<_>>()
            };
            let reused_results = (!candidates.is_empty() && cache_eligible)
                .then(|| {
                    shared_unicast_precommit.as_mut().and_then(|precommit| {
                        precommit.probe_cache.reuse_grouped_exact_export_ceiling(
                            precommit.group_id,
                            &announce,
                            &next_hop_override,
                            snapshot.as_ref(),
                            &mut || self.replacement_checkpoint(false),
                        )
                    })
                })
                .flatten();
            let mut probe_results = if let Some(results) = reused_results {
                #[cfg(any(test, feature = "bench-internals"))]
                {
                    self.adj_rib_out_commit_stats.exact_probe_cache_reuses = self
                        .adj_rib_out_commit_stats
                        .exact_probe_cache_reuses
                        .saturating_add(candidates.len());
                }
                debug_assert_eq!(results.len(), candidates.len());
                results
            } else if candidates.is_empty() {
                Vec::new()
            } else {
                #[cfg(any(test, feature = "bench-internals"))]
                {
                    self.adj_rib_out_commit_stats.exact_probe_batches = self
                        .adj_rib_out_commit_stats
                        .exact_probe_batches
                        .saturating_add(1);
                    self.adj_rib_out_commit_stats.exact_probe_candidates = self
                        .adj_rib_out_commit_stats
                        .exact_probe_candidates
                        .saturating_add(candidates.len());
                }
                let (results, cardinality_correct) = probe_exact_export_announcements(
                    peer,
                    snapshot.as_ref(),
                    &candidates,
                    &mut || self.replacement_checkpoint(true),
                );
                if let Some(member) = shared_vpn_stage
                    && cardinality_correct
                    && let Some(longest) = results
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .try_fold(0, |longest: usize, result| {
                            result.as_ref().ok().map(|ok| longest.max(ok.encoded_len))
                        })
                {
                    member.keep_probe(snapshot, longest, MAX_SHARED_UNICAST_PROBE_COHORTS);
                }
                if cache_eligible
                    && cardinality_correct
                    && results
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .all(Result::is_ok)
                {
                    let mut encoded_maximum = 0;
                    let encoded_lengths = results
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .filter_map(|result| {
                            result.as_ref().ok().map(|result| {
                                encoded_maximum = encoded_maximum.max(result.encoded_len);
                                result.encoded_len
                            })
                        })
                        .collect();
                    if let Some(precommit) = shared_unicast_precommit.as_mut() {
                        let paced_job = precommit.paced_job;
                        let stored = precommit.probe_cache.store(
                            precommit.group_id,
                            Arc::clone(&announce),
                            Arc::clone(&next_hop_override),
                            Arc::clone(snapshot),
                            ProbeRows::Lengths(encoded_lengths),
                            encoded_maximum,
                            &mut || self.replacement_checkpoint(false),
                        );
                        if !stored {
                            self.note_paced_fallback(
                                paced_job,
                                PacedFallbackCause::ProbeCacheCap,
                                peer,
                            );
                        }
                    }
                }
                results
            };
            #[cfg(feature = "bench-internals")]
            if let Some(started) = bench_exact_started {
                super::bench_support::bench_record_per_client_best_exact(started.elapsed());
            }
            #[cfg(any(test, feature = "bench-internals"))]
            {
                self.adj_rib_out_commit_stats
                    .exact_probe_nonzero_encoded_lengths = self
                    .adj_rib_out_commit_stats
                    .exact_probe_nonzero_encoded_lengths
                    .saturating_add(reused_maximum.as_ref().map_or_else(
                        || {
                            probe_results
                                .iter()
                                .inspect(|_| self.replacement_checkpoint(false))
                                .filter(|result| {
                                    result.as_ref().is_ok_and(|result| result.encoded_len > 0)
                                })
                                .count()
                        },
                        |result| usize::from(result.encoded_len > 0) * reused_rows,
                    ));
            }

            // Successful probes with no rejection overlay need no per-route
            // reconciliation, including initial dumps and private or mixed-
            // family batches. Every candidate is kept and no withdrawal is
            // owed, regardless of prior advertised state or source exclusion.
            // Retain the snapshot for transport's owner/generation fence.
            let fast_path = reused_maximum.is_some()
                || (!candidates.is_empty()
                    && probe_results
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .all(Result::is_ok)
                    && !self.peer_unexportable.contains_key(&peer));
            #[cfg(test)]
            let fast_path = {
                let enabled = fast_path && !self.test_force_exact_export_slow_path;
                if enabled {
                    self.test_exact_export_fast_path_hits =
                        self.test_exact_export_fast_path_hits.saturating_add(1);
                }
                enabled
            };

            if fast_path {
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("exact_probe_retirement_before");
                }
                super::retire_vec(&mut probe_results, &mut || {
                    self.replacement_checkpoint_at("exact_probe_retirement", false);
                });
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("exact_probe_retirement_after");
                }
            } else {
                // Reconciliation may filter this member's announce inventory.
                // A shared encode cell is only valid while every member still
                // carries the identical Arc-backed payload; transport proves
                // profile equivalence, but it cannot recover a route removed
                // here by this member's exact-export ceiling.
                shared_group_encode = None;
                // Keys and prior advertised state are fallback-only. A clean
                // grouped member materializes its staged prior at most once,
                // and only when a failed probe can actually owe a withdrawal.
                #[cfg(test)]
                let prior_work_start = super::slice_timing::checkpoint_count();
                let candidate_keys = candidates
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .map(ExactExportCandidate::key)
                    .collect::<Vec<_>>();
                let source_excluded = candidates
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .map(|candidate| {
                        matches!(
                            candidate,
                            ExactExportCandidate::Unicast { route, .. }
                                if announce_source_exclusion == Some(route.peer)
                        )
                    })
                    .collect::<Vec<_>>();
                let has_probe_failure = probe_results
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .any(Result::is_err);
                let vpn_refresh = defer_grouped_refresh_prior && !vpn_announce.is_empty();
                capture_refresh_prior |=
                    defer_grouped_refresh_prior && !vpn_refresh && has_probe_failure;
                let mut previously_advertised = group_prior;
                if self.group_recovery_fallback(peer).is_some() {
                    previously_advertised.extend(
                        candidate_keys
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .filter(|key| {
                                matches!(key, ExactExportKey::Unicast(..) | ExactExportKey::Vpn(_))
                                    && !matches!(key, ExactExportKey::Unicast(prefix, _) if live_families[usize::from(matches!(prefix, Prefix::V6(_)))])
                            })
                            .cloned(),
                    );
                }
                if has_probe_failure {
                    if vpn_refresh {
                        // This single-family replay already excluded self and
                        // applied the member's RT filter. Only a newly refused
                        // row can need a withdrawal of its previous advertisement.
                        let rejected = self.peer_unexportable.get(&peer);
                        for (key, result) in candidate_keys.iter().zip(&probe_results) {
                            self.replacement_checkpoint(false);
                            if result.is_err() && !rejected.is_some_and(|keys| keys.contains(key)) {
                                previously_advertised.insert(key.clone());
                            }
                        }
                    } else if defer_grouped_refresh_prior
                        && let Some(routes) = self.grouped_advertised_routes_iter(peer)
                    {
                        previously_advertised.extend(
                            routes
                                .map(|route| ExactExportKey::Unicast(route.prefix, route.path_id)),
                        );
                    }
                    if let Some(lazy) = shared_unicast_precommit
                        .as_ref()
                        .and_then(|precommit| precommit.lazy_group_prior)
                    {
                        previously_advertised.extend(materialize_clean_group_prior(self, lazy));
                    }
                    if let Some(member) = vpn_member_stage {
                        let rejected = self.peer_unexportable.get(&peer);
                        previously_advertised.extend(
                            member
                                .prior_keys(peer, || {
                                    self.replacement_checkpoint_at("selection_vpn", false);
                                })
                                .map(ExactExportKey::Vpn)
                                .filter(|key| !rejected.is_some_and(|keys| keys.contains(key))),
                        );
                    }
                    if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                        previously_advertised.extend(
                            candidate_keys
                                .iter()
                                .inspect(|_| self.replacement_checkpoint(false))
                                .filter(|key| adj_rib_out_contains_exact_key(rib_out, key))
                                .cloned(),
                        );
                    }
                }

                if let Some(admitted) = self.pending_group_admitted.get(&peer) {
                    #[cfg(test)]
                    if let Some(observer) = &retirement_observer {
                        observer("admitted_prior_retain_before");
                    }
                    previously_advertised.retain(|key| {
                        self.replacement_checkpoint_at("admitted_prior_retain", false);
                        !matches!(key, ExactExportKey::Unicast(..) | ExactExportKey::Vpn(_))
                    });
                    #[cfg(test)]
                    if let Some(observer) = &retirement_observer {
                        observer("admitted_prior_retain_after");
                    }
                    if held_policy_release_page
                        || on_proof_refusal == OnReservationRefusal::StopBeforeSend
                    {
                        // Replay can owe a withdrawal only for a key in this page.
                        let explicit_withdrawals = withdraw
                            .iter()
                            .map(|&(prefix, path_id)| ExactExportKey::Unicast(prefix, path_id))
                            .chain(vpn_withdraw.iter().cloned().map(ExactExportKey::Vpn));
                        previously_advertised.extend(
                            candidate_keys
                                .iter()
                                .cloned()
                                .chain(explicit_withdrawals)
                                .filter(|key| {
                                    self.replacement_checkpoint(false);
                                    admitted.contains(key)
                                }),
                        );
                    } else {
                        previously_advertised.extend(
                            admitted.iter_with_checkpoint(|_| self.replacement_checkpoint(false)),
                        );
                    }
                }
                #[cfg(test)]
                super::slice_timing::record_work(
                    "exact_export_prior_visits",
                    super::slice_timing::checkpoint_count() - prior_work_start,
                );
                let decision = reconcile_exact_export_overlay(
                    self.peer_unexportable.get(&peer),
                    &mut overlay_changes,
                    &candidate_keys,
                    &probe_results,
                    &source_excluded,
                    &previously_advertised,
                    |key| {
                        self.evpn_prior_admitted(
                            peer,
                            key,
                            evpn_stage,
                            evpn_clean_replay,
                            evpn_clean_regroup.as_deref(),
                        )
                        .unwrap_or(false)
                    },
                );
                group_prior = previously_advertised;
                let keep = decision.keep;

                let mut offset = 0;
                let unicast_keep = &keep[offset..offset + family_lengths[0]];
                offset += family_lengths[0];
                if unicast_keep
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .any(|keep| !keep)
                {
                    retain_aligned_unicast(
                        &mut announce,
                        &mut next_hop_override,
                        &mut received_source_path_ids,
                        unicast_keep,
                        &mut || self.replacement_checkpoint(false),
                    );
                }

                let mut flowspec_keep = keep[offset..offset + family_lengths[1]]
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied();
                flowspec_announce.retain(|_| flowspec_keep.next().unwrap_or(false));
                offset += family_lengths[1];
                let evpn_keep = &keep[offset..offset + family_lengths[2]];
                if evpn_keep
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .any(|keep| !keep)
                {
                    let permitted = evpn_announce
                        .iter()
                        .zip(evpn_keep)
                        .inspect(|_| self.replacement_checkpoint(false))
                        .filter(|(_, keep)| **keep)
                        .map(|(route, _)| route.clone())
                        .collect::<Vec<_>>()
                        .into();
                    retire_arc_vec(
                        std::mem::replace(&mut evpn_announce, permitted),
                        &mut || {
                            #[cfg(test)]
                            if let Some(observer) = &retirement_observer {
                                observer("exact_evpn_payload_retirement");
                            }
                            self.replacement_checkpoint(false);
                        },
                    );
                }
                offset += family_lengths[2];
                let mut bgpls_keep = keep[offset..offset + family_lengths[3]]
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied();
                bgpls_announce.retain(|_| bgpls_keep.next().unwrap_or(false));
                offset += family_lengths[3];
                let vpn_keep = &keep[offset..offset + family_lengths[4]];
                if vpn_keep
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .any(|keep| !keep)
                {
                    let permitted = vpn_announce
                        .iter()
                        .zip(vpn_keep)
                        .inspect(|_| self.replacement_checkpoint(false))
                        .filter(|(_, keep)| **keep)
                        .map(|(route, _)| route.clone())
                        .collect::<Vec<_>>()
                        .into();
                    retire_arc_vec(std::mem::replace(&mut vpn_announce, permitted), &mut || {
                        #[cfg(test)]
                        if let Some(observer) = &retirement_observer {
                            observer("exact_vpn_payload_retirement");
                        }
                        self.replacement_checkpoint(false);
                    });
                }
                offset += family_lengths[4];
                let mut labeled_keep = keep[offset..offset + family_lengths[5]]
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied();
                labeled_announce.retain(|_| labeled_keep.next().unwrap_or(false));
                offset += family_lengths[5];
                let mut rtc_keep = keep[offset..offset + family_lengths[6]]
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied();
                rtc_announce.retain(|_| rtc_keep.next().unwrap_or(false));
                debug_assert_eq!(offset + family_lengths[6], keep.len());

                if !decision.owed_withdrawals.is_empty() {
                    // owed_withdrawals is already a set, so dedup is only
                    // against the withdrawals staged above. Mirror the OTC
                    // block's HashSet so duplicate detection stays
                    // constant-time for large resync batches.
                    let mut withdrawn: HashSet<_> = withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .copied()
                        .collect();
                    let mut flowspec_withdrawn: HashSet<_> = flowspec_withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .cloned()
                        .collect();
                    let mut evpn_withdrawn: HashSet<_> = evpn_withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .copied()
                        .collect();
                    let mut bgpls_withdrawn: HashSet<_> = bgpls_withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .cloned()
                        .collect();
                    let mut vpn_withdrawn: HashSet<_> = vpn_withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .cloned()
                        .collect();
                    let mut labeled_withdrawn: HashSet<_> = labeled_withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .copied()
                        .collect();
                    let mut rtc_withdrawn: HashSet<_> = rtc_withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .cloned()
                        .collect();
                    for key in decision.owed_withdrawals {
                        self.replacement_checkpoint(false);
                        match key {
                            ExactExportKey::Unicast(prefix, path_id) => {
                                if !withdrawn.contains(&(prefix, path_id)) {
                                    withdraw.to_mut().push((prefix, path_id));
                                }
                            }
                            ExactExportKey::FlowSpec(key) => {
                                if !flowspec_withdrawn.contains(&key) {
                                    flowspec_withdraw.push(key);
                                }
                            }
                            ExactExportKey::Evpn(key) => {
                                if !evpn_withdrawn.contains(&key) {
                                    evpn_withdraw.push(key);
                                }
                            }
                            ExactExportKey::BgpLs(key) => {
                                if !bgpls_withdrawn.contains(&key) {
                                    bgpls_withdraw.push(key);
                                }
                            }
                            ExactExportKey::Vpn(key) => {
                                if !vpn_withdrawn.contains(&key) {
                                    vpn_withdraw.push(key);
                                }
                            }
                            ExactExportKey::Labeled(key) => {
                                if !labeled_withdrawn.contains(&key) {
                                    labeled_withdraw.push(key);
                                }
                            }
                            ExactExportKey::Rtc(key) => {
                                if !rtc_withdrawn.contains(&key) {
                                    rtc_withdraw.push(key);
                                }
                            }
                        }
                    }
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut flowspec_withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut evpn_withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut bgpls_withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut vpn_withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut labeled_withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                    super::retire_hash_set(&mut rtc_withdrawn, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                }
                exact_rejections = decision.new_rejections;
                common_probe_input = Some((candidate_keys, probe_results, source_excluded));
            }
        }

        // Until this decision succeeds, only owned batch inputs and the
        // touched-key overlay plan have changed. Failure retains every
        // common-family proof, diagnostic and advertised state for retry.
        self.retain_evpn_recovery_withdrawals(peer, &mut evpn_withdraw);
        let staged_evpn_count = if self.evpn_grouped_member_of(peer).is_some() {
            sort_evpn_announcements(&mut evpn_announce, &mut || {
                self.replacement_checkpoint(false);
            });
            evpn_withdraw.sort_unstable();
            evpn_withdraw.dedup();
            let Some(count) = self.planned_evpn_admitted_count(
                peer,
                &evpn_announce,
                &evpn_withdraw,
                evpn_stage,
                evpn_clean_replay,
                evpn_clean_regroup.as_deref(),
            ) else {
                if let Some(handle) = self.evpn_recovery_handle(peer) {
                    self.evpn_recovery.fail_admission(handle);
                }
                self.mark_outbound_dirty_inner(peer, false);
                self.retry_evpn_recovery_reset(peer);
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("evpn_count_refusal_prior_retirement_before");
                }
                super::retire_hash_set(&mut group_prior, &mut || {
                    self.replacement_checkpoint_at("evpn_count_refusal_prior_retirement", false);
                });
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("evpn_count_refusal_prior_retirement_after");
                }
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("evpn_count_filtered_retirement_before");
                }
                retire_arc_vec(announce, &mut || {
                    self.replacement_checkpoint_at("evpn_count_filtered_retirement", false);
                });
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("evpn_count_filtered_retirement_after");
                }
                retire_arc_vec(next_hop_override, &mut || {
                    self.replacement_checkpoint(false);
                });
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("evpn_count_candidate_retirement_before");
                }
                retire_arc_vec(common_unicast_candidates, &mut || {
                    self.replacement_checkpoint_at("evpn_count_candidate_retirement", false);
                });
                #[cfg(test)]
                if let Some(observer) = &retirement_observer {
                    observer("evpn_count_candidate_retirement_after");
                }
                return self.outbound_commit_failed(
                    peer,
                    OutboundCommitFailure::Refused(OutboundCommitRefusal::EvpnRecovery),
                );
            };
            Some(count)
        } else {
            None
        };
        if !self.preflight_final_evpn_recovery(peer, &mut evpn_announce, &mut evpn_withdraw)
            || !self.admit_evpn_recovery_batch(peer, &evpn_announce, &evpn_withdraw)
        {
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("evpn_admission_refusal_prior_retirement_before");
            }
            super::retire_hash_set(&mut group_prior, &mut || {
                self.replacement_checkpoint_at("evpn_admission_refusal_prior_retirement", false);
            });
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("evpn_admission_refusal_prior_retirement_after");
            }
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("evpn_admission_filtered_retirement_before");
            }
            retire_arc_vec(announce, &mut || {
                self.replacement_checkpoint_at("evpn_admission_filtered_retirement", false);
            });
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("evpn_admission_filtered_retirement_after");
            }
            retire_arc_vec(next_hop_override, &mut || {
                self.replacement_checkpoint(false);
            });
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("evpn_admission_candidate_retirement_before");
            }
            retire_arc_vec(common_unicast_candidates, &mut || {
                self.replacement_checkpoint_at("evpn_admission_candidate_retirement", false);
            });
            #[cfg(test)]
            if let Some(observer) = &retirement_observer {
                observer("evpn_admission_candidate_retirement_after");
            }
            return self.outbound_commit_failed(
                peer,
                OutboundCommitFailure::Refused(OutboundCommitRefusal::EvpnRecovery),
            );
        }

        if capture_refresh_prior {
            let had_prior = self.pending_group_admitted.contains_record(peer)
                || self.group_recovery_fallback(peer).is_some();
            self.capture_group_admitted_keys_for_send(peer);
            owns_refresh_prior = !had_prior
                && (self.pending_group_admitted.contains_record(peer)
                    || self.group_recovery_fallback(peer).is_some());
        }
        let common_candidate_keys = common_probe_input.as_ref().map(|(keys, ..)| keys);
        if !held_policy_release_page
            && !held_proof_reserved
            && let Some(proof) = self.pending_group_admitted.get(&peer)
        {
            use super::update_groups::admitted_recovery::Key;
            let admitted = common_unicast_candidates
                .iter()
                .map(|route| {
                    (announce_source_exclusion != Some(route.peer))
                        .then_some(Key::Unicast(route.prefix, route.path_id))
                })
                .chain(
                    common_candidate_keys
                        .into_iter()
                        .flatten()
                        .map(|key| match key {
                            crate::update::ExactExportKey::Vpn(key) => {
                                Some(Key::Vpn(key.nlri_key, key.path_id))
                            }
                            _ => None,
                        }),
                )
                .chain(
                    vpn_announce
                        .iter()
                        .filter(|_| common_candidate_keys.is_none())
                        .map(|route| {
                            let key = route.key();
                            Some(Key::Vpn(key.nlri_key, key.path_id))
                        }),
                );
            if proof.is_empty() {
                self.prepare_empty_group_recovery_admission(peer, admitted.clone());
            }
            let known = common_candidate_keys
                .is_none()
                .then(|| {
                    fresh_positions(
                        fresh_unicast.as_ref(),
                        &self.pending_group_admitted,
                        peer,
                        &common_unicast_candidates,
                    )
                })
                .flatten();
            if let Err(error) =
                self.with_summary_recovery_ledger(None, |ledger, _, readiness, live| {
                    if let Some(positions) = known {
                        return ledger.reserve_fresh_with_checkpoint(
                            peer,
                            common_unicast_candidates
                                .iter()
                                .zip(positions)
                                .filter(|(route, _)| announce_source_exclusion != Some(route.peer))
                                .map(|(route, position)| {
                                    (
                                        Key::Unicast(route.prefix, route.path_id),
                                        fresh_position(route, *position),
                                    )
                                }),
                            on_proof_refusal,
                            &mut |force| {
                                super::checkpoint_with_summary_reader(readiness, None, force, live);
                            },
                        );
                    }
                    ledger.reserve_admitted_with_checkpoint(
                        peer,
                        admitted
                            .inspect(|_| {
                                super::checkpoint_with_summary_reader(readiness, None, false, live);
                            })
                            .flatten(),
                        on_proof_refusal,
                        &mut |force| {
                            #[cfg(test)]
                            super::checkpoint_with_summary_reader(
                                readiness,
                                Some("reserved_admission_proof"),
                                force,
                                live,
                            );
                            #[cfg(not(test))]
                            super::checkpoint_with_summary_reader(readiness, None, force, live);
                        },
                    )
                })
            {
                self.record_group_recovery_refusal(peer, error, false);
                if on_proof_refusal == OnReservationRefusal::StopBeforeSend {
                    return Ok(false);
                }
            }
            self.refresh_group_recovery_gauges();
        }

        // Common refusal precedes OTC pruning in the original transaction.
        // Revisit its blocked PCB candidates before any UC/VPN exact verdict,
        // so a later same-key announcement can still supersede that pruning.
        if role_blocks_otc
            && !unicast_otc_prechecked
            && self.group_recovery_fallback(peer).is_some()
            && self
                .grouped_member_of(peer)
                .and_then(|gid| self.group_ribs.get(&gid))
                .is_some_and(|group| group.per_client_best)
        {
            let mut seen: HashSet<_> = withdraw
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .copied()
                .collect();
            for route in common_unicast_candidates.iter() {
                self.replacement_checkpoint_at("otc_fallback", false);
                if announce_source_exclusion == Some(route.peer)
                    || !otc_egress_blocked(route, local_role)
                {
                    continue;
                }
                let key = crate::update::ExactExportKey::Unicast(route.prefix, route.path_id);
                let originally_rejected = self
                    .peer_unexportable
                    .get(&peer)
                    .is_some_and(|overlay| overlay.contains(&key));
                stage_exact_export_overlay_change(
                    self.peer_unexportable.get(&peer),
                    &mut overlay_changes,
                    key,
                    ExactOverlayChange::Withdrawn,
                );
                if !originally_rejected && seen.insert((route.prefix, route.path_id)) {
                    withdraw.to_mut().push((route.prefix, route.path_id));
                }
            }
            super::retire_hash_set(&mut seen, &mut || self.replacement_checkpoint(false));
        }
        if let Some((keys, results, exclusions)) = common_probe_input.take() {
            let mut decision = ExactExportOverlayDecision::default();
            for ((key, result), excluded) in keys.into_iter().zip(results).zip(exclusions) {
                self.replacement_checkpoint(false);
                if !matches!(
                    key,
                    crate::update::ExactExportKey::Unicast(..)
                        | crate::update::ExactExportKey::Vpn(_)
                ) {
                    continue;
                }
                let prior = self.admitted_outside_private_table(peer, &key, &group_prior);
                decision.reconcile(
                    self.peer_unexportable.get(&peer),
                    &mut overlay_changes,
                    &key,
                    &result,
                    excluded,
                    prior,
                );
            }
            let mut unicast_seen: HashSet<_> = withdraw
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .copied()
                .collect();
            let mut vpn_seen: HashSet<_> = vpn_withdraw
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .cloned()
                .collect();
            for key in decision.owed_withdrawals {
                self.replacement_checkpoint(false);
                match key {
                    crate::update::ExactExportKey::Unicast(prefix, path_id) => {
                        if unicast_seen.insert((prefix, path_id)) {
                            withdraw.to_mut().push((prefix, path_id));
                        }
                    }
                    crate::update::ExactExportKey::Vpn(key) => {
                        if vpn_seen.insert(key.clone()) {
                            vpn_withdraw.push(key);
                        }
                    }
                    _ => unreachable!("only common-family candidates were reconciled"),
                }
            }
            exact_rejections.extend(decision.new_rejections);
            super::retire_hash_set(&mut unicast_seen, &mut || {
                self.replacement_checkpoint(false);
            });
            super::retire_hash_set(&mut vpn_seen, &mut || self.replacement_checkpoint(false));
        }
        // Backstops may synthesize withdrawals after staging. Preserve the
        // old admission and its overlay while an ordinary choice is frozen:
        // only a family that is armed and not yet staged freezes one.
        let mut frozen_backstop = false;
        if self.selection_deferred_any() {
            withdraw.to_mut().retain(|(prefix, path_id)| {
                super::gate_row_checkpoint(self);
                let frozen = self.frozen_unicast_withdraw(peer, prefix, *path_id);
                if frozen {
                    overlay_changes.remove(&ExactExportKey::Unicast(*prefix, *path_id));
                    frozen_backstop = true;
                }
                !frozen
            });
        }
        if frozen_backstop {
            self.mark_selection_partial_recovery(peer);
        }
        for (key, change) in overlay_changes {
            self.replacement_checkpoint(false);
            let visible = staged_departure_group
                .filter(|_| matches!(key, ExactExportKey::Unicast(_, 0)))
                .map(|gid| (gid, change != ExactOverlayChange::Withdrawn));
            self.set_exact_export_rejection_with_view(
                peer,
                key,
                change == ExactOverlayChange::Refused,
                visible,
            );
        }
        if let Some(snapshot) = &exact_export_snapshot {
            for (key, error) in exact_rejections {
                self.replacement_checkpoint(false);
                self.metrics.record_exact_export_rejection(
                    &peer.label(),
                    key.family_label(),
                    error.code().reason(),
                );
                // Missing local IPv4 warns at establishment. Other next-hop
                // mismatches become apparent only at the first refused route.
                let advice = error.session_advice();
                if let Some(action) = advice
                    && self.count_export_refusal(peer, key.family_label(), action) == 1
                {
                    warn!(%peer, family = key.family_label(), reason = error.code().as_str(),
                        detail = error.detail(), action,
                        "session cannot export routes with this next hop");
                }
                // One announcement can be refused for every receiver, and a
                // neighbor can repeat it: warn at powers of two.
                let refused = if advice.is_some()
                    || error.code() == crate::update::ExactExportErrorCode::MissingIpv4NextHop
                {
                    None
                } else {
                    Some(self.count_export_refusal(peer, key.family_label(), error.code().as_str()))
                        .filter(|count| count.is_power_of_two())
                };
                if let Some(refused_routes) = refused {
                    warn!(%peer, identity = %key.bounded_log_identity(),
                        reason = error.code().as_str(), detail = error.detail(),
                        profile_generation = snapshot.generation(), refused_routes,
                        "route rejected before Adj-RIB-Out commit because its exact wire form is unexportable");
                } else {
                    debug!(%peer, identity = %key.bounded_log_identity(),
                        reason = error.code().as_str(), detail = error.detail(),
                        profile_generation = snapshot.generation(),
                        "route rejected before Adj-RIB-Out commit because its exact wire form is unexportable");
                }
            }
        }
        if let Some(prefixes) = otc_reconcile_prefixes {
            self.reconcile_peer_otc_blocked(peer, prefixes, otc_reconcile);
        }
        let otc_blocked: Vec<crate::route::Route> = self
            .pending_otc_blocked
            .get(&peer)
            .into_iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .flat_map(HashMap::values)
            .cloned()
            .collect();
        // Recompute grouped projections after the sparse overlay mutation;
        // these counts drive both metrics and query/BMP truth.
        let grouped_unicast_count = self.grouped_advertised_count(peer);
        let grouped_unicast_lens = self.grouped_advertised_unicast_lens(peer);
        let grouped_vpn_count = self.grouped_vpn_advertised_count(peer);
        let grouped_vpn_lens = self.grouped_vpn_advertised_lens(peer);

        // Local outbound capacity policy (ADR-0113) is the LAST gate before
        // the commit: every earlier reason this peer must not receive a route
        // has already run, so a route another gate rejected consumes no
        // capacity, and a prefix blocked here never reaches Adj-RIB-Out, the
        // grouped admitted set, or the wire. Withdrawals are untouched.
        // Shared tombstones and regroup duties are candidate keys, not proof
        // of delivery. Deduplicate and intersect them with the admitted view.
        if live_families.contains(&true) {
            // A late export rejection can synthesize a withdrawal too. For
            // these families the live stage, not fallback, names actual OLD.
            withdraw.to_mut().retain(|&(prefix, path_id)| {
                self.replacement_checkpoint(false);
                !live_families[usize::from(matches!(prefix, Prefix::V6(_)))]
                    || group_prior.contains(&ExactExportKey::Unicast(prefix, path_id))
            });
        }
        if grouped_unicast_count.is_some()
            && !plain_withdraws_prechecked
            && !self.pending_group_admitted.contains_key(&peer)
            && self.group_recovery_fallback(peer).is_none()
        {
            let mut seen = HashSet::with_capacity(withdraw.len().min(group_prior.len()));
            withdraw.to_mut().retain(|(prefix, path_id)| {
                self.replacement_checkpoint(false);
                group_prior.contains(&crate::update::ExactExportKey::Unicast(*prefix, *path_id))
                    && seen.insert((*prefix, *path_id))
            });
            super::retire_hash_set(&mut seen, &mut || self.replacement_checkpoint(false));
        }
        if let Some(admitted) = self.pending_group_admitted.get(&peer) {
            let mut seen = HashSet::with_capacity(withdraw.len().min(admitted.len()));
            withdraw.to_mut().retain(|(prefix, path_id)| {
                self.replacement_checkpoint(false);
                admitted.contains(&crate::update::ExactExportKey::Unicast(*prefix, *path_id))
                    && seen.insert((*prefix, *path_id))
            });
            let mut vpn_seen = HashSet::with_capacity(vpn_withdraw.len().min(admitted.len()));
            vpn_withdraw.retain(|key| {
                self.replacement_checkpoint(false);
                admitted.contains(&crate::update::ExactExportKey::Vpn(key.clone()))
                    && vpn_seen.insert(key.clone())
            });
            super::retire_hash_set(&mut seen, &mut || self.replacement_checkpoint(false));
            super::retire_hash_set(&mut vpn_seen, &mut || self.replacement_checkpoint(false));
        }
        let limited = self.outbound_prefix_limits.contains_key(&peer);
        // A backstop can synthesize a withdrawal for a key this envelope
        // also announces. Same-key ANN-wins again, now that every synthesis
        // seam has run, so no withdrawal can strand the re-announced row.
        if held_admission_partial {
            let announced: FastSet<(Prefix, u32)> = announce
                .iter()
                .filter(|route| announce_source_exclusion != Some(route.peer))
                .map(|route| (route.prefix, route.path_id))
                .collect();
            withdraw.to_mut().retain(|key| {
                self.replacement_checkpoint(false);
                !announced.contains(key)
            });
        }
        // A proofless page may own removals the limiter's grouped state can
        // only free with a proof. The shared removal plan over this batch's
        // proven withdrawals proves the last path; hand that evidence to the
        // limiter's own free path.
        let proofless_freed =
            (held_admission_partial && limited && !withdraw.is_empty()).then(|| {
                self.held_admission_pre_limiter_freed(
                    peer,
                    &withdraw,
                    &announce,
                    announce_source_exclusion,
                    held_admission_new_keys.as_ref(),
                    live_families,
                )
            });
        let capacity_filtered = self.enforce_outbound_prefix_limits(
            peer,
            grouped_unicast_count.is_some() || self.private_unicast_admission_incomplete(peer),
            announce_source_exclusion,
            &mut announce,
            &mut next_hop_override,
            &mut received_source_path_ids,
            &mut withdraw,
            proofless_freed.as_ref(),
        );
        #[cfg(test)]
        if let Some(observer) = &retirement_observer {
            observer("common_candidate_retirement_before");
        }
        retire_arc_vec(common_unicast_candidates, &mut || {
            self.replacement_checkpoint_at("common_candidate_retirement", false);
        });
        #[cfg(test)]
        if let Some(observer) = &retirement_observer {
            observer("common_candidate_retirement_after");
        }
        if capacity_filtered {
            shared_group_encode = None;
        }
        // A limited grouped member's advertised count is its admitted
        // projection, which enforcement above just moved.
        let (grouped_unicast_count, grouped_unicast_lens) = if limited {
            (
                self.grouped_advertised_count(peer),
                self.grouped_advertised_unicast_lens(peer),
            )
        } else {
            (grouped_unicast_count, grouped_unicast_lens)
        };

        if self.pending_group_admitted.contains_key(&peer) {
            self.replacement_checkpoint(true);
            withdraw.to_mut().sort_unstable_by(|left, right| {
                self.replacement_checkpoint(false);
                left.cmp(right)
            });
            vpn_withdraw.sort_unstable_by(|left, right| {
                self.replacement_checkpoint(false);
                (left.nlri_key, left.path_id).cmp(&(right.nlri_key, right.path_id))
            });
            self.replacement_checkpoint(true);
        }
        // A held initial join's group may contain rows this receiver has
        // never seen. Plan its actual counts from final batch identities,
        // without walking either the group or the retained proof universe.
        let mut initial_admitted_counts = if held_admission_partial {
            // One receipt from the final accepted identities. The writer,
            // ledger, provenance and private bodies have not committed yet,
            // so the captured count set is still the pre-send truth.
            let final_keys: crate::fast_hash::FastSet<_> = announce
                .iter()
                .filter(|route| announce_source_exclusion != Some(route.peer))
                .map(|route| (route.prefix, route.path_id))
                .collect();
            if let Some(expected) = held_admission_expected.as_ref()
                && expected.iter().any(|key| {
                    !live_families[usize::from(matches!(key.0, Prefix::V6(_)))]
                        && !final_keys.contains(key)
                })
            {
                // A proven row was filtered after admission; its duty is
                // not settled by this commit.
                held_admission_covered = false;
            }
            self.held_admission_final_counts(
                peer,
                &final_keys,
                &withdraw,
                held_admission_new_keys.as_ref(),
                live_families,
            )
        } else {
            // Rows with a position are counted without a lookup, while no
            // gate above filtered them or added a withdrawal.
            let known = (withdraw.is_empty() && vpn_withdraw.is_empty())
                .then(|| {
                    fresh_positions(
                        fresh_unicast.as_ref(),
                        &self.pending_group_admitted,
                        peer,
                        &announce,
                    )
                })
                .flatten();
            // A genuinely new channel whose refused cold seed kept an
            // exact-empty receipt: its first send starts from nothing, so the
            // final filtered unicast identities are its whole post-send
            // receipt. Only this exact-empty baseline is countable this way.
            let first_send = known.is_none()
                && self.selection_deferred_any()
                && withdraw.is_empty()
                && vpn_announce.is_empty()
                && vpn_withdraw.is_empty()
                && self.initial_group_admitted_counts(peer) == Some([0; 8])
                && self.grouped_member_of(peer).is_some()
                && self.initial_group_admitted(peer).is_none();
            if (known.is_some() || first_send) && announce.iter().all(|route| route.path_id == 0) {
                self.planned_fresh_initial_group_admitted_counts(
                    peer,
                    &announce,
                    known,
                    announce_source_exclusion,
                )
            } else if self.initial_group_admitted(peer).is_none()
                && self.admission_proof_refused(peer)
                && self.selection_deferred_any()
                && let Some(receipt) = self.initial_group_admitted_counts(peer)
            {
                // No proof names this writer's keys, so the planner below
                // cannot move the receipt. Move it from local provenance; a
                // send that cannot be counted clears it at commit.
                let vpn = !(vpn_announce.is_empty() && vpn_withdraw.is_empty());
                // A full group resync without a baseline sends every open
                // VPN family, unlike a delta or a single-family replay.
                // Count the final rows even though the writer is still dirty.
                let full_vpn = vpn
                    && complete == Some([true; 2])
                    && without_record.is_some()
                    && self.vpn_grouped_member_of(peer).is_some()
                    && !self.pending_regroup_baseline.contains_key(&peer);
                (!vpn || full_vpn)
                    .then(|| {
                        let mut counts = self.proofless_admitted_counts(
                            peer,
                            receipt,
                            without_record.unwrap_or_default(),
                            &announce,
                            &withdraw,
                            announce_source_exclusion,
                        )?;
                        if full_vpn {
                            let mut sent = [0; 2];
                            for route in vpn_announce.iter() {
                                self.replacement_checkpoint(false);
                                sent[usize::from(route.afi_safi().0 == Afi::Ipv6)] += 1;
                            }
                            for (slot, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
                                if !self.selection_deferred((afi, Safi::MplsVpn)) {
                                    counts[2 + slot] = sent[slot];
                                }
                            }
                        }
                        Some(counts)
                    })
                    .flatten()
                    .or_else(|| {
                        let vpn = vpn.then_some(&vpn_announce[..]);
                        self.level_admitted_counts(peer, receipt, &announce, &withdraw, vpn)
                    })
            } else {
                self.planned_initial_group_admitted_counts(
                    peer,
                    &announce,
                    &withdraw,
                    announce_source_exclusion,
                    &vpn_announce,
                    &vpn_withdraw,
                )
            }
        };
        // Plan the scalar receipt above while OLD still exists. A genuine
        // allocation refusal below retires it but does not undo this send.
        // This page already owns its writer permit. Size and prefix-limit
        // refusals are not accepted identities and must not spend proof credit.
        // With a sibling OLD sweep, preflight already reserved a superset
        // of these keys. Don't walk CURRENT a second time in that case.
        if held_policy_release_page && !held_proof_reserved && !announce.is_empty() {
            use super::update_groups::admitted_recovery::Key;
            let keys = announce
                .iter()
                .filter(|r| Some(r.peer) != announce_source_exclusion)
                .map(|r| Key::Unicast(r.prefix, r.path_id));
            if self
                .pending_group_admitted
                .get(&peer)
                .is_some_and(AdmittedKeyView::is_empty)
            {
                self.prepare_empty_group_recovery_admission(peer, keys.clone().map(Some));
            }
            if let Err(error) = self.with_summary_recovery_ledger(None, |ledger, _, ready, live| {
                ledger.reserve_admitted_with_checkpoint(
                    peer,
                    keys,
                    on_proof_refusal,
                    &mut |force| super::checkpoint_with_summary_reader(ready, None, force, live),
                )
            }) {
                self.record_group_recovery_refusal(peer, error, false);
            }
            self.refresh_group_recovery_gauges();
        }

        // Derive metric work from the final post-OTC, post-exact-export
        // vectors: a rejected announce can disappear or synthesize a
        // withdrawal, and the resulting committed family is the only safe
        // source of truth. Keep the combined envelope/send atomic below while
        // refreshing only the family series whose Adj-RIB-Out state moved.
        let unicast_changed = !announce.is_empty() || !withdraw.is_empty();
        let flowspec_changed = departure_withdrawals.is_some()
            || !flowspec_announce.is_empty()
            || !flowspec_withdraw.is_empty();
        let evpn_changed = !evpn_announce.is_empty() || !evpn_withdraw.is_empty();
        let evpn_group_owned = evpn_changed && self.evpn_grouped_member_of(peer).is_some();
        // Rows this commit replaces or removes; their interned export sets
        // may now be held only by the intern table.
        let mut evpn_displaced = 0_usize;
        let evpn_admitted_count = if evpn_group_owned {
            staged_evpn_count.unwrap_or_else(|| self.evpn_admitted_count(peer))
        } else {
            0
        };
        let bgpls_changed = !bgpls_announce.is_empty() || !bgpls_withdraw.is_empty();
        let vpn_changed = !vpn_announce.is_empty() || !vpn_withdraw.is_empty();
        let labeled_changed = !labeled_announce.is_empty() || !labeled_withdraw.is_empty();
        let rtc_changed = !rtc_announce.is_empty() || !rtc_withdraw.is_empty();
        if flowspec_changed {
            self.advance_flowspec_advertised_pages();
        }
        if evpn_changed || vpn_changed || labeled_changed || rtc_changed || bgpls_changed {
            self.advance_advertised_pages_except_flowspec();
        }
        let has_committed_route_payload = unicast_changed
            || flowspec_changed
            || evpn_changed
            || bgpls_changed
            || vpn_changed
            || labeled_changed
            || rtc_changed;
        #[cfg(any(test, feature = "bench-internals"))]
        let family_gauge_write_mask = u8::from(unicast_changed)
            | (u8::from(flowspec_changed) << 1)
            | (u8::from(evpn_changed) << 2)
            | (u8::from(bgpls_changed) << 3)
            | (u8::from(vpn_changed) << 4)
            | (u8::from(labeled_changed) << 5)
            | (u8::from(rtc_changed) << 6);
        #[cfg(feature = "bench-internals")]
        let bench_commit_started = bench_per_client_best_resync.then(std::time::Instant::now);
        let committed_local_sources: crate::fast_hash::FastMap<_, _> = if announce_may_hold_local {
            #[cfg(test)]
            {
                self.adj_rib_out_commit_stats.local_source_scan_visits += announce.len();
            }
            announce
                .iter()
                .filter(|route| announce_source_exclusion != Some(route.peer))
                .filter_map(|route| {
                    self.replacement_checkpoint(false);
                    self.exported_local_source(peer, route, &local_sources)
                        .map(|source| ((route.prefix, route.path_id), source))
                })
                .collect()
        } else {
            crate::fast_hash::FastMap::default()
        };
        if has_committed_route_payload {
            #[cfg(any(test, feature = "bench-internals"))]
            {
                self.adj_rib_out_commit_stats.successful_commits = self
                    .adj_rib_out_commit_stats
                    .successful_commits
                    .saturating_add(1);
                self.adj_rib_out_commit_stats.family_gauge_writes = self
                    .adj_rib_out_commit_stats
                    .family_gauge_writes
                    .saturating_add(family_gauge_write_mask.count_ones() as usize);
                self.adj_rib_out_commit_stats.last_family_gauge_write_mask =
                    family_gauge_write_mask;
            }
            // EoR/refresh-only envelopes never enter this block.
            let loc_rib_len = self.loc_rib.len();
            let hold_active = self.helper_stale_may_hold(peer);
            #[cfg(test)]
            let mut local_source_withdraw_visits = 0;
            let mut commit = |rib_out: &mut AdjRibOut, live: Option<&RibManager>| {
                let tick = |stage, force| {
                    super::checkpoint_with_summary_reader(&readiness, stage, force, live);
                };
                let mut checkpoint = || tick(None, false);
                if readiness.is_some() {
                    if grouped_unicast_count.is_none() {
                        let additional = announce
                            .iter()
                            .filter(|route| {
                                checkpoint();
                                rib_out.get(&route.prefix, route.path_id).is_none()
                            })
                            .count();
                        rib_out.reserve_unicast_with(additional, &mut checkpoint);
                    }
                    let additional = flowspec_announce
                        .iter()
                        .filter(|route| {
                            checkpoint();
                            rib_out.get_flowspec(&route.selection_key()).is_none()
                        })
                        .count();
                    rib_out.reserve_flowspec_with(additional, &mut checkpoint);
                    let additional = evpn_announce
                        .iter()
                        .filter(|route| {
                            checkpoint();
                            rib_out.get_evpn(&route.key()).is_none()
                        })
                        .count();
                    rib_out.reserve_evpn_with(additional, &mut checkpoint);
                    let additional = bgpls_announce
                        .iter()
                        .filter(|route| {
                            checkpoint();
                            rib_out.get_bgpls(&route.key()).is_none()
                        })
                        .count();
                    rib_out.reserve_bgpls_with(additional, &mut checkpoint);
                    rib_out.reserve_vpn_with(vpn_announce.iter(), &mut checkpoint);
                    let additional = labeled_announce
                        .iter()
                        .filter(|route| {
                            checkpoint();
                            rib_out.get_labeled(&route.key()).is_none()
                        })
                        .count();
                    rib_out.reserve_labeled_with(additional, &mut checkpoint);
                    let additional = rtc_announce
                        .iter()
                        .filter(|route| {
                            checkpoint();
                            rib_out.get_rtc(&route.key()).is_none()
                        })
                        .count();
                    rib_out.reserve_rtc_with(additional, &mut checkpoint);
                    tick(None, true);
                }
                // Neither a withdrawal nor a replacement proves the helper
                // read it. Save the displaced exemption before losing its source.
                let mut queued_exempt_withdrawals: Vec<super::ExemptKey> = if hold_active {
                    let unicast = withdraw
                        .iter()
                        .inspect(|_| checkpoint())
                        .filter(|(prefix, path_id)| {
                            rib_out
                                .local_export_source(prefix, *path_id)
                                .is_some_and(|source| source.deferral_exempt)
                        })
                        .map(|&key| key.into());
                    let rules = flowspec_withdraw
                        .iter()
                        .inspect(|_| checkpoint())
                        .filter(|key| {
                            rib_out
                                .get_flowspec(key)
                                .is_some_and(|route| route.peer == LOCAL_PEER)
                        })
                        .map(|key| key.clone().into());
                    unicast.chain(rules).collect()
                } else {
                    Vec::new()
                };
                if grouped_unicast_count.is_none() {
                    debug_assert!(
                        received_source_path_ids.is_empty()
                            || received_source_path_ids.len() == announce.len()
                    );
                    for (index, (route, action)) in
                        announce.iter().zip(next_hop_override.iter()).enumerate()
                    {
                        checkpoint();
                        tick(Some("family_commit"), false);
                        debug_assert!(
                            route.peer == LOCAL_PEER
                                || route.path_id == 0
                                || !received_source_path_ids.is_empty(),
                            "received Add-Path row must carry its inbound source path ID"
                        );
                        rib_out.insert_with_next_hop_and_source(
                            route.clone(),
                            action.clone(),
                            received_source_path_ids.get(index).copied().unwrap_or(0),
                            &mut checkpoint,
                        );
                    }
                    for (prefix, path_id) in withdraw.iter() {
                        tick(Some("family_commit"), false);
                        rib_out.withdraw_with(prefix, *path_id, &mut checkpoint);
                    }
                }
                for route in &flowspec_announce {
                    tick(Some("family_commit"), false);
                    if let Some(old) = rib_out.replace_flowspec(route.clone())
                        && hold_active
                        && old.peer == LOCAL_PEER
                        && route.peer != LOCAL_PEER
                    {
                        queued_exempt_withdrawals.push(old.selection_key().into());
                    }
                }
                for key in &flowspec_withdraw {
                    tick(Some("family_commit"), false);
                    let removed = rib_out.remove_flowspec(key);
                    #[cfg(test)]
                    super::source_departure::count_flowspec_withdrawal(0, 0, usize::from(removed));
                    #[cfg(not(test))]
                    let _ = removed;
                }
                if let Some(page) = departure_withdrawals {
                    let rest = page.rest.clone();
                    #[cfg(test)]
                    let rest = rest.inspect(|_| super::source_departure::inspect_receiver_row());
                    for key in std::iter::once(page.first).chain(rest) {
                        tick(Some("family_commit"), false);
                        if let Some(owned) = rib_out.take_flowspec_key(key) {
                            #[cfg(test)]
                            super::source_departure::count_flowspec_withdrawal(0, 0, 1);
                            flowspec_withdraw.push(owned);
                        }
                    }
                }
                if evpn_changed && !evpn_group_owned {
                    let evpn_len_before = rib_out.evpn_len();
                    for route in evpn_announce.iter() {
                        tick(Some("family_commit"), false);
                        rib_out.insert_evpn(route.clone());
                    }
                    // Only new keys grow the table; all other inserts displaced a row.
                    evpn_displaced = evpn_announce.len() - (rib_out.evpn_len() - evpn_len_before);
                    for key in &evpn_withdraw {
                        tick(Some("family_commit"), false);
                        evpn_displaced += usize::from(rib_out.remove_evpn(key));
                    }
                }
                for route in &bgpls_announce {
                    tick(Some("family_commit"), false);
                    rib_out.insert_bgpls(route.clone());
                }
                for key in &bgpls_withdraw {
                    tick(Some("family_commit"), false);
                    rib_out.remove_bgpls(key);
                }
                if grouped_vpn_count.is_none() {
                    for route in vpn_announce.iter() {
                        tick(Some("family_commit"), false);
                        rib_out.insert_vpn(route.clone());
                    }
                    for key in &vpn_withdraw {
                        tick(Some("family_commit"), false);
                        rib_out.remove_vpn(key);
                    }
                }
                for route in &labeled_announce {
                    tick(Some("family_commit"), false);
                    rib_out.insert_labeled(route.clone());
                }
                for key in &labeled_withdraw {
                    tick(Some("family_commit"), false);
                    rib_out.remove_labeled(key);
                }
                for route in &rtc_announce {
                    tick(Some("family_commit"), false);
                    rib_out.insert_rtc(route.clone());
                }
                for key in &rtc_withdraw {
                    tick(Some("family_commit"), false);
                    rib_out.remove_rtc(key);
                }
                if rib_out.local_export_sources().len() != 0 {
                    for &(prefix, path_id) in withdraw.iter() {
                        checkpoint();
                        #[cfg(test)]
                        {
                            local_source_withdraw_visits += 1;
                        }
                        rib_out.set_local_export_source((prefix, path_id), None);
                    }
                }
                if !committed_local_sources.is_empty() || rib_out.local_export_sources().len() != 0
                {
                    for route in announce
                        .iter()
                        .filter(|route| announce_source_exclusion != Some(route.peer))
                    {
                        checkpoint();
                        let key = (route.prefix, route.path_id);
                        let source = committed_local_sources.get(&key).copied();
                        if hold_active
                            && !source.is_some_and(|s| s.deferral_exempt)
                            && rib_out
                                .local_export_source(&key.0, key.1)
                                .is_some_and(|s| s.deferral_exempt)
                        {
                            queued_exempt_withdrawals.push(key.into());
                        }
                        rib_out.set_local_export_source(key, source);
                    }
                }
                queued_exempt_withdrawals
            };
            let queued_exempt_withdrawals = if self.can_detach_summary_peer(peer) {
                // The mover's entry row covers this table while commits serve other peers.
                let mut rib = self
                    .adj_ribs_out
                    .remove(&peer)
                    .unwrap_or_else(|| AdjRibOut::with_hint(peer, loc_rib_len));
                let withdrawals = commit(&mut rib, Some(self));
                self.adj_ribs_out.insert(peer, rib);
                withdrawals
            } else {
                let rib = self
                    .adj_ribs_out
                    .entry(peer)
                    .or_insert_with(|| AdjRibOut::with_hint(peer, loc_rib_len));
                commit(rib, None)
            };
            #[cfg(test)]
            {
                self.adj_rib_out_commit_stats.local_source_withdraw_visits +=
                    local_source_withdraw_visits;
            }
            if unicast_changed && self.has_frozen_group_locals(peer) {
                let withdrawals = withdraw
                    .iter()
                    .map(|&(prefix, path_id)| (path_id == 0).then_some(prefix));
                let announcements = announce.iter().map(|route| {
                    (route.path_id == 0 && announce_source_exclusion != Some(route.peer))
                        .then_some(route.prefix)
                });
                for prefix in withdrawals.chain(announcements) {
                    self.replacement_checkpoint(false);
                    if prefix.is_some_and(|prefix| self.forget_frozen_group_local(peer, &prefix)) {
                        break;
                    }
                }
            }
            if !queued_exempt_withdrawals.is_empty() {
                self.record_hold_exempt_withdrawn(peer, queued_exempt_withdrawals, "family_commit");
            }
        }
        // The table is up to date, so the gauges and the receipt below agree.
        if private_admission_complete
            && self.pending_group_admitted.get(&peer).is_none()
            && let Some(rib) = self.adj_ribs_out.get(&peer)
        {
            initial_admitted_counts = Some(rib.admitted_counts());
        } else if let Some(complete) = without_record
            && self.grouped_member_of(peer).is_none()
            && let Some(counts) = &mut initial_admitted_counts
            && let Some(rib) = self.adj_ribs_out.get(&peer)
        {
            // Of a family sent whole, the private table is the wire.
            let own = rib.admitted_counts();
            for at in (0..2).filter(|&at| complete[at]) {
                for at in [at, 4 + at, 6 + at] {
                    counts[at] = own[at];
                }
            }
        }

        let grouped_unicast_lens = initial_admitted_counts
            .map(|counts| [counts[0], counts[1]])
            .or(grouped_unicast_lens);
        let grouped_vpn_lens = initial_admitted_counts
            .map(|counts| [counts[2], counts[3]])
            .or(grouped_vpn_lens);
        if has_committed_route_payload {
            // One binding lookup per route-bearing commit, which neither
            // formats the label nor resolves a gauge through its vec.
            let peer_series = self.peer_series(peer);
            let rib_out = self
                .adj_ribs_out
                .get(&peer)
                .expect("the committed Adj-RIB-Out exists");
            let lens = rib_out.family_lens();
            if unicast_changed {
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &peer_series,
                    crate::manager::helpers::UNICAST_FAMILIES,
                    grouped_unicast_lens.unwrap_or(lens.unicast),
                );
            }
            if flowspec_changed {
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &peer_series,
                    crate::manager::helpers::FLOWSPEC_FAMILIES,
                    lens.flowspec,
                );
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &peer_series,
                    crate::manager::helpers::VPN_FLOWSPEC_FAMILIES,
                    lens.flowspec_vpn,
                );
            }
            if evpn_changed {
                peer_series.set_adj_rib_out_prefixes(
                    "l2vpn_evpn",
                    gauge_val(if evpn_group_owned {
                        evpn_admitted_count
                    } else {
                        rib_out.evpn_len()
                    }),
                );
            }
            if bgpls_changed {
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &peer_series,
                    crate::manager::helpers::LINKSTATE_FAMILIES,
                    lens.bgpls,
                );
            }
            if vpn_changed {
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &peer_series,
                    crate::manager::helpers::L3VPN_FAMILIES,
                    grouped_vpn_lens.unwrap_or(lens.vpn),
                );
            }
            if labeled_changed {
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &peer_series,
                    crate::manager::helpers::LABELED_FAMILIES,
                    lens.labeled,
                );
            }
            if rtc_changed {
                peer_series.set_adj_rib_out_prefixes("rtc", gauge_val(rib_out.rtc_len()));
            }
            if evpn_changed {
                self.settle_export_attr_gc(evpn_displaced);
            }
        }
        #[cfg(feature = "bench-internals")]
        if let Some(started) = bench_commit_started {
            super::bench_support::bench_record_per_client_best_commit(started.elapsed());
        }

        let update_baseline = |base: &mut super::update_groups::RegroupBaseline, live| {
            let checkpoint =
                || super::checkpoint_with_summary_reader(&readiness, None, false, live);
            for key in withdraw.iter() {
                checkpoint();
                base.unicast.remove(key);
                base.next_hop_overrides.remove(key);
            }
            for (route, action) in announce.iter().zip(next_hop_override.iter()) {
                checkpoint();
                if announce_source_exclusion == Some(route.peer) {
                    continue;
                }
                let key = (route.prefix, route.path_id);
                base.unicast.insert(key, route.clone());
                base.next_hop_overrides.remove(&key);
                if let Some(action) = action {
                    base.next_hop_overrides.insert(key, action.clone());
                }
            }
            for key in &vpn_withdraw {
                checkpoint();
                base.vpn.remove(&key.nlri_key);
            }
            for route in vpn_announce.iter() {
                checkpoint();
                base.vpn.insert(route.nlri.key(), route.clone());
            }
        };
        if self.replacement_summary_groups.is_some() {
            if let Some(mut base) = self.pending_regroup_baseline.remove(&peer) {
                update_baseline(&mut base, Some(self));
                self.pending_regroup_baseline.insert(peer, base);
            }
        } else if let Some(base) = self.pending_regroup_baseline.get_mut(&peer) {
            update_baseline(base, None);
        }
        if let Some(counts) = initial_admitted_counts {
            self.set_initial_group_admitted_counts(peer, counts);
        } else if !announce.is_empty()
            || !withdraw.is_empty()
            || !vpn_announce.is_empty()
            || !vpn_withdraw.is_empty()
        {
            self.clear_uncounted_admitted_receipt(
                peer,
                held_admission_partial || !announce.is_empty() || !vpn_announce.is_empty(),
            );
        }
        if held_admission_partial || held_proof_reserved || without_record.is_some() {
            // A held writer can catch up with or without its original proof.
            // Retire only the changes this envelope actually admitted.
            if let Some(mut extras) = self.pending_extra_withdraws.remove(&peer) {
                let mut changed = false;
                for route in announce.iter() {
                    self.replacement_checkpoint(false);
                    if announce_source_exclusion != Some(route.peer) {
                        changed |= extras.unicast.remove(&(route.prefix, route.path_id));
                    }
                }
                for key in withdraw.iter().filter(|_| without_record.is_some()) {
                    self.replacement_checkpoint(false);
                    changed |= extras.unicast.remove(key);
                }
                if !extras.unicast.is_empty() || !extras.vpn.is_empty() {
                    self.pending_extra_withdraws.insert(peer, extras);
                }
                if changed {
                    self.refresh_group_residue_gauge();
                }
            }
        }

        // ADR-0113 capacity gauges publish the committed admitted truth, so
        // they refresh here rather than at the enforcement seam above, which
        // runs before this commit. A limited peer republishes on every
        // envelope — an entirely blocked batch commits nothing and still
        // opens its episode — while an unlimited one pays only when its
        // unicast state actually moved, and then only for its usage series.
        if limited {
            self.settle_limit_at_fit(peer);
            self.refresh_outbound_limit_gauges(peer);
        } else if unicast_changed {
            self.refresh_outbound_usage_gauges(peer);
        }

        let remove_blocked = |pending: &mut HashMap<(Prefix, u32), crate::route::Route>, live| {
            for route in &otc_blocked {
                super::checkpoint_with_summary_reader(&readiness, None, false, live);
                pending.remove(&(route.prefix, route.path_id));
            }
        };
        if self.replacement_summary_groups.is_some() {
            if let Some(mut pending) = self.pending_otc_blocked.remove(&peer) {
                remove_blocked(&mut pending, Some(self));
                if !pending.is_empty() {
                    self.pending_otc_blocked.insert(peer, pending);
                }
            }
        } else if let Some(pending) = self.pending_otc_blocked.get_mut(&peer) {
            remove_blocked(pending, None);
            if pending.is_empty() {
                self.pending_otc_blocked.remove(&peer);
            }
        }
        #[cfg(feature = "bench-internals")]
        let bench_enqueue_started = bench_per_client_best_resync.then(std::time::Instant::now);
        if self.pending_group_admitted.contains_key(&peer) {
            use super::update_groups::admitted_recovery::Key;
            self.replacement_checkpoint(true);
            let removed = withdraw
                .iter()
                .map(|&(prefix, path_id)| Key::Unicast(prefix, path_id))
                .chain(
                    vpn_withdraw
                        .iter()
                        .map(|key| Key::Vpn(key.nlri_key, key.path_id)),
                );
            let known = (withdraw.is_empty() && vpn_withdraw.is_empty())
                .then(|| {
                    fresh_positions(
                        fresh_unicast.as_ref(),
                        &self.pending_group_admitted,
                        peer,
                        &announce,
                    )
                })
                .flatten();
            // The pre-send reservation above covered every candidate; this
            // batch only filtered them, so the commit skips a second count.
            if let Err(error) =
                self.with_summary_recovery_ledger(None, |ledger, _, readiness, live| {
                    if let Some(positions) = known {
                        #[cfg(test)]
                        let expected = shape_with_rows(
                            ledger,
                            peer,
                            announce.iter().zip(positions),
                            announce_source_exclusion,
                        );
                        let applied = ledger.apply_reserved_positioned_with_checkpoint(
                            peer,
                            announce
                                .iter()
                                .zip(positions)
                                .inspect(|_| {
                                    super::checkpoint_with_summary_reader(
                                        readiness, None, false, live,
                                    );
                                })
                                .filter(|(route, _)| announce_source_exclusion != Some(route.peer))
                                .map(|(route, position)| {
                                    (
                                        Key::Unicast(route.prefix, route.path_id),
                                        fresh_position(route, *position),
                                    )
                                }),
                            &mut |force| {
                                super::checkpoint_with_summary_reader(readiness, None, force, live);
                            },
                        );
                        #[cfg(test)]
                        assert_fresh_rows_admitted(
                            ledger,
                            peer,
                            expected,
                            &applied,
                            announce.iter().zip(positions),
                            announce_source_exclusion,
                        );
                        return applied;
                    }
                    let admitted = announce
                        .iter()
                        .inspect(|_| {
                            super::checkpoint_with_summary_reader(readiness, None, false, live);
                        })
                        .filter(|route| announce_source_exclusion != Some(route.peer))
                        .map(|route| Key::Unicast(route.prefix, route.path_id))
                        .chain(vpn_announce.iter().map(|route| {
                            let key = route.key();
                            Key::Vpn(key.nlri_key, key.path_id)
                        }));
                    ledger.apply_reserved_admitted_with_checkpoint(
                        peer,
                        admitted,
                        removed,
                        &mut |force| {
                            super::checkpoint_with_summary_reader(readiness, None, force, live);
                        },
                    )
                })
            {
                self.record_group_recovery_refusal(peer, error, false);
            }
            self.refresh_group_recovery_gauges();
        }
        let evpn_marker_bits = Self::evpn_admitted_marker_bits(&end_of_rib, &refresh_markers);
        if evpn_changed && evpn_complete_feed.is_none() && self.has_evpn_feed_completion(peer) {
            // An incomplete delta cannot renew an outstanding regroup feed.
            // Continue its existing resync; marker-only refusals never enter here.
            self.mark_outbound_dirty_inner(peer, false);
        }
        // An Add-Path receiver may still hold an RTBH path at a key another
        // row now takes (a reconnect, a GR helper's stale rows): send every
        // blackholing row before any ordinary one.
        let exempt_announce = if announce_source_exclusion.is_none()
            && shared_group_encode.is_none()
            && self.grouped_member_of(peer).is_none()
            && announce.iter().any(|route| route.path_id != 0)
        {
            exempt_first(
                &mut announce,
                &mut next_hop_override,
                |route| {
                    route
                        .communities()
                        .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
                        || (route.peer == crate::manager::helpers::LOCAL_PEER
                            && (crate::manager::helpers::unicast_deferral_exempt(route)
                                || local_sources
                                    .get(&(route.prefix, route.path_id))
                                    .is_some_and(|source| source.deferral_exempt)))
                },
                &mut || self.replacement_checkpoint(false),
            )
        } else {
            0
        };
        // Unchanged group withdrawals never need a member copy. After a
        // gate detaches them, still share any intact prefix and free its copy.
        let (shared_withdraw, withdraw) = match withdraw {
            Cow::Borrowed(_) => (
                shared_withdraw.expect("borrowed withdrawals retain their shared owner"),
                Vec::new(),
            ),
            Cow::Owned(mut withdraw) => {
                let shared = match shared_withdraw {
                    Some(shared) if shared.is_empty() => shared,
                    Some(shared) if withdraw.starts_with(&shared) => {
                        withdraw.drain(..shared.len());
                        if withdraw.is_empty() {
                            withdraw = Vec::new();
                        } else {
                            withdraw.shrink_to_fit();
                        }
                        shared
                    }
                    _ => SharedWithdrawals::default(),
                };
                (shared, withdraw)
            }
        };
        let mut update = OutboundRouteUpdate {
            exact_export_snapshot,
            announce_source_exclusion,
            announce_rules: Arc::default(),
            announce_rule_exclusion: None,
            announce,
            shared_withdraw,
            withdraw,
            end_of_rib,
            replay: None,
            refresh_markers,
            next_hop_override,
            flowspec_announce,
            flowspec_withdraw,
            evpn_announce,
            evpn_withdraw,
            bgpls_announce,
            bgpls_withdraw,
            vpn_announce,
            vpn_withdraw,
            labeled_announce,
            labeled_withdraw,
            rtc_announce,
            rtc_withdraw,
            otc_blocked,
            request_refresh_all_negotiated: false,
            shared_group_encode,
            exempt_announce,
            credit: None,
            latch: None,
        };
        // Every gate has passed, and the slot is reserved.
        if group_stage.is_some() {
            self.settle_direct_rows(peer, &update);
        }
        #[cfg(feature = "bench-internals")]
        let published = self
            .departure_probe
            .as_ref()
            .map_or(0, |probe| probe.withdrawals_for_receiver(peer, &update));
        match admission {
            _ if self.hold_page(peer, &tx, &mut update, &admission) => {}
            LadderAdmission::Slot(slot) => slot.send(update),
            LadderAdmission::Ordinary {
                permit,
                credit: None,
            } => enqueue_outbound_update(permit, update),
            LadderAdmission::Ordinary {
                permit,
                credit: Some(credit),
            } => enqueue_charged_outbound_update_with_reserve(
                &tx,
                permit,
                update,
                &credit,
                self.private_families(peer),
                usize::from(
                    self.peer_orr_vantage.contains_key(&peer)
                        && self.dirty_peers.contains(&peer)
                        && !self.selection_partial_caught_up(peer),
                ),
            ),
        }
        #[cfg(feature = "bench-internals")]
        if published != 0
            && let Some(probe) = &self.departure_probe
        {
            probe.withdrawals_published(published);
        }
        if let Some(count) = staged_evpn_count {
            self.set_evpn_admitted_count(peer, count);
        }
        if let Some(seal) = evpn_complete_feed {
            // Admission already committed. A failed completeness invariant
            // retains proof/dirty ownership; it cannot undo this enqueue.
            self.complete_evpn_feed_admitted(peer, seal, evpn_marker_bits);
        } else if evpn_marker_bits != 0 {
            self.evpn_feed_markers_admitted(peer, &tx, evpn_marker_bits);
        }
        if owns_refresh_prior
            && !self.retain_initial_group_admitted(peer)
            && !self.dirty_peers.contains(&peer)
            && !self.pending_regroup_baseline.contains_key(&peer)
        {
            self.release_group_admitted_keys(peer);
        }
        #[cfg(feature = "bench-internals")]
        if let Some(started) = bench_enqueue_started {
            super::bench_support::bench_record_per_client_best_enqueue(started.elapsed());
        }
        #[cfg(any(test, feature = "bench-internals"))]
        if has_committed_route_payload {
            self.adj_rib_out_commit_stats.successful_enqueues = self
                .adj_rib_out_commit_stats
                .successful_enqueues
                .saturating_add(1);
        }
        #[cfg(test)]
        super::slice_timing::record_work("retired_group_prior_keys", group_prior.len());
        #[cfg(test)]
        if let Some(observer) = &retirement_observer {
            observer("group_prior_retirement_before");
        }
        super::retire_hash_set(&mut group_prior, &mut || {
            self.replacement_checkpoint_at("group_prior_retirement", false);
        });
        #[cfg(test)]
        if let Some(observer) = &retirement_observer {
            observer("group_prior_retirement_after");
        }
        if withdrawals_only || (held_admission_partial && !held_admission_covered) {
            return self.outbound_commit_failed(
                peer,
                OutboundCommitFailure::Refused(OutboundCommitRefusal::SelectionGate),
            );
        }
        if eligible_was_caught_up && self.selection_resync_held(peer) {
            self.set_selection_partial_caught_up(peer, true);
        }
        Ok(has_committed_route_payload)
    }

    /// Keep the admitted `page` for one envelope with the other first-table
    /// pages `peer` gets in this turn ([`Self::join_pages_of`]). The envelope
    /// owns its channel slot and the credit of its rows from its first page
    /// on. Returns false, with `page` untouched and nothing held that it must
    /// follow, when the caller has to send it.
    fn hold_page(
        &mut self,
        peer: PeerId,
        tx: &tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
        page: &mut OutboundRouteUpdate,
        admission: &LadderAdmission<'_>,
    ) -> bool {
        use crate::outbound_credit::{JOINED_ROWS, OutboundCharge, beside_unicast, join, joinable};
        if self.joining_peer != Some(peer) || beside_unicast(page) {
            return false;
        }
        if let LadderAdmission::Ordinary {
            credit: Some(credit),
            ..
        } = admission
            && joinable(page)
        {
            // Half the credit, so that a session frees some while it sends the rest.
            let most = JOINED_ROWS.min(self.outbound_row_credit() / 2);
            let held = self.joined_pages.as_mut();
            if held.is_some_and(|held| join(&mut held.1, page, credit, most)) {
                return true;
            }
            self.send_joined_pages();
            // A prefix with many paths can exceed the limit alone. The caller
            // sends it in pieces.
            let rows = self.private_families(peer).rows(page);
            if rows <= most
                && let Ok(permit) = tx.clone().try_reserve_owned()
            {
                let mut held = std::mem::take(page);
                held.credit = Some(OutboundCharge::new(credit, rows));
                self.joined_pages = Some(Box::new((permit, held)));
                return true;
            }
        }
        self.send_joined_pages();
        false
    }

    /// Send what is held, and join the first-table pages of `peer` from here on.
    pub(in crate::manager) fn join_pages_of(&mut self, peer: Option<PeerId>) {
        if self.joining_peer != peer {
            self.send_joined_pages();
            self.joining_peer = peer;
        }
    }

    pub(in crate::manager) fn send_joined_pages(&mut self) {
        if let Some(pages) = self.joined_pages.take() {
            let (permit, held) = *pages;
            permit.send(held);
        }
    }

    pub(in crate::manager) fn replace_peer_export_policy_synchronously(
        &mut self,
        peer: PeerId,
        export_policy: Option<PolicyChain>,
    ) -> Result<(), RibCommandError> {
        self.record_session_export_policy(peer, None, export_policy.as_ref());
        self.with_replacement_summary_preflight(|manager| {
            let destination = manager.outbound_peers.contains_key(&peer).then(|| {
                manager.compute_update_group_membership_for_policy(
                    peer,
                    export_policy.as_ref(),
                    None,
                )
            });
            let affected = manager.replacement_summary_scope([(
                peer,
                destination.as_ref().and_then(GroupMembership::group_id),
            )]);
            manager.with_scoped_replacement_summary_reads("single", affected, |manager| {
                manager.replace_peer_export_policy(peer, export_policy, destination)
            })
        })
    }

    fn replace_peer_export_policy(
        &mut self,
        peer: PeerId,
        export_policy: Option<PolicyChain>,
        destination: Option<GroupMembership>,
    ) -> Result<(), RibCommandError> {
        let Some(destination) = destination else {
            return Err(RibCommandError::not_found(format!(
                "peer {peer} not registered for outbound updates"
            )));
        };
        // A content-equal replacement keeps the installed chain
        // INSTANCE, not just the group key: an update group's staging
        // handle shares the installed instance's ADR-0096 term-hit
        // counters (`PolicyChain::share`), so swapping in a fresh
        // (zeroed) content-equal instance would freeze what the
        // term-hits query reports while evaluations keep landing on
        // the group's old instance. The peer manager already skips
        // content-equal reinstalls at the fan-out; this guards the
        // seam itself for any other sender.
        if self.export_chains.get(&peer) == Some(&export_policy) {
            if self.update_groups.membership(peer) == Some(&destination) {
                self.create_installed_export_counters([peer]);
                return Ok(());
            }
        } else {
            self.export_chains.insert(peer, export_policy);
        }
        // Update-group membership recompute on the policy replacement
        // seam (per-peer gRPC edits, ADR-0076 live-impact txns, and
        // SIGHUP rpol overlays all funnel through this handler).
        // Content-equality keying makes a reinstall of an identical
        // chain key-stable — no regroup, and (key-stable fast path) NO
        // resync either: a grouped member's staged output is a pure
        // function of the key, so re-emitting would be a no-op flood.
        // Everything else — regrouped members (one-shot baseline diff)
        // and ungrouped peers (per-peer equality-suppressed diff) —
        // takes the dirty resync exactly as before.
        let before = self.grouped_member_of(peer);
        let mut evpn_feed = self.recompute_update_group_inner(peer, true, destination);
        self.create_installed_export_counters([peer]);
        let key_stable = before.is_some() && before == self.grouped_member_of(peer);
        if !key_stable {
            self.start_private_reload(peer, before);
            self.mark_outbound_dirty_with_evpn_feed(peer, &mut evpn_feed);
        }
        self.distribute_scoped_resync(
            [peer],
            evpn_feed.into_iter().map(|feed| (peer, feed)).collect(),
            false,
        );
        Ok(())
    }

    /// Record `export_policy` as what `peer`'s live sessions install when they
    /// next register: the one `session` that accepted it or, with `None`, all
    /// of them.
    ///
    /// An export-policy command reaches a registered peer's installed chain
    /// itself. A session whose registration is deferred, and one displaced by a
    /// connection collision, register later from this record. Their own report
    /// of the policy can still be queued by then, so each command records the
    /// policy where it is applied. A command skipped because its caller has gone
    /// records nothing.
    pub(super) fn record_session_export_policy(
        &mut self,
        peer: PeerId,
        session: Option<u64>,
        export_policy: Option<&PolicyChain>,
    ) {
        let mut fallback = None;
        for record in self.live_sessions.get_mut(&peer).into_iter().flatten() {
            if session.is_some_and(|id| id != record.session_id)
                || record.export_policy.as_ref() == export_policy
            {
                continue;
            }
            if let Some(job) = self
                .first_group_build
                .as_ref()
                .filter(|job| job.founded_by(peer, record))
            {
                if !record.registration_policy_fallback {
                    fallback = Some(job.paced_job());
                }
                record.registration_policy_fallback = true;
            }
            record.export_policy = export_policy.cloned();
        }
        if let Some(job) = fallback {
            self.note_paced_fallback(job, PacedFallbackCause::GroupChanged, peer);
        }
    }

    fn matches_export_registration(
        &self,
        peer: PeerId,
        expected: &crate::update::ExportRegistration,
    ) -> bool {
        self.outbound_session_ids
            .get(&peer)
            .is_some_and(|&id| expected.names(peer, id))
            && self
                .outbound_peers
                .get(&peer)
                .is_some_and(|writer| !writer.is_closed() && expected.matches_writer(writer))
    }

    pub(super) fn handle_replace_peer_export_policy(
        &mut self,
        peer: PeerId,
        expected_registration: Option<&crate::update::ExportRegistration>,
        export_policy: Option<PolicyChain>,
        reply: tokio::sync::oneshot::Sender<Result<(), RibCommandError>>,
    ) {
        if let Some(expected) = expected_registration
            && !self.matches_export_registration(peer, expected)
        {
            let error = match self.outbound_session_ids.get(&peer) {
                Some(owner) => RibCommandError::internal(format!(
                    "export retry for {peer} session {} has no matching live writer (registered session {owner})",
                    expected.session_id
                )),
                None => RibCommandError::not_found(format!("no outbound registration for {peer}")),
            };
            let _ = reply.send(Err(error));
            return;
        }
        let mut result = self.replace_peer_export_policy_synchronously(peer, export_policy);
        // A transport receiver can close during synchronous resync even though
        // no other RIB command can replace its registration in this turn.
        if result.is_ok()
            && let Some(expected) = expected_registration
            && !self.matches_export_registration(peer, expected)
        {
            result = Err(RibCommandError::internal(format!(
                "export retry for {peer} lost its original writer during resync"
            )));
        }
        self.publish_export_roster();
        let _ = reply.send(result);
    }

    /// Return limited members that need individual admission in caller order.
    /// A precommit failure hands off the original request before any emission.
    pub(super) fn handle_replace_peer_export_policies(
        &mut self,
        preparation: Option<CohortPreparation>,
        replacements: Vec<PeerExportPolicyReplacement>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::ExportPolicyCohortOutcome, String>,
        >,
    ) {
        self.begin_clean_policy_transition(preparation, replacements, Some(reply), None);
    }

    /// A rollback restore run as the clean transition. It executes newest
    /// first, as the authoritative restore does, and acknowledges an
    /// unregistered member `NotFound` rather than dropping it silently.
    pub(super) fn handle_restore_peer_export_policies(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::ExportPolicyRestoreOutcome, String>,
        >,
    ) {
        let execution: Vec<_> = replacements.into_iter().rev().collect();
        let receipts = execution
            .iter()
            .map(|replacement| {
                self.replacement_checkpoint(false);
                let peer = replacement.peer;
                if self.outbound_peers.contains_key(&peer) {
                    PeerExportPolicyRestoreReceipt::Deferred { peer }
                } else {
                    PeerExportPolicyRestoreReceipt::NotFound { peer }
                }
            })
            .collect();
        self.begin_clean_policy_transition(
            None,
            execution,
            None,
            Some(Box::new(CleanRestore { receipts, reply })),
        );
    }

    fn begin_clean_policy_transition(
        &mut self,
        preparation: Option<CohortPreparation>,
        replacements: Vec<PeerExportPolicyReplacement>,
        mut reply: Option<
            tokio::sync::oneshot::Sender<Result<crate::update::ExportPolicyCohortOutcome, String>>,
        >,
        mut restore: Option<Box<CleanRestore>>,
    ) {
        let batch_id = self.metrics.start_rib_policy_batch();
        let terminal = self.with_export_policy_readiness(|manager| {
            let readiness = manager.replacement_readiness.clone();
            let checkpoint = || super::replacement_readiness_checkpoint(&readiness, false);
            let mut replacements = replacements;
            let error = manager.pending_clean_policy_transition.as_ref().map(|_| {
                "internal RIB sequencing error: policy transition already in progress".to_string()
            });
            // An unregistered member has no outbound object to transition.
            // Skip it as the authoritative batch does; rejecting the cohort
            // would roll back every other member for no divergence. Each
            // way a member gets here installs the accepted chain later:
            // - a deferred `PeerUp`: the chain is recorded for its live
            //   session here, and the deferred registration re-reads that
            //   record;
            // - a session that went down, even one that exited after its
            //   acknowledgement: its next `PeerUp` carries the session's
            //   chain, and a replacement session is spawned from the peer
            //   manager's bookkeeping, which already holds the accepted
            //   chain. This is why the cohort commits rather than failing
            //   closed on a session that ended mid-reload.
            replacements.retain(|replacement| {
                checkpoint();
                let registered = manager.outbound_peers.contains_key(&replacement.peer);
                if !registered {
                    if error.is_none() {
                        manager.record_session_export_policy(
                            replacement.peer,
                            None,
                            replacement.export_policy.as_ref(),
                        );
                    }
                    info!(
                        peer = %replacement.peer,
                        "export-policy cohort skipped a peer not registered in the RIB; its registration installs the session's accepted policy"
                    );
                }
                registered
            });
            if replacements.is_empty() || error.is_some() {
                // With no member left, nothing will adopt a destination the
                // caller prepared for this cohort, and the caller discards
                // only on failure. Release it here; an in-flight transition
                // still owns its own destination.
                let discard_prepared = replacements.is_empty() && error.is_none();
                let result = if replacements.is_empty() {
                    Ok(crate::update::ExportPolicyCohortOutcome::Committed)
                } else {
                    Err(error.expect("nonempty rejected batch has an error"))
                };
                super::retire_vec(&mut replacements, &mut || checkpoint());
                manager.replacement_checkpoint(true);
                return Some((result, discard_prepared));
            }
            if let Some(mut prestage) = manager.pending_destination_prestage.take() {
                if prestage.reply.as_ref().is_some_and(|reply| !reply.is_closed()) {
                    manager.note_paced_fallback(PacedJob::DestinationPrestage, PacedFallbackCause::CleanTransition, prestage.peer);
                }
                manager.retire_prestaged_transition_inventory();
                if let Some(gid) = prestage.owned_destination() {
                    let _ = manager.discard_uncommitted_policy_transition_group(gid);
                }
                #[cfg(feature = "bench-internals")]
                prestage.buffers.memo.record_replacement_capacities(manager);
                prestage.buffers.retire_with(&mut || checkpoint());
                manager.replacement_checkpoint(true);
            }
            manager.metrics.set_rib_policy_transition_in_progress(true);
            let mut pending = PendingCleanPolicyTransition::new(replacements, reply.take());
            pending.restore = restore.take();
            pending.source_batch = Some(batch_id);
            pending.preparation = preparation;
            manager.pending_clean_policy_transition = Some(pending);
            None
        });
        if let Some((result, discard_prepared)) = terminal {
            if discard_prepared {
                if let Some(walk) = &self.pending_destination_prestage
                    && walk.reply.as_ref().is_some_and(|reply| !reply.is_closed())
                {
                    self.note_paced_fallback(
                        PacedJob::DestinationPrestage,
                        PacedFallbackCause::CleanTransition,
                        walk.peer,
                    );
                }
                if let Some(prepared) = preparation {
                    self.settle_prepared_clean_batch(prepared.id());
                } else {
                    self.discard_prepared_export_destination();
                }
            }
            self.publish_export_roster();
            Self::record_policy_source_batch(
                batch_id,
                0,
                if result.is_ok() { "empty" } else { "failed" },
            );
            if let Some(reply) = reply {
                let _ = reply.send(result.clone());
            }
            if let Some(CleanRestore { receipts, reply }) = restore.map(|restore| *restore) {
                let _ = reply.send(
                    result.map(|_| crate::update::ExportPolicyRestoreOutcome::Committed(receipts)),
                );
            }
        }
    }

    pub(super) fn handle_replace_peer_export_policies_authoritatively(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        reply: tokio::sync::oneshot::Sender<Result<Vec<PeerId>, RibCommandError>>,
    ) {
        // The caller's deadline may have lapsed while this command sat
        // in the actor queue — by then the reload has rolled back its
        // session chains, so applying the batch anyway would diverge
        // RIB export state from the rolled-back sessions with nobody
        // reading the outcome. An abandoned batch is skipped whole.
        if reply.is_closed() {
            info!(
                replacements = replacements.len(),
                "skipping abandoned authoritative export-policy batch: caller dropped the reply"
            );
            self.with_export_policy_readiness(|manager| {
                let mut replacements = replacements;
                while let Some(replacement) = replacements.pop() {
                    manager.replacement_checkpoint(true);
                    drop(replacement);
                }
                manager.replacement_checkpoint(true);
                drop(replacements);
                manager.replacement_checkpoint(true);
            });
            return;
        }
        self.accept_authoritative_replacement(
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            },
        );
    }

    pub(super) fn handle_restore_peer_export_policies_authoritatively(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        reply: tokio::sync::oneshot::Sender<
            Result<Vec<PeerExportPolicyRestoreReceipt>, RibCommandError>,
        >,
    ) {
        // Rollback remains authoritative after its caller's local wait expires:
        // the detached receiver owns the late acknowledgement, while this actor
        // must still repair the RIB. Never use `reply.is_closed()` as a reason to
        // skip compensation.
        self.accept_authoritative_replacement(
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            },
        );
    }

    /// The acceptance check has already run. Losing the receiver during
    /// private construction cannot cancel the command or its compensation.
    pub(in crate::manager) fn finish_authoritative_replacement(
        &mut self,
        command: RibUpdate,
        reload_fallback: Option<PacedFallbackCause>,
    ) {
        let batch_id = self.metrics.start_rib_policy_batch();
        self.authoritative_source_batch = Some(AuthoritativeSourceBatch {
            id: batch_id,
            groups: 0,
            outcome: "empty",
            reload_fallback,
        });
        match command {
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => {
                let result = self.apply_export_policy_replacements_deferring_residual(replacements);
                self.publish_export_roster();
                self.finish_authoritative_source_batch(result.is_ok());
                let _ = reply.send(result);
            }
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => {
                let result =
                    self.restore_export_policy_replacements_deferring_residual(replacements);
                self.publish_export_roster();
                self.finish_authoritative_source_batch(result.is_ok());
                let _ = reply.send(result);
            }
            _ => unreachable!("accepted authoritative replacement"),
        }
    }

    fn finish_authoritative_source_batch(&mut self, succeeded: bool) {
        if let Some(batch) = self.authoritative_source_batch.take() {
            Self::record_policy_source_batch(
                batch.id,
                batch.groups,
                if succeeded { batch.outcome } else { "failed" },
            );
        }
    }

    pub(super) fn record_policy_source_batch(batch_id: u64, groups: usize, outcome: &'static str) {
        info!(batch_id, groups, outcome, "policy source batch complete");
    }

    /// A whole rollback in one call, for tests: the rollback batch, then
    /// paced restore commands until no member is left `Deferred`.
    #[cfg(test)]
    pub(in crate::manager) fn restore_export_policy_replacements_synchronously(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
    ) -> Result<Vec<PeerExportPolicyRestoreReceipt>, RibCommandError> {
        let chains: HashMap<_, _> = replacements
            .iter()
            .map(|replacement| (replacement.peer, replacement.clone()))
            .collect();
        let mut receipts =
            self.restore_export_policy_replacements_deferring_residual(replacements)?;
        let mut pending: Vec<PeerId> = receipts
            .iter()
            .filter(|receipt| matches!(receipt, PeerExportPolicyRestoreReceipt::Deferred { .. }))
            .map(PeerExportPolicyRestoreReceipt::peer)
            .collect();
        let mut cost = None;
        while !pending.is_empty() {
            // The production intake holds the paced command until disposal.
            while self.optional_destination_retirement_active() {
                self.advance_optional_destination_retirement();
            }
            let outcome = self.apply_paced_export_policies(
                pending.iter().map(|peer| chains[peer].clone()).collect(),
                cost,
                true,
            )?;
            let mut owners = outcome.restored_sessions.into_iter().peekable();
            for receipt in &mut receipts {
                let peer = receipt.peer();
                if outcome.skipped.contains(&peer) {
                    *receipt = PeerExportPolicyRestoreReceipt::NotFound { peer };
                } else if pending.contains(&peer) && !outcome.pending.contains(&peer) {
                    *receipt = PeerExportPolicyRestoreReceipt::Restored {
                        peer,
                        original_matched: owners.next_if_eq(&peer).is_some(),
                    };
                }
            }
            cost = outcome.cost;
            pending = outcome.pending;
        }
        Ok(receipts)
    }

    /// Execute the batch of one exact rollback.
    ///
    /// Validation is complete before the shared authoritative mutation kernel
    /// runs. Duplicate identities reject wholesale instead of inheriting the
    /// forward batch's last-writer-wins fallback. Receipts preserve the actual
    /// newest-first execution order and make every departed peer explicit.
    /// Shared cohorts are restored here; every changed registered residual
    /// member keeps its installed chain and is acknowledged as `Deferred`
    /// for a paced restore command. Each member's resync then runs in a
    /// paced command instead of accumulating in this authoritative batch.
    pub(in crate::manager) fn restore_export_policy_replacements_deferring_residual(
        &mut self,
        mut replacements: Vec<PeerExportPolicyReplacement>,
    ) -> Result<Vec<PeerExportPolicyRestoreReceipt>, RibCommandError> {
        self.with_replacement_summary_preflight(|manager| {
            let (affected, mut plan) =
                manager.plan_replacement_summary(replacements.iter().rev(), true);
            plan.receipt.restore = true;
            manager.with_scoped_replacement_summary_reads("restore", affected, |manager| {
                manager.replacement_checkpoint(false);

                let mut seen = HashSet::with_capacity(replacements.len());
                if let Some(duplicate) = replacements
                    .iter()
                    .inspect(|_| manager.replacement_checkpoint(false))
                    .find(|replacement| !seen.insert(replacement.peer))
                {
                    let error = RibCommandError::internal(format!(
                        "duplicate peer {} in rollback export-policy batch",
                        duplicate.peer
                    ));
                    super::retire_hash_set(&mut seen, &mut || {
                        manager.replacement_checkpoint(false);
                    });
                    super::retire_vec(&mut replacements, &mut || {
                        manager.replacement_checkpoint(false);
                    });
                    manager.replacement_checkpoint(true);
                    return Err(error);
                }
                super::retire_hash_set(&mut seen, &mut || manager.replacement_checkpoint(false));
                if manager.pending_clean_policy_transition.is_some() {
                    super::retire_vec(&mut replacements, &mut || {
                        manager.replacement_checkpoint(false);
                    });
                    manager.replacement_checkpoint(true);
                    return Err(RibCommandError::internal(
                        "internal RIB sequencing error: policy transition already in progress",
                    ));
                }

                let execution = replacements
                    .into_iter()
                    .inspect(|_| manager.replacement_checkpoint(false))
                    .rev()
                    .collect::<Vec<_>>();
                let mut receipts = execution
                    .iter()
                    .inspect(|_| manager.replacement_checkpoint(false))
                    .map(|replacement| {
                        if manager.outbound_peers.contains_key(&replacement.peer) {
                            PeerExportPolicyRestoreReceipt::Restored {
                                peer: replacement.peer,
                                original_matched: false,
                            }
                        } else {
                            PeerExportPolicyRestoreReceipt::NotFound {
                                peer: replacement.peer,
                            }
                        }
                    })
                    .collect::<Vec<_>>();
                let outcome = manager.apply_planned_export_policy_replacements(
                    execution,
                    ResidualMode::DeferChanged,
                    plan,
                )?;
                let mut owners = outcome.restored_sessions.into_iter().peekable();
                let mut deferred: HashSet<PeerId> = outcome
                    .deferred
                    .into_iter()
                    .inspect(|_| manager.replacement_checkpoint(false))
                    .collect();
                for receipt in &mut receipts {
                    manager.replacement_checkpoint(false);
                    let peer = receipt.peer();
                    if deferred.contains(&peer) {
                        *receipt = PeerExportPolicyRestoreReceipt::Deferred { peer };
                    } else if let PeerExportPolicyRestoreReceipt::Restored {
                        original_matched,
                        ..
                    } = receipt
                    {
                        *original_matched = owners.next_if_eq(&peer).is_some();
                    }
                }
                super::retire_hash_set(&mut deferred, &mut || {
                    manager.replacement_checkpoint(false);
                });
                Ok(receipts)
            })
        })
    }

    /// Apply a batch of authoritative export-policy replacements in one
    /// actor call with ONE trailing distribution pass — the batched form
    /// of [`Self::replace_peer_export_policy_synchronously`] the
    /// clean-transition fallback hands whole cohorts to (per-client-best
    /// groups always land here per ADR-0126 Decision 8).
    ///
    /// A source group whose batched movers all target one compatible
    /// destination differing only in chain content takes the shared
    /// transition ([`Self::apply_batched_group_transition`]): a new
    /// destination is built once; an occupied destination keeps its staged
    /// table and incumbent members untouched. The old→new wire delta is
    /// derived once from the source group's shared view plus the
    /// ADR-0126 Decision 4 per-member exceptions (split horizon via
    /// `announce_source_exclusion`, lane substitutions as member-scoped
    /// supplements), and the announce payload is encode-once shared
    /// across the cohort. Everything else — mixed destinations,
    /// occupied dataset-dependent groups, ungrouped members, non-unicast
    /// profiles, rs-tagged or OTC-bearing deltas — takes the ordinary
    /// per-member regroup machinery (baseline snapshot + dirty resync),
    /// drained together by the single trailing pass.
    ///
    /// State commits entirely within this call: after validation there
    /// is no partial-state failure mode. Replacements naming peers no
    /// longer registered are skipped (serial-loop parity); a member
    /// whose emission cannot be prepared is marked dirty and healed by
    /// the ordinary resync from the committed state.
    #[cfg(test)]
    pub(in crate::manager) fn apply_export_policy_replacements_synchronously(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
    ) -> Result<(), RibCommandError> {
        self.apply_export_policy_replacements(replacements, ResidualMode::All)
            .map(|_| ())
    }

    /// The forward authoritative batch: the batch body described on the
    /// test-only `apply_export_policy_replacements_synchronously`, except that
    /// changed residual members are left unapplied, with their installed
    /// chain untouched, and returned in caller order.
    /// A shared cohort can also hand back individual members on large tables
    /// or when route-server controls can change per-client best paths.
    /// A residual move resyncs the member's
    /// whole table in every family it sends (EVPN, VPN, labeled unicast,
    /// `FlowSpec`, BGP-LS, or the unicast of an ungrouped, per-client-best or
    /// mixed-destination member). Even a session with no sendable families
    /// enumerates the Loc-RIB during its dirty resync, so all changed
    /// residual members go through [`Self::apply_paced_export_policies`],
    /// a few per RIB command within
    /// [`PACED_TURN_BUDGET`], and other work runs between those commands
    /// instead of waiting behind one actor turn growing with moved members ×
    /// rows. The rollback batch hands the same members back.
    pub(in crate::manager) fn apply_export_policy_replacements_deferring_residual(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
    ) -> Result<Vec<PeerId>, RibCommandError> {
        self.apply_export_policy_replacements(replacements, ResidualMode::DeferChanged)
            .map(|outcome| outcome.deferred)
    }

    /// One command of the paced walk: the batch body for the members that fit
    /// [`PACED_TURN_BUDGET`], in caller order, with one shared distribution
    /// pass. A member's recompute runs warm after the first in the turn, and
    /// the members' resyncs run back to back in one pass, which a turn per
    /// member does not get; the budget keeps the turn bounded.
    pub(in crate::manager) fn apply_paced_export_policies(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        cost: Option<PacedMemberCost>,
        restoring: bool,
    ) -> Result<PacedApplyOutcome, RibCommandError> {
        let started = std::time::Instant::now();
        let outcome = self.apply_export_policy_replacements(
            replacements,
            ResidualMode::Paced {
                cost,
                started,
                restoring,
            },
        )?;
        // The estimate only grows: a light member (a full writer, a mostly
        // split-horizon table) never lowers it.
        let measured = outcome.pass_max.map(|pass_share| PacedMemberCost {
            recompute: outcome.recompute_max,
            pass_share,
        });
        let cost = match (cost, measured) {
            (Some(known), Some(measured)) => Some(PacedMemberCost {
                recompute: known.recompute.max(measured.recompute),
                pass_share: known.pass_share.max(measured.pass_share),
            }),
            (known, measured) => known.or(measured),
        };
        Ok(PacedApplyOutcome {
            pending: outcome.deferred,
            skipped: outcome.skipped,
            applied: outcome.applied,
            restored_sessions: outcome.restored_sessions,
            cost,
        })
    }

    pub(super) fn handle_apply_paced_export_policies(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        cost: Option<PacedMemberCost>,
        reply: tokio::sync::oneshot::Sender<Result<PacedApplyOutcome, RibCommandError>>,
    ) {
        // A caller whose deadline lapsed has already queued its rollback
        // behind this command; applying it would only cost a turn.
        if reply.is_closed() {
            info!(
                replacements = replacements.len(),
                "skipping abandoned paced export-policy command: caller dropped the reply"
            );
            return;
        }
        let result = self.apply_paced_export_policies(replacements, cost, false);
        self.publish_export_roster();
        let _ = reply.send(result);
    }

    fn apply_export_policy_replacements(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        mode: ResidualMode,
    ) -> Result<ResidualOutcome, RibCommandError> {
        self.with_replacement_summary_preflight(|manager| {
            let (affected, plan) = manager.plan_replacement_summary(
                replacements.iter(),
                matches!(mode, ResidualMode::Paced { .. }),
            );
            manager.with_scoped_replacement_summary_reads("apply", affected, |manager| {
                manager.apply_planned_export_policy_replacements(replacements, mode, plan)
            })
        })
    }

    /// Classify with the proposed policy before the first neighbor-visible mutation.
    /// The authoritative cohort plan reuses these destinations. Rollback supplies
    /// its newest-first execution order here as well as in the mutation kernel.
    fn plan_replacement_summary<'a>(
        &mut self,
        replacements: impl ExactSizeIterator<Item = &'a PeerExportPolicyReplacement> + Clone,
        reject_duplicates: bool,
    ) -> (
        super::replacement_summaries::ReplacementSummaryScope,
        ReplacementPlan,
    ) {
        #[cfg(test)]
        super::grouped_move_work::input_shape(self);
        let mut receipt = AuthoritativeTransitionReceipt {
            input_peers: replacements.len(),
            outcome: "failed",
            classification: "rejected",
            failure_stage: "none",
            ..Default::default()
        };
        let precondition = std::time::Instant::now();
        let mut seen = HashSet::with_capacity(replacements.len());
        if self.pending_clean_policy_transition.is_none() {
            for replacement in replacements.clone() {
                receipt.duplicate_peers += usize::from(!seen.insert(replacement.peer));
                self.replacement_checkpoint(false);
            }
        }
        super::retire_hash_set(&mut seen, &mut || self.replacement_checkpoint(false));
        receipt.precondition_us =
            u64::try_from(precondition.elapsed().as_micros()).unwrap_or(u64::MAX);
        let classify = self.pending_clean_policy_transition.is_none()
            && (!reject_duplicates || receipt.duplicate_peers == 0);
        let mut destinations = Vec::with_capacity(replacements.len());
        let started = std::time::Instant::now();
        for replacement in replacements.clone() {
            #[cfg(test)]
            super::grouped_move_work::offered(replacement.peer);
            self.replacement_checkpoint(false);
            let membership = (classify && self.outbound_peers.contains_key(&replacement.peer))
                .then(|| {
                    let count = receipt.duplicate_peers == 0;
                    let membership = self.compute_update_group_membership_for_policy(
                        replacement.peer,
                        replacement.export_policy.as_ref(),
                        count.then_some(&mut receipt),
                    );
                    if count {
                        if membership.group_id().is_some() {
                            receipt.membership_grouped += 1;
                        } else {
                            receipt.membership_ungrouped += 1;
                        }
                    }
                    membership
                });
            destinations.push(membership);
        }
        receipt.destination_membership_us =
            u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let affected = self.replacement_summary_scope(replacements.zip(&destinations).map(
            |(replacement, membership)| {
                (
                    replacement.peer,
                    membership.as_ref().and_then(GroupMembership::group_id),
                )
            },
        ));
        (
            affected,
            ReplacementPlan {
                destinations,
                receipt,
            },
        )
    }

    fn apply_planned_export_policy_replacements(
        &mut self,
        replacements: Vec<PeerExportPolicyReplacement>,
        mode: ResidualMode,
        plan: ReplacementPlan,
    ) -> Result<ResidualOutcome, RibCommandError> {
        let ReplacementPlan {
            destinations,
            receipt: mut r,
        } = plan;
        let planning_us = r
            .precondition_us
            .saturating_add(r.destination_membership_us);
        let started = std::time::Instant::now();
        r.filtered_state_before = self.policy_filtered_routes.len();
        r.dirty_before = self.dirty_peers.len();
        r.pending_before = self.pending_regroup_baseline.len();
        r.groups_before = self.group_ribs.len();
        let previous_deferral =
            std::mem::replace(&mut self.update_groups.reclamation_deferred, true);
        let result = self.apply_export_policy_replacements_synchronously_inner(
            replacements,
            mode,
            destinations,
            &mut r,
        );
        self.update_groups.reclamation_deferred = previous_deferral;
        self.reclaim_unused_update_group_policies();
        if let Some(batch) = &mut self.authoritative_source_batch {
            batch.record(&r);
        }
        r.total_us = u64::try_from(started.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .saturating_add(planning_us);
        r.registration_membership_us = r
            .registered_peer_source_membership_scan_us
            .saturating_add(r.policy_compare_install_us)
            .saturating_add(r.destination_membership_us);
        let phases = [
            r.precondition_us,
            r.registration_membership_us,
            r.cohort_partition_us,
            r.cohort_precheck_us,
            r.destination_build_us,
            r.inventory_build_us,
            r.membership_commit_us,
            r.filtered_scope_build_us,
            r.member_emit_state_us,
            r.cohort_finalize_us,
            r.fallback_regroup_us,
            r.distribution_us,
            r.duplicate_fallback_us,
        ];
        r.remainder_us = r.total_us.saturating_sub(phases.into_iter().sum());
        r.filtered_state_after = self.policy_filtered_routes.len();
        r.dirty_after = self.dirty_peers.len();
        r.pending_after = self.pending_regroup_baseline.len();
        r.groups_after = self.group_ribs.len();
        info!(target: "authoritative_batch_phase", outcome=r.outcome, classification=r.classification,
            failure_stage=r.failure_stage, total_us=r.total_us, remainder_us=r.remainder_us,
            precondition_us=r.precondition_us, registration_membership_us=r.registration_membership_us,
            registered_peer_source_membership_scan_us=r.registered_peer_source_membership_scan_us,
            policy_compare_install_us=r.policy_compare_install_us,
            destination_membership_us=r.destination_membership_us,
            cohort_partition_us=r.cohort_partition_us, cohort_precheck_us=r.cohort_precheck_us,
            destination_build_us=r.destination_build_us, inventory_build_us=r.inventory_build_us,
            membership_commit_us=r.membership_commit_us, filtered_scope_build_us=r.filtered_scope_build_us,
            member_emit_state_us=r.member_emit_state_us, cohort_finalize_us=r.cohort_finalize_us,
            fallback_regroup_us=r.fallback_regroup_us, distribution_us=r.distribution_us,
            duplicate_fallback_us=r.duplicate_fallback_us, deferred_members=r.deferred_members,
            applied_members=r.applied_members,
            input_peers=r.input_peers,
            present_peers=r.present_peers, skipped_peers=r.skipped_peers, duplicate_peers=r.duplicate_peers,
            candidate_cohorts=r.candidate_cohorts, shared_cohorts=r.shared_cohorts,
            shared_members=r.shared_members, fallback_members=r.fallback_members,
            destination_ensures=r.destination_ensures, destination_builds=r.destination_builds,
            destination_adoptions=r.destination_adoptions, membership_moves=r.membership_moves,
            inventory_announces=r.inventory_announces,
            inventory_withdraws=r.inventory_withdraws, inventory_supplements=r.inventory_supplements,
            tombstones=r.tombstones, lagging_members=r.lagging_members,
            filtered_scope_prefixes=r.filtered_scope_prefixes, filtered_scope_member_visits=r.filtered_scope_member_visits,
            emits_attempted=r.emits_attempted, emits_succeeded=r.emits_succeeded,
            emits_degraded=r.emits_degraded, distribution_passes=r.distribution_passes,
            filtered_state_before=r.filtered_state_before, filtered_state_after=r.filtered_state_after,
            dirty_before=r.dirty_before, dirty_after=r.dirty_after,
            pending_before=r.pending_before, pending_after=r.pending_after,
            groups_before=r.groups_before, groups_after=r.groups_after,
            policy_equality_attempts=r.policy_equality_attempts,
            policy_equality_equal=r.policy_equality_equal,
            policy_equality_changed=r.policy_equality_changed,
            rpol_shared_backing=r.rpol_shared_backing,
            rpol_detached_backing=r.rpol_detached_backing,
            detached_prefix_set_entries=r.detached_prefix_set_entries,
            intern_candidates=r.intern_candidates, intern_hits=r.intern_hits,
            intern_misses=r.intern_misses, membership_grouped=r.membership_grouped,
            membership_ungrouped=r.membership_ungrouped,
            "authoritative_batch_phase");
        #[cfg(test)]
        self.authoritative_transition_receipts.push(r);
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the batch keeps validation, cohort selection, and the single \
                  distribution pass in one auditable transaction body"
    )]
    fn apply_export_policy_replacements_synchronously_inner(
        &mut self,
        mut replacements: Vec<PeerExportPolicyReplacement>,
        mode: ResidualMode,
        planned: Vec<Option<GroupMembership>>,
        receipt: &mut AuthoritativeTransitionReceipt,
    ) -> Result<ResidualOutcome, RibCommandError> {
        self.replacement_checkpoint(false);

        let phase = std::time::Instant::now();
        if self.pending_clean_policy_transition.is_some() {
            receipt.precondition_us = receipt
                .precondition_us
                .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
            receipt.failure_stage = "precondition";
            super::retire_vec(&mut replacements, &mut || {
                self.replacement_checkpoint(false);
            });
            self.replacement_checkpoint(true);
            return Err(RibCommandError::internal(
                "internal RIB sequencing error: policy transition already in progress",
            ));
        }
        // This path never consumes a prestaged inventory: drop it (and stop
        // its groups' key logs) ahead of every return below, the duplicate
        // fallback included.
        self.retire_prestaged_transition_inventory();
        let n_replacements = replacements.len();
        // Duplicate targets: the cohort math below assumes one
        // replacement per peer. Apply duplicates in caller order through
        // the single-peer seam instead — last-writer-wins, exactly the
        // serial loop's shape (a departed peer is skipped identically).
        if receipt.duplicate_peers != 0 && matches!(mode, ResidualMode::Paced { .. }) {
            receipt.failure_stage = "precondition";
            super::retire_vec(&mut replacements, &mut || {
                self.replacement_checkpoint(false);
            });
            self.replacement_checkpoint(true);
            return Err(RibCommandError::internal(
                "internal RIB sequencing error: duplicate peer in a paced export-policy command",
            ));
        }
        // Members handed back below are recorded too: the caller's next
        // command moves them, or its rollback records their prior policy.
        for replacement in &replacements {
            self.replacement_checkpoint(false);
            self.record_session_export_policy(
                replacement.peer,
                None,
                replacement.export_policy.as_ref(),
            );
        }
        if receipt.duplicate_peers != 0 {
            receipt.precondition_us = receipt
                .precondition_us
                .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
            let duplicate_started = std::time::Instant::now();
            for (replacement, destination) in replacements.into_iter().zip(planned) {
                self.replacement_checkpoint(false);
                match self.replace_peer_export_policy(
                    replacement.peer,
                    replacement.export_policy,
                    destination,
                ) {
                    Ok(()) | Err(RibCommandError::NotFound(_)) => {}
                    Err(error) => {
                        receipt.failure_stage = "duplicate_fallback";
                        receipt.duplicate_fallback_us =
                            u64::try_from(duplicate_started.elapsed().as_micros())
                                .unwrap_or(u64::MAX);
                        return Err(error);
                    }
                }
            }
            receipt.duplicate_fallback_us =
                u64::try_from(duplicate_started.elapsed().as_micros()).unwrap_or(u64::MAX);
            receipt.outcome = "committed";
            receipt.classification = "duplicate-fallback";
            return Ok(ResidualOutcome::default());
        }
        receipt.precondition_us = receipt
            .precondition_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        // A still-running destination preparation cannot be trusted
        // mid-walk (same guard as the cohort transition command).
        if let Some(mut prestage) = self.pending_destination_prestage.take() {
            if prestage
                .reply
                .as_ref()
                .is_some_and(|reply| !reply.is_closed())
            {
                self.note_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::SourceChanged,
                    prestage.peer,
                );
            }
            if let Some(gid) = prestage.owned_destination() {
                let _ = self.discard_uncommitted_policy_transition_group(gid);
            }
            #[cfg(feature = "bench-internals")]
            prestage.buffers.memo.record_replacement_capacities(self);
            prestage
                .buffers
                .retire_with(&mut || self.replacement_checkpoint(false));
            self.replacement_checkpoint(true);
        }
        let phase = std::time::Instant::now();
        let mut present: Vec<PeerExportPolicyReplacement> = Vec::with_capacity(replacements.len());
        let mut n_skipped_unregistered = 0_usize;
        let mut skipped = Vec::new();
        let mut destinations = Vec::with_capacity(replacements.len());
        for (replacement, membership) in replacements.into_iter().zip(planned) {
            self.replacement_checkpoint(false);
            if let Some(membership) = membership {
                destinations.push(membership);
                present.push(replacement);
            } else {
                info!(
                    peer = %replacement.peer,
                    "authoritative export-policy batch skipped a peer no longer registered in the RIB; a reconnect will install the desired policy"
                );
                n_skipped_unregistered += 1;
                skipped.push(replacement.peer);
            }
        }
        // Previous memberships, captured before any mutation.
        let previous: Vec<Option<usize>> = present
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .map(|replacement| self.grouped_member_of(replacement.peer))
            .collect();
        receipt.registered_peer_source_membership_scan_us =
            u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX);
        let phase = std::time::Instant::now();
        // Chains this batch replaced (the installed instances, so their
        // term-hit counters survive), kept only so a deferred member can be
        // returned with its installed chain untouched.
        let mut displaced: HashMap<PeerId, Option<Option<PolicyChain>>> = HashMap::new();
        let tracks_displaced = matches!(
            mode,
            ResidualMode::DeferChanged | ResidualMode::Paced { .. }
        );
        // Install the new chains (content-equal INSTANCE guard — see
        // `replace_peer_export_policy_synchronously` for the ADR-0096
        // term-hit rationale). The command-entry plan already classified destinations.
        for replacement in &present {
            self.replacement_checkpoint(false);
            receipt.policy_equality_attempts += 1;
            let equal =
                self.export_chains.get(&replacement.peer) == Some(&replacement.export_policy);
            if equal {
                receipt.policy_equality_equal += 1;
            } else {
                receipt.policy_equality_changed += 1;
            }
            if let (Some(Some(old)), Some(new)) = (
                self.export_chains.get(&replacement.peer),
                replacement.export_policy.as_ref(),
            ) {
                for (old_policy, new_policy) in old
                    .policies
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .zip(&new.policies)
                {
                    self.replacement_checkpoint(false);
                    if let (Some(old_rpol), Some(new_rpol)) = (&old_policy.rpol, &new_policy.rpol) {
                        if std::sync::Arc::ptr_eq(old_rpol, new_rpol) {
                            receipt.rpol_shared_backing += 1;
                        } else {
                            receipt.rpol_detached_backing += 1;
                            receipt.detached_prefix_set_entries += new_rpol
                                .prefix_sets
                                .iter()
                                .inspect(|_| self.replacement_checkpoint(false))
                                .map(|set| set.entries().len())
                                .sum::<usize>();
                        }
                    }
                }
            }
            if !equal {
                let prior = self
                    .export_chains
                    .replace(replacement.peer, replacement.export_policy.clone());
                if tracks_displaced {
                    displaced.insert(replacement.peer, prior);
                }
            }
        }
        receipt.policy_compare_install_us =
            u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX);
        receipt.present_peers = present.len();
        receipt.skipped_peers = n_skipped_unregistered;

        // Candidate cohorts: batched movers of one source group whose
        // destinations agree. A source group with mixed or ungrouped
        // destinations degrades wholesale to the per-member machinery.
        let phase = std::time::Instant::now();
        let mut cohorts: Vec<(usize, usize, Vec<PeerId>)> = Vec::new();
        let mut residual: Vec<PeerId> = Vec::new();
        {
            let mut by_source: HashMap<usize, Option<(usize, Vec<PeerId>)>> = HashMap::new();
            for (index, replacement) in present
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .enumerate()
            {
                self.replacement_checkpoint(false);
                if !matches!(mode, ResidualMode::Paced { .. })
                    && self.outbound_prefix_limits.contains_key(&replacement.peer)
                {
                    residual.push(replacement.peer);
                    continue;
                }
                match (previous[index], destinations[index].group_id()) {
                    (Some(source), Some(destination)) if source != destination => {
                        match by_source
                            .entry(source)
                            .or_insert_with(|| Some((destination, Vec::new())))
                        {
                            Some((expected, members)) if *expected == destination => {
                                members.push(replacement.peer);
                            }
                            entry => *entry = None,
                        }
                    }
                    _ => residual.push(replacement.peer),
                }
            }
            // Deterministic cohort order (source gid) so two source
            // groups converging on one destination resolve stably: the
            // first builds it and later qualifying cohorts reuse its view.
            let mut sources: Vec<usize> = by_source.keys().copied().collect();
            sources.sort_unstable();
            for source in sources {
                self.replacement_checkpoint(false);
                if let Some((destination, members)) = by_source.remove(&source).flatten() {
                    cohorts.push((source, destination, members));
                    continue;
                }
                // A split source cannot move together. A paced command already
                // owns its per-member walk and did not attempt a shared move.
                if !matches!(mode, ResidualMode::Paced { .. }) {
                    self.note_authoritative_cohort_refusal(PacedFallbackCause::IneligibleShape);
                }
                for (index, replacement) in present
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .enumerate()
                {
                    self.replacement_checkpoint(false);
                    if previous[index] == Some(source)
                        && (matches!(mode, ResidualMode::Paced { .. })
                            || !self.outbound_prefix_limits.contains_key(&replacement.peer))
                        && destinations[index]
                            .group_id()
                            .is_some_and(|destination| Some(destination) != previous[index])
                    {
                        residual.push(replacement.peer);
                    }
                }
            }
        }
        receipt.candidate_cohorts = cohorts.len();
        receipt.cohort_partition_us =
            u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX);

        let large_table = self.loc_rib.len() >= self.initial_member_replay_min_routes();
        // A withdrawal can cross the threshold between build pages. Keep
        // the reservation split for the destination we already repaired.
        let defer_retries = matches!(mode, ResidualMode::DeferChanged)
            && (large_table || self.reload_destination_ready());
        let mut retry_peers = Vec::new();
        let mut n_shared_members = 0_usize;
        let mut n_destination_groups = 0_usize;
        let mut unused = Vec::new();
        for (source, destination, mut members) in cohorts {
            self.replacement_checkpoint(false);
            // A paced command budgets every member and applies them in caller
            // order, so none takes the unbudgeted shared transition.
            if matches!(mode, ResidualMode::Paced { .. }) {
                residual.extend(members);
                continue;
            }
            // Even a small controlled PCB cohort may need ranked fallbacks.
            // Decide before filtering: a handback keeps lagging members on
            // OLD with their source tombstones until their paced command.
            let handback = defer_retries
                || (matches!(mode, ResidualMode::DeferChanged)
                    && self
                        .group_ribs
                        .get(&source)
                        .is_some_and(|group| group.per_client_best)
                    && members
                        .iter()
                        .any(|peer| self.peer_rs_control.contains_key(peer)));
            // Only a completed reload build can pair the shared unicast
            // delta with a private FlowSpec operation.
            // A completed join may share the paged result only with the
            // same lag, writer and reservation checks as a ready member.
            let paged = self.reload_destination_matches(destination);
            let mut counted_refusal = false;
            let unrecorded_mask = members
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .fold(0, |mask, &peer| mask | self.unrecorded_hold_mask(peer));
            let exposed = self.held_policy_exposed(destination, unrecorded_mask);
            let unrecorded: Vec<PeerId> = members
                .iter()
                .copied()
                .filter(|&peer| {
                    self.unrecorded_hold_mask(peer) & exposed != 0
                        && self.shared_capture_group(peer).is_some()
                        && self.policy_transition_member_ready(peer, paged)
                })
                .collect();
            self.record_before_held_move(&unrecorded);
            members.retain(|&peer| {
                if self.policy_transition_member_ready(peer, paged)
                    && self.reload_session_member(peer, defer_retries.then_some(destination))
                {
                    // Keep OLD authoritative until this member's paced
                    // command can move it and give it one retry.
                    let cause =
                        if self.accepted_reload_build() && self.outbound_peers[&peer].is_closed() {
                            PacedFallbackCause::WriterUnavailable
                        } else if self.held_policy_mask(peer) != 0
                            && let Some(cause) = self.admission_proof_refusal(peer)
                        {
                            cause.into()
                        } else if self.unrecorded_hold_mask(peer) & exposed != 0 {
                            PacedFallbackCause::MissingProof
                        } else if handback && self.policy_member_lagging(peer) {
                            PacedFallbackCause::AlreadyDirty
                        } else {
                            return true;
                        };
                    self.note_paced_fallback(PacedJob::AuthoritativeCohort, cause, peer);
                    counted_refusal = true;
                } else if self.export_reload_held(peer)
                    || (paged && !self.is_initial_member_replay(peer))
                {
                    // A reload-held member cannot take the shared path; its
                    // handback is a per-member cohort fallback even in a
                    // mixed cohort where other members still share. So is
                    // that of a member that still owes a marker or a row. A
                    // live replay goes on under the new policy.
                    self.note_paced_fallback(
                        PacedJob::AuthoritativeCohort,
                        PacedFallbackCause::IneligibleShape,
                        peer,
                    );
                    counted_refusal = true;
                }
                residual.push(peer);
                false
            });
            if members.is_empty() {
                // A member refusal already names the handback. Keep the
                // cohort-wide shape cause for batches with no eligible mover.
                if !counted_refusal {
                    self.note_authoritative_cohort_refusal(PacedFallbackCause::IneligibleShape);
                }
                continue;
            }
            if self.apply_batched_group_transition(
                source,
                destination,
                &mut members,
                handback.then_some((&mut residual, &mut unused)),
                receipt,
            ) {
                n_shared_members += members.len();
                n_destination_groups += usize::from(!members.is_empty());
                retry_peers.extend(members);
            } else {
                residual.extend(members);
            }
        }
        // A few new denials need no further turn.
        self.advance_denial_scans();
        // A later cohort may adopt the same table, or need the slot for
        // an unrelated destination. Only now do we know which tables lost.
        if !unused.is_empty() {
            self.retire_unused_batch_destinations(unused);
        }

        #[cfg(test)]
        if matches!(mode, ResidualMode::All) {
            // This whole-list reference runs its residual without the actor's
            // intake separating the authoritative and subsequent paced stages.
            while self.optional_destination_retirement_active() {
                self.advance_optional_destination_retirement();
            }
            while self.advance_denial_scans() {}
        }
        let n_residual_members = residual.len();
        // A paced command stops at a caller-order boundary: what it applies
        // is a prefix of its list, and the rest comes back in order.
        if matches!(mode, ResidualMode::Paced { .. }) {
            let order: HashMap<PeerId, usize> = present
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .enumerate()
                .map(|(index, replacement)| (replacement.peer, index))
                .collect();
            residual.sort_by_key(|peer| order.get(peer).copied().unwrap_or(usize::MAX));
        }
        // Per-member fallback: the ordinary regroup lifecycle (baseline
        // snapshot + dirty), drained by the one pass below — the exact
        // body of the single-peer seam, minus its per-call pass. A member
        // handed back (a changed residual in either authoritative batch, or
        // one past the paced budget) is restored to its installed chain.
        let mut deferred: HashSet<PeerId> = HashSet::new();
        let mut moved_capped = false;
        let (mut applied, mut recompute_max, mut over_budget) =
            (0_usize, std::time::Duration::ZERO, false);
        let mut estimate = if let ResidualMode::Paced { cost, .. } = mode {
            cost
        } else {
            None
        };
        let phase = std::time::Instant::now();
        let mut evpn_feeds = HashMap::new();
        for peer in residual {
            self.replacement_checkpoint(false);
            // A member whose installed chain already equals its target has
            // nothing to move: its chain, and with it its group key and
            // every exported row, stand as they are. It counts as applied
            // without the regroup below, which resyncs an ungrouped member's
            // whole table whatever the chain did; a rollback names every
            // captured member, and most of them the RIB never moved. The
            // comparison above reads the chain installed now, so a member
            // that registered under the candidate chain mid-walk is not
            // equal and is still restored.
            let unchanged = tracks_displaced && !displaced.contains_key(&peer);
            let hand_back = match mode {
                #[cfg(test)]
                ResidualMode::All => false,
                ResidualMode::DeferChanged => !unchanged,
                ResidualMode::Paced { started, .. } => {
                    #[cfg(test)]
                    let elapsed = self
                        .paced_elapsed_for_test
                        .unwrap_or_else(|| started.elapsed());
                    #[cfg(not(test))]
                    let elapsed = started.elapsed();
                    // An unchanged member costs nothing, so it never ends
                    // the applied prefix; one behind the prefix's end is
                    // still handed back, in caller order.
                    if !unchanged && !over_budget {
                        // A full writer can make the previous pass look free.
                        // Bound whole-table retries independently of that estimate.
                        let capped = self.outbound_prefix_limits.contains_key(&peer)
                            || (large_table && self.grouped_unicast_only(peer));
                        over_budget = (capped && moved_capped)
                            || !paced_admits_next(elapsed, applied, estimate);
                        moved_capped |= capped && !over_budget;
                    }
                    over_budget
                }
            };
            if hand_back {
                match displaced.remove(&peer) {
                    Some(Some(prior)) => {
                        self.export_chains.insert(peer, prior);
                    }
                    Some(None) => {
                        self.export_chains.remove(&peer);
                    }
                    None => {}
                }
                deferred.insert(peer);
                continue;
            }
            if unchanged {
                applied += 1;
                continue;
            }
            let member_started = std::time::Instant::now();
            let before = self.grouped_member_of(peer);
            let membership = self.compute_update_group_membership(peer);
            let reconciling = large_table
                && matches!(mode, ResidualMode::Paced { .. })
                && membership
                    .group_id()
                    .is_some_and(|destination| self.move_blocked_policy_member(peer, destination));
            if !reconciling {
                let mut evpn_feed = self.recompute_update_group_inner(peer, true, membership);
                let key_stable = before.is_some() && before == self.grouped_member_of(peer);
                if !key_stable {
                    self.start_private_reload(peer, before);
                    self.mark_outbound_dirty_with_evpn_feed(peer, &mut evpn_feed);
                }
                if let Some(feed) = evpn_feed {
                    evpn_feeds.insert(peer, feed);
                }
                retry_peers.push(peer);
            }
            applied += 1;
            let took = member_started.elapsed();
            #[cfg(test)]
            let took = self.paced_recompute_for_test.unwrap_or(took);
            recompute_max = recompute_max.max(took);
            // A later member in this turn is judged on the slowest recompute
            // seen so far, this command's included.
            if let Some(cost) = &mut estimate {
                cost.recompute = cost.recompute.max(took);
            }
        }
        receipt.fallback_regroup_us =
            u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX);
        // A paced command's members are its unit of work, not a fallback:
        // they log as `applied_members` so a reader can tell the paths apart.
        let (n_fallback_members, n_applied_members) = if matches!(mode, ResidualMode::Paced { .. })
        {
            (0, applied)
        } else {
            (n_residual_members - deferred.len(), 0)
        };
        self.create_installed_export_counters(
            present
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .map(|replacement| replacement.peer)
                .filter(|peer| !deferred.contains(peer)),
        );

        // Group tables and memberships moved above without a staging
        // pass; advertised-query continuations must not survive that.
        self.advance_advertised_pages();
        // Shared movers whose emission failed also need their attempt. A
        // deferred member keeps its old chain until its own paced command.
        let phase = std::time::Instant::now();
        // A paced command measures its applied members' own time in the pass.
        if matches!(mode, ResidualMode::Paced { .. }) {
            self.paced_member_costs = Some(retry_peers.iter().map(|&peer| (peer, None)).collect());
        }
        self.distribute_scoped_resync(retry_peers, evpn_feeds, false);
        let member_costs = self.paced_member_costs.take();
        receipt.distribution_us = u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX);
        let pass_max = member_costs.and_then(|costs| costs.into_values().flatten().max());
        receipt.distribution_passes = 1;
        receipt.shared_cohorts = n_destination_groups;
        receipt.shared_members = n_shared_members;
        receipt.fallback_members = n_fallback_members;
        receipt.applied_members = n_applied_members;
        receipt.deferred_members = deferred.len();
        receipt.outcome = "committed";
        // `paced`: nothing ran on the per-member path, but members were
        // handed back for their own commands.
        receipt.classification = if matches!(mode, ResidualMode::Paced { .. }) {
            "paced_apply"
        } else if n_fallback_members > 0 {
            "fallback"
        } else if !deferred.is_empty() {
            "paced"
        } else if n_shared_members > 0 {
            "shared"
        } else {
            "fallback"
        };
        #[cfg(any(test, feature = "bench-internals"))]
        {
            self.policy_transition_stats.batched_authoritative_batches = self
                .policy_transition_stats
                .batched_authoritative_batches
                .saturating_add(1);
            self.policy_transition_stats
                .batched_authoritative_shared_members = self
                .policy_transition_stats
                .batched_authoritative_shared_members
                .saturating_add(n_shared_members);
            self.policy_transition_stats
                .batched_authoritative_fallback_members = self
                .policy_transition_stats
                .batched_authoritative_fallback_members
                .saturating_add(n_fallback_members);
        }
        info!(
            outcome = "batched_authoritative",
            n_replacements,
            n_destination_groups,
            n_shared_members,
            n_fallback_members,
            n_deferred_members = deferred.len(),
            n_applied_members,
            restoring = receipt.restore,
            held_ipv4_members = receipt.held_policy_members[0],
            held_ipv6_members = receipt.held_policy_members[1],
            held_without_admitted_list = receipt.held_without_admitted_list,
            held_list_growth_refused = receipt.held_list_growth_refused,
            n_skipped_unregistered,
            "authoritative export-policy batch applied"
        );
        // Caller order, so the paced walk applies them as the batch would.
        let mut remaining = Vec::with_capacity(deferred.len());
        let mut restored_sessions = Vec::new();
        for replacement in &present {
            self.replacement_checkpoint(false);
            let peer = replacement.peer;
            if deferred.contains(&peer) {
                remaining.push(peer);
            } else if matches!(
                mode,
                ResidualMode::DeferChanged
                    | ResidualMode::Paced {
                        restoring: true,
                        ..
                    }
            ) && replacement
                .original_registration
                .as_ref()
                .is_some_and(|owner| self.matches_export_registration(peer, owner))
            {
                restored_sessions.push(peer);
            }
        }
        Ok(ResidualOutcome {
            restored_sessions,
            deferred: remaining,
            skipped,
            applied,
            recompute_max,
            pass_max,
        })
    }

    // A unicast group can also carry clients with private EVPN or FlowSpec work.
    pub(super) fn grouped_unicast_only(&self, peer: PeerId) -> bool {
        self.grouped_member_of(peer).is_some()
            && self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|families| {
                    !families.is_empty()
                        && families.iter().all(|f| f.1 == rustbgpd_wire::Safi::Unicast)
                })
    }

    /// Forget the refused exports of grouped `peer` that its table no longer
    /// offers it: denied, hidden by a control tag, or gone. `scope` names the
    /// prefixes to look up, else every refused export is. A refusal suppresses
    /// a withdrawal, so call this only once the client is up to date. A family
    /// whose policy is held keeps its refusals until then.
    pub(in crate::manager) fn retire_unoffered_refusals(
        &mut self,
        peer: PeerId,
        gid: usize,
        scope: Option<&HashSet<Prefix>>,
    ) {
        let Some(refused) = self.peer_unexportable.get(&peer) else {
            return;
        };
        let group = &self.group_ribs[&gid];
        let held = self.held_policy_mask(peer);
        let rs_control = self.rs_control_context(peer);
        // Grouped output is single-best.
        let unoffered = |key: &&ExactExportKey| {
            let ExactExportKey::Unicast(prefix, 0) = key else {
                return false;
            };
            #[cfg(test)]
            super::slice_timing::record_work("unoffered_refusal_probe", 1);
            held >> usize::from(matches!(prefix, Prefix::V6(_))) & 1 == 0
                && !group.member_retains(peer, prefix, 0, rs_control)
        };
        let checkpoint = || self.replacement_checkpoint(false);
        let stale: Vec<_> = if let Some(scope) = scope {
            (scope.iter().inspect(|_| checkpoint()))
                .filter_map(|prefix| refused.get(&ExactExportKey::Unicast(*prefix, 0)))
                .filter(unoffered)
                .cloned()
                .collect()
        } else {
            (refused.iter().inspect(|_| checkpoint()))
                .filter(unoffered)
                .cloned()
                .collect()
        };
        for key in stale {
            self.replacement_checkpoint(false);
            self.set_exact_export_rejection_with_view(peer, key, false, Some((gid, false)));
        }
    }

    /// Collect refused VPN keys that a grouped VPN resync (which already
    /// walks the whole group table) no longer retains for `peer`.
    pub(super) fn stale_grouped_vpn_rejections(
        &self,
        group: &super::update_groups::GroupRibOut,
        peer: PeerId,
        filter: Option<&super::RtcMembership>,
        retired: &mut Vec<ExactExportKey>,
    ) {
        let Some(rejected) = self.peer_unexportable.get(&peer) else {
            return;
        };
        for key in rejected {
            self.replacement_checkpoint(false);
            if let ExactExportKey::Vpn(vpn_key) = key
                && !self.selection_deferred(vpn_key.afi_safi())
                && !group.table.get_vpn(vpn_key).is_some_and(|route| {
                    route.peer != peer
                        && super::update_groups::rt_passes(filter, group.vpn_rt_ecs(route))
                })
            {
                retired.push(key.clone());
            }
        }
    }

    pub(super) fn clear_exact_export_rejections(
        &mut self,
        peer: PeerId,
        keys: Vec<ExactExportKey>,
    ) {
        for key in keys {
            self.replacement_checkpoint(false);
            if !self.peer_owes_proofless_grouped_withdrawal(peer, &key) {
                self.set_exact_export_rejection(peer, key, false);
            }
        }
    }

    /// The source of each announced row by key.
    fn announced_sources(&self, rows: &[crate::route::Route]) -> FastMap<(Prefix, u32), PeerId> {
        self.replacement_checkpoint(true);
        let mut index = FastMap::default();
        index.reserve(rows.len());
        self.replacement_checkpoint(true);
        for row in rows {
            self.replacement_checkpoint(false);
            #[cfg(test)]
            super::slice_timing::record_work("reserved_index", 1);
            index.insert((row.prefix, row.path_id), row.peer);
        }
        index
    }

    /// Retire only refusals covered by this member's reserved announcements.
    /// A shared winner is never advertised to its source. Its private lane, if
    /// changed, has a separate supplement with its own send reservation.
    fn clear_reserved_batch_refusals(
        &mut self,
        peer: PeerId,
        inventory: &super::update_groups::BatchedTransitionInventory,
        shared_sources: &mut Option<FastMap<(Prefix, u32), PeerId>>,
    ) {
        let Some(records) = self.peer_unexportable.get(&peer) else {
            return;
        };
        let mut cleared = Vec::new();
        let mut remember = |key| {
            if cleared.len() == cleared.capacity() {
                self.replacement_checkpoint(true);
                cleared.reserve(1);
                self.replacement_checkpoint(true);
            }
            cleared.push(key);
        };
        if records.capacity() < inventory.announce.len() {
            // The index costs a read of every announced route.
            let mut keys = records
                .iter()
                .inspect(|_| self.replacement_checkpoint(false));
            if !keys.any(|key| matches!(key, ExactExportKey::Unicast(..))) {
                return;
            }
            let sources =
                shared_sources.get_or_insert_with(|| self.announced_sources(&inventory.announce));
            for key in records {
                self.replacement_checkpoint(false);
                #[cfg(test)]
                super::slice_timing::record_work("reserved_record", 1);
                if let ExactExportKey::Unicast(prefix, path_id) = key
                    && sources
                        .get(&(*prefix, *path_id))
                        .is_some_and(|source| *source != peer)
                {
                    remember((*prefix, *path_id));
                }
            }
        } else {
            for row in inventory.announce.iter() {
                self.replacement_checkpoint(false);
                #[cfg(test)]
                super::slice_timing::record_work("reserved_shared", 1);
                if row.peer != peer
                    && records.contains(&ExactExportKey::Unicast(row.prefix, row.path_id))
                {
                    remember((row.prefix, row.path_id));
                }
            }
        }
        if let Some(supplement) = inventory.supplements.get(&peer) {
            for row in &supplement.announce {
                self.replacement_checkpoint(false);
                #[cfg(test)]
                super::slice_timing::record_work("reserved_supplement", 1);
                if records.contains(&ExactExportKey::Unicast(row.prefix, row.path_id)) {
                    remember((row.prefix, row.path_id));
                }
            }
        }
        for &(prefix, path_id) in &cleared {
            self.replacement_checkpoint(false);
            #[cfg(test)]
            super::slice_timing::record_work("reserved_clear", 1);
            self.set_exact_export_rejection(peer, ExactExportKey::Unicast(prefix, path_id), false);
        }
        self.replacement_checkpoint(true);
        drop(cleared);
        self.replacement_checkpoint(true);
    }

    /// Count one refused authoritative cohort; the decision names no peer,
    /// and a committed cohort counts zero.
    fn note_authoritative_cohort_refusal(&self, cause: PacedFallbackCause) {
        self.note_paced_fallback(PacedJob::AuthoritativeCohort, cause, None);
    }

    pub(super) fn policy_member_lagging(&self, peer: PeerId) -> bool {
        self.dirty_peers.contains(&peer)
            || self.pending_regroup_baseline.contains_key(&peer)
            || self.pending_extra_withdraws.contains_key(&peer)
    }

    /// Commit one qualifying cohort through the shared batched
    /// transition: reuse or build the destination table, derive the shared
    /// old→new delta plus ADR-0126 per-member exceptions once, move the
    /// memberships, and enqueue the encode-once shared payload per
    /// member. A refused cohort keeps its old policy and membership. A fresh
    /// speculative table and its partial inventory retire under one slot.
    #[expect(
        clippy::too_many_lines,
        reason = "the cohort commit keeps its gates, membership moves, and \
                  per-member emissions in one auditable body"
    )]
    fn apply_batched_group_transition(
        &mut self,
        source: usize,
        destination: usize,
        members: &mut Vec<PeerId>,
        handback: Option<(&mut Vec<PeerId>, &mut Vec<usize>)>,
        receipt: &mut AuthoritativeTransitionReceipt,
    ) -> bool {
        self.replacement_checkpoint(false);

        let phase = std::time::Instant::now();
        // The member check left mixed groups only with the paged destination.
        if !self.batched_transition_keys_qualify(source, destination) {
            self.note_authoritative_cohort_refusal(PacedFallbackCause::IneligibleShape);
            receipt.cohort_precheck_us = receipt
                .cohort_precheck_us
                .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
            return false;
        }
        // An occupied destination already owns its current staged view.
        // Read it for the movers' delta without rebuilding it or replaying
        // its incumbent members. In particular, a compensation cohort can
        // return to the prior group while an unchanged member remains there.
        // The batch entrypoint discarded any unfinished prestage before
        // classification; only an unowned destination may need building.
        let destination_owned = self
            .group_ribs
            .get(&destination)
            .is_some_and(|group| !group.members.is_empty());
        // An earlier cohort in this same command can move the last incumbent
        // out of a destination that was warm at admission. Leave its movers
        // to the ordinary deferred residual walk if another table owns the
        // build slot. No policy or membership for these movers has committed.
        if !destination_owned && self.policy_build_slot_occupied(destination) {
            self.note_authoritative_cohort_refusal(PacedFallbackCause::SlotBusy);
            return false;
        }
        // Dataset handles keep their identity when content is restored.
        // Until dependent re-evaluation runs, and a held family is released,
        // either staged view can still describe the other generation. An
        // occupied group cannot be rebuilt here without emitting its
        // incumbents' deltas, so such a view keeps the authoritative
        // per-member path.
        if destination_owned
            && [source, destination]
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .filter_map(|gid| self.group_ribs.get(gid))
                .any(|group| !self.group_datasets_current(group))
        {
            self.note_authoritative_cohort_refusal(PacedFallbackCause::IneligibleShape);
            receipt.cohort_precheck_us = receipt
                .cohort_precheck_us
                .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
            return false;
        }
        // A unicast cohort can use an idle slot to resolve a
        // route-dependent decision. A refusal must retain physical ownership
        // independently of whether the caller ever submits its paced walk.
        let destination_existed = self.group_ribs.contains_key(&destination);
        let prepared_handback = !destination_owned
            && destination_existed
            && self.prepared_destination == Some(destination)
            && self.prepared_clean_batch.is_some();
        let speculative = (!destination_existed || prepared_handback)
            && !self.cold_batched_inventory_can_commit(source, destination, members);
        if speculative
            && let Some(cause) =
                self.uncertain_policy_destination_refusal_for(source, prepared_handback)
        {
            // One cause per guarded input: slot contention is not the same
            // refusal as an absent or OTC-bearing source.
            self.note_authoritative_cohort_refusal(cause);
            receipt.cohort_precheck_us = receipt
                .cohort_precheck_us
                .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
            return false;
        }
        // Keep a matching completed Prepare owned until the inventory commits;
        // retire a stale mismatched Prepare (e.g. a peer changed group in the
        // seam) in pages when the optional slot is free.
        if let Some(prepared) = self.prepared_destination.take_if(|gid| *gid != destination) {
            self.prepared_clean_batch = None;
            if self
                .group_ribs
                .get(&prepared)
                .is_some_and(|group| group.members.is_empty())
                && self.first_group_slot_available_ignoring_prepared()
            {
                self.retire_cancelled_optional_destination(prepared, None);
            } else {
                let _ = self.discard_uncommitted_policy_transition_group(prepared);
            }
        }
        let Some(&exemplar) = members.first() else {
            self.note_authoritative_cohort_refusal(PacedFallbackCause::IneligibleShape);
            receipt.cohort_precheck_us = receipt
                .cohort_precheck_us
                .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
            return false;
        };
        receipt.cohort_precheck_us = receipt
            .cohort_precheck_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        // The join-time build discards staging deltas, so it must never
        // run against an occupied destination. Membership and emission below
        // name only movers; incumbent counters and withdrawal residue stay
        // with the existing group and its ordinary retry path.
        let phase = std::time::Instant::now();
        let mut paged_build = false;
        let mut comparison = None;
        let mut adopted_prepared = false;
        if !destination_owned {
            if speculative && !prepared_handback {
                self.paced_policy_destination = Some(destination);
            }
            if let Some((mut table, compared)) = self.take_authoritative_destination(destination) {
                paged_build = true;
                comparison = compared;
                // The one-turn build below counts straight into the installed
                // chain, whether or not the cohort can then move. A table that
                // nobody takes now can also still get members later.
                if let (Some(staged), Some(installed)) =
                    (&mut table.export_chain, self.export_policy_for(exemplar))
                {
                    let merged = staged.merge_counters_into(Arc::clone(installed.hit_counters()));
                    debug_assert!(merged, "the table was built with the installed policy");
                }
                let replaced = self.publish_first_group(destination, table);
                debug_assert!(replaced.is_none());
            } else {
                adopted_prepared = prepared_handback;
                self.ensure_group_table(destination, exemplar);
            }
            receipt.destination_ensures += 1;
        }
        if destination_existed {
            receipt.destination_adoptions += 1;
        } else {
            receipt.destination_builds += 1;
        }
        receipt.destination_build_us = receipt
            .destination_build_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        let phase = std::time::Instant::now();
        // A freshly built destination stages only Loc-RIB keys. A retained
        // destination can contribute other prefixes to the logical denial scope.
        let mut filtered_scope = HashSet::new();
        let mut rs_asns: Vec<u32> = members
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .filter_map(|member| self.peer_rs_control.get(member).copied())
            .collect();
        rs_asns.sort_unstable();
        rs_asns.dedup();
        // A paged reload brings the move that its pages compared.
        let compared = comparison.and_then(|comparison| {
            let pair = (source, destination);
            self.finish_reload_comparison(comparison, pair, members, &mut rs_asns)
        });
        let mut inventory = {
            let Some(source_group) = self.group_ribs.get(&source) else {
                self.note_authoritative_cohort_refusal(PacedFallbackCause::UnpublishedTable);
                if speculative && !prepared_handback {
                    self.retire_refused_authoritative_destination(destination, None);
                }
                receipt.inventory_build_us = receipt
                    .inventory_build_us
                    .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
                return false;
            };
            let destination_group = self
                .group_ribs
                .get(&destination)
                .expect("ensured destination");
            // RFC 9234 OTC enforcement rides inside the inventory build:
            // a blocked route in the emitted delta, or blocked-winner
            // residue on either side, degrades the cohort to the
            // per-member path, whose seams run the pre-commit backstop
            // (ADR-0126 Decision 5). A role-bearing route-server fleet
            // with no OTC-attributed routes — the rendered default —
            // shares normally.
            let walked = compared.unwrap_or_else(|| {
                Self::batched_transition_inventory(
                    source_group,
                    destination_group,
                    &rs_asns,
                    &|peer| self.rs_control_context(peer),
                    speculative,
                    |prefix| {
                        if destination_existed && self.loc_rib.get(&prefix).is_none() {
                            filtered_scope.insert(prefix);
                        }
                    },
                    &mut |force| {
                        if force {
                            self.replacement_checkpoint(true);
                        } else {
                            self.replacement_checkpoint_at("shared_inventory", false);
                        }
                    },
                )
            });
            match walked {
                Ok(inventory) => inventory,
                Err((cause, scratch)) => {
                    self.note_authoritative_cohort_refusal(cause);
                    if prepared_handback {
                        if scratch
                            .as_deref()
                            .is_some_and(super::update_groups::RejectedBatchedInventory::has_work)
                        {
                            self.prepared_clean_batch = None;
                            self.paced_policy_destination = Some(destination);
                            self.retire_refused_authoritative_destination(destination, scratch);
                        }
                    } else if speculative {
                        self.retire_refused_authoritative_destination(destination, scratch);
                    }
                    receipt.inventory_build_us = receipt.inventory_build_us.saturating_add(
                        u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX),
                    );
                    return false;
                }
            }
        };
        if let Some(new_denials) = inventory.new_denials {
            self.denials_compared(source, destination, new_denials);
        }
        // Controlled movers find their own corrections through the index.
        if inventory.fallback_changed {
            let readiness = &self.replacement_readiness;
            self.group_ribs
                .get_mut(&destination)
                .expect("ensured destination")
                .index_batched_destination(&mut || {
                    super::checkpoint_with_summary_reader(
                        readiness,
                        Some("shared_inventory"),
                        false,
                        None,
                    );
                });
        }
        // Tagged rows: each RS ASN's verdicts once per rule and its
        // rewritten rows once, as on the clean transition.
        if !inventory.classes.is_empty() {
            let mut builder =
                super::update_groups::RuleVariantsBuilder::new(&inventory.classes, &rs_asns);
            builder.take_verdicts(&inventory.classes, inventory.classes.len(), &mut || {
                self.replacement_checkpoint_at("rs_rule_verdicts", false);
            });
            builder.extend(
                &inventory.announce,
                &inventory.next_hop_override,
                &inventory.rules,
                inventory.announce.len(),
                &mut || self.replacement_checkpoint(false),
            );
            inventory.variants = builder.finish();
        }
        super::retire_vec(&mut rs_asns, &mut || self.replacement_checkpoint(false));
        receipt.inventory_build_us = receipt
            .inventory_build_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        receipt.inventory_announces += inventory.announce.len();
        receipt.inventory_withdraws += inventory.withdraw.len();
        receipt.inventory_supplements += inventory.supplements.len();

        // Everything below commits: no fallible step touches shared
        // state before this point.
        let mut source_tombstones: Vec<(Prefix, u32)> = self
            .group_ribs
            .get(&source)
            .map(|group| {
                group
                    .tombstones
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        receipt.tombstones += source_tombstones.len();
        // Without handback, move lagging members and resync them here.
        // With handback, the caller already set them aside before the ensure.
        let mut lagging = HashSet::new();
        if handback.is_none() {
            lagging.extend(members.iter().copied().filter(|&peer| {
                self.replacement_checkpoint(false);
                self.policy_member_lagging(peer)
            }));
        }
        let phase = std::time::Instant::now();
        let shared_encode = (!inventory.announce.is_empty())
            .then(|| Arc::new(crate::update::SharedGroupEncode::default()));
        let mut probe_cache = SharedUnicastProbeCache {
            paged: inventory
                .encoded
                .take()
                .map(|encoded| (Arc::clone(&inventory.announce), encoded)),
            ..SharedUnicastProbeCache::default()
        };
        let mut prepared = HashMap::new();
        let mut held_inventory = [None, None, None];
        let mut held_sources = [None, None, None];
        let mut held_encode = [None, None, None];
        let mut held_pools = [(); 3].map(|()| FastMap::default());
        // The 3 non-empty IPv4/IPv6 hold masks may coexist when a second
        // policy move lands between one member's release pages.
        let mut held_peers = HashMap::new();
        let mut proof_refusals = HashSet::new();
        // Private corrections may add at most the two tables' rows to this
        // turn. Further members take their own walk.
        let mut correction_visits =
            self.group_ribs[&source].table.len() + self.group_ribs[&destination].table.len();
        // The same for the routes that records of sent routes gain.
        let mut record_growth = correction_visits;
        // And for the withdrawn blackholes and the route targets read for each
        // member, which a small table does not limit. The turn reads the VPN
        // rows of both tables too.
        let vpn_rows = [source, destination].map(|gid| self.group_ribs[&gid].table.vpn_len());
        let mut member_rows = (correction_visits + vpn_rows.iter().sum::<usize>())
            .max(self.initial_member_replay_min_routes());
        let moved = self.moved_sources(source, destination);
        // Who held each withdrawn route, once for all members without a hold.
        let mut withdrawn_slots = None;
        let mut vpn = vpn::Reload::default();
        // Probe and reserve while the SOURCE projection is still authoritative.
        // Refusal leaves the wire untouched, so only failed members need keys.
        let source_batch = self
            .authoritative_source_batch
            .as_ref()
            .map(|batch| batch.id);
        // A new client moves only along with one that was there before, so it
        // takes only what those leave of the turn.
        let (joins, first): (Vec<_>, Vec<_>) = members
            .iter()
            .partition(|&&peer| paged_build && self.reload_joining(peer));
        for peer in first.into_iter().chain(joins) {
            self.replacement_checkpoint(false);
            // The source and destination have the same sendable families.
            // Build the shared immediate payload once, not once per client.
            let mask = self.held_policy_mask(peer);
            let held = mask != 0 && self.initial_group_admitted(peer).is_some();
            if mask != 0 {
                for (i, n) in receipt.held_policy_members.iter_mut().enumerate() {
                    *n += usize::from(mask & (1 << i) != 0);
                }
                // An absent list is not evidence of an out-of-memory event.
                receipt.held_without_admitted_list += usize::from(!held);
            }
            // Enrollment starts OLD for this move too. Only an earlier
            // sweep can owe keys outside the source → destination delta.
            let prior_old = held && self.held_policy_needs_old(peer);
            if held && handback.is_none() {
                self.enroll_held_policy_move(peer, mask);
            }
            if lagging.contains(&peer) {
                continue;
            }
            // The held projection and the reserved-refusal clear read the raw
            // rows only, so an rs-control member of a ruled inventory with
            // either takes its own resync instead.
            let ranked_fallback = inventory
                .fallback_changed
                .then(|| self.rs_control_context(peer))
                .flatten()
                .filter(|&rs| {
                    self.group_ribs[&source].may_need_rs_fallback(rs)
                        || self.group_ribs[&destination].may_need_rs_fallback(rs)
                });
            let private = held || self.peer_unexportable.contains_key(&peer);
            let corrected = ranked_fallback.is_none_or(|rs| {
                let (old, new) = (&self.group_ribs[&source], &self.group_ribs[&destination]);
                let Some(left) = new
                    .rs_change_visits(old, rs)
                    .filter(|_| !private)
                    .and_then(|visits| correction_visits.checked_sub(visits))
                else {
                    return false;
                };
                correction_visits = left;
                let changes = new.rs_member_changes(old, peer, rs, &mut || {
                    self.replacement_checkpoint_at("rs_member_changes", false);
                });
                let supplement = inventory.supplements.entry(peer).or_default();
                supplement.announce.extend(changes.announce);
                let next_hops = changes.next_hop_override;
                supplement.next_hop_override.extend(next_hops);
                supplement.withdraw.extend(changes.withdraw);
                true
            });
            let ruled_refusal = !corrected
                || (!inventory.classes.is_empty()
                    && self.peer_rs_control.contains_key(&peer)
                    && private);
            let held = held && !ruled_refusal;
            // The member's own rows go out as they are, unless they are read
            // again once its envelopes are reserved.
            let mut own = (!private)
                .then(|| inventory.supplements.remove(&peer))
                .flatten();
            let (view, encode) = if held {
                let view = held_inventory[mask - 1].get_or_insert_with(|| {
                    self.held_policy_shared_payload(destination, mask, &inventory)
                });
                self.held_policy_member_payload(peer, destination, &inventory, view, mask);
                (
                    &*view,
                    Some(&*held_encode[mask - 1].get_or_insert_with(|| {
                        Arc::new(crate::update::SharedGroupEncode::default())
                    })),
                )
            } else {
                (&inventory, shared_encode.as_ref())
            };
            receipt.emits_attempted += 1;
            let mut result = if ruled_refusal {
                Err((
                    PacedFallbackCause::RsControlMember,
                    "rs-control member needs individual delivery for fallback, hold or refusal",
                ))
            } else {
                let slots = (!held).then(|| {
                    &**withdrawn_slots
                        .get_or_insert_with(|| self.withdrawn_slots(source, &inventory.withdraw))
                });
                self.prepare_batched_member_envelopes(
                    peer,
                    source,
                    destination,
                    view,
                    &mut own,
                    &inventory.withdraw,
                    slots,
                    encode,
                    &mut probe_cache,
                    &mut vpn,
                )
            };
            if let Some(own) = own {
                inventory.supplements.insert(peer, own);
            }
            // Reserve both deliveries before changing membership. A full
            // writer or live resync hands the whole member back on OLD.
            let mut rules = None;
            if paged_build
                && result.is_ok()
                && (self.group_ribs[&destination].rtc_negotiated()
                    || (self.peer_sendable_families[&peer]
                        .iter()
                        .any(|family| super::EXEMPT_FLOWSPEC.contains(family))
                        && (self.loc_rib.flowspec_len() != 0
                            || self
                                .adj_ribs_out
                                .get(&peer)
                                .is_some_and(|rib| rib.flowspec_len() != 0))))
            {
                match self.begin_outbound_operation(peer, 1) {
                    Ok(mut op) => rules = Some(op.slot().expect("one reserved envelope")),
                    Err(failure) => {
                        result = Err((failure.paced_fallback_cause(), "no private family slot"));
                    }
                }
            }
            // Only a client that moves takes its part of the turn.
            if handback.is_some() && result.is_ok() {
                let mut rows = self.withdrawn_rows(peer, &moved);
                if self.group_ribs[&destination].rtc_negotiated() {
                    rows += self.loc_rib.rtc_len();
                }
                if let Some(left) = member_rows.checked_sub(rows) {
                    member_rows = left;
                } else {
                    result = Err((
                        PacedFallbackCause::IneligibleShape,
                        "the turn reads no further member's private rows",
                    ));
                }
            }
            let mut new_keys = Vec::new();
            if held && let Ok(envelopes) = &result {
                // A member is handed back once its list is too long, and that
                // search uses up what is left. So all members together look
                // up no more new routes than the two tables have, and one
                // more each.
                let limit = handback.as_ref().map_or(usize::MAX, |_| record_growth + 1);
                new_keys = self.held_policy_new_keys(
                    peer,
                    envelopes.iter().map(|(_, update)| update),
                    held_inventory[mask - 1].as_ref().expect("held projection"),
                    members,
                    &mut held_pools[mask - 1],
                    limit,
                );
                match record_growth.checked_sub(new_keys.len()) {
                    Some(left) => record_growth = left,
                    None if handback.is_some() => {
                        record_growth = 0;
                        result = Err((
                            PacedFallbackCause::IneligibleShape,
                            "the turn records no further member's new routes",
                        ));
                    }
                    None => {}
                }
            }
            let mut growth_refusal = None;
            if held
                && result.is_ok()
                && let Err(failure) = self.reserve_held_policy_handoffs(peer, &new_keys)
            {
                if prior_old || !self.owe_held_withdrawals(peer, &inventory) {
                    // Only its record names what the member still has to
                    // withdraw. Park a mover; a handback owns its source.
                    if handback.is_none() {
                        self.record_group_recovery_refusal(peer, failure, false);
                    } else if !prior_old {
                        // It waits for its sweep as after a second move.
                        self.enroll_held_policy_move(peer, mask);
                    }
                    receipt.held_list_growth_refused += 1;
                    result = Err((failure.cause.into(), "a policy sweep still owes keys"));
                } else {
                    // Held rows stay as they are. The release finds no record
                    // and resyncs the member, withdrawing what it owes.
                    growth_refusal = Some(failure);
                }
            }
            match result {
                Ok(envelopes) => {
                    // A handback has not moved: do not start a selection
                    // release against the wrong table on a failed reservation.
                    if held && handback.is_some() {
                        self.enroll_held_policy_move(peer, mask);
                    }
                    if growth_refusal.is_some() {
                        self.record_held_policy_handoffs(
                            peer,
                            envelopes.iter().map(|(_, u)| u),
                            &new_keys,
                            growth_refusal,
                        );
                        proof_refusals.insert(peer);
                        receipt.held_list_growth_refused += 1;
                    }
                    vpn.count_withdrawals(envelopes.iter().map(|(_, update)| update));
                    prepared.insert(peer, (envelopes, rules));
                    if held {
                        held_peers.insert(peer, (mask - 1, new_keys));
                    }
                }
                Err((cause, reason)) => {
                    debug!(%peer, reason, "shared export-policy delivery refused");
                    if handback.is_some() || ruled_refusal {
                        self.note_paced_fallback(PacedJob::AuthoritativeCohort, cause, peer);
                    }
                    if handback.is_none() {
                        self.capture_group_admitted_keys(peer);
                        self.mark_outbound_dirty(peer);
                        lagging.insert(peer);
                    }
                    receipt.emits_degraded += 1;
                }
            }
        }
        if paged_build && handback.is_some() {
            receipt.emits_degraded += self.release_unanchored_joins(&mut prepared);
        }
        if let Some((residual, unused)) = handback
            && prepared.len() != members.len()
        {
            // Only the reserved members commit. Failed members still own
            // their source proof and any withdrawals under the old policy.
            members.retain(|peer| {
                self.replacement_checkpoint(false);
                if prepared.contains_key(peer) {
                    true
                } else {
                    residual.push(*peer);
                    false
                }
            });
            if members.is_empty() && !destination_existed {
                self.paced_policy_destination
                    .take_if(|gid| *gid == destination);
                unused.push(destination);
            }
        }
        // Release the optional slot before moving members so an emptied source
        // (even with a single mover) finds the slot free for paged retirement.
        if adopted_prepared && !members.is_empty() {
            self.adopt_prepared_destination(destination);
        }
        // Only a completed single-cohort build or an adopted handed-over
        // prepared table can hand its slot to an emptied source. A member
        // handed back still owns the source.
        let page_source = (paged_build || adopted_prepared)
            && self.group_ribs[&source].members.len() == members.len();
        receipt.member_emit_state_us = receipt
            .member_emit_state_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        receipt.lagging_members += lagging.len();
        let phase = std::time::Instant::now();
        // A refused proof cannot reconstruct source inventory after this
        // membership commit. Retain common duties once in the destination;
        // complete proofs still intersect them with actual admission later.
        if !lagging.is_empty()
            && let Some(group) = self.group_ribs.get_mut(&destination)
        {
            let mut tombstones = std::mem::take(&mut group.tombstones);
            self.replacement_checkpoint(false);
            tombstones.extend(
                inventory
                    .withdraw
                    .iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .copied(),
            );
            self.replacement_checkpoint(false);
            self.group_ribs
                .get_mut(&destination)
                .expect("installed destination")
                .tombstones = tombstones;
        }
        let mut shared_sources = None;
        for &peer in members.iter() {
            self.replacement_checkpoint(false);
            if lagging.contains(&peer)
                && let Some(supplement) = inventory.supplements.get(&peer)
            {
                let mut extras = self
                    .pending_extra_withdraws
                    .remove(&peer)
                    .unwrap_or_default();
                extras.unicast.extend(
                    supplement
                        .withdraw
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .copied(),
                );
                self.pending_extra_withdraws.insert(peer, extras);
            }
            if lagging.contains(&peer) && !source_tombstones.is_empty() {
                let mut extras = self
                    .pending_extra_withdraws
                    .remove(&peer)
                    .unwrap_or_default();
                extras.unicast.extend(
                    source_tombstones
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .copied(),
                );
                self.pending_extra_withdraws.insert(peer, extras);
            }
            if !self.peer_unexportable.is_empty() && prepared.contains_key(&peer) {
                if let Some(&(slot, _)) = held_peers.get(&peer) {
                    self.clear_reserved_batch_refusals(
                        peer,
                        held_inventory[slot].as_ref().expect("held projection"),
                        &mut held_sources[slot],
                    );
                } else {
                    self.clear_reserved_batch_refusals(peer, &inventory, &mut shared_sources);
                }
            }
            if let Some(counts) = vpn.counts(peer) {
                self.group_ribs
                    .get_mut(&destination)
                    .expect("staged VPN")
                    .vpn_member_counts
                    .insert(peer, counts);
            }
            let lags = lagging.contains(&peer);
            self.commit_moved_member(
                peer,
                (source, destination),
                page_source,
                source_batch,
                &moved,
                !lags && !held_peers.contains_key(&peer),
            );
            receipt.membership_moves += 1;
            if lags {
                // Re-flag into the destination's dirty set (the leave
                // above dropped the source-side flag).
                self.mark_outbound_dirty(peer);
            }
        }
        if shared_sources.is_some() {
            self.replacement_checkpoint(true);
            drop(shared_sources);
            self.replacement_checkpoint(true);
        }
        receipt.membership_commit_us = receipt
            .membership_commit_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));

        // The phase receipt counts the prefixes that either table can deny.
        // The set holds only those outside the Loc-RIB.
        let phase = std::time::Instant::now();
        for &(prefix, _) in source_tombstones.iter().chain(&inventory.withdraw) {
            self.replacement_checkpoint(false);
            if self.loc_rib.get(&prefix).is_none() {
                filtered_scope.insert(prefix);
            }
        }
        let scope_len = self.loc_rib.len() + filtered_scope.len();
        self.replacement_capacity(
            "filtered_scope",
            filtered_scope.len(),
            filtered_scope.capacity(),
        );
        receipt.filtered_scope_prefixes += scope_len;
        receipt.filtered_scope_build_us = receipt
            .filtered_scope_build_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));

        let phase = std::time::Instant::now();
        let mut selected = None;
        let mut memo = ExportMemo::default();
        for &peer in members.iter() {
            self.replacement_checkpoint(false);
            let Some((envelopes, rules)) = prepared.remove(&peer) else {
                continue;
            };
            if let Some((slot, new_keys)) = held_peers.get(&peer) {
                if !proof_refusals.remove(&peer) {
                    let updates = envelopes.iter().map(|(_, u)| u);
                    self.record_held_policy_handoffs(peer, updates, new_keys, None);
                }
                self.install_held_policy_sources(
                    peer,
                    envelopes.iter().map(|(_, u)| u),
                    held_inventory[*slot].as_ref().expect("held projection"),
                    &mut held_sources[*slot],
                );
            } else {
                self.clear_uncounted_admitted_receipt(peer, true);
            }
            let mut stale_rtc = Vec::new();
            let rules = rules.and_then(|slot| {
                if self.group_ribs[&destination].rtc_negotiated() {
                    let (batch, stale) = self.private_rtc_batch(peer);
                    stale_rtc = stale;
                    let mut batch = batch?;
                    batch.slot = Some(slot);
                    return Some(batch);
                }
                let keys = selected.get_or_insert_with(|| {
                    self.loc_rib
                        .iter_flowspec()
                        .map(|route| {
                            self.replacement_checkpoint(false);
                            route.selection_key()
                        })
                        .collect()
                });
                let mut batch = self.reload_flowspec_batch(peer, keys, &mut memo)?;
                batch.slot = Some(slot);
                batch.exact_export_snapshot = envelopes
                    .first()
                    .and_then(|(_, u)| u.exact_export_snapshot.clone());
                Some(batch)
            });
            // Unicast, then VPN, then the private family in the same turn.
            for (permit, update) in envelopes {
                permit.send(update);
            }
            if let Some(batch) = rules
                && let Err(failure) = self.try_send_and_commit_outbound_update(peer, batch)
            {
                self.note_paced_fallback(
                    PacedJob::AuthoritativeCohort,
                    failure.paced_fallback_cause(),
                    peer,
                );
                self.mark_outbound_dirty(peer);
            } else {
                self.clear_exact_export_rejections(peer, stale_rtc);
            }
            receipt.emits_succeeded += 1;
            self.apply_batched_transition_counters(peer, &inventory);
            if let Some(evals) = vpn.evals(peer) {
                self.apply_group_policy_counters(peer, evals);
                crate::manager::helpers::set_adj_rib_out_prefixes(
                    &self.peer_series(peer),
                    crate::manager::helpers::L3VPN_FAMILIES,
                    self.grouped_vpn_advertised_lens(peer).unwrap_or_default(),
                );
            }
            self.retire_unoffered_refusals(peer, destination, None);
            receipt.filtered_scope_member_visits += scope_len;
            let advertised = self
                .grouped_advertised_unicast_lens(peer)
                .unwrap_or_default();
            crate::manager::helpers::set_adj_rib_out_prefixes(
                &self.peer_series(peer),
                crate::manager::helpers::UNICAST_FAMILIES,
                advertised,
            );
            self.refresh_outbound_gauges(peer);
        }
        memo.retire_with(&mut || self.replacement_checkpoint(false));
        receipt.member_emit_state_us = receipt
            .member_emit_state_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        let phase = std::time::Instant::now();
        self.finish_clean_policy_transition_commit();
        if let Some(batch_id) = source_batch {
            self.record_policy_source_disposition(batch_id, source, destination, members.len());
        }
        receipt.cohort_finalize_us = receipt
            .cohort_finalize_us
            .saturating_add(u64::try_from(phase.elapsed().as_micros()).unwrap_or(u64::MAX));
        info!(
            source_group = source,
            destination_group = destination,
            members = members.len(),
            announced = inventory.announce.len(),
            withdrawn = inventory.withdraw.len(),
            supplemented = inventory.supplements.len(),
            "applied batched authoritative export-policy transition"
        );
        probe_cache.retire_with(&mut || self.replacement_checkpoint_at("retirement", false));
        inventory.retire_with(&mut |force| self.replacement_checkpoint_at("retirement", force));
        for mut held in held_inventory.into_iter().flatten() {
            held.retire_with(&mut |force| self.replacement_checkpoint_at("retirement", force));
        }
        for _ in held_peers.drain() {
            self.replacement_checkpoint(false);
        }
        super::retire_vec(&mut source_tombstones, &mut || {
            self.replacement_checkpoint(false);
        });
        super::retire_hash_set(&mut lagging, &mut || self.replacement_checkpoint(false));
        super::retire_hash_set(&mut filtered_scope, &mut || {
            self.replacement_checkpoint(false);
        });
        self.replacement_checkpoint(true);
        true
    }

    /// The [`WithdrawnSlot`] of each withdrawn key, in the same order. All of
    /// them come from the group table that the moving members still use.
    fn withdrawn_slots(
        &self,
        source: usize,
        withdraw: &[(Prefix, u32)],
    ) -> Vec<Option<WithdrawnSlot>> {
        let group = &self.group_ribs[&source];
        let rs_control = !self.peer_rs_control.is_empty();
        self.replacement_checkpoint(true);
        let slots = withdraw.iter().map(|(prefix, path_id)| {
            self.replacement_checkpoint(false);
            #[cfg(test)]
            super::slice_timing::record_work("withdrawn_row_search", 1);
            group.withdrawn_slot(prefix, *path_id, rs_control)
        });
        slots.collect()
    }

    /// Prepare one clean cohort member's reserved wire delta: the
    /// shared announce payload (split horizon via
    /// `announce_source_exclusion`, encode-once via the shared cell)
    /// plus, when needed, one member-scoped envelope carrying the shared
    /// withdraws and the member's ADR-0126 lane corrections. Probes
    /// everything against the member's exact-export snapshot before
    /// reserving anything; the caller admits envelopes after committing
    /// memberships. A preparation failure leaves the wire untouched.
    /// `withdrawn_slots` is `None` for a member with a selection hold: its
    /// own record names the keys it holds.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "probe and reserve stay together so no envelope can be admitted on preparation failure"
    )]
    fn prepare_batched_member_envelopes(
        &mut self,
        peer: PeerId,
        source: usize,
        destination: usize,
        inventory: &super::update_groups::BatchedTransitionInventory,
        own: &mut Option<super::update_groups::BatchedMemberSupplement>,
        shared_withdraw: &[(Prefix, u32)],
        withdrawn_slots: Option<&[Option<WithdrawnSlot>]>,
        shared_encode: Option<&Arc<crate::update::SharedGroupEncode>>,
        probe_cache: &mut SharedUnicastProbeCache,
        vpn: &mut vpn::Reload,
    ) -> Result<Vec<ReservedEnvelope>, (PacedFallbackCause, &'static str)> {
        use PacedFallbackCause::{ExactExport, IneligibleShape, WriterUnavailable};
        self.replacement_checkpoint(false);

        let Some(sender) = self.outbound_peers.get(&peer).cloned() else {
            return Err((WriterUnavailable, "peer no longer registered"));
        };
        if sender.is_closed() {
            return Err((WriterUnavailable, "outbound channel closed"));
        }
        let Some(encoder) = self.peer_export_encoders.get(&peer) else {
            return Err((ExactExport, "no exact-export encoder"));
        };
        let snapshot = encoder.snapshot();
        if snapshot.owner_id() != encoder.owner_id() {
            return Err((ExactExport, "exact-export encoder churned"));
        }
        let supplement = own.as_ref().or_else(|| inventory.supplements.get(&peer));
        let supplement_announce = supplement.map_or(0, |entry| entry.announce.len());
        // A key leaving the table is withdrawn only from members that held
        // it in the source group, which is still authoritative here: never
        // from its own source (split horizon) or from an rs-control member
        // it was suppressed toward.
        let rs_control = self.rs_control_context(peer);
        let source_group = &self.group_ribs[&source];
        let refused = self.peer_unexportable.get(&peer);
        // A key the member's encoder refused was never sent, so withdrawing
        // it would retract a route the wire never carried (ADR-0099 §F).
        // Read the record here, before the batch's reserved-announcement
        // sweep retires a refusal a later send supersedes. Both lists use
        // this one check: the shared inventory's withdrawals and the
        // member-scoped lane supplements built for the same peer.
        let refused_by_encoder = |prefix: &Prefix, path_id: u32| {
            refused.is_some_and(|keys| keys.contains(&ExactExportKey::Unicast(*prefix, path_id)))
        };
        let mut supplement_withdraw: Vec<(Prefix, u32)> = shared_withdraw
            .iter()
            .enumerate()
            .inspect(|_| self.replacement_checkpoint(false))
            .filter(|&(at, key)| {
                let (prefix, path_id) = key;
                if let Some(slots) = withdrawn_slots {
                    source_group.member_retained(slots[at], peer, key, rs_control)
                        && !refused_by_encoder(prefix, *path_id)
                } else {
                    self.initial_group_admitted(peer).is_some_and(|proof| {
                        proof.contains(&ExactExportKey::Unicast(*prefix, *path_id))
                    }) && !self.frozen_unicast_withdraw(peer, prefix, *path_id)
                }
            })
            .map(|(_, key)| *key)
            .chain(
                supplement
                    .into_iter()
                    .inspect(|_| self.replacement_checkpoint(false))
                    .flat_map(|entry| {
                        entry
                            .withdraw
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .filter(|(prefix, path_id)| !refused_by_encoder(prefix, *path_id))
                            .copied()
                    }),
            )
            .collect();
        if withdrawn_slots.is_none() {
            supplement_withdraw.sort_unstable();
            supplement_withdraw.dedup();
        }
        self.replacement_capacity(
            "supplement_withdraw",
            supplement_withdraw.len(),
            supplement_withdraw.capacity(),
        );
        let result = (|| {
            // Probe the shared payload: the first member's full batch probe
            // seeds the cohort cache; every compatible member afterwards
            // proves only the largest encoded message against its own
            // ceiling (the clean transition's reuse shape). A paged reload
            // brings that message for these and the member's own rows.
            let paged =
                self.paged_encodings_fit(peer, destination, inventory, &snapshot, probe_cache);
            if !paged {
                self.probe_batched_shared_payload(
                    peer,
                    destination,
                    &inventory.announce,
                    &inventory.next_hop_override,
                    &snapshot,
                    probe_cache,
                )
                .map_err(|reason| (ExactExport, reason))?;
            }
            // Probe the member-scoped lane substitutions.
            if let Some(entry) = own.as_ref().or_else(|| inventory.supplements.get(&peer)) {
                let checked = if paged { entry.encoded } else { 0 };
                for (route, next_hop_override) in entry.rows().skip(checked) {
                    self.replacement_checkpoint(false);
                    #[cfg(test)]
                    super::slice_timing::record_work("encoded_rows", 1);
                    if snapshot
                        .probe_announcement(crate::update::ExactExportCandidate::Unicast {
                            route,
                            next_hop_override,
                        })
                        .is_err()
                    {
                        return Err((ExactExport, "lane supplement exact-export probe rejected"));
                    }
                }
            }
            // Private rows of a member that does not emit can be
            // table-sized: release them one route per checkpoint, as the
            // clean transition's fallback does.
            let retire_private = |private: &mut super::update_groups::PrivateRowsBuild| {
                let mut checkpoint = || self.replacement_checkpoint_at("rs_rule_retirement", false);
                super::retire_vec(&mut private.announce, &mut checkpoint);
                super::retire_vec(&mut private.next_hop_override, &mut checkpoint);
            };
            // An rs-control member of a ruled inventory takes the raw rows
            // minus every ruled row, its RS ASN's variant minus the rules it
            // excludes, and its private rows, as on the clean transition.
            let rules = match rs_control {
                Some((rs_asn, peer_asn)) if !inventory.variants.variants.is_empty() => {
                    let variants = &inventory.variants;
                    let Some(mut plan) = variants.plan_member(rs_asn) else {
                        return Err((
                            PacedFallbackCause::RsControlMember,
                            "no rule variant for the member's RS ASN",
                        ));
                    };
                    variants.extend_member_plan(&mut plan, peer_asn, usize::MAX, &mut || {
                        self.replacement_checkpoint_at("rs_member_rules", false);
                    });
                    let (member, private_len) = variants.finish_member_plan(plan);
                    let mut private = super::update_groups::PrivateRowsBuild::default();
                    if private_len > 0 {
                        self.replacement_checkpoint(true);
                        private.announce.reserve_exact(private_len);
                        private.next_hop_override.reserve_exact(private_len);
                        self.replacement_checkpoint(true);
                    }
                    variants.extend_private_rows(
                        &member,
                        &inventory.announce,
                        &inventory.next_hop_override,
                        &mut private,
                        usize::MAX,
                        &mut || self.replacement_checkpoint_at("rs_private_rows", false),
                    );
                    let variant = &variants.variants[member.variant];
                    let proven = self
                        .probe_batched_shared_payload(
                            peer,
                            destination,
                            &variant.announce,
                            &variant.next_hop_override,
                            &snapshot,
                            probe_cache,
                        )
                        .and_then(|()| {
                            private
                                .announce
                                .iter()
                                .zip(&private.next_hop_override)
                                .try_for_each(|(route, next_hop)| {
                                    self.replacement_checkpoint(false);
                                    snapshot
                                        .probe_announcement(
                                            crate::update::ExactExportCandidate::Unicast {
                                                route,
                                                next_hop_override: next_hop.as_ref(),
                                            },
                                        )
                                        .map(drop)
                                        .map_err(
                                            |_| "private rule rows exact-export probe rejected",
                                        )
                                })
                        });
                    if let Err(reason) = proven {
                        retire_private(&mut private);
                        return Err((ExactExport, reason));
                    }
                    Some((member, private))
                }
                _ => None,
            };
            // Reserve every needed permit before sending anything, so a full
            // channel degrades the member cleanly instead of half-emitting.
            let reserve = |rows: usize| {
                if rows == 0 {
                    return Ok(None);
                }
                sender
                    .clone()
                    .try_reserve_owned()
                    .map(Some)
                    .map_err(|_| (WriterUnavailable, "outbound channel full"))
            };
            let reserved = (|| {
                let shared = reserve(inventory.announce.len())?;
                let (variant, private) = match &rules {
                    Some((member, private)) => (
                        reserve(inventory.variants.variants[member.variant].announce.len())?,
                        reserve(private.announce.len())?,
                    ),
                    None => (None, None),
                };
                let supplement = reserve(supplement_announce + supplement_withdraw.len())?;
                Ok((shared, variant, private, supplement))
            })();
            let (shared_permit, variant_permit, private_permit, supplement_permit) = match reserved
            {
                Ok(permits) => permits,
                Err(reason) => {
                    if let Some((_, mut private)) = rules {
                        retire_private(&mut private);
                    }
                    return Err(reason);
                }
            };
            let mut envelopes = Vec::with_capacity(4);
            if let Some(permit) = shared_permit {
                envelopes.push((
                    permit,
                    OutboundRouteUpdate {
                        exact_export_snapshot: Some(Arc::clone(&snapshot)),
                        announce_source_exclusion: Some(peer),
                        announce: Arc::clone(&inventory.announce),
                        next_hop_override: Arc::clone(&inventory.next_hop_override),
                        announce_rules: Arc::clone(&inventory.rules),
                        announce_rule_exclusion: rules
                            .is_some()
                            .then(|| Arc::clone(&inventory.variants.every_rule)),
                        shared_group_encode: shared_encode.map(Arc::clone),
                        ..OutboundRouteUpdate::default()
                    },
                ));
            }
            if let Some((member, private)) = rules {
                let variant = &inventory.variants.variants[member.variant];
                if let Some(permit) = variant_permit {
                    envelopes.push((
                        permit,
                        OutboundRouteUpdate {
                            exact_export_snapshot: Some(Arc::clone(&snapshot)),
                            announce_source_exclusion: Some(peer),
                            announce: Arc::clone(&variant.announce),
                            next_hop_override: Arc::clone(&variant.next_hop_override),
                            announce_rules: Arc::clone(&variant.rules),
                            announce_rule_exclusion: Some(member.exclusion),
                            shared_group_encode: Some(Arc::clone(&variant.shared_encode)),
                            ..OutboundRouteUpdate::default()
                        },
                    ));
                }
                if let Some(permit) = private_permit {
                    envelopes.push((
                        permit,
                        OutboundRouteUpdate {
                            exact_export_snapshot: Some(Arc::clone(&snapshot)),
                            announce_source_exclusion: Some(peer),
                            announce: private.announce.into(),
                            next_hop_override: private.next_hop_override.into(),
                            ..OutboundRouteUpdate::default()
                        },
                    ));
                }
            }
            let mut additional = None;
            if source_group.stages_vpn() {
                if !self.stage_reload_vpn(peer, source, destination, vpn) {
                    return Err((IneligibleShape, "the turn compares no further interests"));
                }
                // A client without room, also for the route targets that
                // follow, or with a refused row takes no part of the memory
                // limit. Its interest was compared, so that counts.
                if let Some(permit) = reserve(usize::from(vpn.sends(peer)))? {
                    if source_group.rtc_negotiated() && sender.capacity() == 0 {
                        return Err((WriterUnavailable, "outbound channel full"));
                    }
                    if vpn.announces(peer)
                        && !self.reload_vpn_fits(peer, source, destination, vpn, &snapshot)
                    {
                        return Err((ExactExport, "VPN announcement refused"));
                    }
                    let Some(update) = self.queue_reload_vpn(peer, source, destination, vpn) else {
                        return Err((IneligibleShape, "the turn queues no further VPN routes"));
                    };
                    additional = Some((
                        permit,
                        OutboundRouteUpdate {
                            exact_export_snapshot: Some(Arc::clone(&snapshot)),
                            ..update
                        },
                    ));
                }
            }
            if let Some(permit) = supplement_permit {
                let (announce, next_hop_override) = if let Some(own) = own {
                    let next_hops = std::mem::take(&mut own.next_hop_override);
                    (std::mem::take(&mut own.announce), next_hops)
                } else {
                    let own = inventory.supplements.get(&peer);
                    own.into_iter()
                        .flat_map(super::update_groups::BatchedMemberSupplement::rows)
                        .inspect(|_| {
                            self.replacement_checkpoint(false);
                            #[cfg(test)]
                            super::slice_timing::record_work("own_row_copies", 1);
                        })
                        .map(|(route, next_hop)| (route.clone(), next_hop.cloned()))
                        .unzip()
                };
                envelopes.push((
                    permit,
                    OutboundRouteUpdate {
                        exact_export_snapshot: Some(snapshot),
                        announce: announce.into(),
                        next_hop_override: next_hop_override.into(),
                        withdraw: std::mem::take(&mut supplement_withdraw),
                        ..OutboundRouteUpdate::default()
                    },
                ));
            }
            envelopes.extend(additional);
            Ok(envelopes)
        })();
        self.replacement_checkpoint(true);
        super::retire_vec(&mut supplement_withdraw, &mut || {
            self.replacement_checkpoint(false);
        });
        self.replacement_checkpoint(true);
        result
    }

    /// Whether the pages of a reload already encoded every row of the move as
    /// `snapshot` does, and the longest message fits.
    ///
    /// One that does not fit can belong to a row that changed since, or to
    /// another member. Nothing is refused for it. The rows are then checked
    /// once more, by the encoder of the pages, for all members that encode
    /// alike.
    fn paged_encodings_fit(
        &self,
        peer: PeerId,
        destination: usize,
        inventory: &super::update_groups::BatchedTransitionInventory,
        snapshot: &Arc<dyn crate::update::ExactExportSnapshot>,
        probe_cache: &mut SharedUnicastProbeCache,
    ) -> bool {
        let Some((announce, encoded)) = &probe_cache.paged else {
            return false;
        };
        // A held member's rows are not those of the move.
        if !Arc::ptr_eq(announce, &inventory.announce) {
            return false;
        }
        let fits = snapshot.reuse_successful_probes(encoded.encoder.as_ref(), &[encoded.longest]);
        match fits.as_deref() {
            Some([Ok(_)]) => return true,
            Some([Err(_)]) => {}
            // This member encodes in another way.
            _ => return false,
        }
        let pages = Arc::clone(&encoded.encoder);
        probe_cache.paged = None;
        self.note_paced_fallback(PacedJob::ReloadBuild, PacedFallbackCause::ProofState, peer);
        // Should this fail, nothing is cached and `peer` checks for itself.
        let _ = self.probe_batched_shared_payload(
            peer,
            destination,
            &inventory.announce,
            &inventory.next_hop_override,
            &pages,
            probe_cache,
        );
        false
    }

    /// Prove one shared unicast payload against a batch member's exact-export
    /// snapshot: reuse a sibling's full probe of the same `Arc`s by its
    /// largest message, else probe every row and seed the cohort cache.
    fn probe_batched_shared_payload(
        &self,
        peer: PeerId,
        destination: usize,
        announce: &Arc<Vec<crate::route::Route>>,
        next_hop_override: &Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
        snapshot: &Arc<dyn crate::update::ExactExportSnapshot>,
        probe_cache: &mut SharedUnicastProbeCache,
    ) -> Result<(), &'static str> {
        if !announce.is_empty() {
            let reused = probe_cache.reuse_grouped_exact_export_maximum(
                destination,
                announce,
                next_hop_override,
                snapshot.as_ref(),
            );
            match reused {
                Some(Ok(_)) => {}
                Some(Err(_)) => {
                    return Err("shared payload exceeds the member's message ceiling");
                }
                None => {
                    if probe_cache.refused_again(announce, next_hop_override, snapshot.as_ref()) {
                        return Err("shared payload exact-export probe rejected");
                    }
                    let mut candidates: Vec<crate::update::ExactExportCandidate<'_>> = announce
                        .iter()
                        .inspect(|_| self.replacement_checkpoint(false))
                        .zip(
                            next_hop_override
                                .iter()
                                .inspect(|_| self.replacement_checkpoint(false)),
                        )
                        .map(
                            |(route, next_hop)| crate::update::ExactExportCandidate::Unicast {
                                route,
                                next_hop_override: next_hop.as_ref(),
                            },
                        )
                        .collect();
                    let (mut results, cardinality_correct) = probe_exact_export_announcements(
                        peer,
                        snapshot.as_ref(),
                        &candidates,
                        &mut || self.replacement_checkpoint(true),
                    );
                    self.replacement_capacity(
                        "exact_candidates",
                        candidates.len(),
                        candidates.capacity(),
                    );
                    self.replacement_capacity("exact_results", results.len(), results.capacity());
                    if !cardinality_correct
                        || results
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .any(Result::is_err)
                    {
                        probe_cache.refused_row = results
                            .iter()
                            .inspect(|_| self.replacement_checkpoint(false))
                            .position(Result::is_err)
                            .map(|at| (Arc::clone(announce), at));
                        super::retire_vec(&mut results, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut candidates, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        self.replacement_checkpoint(true);
                        return Err("shared payload exact-export probe rejected");
                    }
                    // Authoritative cohorts reuse only the folded maximum via
                    // `reuse_grouped_exact_export_maximum`, so retain no per-row
                    // `encoded_lengths` vector.
                    let mut encoded_maximum = 0;
                    for result in &results {
                        self.replacement_checkpoint(false);
                        let encoded_len = result
                            .as_ref()
                            .expect("successful probe validated above")
                            .encoded_len;
                        encoded_maximum = encoded_maximum.max(encoded_len);
                    }
                    if !probe_cache.store(
                        destination,
                        Arc::clone(announce),
                        Arc::clone(next_hop_override),
                        Arc::clone(snapshot),
                        ProbeRows::Maximum,
                        encoded_maximum,
                        &mut || self.replacement_checkpoint(false),
                    ) {
                        self.note_paced_fallback(
                            PacedJob::AuthoritativeCohort,
                            PacedFallbackCause::ProbeCacheCap,
                            peer,
                        );
                    }
                    self.replacement_checkpoint(true);
                    super::retire_vec(&mut results, &mut || self.replacement_checkpoint(false));
                    super::retire_vec(&mut candidates, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_checkpoint(true);
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn begin_destination_prestage(
        &mut self,
        peer: PeerId,
        export_policy: Option<&PolicyChain>,
        reply: tokio::sync::oneshot::Sender<Result<crate::update::DestinationPreparation, String>>,
    ) {
        self.handle_update(crate::update::RibUpdate::PrepareExportPolicyDestination {
            preparation: None,
            peer,
            export_policy: export_policy.map(PolicyChain::share),
            reply,
        });
    }

    /// Stage a prospective clean-transition destination after admission has
    /// resolved any conflicting first-member build. Keep its reply until
    /// the complete destination and optional inventory are ready.
    pub(super) fn prepare_export_policy_destination(
        &mut self,
        preparation: Option<std::num::NonZeroU64>,
        peer: PeerId,
        export_policy: Option<&PolicyChain>,
        reply: tokio::sync::oneshot::Sender<Result<crate::update::DestinationPreparation, String>>,
    ) {
        if reply.is_closed() {
            return;
        }
        if self.pending_clean_policy_transition.is_some()
            || self.pending_destination_prestage.is_some()
        {
            self.note_paced_fallback(
                PacedJob::DestinationPrestage,
                PacedFallbackCause::SlotBusy,
                peer,
            );
            let _ = reply.send(Err(
                "another policy transition or preparation is pending".to_string()
            ));
            return;
        }
        let completed = self.with_replacement_readiness(|manager| {
            let Some((source, destination)) =
                manager.clean_policy_transition_destination(peer, export_policy)
            else {
                manager.note_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::IneligibleShape,
                    peer,
                );
                manager.reclaim_unused_update_group_policies();
                return Some((
                    reply,
                    Err(
                        "peer/policy pair does not classify as a clean grouped transition"
                            .to_string(),
                    ),
                ));
            };
            let handed_off = manager.paced_policy_destination == Some(destination);
            if !handed_off
                && (manager.first_group_build.is_some()
                    || manager.paced_policy_destination.is_some()
                    || manager.optional_destination_retirement_active())
                && manager
                    .group_ribs
                    .get(&destination)
                    .is_none_or(|group| group.members.is_empty())
            {
                manager.note_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::SlotBusy,
                    peer,
                );
                manager.reclaim_unused_update_group_policies();
                return Some((
                    reply,
                    Err("a first-member destination already owns the build slot".into()),
                ));
            }
            // A stale completed preparation that was never consumed (its
            // cohort never arrived) is discarded before a new one begins;
            // the record must only ever name the latest staged group.
            if let Some(stale) = manager.prepared_destination.take()
                && !(handed_off && stale == destination)
            {
                let _ = manager.discard_uncommitted_policy_transition_group(stale);
            }
            manager.prepared_clean_batch = None;
            manager.retire_prestaged_transition_inventory();
            let table = if handed_off {
                // The private builder staged this whole table but compared no row.
                // Prove the pair before the caller may promote its sessions.
                manager.begin_prestaged_transition_inventory(source, destination);
                Some(PrestageTable::Built)
            } else {
                manager.begin_prestage_table(source, destination, peer, export_policy)
            };
            let Some(table) = table else {
                manager.reclaim_unused_update_group_policies();
                return Some((
                    reply,
                    Err("occupied destination failed inventory checks".into()),
                ));
            };
            manager.pending_destination_prestage = Some(DestinationPrestage {
                preparation,
                destination,
                source,
                table,
                slice_started: None,
                inventory_complete: false,
                peer,
                buffers: PrestageBuffers::default(),
                cursor: 0,
                reply: Some(reply),
            });
            manager.reclaim_unused_update_group_policies();
            None
        });
        if let Some((reply, result)) = completed {
            let _ = reply.send(result);
        }
    }

    /// A leftover memberless table can be partial. Incumbents, on the other
    /// hand, own a live table: prepare only the proof if the pair qualifies.
    fn begin_prestage_table(
        &mut self,
        source: usize,
        destination: usize,
        peer: PeerId,
        export_policy: Option<&PolicyChain>,
    ) -> Option<PrestageTable> {
        use super::update_groups::PolicyTransitionGroupStart;
        let _ = self.discard_uncommitted_policy_transition_group(destination);
        match self.begin_policy_transition_group(destination, peer, export_policy) {
            PolicyTransitionGroupStart::Maintained => {
                self.begin_prestaged_transition_inventory(source, destination);
                if self.prestaged_inventory.is_some() {
                    Some(PrestageTable::Borrowed)
                } else {
                    self.note_paced_fallback(
                        PacedJob::DestinationPrestage,
                        PacedFallbackCause::InventoryRejected,
                        peer,
                    );
                    None
                }
            }
            PolicyTransitionGroupStart::Created => {
                self.group_ribs
                    .get_mut(&destination)
                    .expect("created optional destination")
                    .prepare_optional_retirement();
                Some(PrestageTable::Building)
            }
        }
    }

    pub(super) fn prestaging_destination(&self, gid: usize) -> bool {
        self.pending_destination_prestage
            .as_ref()
            .and_then(DestinationPrestage::owned_destination)
            == Some(gid)
    }

    /// Discard a mid-walk destination prestage that a membership event is
    /// about to land on. The partial table was built with staging deltas
    /// discarded (correct only while memberless), so a member joining it
    /// would replay a partial view and then miss every remaining walk
    /// slice — routes recorded as advertised but never emitted. Dropping
    /// the prestage costs only the optimization; the held prepare reply
    /// resolves `Err` so the transition stages under its fence instead.
    pub(super) fn discard_destination_prestage_on_membership(&mut self, gid: usize) {
        let Some(mut prestage) = self
            .pending_destination_prestage
            .take_if(|prestage| prestage.owned_destination() == Some(gid))
        else {
            return;
        };
        let reply = self.with_replacement_readiness(|manager| {
            manager.retire_prestaged_transition_inventory();
            let _ = manager.discard_uncommitted_policy_transition_group(gid);
            manager.replacement_checkpoint(true);
            #[cfg(feature = "bench-internals")]
            prestage.buffers.memo.record_replacement_capacities(manager);
            prestage
                .buffers
                .retire_with(&mut || manager.replacement_checkpoint(false));
            manager.replacement_checkpoint(true);
            prestage.reply.take()
        });
        if let Some(reply) = reply {
            if !reply.is_closed() {
                self.note_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::GroupChanged,
                    prestage.peer,
                );
            }
            let _ = reply.send(Err(
                "prepared destination group adopted by a membership change; preparation discarded"
                    .to_string(),
            ));
        }
        debug!(
            destination = gid,
            "discarded mid-walk destination prestage on membership adoption"
        );
    }

    /// Detect caller timeout before either a prestage slice or another
    /// message can take the partial table. Only the actor changes ownership.
    pub(super) fn retire_abandoned_destination_prestage(&mut self) -> bool {
        if self
            .pending_destination_prestage
            .as_ref()
            .is_some_and(DestinationPrestage::abandoned)
        {
            self.discard_prepared_export_destination();
            return true;
        }
        false
    }

    /// One physical bucket page per turn, even in a sparse table. A route
    /// slice may use the time budget before all live keys on that page are staged.
    fn stage_policy_destination_page(
        &mut self,
        gid: usize,
        page: &mut Vec<Prefix>,
        cursor: &mut usize,
        memo: &mut ExportMemo,
    ) -> bool {
        let started = std::time::Instant::now();
        if *cursor == page.len() {
            *page = self.loc_rib.take_registration_page().keys;
            *cursor = 0;
        }
        while *cursor < page.len() {
            let end = super::policy_transition_slice_end(
                *cursor,
                page.len(),
                super::POLICY_TRANSITION_ROUTE_SLICE,
            );
            self.stage_policy_transition_group_chunk(gid, &page[*cursor..end], memo);
            *cursor = end;
            if self.poll_budget_spent(started) {
                break;
            }
        }
        if *cursor == page.len() && self.loc_rib.registration_discovery_finished() {
            self.loc_rib.stop_policy_discovery(gid);
            return true;
        }
        false
    }

    /// Decide once, before admitting primary work. If the deadline passes
    /// after admission, the next chunk must not restart the slice clock.
    pub(super) fn continue_prestage_slice(&mut self) -> bool {
        let Some(walk) = &mut self.pending_destination_prestage else {
            return false;
        };
        walk.slice_started
            .take_if(|start| start.elapsed() >= self.flush_poll_budget);
        if walk.slice_started.is_none() || walk.abandoned() {
            return false;
        }
        // A group may have gone away or been recreated during service.
        // Retiring its invalid inventory has no claim on this slice.
        walk.table == PrestageTable::Building
            || [walk.source, walk.destination].into_iter().all(|id| {
                self.group_ribs
                    .get(&id)
                    .is_some_and(|group| group.inventory_log.is_some())
            })
    }

    /// Why the scan that fills a published table cannot finish. A full repair
    /// log leaves it only empty pages. Nothing records repairs for such a scan,
    /// so that takes a defect.
    fn failed_policy_discovery(&self) -> Option<PacedFallbackCause> {
        if self.loc_rib.registration_scan_overflowed() {
            return Some(PacedFallbackCause::ScanRepairLimit);
        }
        (self.loc_rib.registration_scan_rewinds()
            >= super::first_group_build::BEHIND_TURNS_BEFORE_SEAL)
            .then_some(PacedFallbackCause::Lag)
    }

    /// Advance unfenced staging or its optional inventory between ordinary route batches.
    pub(super) fn advance_destination_prestage(&mut self) {
        use crate::update::DestinationPreparation;
        if self.retire_abandoned_destination_prestage() {
            return;
        }
        let failure = self.failed_policy_discovery();
        if let Some(prestage) = &mut self.pending_destination_prestage
            && prestage.table == PrestageTable::Building
            && let Some(cause) = failure
        {
            debug!(peer = %prestage.peer, destination = prestage.destination,
                rewinds = self.loc_rib.registration_scan_rewinds(), cause = cause.as_str(),
                "retiring displaced clean-policy discovery before the fenced retry");
            let peer = prestage.peer;
            let reply = prestage.reply.take();
            self.note_paced_fallback(PacedJob::DestinationPrestage, cause, peer);
            self.discard_prepared_export_destination();
            if let Some(reply) = reply {
                let _ = reply.send(Err(
                    "destination discovery displaced by Loc-RIB changes".into()
                ));
            }
            return;
        }
        let reply = self.with_replacement_readiness(|manager| {
            let readiness = manager.replacement_readiness.clone();
            let checkpoint = || super::replacement_readiness_checkpoint(&readiness, false);
            checkpoint();

            let mut prestage = manager.pending_destination_prestage.take()?;
            let resumed = prestage.slice_started.take();
            let start = resumed.unwrap_or_else(tokio::time::Instant::now);
            loop {
                checkpoint();
                // No inventory means the pair failed the same admission
                // predicate used at commit. Otherwise stop at the first bad row.
                let rejected = manager
                    .prestaged_inventory
                    .as_ref()
                    .is_none_or(|i| !i.failed.is_empty());
                if prestage.table == PrestageTable::Building {
                    if !manager.stage_policy_destination_page(
                        prestage.destination,
                        &mut prestage.buffers.prefixes,
                        &mut prestage.cursor,
                        &mut prestage.buffers.memo,
                    ) {
                        prestage.slice_started = Some(start);
                        manager.pending_destination_prestage = Some(prestage);
                        return None;
                    }
                    prestage.table = PrestageTable::Discovered;
                    // A continuation can only spend its priority on discovery,
                    // not on retiring the memo accumulated across all pages.
                    if resumed.is_some() {
                        manager.pending_destination_prestage = Some(prestage);
                        return None;
                    }
                }
                if prestage.table == PrestageTable::Discovered {
                    // Keep the table under distribution. Inventory must compare
                    // its current rows, including edits between cleanup pages.
                    if !prestage.buffers.retire_discovered_page(manager) {
                        manager.pending_destination_prestage = Some(prestage);
                        return None;
                    }
                    prestage.table = PrestageTable::Built;
                    manager.begin_prestaged_transition_inventory(
                        prestage.source,
                        prestage.destination,
                    );
                } else if !rejected && !prestage.inventory_complete {
                    prestage.inventory_complete = manager.extend_prestaged_transition_inventory();
                } else if rejected || manager.extend_prestaged_transition_probe(prestage.peer) {
                    let result = if rejected {
                        DestinationPreparation::InventoryRejected
                    } else {
                        DestinationPreparation::Staged
                    };
                    debug!(
                        destination = prestage.destination,
                        prefixes = manager.loc_rib.len(),
                        "prepared clean-transition destination group without the fence"
                    );
                    // Record the exact staged gid: every later discard (and the
                    // committing cohort's adopt-or-discard decision) keys off
                    // this, never a re-derivation from current attributes.
                    manager.prepared_clean_batch = prestage.preparation;
                    manager.prepared_destination = prestage.owned_destination();
                    manager.replacement_checkpoint(true);
                    return prestage.reply.take().map(|reply| (reply, result));
                }
                // Use the same clock as admission, including when Tokio time
                // is paused. Only an early service cut leaves time to resume.
                let spent = start.elapsed() >= manager.flush_poll_budget;
                if spent || manager.service_due() {
                    prestage.slice_started = (!spent).then_some(start);
                    manager.pending_destination_prestage = Some(prestage);
                    return None;
                }
            }
        });
        if let Some((reply, result)) = reply
            && reply.send(Ok(result)).is_err()
        {
            self.discard_prepared_export_destination();
        }
    }

    /// Probe the owned inventory in unfenced bounded slices. Rejection costs
    /// only this optimization: the fenced path remains authoritative.
    fn extend_prestaged_transition_probe(&mut self, peer: PeerId) -> bool {
        let Some(prestaged) = self.prestaged_inventory.as_mut() else {
            return true;
        };
        // An action decision needs the sealed OLD row. Probe both together
        // after repair, rather than recording a length-only proof now.
        if prestaged.announce.is_empty() || prestaged.compare_actions {
            return true;
        }
        if prestaged.probe.is_none() {
            let Some(encoder) = self.peer_export_encoders.get(&peer) else {
                return true;
            };
            let snapshot = encoder.snapshot();
            if snapshot.owner_id() != encoder.owner_id() {
                return true;
            }
            prestaged.probe = Some(PrestagedTransitionProbe {
                length_counts: EncodedLengthCounts::default(),
                peer,
                snapshot,
                cursor: 0,
                encoded_lengths: Vec::with_capacity(
                    prestaged
                        .announce
                        .len()
                        .saturating_add(super::POLICY_TRANSITION_ROUTE_SLICE),
                ),
            });
        }
        let probe = prestaged.probe.as_mut().expect("initialized above");
        let end = super::policy_transition_slice_end(
            probe.cursor,
            prestaged.announce.len(),
            super::POLICY_TRANSITION_ROUTE_SLICE,
        );
        let candidates = prestaged.announce[probe.cursor..end]
            .iter()
            .zip(&prestaged.next_hop_override[probe.cursor..end])
            .map(
                |(route, next_hop)| crate::update::ExactExportCandidate::Unicast {
                    route,
                    next_hop_override: next_hop.as_ref(),
                },
            )
            .collect::<Vec<_>>();
        let readiness = self.replacement_readiness.clone();
        let (results, correct) = probe_exact_export_announcements(
            peer,
            probe.snapshot.as_ref(),
            &candidates,
            &mut || super::replacement_readiness_checkpoint(&readiness, false),
        );
        if !correct || results.iter().any(Result::is_err) {
            if let Some(mut probe) = prestaged.probe.take() {
                probe.retire_with(&mut || {
                    super::replacement_readiness_checkpoint(&readiness, false);
                });
            }
            return true;
        }
        for result in results {
            let length = result.expect("all probes succeeded").encoded_len;
            probe.length_counts.insert(length);
            probe.encoded_lengths.push(length);
        }
        probe.cursor = end;
        end == prestaged.announce.len()
    }

    fn prestaged_transition_probe_cache(
        &self,
        destination: usize,
        inventory: &super::update_groups::CleanPolicyTransitionInventory,
        probe: Option<PrestagedTransitionProbe>,
    ) -> SharedUnicastProbeCache {
        let mut cache = SharedUnicastProbeCache::default();
        // Repair can introduce the first action difference after a length
        // proof was built. Do not let that proof shadow the sealed verdict.
        if let Some(mut probe) = probe.filter(|_| !inventory.compare_actions) {
            let current = self
                .peer_export_encoders
                .get(&probe.peer)
                .map(|encoder| (encoder.owner_id(), encoder.snapshot()));
            let valid = probe.cursor == inventory.announce.len()
                && probe.encoded_lengths.len() == inventory.announce.len()
                && current.is_some_and(|(owner, current)| {
                    owner == current.owner_id()
                        && current.owner_id() == probe.snapshot.owner_id()
                        && current.generation() == probe.snapshot.generation()
                });
            if valid {
                cache.prestaged_origin = Some((
                    probe.peer,
                    probe.snapshot.owner_id(),
                    probe.snapshot.generation(),
                ));
                let key = SharedUnicastProbeCache::payload_key(
                    &inventory.announce,
                    &inventory.next_hop_override,
                );
                let entry = SharedUnicastProbeCacheEntry {
                    announce: Arc::clone(&inventory.announce),
                    next_hop_override: Arc::clone(&inventory.next_hop_override),
                    encoded_maximum: probe.maximum_length(),
                    rows: ProbeRows::Lengths(probe.encoded_lengths),
                    source_snapshot: probe.snapshot,
                };
                let mut group = SharedUnicastProbeGroupCache::default();
                group.variants.insert(
                    key,
                    SharedUnicastProbeVariantCache {
                        entries: vec![entry],
                        length_entries: 1,
                        maximum_entries: 0,
                    },
                );
                group.total_length_entries = 1;
                cache.groups.insert(destination, group);
            } else {
                self.note_paced_fallback(
                    PacedJob::PolicyInventory,
                    PacedFallbackCause::ProofState,
                    probe.peer,
                );
                probe.retire_with(&mut || self.replacement_checkpoint(false));
            }
            debug!(target: "rustbgpd_rib::clean_export_probe", valid, "clean policy transition prestaged probe validation");
        }
        cache
    }

    /// Discard a prepared destination that will never be committed
    /// ([`crate::update::RibUpdate::DiscardPreparedExportPolicyDestination`]).
    /// Removes exactly the gid(s) the preparation actually staged (the
    /// mid-walk one and/or the completed record) — never a re-derivation
    /// from current attributes, which can resolve a different gid and
    /// leak the staged group. Only a memberless group is removed; an
    /// adopted destination has members and stays.
    pub(super) fn discard_prepared_export_destination(&mut self) {
        let reply = self.with_replacement_readiness(|manager| {
            if manager.retire_borrowed_destination_inventory()
                || manager
                    .pending_destination_prestage
                    .as_ref()
                    .is_some_and(|walk| walk.table == PrestageTable::Borrowed)
            {
                // No discovery cursor or table belongs to this preparation.
                return manager
                    .pending_destination_prestage
                    .take()
                    .and_then(|walk| walk.reply);
            }
            let reply = manager
                .pending_destination_prestage
                .take()
                .and_then(|mut walk| {
                    // An incoming member takes the membership-cancellation path
                    // before it can bind to a partial destination.
                    let staging = matches!(
                        walk.table,
                        PrestageTable::Building | PrestageTable::Discovered
                    )
                    .then(|| Box::new(walk.buffers));
                    manager.loc_rib.stop_policy_discovery(walk.destination);
                    manager.retire_cancelled_optional_destination(walk.destination, staging);
                    walk.reply.take()
                });
            if let Some(gid) = manager.prepared_destination.take()
                && manager
                    .group_ribs
                    .get(&gid)
                    .is_some_and(|group| group.members.is_empty())
            {
                manager.retire_cancelled_optional_destination(gid, None);
            }
            manager.prepared_clean_batch = None;
            if let Some(gid) = manager.paced_policy_destination {
                manager.retire_prepared_first_group(gid);
            }
            // A clean cohort may already own the table and have consumed
            // its prepared gid. Discard still closes any remaining proof.
            manager.retire_prestaged_transition_inventory();
            manager.reclaim_unused_update_group_policies();
            reply
        });
        drop(reply);
    }

    /// Transfer only the families this force skipped. Until admission a
    /// retry (including one held by unicast or VPN) can still send them.
    /// An unchanged row needs fresh wire attributes, not a dirty diff.
    /// A local refresh coalesces with a peer request and uses the same
    /// RFC 7313 brackets, backpressure handling and session teardown.
    fn finish_forced_resync(&mut self, peer: PeerId) {
        self.force_outbound_peers.remove(&peer);
        if !self.selection_deferred_any() {
            return;
        }
        let Some(out) = self.adj_ribs_out.get(&peer) else {
            return;
        };
        // A session that joined under the hold has no prior rows to
        // refresh. Its first table already uses the current attributes.
        let lens = out.family_lens();
        for &family in self.peer_sendable_families.get(&peer).into_iter().flatten() {
            if !self.selection_deferred(family) {
                continue;
            }
            let slot = usize::from(family.0 == Afi::Ipv6);
            let admitted = match family.1 {
                Safi::LabeledUnicast => lens.labeled[slot],
                Safi::Evpn if self.evpn_grouped_member_of(peer).is_some() => {
                    self.evpn_admitted_count(peer)
                }
                Safi::Evpn => out.evpn_len(),
                Safi::BgpLs => lens.bgpls[0],
                Safi::BgpLsVpn => lens.bgpls[1],
                Safi::RtConstrain => out.rtc_len(),
                Safi::FlowSpec => lens.flowspec[slot],
                Safi::FlowSpecVpn => lens.flowspec_vpn[slot],
                _ => continue,
            };
            if admitted != 0 {
                self.selection_deferred_refresh
                    .entry(family)
                    .or_default()
                    .insert(peer);
            }
        }
    }

    /// Owe `peer` the answer to an operator's refresh, as if it had asked for
    /// every negotiated family itself. RFC 7313 section 4 wants the markers
    /// around a table that we send again unasked, too, whenever the peer
    /// advertised Enhanced Route Refresh (capability 70), with or without basic
    /// Route Refresh. `false` for a peer that did not advertise it: it cannot
    /// use them, and its resend can go out in pages.
    ///
    /// The command does not open a family that waits for the peer's first
    /// request or prefix filter (RFC 5291 section 6). Its table is still to
    /// come.
    pub(super) fn owe_operator_refresh(&mut self, peer: PeerId) -> bool {
        let enhanced = self
            .outbound_session_ids
            .get(&peer)
            .zip(self.live_sessions.get(&peer))
            .and_then(|(id, sessions)| sessions.iter().find(|s| s.session_id == *id))
            .and_then(|session| session.gr_context.as_ref())
            .is_some_and(|open| open.enhanced_refresh != super::EnhancedRefresh::None);
        if !enhanced {
            return false;
        }
        let withheld = self.registered_withheld_families(peer).iter();
        let sendable = self.peer_sendable_families.get(&peer).into_iter().flatten();
        let gated = self.peer_orf_pending.get(&peer);
        let families: Vec<_> = sendable
            .chain(withheld.map(|(family, _)| family))
            .filter(|family| gated.is_none_or(|gated| !gated.contains(*family)))
            .copied()
            .collect();
        for family in families {
            self.defer_refresh_answer(peer, family, false);
        }
        // The resync tick answers it. Do not wait a whole interval for it.
        self.outbound_latch_released.notify_one();
        true
    }

    /// Force re-emission of all currently-advertised routes to a peer
    /// without changing policy. The export-policy path already does
    /// the same thing as a side-effect of policy replacement; this
    /// variant exists for outbound *attribute* surface changes that
    /// don't go through policy (e.g. RFC 8326 `GShut` community attach
    /// toggle, where the toggle lives as a per-session bool but
    /// changing it must trigger a fresh outbound emission so peers
    /// see the updated wire form on routes already in `AdjRibOut`).
    pub(super) fn handle_refresh_peer_outbound(
        &mut self,
        peer: PeerId,
        reply: tokio::sync::oneshot::Sender<Result<(), RibCommandError>>,
        done: Option<tokio::sync::oneshot::Sender<()>>,
    ) {
        if !self.outbound_peers.contains_key(&peer) {
            let _ = reply.send(Err(RibCommandError::not_found(format!(
                "peer {peer} not registered for outbound updates"
            ))));
            return;
        }
        // `force_outbound_peers` (not `dirty_peers`) — a force-only
        // resync bypasses AdjRibOut equality suppression for currently-
        // advertised exportable routes, which is exactly what GShut and
        // similar outbound-attribute toggles need (the wire change is
        // applied later in transport, invisible to this RIB diff). The
        // distribution loop clears the entry on successful emission so
        // the force is one-shot.
        // A settled owned member has released its recovery proof. Capture
        // actual OLD while still clean, before force disables equality.
        if !self.dirty_peers.contains(&peer) && self.evpn_grouped_member_of(peer).is_some() {
            self.capture_shared_evpn_admitted(peer);
        }
        // An evicted group member not yet dirty: the forced table is the
        // resync tick's to build, as any evicted receiver's.
        if self.owed_row_evicted.contains(&peer) || self.held_rebuild_due(peer) {
            self.mark_outbound_dirty(peer);
        }
        self.set_selection_partial_caught_up(peer, false);
        let mut done = done;
        let private = self.grouped_member_of(peer).is_none();
        if private || !self.try_paged_refresh(peer, done.take()) {
            if private {
                self.start_private_resync(peer, false);
            }
            self.force_outbound_peers.insert(peer);
            self.refresh_eor_retry(peer);
            self.distribute_scoped_resync([peer], HashMap::new(), false);
            if let Some(done) = done {
                self.wait_private_resend(peer, done);
            }
        }
        let _ = reply.send(Ok(()));
    }

    /// The ORF filter `peer` installed for `family`, if any.
    fn orf_filter(&self, peer: PeerId, family: (Afi, Safi)) -> Option<&crate::orf::OrfFilterSet> {
        self.peer_orf_filters.get(&peer)?.get(&family)
    }

    /// Empty families mean permit-all; absent peer keys keep readiness accurate.
    fn reap_empty_orf_filter(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if let Some(by_family) = self.peer_orf_filters.get_mut(&peer) {
            if by_family
                .get(&family)
                .is_some_and(crate::orf::OrfFilterSet::is_empty)
            {
                by_family.remove(&family);
            }
            if by_family.is_empty() {
                self.peer_orf_filters.remove(&peer);
            }
        }
    }

    /// Apply the Address-Prefix ORF groups of one ROUTE-REFRESH pushed by a
    /// peer (RFC 5291/5292), in wire order, then resync at most once.
    ///
    /// Each group keeps the rules of a single list update: a malformed field
    /// resets the installed list and later groups apply to the emptied list;
    /// a group over the entry limit is rejected whole, the other groups still
    /// apply, and the reply reports the rejection.
    ///
    /// Only an `IMMEDIATE` update lifts the initial-advertisement gate
    /// (RFC 5291 §6). The sweep runs for `IMMEDIATE` or a malformed-field
    /// reset; `DEFER` installs the filter for outbound churn and leaves a
    /// gated family gated until a plain or `IMMEDIATE` ROUTE-REFRESH.
    #[expect(
        clippy::too_many_lines,
        reason = "filter install, gate lift, change detection and the RFC 5291 sweep are one accepted ORF update"
    )]
    pub(super) fn handle_peer_orf_update(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        when: rustbgpd_wire::WhenToRefresh,
        groups: &[Vec<rustbgpd_wire::AddressPrefixOrf>],
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    ) {
        let family = (afi, safi);
        let registered = self.outbound_peers.contains_key(&peer);
        // PeerUp arms the gate and owns the filter before installing the sender.
        // The dispatch fence already checked the current session ID.
        if !registered
            && !self
                .live_sessions
                .get(&peer)
                .and_then(|sessions| sessions.last())
                .is_some_and(|record| {
                    !record.outbound_tx.is_closed() && record.negotiated_orf_recv.contains(&family)
                })
        {
            debug!(%peer, ?family, "discarding an ORF update: the peer has no live outbound sender");
            let _ = reply.send(Err(format!(
                "peer {peer} not registered for outbound updates"
            )));
            return;
        }
        // ORF is arbitrary per-peer outbound state and therefore a grouping
        // disqualifier. Assert before installing the filter: inserting it
        // first would make a later membership recompute hide an invalid
        // pre-existing grouped registration.
        debug_assert!(
            self.grouped_member_of(peer).is_none(),
            "an ORF-receive peer must never be registered in an update group"
        );
        // The filter generation moves only when the installed list changes,
        // so only a real filter change advances the export-settings generation.
        let installed = self
            .orf_filter(peer, family)
            .map(crate::orf::OrfFilterSet::generation);
        let filter = self
            .peer_orf_filters
            .entry(peer)
            .or_default()
            .entry(family)
            .or_default();
        let mut reset = false;
        // Whether any group was refused for capacity, and whether any was
        // applied (a reset counts as applied).
        let (mut rejected, mut applied) = (false, false);
        if let WhenToRefresh::Unknown(value) = when {
            // RFC 5291 only defines IMMEDIATE and DEFER. Treat an unknown
            // value like a malformed negotiated ORF control field: clear the
            // installed list and force a safe resync instead of silently
            // installing peer state with defer-like behavior.
            let remove_all = AddressPrefixOrf {
                action: OrfAction::RemoveAll,
                match_: OrfMatch::Permit,
                sequence: 0,
                min_len: 0,
                max_len: 0,
                prefix: None,
            };
            let _ = filter.apply(&[remove_all]);
            let (warn, warning_messages) = orf_warn_due(
                &mut self.live_sessions,
                peer,
                family,
                crate::orf::OrfWarnKind::UnknownWhen,
            );
            if warn {
                warn!(
                    warning_messages,
                    %peer,
                    ?family,
                    when_to_refresh = value,
                    "unknown ORF When-to-refresh — installed ORF list for this type reset"
                );
            }
            reset = true;
        } else {
            for entries in groups {
                match filter.apply(entries) {
                    Ok(()) => {
                        applied = true;
                        // A well-formed entry whose max length is below its
                        // own prefix length is installed as sent (RFC 5292 §4
                        // allows it) but can never match. Report it;
                        // rejecting it would flush the list and fail open to
                        // permit-all.
                        let unmatchable_count = entries
                            .iter()
                            .filter(|entry| entry.action == OrfAction::Add)
                            .filter(|entry| {
                                entry.prefix.is_some_and(|prefix| {
                                    crate::orf::unmatchable_window(
                                        &prefix,
                                        entry.min_len,
                                        entry.max_len,
                                    )
                                })
                            })
                            .count();
                        if unmatchable_count > 0 {
                            let (warn, warning_messages) = orf_warn_due(
                                &mut self.live_sessions,
                                peer,
                                family,
                                crate::orf::OrfWarnKind::Unmatchable,
                            );
                            if warn {
                                let examples: Vec<String> = entries
                                    .iter()
                                    .filter(|entry| entry.action == OrfAction::Add)
                                    .filter_map(|entry| {
                                        let prefix = entry.prefix?;
                                        crate::orf::unmatchable_window(
                                            &prefix,
                                            entry.min_len,
                                            entry.max_len,
                                        )
                                        .then(|| {
                                            format!(
                                                "{prefix} min {} max {}",
                                                entry.min_len, entry.max_len
                                            )
                                        })
                                    })
                                    .take(3)
                                    .collect();
                                warn!(
                                    warning_messages,
                                    %peer,
                                    ?family,
                                    examples = ?examples,
                                    omitted = unmatchable_count.saturating_sub(examples.len()),
                                    "ORF entries installed but can never match — max length below prefix length"
                                );
                            }
                        }
                    }
                    Err(crate::orf::OrfApplyError::Malformed) => {
                        applied = true;
                        reset = true;
                        let (warn, warning_messages) = orf_warn_due(
                            &mut self.live_sessions,
                            peer,
                            family,
                            crate::orf::OrfWarnKind::Malformed,
                        );
                        if warn {
                            warn!(
                                warning_messages,
                                %peer,
                                ?family,
                                "malformed ORF entry — installed ORF list for this type reset"
                            );
                        }
                    }
                    Err(crate::orf::OrfApplyError::Capacity) => {
                        rejected = true;
                        self.metrics.record_orf_capacity_rejection(
                            &peer.label(),
                            rustbgpd_wire::family_label(afi, safi).unwrap_or("unknown"),
                        );
                        let (warn, warning_messages) = orf_warn_due(
                            &mut self.live_sessions,
                            peer,
                            family,
                            crate::orf::OrfWarnKind::Capacity,
                        );
                        if warn {
                            warn!(
                                warning_messages,
                                %peer,
                                ?family,
                                limit = crate::orf::MAX_ORF_ENTRIES,
                                installed = filter.len(),
                                "ORF entry limit exceeded — update rejected, installed filter retained"
                            );
                        }
                    }
                }
            }
        }
        let outcome = if rejected {
            Err(format!(
                "ORF entry limit {} exceeded; installed filter retained",
                crate::orf::MAX_ORF_ENTRIES
            ))
        } else {
            Ok(())
        };
        if rejected && !applied {
            // Nothing in the message was accepted: no gate lift, no resync.
            self.reap_empty_orf_filter(peer, family);
            let _ = reply.send(outcome);
            return;
        }
        // RFC 5291 §6: the gate lifts on a ROUTE-REFRESH without ORF entries
        // or with When-to-refresh IMMEDIATE. DEFER (and an unknown value)
        // must not start advertising a family the peer has not asked for.
        let lifts_gate = when == WhenToRefresh::Immediate;
        if lifts_gate {
            self.lift_orf_gate(peer, family);
        }
        self.reap_empty_orf_filter(peer, family);
        if self
            .orf_filter(peer, family)
            .map(crate::orf::OrfFilterSet::generation)
            != installed
        {
            self.advance_export_settings();
        }
        // A deferred sender has no advertised inventory to resync. Its initial
        // dump reads the installed filter and gate when registration completes.
        if registered
            && lifts_gate
            && !self.eor.owes(peer, family)
            && !self.selection_peer_convergence_held(peer, family)
        {
            // RFC 7313 §3.2: once the family's initial End-of-RIB is out and
            // no selection hold applies, an IMMEDIATE ORF update is a normal
            // route refresh request for this single family. Answer it through
            // the shared refresh path (BoRR/EoRR for ERR peers, no trailing
            // End-of-RIB for legacy peers unless a plain refresh is already
            // waiting for this family, and other families untouched).
            let plain_refresh_waiting = self
                .pending_refresh
                .get(&peer)
                .is_some_and(|families| families.contains(&family))
                && !self.pending_refresh_suppress_eor.contains(&(peer, family));
            let _ = self.send_route_refresh_response_inner(
                peer,
                afi,
                safi,
                super::route_refresh::FamilyReplayKind::PeerRefresh {
                    suppress_eor: !plain_refresh_waiting,
                },
            );
        } else if registered && (reset || lifts_gate) {
            // If this peer's EoR for the family was withheld at `PeerUp`
            // (GR restarter + §6 gate, see `send_initial_table`), the forced
            // resync below is the gated flood: end the family's ORF table
            // hold and mark the peer dirty so the resync piggybacks the EoR
            // behind the flooded routes (or sends it standalone when the
            // filter yields no routes). A reset without IMMEDIATE leaves
            // the gate up, so the hold stays put and rides the later plain
            // ROUTE-REFRESH or IMMEDIATE update that actually advertises
            // the family.
            let gated_flood = lifts_gate && self.eor.behind_orf_table(peer, family);
            if gated_flood {
                self.mark_outbound_dirty(peer);
            }
            self.set_selection_partial_caught_up(peer, false);
            self.force_outbound_peers.insert(peer);
            self.refresh_eor_retry(peer);
            if gated_flood {
                // The forced resync is now owed, so it holds the marker.
                self.release_eor_orf_table(peer, [family], EorTrigger::Release);
            }
            self.distribute_scoped_resync([peer], HashMap::new(), true);
        }
        let _ = reply.send(outcome);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "RIB update messages carry every supported family as one transaction"
    )]
    pub(super) fn enqueue_routes_received(
        &mut self,
        peer: PeerId,
        announced: Vec<crate::route::Route>,
        withdrawn: Vec<(Prefix, u32)>,
        flowspec_announced: Vec<crate::route::FlowSpecRoute>,
        flowspec_withdrawn: Vec<crate::route::FlowSpecKey>,
        evpn_announced: Vec<crate::route::EvpnRibRoute>,
        evpn_withdrawn: Vec<rustbgpd_wire::EvpnRouteKey>,
        validated_with: Option<crate::update::ValidationProvenance>,
    ) {
        if let std::collections::hash_map::Entry::Vacant(entry) = self.ribs.entry(peer) {
            let pending = PendingRoutesReceived::new(
                peer,
                announced,
                withdrawn,
                flowspec_announced,
                flowspec_withdrawn,
                evpn_announced,
                evpn_withdrawn,
                validated_with,
            );
            entry.insert(AdjRibIn::with_capacity(
                peer,
                pending.route_capacity_hint().min(crate::slab::SEGMENT),
                pending.flowspec_capacity_hint(),
            ));
            self.pending_route_batches.push_back(pending);
            return;
        }

        self.pending_route_batches
            .push_back(PendingRoutesReceived::new(
                peer,
                announced,
                withdrawn,
                flowspec_announced,
                flowspec_withdrawn,
                evpn_announced,
                evpn_withdrawn,
                validated_with,
            ));
    }

    /// A route that cannot be used is received, but as good as withdrawn for
    /// every client: end its refusals with this chunk.
    fn note_unusable_routes(&mut self, announced: &[crate::route::Route]) {
        if !self.peer_unexportable.is_empty() {
            self.pending_exact_export_withdrawals.extend(
                announced
                    .iter()
                    .filter(|route| !crate::srv6::unicast_eligible(route))
                    .map(|route| ExactExportKey::Unicast(route.prefix, route.path_id)),
            );
        }
    }

    pub(super) fn process_next_route_chunk(&mut self) -> bool {
        if self.pending_evpn_fanout.is_some() {
            self.continue_parked_evpn_fanout();
            return true;
        }
        let Some(mut pending) = self.pending_route_batches.pop_front() else {
            return false;
        };

        let peer = pending.peer();
        let stale_before = self.retained_stale_count(peer);
        // Include chunk construction as well as processing, separately from
        // the drained-batch distribution and rejection retirement below.
        let chunk_started = std::time::Instant::now();
        let Some(chunk) = pending.next_chunk() else {
            // Even an empty tail can settle a window and arm a timer.
            // Report progress so the actor checks deadlines before sleeping.
            self.finish_route_batch(&mut pending);
            return true;
        };
        self.distribution_window
            .started
            .get_or_insert(chunk_started);
        self.distribution_window.routes += chunk.len();

        if matches!(
            &chunk,
            PendingRouteChunk::Withdrawn(_) | PendingRouteChunk::Announced(_)
        ) {
            // The same manager-owned versions cover Received(all), every
            // peer-scoped received view, Loc-RIB best, and their advertised
            // consequences. Bump before applying the chunk so an interleaved
            // priority query can never continue across partial ingest.
            // `FlowSpec` chunks advance their own pair through selection.
            self.advance_all_route_pages_except_flowspec();
        }

        match chunk {
            PendingRouteChunk::Withdrawn(withdrawn) => {
                self.pending_exact_export_withdrawals.extend(
                    withdrawn
                        .iter()
                        .map(|&(prefix, path_id)| ExactExportKey::Unicast(prefix, path_id)),
                );
                let original = pending.original_unicast_withdrawals.min(withdrawn.len());
                pending.original_unicast_withdrawals -= original;
                let history = pending
                    .dampening_source
                    .map(|source| (&pending.source, source, original));
                self.process_withdraw_chunk(peer, withdrawn, history);
            }
            PendingRouteChunk::Announced(announced) => {
                self.note_unusable_routes(&announced);
                if !Self::dampening_source_blocked(&pending.source) {
                    if let Some(admitted) = pending.dampening_source {
                        for route in &announced {
                            self.record_dampening_input(
                                &pending.source,
                                Some(admitted),
                                crate::dampening::DampeningKey {
                                    prefix: route.prefix,
                                    path_id: route.path_id,
                                },
                                crate::dampening::DampeningEvent::Announcement,
                            );
                        }
                    }
                    self.process_announce_chunk(peer, announced, pending.validated_with.as_ref());
                }
            }
            PendingRouteChunk::FlowSpecWithdrawn(flowspec_withdrawn) => {
                self.pending_exact_export_withdrawals.extend(
                    flowspec_withdrawn
                        .iter()
                        .cloned()
                        .map(ExactExportKey::FlowSpec),
                );
                self.process_flowspec_withdraw_chunk(peer, flowspec_withdrawn);
            }
            PendingRouteChunk::FlowSpecAnnounced(flowspec_announced) => {
                if !Self::dampening_source_blocked(&pending.source) {
                    self.process_flowspec_announce_chunk(peer, flowspec_announced);
                }
            }
            PendingRouteChunk::EvpnWithdrawn(evpn_withdrawn) => {
                self.pending_exact_export_withdrawals
                    .extend(evpn_withdrawn.iter().copied().map(ExactExportKey::Evpn));
                self.ingest_evpn_withdraw_chunk(peer, evpn_withdrawn, true);
            }
            PendingRouteChunk::EvpnAnnounced(evpn_announced) => {
                if !Self::dampening_source_blocked(&pending.source) {
                    self.ingest_evpn_announce_chunk(peer, evpn_announced, true);
                }
            }
        }

        // A re-advertised or withdrawn stale route lowers the peer's count.
        self.republish_gr_stale_routes_if_moved(peer, stale_before);
        #[cfg(test)]
        self.assert_stale_counters_match_scan();

        // Measured before the drained-batch tail so ingest is attributable
        // separately from the coalesced outbound pass it triggers.
        let ingest = chunk_started.elapsed();

        if self.pending_evpn_fanout.is_some() {
            // Keep the batch in place, so its message is not finished and
            // nothing queued behind it runs, until the fanout drains.
            pending.fanout_parked = true;
            self.pending_route_batches.push_front(pending);
        } else if pending.has_more() {
            self.pending_route_batches.push_front(pending);
        } else {
            self.finish_route_batch(&mut pending);
        }
        self.metrics
            .observe_rib_actor_work(RibActorWorkUnit::RouteChunk, ingest);
        true
    }

    /// A parked EVPN fanout is the rest of an earlier chunk: advance it by
    /// one flush budget, and once it drains resume or finish the batch that
    /// parked it, before any later chunk runs.
    fn continue_parked_evpn_fanout(&mut self) {
        // Observed before the drained-batch tail, as a chunk is.
        let started = std::time::Instant::now();
        let parked = self.advance_evpn_fanout();
        self.metrics
            .observe_rib_actor_work(RibActorWorkUnit::RouteChunk, started.elapsed());
        if parked
            || !self
                .pending_route_batches
                .front()
                .is_some_and(|pending| pending.fanout_parked)
        {
            return;
        }
        let mut pending = self
            .pending_route_batches
            .pop_front()
            .expect("front batch checked above");
        pending.fanout_parked = false;
        if pending.has_more() {
            self.pending_route_batches.push_front(pending);
        } else {
            self.finish_route_batch(&mut pending);
        }
    }

    pub(in crate::manager) fn unicast_distribution_pending(&self) -> bool {
        !self.pending_distribute_changed.is_empty() || !self.pending_distribute_affected.is_empty()
    }

    /// A route batch has drained. Extend the distribution window over the
    /// next already-queued eligible message, or settle it.
    fn finish_route_batch(&mut self, drained: &mut PendingRoutesReceived) {
        self.distribution_window.messages += 1;
        self.distribution_window.holds_chunk |= drained
            .ingest_permits
            .last()
            .is_some_and(crate::ingest_budget::IngestPermit::split_chunk);
        // The sending session's budget returns with the pass that distributes
        // these routes, which a window extended below runs in a later turn.
        self.distribution_window
            .permits
            .extend(drained.ingest_permits.drain(..));
        if !self.extend_distribution_window() {
            self.settle_distribution_window();
        }
    }

    /// Admit the next primary update into the open window when it is an
    /// already-queued unicast-only `RoutesReceived` and no bound is reached,
    /// or, past the bounds, when it is a chunk of a split UPDATE from any
    /// session and the window stays within [`SPLIT_WINDOW_ROUTES`]: chunks
    /// already admitted with their fleet rows coalesce in arrival order. A
    /// window that holds a chunk also takes small messages
    /// ([`crate::ingest_budget::bypass_sized`]) past the bounds, so another
    /// peer's UPDATE between chunks does not end the shared pass; without a
    /// chunk, a small message gets the usual bounds.
    /// Never waits: an empty primary channel settles the window, so an
    /// isolated UPDATE distributes exactly as before. That is also what
    /// keeps a split UPDATE moving: the window holds its chunks' fleet rows
    /// until it settles, so a chunk still waiting for rows in transport
    /// finds the channel empty here, the window settles, and the rows it
    /// returns admit that chunk. Any other queued
    /// update stays held in the lookahead, in FIFO position, for the run
    /// loop to receive after the window settles. At most one message is
    /// dequeued per call, so every admitted message leaves the actor turn
    /// before its chunks run and the readiness and query seams still run
    /// between messages.
    fn extend_distribution_window(&mut self) -> bool {
        let limits = self.distribution_window_limits;
        let window = &self.distribution_window;
        // The ingest-stall fault injection must see every message on its
        // own receive; coalescing would bypass the stall.
        if (window.passed_head && window.messages >= 2)
            || self.marker_waits_for_distribution()
            || self.test_ingest_stall.is_some()
            || self.primary_read_ahead_cutoff_reached()
            || !self.pending_route_batches.is_empty()
        {
            return false;
        }
        let bounded = window.messages >= limits.messages
            || window.routes >= limits.routes
            || self.pending_distribute_affected.len() >= limits.affected_prefixes
            || window
                .started
                .is_some_and(|started| started.elapsed() >= limits.elapsed);
        self.parked.peek(&mut self.rx);
        if !self.first_group_allows_lookahead()
            || !self.parked.classified_head().is_some_and(|(op, shape)| {
                DistributionWindow::admits(op, Some(shape))
                    && self.clean_seam_room(op.unmetered().route_rows().unwrap_or(0))
            })
        {
            return false;
        }
        // Past its bounds the window takes only a chunk of a split UPDATE,
        // already received with its fleet rows, or, once it holds a chunk, a
        // small message, and only up to SPLIT_WINDOW_ROUTES. Anything else at
        // the head, or nothing yet received, settles it: the window never
        // waits for a chunk, whose fleet rows may be the ones this window
        // holds.
        if bounded {
            let head = self.parked.head().expect("admitted above");
            let rows = head.unmetered().route_rows().unwrap_or(0);
            let chunk =
                matches!(head, RibUpdate::SessionRoutes { permit, .. } if permit.split_chunk());
            let small =
                self.distribution_window.holds_chunk && crate::ingest_budget::bypass_sized(rows);
            if !(chunk || small) || self.distribution_window.routes + rows > SPLIT_WINDOW_ROUTES {
                return false;
            }
        }
        let update = self.parked.take().expect("lookahead admitted above");
        self.charge_primary_admission();
        self.handle_update(update);
        // A stale-session message is dropped without a batch: the window
        // settles now and the next queued message waits for the next turn.
        !self.pending_route_batches.is_empty()
    }

    pub(in crate::manager) fn distribution_window_open(&self) -> bool {
        self.distribution_window.started.is_some()
            || self.distribution_window.messages != 0
            || !self.pending_exact_export_withdrawals.is_empty()
    }

    /// Account for the old sets only once their last outbound copies can
    /// have gone. A timer sweep between chunks must not spend this work.
    fn defer_unicast_attr_gc(&mut self, displaced: usize) {
        if self.distribution_window_open() {
            self.distribution_window.attr_gc_displaced = self
                .distribution_window
                .attr_gc_displaced
                .saturating_add(displaced);
        } else {
            self.defer_attr_gc(displaced);
        }
    }

    /// Close the distribution window: distribute everything it accumulated
    /// in one pass, then retire exact-export rejections for its withdrawals.
    /// A no-op when no window is open.
    pub(super) fn settle_distribution_window(&mut self) {
        let open = self.distribution_window_open();
        // Hold ingest permits through distribution and withdrawal retirement.
        let window = std::mem::take(&mut self.distribution_window);
        if !open {
            return;
        }
        self.flush_pending_distribute(window.attr_gc_displaced);
        let withdrawn = std::mem::take(&mut self.pending_exact_export_withdrawals);
        let retire_started = std::time::Instant::now();
        self.retire_exact_export_rejections(withdrawn);
        self.metrics.observe_rib_actor_work(
            RibActorWorkUnit::ExactExportRetire,
            retire_started.elapsed(),
        );
    }

    /// Distribute the best-path changes accumulated across a distribution
    /// window in a single pass, then clear the accumulator. Called when the
    /// window settles (see [`Self::settle_distribution_window`]); a no-op
    /// when nothing accumulated. Deferring distribution this way coalesces a
    /// multi-chunk initial-load flood, or a run of already-queued small
    /// messages, into one outbound batch per peer, while `recompute_best`
    /// still runs per chunk so Loc-RIB and route events stay live mid-window.
    fn flush_pending_distribute(&mut self, attr_gc_displaced: usize) {
        if !self.unicast_distribution_pending() {
            return;
        }
        let changed = std::mem::take(&mut self.pending_distribute_changed);
        let affected = std::mem::take(&mut self.pending_distribute_affected);
        // Measure the whole coalesced pass, which also services readiness at
        // peer boundaries. Its total duration is not an uninterrupted stall.
        let started = std::time::Instant::now();
        // A window admitted at a sealed clean-transition seam reaches only
        // receivers outside the pair; the transition owes the pair its keys.
        let outside = self
            .pending_clean_policy_transition
            .as_mut()
            .and_then(|pending| pending.owe_pair_keys(&changed, &affected))
            .map(|pair| self.clean_pair_targets(pair, false));
        self.distribute_ingest_changes(&changed, &affected, outside.as_ref());
        self.defer_attr_gc(attr_gc_displaced);
        self.metrics
            .observe_rib_actor_work(RibActorWorkUnit::DistributeFlush, started.elapsed());
    }

    /// Register `peer` as a unicast announcer for `prefix` in the reverse
    /// index. MUST be called by every seam that inserts a unicast route
    /// into an Adj-RIB-In — see the [`UnicastPrefixPeers`] contract.
    pub(in crate::manager) fn register_unicast_announcer(&mut self, peer: PeerId, prefix: Prefix) {
        self.unicast_prefix_peers.register(peer, prefix);
    }

    /// All Adj-RIB-In candidates for `prefix`, collected via the announcing-
    /// peers reverse index: only peers indexed for the prefix are probed,
    /// instead of every peer's Adj-RIB-In (mostly misses at RR scale). A
    /// stale index entry (peer withdrew / went down and was not yet pruned)
    /// yields no candidates and is skipped — over-counting is benign.
    /// During selection deferral `local_only` probes only the local RIB;
    /// received announcers stay indexed for the release sweep.
    pub(in crate::manager) fn unicast_candidates<'a>(
        ribs: &'a HashMap<PeerId, AdjRibIn>,
        prefix_peers: &'a UnicastPrefixPeers,
        prefix: &'a Prefix,
        local_only: bool,
    ) -> impl Iterator<Item = &'a crate::route::Route> {
        local_only
            .then_some(LOCAL_PEER)
            .into_iter()
            .chain(
                (!local_only)
                    .then(|| prefix_peers.peers(prefix))
                    .into_iter()
                    .flatten(),
            )
            .filter_map(move |peer| {
                #[cfg(test)]
                super::slice_timing::record_work("unicast_candidate_peer_lookups", 1);
                ribs.get(&peer)
            })
            .flat_map(move |rib| rib.iter_prefix(prefix))
            .filter(move |route| !local_only || unicast_deferral_exempt(route))
            .filter(|route| crate::srv6::unicast_eligible(route))
    }

    pub(in crate::manager) fn has_unicast_multi_path(&self) -> bool {
        self.ribs.values().any(AdjRibIn::unicast_multi_path_seen)
    }

    /// Count candidate paths for `prefix` from the reverse announcer index,
    /// probing per-peer tables only when some peer holds multiple Add-Path
    /// paths for a unicast prefix.
    pub(in crate::manager) fn unicast_candidate_count_in(
        ribs: &HashMap<PeerId, AdjRibIn>,
        prefix_peers: &UnicastPrefixPeers,
        prefix: &Prefix,
        multi_path: bool,
    ) -> usize {
        if multi_path {
            prefix_peers
                .peers(prefix)
                .filter_map(|peer| {
                    #[cfg(test)]
                    super::slice_timing::record_work("unicast_candidate_peer_lookups", 1);
                    ribs.get(&peer)
                })
                .map(|rib| rib.prefix_path_count(prefix))
                .sum()
        } else {
            prefix_peers.epochs(prefix).count()
        }
    }

    fn exported_local_source(
        &self,
        peer: PeerId,
        route: &crate::route::Route,
        sources: &crate::fast_hash::FastMap<(Prefix, u32), LocalExportSource>,
    ) -> Option<LocalExportSource> {
        if route.peer != LOCAL_PEER {
            return None;
        }
        sources
            .get(&(route.prefix, route.path_id))
            .copied()
            .or_else(|| {
                // The member's own slot: an rs-control member may hold a
                // fallback local route below a suppressed received winner.
                self.grouped_member_of(peer)
                    .and_then(|gid| self.group_ribs.get(&gid))
                    .and_then(|group| {
                        group.adv_entry_for(
                            peer,
                            &route.prefix,
                            route.path_id,
                            self.rs_control_context(peer),
                        )
                    })
                    .and_then(|entry| entry.local_source)
            })
    }

    /// Whether a selection hold keeps back IPv4 and IPv6 unicast routes.
    pub(in crate::manager) fn held_unicast(&self) -> [bool; 2] {
        [Afi::Ipv4, Afi::Ipv6].map(|afi| self.selection_deferred((afi, Safi::Unicast)))
    }

    /// `(rs_asn, peer_asn)` for a session that enforces RFC 7947 control
    /// communities, `None` otherwise.
    pub(in crate::manager) fn rs_control_context(&self, peer: PeerId) -> Option<(u32, u32)> {
        self.peer_rs_control
            .get(&peer)
            .copied()
            .zip(self.peer_asn.get(&peer).copied())
    }

    pub(super) fn frozen_unicast_withdraw(
        &self,
        peer: PeerId,
        prefix: &Prefix,
        path_id: u32,
    ) -> bool {
        if !self.selection_deferred(prefix_family(prefix)) {
            return false;
        }
        let rib = self.adj_ribs_out.get(&peer);
        if let Some(source) = rib.and_then(|rib| rib.local_export_source(prefix, path_id)) {
            return !source.deferral_exempt
                && self
                    .ribs
                    .get(&LOCAL_PEER)
                    .is_some_and(|rib| rib.get(prefix, source.path_id).is_some());
        }
        rib.is_some_and(|rib| rib.get(prefix, path_id).is_some())
            || self
                .pending_group_admitted
                .get(&peer)
                .is_some_and(|proof| proof.contains(&ExactExportKey::Unicast(*prefix, path_id)))
            || self.group_recovery_fallback(peer).is_some()
    }

    /// Missing common proof does not invalidate known local withdrawals.
    fn removed_rtbh_withdrawal_counts(
        &self,
        peer: PeerId,
        withdraw: &[(Prefix, u32)],
    ) -> (Option<[usize; 8]>, Vec<Prefix>) {
        let Some(mut counts) = self.initial_group_admitted_counts(peer) else {
            return (None, Vec::new());
        };
        // Any negotiated Add-Path send family, including a limit of one,
        // carries nonzero wire path IDs. Equal path and prefix counts are
        // then incidental; only an unnegotiated family is single-path.
        let add_path_send = [Afi::Ipv4, Afi::Ipv6]
            .map(|afi| self.add_path_send_max_for_family(peer, (afi, Safi::Unicast)) > 0);
        let one_path_per_prefix = [!add_path_send[0], !add_path_send[1]];
        let private = self.adj_ribs_out.get(&peer);
        let private_lens = private.map(AdjRibOut::family_lens);
        let private_complete = [0, 1].map(|slot| {
            self.grouped_member_of(peer).is_none()
                && private_lens.is_some_and(|lens| lens.unicast[slot] == counts[slot])
        });
        for (slot, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            if private_complete[slot] {
                counts[4 + slot] = private.map_or(0, |rib| rib.unicast_prefix_count(afi));
                counts[6 + slot] = private.map_or(0, |rib| rib.unicast_host_key_count(afi));
            }
        }
        self.replacement_checkpoint(true);
        let mut removed = HashMap::<Prefix, usize>::with_capacity(withdraw.len());
        let mut freed = Vec::with_capacity(withdraw.len());
        self.replacement_checkpoint(true);
        let planned = (|| {
            for &(prefix, _) in withdraw {
                self.replacement_checkpoint(false);
                let slot = usize::from(matches!(prefix, Prefix::V6(_)));
                counts[slot] = counts[slot].checked_sub(1)?;
                if is_unicast_host(&prefix) && counts[6 + slot] != usize::MAX {
                    counts[6 + slot] = counts[6 + slot].checked_sub(1)?;
                }
                *removed.entry(prefix).or_default() += 1;
            }
            for (&prefix, &removed) in &removed {
                self.replacement_checkpoint(false);
                let slot = usize::from(matches!(prefix, Prefix::V6(_)));
                let last_path = one_path_per_prefix[slot]
                    || (private_complete[slot]
                        && private.is_some_and(|rib| {
                            rib.iter_prefix(&prefix)
                                .inspect(|_| self.replacement_checkpoint(false))
                                .count()
                                == removed
                        }));
                if last_path {
                    if counts[4 + slot] != usize::MAX {
                        counts[4 + slot] = counts[4 + slot].checked_sub(1)?;
                    }
                    freed.push(prefix);
                } else if !private_complete[slot] {
                    // Unknown received siblings must not become spare capacity.
                    counts[4 + slot] = usize::MAX;
                }
                if counts[slot] == 0 {
                    counts[4 + slot] = 0;
                    counts[6 + slot] = 0;
                }
            }
            Some(counts)
        })();
        self.replacement_checkpoint(true);
        drop(removed);
        self.replacement_checkpoint(true);
        if planned.is_none() {
            super::retire_vec(&mut freed, &mut || self.replacement_checkpoint(false));
        }
        (planned, freed)
    }

    fn admission_proof_refusal(
        &self,
        peer: PeerId,
    ) -> Option<super::update_groups::RecoveryFallbackCause> {
        use super::update_groups::RecoveryFallbackCause::{
            AllocationFailure, DaemonLimit, PeerLimit,
        };
        let cause = self.group_recovery_fallback(peer)?;
        (matches!(cause, PeerLimit | DaemonLimit | AllocationFailure)
            && self.pending_group_admitted.get(&peer).is_none())
        .then_some(cause)
    }

    /// A refused capture or reservation with no complete proof for this
    /// writer. A missed delta can need replay before its resync is parked.
    pub(in crate::manager) fn admission_proof_refused(&self, peer: PeerId) -> bool {
        self.admission_proof_refusal(peer).is_some()
    }

    /// Only an already-parked resync can use the proofless admission ladder.
    pub(in crate::manager) fn held_admission_proof_refused(&self, peer: PeerId) -> bool {
        self.selection_resync_held(peer) && self.admission_proof_refused(peer)
    }

    /// Unicast families whose own resync is parked for this writer: pending
    /// and still gated. A family the hold never parked is never admitted
    /// through the refused-proof witness.
    fn held_admission_unicast_families(&self, peer: PeerId) -> [bool; 2] {
        let (Some(session), Some(outbound)) = (
            self.outbound_session_ids.get(&peer),
            self.outbound_peers.get(&peer),
        ) else {
            return [false; 2];
        };
        let Some(record) = self.live_sessions.get(&peer).and_then(|records| {
            records.iter().find(|record| {
                record.session_id == *session && record.outbound_tx.same_channel(outbound)
            })
        }) else {
            return [false; 2];
        };
        [Afi::Ipv4, Afi::Ipv6].map(|afi| {
            let index = usize::from(afi == Afi::Ipv6);
            record.selection_partial_pending[index] && self.selection_deferred((afi, Safi::Unicast))
        })
    }

    /// Whether this writer's wire still holds `prefix`/`path_id`, under the
    /// active refused-proof episode. `Some(true)` is exact current-writer
    /// local provenance (or an exact private body); `Some(false)` is a
    /// negative the family receipt proves; `None` is unknown and callers
    /// must keep the key owed. Add-Path negatives need exact private bodies:
    /// count equality is not used to infer them.
    pub(in crate::manager) fn refusal_unicast_key_admitted(
        &self,
        peer: PeerId,
        prefix: Prefix,
        path_id: u32,
    ) -> Option<bool> {
        if !self.held_admission_proof_refused(peer) {
            return None;
        }
        let Some(counts) = self.initial_group_admitted_counts(peer) else {
            // Current-writer provenance proves this key is already admitted.
            // Replacing its body changes no count; absence still needs a receipt.
            return self
                .adj_ribs_out
                .get(&peer)?
                .local_export_source(&prefix, path_id)
                .map(|_| true);
        };
        self.receipt_unicast_key_admitted(peer, counts, prefix, path_id)
    }

    /// The witness itself: what `counts`, this writer's exact receipt, and
    /// its local provenance prove about `prefix`/`path_id`. Both move only
    /// when a send commits.
    fn receipt_unicast_key_admitted(
        &self,
        peer: PeerId,
        counts: [usize; 8],
        prefix: Prefix,
        path_id: u32,
    ) -> Option<bool> {
        let slot = usize::from(matches!(prefix, Prefix::V6(_)));
        let rib = self.adj_ribs_out.get(&peer);
        if self.grouped_member_of(peer).is_none() {
            let rib = rib?;
            if rib.family_lens().unicast[slot] == counts[slot] {
                // A complete private table is exact per key, Add-Path
                // included: every admitted row has its body here.
                return Some(rib.get(&prefix, path_id).is_some());
            }
        }
        if rib.is_some_and(|rib| rib.local_export_source(&prefix, path_id).is_some()) {
            return Some(true);
        }
        let family = prefix_family(&prefix);
        if self
            .peer_add_path_send_families
            .get(&peer)
            .is_some_and(|families| families.contains(&family))
        {
            return None;
        }
        let rib = rib?;
        let afi = if slot == 0 { Afi::Ipv4 } else { Afi::Ipv6 };
        if counts[slot] != usize::MAX && counts[slot] == rib.local_unicast_key_count(afi) {
            // Every admitted key in this family is this writer's local
            // provenance, so a missed exact key is absent from the wire.
            return Some(false);
        }
        if path_id == 0
            && crate::adj_rib_out::is_unicast_host(&prefix)
            && counts[6 + slot] != usize::MAX
            && counts[6 + slot] == rib.local_unicast_host_key_count(afi)
        {
            // Unrelated aggregates stay outside the host receipt; a missed
            // host key is absent while the host counts agree.
            return Some(false);
        }
        None
    }

    /// A forced replay (including graceful shutdown) or changed provenance
    /// requires a send even if the stored body compares equal. Private
    /// writers can compare bodies and next-hop actions. Grouped writers
    /// replay a live delta, a missed delta retained for this key in
    /// [`Self::pending_extra_withdraws`], or a difference from their regroup
    /// baseline; an idle retry has none of these.
    fn refusal_present_update_needed(
        &self,
        peer: PeerId,
        route: &crate::route::Route,
        action: Option<&rustbgpd_policy::NextHopAction>,
        batch: &OutboundCommitBatch<'_>,
        index: usize,
        staged_change: bool,
    ) -> bool {
        if batch.force_unicast_replay || self.force_outbound_peers.contains(&peer) {
            return true;
        }
        let stored = self
            .adj_ribs_out
            .get(&peer)
            .and_then(|rib| rib.local_export_source(&route.prefix, route.path_id));
        if stored != self.exported_local_source(peer, route, &batch.local_sources)
            || stored.is_some_and(|source| {
                self.selection_local_source_changed_for_key(&route.prefix, source)
            })
            || (route.peer != LOCAL_PEER
                && route.path_id != 0
                && batch
                    .unicast
                    .received_source_path_ids
                    .get(index)
                    .copied()
                    .is_some_and(|source| {
                        self.adj_ribs_out.get(&peer).is_some_and(|rib| {
                            rib.received_export_source(&route.prefix, route.path_id) != source
                        })
                    }))
        {
            // The selected local intent changed, disappeared or lost exemption.
            return true;
        }
        if self.grouped_member_of(peer).is_some() {
            // This pass staged a delta for the group: every announce in the
            // batch is that delta's new body, so a proven row still owes the
            // restaged body (an equal path ID does not mean an equal row).
            if staged_change {
                return true;
            }
            let key = (route.prefix, route.path_id);
            return self
                .pending_extra_withdraws
                .get(&peer)
                .is_some_and(|extras| extras.unicast.contains(&key))
                // A regroup baseline holds the body this writer has, and the
                // resync announces only the keys whose body differs from it.
                || self
                    .pending_regroup_baseline
                    .get(&peer)
                    .is_some_and(|base| base.unicast.contains_key(&key));
        }
        self.adj_ribs_out.get(&peer).is_none_or(|rib| {
            rib.get(&route.prefix, route.path_id).is_none_or(|stored| {
                !super::helpers::unicast_exports_equal(
                    stored,
                    rib.next_hop_override(&route.prefix, route.path_id),
                    route,
                    action,
                )
            })
        })
    }

    /// A wire debit needs evidence on this writer, not just an intention
    /// to withdraw. Count a key once even if two backstops supplied it.
    fn held_withdrawal_receipt(
        &self,
        peer: PeerId,
        withdraw: &[(Prefix, u32)],
        excluded: Option<&FastSet<(Prefix, u32)>>,
        live_families: [bool; 2],
    ) -> (Option<[usize; 8]>, Vec<Prefix>) {
        let rib = self.adj_ribs_out.get(&peer);
        let mut seen = FastSet::default();
        let proven: Vec<_> = withdraw
            .iter()
            .copied()
            .filter(|key| {
                self.replacement_checkpoint(false);
                !excluded.is_some_and(|keys| keys.contains(key))
                    && (live_families[usize::from(matches!(key.0, Prefix::V6(_)))]
                        || rib.is_some_and(|rib| rib.local_export_source(&key.0, key.1).is_some()))
                    && seen.insert(*key)
            })
            .collect();
        self.removed_rtbh_withdrawal_counts(peer, &proven)
    }

    /// The receipt after an ordinary send, during selection deferral, to a
    /// writer whose proof was refused. It moves only when every changed key
    /// is settled: each withdrawal carries this writer's local provenance,
    /// and the receipt's own witness places each announced key on the wire or
    /// off it. An unsettled key makes it `None`, so the witness fails closed
    /// until the release. The caller counts VPN rows separately. Markers,
    /// or withdrawals from an exact zero, keep it.
    ///
    /// Of a `complete` family the send names every row that the peer should
    /// have, so its announcements are the count. A resync behind a regroup
    /// baseline leaves out the rows that the peer already has. So does one
    /// outside a group, where the caller reads the count from the peer's table.
    pub(in crate::manager) fn proofless_admitted_counts(
        &self,
        peer: PeerId,
        receipt: [usize; 8],
        complete: [bool; 2],
        announce: &[crate::route::Route],
        withdraw: &[(Prefix, u32)],
        source_exclusion: Option<PeerId>,
    ) -> Option<[usize; 8]> {
        if complete.contains(&true) && self.pending_regroup_baseline.contains_key(&peer) {
            return None;
        }
        let slot = |prefix: &Prefix| usize::from(matches!(prefix, Prefix::V6(_)));
        let mut rows = [[0; 2]; 2];
        let mut final_keys = FastSet::default();
        let mut new_keys = FastSet::default();
        for route in announce {
            self.replacement_checkpoint(false);
            if source_exclusion == Some(route.peer) {
                continue;
            }
            let key = (route.prefix, route.path_id);
            if complete[slot(&key.0)] {
                // A grouped member gets one path per prefix.
                let [all, hosts] = &mut rows[slot(&key.0)];
                *all += 1;
                *hosts += usize::from(is_unicast_host(&key.0));
                continue;
            }
            if !self.receipt_unicast_key_admitted(peer, receipt, key.0, key.1)? {
                new_keys.insert(key);
            }
            final_keys.insert(key);
        }
        let mut withdraw = Cow::Borrowed(withdraw);
        if complete.contains(&true) {
            let rows = withdraw.iter().filter(|(prefix, _)| {
                self.replacement_checkpoint(false);
                !complete[slot(prefix)]
            });
            withdraw = Cow::Owned(rows.copied().collect());
        }
        let mut counts = receipt;
        if !final_keys.is_empty() || (!withdraw.is_empty() && receipt != [0; 8]) {
            let rib = self.adj_ribs_out.get(&peer);
            if !withdraw.iter().all(|key| {
                self.replacement_checkpoint(false);
                rib.is_some_and(|rib| rib.local_export_source(&key.0, key.1).is_some())
            }) {
                return None;
            }
            let new = Some(&new_keys);
            counts =
                self.held_admission_final_counts(peer, &final_keys, &withdraw, new, [false; 2])?;
        }
        for slot in (0..2).filter(|&slot| complete[slot]) {
            let [all, hosts] = rows[slot];
            (counts[slot], counts[4 + slot], counts[6 + slot]) = (all, all, hosts);
        }
        Some(counts)
    }

    /// The receipt after a send whose keys [`Self::proofless_admitted_counts`]
    /// cannot settle one by one. A writer that owes nothing is level with its
    /// group after the send, in each family that nothing holds and no release
    /// still walks. The group table already has the change, so its counts of
    /// the families that the send names are the writer's, up to the writer's
    /// own maximum. The other counts stay. The table has no count of host
    /// routes, so a changed one makes that count unknown.
    ///
    /// `vpn` has the VPN routes of a send that changes any. Before its own turn
    /// in the release of a VPN family, a writer lacks what the group had before
    /// the wait. Until then its count grows by the routes it is sent. One that
    /// is sent twice counts twice, but never above the count of the group.
    pub(in crate::manager) fn level_admitted_counts(
        &self,
        peer: PeerId,
        mut counts: [usize; 8],
        announce: &[crate::route::Route],
        withdraw: &[(Prefix, u32)],
        vpn: Option<&[crate::route::VpnRibRoute]>,
    ) -> Option<[usize; 8]> {
        if self.dirty_peers.contains(&peer) {
            return None;
        }
        let lens = self.grouped_exportable_unicast_lens(peer)?;
        let mut named = [false; 2];
        let rows = announce.iter().map(|route| &route.prefix);
        for prefix in rows.chain(withdraw.iter().map(|(prefix, _)| prefix)) {
            self.replacement_checkpoint(false);
            let slot = usize::from(matches!(prefix, Prefix::V6(_)));
            named[slot] = true;
            if is_unicast_host(prefix) {
                counts[6 + slot] = usize::MAX;
            }
        }
        let held = self.held_unicast();
        for (slot, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            if named[slot] {
                if held[slot] || self.unicast_release_in_progress(afi) {
                    return None;
                }
                let len = self.limited_grouped_len(peer, afi, lens[slot])?;
                counts[slot] = len;
                counts[4 + slot] = len;
            }
            if let Some(vpn) = vpn {
                let family = (afi, Safi::MplsVpn);
                let mut len = self.grouped_exportable_vpn_lens(peer)?[slot];
                if self.selection_peer_convergence_held(peer, family) {
                    let rows = vpn.iter().inspect(|_| self.replacement_checkpoint(false));
                    let sent = rows.filter(|route| route.afi_safi() == family).count();
                    len = len.min(counts[2 + slot] + sent);
                }
                counts[2 + slot] = len;
            }
        }
        Some(counts)
    }

    /// The receipt after a proofless partial admission, computed once from
    /// the final accepted identities. The writer, ledger, provenance and
    /// private bodies have not committed yet, so the captured count set is
    /// still the pre-send truth. Proven removals reuse the shared RTBH
    /// withdrawal plan (deduplicated, each subtracted once); each proven new
    /// final key adds one key and host slot, and its distinct prefix adds
    /// once only when it is actually missing.
    fn held_admission_final_counts(
        &self,
        peer: PeerId,
        final_keys: &FastSet<(Prefix, u32)>,
        withdraw: &[(Prefix, u32)],
        new_keys: Option<&FastSet<(Prefix, u32)>>,
        live_families: [bool; 2],
    ) -> Option<[usize; 8]> {
        let rib = self.adj_ribs_out.get(&peer);
        let (counts, freed) =
            self.held_withdrawal_receipt(peer, withdraw, Some(final_keys), live_families);
        // No prior receipt, or the debits could not reconcile it. Never
        // publish the pre-send receipt after such a partial commit.
        let mut counts = counts?;
        let freed: FastSet<Prefix> = freed.into_iter().collect();
        let mut new_prefixes: FastSet<Prefix> = FastSet::default();
        if let Some(new_keys) = new_keys {
            for key in final_keys {
                self.replacement_checkpoint(false);
                if !new_keys.contains(key) {
                    continue;
                }
                let slot = usize::from(matches!(key.0, Prefix::V6(_)));
                counts[slot] = counts[slot].saturating_add(1);
                if is_unicast_host(&key.0) {
                    counts[6 + slot] = counts[6 + slot].saturating_add(1);
                }
                if !new_prefixes.insert(key.0) {
                    continue;
                }
                // Missing before this commit: the receipt already removed the
                // prefix's last path, or no body holds the prefix. A complete
                // private Add-Path table counts its surviving paths here; an
                // incomplete one never admitted a new key.
                let absent_before = self.add_path_send_max_for_prefix(peer, &key.0) == 0
                    || freed.contains(&key.0)
                    || rib.is_none_or(|rib| rib.iter_prefix(&key.0).next().is_none());
                if absent_before {
                    counts[4 + slot] = counts[4 + slot].saturating_add(1);
                }
            }
        }
        Some(counts)
    }

    /// The prefixes a proofless page provably removes last, for the
    /// limiter's own free path: the shared removal plan over the pre-limiter
    /// proven withdrawals, minus prefixes this batch reannounces. Linear in
    /// the current batch.
    fn held_admission_pre_limiter_freed(
        &self,
        peer: PeerId,
        withdraw: &[(Prefix, u32)],
        announce: &[crate::route::Route],
        source_exclusion: Option<PeerId>,
        new_keys: Option<&FastSet<(Prefix, u32)>>,
        live_families: [bool; 2],
    ) -> FastSet<Prefix> {
        let announced_prefixes: FastSet<Prefix> = announce
            .iter()
            .filter(|route| source_exclusion != Some(route.peer))
            .map(|route| route.prefix)
            .collect();
        let (_, freed) = self.held_withdrawal_receipt(peer, withdraw, new_keys, live_families);
        freed
            .into_iter()
            .filter(|prefix| !announced_prefixes.contains(prefix))
            .collect()
    }

    /// Whether `peer` may hold `key` according to its admission proof, the
    /// conservative duty that replaces a refused proof, or `group_prior`.
    /// The private table is not read: a client that was behind when it left
    /// its group holds keys that are not in it. A gate of the final commit
    /// that drops a unicast or VPN announcement owes such a key a withdrawal,
    /// because staging withdrew nothing for a key it announced.
    fn admitted_outside_private_table(
        &self,
        peer: PeerId,
        key: &ExactExportKey,
        group_prior: &FastSet<ExactExportKey>,
    ) -> bool {
        self.pending_group_admitted.get(&peer).map_or_else(
            || group_prior.contains(key) || self.group_recovery_fallback(peer).is_some(),
            |proof| proof.contains(key),
        )
    }

    /// The keys `keep` holds back whose row at `peer` is still an exempt local
    /// route. The group replaced it while this writer was full, and a held
    /// announcement cannot, so it is owed a withdrawal, as at a private
    /// writer. The release announces the replacement.
    fn replaced_exempt_rows(
        &self,
        peer: PeerId,
        announce: &[crate::route::Route],
        keep: &[bool],
    ) -> Vec<(Prefix, u32)> {
        let Some(rib) = self
            .adj_ribs_out
            .get(&peer)
            .filter(|rib| rib.has_local_export_sources())
        else {
            return Vec::new();
        };
        announce
            .iter()
            .zip(keep)
            .filter(|(_, keep)| !**keep)
            .map(|(route, _)| (route.prefix, route.path_id))
            .filter(|(prefix, path_id)| {
                self.replacement_checkpoint(false);
                rib.local_export_source(prefix, *path_id)
                    .is_some_and(|source| source.deferral_exempt)
            })
            .collect()
    }

    fn withdraw_replaced_exempt_rows(
        &self,
        peer: PeerId,
        batch: &mut OutboundCommitBatch<'_>,
        keep: &[bool],
    ) {
        let replaced = self.replaced_exempt_rows(peer, &batch.unicast.announce, keep);
        if !replaced.is_empty() {
            if let Some(shared) = batch.shared_withdraw.take() {
                batch.withdraw = shared.to_vec();
            }
            batch.withdraw.extend(replaced);
        }
    }

    /// The unicast families that a resync or a replay to a member without a
    /// record settles, each of them even if it has no row for the member. A
    /// slow member that left its group without a record is one too. A change
    /// of VPN routes settles none, but needs no record either. Of the held
    /// families it keeps the local RTBH rows that it can place on the wire or
    /// off it, and that changed. The others wait for the release.
    /// [`Self::filter_deferred_unicast_recovery`] has dropped the frozen rows.
    fn released_without_record(
        &self,
        peer: PeerId,
        batch: &mut OutboundCommitBatch<'_>,
        staged: bool,
    ) -> Option<[bool; 2]> {
        // A member that is up to date gets a change of its VPN routes as it is.
        // Those of a held family are gone from the batch.
        let vpn_change = batch.clean_sibling_delta
            && !(batch.vpn_announce.is_empty() && batch.vpn_withdraw.is_empty());
        let complete = batch.complete.or(vpn_change.then_some([false; 2]))?;
        if (self.grouped_member_of(peer).is_none()
            && !self.private_common_admission_incomplete(peer))
            || !self.selection_resync_held(peer)
            || self.pending_group_admitted.contains_key(&peer)
        {
            return None;
        }
        let rows = batch.unicast.announce.iter();
        let rows = rows.zip(batch.unicast.next_hop_override.iter()).enumerate();
        let keep: Vec<_> = rows
            .map(|(at, (route, action))| {
                super::gate_row_checkpoint(self);
                if !self.selection_deferred(prefix_family(&route.prefix)) {
                    return true;
                }
                let action = action.as_ref();
                let changed =
                    || self.refusal_present_update_needed(peer, route, action, batch, at, staged);
                self.refusal_unicast_key_admitted(peer, route.prefix, route.path_id)
                    .is_some_and(|sent| !sent || changed())
            })
            .collect();
        if keep.contains(&false) {
            (batch.unicast).retain_keep(&keep, &mut || self.replacement_checkpoint(false));
        }
        let held = [Afi::Ipv4, Afi::Ipv6].map(|afi| self.selection_deferred((afi, Safi::Unicast)));
        Some([0, 1].map(|at| complete[at] && !held[at]))
    }

    /// Add keys that every member of `gid` still has to the group's list.
    fn note_withdrawals(&mut self, gid: usize, owed: Vec<(Prefix, u32)>) {
        self.with_staged_group(gid, |group, readiness, live| {
            group.tombstones.reserve(owed.len());
            for key in owed {
                super::checkpoint_with_summary_reader(
                    readiness,
                    Some("noted_withdrawal"),
                    false,
                    live,
                );
                group.tombstones.insert(key);
            }
        });
        self.refresh_group_residue_gauge();
    }

    /// The row can still be in the group's table, for other members. A record
    /// names it too, but can be given up during the hold.
    fn owe_held_vpn_withdrawals(&mut self, peer: PeerId, owed: Vec<rustbgpd_wire::VpnRouteKey>) {
        let mut extras = (self.pending_extra_withdraws.remove(&peer)).unwrap_or_default();
        extras.vpn.extend(
            owed.into_iter()
                .inspect(|_| self.replacement_checkpoint_at("held_vpn_withdrawals", false)),
        );
        self.pending_extra_withdraws.insert(peer, extras);
        self.refresh_group_residue_gauge();
    }

    /// Partial recovery exports local RTBH while ordinary admitted rows stay frozen.
    fn filter_deferred_unicast_recovery(
        &mut self,
        peer: PeerId,
        batch: &mut OutboundCommitBatch<'_>,
    ) {
        // Every row this keeps back belongs to a family that is armed and
        // not yet staged.
        if (!self.dirty_peers.contains(&peer)
            && !self.force_outbound_peers.contains(&peer)
            && !self.retain_initial_group_admitted(peer))
            || !self.selection_deferred_any()
        {
            return;
        }
        let keep: Vec<_> = batch
            .unicast
            .announce
            .iter()
            .map(|route| {
                super::gate_row_checkpoint(self);
                !self.selection_deferred(prefix_family(&route.prefix))
                    || (route.peer == LOCAL_PEER
                        && self
                            .exported_local_source(peer, route, &batch.local_sources)
                            .is_some_and(|source| source.deferral_exempt))
            })
            .collect();
        let mut partial = keep.iter().any(|keep| !keep);
        if partial {
            self.withdraw_replaced_exempt_rows(peer, batch, &keep);
            batch
                .unicast
                .retain_keep(&keep, &mut || self.replacement_checkpoint(false));
            batch.shared_group_encode = None;
        }
        // The group notes withdrawals only while a member is behind. This member
        // was not, and without a record nothing else names what it still has.
        let unrecorded = self.grouped_member_of(peer).filter(|_| {
            !self.dirty_peers.contains(&peer) && !self.pending_group_admitted.contains_key(&peer)
        });
        let noted = unrecorded
            .and_then(|gid| self.group_ribs.get(&gid))
            .map(|group| &group.tombstones);
        let mut owed = Vec::new();
        let mut retain_withdrawal = |(prefix, path_id): &(Prefix, u32)| {
            super::gate_row_checkpoint(self);
            let frozen = self.frozen_unicast_withdraw(peer, prefix, *path_id);
            partial |= frozen;
            // The other members of a pass bring the same keys.
            if frozen && noted.is_some_and(|noted| !noted.contains(&(*prefix, *path_id))) {
                owed.push((*prefix, *path_id));
            }
            !frozen
        };
        if let Some(shared) = &batch.shared_withdraw {
            if let Some(first_removed) = shared.iter().position(|row| !retain_withdrawal(row)) {
                let mut retained = Vec::with_capacity(shared.len());
                retained.extend_from_slice(&shared[..first_removed]);
                retained.extend(
                    shared[first_removed + 1..]
                        .iter()
                        .copied()
                        .filter(&mut retain_withdrawal),
                );
                batch.withdraw = retained;
                batch.shared_withdraw = None;
            }
        } else {
            batch.withdraw.retain(retain_withdrawal);
        }
        if let Some(gid) = unrecorded.filter(|_| !owed.is_empty()) {
            self.note_withdrawals(gid, owed);
        }
        if batch.vpn_announce.iter().any(|route| {
            super::gate_row_checkpoint(self);
            self.selection_deferred(route.afi_safi())
        }) {
            let allowed: Vec<_> = batch
                .vpn_announce
                .iter()
                .filter(|route| {
                    self.replacement_checkpoint(false);
                    !self.selection_deferred(route.afi_safi())
                })
                .cloned()
                .collect();
            let old = std::mem::replace(&mut batch.vpn_announce, allowed.into());
            retire_arc_vec(old, &mut || self.replacement_checkpoint(false));
            partial = true;
        }
        let grouped = self.vpn_grouped_member_of(peer).is_some();
        let mut owed = Vec::new();
        batch.vpn_withdraw.retain(|key| {
            super::gate_row_checkpoint(self);
            let held = self.vpn_withdrawal_held(peer, key);
            partial |= held;
            if held && grouped {
                owed.push(key.nlri_key);
            }
            !held
        });
        if !owed.is_empty() {
            self.owe_held_vpn_withdrawals(peer, owed);
        }
        if partial {
            self.mark_selection_partial_recovery(peer);
        }
    }

    /// Keep `peer`'s record until the families held for it now are released.
    pub(super) fn retain_record_for_held_families(&mut self, peer: PeerId) {
        let families = self.selection_receiver_held_families(peer);
        if let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
        {
            for (pending, held) in record.selection_partial_pending.iter_mut().zip(families) {
                *pending |= held;
            }
        }
    }

    pub(super) fn mark_selection_partial_recovery(&mut self, peer: PeerId) {
        self.retain_record_for_held_families(peer);
        if self.dirty_peers.insert(peer) {
            self.dirty_since.insert(peer, super::DirtyEpisode::start());
        }
        self.refresh_eor_retry(peer);
        if let Some(gid) = self.grouped_member_of(peer)
            && let Some(group) = self.group_ribs.get_mut(&gid)
        {
            group.dirty_members.insert(peer);
        }
    }

    /// Outbound path IDs and attributes may be rewritten by export policy.
    /// Eligibility still comes from the original injected candidate set.
    pub(super) fn unicast_export_deferral_exempt(
        &self,
        route: &crate::route::Route,
        exemptions: &mut FastMap<Prefix, bool>,
    ) -> bool {
        route.peer == LOCAL_PEER
            && *exemptions.entry(route.prefix).or_insert_with(|| {
                self.ribs.get(&LOCAL_PEER).is_some_and(|rib| {
                    rib.iter_prefix(&route.prefix)
                        .inspect(|_| self.replacement_checkpoint(false))
                        .any(unicast_deferral_exempt)
                })
            })
    }

    /// Announce fast path: full per-prefix rescans only where the
    /// announce could actually have changed the Loc-RIB best.
    ///
    /// All changes in an announce chunk are inserts/replacements in ONE
    /// peer's Adj-RIB-In (already applied when this runs). Per prefix the
    /// challenger is the announcing peer's own best candidate (its
    /// `iter_prefix` minimum under `best_path_cmp`), compared against the
    /// RIB-RESIDENT current best — not the Loc-RIB clone — so the decision
    /// is grounded in the same objects a full rescan would compare.
    /// Enumerated cases, with anything doubtful falling back to the full
    /// (indexed) rescan:
    ///
    /// 1. No current best exists → full rescan (the announce almost
    ///    certainly installs one; also re-establishes the "a best exists
    ///    iff any eligible candidate exists" invariant cheaply — few candidates).
    /// 2. The announcing peer OWNS the current best → full rescan: the
    ///    best itself may have been replaced (payload change, possibly now
    ///    losing to another candidate). `best_path_cmp` now totally orders
    ///    distinct same-peer Add-Path candidates by their inbound path ID,
    ///    but a replacement with the same peer/path identity still compares
    ///    equal; only full enumeration + `LocRib::recompute` payload
    ///    arbitration resolves that case.
    /// 3. The current best's own Adj-RIB-In entry is missing → full rescan
    ///    (defensive; unreachable while every mutation seam recomputes its
    ///    affected set).
    /// 4. The challenger strictly LOSES to the rib-resident best → skip
    ///    entirely. Sound: every candidate of the announcing peer loses
    ///    (the challenger is their minimum), all other candidates are
    ///    untouched and still lose to the best, and no payload changed —
    ///    a full rescan would compute `did_change == false` (no Loc-RIB
    ///    write, no route event, no BMP emission).
    /// 5. The challenger strictly BEATS the rib-resident best → install it
    ///    directly, no rescan: it beats the old minimum, hence every
    ///    untouched candidate, and its own peer's other candidates by
    ///    construction. Distinct unicast candidates are totally ordered
    ///    through peer address, then inbound path ID, then the immutable
    ///    peer handle for two handles on one endpoint, so there is no
    ///    iteration-order tie — it IS the full scan's winner.
    ///    `LocRib::recompute` over the singleton keeps the change
    ///    detection identical. Only taken with the BMP Loc-RIB tap off:
    ///    BMP path-marking needs the runner-up, which requires the full
    ///    candidate enumeration anyway.
    /// 6. Challenger ties the best → only possible for the same peer/path
    ///    identity (case 2 covers that owner); two handles on one endpoint
    ///    are ordered by the immutable handle, so cross-peer is unreachable
    ///    and this stays a conservative full rescan.
    pub(super) fn recompute_best_after_announce(
        &mut self,
        peer: PeerId,
        affected: &HashSet<Prefix>,
    ) -> HashSet<Prefix> {
        use std::cmp::Ordering;

        if self.validation_walk.is_some() {
            return self.recompute_best(affected);
        }
        self.record_selection_input_changes(affected);
        let partial = self.unicast_release_partial();
        // Some(true): install the challenger directly (case 5).
        // Some(false): provably unchanged, skip (case 4).
        // None: full rescan (cases 1-3, 6).
        let mut changed = HashSet::new();
        let mut needs_full = HashSet::new();
        for prefix in affected {
            if self.selection_deferred(prefix_family(prefix)) {
                if peer == LOCAL_PEER {
                    needs_full.insert(*prefix);
                }
                continue;
            }
            // Until its release inventory is complete, the old winner can
            // still be the frozen choice among only the pre-hold candidates.
            if partial && self.unicast_release_in_progress(prefix_family(prefix).0) {
                needs_full.insert(*prefix);
                continue;
            }
            let ranking = self.loc_rib.validation_ranking();
            let verdict = 'fast: {
                let Some(best) = self.loc_rib.get(prefix) else {
                    break 'fast None; // case 1
                };
                if best.peer == peer {
                    break 'fast None; // case 2
                }
                let Some(best_in_rib) = self
                    .ribs
                    .get(&best.peer)
                    .and_then(|rib| rib.get(prefix, best.path_id))
                else {
                    break 'fast None; // case 3
                };
                let challenger = self.ribs.get(&peer).and_then(|rib| {
                    rib.iter_prefix(prefix)
                        .filter(|route| crate::srv6::unicast_eligible(route))
                        .min_by(|a, b| crate::best_path::ranked_cmp(a, b, ranking))
                });
                let Some(challenger) = challenger else {
                    break 'fast None; // no eligible challenger: rescan
                };
                match crate::best_path::ranked_cmp(challenger, best_in_rib, ranking) {
                    Ordering::Greater => Some(false),                      // case 4
                    Ordering::Less if self.bmp_tx.is_none() => Some(true), // case 5
                    _ => None, // case 5 with BMP on, or case 6
                }
            };
            match verdict {
                Some(false) => {}
                None => {
                    needs_full.insert(*prefix);
                }
                Some(true) => {
                    let previous_best = self.loc_rib.get(prefix).map(BestSource::of);
                    // Re-resolve the winner (the classification borrows
                    // ended above): the announcing peer's best candidate.
                    let Some(winner) = self.ribs.get(&peer).and_then(|rib| {
                        rib.iter_prefix(prefix)
                            .filter(|route| crate::srv6::unicast_eligible(route))
                            .min_by(|a, b| crate::best_path::ranked_cmp(a, b, ranking))
                    }) else {
                        needs_full.insert(*prefix);
                        continue;
                    };
                    // Singleton recompute: the winner is provably the full
                    // scan's minimum, and `LocRib::recompute` keeps the
                    // payload-change detection identical to the full path.
                    if self.loc_rib.recompute(*prefix, std::iter::once(winner)) {
                        changed.insert(*prefix);
                        self.publish_best_change_events(*prefix, previous_best);
                    }
                }
            }
        }
        join_sets(changed, self.recompute_best_owned(needs_full))
    }

    /// Withdraw fast path: the withdrawals (already applied to ONE peer's
    /// Adj-RIB-In) only *removed* candidates — no payloads changed. If the
    /// current best's own Adj-RIB-In entry still exists, the minimum of a
    /// shrunken set that still contains the old minimum is unchanged →
    /// skip. If the best was withdrawn (or no best exists), full rescan.
    pub(super) fn recompute_best_after_withdraw(
        &mut self,
        affected: &HashSet<Prefix>,
    ) -> HashSet<Prefix> {
        if self.validation_walk.is_some() {
            return self.recompute_best(affected);
        }
        self.record_selection_input_changes(affected);
        let partial = self.unicast_release_partial();
        let needs_full: HashSet<Prefix> = affected
            .iter()
            .filter(|prefix| {
                if partial && self.unicast_release_in_progress(prefix_family(prefix).0) {
                    return true;
                }
                let Some(best) = self.loc_rib.get(prefix) else {
                    return true; // no best: rescan (cheap; re-checks invariant)
                };
                self.ribs
                    .get(&best.peer)
                    .and_then(|rib| rib.get(prefix, best.path_id))
                    .is_none() // best itself withdrawn → full rescan
            })
            .copied()
            .collect();
        self.recompute_best_owned(needs_full)
    }

    /// Fully recompute `prefixes` and keep only those that changed. Both
    /// callers pass at most one received chunk.
    fn recompute_best_owned(&mut self, mut prefixes: HashSet<Prefix>) -> HashSet<Prefix> {
        let mut unchanged = Vec::new();
        self.recompute_best_inner::<false>(&prefixes, |prefix, did_change| {
            if !did_change {
                unchanged.push(prefix);
            }
        });
        for prefix in unchanged {
            prefixes.remove(&prefix);
        }
        prefixes
    }

    /// Capture all changed candidates before the announce/withdraw fast paths
    /// discard prefixes whose global winner survived. Bulk selection (GR,
    /// validation, refresh and teardown) enters through `recompute_best`.
    fn record_selection_input_changes(&mut self, affected: &HashSet<Prefix>) {
        self.loc_rib.record_registration_candidate_changes(affected);
        self.record_deferred_unicast(affected);
    }

    /// Recompute Loc-RIB best path for a set of affected prefixes.
    /// Returns the set of prefixes that actually changed.
    /// Also emits route events to the broadcast channel.
    pub(super) fn recompute_best(&mut self, affected: &HashSet<Prefix>) -> HashSet<Prefix> {
        #[cfg(test)]
        super::tests::source_departure::count_selection(affected.len());
        let record_candidates = self.loc_rib.begin_bulk_candidate_changes(affected.len());
        let owned = self.replacement_readiness.is_some();
        let mut changed = HashSet::with_capacity(if owned { affected.len() } else { 0 });
        #[cfg(test)]
        let reserved = changed.capacity();
        let mut visit = |prefix: Prefix, did_change: bool| {
            if did_change {
                changed.insert(prefix);
            }
        };
        if record_candidates {
            self.recompute_best_inner::<true>(affected, &mut visit);
        } else {
            self.recompute_best_inner::<false>(affected, &mut visit);
        }
        #[cfg(test)]
        crate::orr::rebuild_growth::record_selection(owned, reserved, &changed);
        changed
    }

    fn recompute_best_inner<const RECORD_CANDIDATES: bool>(
        &mut self,
        affected: &HashSet<Prefix>,
        mut visit: impl FnMut(Prefix, bool),
    ) {
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            super::replacement_readiness_checkpoint_at(&readiness, "selection_candidates", false);
        };
        // Keep the announce and withdraw paths' second recording of the
        // keys they hand to full recompute, as before candidate capture.
        self.record_deferred_unicast(affected);
        for prefix in affected {
            if RECORD_CANDIDATES {
                self.loc_rib.record_registration_candidate_change(*prefix);
            }
            if self.validation_walk.is_some() {
                self.refresh_validation_prefix(prefix);
            }
            let previous_best = self.loc_rib.get(prefix).map(BestSource::of);
            // Inner scope: `candidates` borrows the Adj-RIB-Ins and must be
            // dropped before the `&mut self` event publication below.
            let did_change = {
                // One probe pass over the announcing-peers reverse index does
                // double duty: collect the candidates AND lazily prune peers
                // whose Adj-RIB-In no longer holds this prefix (withdraw,
                // session down, GR/LLGR sweep, ... — removal seams have no
                // eager hook by design, see the `UnicastPrefixPeers` contract).
                let mut candidates: smallvec::SmallVec<[&crate::route::Route; 8]> =
                    smallvec::SmallVec::new();
                let ribs = &self.ribs;
                if self.selection_deferred(prefix_family(prefix)) {
                    checkpoint();
                    if let Some(rib) = ribs.get(&LOCAL_PEER) {
                        candidates.extend(
                            rib.iter_prefix(prefix)
                                .inspect(|_| checkpoint())
                                .filter(|route| unicast_deferral_exempt(route)),
                        );
                    }
                    // Removing RTBH intent withdraws its old choice; ordinary
                    // pre-hold choices stay frozen without exposing a fallback.
                    if candidates.is_empty()
                        && previous_best.is_some_and(|best| {
                            best.peer != LOCAL_PEER
                                || (self
                                    .loc_rib
                                    .get(prefix)
                                    .is_some_and(|route| !unicast_deferral_exempt(route))
                                    && ribs
                                        .get(&LOCAL_PEER)
                                        .and_then(|rib| rib.get(prefix, best.path_id))
                                        .is_some())
                        })
                    {
                        visit(*prefix, false);
                        continue;
                    }
                } else {
                    self.unicast_prefix_peers.prune_to_live(prefix, |peer| {
                        checkpoint();
                        let before = candidates.len();
                        #[cfg(test)]
                        super::slice_timing::record_work("unicast_candidate_peer_lookups", 1);
                        if let Some(rib) = ribs.get(&peer) {
                            candidates.extend(rib.iter_prefix(prefix).inspect(|_| checkpoint()));
                        }
                        candidates.len() > before
                    });
                }
                // Index membership represents received routes, including
                // ineligible ones; LocRib::recompute applies eligibility.
                let did_change = self.loc_rib.recompute(*prefix, candidates.iter().copied());
                if did_change && self.bmp_tx.is_some() {
                    let ranking = self.loc_rib.validation_ranking();
                    let reason = self.loc_rib.get(prefix).and_then(|best| {
                        let runner_up = candidates
                            .iter()
                            .copied()
                            .filter(|c| !(c.peer == best.peer && c.path_id == best.path_id))
                            .filter(|route| crate::srv6::unicast_eligible(route))
                            .min_by(|a, b| crate::best_path::ranked_cmp(a, b, ranking))?;
                        Some(crate::best_path::ranked_cmp_with_reason(best, runner_up, ranking).1)
                    });
                    self.emit_unicast_best_bmp(*prefix, reason);
                }
                did_change
            };
            if did_change {
                visit(*prefix, true);
                self.publish_best_change_events(*prefix, previous_best);
            } else {
                visit(*prefix, false);
            }
            self.selection_readiness_checkpoint();
        }
        self.publish_unicast_selection_counts();
    }

    /// Emit the installed winner with its install instant projected to wall
    /// time; a withdrawal carries the event time because no installed row
    /// remains.
    fn emit_unicast_best_bmp(
        &self,
        prefix: Prefix,
        reason: Option<crate::best_path::BestPathReason>,
    ) {
        let (pdu, status) = match self.loc_rib.get(&prefix) {
            Some(best) => crate::bmp_sync::unicast_best(best, reason, &self.metrics),
            None => (crate::bmp_sync::synthesize_unicast_withdraw(prefix), None),
        };
        let clocks = crate::loc_rib::read_clocks();
        let timestamp = self
            .loc_rib
            .install_time(&prefix)
            .map_or(clocks.1, |installed_at| {
                crate::loc_rib::install_wall_time(installed_at, clocks)
            });
        self.emit_bmp_loc_rib(pdu, status, timestamp);
    }

    /// Emit the route event for a Loc-RIB best change already applied
    /// (added / withdrawn / replaced), diffing `previous_best` against the
    /// freshly installed state. Shared by the full rescan and the announce
    /// fast path's direct install.
    fn publish_best_change_events(&mut self, prefix: Prefix, previous_best: Option<BestSource>) {
        let current_best = self.loc_rib.get(&prefix).map(BestSource::of);
        #[cfg(feature = "bench-internals")]
        if let Some(probe) = &self.departure_probe {
            probe.winner_installed(prefix, current_best.map(|best| best.peer));
        }
        match (previous_best, current_best) {
            (None, Some(current)) => {
                debug!(%prefix, peer = %current.peer, "best path added");
                self.publish_route_event(RouteEvent {
                    event_id: 0,
                    event_type: RouteEventType::Added,
                    prefix,
                    peer: Some(current.peer.addr()),
                    previous_peer: None,
                    target_peer: None,
                    peer_scope: current.context,
                    previous_peer_scope: crate::route::AspaContextId::DEFAULT,
                    target_peer_scope: crate::route::AspaContextId::DEFAULT,
                    timestamp_unix_ms: crate::event::unix_time_ms_now(),
                    path_id: current.path_id,
                    reason: String::new(),
                });
            }
            (Some(previous), None) => {
                debug!(%prefix, "best path removed");
                self.publish_route_event(RouteEvent {
                    event_id: 0,
                    event_type: RouteEventType::Withdrawn,
                    prefix,
                    peer: None,
                    previous_peer: Some(previous.peer.addr()),
                    target_peer: None,
                    peer_scope: crate::route::AspaContextId::DEFAULT,
                    previous_peer_scope: previous.context,
                    target_peer_scope: crate::route::AspaContextId::DEFAULT,
                    timestamp_unix_ms: crate::event::unix_time_ms_now(),
                    path_id: previous.path_id,
                    reason: String::new(),
                });
            }
            (Some(previous), Some(current)) => {
                debug!(%prefix, peer = %current.peer, "best path changed");
                self.publish_route_event(RouteEvent {
                    event_id: 0,
                    event_type: RouteEventType::BestChanged,
                    prefix,
                    peer: Some(current.peer.addr()),
                    previous_peer: Some(previous.peer.addr()),
                    target_peer: None,
                    peer_scope: current.context,
                    previous_peer_scope: previous.context,
                    target_peer_scope: crate::route::AspaContextId::DEFAULT,
                    timestamp_unix_ms: crate::event::unix_time_ms_now(),
                    path_id: current.path_id,
                    reason: String::new(),
                });
            }
            (None, None) => {}
        }
    }

    /// Distribute Loc-RIB changes to all registered outbound peers.
    ///
    /// For clean peers, only `changed_prefixes` are evaluated. Dirty peers
    /// (those that failed a previous `try_send()`) get a full export resync:
    /// all Loc-RIB and `AdjRibOut` prefixes are diffed to bring the peer's
    /// view back in sync. `AdjRibOut` is only committed after a successful
    /// channel send; on failure the peer stays dirty for retry via the
    /// resync timer.
    ///
    /// Routes are filtered by `sendable_families` (set at `PeerUp` time)
    /// so that Adj-RIB-Out only contains routes the transport can actually
    /// serialize for this peer. The transport retains `is_family_negotiated`
    /// as a safety net.
    fn distribute_ingest_changes(
        &mut self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
        targets: Option<&HashSet<PeerId>>,
    ) {
        self.distribute_changes_inner(
            best_changed,
            all_affected,
            DistributionPass::Ingest,
            false,
            HashMap::new(),
            targets,
        );
        self.flush_helper_stale_exempt_to(all_affected, targets);
    }

    /// One sealed seam of a clean transition: admit the primary FIFO head
    /// when it is a unicast-only route batch (the distribution window's own
    /// test) that fits the owed log, and finish it with whatever already
    /// queued messages its window coalesces. The window distributes to every
    /// receiver outside the pair at once and owes the pair its keys
    /// ([`OwedPairKeys`]). Returns whether a message was admitted.
    ///
    /// Every other head waits for the transition's end, and so does
    /// everything queued behind it: a session end, `PeerUp`, a route refresh,
    /// End-of-RIB, another policy or prefix-limit command. A unicast head
    /// that does not fit closes intake for the rest of the transition,
    /// counted once as `clean_transition/scan_repair_limit`; there is no
    /// per-member repair. Intake also stays closed while admission could
    /// change what a pair member is owed beyond its keys: a conditional
    /// advertisement is defined (it can mark receivers dirty), `FlowSpec`
    /// validation is enabled or a selection deferral may hold (unicast keys
    /// then gate other rules or families), a pair member already has dirty or
    /// exact-export-refusal state that a pass could settle, or a pair member
    /// has an outbound prefix limit (its capped slots fill in arrival order,
    /// which the merged owed pass does not keep). A grouped member is never
    /// forced without also being dirty past the turn that forced it: the
    /// force's setter runs its pass at once.
    pub(super) fn admit_clean_transition_seam(&mut self) -> bool {
        let Some(pending) = self.pending_clean_policy_transition.as_ref() else {
            return false;
        };
        let Some((source, destination)) = pending.sealed_pair() else {
            return false;
        };
        if pending.owed.closed() {
            return false;
        }
        let in_pair = |peer: &PeerId| {
            self.grouped_member_of(*peer)
                .is_some_and(|gid| gid == source || gid == destination)
        };
        // The overtake lane's coupling test, with its outbound-limit term
        // narrowed to the pair: outside receivers get one pass per seam
        // window, in arrival order, but the pair's owed pass merges every
        // seam's keys, so a capped member could admit a later prefix in
        // place of an earlier one.
        let guarded = self.unicast_changes_couple_other_work()
            || self
                .dirty_peers
                .iter()
                .chain(self.peer_unexportable.keys())
                .chain(self.outbound_prefix_limits.keys())
                .any(in_pair);
        self.parked.peek(&mut self.rx);
        let Some((head, shape)) = self.parked.classified_head() else {
            return false;
        };
        let rows = DistributionWindow::admits(head, Some(shape))
            .then(|| head.unmetered().route_rows().unwrap_or(0));
        let stop = match rows {
            _ if guarded => Some("guard"),
            None => Some("barrier"),
            Some(rows) if !self.clean_seam_room(rows) => Some("overflow"),
            Some(_) => None,
        };
        let pending = self
            .pending_clean_policy_transition
            .as_mut()
            .expect("checked above");
        pending.owed.stop = stop;
        if stop.is_some() {
            if stop == Some("overflow") {
                self.note_paced_fallback(
                    PacedJob::CleanTransition,
                    PacedFallbackCause::ScanRepairLimit,
                    None,
                );
            }
            return false;
        }
        pending.owed.admitted += 1;
        let Some(update) = self.try_recv_primary() else {
            return false;
        };
        self.handle_update(update);
        while self.process_next_route_chunk() {}
        true
    }

    /// Whether a pending clean transition's owed log takes `rows` more keys
    /// on top of the open window's. Always true with no transition pending.
    ///
    /// A deliberate over-count: `rows` is the head's route rows, not the
    /// distinct prefixes it adds, because a queued head may still be
    /// undecoded wire. A head that repeats keys already owed or in the
    /// window (1,023 announcements, then withdrawals of two of them) can
    /// close intake early; outside receivers then get the rest after the
    /// reply, in separate windows, and end with the same advertised set.
    fn clean_seam_room(&self, rows: usize) -> bool {
        self.pending_clean_policy_transition
            .as_ref()
            .is_none_or(|pending| {
                pending.owed.affected.len() + self.pending_distribute_affected.len() + rows
                    <= super::ROUTES_RECEIVED_CHUNK_SIZE
            })
    }

    /// Registered receivers in a clean transition's pair (`pair`), members of
    /// its source or destination group, or every other receiver (`!pair`).
    fn clean_pair_targets(
        &self,
        (source, destination): (usize, usize),
        pair: bool,
    ) -> HashSet<PeerId> {
        self.outbound_peers
            .keys()
            .filter(|peer| {
                self.grouped_member_of(**peer)
                    .is_some_and(|gid| gid == source || gid == destination)
                    == pair
            })
            .copied()
            .collect()
    }

    /// Give the pair's members one ingest pass over the keys admitted at
    /// seams: at the terminal commit poll, or in the fallback's cleanup.
    fn deliver_owed_pair_keys(&mut self, owed: &mut OwedPairKeys, pair: (usize, usize)) {
        debug!(
            admitted = owed.admitted,
            owed = owed.affected.len(),
            stop = owed.stop.unwrap_or("none"),
            "clean transition seam intake"
        );
        if owed.affected.is_empty() {
            return;
        }
        let changed = std::mem::take(&mut owed.changed);
        let affected = std::mem::take(&mut owed.affected);
        let targets = self.clean_pair_targets(pair, true);
        self.distribute_ingest_changes(&changed, &affected, Some(&targets));
    }

    /// [`Self::distribute_changes`] for the resync tick's sliced pass, which
    /// hides withheld dirty peers until it restores them, so it leaves the
    /// stale exempt flush to the tick. Returns whether the pass built a
    /// whole-table resync, whether or not its commit was then admitted.
    pub(super) fn distribute_changes_without_stale_flush(
        &mut self,
        recovery: Option<(PeerId, bool)>,
    ) -> bool {
        self.distribute_changes_inner(
            &HashSet::new(),
            &HashSet::new(),
            recovery.map_or(DistributionPass::Ordinary, |(peer, evicted)| {
                DistributionPass::EvictionRecovery { peer, evicted }
            }),
            false,
            HashMap::new(),
            None,
        )
    }

    /// Distribute a route change event. A dirty grouped member is left to
    /// the resync tick, even when the event's sets are empty.
    pub(super) fn distribute_changes(
        &mut self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
    ) {
        self.distribute_changes_inner(
            best_changed,
            all_affected,
            DistributionPass::Change,
            false,
            HashMap::new(),
            None,
        );
        self.flush_helper_stale_exempt(all_affected);
    }

    /// An explicit resync request: a pass with no route change that builds
    /// every dirty peer's whole table, grouped members included, before the
    /// caller continues.
    #[cfg(test)]
    pub(super) fn distribute_resync_request(&mut self) {
        let empty = HashSet::new();
        self.distribute_changes_inner(
            &empty,
            &empty,
            DistributionPass::Ordinary,
            false,
            HashMap::new(),
            None,
        );
        self.flush_helper_stale_exempt(&empty);
    }

    /// [`Self::distribute_changes`] restricted to `targets`: other clean
    /// peers and groups without a target member are neither evaluated nor
    /// staged. A route change event: dirty grouped members are left to the
    /// resync tick, as in [`Self::distribute_changes`]. Exact only when no
    /// other peer's export verdict can have changed.
    pub(in crate::manager) fn distribute_changes_to_targets(
        &mut self,
        changed: &HashSet<Prefix>,
        targets: &HashSet<PeerId>,
    ) {
        let cohorts = self.cohort_scans_of(targets);
        self.loc_rib
            .record_targeted_replay_changes(targets, &cohorts, changed);
        self.distribute_changes_inner(
            changed,
            changed,
            DistributionPass::Change,
            false,
            HashMap::new(),
            Some(targets),
        );
        self.flush_helper_stale_exempt(changed);
    }

    /// An empty pass can retry the affected receivers without visiting other
    /// dirty or forced peers. Those peers retain their existing obligations.
    pub(in crate::manager) fn distribute_scoped_resync(
        &mut self,
        targets: impl IntoIterator<Item = PeerId>,
        feeds: HashMap<PeerId, super::evpn_recovery::EvpnCompleteFeed>,
        advertised_generation_already_advanced: bool,
    ) {
        let targets: HashSet<_> = targets.into_iter().collect();
        debug_assert!(feeds.keys().all(|peer| targets.contains(peer)));
        let empty = HashSet::new();
        if feeds.is_empty()
            && let Some(staged) = &mut self.selection_release_staging
        {
            staged.extend(targets.iter().copied());
        } else {
            self.distribute_changes_inner(
                &empty,
                &empty,
                DistributionPass::Ordinary,
                advertised_generation_already_advanced,
                feeds,
                Some(&targets),
            );
        }
        if self.helper_stale_exempt.is_empty() {
            return;
        }
        self.retire_helper_stale_exempt();
        for peer in targets {
            self.flush_peer_helper_stale_exempt(peer);
        }
    }

    /// Rebuild only this release owner's missing EVPN coverage. Other
    /// receivers retain their own release visits and dirty resyncs.
    pub(super) fn distribute_selection_marker_feed(
        &mut self,
        peer: PeerId,
        feed: Option<super::evpn_recovery::EvpnCompleteFeed>,
    ) {
        let empty = HashSet::new();
        self.distribute_changes_inner(
            &empty,
            &empty,
            DistributionPass::SelectionMarker(peer),
            false,
            feed.into_iter().map(|feed| (peer, feed)).collect(),
            None,
        );
        self.flush_peer_helper_stale_exempt(peer);
    }

    /// Whether a clean member has rejection-inventory work in `scope`:
    /// retained history or a group denial there, or an export policy that
    /// per-peer staging can deny under. Clean members without it stay
    /// unowned, so an ordinary pass creates no readiness owner.
    fn clean_member_rejection_work(
        &self,
        peer: PeerId,
        member_of: Option<usize>,
        scope: &HashSet<Prefix>,
    ) -> bool {
        let history = self
            .policy_filtered_routes
            .get(&peer)
            .is_some_and(|history| {
                if scope.len() <= history.len() {
                    scope.iter().any(|prefix| history.contains_key(prefix))
                } else {
                    history.keys().any(|prefix| scope.contains(prefix))
                }
            });
        history
            || match member_of {
                Some(gid) => self
                    .group_ribs
                    .get(&gid)
                    .is_some_and(|group| group.has_policy_filtered_in(scope)),
                // Any ungrouped export policy counts: knowing whether it
                // denies in scope would take the staging evaluation itself.
                None => self.export_policy_for(peer).is_some(),
            }
    }

    fn clone_distribution_metrics(
        metrics: &BgpMetrics,
        #[cfg(any(test, feature = "bench-internals"))] stats: &mut super::AdjRibOutCommitStats,
    ) -> BgpMetrics {
        #[cfg(test)]
        {
            stats.metrics_handle_clones = stats.metrics_handle_clones.saturating_add(1);
        }
        #[cfg(all(not(test), feature = "bench-internals"))]
        let _ = stats;
        metrics.clone()
    }

    fn distribute_changes_inner(
        &mut self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
        pass_kind: DistributionPass,
        advertised_generation_already_advanced: bool,
        evpn_feeds: HashMap<PeerId, super::evpn_recovery::EvpnCompleteFeed>,
        targets: Option<&HashSet<PeerId>>,
    ) -> bool {
        if self.selection_release_staging.is_some()
            && best_changed.is_empty()
            && all_affected.is_empty()
            && evpn_feeds.is_empty()
        {
            return false;
        }
        let pass = |manager: &mut Self, owned: bool| {
            manager.distribute_changes_with_readiness::<false, false>(
                best_changed,
                all_affected,
                pass_kind,
                advertised_generation_already_advanced,
                evpn_feeds,
                targets,
                owned,
                None,
                None,
            )
        };
        // A replay pass, or one whose shared staging refreshes a group's
        // rejection inventory, owns its shared preparation and retirement;
        // keep executor opportunities across the whole pass. Clean
        // incremental fanout keeps its synchronous fast path.
        let built = if self.dirty_peers.is_empty()
            && self.force_outbound_peers.is_empty()
            && !self.shared_rejection_work(
                best_changed,
                all_affected,
                targets.map(|targets| (targets, pass_kind == DistributionPass::Ingest)),
            ) {
            pass(self, false)
        } else {
            super::with_executor_handoff(|| pass(self, true))
        };
        // No member body is open any more.
        self.settle_eor_after_pass();
        built
    }

    /// Whether shared staging refreshes a per-client-best group's denial
    /// inventory: such a group walks every candidate of each staged prefix
    /// through its export chain and records each denied identity.
    fn shared_rejection_work(
        &self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
        targets: Option<(&HashSet<PeerId>, bool)>,
    ) -> bool {
        (!best_changed.is_empty() || !all_affected.is_empty())
            && self.group_ribs.iter().any(|(gid, group)| {
                group.per_client_best
                    && self.pass_stages_group(*gid, group, targets)
                    && (group.export_chain.is_some()
                        || group.has_policy_filtered_in(best_changed)
                        || group.has_policy_filtered_in(all_affected))
            })
    }

    /// Run one owed-key drain step, absorption or close flush
    /// ([`super::outbound_owing::OwingDrain`]) through the member body: the
    /// pass preamble, shared group staging and speculative capture are
    /// skipped, and only the drain's peer is visited.
    pub(in crate::manager) fn distribute_owing_with_readiness(
        &mut self,
        empty: &HashSet<Prefix>,
        targets: &HashSet<PeerId>,
        drain: &mut super::outbound_owing::OwingDrain,
    ) {
        let _ = self.distribute_changes_with_readiness::<true, false>(
            empty,
            empty,
            DistributionPass::Ordinary,
            false,
            HashMap::new(),
            Some(targets),
            true,
            Some(drain),
            None,
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "distribution loop coordinates dirty peers, forced resync, and all families"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "the owned flag records the executor handoff decided by the caller"
    )]
    fn distribute_changes_with_readiness<const DRAINING: bool, const RELEASING: bool>(
        &mut self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
        pass_kind: DistributionPass,
        advertised_generation_already_advanced: bool,
        mut evpn_feeds: HashMap<PeerId, super::evpn_recovery::EvpnCompleteFeed>,
        targets: Option<&HashSet<PeerId>>,
        owned: bool,
        drain: Option<&mut super::outbound_owing::OwingDrain>,
        mut release: Option<ReleaseMembers<'_>>,
    ) -> bool {
        #[cfg(feature = "bench-internals")]
        let capture_callback = if !RELEASING
            && !DRAINING
            && matches!(
                pass_kind,
                DistributionPass::Ordinary | DistributionPass::Ingest | DistributionPass::Change
            ) {
            let proof_bytes = self.pending_group_admitted.bytes();
            self.group_capture_observer
                .as_mut()
                .and_then(|observer| observer.begin(best_changed, all_affected, proof_bytes))
        } else {
            None
        };
        // Ordinary passes and the two continuations each select their mode at the caller.
        debug_assert_eq!(RELEASING, release.is_some());
        debug_assert_eq!(DRAINING, drain.is_some());
        let release_departure = release.as_ref().is_some_and(|page| page.departure);
        debug_assert!(!release_departure || self.source_departure.is_some());
        let mut denial_receipt = release.as_mut().and_then(|page| page.denial_receipt.take());
        let stage_rs_verdicts = release.as_mut().and_then(|page| page.rs_verdicts.take());
        let mut served = release.as_mut().and_then(|page| page.served.take());
        let unit_started = super::source_departure::quiet_clock();
        let mut drain = if DRAINING { drain } else { None };
        // Clean incremental fanout owns no readiness episode: its work is
        // bounded by the pass. Owned shared preparation and cleanup take one
        // each, so their ages never bleed into a member's.
        let prep_installed = owned && self.begin_replacement_readiness();
        self.replacement_checkpoint(false);
        // Feeds built with no proof of actual OLD: each is settled after the
        // member loop, whatever became of its commit.
        let clean_evpn_regroups: Vec<_> = evpn_feeds
            .iter()
            .filter_map(|(&peer, feed)| Some((peer, feed.seal.clean_regroup()?.clone())))
            .collect();

        // An owed-key drain carries no route change: none of a pass's
        // preamble side effects apply to it.
        let draining = DRAINING;
        // Set by the caller, not read from the sets: a change event may
        // carry no unicast prefix, and a resync request carries none.
        let change_event = matches!(
            pass_kind,
            DistributionPass::Ingest | DistributionPass::Change
        );
        if !draining && !RELEASING {
            self.record_deferred_unicast(best_changed);
            self.record_deferred_unicast(all_affected);
            // Candidate storage has already changed even when selection is
            // held. Revoke in-flight dependency revisions before filtering
            // held families.
            self.invalidate_flowspec_dependencies(all_affected);
            // ADR-0137: re-observe conditions before deferral filtering; a
            // held family keeps observing while its settle timers stay
            // unarmed. An applied transition (settle_time 0) marks its
            // attached peers dirty for the bounded resync.
            let _ = self.observe_conditional_advertisement_prefixes(
                best_changed.iter().chain(all_affected.iter()),
            );
        }
        let owned_best = (!RELEASING).then(|| {
            best_changed
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .copied()
                .collect::<HashSet<_>>()
        });
        let best_changed = owned_best.as_ref().unwrap_or(best_changed);
        let owned_affected = (!RELEASING).then(|| {
            all_affected
                .iter()
                .inspect(|_| self.replacement_checkpoint(false))
                .filter(|prefix| {
                    !self.selection_deferred(prefix_family(prefix))
                        || best_changed.contains(*prefix)
                        || self
                            .ribs
                            .get(&LOCAL_PEER)
                            .is_some_and(|rib| rib.iter_prefix(prefix).any(unicast_deferral_exempt))
                })
                .copied()
                .collect::<HashSet<_>>()
        });
        let all_affected = owned_affected.as_ref().unwrap_or(all_affected);
        // Receivers that owe a unicast family whole stage and mark nothing
        // below: the pass logs its keys for their cursors once, here.
        // An EVPN marker visit rebuilds one receiver from existing state.
        // It has no changed prefixes and must not trim every other peer's cursor.
        if !draining && !RELEASING && !matches!(pass_kind, DistributionPass::SelectionMarker(_)) {
            self.log_owed_rows(best_changed, all_affected);
        }
        // FIB install-candidate wake. Route events fire only when the
        // Loc-RIB best `(peer, path_id)` or its payload changes; an
        // equal-cost member added, withdrawn, or re-advertised with a new
        // next hop keeps the best and would otherwise reach the kernel on
        // the reconciler's periodic backstop. Send the changed and
        // affected prefixes so the reconciler can update just those rows;
        // a batch over the channel bound sends one `None` full recovery.
        if !RELEASING && (!best_changed.is_empty() || !all_affected.is_empty()) {
            self.notify_fib_candidate_sets(best_changed, all_affected);
        }
        if best_changed.is_empty()
            && all_affected.is_empty()
            && self.dirty_peers.is_empty()
            && self.force_outbound_peers.is_empty()
            && evpn_feeds.is_empty()
            && !draining
        {
            self.finish_readiness_owner(prep_installed);
            return false;
        }

        // Group-table commits and member-local exact-export overlay changes
        // happen below. Invalidate every advertised continuation up front;
        // conservative invalidation is safe even if a later send fails.
        // `FlowSpec` rows commit through the per-peer commit, which
        // advances `FlowSpec`'s own version.
        if !advertised_generation_already_advanced {
            self.advance_advertised_pages_except_flowspec();
        }

        let peers: Vec<PeerId> = match (release.as_ref(), drain.as_deref(), pass_kind, targets) {
            (Some(page), _, _, _) => page.peers.to_vec(),
            (_, Some(drain), _, _) => vec![drain.peer],
            (_, _, DistributionPass::SelectionMarker(peer), _) => vec![peer],
            (_, _, DistributionPass::Ordinary, Some(targets)) => targets
                .iter()
                .filter(|peer| self.outbound_peers.contains_key(*peer))
                .copied()
                .collect(),
            _ => self
                .outbound_peers
                .keys()
                .filter(|peer| {
                    targets.is_none_or(|targets| targets.contains(*peer))
                        || self.dirty_peers.contains(*peer)
                        || self.force_outbound_peers.contains(*peer)
                })
                .copied()
                .collect(),
        };
        // Pass-scoped export memo: shares post-modification attribute
        // sets and AS_PATH match strings across the whole peer fanout —
        // this outlives the per-peer iteration deliberately, since the
        // win is identical modified attrs across peers sharing a chain.
        let mut export_memo = ExportMemo::default();
        export_memo.attach(&mut self.export_intern);
        // Update-group shared staging: ONE export-tail pass per (group,
        // changed prefix), committed to the group tables. The per-peer
        // loop below emits the deltas per member via the source-flip
        // matrix; disqualified peers take the per-peer staging path
        // exactly as before. Plain groups stage `best_changed`;
        // per-client-best groups stage the widened all-affected union
        // (their winner walk reads the candidate list, not the Loc-RIB
        // best).
        #[cfg(feature = "bench-internals")]
        let capture_phase = capture_callback.map(super::bench_support::GroupCapturePhase::new);
        // A pass with no changed prefix stages nothing, so no group table
        // moves under a full member. Unless it is forced or fed, that member
        // reaches the empty-pass exit with no send that could miss.
        let stages_change = !best_changed.is_empty() || !all_affected.is_empty();
        let capturing: Vec<PeerId> = peers
            .iter()
            .copied()
            .filter(|&peer| {
                !RELEASING
                    && !draining
                    && !self.is_initial_member_replay(peer)
                    && self.grouped_member_of(peer).is_some()
                    && ((self.outbound_channel_full(peer)
                        && (stages_change || evpn_feeds.contains_key(&peer)))
                        || self.force_outbound_peers.contains(&peer))
            })
            .collect();
        let speculative_group_admitted = self.capture_group_admitted_keys_batch(&capturing);
        #[cfg(feature = "bench-internals")]
        let capture_pass_done = capture_phase.map(super::bench_support::GroupCapturePhase::finish);
        let (mut staged_here, widened) = if draining || RELEASING {
            (HashMap::new(), None)
        } else {
            // An ingest pass targeted at or around a clean transition's
            // pair also keeps memberless tables current.
            self.stage_update_groups(
                best_changed,
                all_affected,
                &mut export_memo,
                targets.map(|targets| (targets, pass_kind == DistributionPass::Ingest)),
            )
        };
        let group_stage = release.as_ref().map_or(&staged_here, |page| page.stage);
        let mut shared_unicast_probe_cache = SharedUnicastProbeCache::default();
        // LAN-474 emit-time filter: whether a group's pass carries any
        // control-tagged announce delta, memoized per (group, rs_asn) —
        // one delta scan per group per pass, not per member. Untagged
        // passes (the overwhelming majority) keep every
        // `rs_control_communities` member on the shared Arc emission.
        let mut local_rs_verdicts = HashMap::new();
        let rs_tagged_pass = stage_rs_verdicts.unwrap_or(&mut local_rs_verdicts);
        // Benchmark evidence only: clean grouped members of this pass that
        // took the shared payload versus the per-member delta walk.
        #[cfg(feature = "bench-internals")]
        let mut bench_grouped_paths = (0usize, 0usize);
        let metrics = Self::clone_distribution_metrics(
            &self.metrics,
            #[cfg(any(test, feature = "bench-internals"))]
            &mut self.adj_rib_out_commit_stats,
        );
        // Staging can mark members dirty. Check here, before any peer work;
        // sends below only dirty their own current member, never a later one.
        // Clean incremental fanout retains its existing synchronous fast path.
        let replay_handoff = !self.dirty_peers.is_empty() || !self.force_outbound_peers.is_empty();
        // A clean member with rejection-inventory work owns a readiness
        // episode below; the pass scope bounds each member's scope, so this
        // finds every such member before the fanout starts.
        let mut fanout_handoff = replay_handoff
            || peers.iter().any(|&peer| {
                let member_of = self.grouped_member_of(peer);
                self.clean_member_rejection_work(peer, member_of, best_changed)
                    || self.clean_member_rejection_work(peer, member_of, all_affected)
            });
        // A departure page is bounded and defers every dirty or forced resync.
        // It keeps its worker and shortens the quiet run instead.
        if release_departure && std::mem::take(&mut fanout_handoff) {
            self.limit_quiet_run();
        }
        // Shared preparation cannot donate its age to later independent
        // member transactions. A genuine outer owner remains unchanged.
        self.finish_readiness_owner(prep_installed);
        // Whether a member's whole-table resync was built: past every
        // preflight refusal, whatever its commit then meets.
        let mut resync_built = false;
        // Groups whose members this pass deferred, each with the member
        // whose deferral copied the pass's withdrawals into its tombstones.
        let mut deferred_groups = HashMap::new();
        let distribute_peers = || {
            // The unicast AFIs this pass carries, read once for the first
            // peer that owes one of them whole.
            let mut carried_afis = release
                .as_ref()
                .map(|page| [page.afi == Afi::Ipv4, page.afi == Afi::Ipv6]);
            for (index, peer) in peers.into_iter().enumerate() {
                if index > 0
                    && let Some(served) = served.as_deref_mut()
                    && super::source_departure::delivery_unit_spent(unit_started)
                {
                    *served = index;
                    break;
                }
                let paced_member_started = self
                    .paced_member_costs
                    .as_ref()
                    .is_some_and(|costs| costs.contains_key(&peer))
                    .then(std::time::Instant::now);
                // Replay members and members with rejection-inventory work own
                // independent readiness episodes; an existing outer owner's
                // identity and age are retained.
                let mut installed = false;
                let mut eviction_started = None;
                let mut commit_refused = false;
                let mut skipped_rebuilds = super::outbound_owing::HeldRebuilds::default();
                'member: {
                    self.replacement_checkpoint(false);
                    // Cold ingest is the path that requires in-pass readiness:
                    // service the dedicated, read-only lane at each peer boundary
                    // without admitting general queries or mutations. Keep the
                    // transition age in direct-drive use so a genuinely stalled
                    // transition still fails closed.
                    if pass_kind == DistributionPass::Ingest {
                        let transition_elapsed = self
                            .pending_clean_policy_transition
                            .as_ref()
                            .map(PendingCleanPolicyTransition::elapsed);
                        self.drain_readiness_queries(transition_elapsed);
                    }
                    // A session closes its receiver before its queued PeerDown is
                    // handled. Other peers' withdrawals must not prepare more work
                    // for that dead receiver; lifecycle cleanup still owns its state.
                    if self.outbound_channel_gone(peer) {
                        self.drop_gone_dirty_peer(peer);
                        break 'member;
                    }
                    let member_of = self.grouped_member_of(peer);
                    // The shutdown flush does not wait for a unicast replay or
                    // release that will not end, except for unicast rows.
                    let closing_rows = drain.as_deref().is_some_and(|drain| {
                        drain.close && drain.family.has_cursor() && !drain.family.is_unicast()
                    });
                    // No page carries rules: what a full writer left owed of
                    // them goes out between two pages.
                    let owed_rules = drain
                        .as_deref()
                        .is_some_and(|drain| drain.family.is_flowspec());
                    // The close stopped this resync, so no page of it sends a later
                    // change. A clean member takes each one as any other member does.
                    let stopped = self.resync_stopped(peer)
                        && !self.dirty_peers.contains(&peer)
                        && !self.force_outbound_peers.contains(&peer);
                    let direct = change_event && !RELEASING && self.replay_takes_change(peer);
                    if self.is_initial_member_replay(peer)
                        && !closing_rows
                        && !owed_rules
                        && !stopped
                        && !direct
                    {
                        // A source departure stages ordinary group deltas, and its
                        // Loc-RIB writes are already in the member's scan. Other
                        // release passes also admit rows missed during a hold.
                        if (RELEASING && !release_departure)
                            || self.force_outbound_peers.contains(&peer)
                            || self.dirty_peers.contains(&peer)
                        {
                            use super::initial_member_replay::PacedFallbackCause;
                            let cause = if RELEASING {
                                PacedFallbackCause::ReleaseFanout
                            } else if self.force_outbound_peers.contains(&peer) {
                                PacedFallbackCause::ForcedResync
                            } else {
                                self.group_recovery_fallback(peer)
                                    .map_or(PacedFallbackCause::AlreadyDirty, Into::into)
                            };
                            // A reconcile rescans the member's whole table.
                            if self.recover_initial_member_replay(peer, cause) {
                                // A release sends the member the rows that it lacks. Name
                                // the ones that it has and that this page changes.
                                if RELEASING
                                    && let Some(stage) =
                                        member_of.and_then(|gid| group_stage.get(&gid))
                                    && let Err(cause) =
                                        self.record_initial_replay_changes(peer, stage)
                                {
                                    self.recover_initial_member_replay(peer, cause);
                                }
                                break 'member;
                            }
                        } else {
                            // The replay scan delivers current winners and repairs against
                            // actual admission. The live pass owns its policy evaluations.
                            if let Some(gid) = member_of
                                && let Some(stage) = group_stage.get(&gid)
                            {
                                self.apply_group_policy_counters(peer, &stage.evals);
                                self.retire_unoffered_refusals(peer, gid, Some(best_changed));
                                if let Err(cause) = self.record_initial_replay_changes(peer, stage)
                                {
                                    self.recover_initial_member_replay(peer, cause);
                                }
                            }
                            break 'member;
                        }
                    }
                    let evpn_group_owned = self.evpn_grouped_member_of(peer).is_some();
                    // For dirty peers, compute full prefix set from Loc-RIB + AdjRibOut
                    if self.evpn_recovery_reset_pending(peer) {
                        self.retry_evpn_recovery_reset(peer);
                        break 'member;
                    }
                    if self.selection_release_resync_pending(peer) && !closing_rows {
                        if self.unicast_pass_reaches(peer, best_changed, all_affected) {
                            // Keep withdrawals missed while shared staging
                            // advanced the desired table until the final resync.
                            self.unpark_resync_of_deleted_blackhole(peer, all_affected);
                            self.defer_unsent_outbound_pass(
                                peer,
                                member_of,
                                group_stage,
                                &mut deferred_groups,
                            );
                        }
                        break 'member;
                    }
                    if self.selection_partial_caught_up(peer)
                        && self.selection_local_source_changed(peer, all_affected)
                    {
                        self.set_selection_partial_caught_up(peer, false);
                        if member_of.is_some()
                            && self.force_outbound_peers.contains(&peer)
                            && !self.dirty_peers.contains(&peer)
                            && !self.pending_group_admitted.contains_key(&peer)
                        {
                            // Its record was refused, so a force-only resync
                            // cannot name what this pass withdraws. The dirty
                            // resync reads the tombstones.
                            self.defer_unsent_outbound_pass(
                                peer,
                                member_of,
                                group_stage,
                                &mut deferred_groups,
                            );
                            break 'member;
                        }
                    }
                    // A drain never runs a peer's resync, even when the
                    // close flush checks a dirty receiver's sent rows.
                    // A parked member or a dirty ungrouped ORR peer waiting
                    // for its resync tick still has exact Adj-RIB-Out
                    // admission. For a dirty ORR peer in an ordinary change
                    // pass, send the delta only when no whole-table operation
                    // is live and at least two channel slots are free (so one
                    // slot always remains for the resync tick); otherwise
                    // defer to the tick below, never building a whole table
                    // inside a route-change turn.
                    let parked_delta = change_event
                        && !RELEASING
                        && ((member_of.is_some() && self.held_policy_retry_parked(peer))
                            || (member_of.is_none()
                                && self.peer_orr_vantage.contains_key(&peer)
                                && self.dirty_peers.contains(&peer)
                                && !self.selection_partial_caught_up(peer)
                                && !self.owed_row_evicted.contains(&peer)
                                && !self.held_rebuild_due(peer)
                                && !self.outbound_operation_live(peer)
                                && self
                                    .outbound_peers
                                    .get(&peer)
                                    .is_some_and(|tx| tx.capacity() >= 2)));
                    let is_dirty = !draining
                        && !parked_delta
                        && self.dirty_peers.contains(&peer)
                        && !self.selection_partial_caught_up(peer);
                    if change_event && is_dirty && member_of.is_none() {
                        self.unpark_resync_of_deleted_blackhole(peer, all_affected);
                    }
                    // `is_force` peers are dirty-equivalent for prefix enumeration AND
                    // bypass the AdjRibOut equality suppression in the per-prefix
                    // helpers — see `RibUpdate::RefreshPeerOutbound` rationale on
                    // `force_outbound_peers`.
                    let is_force = !draining
                        && !parked_delta
                        && self.force_outbound_peers.contains(&peer)
                        && !self.selection_partial_caught_up(peer);
                    let evpn_coverage_required =
                        evpn_group_owned || self.has_private_evpn_handoff(peer);
                    // A grouped force-only resync re-announces the current group
                    // table and ignores pass tombstones/deltas. Its setters
                    // normally run an empty distribution pass at once, but under
                    // a selection hold the force stays until the release, and a
                    // changed local route ends the peer's caught-up state. That
                    // pass then owes withdrawals, which only the admitted keys
                    // captured before its staging name. A peer whose capture was
                    // refused is dirty, and dirty assembly reads the tombstones.
                    debug_assert!(
                        member_of.is_none()
                            || !is_force
                            || is_dirty
                            || (best_changed.is_empty() && all_affected.is_empty())
                            || self.pending_group_admitted.contains_key(&peer),
                        "a grouped force-only resync in a change pass needs its admitted keys"
                    );
                    // Dirty and forced resyncs build the peer's whole table: one
                    // whole-table operation, admitted before anything is built,
                    // with a slot for the End-of-RIB flush behind it. It waits
                    // while the channel lacks room or the peer's previous
                    // operation (resync, refresh, dump or complete feed) is
                    // still queued or being sent, so a stalled peer never
                    // stacks table copies. Keep missed-pass residue and the
                    // force flag for the retry; no drop is counted because
                    // nothing was built.
                    let mut resync_operation = None;
                    // A whole-family drain is a family-scoped resync: its own
                    // whole-table operation, unless it joins one (an
                    // absorption brings a reserved slot).
                    let drain_whole_operation = drain
                        .as_deref()
                        .is_some_and(|drain| drain.whole && drain.slot.is_none());
                    // A receiver the owed-row cap evicted is built by the
                    // resync tick alone, one receiver per unit: any other
                    // pass leaves it dirty, as when its channel has no room.
                    // Route changes also leave dirty grouped, ORR and
                    // reload-released receivers to the tick: one event must
                    // not pay for a whole cohort's tables. Explicit resync
                    // requests can still heal an individual receiver.
                    if (is_dirty && self.owed_row_evicted.contains(&peer))
                        || ((is_dirty || is_force) && self.held_rebuild_due(peer))
                        || (is_dirty
                            && change_event
                            && (member_of.is_some()
                                || self.peer_orr_vantage.contains_key(&peer)
                                || self
                                    .dirty_since
                                    .get(&peer)
                                    .is_some_and(|episode| episode.reload_released)))
                        || ((is_dirty || is_force) && self.source_departure.is_some())
                    {
                        self.defer_unsent_outbound_pass(
                            peer,
                            member_of,
                            group_stage,
                            &mut deferred_groups,
                        );
                        break 'member;
                    }
                    if is_dirty || is_force || drain_whole_operation {
                        let flush = usize::from((is_dirty || is_force) && self.eor.owes_peer(peer));
                        match self.begin_outbound_operation(peer, 1 + flush) {
                            Ok(operation) => resync_operation = Some(operation),
                            Err(failure) => {
                                #[cfg(test)]
                                if failure == OutboundCommitFailure::WriterUnavailable
                                    && self.outbound_channel_full(peer)
                                {
                                    crate::manager::grouped_move_work::count(
                                        "full writer preflight refusals",
                                        1,
                                    );
                                }
                                if let Some(drain) = drain.as_deref_mut() {
                                    drain.outcome = Some(Err(failure));
                                    break 'member;
                                }
                                debug!(%peer, reason = failure.as_str(), "outbound resync deferred: channel full or a whole-table update still live");
                                self.defer_unsent_outbound_pass(
                                    peer,
                                    member_of,
                                    group_stage,
                                    &mut deferred_groups,
                                );
                                break 'member;
                            }
                        }
                    }
                    if !draining
                        && !is_dirty
                        && !is_force
                        && self.selection_partial_caught_up(peer)
                        && best_changed.is_empty()
                        && all_affected.is_empty()
                        && !evpn_feeds.contains_key(&peer)
                    {
                        self.settle_eor(peer, EorTrigger::Release);
                        break 'member;
                    }
                    // Preflight: a private peer whose queued envelopes hold its
                    // whole credit would be refused after staging; stage nothing
                    // and leave it to the resync, as a refused send would. A live
                    // whole-table operation already covers the peer's table, so
                    // then the ladder decides by the rows the pass holds.
                    // An ungrouped peer's unicast takes the owed-key gate
                    // instead (`outbound_owing`), below.
                    let owing_unicast = !draining
                        && resync_operation.is_none()
                        && member_of.is_none()
                        && self.owing_peer_in_scope(peer);
                    if resync_operation.is_none()
                        && !draining
                        && !owing_unicast
                        && member_of.is_none()
                        && !evpn_feeds.contains_key(&peer)
                        && self.outbound_credit_exhausted(peer)
                        && !self.outbound_operation_live(peer)
                        && self.unicast_pass_reaches(peer, best_changed, all_affected)
                    {
                        let new_handoff = RELEASING
                            && !self.dirty_peers.contains(&peer)
                            && !self.force_outbound_peers.contains(&peer);
                        self.refuse_outbound_for_credit(peer);
                        self.defer_unsent_outbound_pass(
                            peer,
                            member_of,
                            group_stage,
                            &mut deferred_groups,
                        );
                        if new_handoff && self.dirty_peers.contains(&peer) {
                            self.note_paced_fallback(
                                if release_departure {
                                    PacedJob::SourceDeparture
                                } else {
                                    PacedJob::ReleaseFanout
                                },
                                PacedFallbackCause::OutboundCredit,
                                peer,
                            );
                        }
                        break 'member;
                    }
                    if resync_operation.is_none() && member_of.is_none() && !owing_unicast {
                        self.note_outbound_staging(peer);
                    }
                    let resync = is_dirty || is_force;
                    if is_dirty
                        && pass_kind
                            == (DistributionPass::EvictionRecovery {
                                peer,
                                evicted: true,
                            })
                    {
                        self.start_private_resync(peer, true);
                    }
                    let first_table_paged =
                        resync && member_of.is_none() && self.restart_first_table(peer, is_force);
                    // This resync covers a forced one that pages had not
                    // finished, unless it leaves the rows to them.
                    let is_force =
                        is_force || (is_dirty && !first_table_paged && self.owes_resend(peer));
                    if resync && !first_table_paged {
                        self.begin_limit_recheck(peer);
                    }
                    // A drain can send unicast rows again without a resync.
                    let resend = is_force || drain.as_deref().is_some_and(|drain| drain.resend);
                    if is_dirty
                        && matches!(pass_kind, DistributionPass::EvictionRecovery {peer: recovering, ..} if recovering == peer)
                    {
                        eviction_started = Some(std::time::Instant::now());
                    }
                    // The family a drain enumerates whole, as a resync would.
                    let drain_whole = drain
                        .as_deref()
                        .filter(|drain| drain.whole)
                        .map(|drain| drain.family);
                    installed =
                        (resync || drain_whole.is_some()) && self.begin_replacement_readiness();
                    let private_evpn_recovery = (resync && !evpn_group_owned)
                        .then(|| self.evpn_recovery_handle(peer))
                        .flatten();
                    let mut complete_evpn_feed = evpn_feeds.remove(&peer);
                    if complete_evpn_feed.is_none()
                        && resync
                        && let Some(gid) = self.evpn_grouped_member_of(peer)
                        && (is_force || !self.evpn_feed_is_current(peer))
                        && !self.selection_deferred((Afi::L2Vpn, Safi::Evpn))
                    {
                        // A real missed admission already retained its actual key
                        // proof. Never reconstruct OLD from the advanced group table.
                        complete_evpn_feed =
                            self.prepare_complete_evpn_feed(peer, gid, None, false);
                    }
                    resync_built |= resync;
                    #[cfg(test)]
                    if resync {
                        if let Some((first, last, builds)) =
                            &mut self.adj_rib_out_commit_stats.watched_resync_builds
                            && (*first..=*last).contains(&peer)
                        {
                            *builds += 1;
                        }
                        self.adj_rib_out_commit_stats.resync_builds = self
                            .adj_rib_out_commit_stats
                            .resync_builds
                            .saturating_add(1);
                    }
                    #[cfg(feature = "bench-internals")]
                    let bench_per_client_best_resync =
                        resync && self.peer_per_client_best.contains(&peer);
                    #[cfg(feature = "bench-internals")]
                    let bench_enumeration_started =
                        bench_per_client_best_resync.then(std::time::Instant::now);
                    let resync_group = member_of
                        .filter(|_| resync)
                        .and_then(|gid| self.group_ribs.get(&gid));
                    let group_resync_rows = resync_group.map(|group| group.table.len());
                    let group_resync_assembles = group_resync_rows.is_some();
                    // Unicast has no whole-family drain: a receiver that
                    // owes it whole reads a row cursor, as keyed steps.
                    let mut effective_prefixes: Cow<'_, HashSet<Prefix>> = if first_table_paged {
                        Cow::Owned(HashSet::new())
                    } else if resync {
                        let checkpoint = || self.replacement_checkpoint(false);
                        // A grouped resync does not stage per prefix. Project the
                        // two large tables onto the diagnostic keys instead of
                        // copying both tables, then add the same residue below.
                        let mut capacity = resync_group.map_or(self.loc_rib.len(), |group| {
                            group.diagnostic_prefix_bound() + group.tombstones.len()
                        });
                        if member_of.is_some() {
                            capacity += self
                                .pending_regroup_baseline
                                .get(&peer)
                                .map_or(0, |base| base.unicast.len());
                        } else {
                            if self.peer_has_any_add_path_send(peer)
                                || self.peer_per_client_best.contains(&peer)
                            {
                                capacity += self
                                    .ribs
                                    .values()
                                    .inspect(|_| checkpoint())
                                    .map(AdjRibIn::len)
                                    .sum::<usize>();
                            }
                            capacity += self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::len);
                        }
                        capacity += self
                            .pending_extra_withdraws
                            .get(&peer)
                            .map_or(0, |extra| extra.unicast.len());
                        capacity += self
                            .peer_otc_blocked
                            .get(&peer)
                            .map_or(0, std::collections::BTreeMap::len);
                        capacity += self
                            .policy_filtered_routes
                            .get(&peer)
                            .map_or(0, std::collections::BTreeMap::len);
                        self.replacement_checkpoint(true);
                        let mut all = HashSet::with_capacity(capacity);
                        self.replacement_checkpoint(true);
                        #[cfg(test)]
                        let row_observer = self.replacement_readiness_test_hook.as_ref();
                        if let Some(group) = resync_group {
                            all.extend(group.diagnostic_prefixes().filter(|prefix| {
                                checkpoint();
                                self.loc_rib.get(prefix).is_some()
                                    || !group.table.lookup_prefix(prefix).path_ids.is_empty()
                            }));
                        } else {
                            all.extend(
                                self.loc_rib
                                    .iter()
                                    .inspect(|_| {
                                        checkpoint();
                                        #[cfg(test)]
                                        crate::manager::tests::grouped_move_work::count(
                                            "resync winner rows",
                                            1,
                                        );
                                        #[cfg(test)]
                                        if let Some(observer) = row_observer {
                                            observer("resync_loc_rib_key");
                                        }
                                    })
                                    .map(|r| r.prefix),
                            );
                        }
                        if member_of.is_some() {
                            if let Some(group) = resync_group {
                                all.extend(
                                    group
                                        .tombstones
                                        .iter()
                                        .inspect(|_| checkpoint())
                                        .map(|(p, _)| *p),
                                );
                            }
                            if let Some(base) = self.pending_regroup_baseline.get(&peer) {
                                all.extend(
                                    base.unicast
                                        .keys()
                                        .inspect(|_| checkpoint())
                                        .map(|(p, _)| *p),
                                );
                            }
                        } else {
                            // For multi-path (and per-client-best — same
                            // Adj-RIB-In candidate source) dirty resync, also
                            // include all Adj-RIB-In prefixes
                            if self.peer_has_any_add_path_send(peer)
                                || self.peer_per_client_best.contains(&peer)
                            {
                                for rib in self.ribs.values() {
                                    checkpoint();
                                    all.extend(
                                        rib.iter_slots()
                                            .inspect(|_| checkpoint())
                                            .flatten()
                                            .map(|r| r.prefix),
                                    );
                                }
                            }
                            if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                                all.extend(
                                    rib_out.iter().inspect(|_| checkpoint()).map(|r| r.prefix),
                                );
                            }
                        }
                        // Extra (over-)withdraw residue keys can be in NONE of
                        // the sources above (withdrawn while the peer was
                        // dirty, then carried across a regroup): without them
                        // a resync can enumerate empty — or skip the keys
                        // entirely — and the owed withdraws are never emitted.
                        if let Some(extras) = self.pending_extra_withdraws.get(&peer) {
                            all.extend(
                                extras
                                    .unicast
                                    .iter()
                                    .inspect(|_| checkpoint())
                                    .map(|(prefix, _)| *prefix),
                            );
                        }
                        // A grouped resync adds its admitted prefixes after
                        // assembly instead: retained keys are staged in the group
                        // table above, and the rest become its withdrawals.
                        if !group_resync_assembles
                            && let Some(admitted) = self.pending_group_admitted.get(&peer)
                        {
                            let keys = admitted.iter_with_checkpoint(|_| checkpoint());
                            all.extend(keys.filter_map(|key| match key {
                                crate::update::ExactExportKey::Unicast(prefix, _) => Some(prefix),
                                _ => None,
                            }));
                        }
                        if let Some(blocked) = self.peer_otc_blocked.get(&peer) {
                            all.extend(blocked.keys().inspect(|_| checkpoint()).copied());
                        }
                        // Retained denials whose route left while the peer was
                        // dirty are in none of the sources above; the resync
                        // must revisit them to retire the stale history, as
                        // initial export does.
                        if let Some(history) = self.policy_filtered_routes.get(&peer) {
                            all.extend(history.keys().inspect(|_| checkpoint()).copied());
                        }
                        Cow::Owned(all)
                    } else if let Some(drain) = drain.as_deref_mut() {
                        Cow::Owned(std::mem::take(&mut drain.unicast))
                    } else if let Some(gid) = member_of {
                        // Grouped peers have no ORR / Add-Path extras (both are
                        // grouping disqualifiers). A plain group's deltas cover
                        // exactly the best-changed set; a per-client-best group
                        // stages from the widened all-affected set (its winner
                        // walk reads the candidate list, not the Loc-RIB best),
                        // so its members' pass scope — the empty-pass gate and
                        // the filtered-inventory and OTC reconciliations —
                        // widens the same way.
                        let group_per_client_best = self
                            .group_ribs
                            .get(&gid)
                            .is_some_and(|group| group.per_client_best);
                        if group_per_client_best && RELEASING && !all_affected.is_empty() {
                            // A release delivers a previously staged page, not
                            // this pass's group staging. Keep its page scope.
                            let mut prefixes =
                                HashSet::with_capacity(best_changed.len() + all_affected.len());
                            for prefix in best_changed.iter().chain(all_affected) {
                                self.replacement_checkpoint(false);
                                prefixes.insert(*prefix);
                            }
                            Cow::Owned(prefixes)
                        } else if group_per_client_best {
                            Cow::Borrowed(widened.as_ref().unwrap_or(best_changed))
                        } else {
                            Cow::Borrowed(best_changed)
                        }
                    } else {
                        // An RFC 9107 ORR peer selects from the per-target
                        // candidate set, not the Loc-RIB best — a candidate
                        // change that leaves the Loc-RIB best untouched can
                        // still flip the vantage best, so ORR peers stage every
                        // affected prefix (same reasoning as Add-Path send).
                        // Per-client-best (RFC 7947 §2.3.2) selects from the
                        // same per-target candidate set — a candidate change
                        // can flip the filtered best without moving the Loc-RIB
                        // best, so those peers stage every affected prefix too.
                        let peer_has_resolved_orr = self
                            .peer_orr_vantage
                            .get(&peer)
                            .is_some_and(|vantage| self.orr.spf.contains_key(vantage));
                        let peer_per_client_best = self.peer_per_client_best.contains(&peer);
                        if !peer_has_resolved_orr
                            && !peer_per_client_best
                            && !self.peer_has_any_add_path_send(peer)
                        {
                            Cow::Borrowed(best_changed)
                        } else {
                            let extras: Vec<Prefix> = all_affected
                                .iter()
                                .filter(|prefix| {
                                    self.replacement_checkpoint(false);
                                    #[cfg(any(test, feature = "bench-internals"))]
                                    {
                                        self.adj_rib_out_commit_stats.private_extra_prefix_scans =
                                            self.adj_rib_out_commit_stats
                                                .private_extra_prefix_scans
                                                .saturating_add(1);
                                    }
                                    (peer_has_resolved_orr
                                        || peer_per_client_best
                                        || self.add_path_send_max_for_prefix(peer, prefix) > 0)
                                        && !best_changed.contains(*prefix)
                                })
                                .copied()
                                .collect();
                            // Common case (no ORR vantage, no Add-Path extras):
                            // borrow the shared changed set instead of re-hashing a
                            // per-peer clone of it — this loop runs once per
                            // outbound peer per distribution pass.
                            if extras.is_empty() {
                                Cow::Borrowed(best_changed)
                            } else {
                                let mut prefixes =
                                    HashSet::with_capacity(best_changed.len() + all_affected.len());
                                prefixes.extend(
                                    best_changed
                                        .iter()
                                        .inspect(|_| self.replacement_checkpoint(false))
                                        .copied(),
                                );
                                let mut extras = extras;
                                prefixes.extend(
                                    extras
                                        .drain(..)
                                        .inspect(|_| self.replacement_checkpoint(false)),
                                );
                                super::retire_vec(&mut extras, &mut || {
                                    self.replacement_checkpoint(false);
                                });
                                Cow::Owned(prefixes)
                            }
                        }
                    };
                    let mut effective_flowspec_rules: HashSet<crate::route::FlowSpecKey> = if resync
                    {
                        self.replacement_checkpoint(true);
                        let checkpoint = || self.replacement_checkpoint(false);
                        let mut all: HashSet<crate::route::FlowSpecKey> = HashSet::with_capacity(
                            self.loc_rib.flowspec_len()
                                + self
                                    .adj_ribs_out
                                    .get(&peer)
                                    .map_or(0, AdjRibOut::flowspec_len),
                        );
                        self.replacement_checkpoint(true);
                        all.extend(
                            self.loc_rib
                                .iter_flowspec()
                                .inspect(|_| checkpoint())
                                .map(crate::route::FlowSpecRoute::selection_key),
                        );
                        if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                            all.extend(
                                rib_out
                                    .iter_flowspec()
                                    .inspect(|_| checkpoint())
                                    .map(crate::route::FlowSpecRoute::selection_key),
                            );
                        }
                        all
                    } else if let Some(drain) = drain.as_deref_mut() {
                        #[cfg(test)]
                        {
                            self.adj_rib_out_commit_stats.owed_drain_rows_read +=
                                drain.flowspec.len();
                        }
                        std::mem::take(&mut drain.flowspec)
                    } else {
                        HashSet::new()
                    };

                    // A group-owned member's resync stages EVPN from its
                    // complete feed, never from this key set, so it enumerates
                    // no key. The empty-resync exit below still needs to know
                    // whether the set would have held one.
                    let owned_evpn_scope = resync
                        && evpn_group_owned
                        && !self.selection_deferred((Afi::L2Vpn, Safi::Evpn))
                        && (self.loc_rib.evpn_len() != 0
                            || self
                                .adj_ribs_out
                                .get(&peer)
                                .is_some_and(|rib_out| rib_out.evpn_len() != 0));
                    // EVPN is never drained whole: owed whole it is a row
                    // cursor, whose steps bring their keys.
                    let private_evpn_resync = resync && !evpn_group_owned;
                    let evpn_held =
                        private_evpn_resync && self.selection_deferred((Afi::L2Vpn, Safi::Evpn));
                    if is_dirty {
                        skipped_rebuilds = self.skipped_held_rebuilds(
                            peer,
                            evpn_held,
                            private_evpn_recovery.is_some(),
                        );
                    }
                    let mut effective_evpn_keys = if private_evpn_resync && !evpn_held {
                        self.replacement_checkpoint(true);
                        let checkpoint = || self.replacement_checkpoint(false);
                        let mut all: HashSet<rustbgpd_wire::EvpnRouteKey> = HashSet::with_capacity(
                            self.loc_rib.evpn_len()
                                + self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::evpn_len),
                        );
                        self.replacement_checkpoint(true);
                        #[cfg(test)]
                        let row_observer = self.replacement_readiness_test_hook.as_ref();
                        all.extend(
                            self.loc_rib
                                .iter_evpn()
                                .inspect(|_| {
                                    checkpoint();
                                    #[cfg(test)]
                                    if let Some(observer) = row_observer {
                                        observer("resync_evpn_key");
                                    }
                                })
                                .map(crate::route::EvpnRibRoute::key),
                        );
                        if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                            all.extend(
                                rib_out
                                    .iter_evpn()
                                    .inspect(|_| checkpoint())
                                    .map(crate::route::EvpnRibRoute::key),
                            );
                        }
                        // A refused route can be received but no longer selected.
                        let refused = self.peer_unexportable.get(&peer);
                        all.extend(refused.into_iter().flatten().filter_map(|key| {
                            checkpoint();
                            match key {
                                ExactExportKey::Evpn(key) => Some(*key),
                                _ => None,
                            }
                        }));
                        if let Some(handle) = private_evpn_recovery
                            && let Ok(Some(proof)) = self.evpn_recovery.proof(handle)
                        {
                            all.extend(proof.iter_with_checkpoint(|force| {
                                self.replacement_checkpoint(force);
                            }));
                        }
                        all
                    } else if let Some(drain) = drain.as_deref_mut() {
                        #[cfg(test)]
                        {
                            self.adj_rib_out_commit_stats.owed_drain_rows_read += drain.evpn.len();
                        }
                        std::mem::take(&mut drain.evpn)
                    } else {
                        HashSet::new()
                    };

                    let private_evpn_feed_seal = if resync && !evpn_group_owned {
                        self.private_evpn_feed_seal(peer)
                    } else {
                        None
                    };
                    let mut effective_bgpls_keys = if resync {
                        self.replacement_checkpoint(true);
                        let checkpoint = || self.replacement_checkpoint(false);
                        let mut all: HashSet<crate::route::BgpLsRouteKey> = HashSet::with_capacity(
                            self.loc_rib.bgpls_len()
                                + self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::bgpls_len),
                        );
                        self.replacement_checkpoint(true);
                        all.extend(
                            self.loc_rib
                                .iter_bgpls()
                                .inspect(|_| checkpoint())
                                .map(crate::route::BgpLsRibRoute::key),
                        );
                        if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                            all.extend(
                                rib_out
                                    .iter_bgpls()
                                    .inspect(|_| checkpoint())
                                    .map(crate::route::BgpLsRibRoute::key),
                            );
                        }
                        all.retain(|key| {
                            checkpoint();
                            !self.selection_deferred(key.family.to_afi_safi())
                        });
                        all
                    } else if let Some(drain) = drain.as_deref_mut()
                        && !drain.bgpls.is_empty()
                        && !self.selection_deferred(drain.family.afi_safis()[0])
                    {
                        #[cfg(test)]
                        {
                            self.adj_rib_out_commit_stats.owed_drain_rows_read += drain.bgpls.len();
                        }
                        std::mem::take(&mut drain.bgpls)
                    } else {
                        HashSet::new()
                    };

                    // A member of a VPN-staging group holds no per-peer VPN
                    // Adj-RIB-Out: the resync assembly below rebuilds its VPN
                    // state from the group table (plus pending withdraw
                    // residue), and the per-peer staging that consumes this
                    // key set is skipped. Only its emptiness matters, so the
                    // member's sources are probed for one non-deferred key
                    // instead of being collected: the Loc-RIB, the group table
                    // and tombstones, the regroup baseline, extra withdraws
                    // and the admitted proof.
                    let vpn_grouped = self.vpn_grouped_member_of(peer);
                    let vpn_key_live = |key: &rustbgpd_wire::VpnRouteKey| {
                        self.replacement_checkpoint(false);
                        let family = match key.prefix.family() {
                            rustbgpd_wire::VpnAddressFamily::V4 => (Afi::Ipv4, Safi::MplsVpn),
                            rustbgpd_wire::VpnAddressFamily::V6 => (Afi::Ipv6, Safi::MplsVpn),
                        };
                        !self.selection_deferred(family)
                    };
                    let grouped_vpn_live = resync
                        && vpn_grouped.is_some_and(|gid| {
                            self.replacement_checkpoint(true);
                            let group = self.group_ribs.get(&gid);
                            self.loc_rib
                                .iter_vpn()
                                .any(|route| vpn_key_live(&route.nlri.key()))
                                || group.is_some_and(|group| {
                                    group
                                        .table
                                        .iter_vpn()
                                        .any(|route| vpn_key_live(&route.nlri.key()))
                                        || group.vpn_tombstones.iter().any(vpn_key_live)
                                })
                                || self
                                    .pending_regroup_baseline
                                    .get(&peer)
                                    .is_some_and(|base| base.vpn.keys().any(vpn_key_live))
                                || self
                                    .pending_extra_withdraws
                                    .get(&peer)
                                    .is_some_and(|extras| extras.vpn.iter().any(vpn_key_live))
                                || self
                                    .pending_group_admitted
                                    .get(&peer)
                                    .is_some_and(|admitted| {
                                        admitted
                                            .iter_with_checkpoint(|force| {
                                                self.replacement_checkpoint(force);
                                            })
                                            .any(|key| {
                                                matches!(
                                                    key,
                                                    crate::update::ExactExportKey::Vpn(key)
                                                        if vpn_key_live(&key.nlri_key)
                                                )
                                            })
                                    })
                        });
                    // VPN is never drained whole: owed whole it is a row
                    // cursor, whose steps bring their keys.
                    let mut effective_l3vpn_keys: FastSet<rustbgpd_wire::VpnRouteKey> = if resync
                        && vpn_grouped.is_none()
                    {
                        self.replacement_checkpoint(true);
                        let checkpoint = || self.replacement_checkpoint(false);
                        let mut all = FastSet::with_capacity_and_hasher(
                            self.loc_rib.vpn_len()
                                + self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::vpn_len)
                                + self
                                    .pending_extra_withdraws
                                    .get(&peer)
                                    .map_or(0, |extra| extra.vpn.len())
                                + if self.peer_vpn_add_path_send(peer) {
                                    self.ribs
                                        .values()
                                        .inspect(|_| checkpoint())
                                        .map(AdjRibIn::vpn_len)
                                        .sum::<usize>()
                                } else {
                                    0
                                },
                            crate::fast_hash::FastState::default(),
                        );
                        self.replacement_checkpoint(true);
                        all.extend(
                            self.loc_rib
                                .iter_vpn()
                                .inspect(|_| checkpoint())
                                .map(|route| route.nlri.key()),
                        );
                        // For a VPN Add-Path-send resync, the staged top-N draws from
                        // every Adj-RIB-In identity, not just the Loc-RIB bests.
                        if self.peer_vpn_add_path_send(peer) {
                            for rib in self.ribs.values() {
                                checkpoint();
                                all.extend(
                                    rib.iter_vpn_slots()
                                        .inspect(|_| checkpoint())
                                        .flatten()
                                        .map(|route| route.nlri.key()),
                                );
                            }
                        }
                        if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                            all.extend(
                                rib_out
                                    .iter_vpn()
                                    .inspect(|_| checkpoint())
                                    .map(|route| route.nlri.key()),
                            );
                        }
                        // Same residue rule as the unicast enumeration above.
                        if let Some(extras) = self.pending_extra_withdraws.get(&peer) {
                            all.extend(extras.vpn.iter().inspect(|_| checkpoint()).copied());
                        }
                        if let Some(admitted) = self.pending_group_admitted.get(&peer) {
                            let keys = admitted.iter_with_checkpoint(|_| checkpoint());
                            all.extend(keys.filter_map(|key| match key {
                                crate::update::ExactExportKey::Vpn(key) => Some(key.nlri_key),
                                _ => None,
                            }));
                        }
                        #[cfg(test)]
                        let inserted = all.len();
                        all.retain(|key| {
                            checkpoint();
                            let family = match key.prefix.family() {
                                rustbgpd_wire::VpnAddressFamily::V4 => (Afi::Ipv4, Safi::MplsVpn),
                                rustbgpd_wire::VpnAddressFamily::V6 => (Afi::Ipv6, Safi::MplsVpn),
                            };
                            !self.selection_deferred(family)
                        });
                        #[cfg(test)]
                        {
                            self.adj_rib_out_commit_stats.vpn_resync_key_inserts += inserted;
                        }
                        all
                    } else if let Some(drain) = drain.as_deref_mut() {
                        #[cfg(test)]
                        {
                            self.adj_rib_out_commit_stats.owed_drain_rows_read += drain.vpn.len();
                        }
                        std::mem::take(&mut drain.vpn)
                    } else {
                        FastSet::default()
                    };

                    // Labeled unicast is never drained whole: owed whole it
                    // is a row cursor, whose steps bring their keys.
                    let mut effective_labeled_keys: FastSet<Prefix> = if resync {
                        self.replacement_checkpoint(true);
                        let checkpoint = || self.replacement_checkpoint(false);
                        let mut all = FastSet::with_capacity_and_hasher(
                            self.loc_rib.labeled_len()
                                + self
                                    .adj_ribs_out
                                    .get(&peer)
                                    .map_or(0, AdjRibOut::labeled_len)
                                + if self.peer_labeled_add_path_send(peer) {
                                    self.ribs
                                        .values()
                                        .inspect(|_| checkpoint())
                                        .map(AdjRibIn::labeled_len)
                                        .sum::<usize>()
                                } else {
                                    0
                                },
                            crate::fast_hash::FastState::default(),
                        );
                        self.replacement_checkpoint(true);
                        all.extend(
                            self.loc_rib
                                .iter_labeled()
                                .inspect(|_| checkpoint())
                                .map(|route| route.nlri.key()),
                        );
                        // For a labeled Add-Path-send resync, the staged top-N draws
                        // from every Adj-RIB-In identity, not just the Loc-RIB bests.
                        if self.peer_labeled_add_path_send(peer) {
                            for rib in self.ribs.values() {
                                checkpoint();
                                all.extend(
                                    rib.iter_labeled_slots()
                                        .inspect(|_| checkpoint())
                                        .flatten()
                                        .map(|route| route.nlri.key()),
                                );
                            }
                        }
                        if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                            all.extend(
                                rib_out
                                    .iter_labeled()
                                    .inspect(|_| checkpoint())
                                    .map(|route| route.nlri.key()),
                            );
                        }
                        all.retain(|prefix| {
                            checkpoint();
                            let afi = match prefix {
                                Prefix::V4(_) => Afi::Ipv4,
                                Prefix::V6(_) => Afi::Ipv6,
                            };
                            !self.selection_deferred((afi, Safi::LabeledUnicast))
                        });
                        all
                    } else if let Some(drain) = drain.as_deref_mut() {
                        #[cfg(test)]
                        {
                            self.adj_rib_out_commit_stats.owed_drain_rows_read +=
                                drain.labeled.len();
                        }
                        std::mem::take(&mut drain.labeled)
                    } else {
                        FastSet::default()
                    };

                    let mut effective_rtc_keys: HashSet<crate::route::RtcRibRouteKey> = if resync
                        || drain_whole == Some(super::outbound_owing::OwedFamily::RTC)
                    {
                        self.replacement_checkpoint(true);
                        let checkpoint = || self.replacement_checkpoint(false);
                        let mut all: HashSet<crate::route::RtcRibRouteKey> = HashSet::with_capacity(
                            self.loc_rib.rtc_len()
                                + self.adj_ribs_out.get(&peer).map_or(0, AdjRibOut::rtc_len),
                        );
                        self.replacement_checkpoint(true);
                        all.extend(
                            self.loc_rib
                                .iter_rtc()
                                .inspect(|_| checkpoint())
                                .map(crate::route::RtcRibRoute::key),
                        );
                        if let Some(rib_out) = self.adj_ribs_out.get(&peer) {
                            all.extend(
                                rib_out
                                    .iter_rtc()
                                    .inspect(|_| checkpoint())
                                    .map(crate::route::RtcRibRoute::key),
                            );
                        }
                        if self.selection_deferred(crate::route::RtcRibRouteKey::afi_safi()) {
                            super::retire_hash_set(&mut all, &mut || checkpoint());
                        }
                        all
                    } else {
                        HashSet::new()
                    };
                    #[cfg(feature = "bench-internals")]
                    if let Some(started) = bench_enumeration_started {
                        super::bench_support::bench_record_per_client_best_enumeration(
                            effective_prefixes.len(),
                            started.elapsed(),
                        );
                    }

                    // The owed-key gate for an ungrouped peer's unicast (P1):
                    // an owing or whole AFI stages nothing and marks its keys
                    // (as staging would filter them); a streaming AFI stages
                    // complete keys within the peer's remaining credit and
                    // owes the rest. A drain step brings its own budget.
                    let mut unicast_budget = drain
                        .as_deref()
                        .filter(|drain| !drain.whole && drain.family.is_unicast())
                        .map(|drain| drain.budget)
                        .filter(|budget| *budget != usize::MAX);
                    let mut owing_streamed = false;
                    let mut parked_orr_budgeted = false;
                    if owing_unicast && !effective_prefixes.is_empty() {
                        use super::outbound_owing::{OwedFamily, OwedKey, OwingGate};
                        let gates = [
                            self.owing_gate(peer, OwedFamily::IPV4_UNICAST),
                            self.owing_gate(peer, OwedFamily::IPV6_UNICAST),
                        ];
                        if gates.iter().any(|gate| *gate != OwingGate::UNBOUNDED) {
                            let budget = gates
                                .iter()
                                .filter_map(|gate| match gate {
                                    OwingGate::Stream { row_budget } => Some(*row_budget),
                                    _ => None,
                                })
                                .min();
                            if gates
                                .iter()
                                .any(|gate| !matches!(gate, OwingGate::Stream { .. }))
                            {
                                let sendable = self.peer_sendable_families.get(&peer);
                                let orf = self.peer_orf_pending.get(&peer);
                                // Every AFI the pass carries is owed whole
                                // (a selection release toward each private
                                // receiver): nothing is staged or marked,
                                // so the prefixes are not visited per peer.
                                let afi =
                                    |prefix: &Prefix| usize::from(matches!(prefix, Prefix::V6(_)));
                                let whole_only = gates.contains(&OwingGate::Whole) && {
                                    let carried = *carried_afis.get_or_insert_with(|| {
                                        let mut carried = [false; 2];
                                        for prefix in best_changed.iter().chain(all_affected) {
                                            self.replacement_checkpoint(false);
                                            carried[afi(prefix)] = true;
                                        }
                                        carried
                                    });
                                    (0..2)
                                        .all(|afi| !carried[afi] || gates[afi] == OwingGate::Whole)
                                };
                                let mut kept = HashSet::new();
                                let mut marks = Vec::new();
                                if !whole_only {
                                    kept.reserve(effective_prefixes.len());
                                    for prefix in effective_prefixes.iter() {
                                        self.replacement_checkpoint(false);
                                        let family = prefix_family(prefix);
                                        match gates[afi(prefix)] {
                                            OwingGate::Stream { .. } => {
                                                kept.insert(*prefix);
                                            }
                                            OwingGate::Owe
                                                if sendable.is_some_and(|families| {
                                                    families.contains(&family)
                                                }) && !orf.is_some_and(|gated| {
                                                    gated.contains(&family)
                                                }) =>
                                            {
                                                marks.push(OwedKey::Unicast(*prefix));
                                            }
                                            OwingGate::Owe | OwingGate::Whole => {}
                                        }
                                    }
                                }
                                self.mark_owed(peer, marks);
                                if let Cow::Owned(prefixes) = &mut effective_prefixes {
                                    super::retire_hash_set(prefixes, &mut || {
                                        self.replacement_checkpoint(false);
                                    });
                                }
                                effective_prefixes = Cow::Owned(kept);
                            }
                            unicast_budget = budget;
                            owing_streamed = budget.is_some();
                        }
                    } else if parked_delta
                        && member_of.is_none()
                        && !self.outbound_closing
                        && !effective_prefixes.is_empty()
                        && let Some(entry) = self.outbound_credit.get(&peer)
                    {
                        unicast_budget = Some(
                            self.outbound_row_credit()
                                .saturating_sub(entry.credit.units()),
                        );
                        parked_orr_budgeted = true;
                    }
                    if owing_unicast && !effective_prefixes.is_empty() {
                        self.note_outbound_staging(peer);
                    }
                    if !installed
                        && self.clean_member_rejection_work(peer, member_of, &effective_prefixes)
                    {
                        installed = self.begin_replacement_readiness();
                    }
                    if let Cow::Owned(prefixes) = &effective_prefixes {
                        #[cfg(test)]
                        super::tests::grouped_move_work::count(
                            "owned member prefixes",
                            prefixes.len(),
                        );
                        self.replacement_capacity(
                            "effective_prefixes",
                            prefixes.len(),
                            prefixes.capacity(),
                        );
                    }
                    self.replacement_capacity(
                        "effective_flowspec",
                        effective_flowspec_rules.len(),
                        effective_flowspec_rules.capacity(),
                    );
                    self.replacement_capacity(
                        "effective_evpn",
                        effective_evpn_keys.len(),
                        effective_evpn_keys.capacity(),
                    );
                    self.replacement_capacity(
                        "effective_bgpls",
                        effective_bgpls_keys.len(),
                        effective_bgpls_keys.capacity(),
                    );
                    self.replacement_capacity(
                        "effective_vpn",
                        effective_l3vpn_keys.len(),
                        effective_l3vpn_keys.capacity(),
                    );
                    self.replacement_capacity(
                        "effective_labeled",
                        effective_labeled_keys.len(),
                        effective_labeled_keys.capacity(),
                    );
                    self.replacement_capacity(
                        "effective_rtc",
                        effective_rtc_keys.len(),
                        effective_rtc_keys.capacity(),
                    );
                    if effective_prefixes.is_empty()
                        && group_resync_rows.is_none_or(|rows| rows == 0 && self.loc_rib.is_empty())
                        && !(group_resync_assembles
                            && self
                                .pending_group_admitted
                                .get(&peer)
                                .is_some_and(|admitted| {
                                    admitted
                                        .iter_with_checkpoint(|_| {
                                            self.replacement_checkpoint(false);
                                        })
                                        .any(|key| {
                                            matches!(
                                                key,
                                                crate::update::ExactExportKey::Unicast(..)
                                            )
                                        })
                                }))
                        && effective_flowspec_rules.is_empty()
                        && effective_evpn_keys.is_empty()
                        && !owned_evpn_scope
                        && effective_bgpls_keys.is_empty()
                        && effective_l3vpn_keys.is_empty()
                        && !grouped_vpn_live
                        && effective_labeled_keys.is_empty()
                        && effective_rtc_keys.is_empty()
                        && complete_evpn_feed.is_none()
                        && private_evpn_feed_seal.is_none()
                    {
                        if let Some(drain) = drain.as_deref_mut() {
                            drain.outcome = Some(Ok(()));
                        }
                        // The resync covered every family it enumerated: owed
                        // keys of those are settled before their markers go.
                        if resync {
                            self.owing_resync_covered(peer);
                        }
                        // An empty force/dirty resync replaces this peer's complete
                        // export view, so an empty filtered inventory is
                        // authoritative. An uninvolved sibling in the same
                        // empty-input pass was not re-evaluated: preserve its
                        // retained policy-denial inventory. So are the rows a
                        // resync left to the pages of a first table, which
                        // compare them with that inventory.
                        if resync && !first_table_paged {
                            self.clear_policy_filtered_routes_for_peer(peer);
                        }
                        // Resync flags must clear here too — otherwise a
                        // force-only refresh on a peer with no exportable
                        // routes would leave `force_outbound_peers` populated,
                        // and the next unrelated dirty resync (or another
                        // RefreshPeerOutbound for a different reason) would
                        // accidentally inherit the bypass-equality-suppression
                        // semantics. Same shape for `dirty_peers` for symmetry.
                        // The residue drop is safe here: pending extra
                        // withdraws feed the enumerations above, so an empty
                        // enumeration proves there is no residue to emit.
                        // An empty view is still a completed resync: send the
                        // markers and refresh answers that waited for it, as
                        // the commit and unchanged exits below do.
                        // They join the resync's operation, as there.
                        if is_dirty && !self.selection_resync_held(peer) {
                            self.dirty_peers.remove(&peer);
                            self.clear_grouped_member_synced(peer);
                            self.resync_settles_eor(peer, resync_operation.as_mut());
                            if !self.dirty_peers.contains(&peer) {
                                self.retry_pending_refresh_in(peer, resync_operation.as_mut());
                            }
                        } else if is_dirty {
                            self.resync_settles_eor(peer, resync_operation.as_mut());
                        }
                        if is_force && !self.selection_resync_held(peer) {
                            self.finish_forced_resync(peer);
                            if is_dirty {
                                self.refresh_eor_retry(peer);
                            } else {
                                self.resync_settles_eor(peer, resync_operation.as_mut());
                            }
                        }
                        if resync && self.selection_resync_held(peer) {
                            self.forced_resync_caught_up(peer, is_dirty, resync_operation.as_mut());
                        }
                        super::retire_hash_set(&mut effective_flowspec_rules, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_hash_set(&mut effective_evpn_keys, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_hash_set(&mut effective_bgpls_keys, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_hash_set(&mut effective_l3vpn_keys, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_hash_set(&mut effective_labeled_keys, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_hash_set(&mut effective_rtc_keys, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        if let Cow::Owned(prefixes) = &mut effective_prefixes {
                            super::retire_hash_set(prefixes, &mut || {
                                self.replacement_checkpoint(false);
                            });
                        }
                        self.replacement_checkpoint(true);
                        break 'member;
                    }

                    #[cfg(feature = "bench-internals")]
                    let bench_staging_started =
                        bench_per_client_best_resync.then(std::time::Instant::now);
                    let mut unicast = UnicastDistributionResult::default();
                    if member_of.is_none() || resync {
                        let rows = group_resync_rows.unwrap_or(effective_prefixes.len());
                        unicast.announce.reserve(rows);
                        unicast.next_hop_override.reserve(rows);
                        unicast.withdraw.reserve(effective_prefixes.len());
                    }
                    self.replacement_checkpoint(true);
                    // Set for an in-sync grouped member covered by the group's
                    // pre-built shared emission: the announce payload is an Arc
                    // clone shared across members, not a per-member Vec build.
                    let mut shared_unicast: Option<super::update_groups::SharedUnicastPayload> =
                        None;
                    let mut unicast_otc_prechecked = false;
                    let mut announce_source_exclusion = None;
                    let mut shared_group_encode = None;
                    let mut shared_withdraw = None;
                    let mut fs_announce = Vec::new();
                    let mut fs_withdraw = Vec::new();
                    let mut evpn_announce = Vec::new();
                    let mut evpn_withdraw = Vec::new();
                    let mut bgpls_announce = Vec::new();
                    let mut bgpls_withdraw = Vec::new();
                    let mut vpn_announce = Vec::new();
                    let mut vpn_withdraw = Vec::new();
                    let mut labeled_announce = Vec::new();
                    let mut labeled_withdraw = Vec::new();
                    let mut stale_refusals = Vec::new();
                    let mut rtc_announce = Vec::new();
                    let mut rtc_withdraw = Vec::new();
                    let mut group_otc_blocked = Vec::new();
                    let mut current_policy_filtered_routes = HashSet::new();

                    // Grouped member: the unicast portion comes from the group —
                    // source-flip matrix over this pass's deltas for a clean
                    // member, full-table replay (tombstone withdraws / regroup
                    // one-shot diff) for a resyncing one. No per-prefix staging,
                    // no policy eval: the shared group pass already ran once.
                    // Non-unicast families ride the per-peer path below
                    // unchanged, in the same OutboundRouteUpdate.
                    if let Some(gid) = member_of {
                        // The member's Φ: the VPN resync assembles under the
                        // CURRENT filter — the member may have gone dirty across
                        // a Φ change, which is why the membership-delta path
                        // defers to this (design §2.4).
                        let member_filter = self.member_rt_filter(peer);
                        // The member's rs-control context (LAN-474): per-target
                        // divergence for tagged routes applies at every grouped
                        // emit seam below; untagged routes emit exactly the
                        // shared shape.
                        let rs_control = self
                            .peer_rs_control
                            .get(&peer)
                            .copied()
                            .zip(self.peer_asn.get(&peer).copied());
                        if resync && !self.pending_group_admitted.contains_key(&peer) {
                            self.set_group_recovery_fallback(
                                peer,
                                super::update_groups::RecoveryFallbackCause::MissingProof,
                            );
                        }
                        if let Some(group) = self.group_ribs.get(&gid) {
                            let checkpoint = || self.replacement_checkpoint(false);
                            unicast_otc_prechecked = !group.per_client_best;
                            if resync {
                                Self::assemble_group_resync(
                                    group,
                                    peer,
                                    rs_control,
                                    is_dirty,
                                    is_force,
                                    self.pending_regroup_baseline
                                        .get(&peer)
                                        .map(|base| &base.unicast),
                                    self.pending_regroup_baseline
                                        .get(&peer)
                                        .map(|base| &base.next_hop_overrides),
                                    self.pending_extra_withdraws
                                        .get(&peer)
                                        .map(|extras| &extras.unicast),
                                    self.pending_group_admitted.get(&peer),
                                    &mut unicast.announce,
                                    &mut unicast.withdraw,
                                    &mut unicast.next_hop_override,
                                    &mut |force| {
                                        if force {
                                            self.replacement_checkpoint(true);
                                        } else {
                                            self.replacement_checkpoint_at(
                                                "group_resync_row",
                                                false,
                                            );
                                        }
                                    },
                                );
                                // The admitted prefixes the enumeration skipped:
                                // every unretained admitted key is a withdrawal.
                                if let Cow::Owned(prefixes) = &mut effective_prefixes {
                                    prefixes.extend(
                                        unicast
                                            .withdraw
                                            .iter()
                                            .inspect(|_| checkpoint())
                                            .map(|(prefix, _)| *prefix),
                                    );
                                }
                                // VPN portion of the resync, from the group's VPN
                                // maps under the member's Φ; the per-peer VPN
                                // staging below is skipped for these members
                                // (`vpn_grouped` gate).
                                if group.stages_vpn() {
                                    Self::assemble_group_vpn_resync(
                                        group,
                                        peer,
                                        member_filter.as_ref(),
                                        is_dirty,
                                        is_force,
                                        self.pending_regroup_baseline
                                            .get(&peer)
                                            .map(|base| &base.vpn),
                                        self.pending_extra_withdraws
                                            .get(&peer)
                                            .map(|extras| &extras.vpn),
                                        self.pending_group_admitted.get(&peer),
                                        &mut vpn_announce,
                                        &mut vpn_withdraw,
                                        &mut |force| {
                                            self.replacement_checkpoint(force);
                                        },
                                    );
                                    self.stale_grouped_vpn_rejections(
                                        group,
                                        peer,
                                        member_filter.as_ref(),
                                        &mut stale_refusals,
                                    );
                                }
                            } else if let Some(stage) = group_stage.get(&gid) {
                                // An rs-control member shares the pre-built
                                // emission unless this pass staged a tagged
                                // route or tag-only transition (memoized scan)
                                // — then its announce/withdraw set can diverge
                                // per target and it walks the matrix itself.
                                let rs_diverges = rs_control.is_some_and(|(rs_asn, _)| {
                                    *rs_tagged_pass.entry((gid, rs_asn)).or_insert_with(|| {
                                        stage.has_tagged_route_with_checkpoint(rs_asn, &mut || {
                                            checkpoint();
                                        })
                                    })
                                });
                                let shared_exact = stage.shared_applies_to(peer);
                                let shared_with_source_exclusion = !shared_exact
                                    && stage.shared_applies_with_source_exclusion(peer)
                                    && stage.shared_has_payload_after_source_exclusion(peer);
                                if (shared_exact || shared_with_source_exclusion) && !rs_diverges {
                                    #[cfg(feature = "bench-internals")]
                                    {
                                        bench_grouped_paths.0 += 1;
                                    }
                                    // Common case: this member's matrix output IS
                                    // the shared emission after transport omits any
                                    // newly staged own-source routes. Enqueue Arc
                                    // clones and one encode cell for the whole group.
                                    shared_unicast = Some((
                                        stage.shared_announce.clone(),
                                        stage.shared_nh.clone(),
                                    ));
                                    announce_source_exclusion =
                                        shared_with_source_exclusion.then_some(peer);
                                    shared_group_encode = Some(Arc::clone(&stage.shared_encode));
                                    // A withdrawing source gets every shared
                                    // withdrawal but its own, in shared order:
                                    // its matrix output, without the walk.
                                    if !(shared_with_source_exclusion
                                        && stage.copy_withdrawals_without_own(
                                            peer,
                                            &mut unicast.withdraw,
                                            &mut || checkpoint(),
                                        ))
                                    {
                                        shared_withdraw = Some(SharedWithdrawals::from_shared(
                                            &stage.shared_withdraw,
                                        ));
                                    }
                                } else {
                                    #[cfg(feature = "bench-internals")]
                                    {
                                        bench_grouped_paths.1 += 1;
                                    }
                                    if group.per_client_best && rs_control.is_some() {
                                        // RFC 7947: a candidate suppressed
                                        // toward this member gives way to its
                                        // next eligible one, a per-target
                                        // selection the matrix arms cannot
                                        // express.
                                        super::update_groups::emit_pcb_rs_member_with_checkpoint(
                                            stage,
                                            group,
                                            peer,
                                            rs_control,
                                            &mut unicast.announce,
                                            &mut unicast.withdraw,
                                            &mut unicast.next_hop_override,
                                            &mut || checkpoint(),
                                        );
                                    } else {
                                        super::update_groups::emit_group_deltas_for_member_with_checkpoint(
                                &stage.deltas,
                                peer,
                                rs_control,
                                &mut unicast.announce,
                                &mut unicast.withdraw,
                                &mut unicast.next_hop_override,
                                &mut || checkpoint(),
                            );
                                        // ADR-0126 Decision 5 lane arm: a
                                        // member-scoped emission toward the ONE
                                        // member each lane transition names
                                        // (`source(w)`); a no-op for everyone
                                        // else and for plain groups (no lane
                                        // deltas exist).
                                        super::update_groups::emit_lane_deltas_for_member_with_checkpoint(
                                &stage.lane_deltas,
                                peer,
                                rs_control,
                                &mut unicast.announce,
                                &mut unicast.withdraw,
                                &mut unicast.next_hop_override,
                                &mut || checkpoint(),
                            );
                                        super::update_groups::emit_rs_tag_transitions_with_checkpoint(
                                        &stage.rs_transitions,
                                        peer,
                                        rs_control,
                                        &mut unicast.announce,
                                        &mut unicast.withdraw,
                                        &mut unicast.next_hop_override,
                                        &mut || checkpoint(),
                                    );
                                    }
                                }
                            }
                            group_otc_blocked = if resync {
                                group.otc_blocked_for_member_with_checkpoint(
                                    peer,
                                    rs_control,
                                    None,
                                    &mut || {
                                        checkpoint();
                                    },
                                )
                            } else if group.per_client_best {
                                // The staging pass just refreshed the residue for
                                // exactly its staged prefixes, and the residue
                                // derivation substitutes the lane runner-up toward
                                // `source(w)` — the per-member outcome of the
                                // pre-commit backstop (ADR-0126), which the flat
                                // pass vector below cannot express.
                                group.otc_blocked_for_member_with_checkpoint(
                                    peer,
                                    rs_control,
                                    Some(&effective_prefixes),
                                    &mut || checkpoint(),
                                )
                            } else {
                                group_stage
                                    .get(&gid)
                                    .into_iter()
                                    .inspect(|_| checkpoint())
                                    .flat_map(|stage| {
                                        stage.otc_blocked.iter().inspect(|_| checkpoint())
                                    })
                                    .filter(|route| route.peer != peer)
                                    .cloned()
                                    .collect()
                            };
                        }
                        // Per-member export-policy counters — integer adds, no
                        // per-(prefix × peer) work. A clean pass takes the group
                        // verdict delta; a resync (dirty or force) replays
                        // join-style full-table counters, matching the ungrouped
                        // per-prefix staging path which re-records every Loc-RIB
                        // entry on resync (LAN-210).
                        if resync {
                            self.apply_group_join_counters(peer, gid, None);
                        } else if let Some(stage) = group_stage.get(&gid) {
                            if let Some(receipt) = denial_receipt.as_deref_mut() {
                                receipt.counters = true;
                            } else {
                                self.apply_group_policy_counters(peer, &stage.evals);
                            }
                        }
                    }
                    if member_of.is_some() {
                        self.reconcile_peer_otc_blocked(
                            peer,
                            &effective_prefixes,
                            group_otc_blocked,
                        );
                    }

                    // Group membership covers unicast only. A different family
                    // may still stage private rows for the same peer this pass.
                    let private_unicast = member_of.is_none();
                    let (export_pol, sendable, llgr, peer_add_path_send_families) =
                        if private_unicast
                            || !effective_flowspec_rules.is_empty()
                            || !effective_evpn_keys.is_empty()
                            || !effective_bgpls_keys.is_empty()
                            || !effective_l3vpn_keys.is_empty()
                            || !effective_labeled_keys.is_empty()
                            || !effective_rtc_keys.is_empty()
                        {
                            #[cfg(test)]
                            super::tests::grouped_move_work::count("private staging inputs", 1);
                            (
                                self.export_policy_for(peer).map(PolicyChain::share),
                                self.peer_sendable_families.get(&peer).cloned(),
                                self.peer_advertised_llgr_families.get(&peer).cloned(),
                                self.peer_add_path_send_families
                                    .get(&peer)
                                    .cloned()
                                    .unwrap_or_default(),
                            )
                        } else {
                            (None, None, None, Vec::default())
                        };
                    let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
                    let interpret_rfc1997 = self.rfc1997_export(peer);
                    let rs_control_asn = self.peer_rs_control.get(&peer).copied();
                    let target_is_rr_client =
                        self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
                    let target_peer_asn = self.peer_asn.get(&peer).copied();
                    let target_peer_group = self.peer_group.get(&peer).map(String::as_str);
                    let cluster_id = self.cluster_id;
                    let (orf_filters, orf_gated, conditional) = if private_unicast {
                        (
                            self.peer_orf_filters.get(&peer),
                            self.peer_orf_pending.get(&peer),
                            self.conditional_gate(peer, false, export_pol.as_ref()),
                        )
                    } else {
                        (None, None, None)
                    };
                    // RFC 9107 ORR: a peer bound to a vantage that resolved this
                    // pass takes the per-vantage best below; an unresolved
                    // vantage silently falls back to the standard single-best
                    // (the status is surfaced by `rbgp orr`).
                    let orr_ctx = self
                        .peer_orr_vantage
                        .get(&peer)
                        .and_then(|vantage| self.orr.spf.get(vantage))
                        .map(|spf| (&self.orr.topology, spf));
                    let per_client_best = self.private_per_client_best(peer);
                    let rtc_filter = self.rtc_export_filter(peer, sendable.as_ref());
                    let peer_add_path_send_limits = self.peer_add_path_send_limits.get(&peer);
                    let common_recovery_fallback =
                        is_dirty && private_unicast && self.group_recovery_fallback(peer).is_some();
                    let loc_rib = &self.loc_rib;
                    let loc_rib_len = loc_rib.len();
                    let target_series = self.peer_series(peer);
                    let target_peer_label = target_series.label();
                    let mut export_tally = crate::update::NeighborPolicyStats::default();
                    let policy_stats = &mut export_tally;

                    // A first staging pass reads an empty private RIB. Publish it
                    // before admission. Existing peers need one shared lookup, so
                    // checkpoints can read the manager throughout the route walk.
                    let mut first_rib_out = None;
                    let rib_out = match self.adj_ribs_out.get(&peer) {
                        Some(rib) => rib,
                        None => first_rib_out.insert(AdjRibOut::with_hint(peer, loc_rib_len)),
                    };

                    // Stage: compute delta without mutating AdjRibOut. Grouped
                    // members skip the per-prefix staging wholesale — their
                    // unicast update was assembled from the group table above.
                    let empty_prefixes: HashSet<Prefix> = HashSet::new();
                    let staging_prefixes: &HashSet<Prefix> = if private_unicast {
                        &effective_prefixes
                    } else {
                        &empty_prefixes
                    };
                    // Rows staged so far, counted per complete key against the
                    // owed-key budget; keys past it stay owed.
                    let mut staged_rows = 0usize;
                    let mut unstaged_prefixes: Vec<Prefix> = Vec::new();
                    let mut drain_unstaged: Vec<super::outbound_owing::OwedKey> = Vec::new();
                    #[cfg(test)]
                    if draining {
                        self.adj_rib_out_commit_stats.owed_drain_rows_read +=
                            staging_prefixes.len();
                    }
                    let checkpoint = || self.replacement_checkpoint(false);
                    for prefix in staging_prefixes {
                        #[cfg(test)]
                        super::source_departure::inspect_receiver_row();
                        checkpoint();
                        if unicast_budget.is_some_and(|budget| staged_rows >= budget) {
                            unstaged_prefixes.push(*prefix);
                            continue;
                        }
                        let family = prefix_family(prefix);
                        // RFC 5291 §6 gate: suppress this family's advertisement (incl.
                        // ongoing churn) until the peer's first ROUTE-REFRESH lifts it.
                        if orf_gated.is_some_and(|pending| pending.contains(&family)) {
                            if draining {
                                unstaged_prefixes.push(*prefix);
                            }
                            continue;
                        }
                        let rows_before = unicast.announce.len()
                            + unicast.withdraw.len()
                            + unicast.pcb_otc_blocked.len();
                        let orf = orf_filters.and_then(|m| m.get(&family));
                        let prefix_send_max = if peer_add_path_send_families.contains(&family) {
                            peer_add_path_send_limits
                                .and_then(|limits| limits.get(&family))
                                .copied()
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        if prefix_send_max > 0 {
                            // Multi-path: collect all candidates, filter, sort, diff
                            Self::distribute_multipath_prefix_with_checkpoint(
                                &self.ribs,
                                &self.unicast_prefix_peers,
                                self.loc_rib.validation_ranking(),
                                rib_out,
                                rib_out,
                                self.peer_export_encoders.get(&peer).map(AsRef::as_ref),
                                self.peer_local_roles.get(&peer).copied().flatten(),
                                &self.peer_is_rr_client,
                                prefix,
                                self.selection_deferral.as_ref().is_some_and(|deferral| {
                                    deferral.selection_deferred(
                                        crate::manager::helpers::prefix_family(prefix),
                                    )
                                }),
                                peer,
                                target_peer_asn,
                                target_peer_group,
                                prefix_send_max,
                                false,
                                target_is_ebgp,
                                interpret_rfc1997,
                                rs_control_asn,
                                target_is_rr_client,
                                cluster_id,
                                sendable.as_ref(),
                                llgr.as_ref(),
                                export_pol.as_ref(),
                                orf,
                                conditional.as_ref(),
                                orr_ctx,
                                &mut export_memo,
                                &metrics,
                                policy_stats,
                                target_peer_label,
                                &mut unicast,
                                resend,
                                &mut || checkpoint(),
                            );
                            super::extend_policy_filtered_routes_from_scratch(
                                &mut current_policy_filtered_routes,
                                &mut unicast.policy_filtered,
                                self,
                            );
                        } else if per_client_best {
                            // RFC 7947 §2.3.2 per-client best-path: the first
                            // candidate permitted by policy and OTC for
                            // this target, staged at path_id 0
                            // (single-best shape). Add-Path families took the
                            // multipath arm above — a negotiated capability
                            // outranks the fallback. ORR cannot coexist: the
                            // vantage requires an iBGP route-reflector-client
                            // while per_client_best requires an eBGP
                            // route-server client (validation-enforced).
                            debug_assert!(
                                orr_ctx.is_none(),
                                "ORR vantage on a per-client-best peer"
                            );
                            Self::distribute_multipath_prefix_with_checkpoint(
                                &self.ribs,
                                &self.unicast_prefix_peers,
                                self.loc_rib.validation_ranking(),
                                rib_out,
                                rib_out,
                                self.peer_export_encoders.get(&peer).map(AsRef::as_ref),
                                self.peer_local_roles.get(&peer).copied().flatten(),
                                &self.peer_is_rr_client,
                                prefix,
                                self.selection_deferral.as_ref().is_some_and(|deferral| {
                                    deferral.selection_deferred(
                                        crate::manager::helpers::prefix_family(prefix),
                                    )
                                }),
                                peer,
                                target_peer_asn,
                                target_peer_group,
                                1,
                                true,
                                target_is_ebgp,
                                interpret_rfc1997,
                                rs_control_asn,
                                target_is_rr_client,
                                cluster_id,
                                sendable.as_ref(),
                                llgr.as_ref(),
                                export_pol.as_ref(),
                                orf,
                                conditional.as_ref(),
                                None,
                                &mut export_memo,
                                &metrics,
                                policy_stats,
                                target_peer_label,
                                &mut unicast,
                                resend,
                                &mut || checkpoint(),
                            );
                            super::extend_policy_filtered_routes_from_scratch(
                                &mut current_policy_filtered_routes,
                                &mut unicast.policy_filtered,
                                self,
                            );
                        } else if let Some((orr_topology, orr_spf)) = orr_ctx {
                            // ORR peer with a resolved vantage: per-vantage best.
                            Self::distribute_orr_best_prefix_with_checkpoint(
                                &self.ribs,
                                &self.unicast_prefix_peers,
                                self.loc_rib.validation_ranking(),
                                rib_out,
                                &self.peer_is_rr_client,
                                orr_topology,
                                orr_spf,
                                prefix,
                                self.selection_deferral.as_ref().is_some_and(|deferral| {
                                    deferral.selection_deferred(
                                        crate::manager::helpers::prefix_family(prefix),
                                    )
                                }),
                                peer,
                                target_peer_asn,
                                target_peer_group,
                                target_is_ebgp,
                                interpret_rfc1997,
                                rs_control_asn,
                                target_is_rr_client,
                                cluster_id,
                                sendable.as_ref(),
                                llgr.as_ref(),
                                export_pol.as_ref(),
                                orf,
                                conditional.as_ref(),
                                &mut export_memo,
                                &metrics,
                                policy_stats,
                                target_peer_label,
                                &mut unicast,
                                resend,
                                &mut || checkpoint(),
                            );
                            super::extend_policy_filtered_routes_from_scratch(
                                &mut current_policy_filtered_routes,
                                &mut unicast.policy_filtered,
                                self,
                            );
                        } else {
                            let mut target = ExportTarget::Peer {
                                peer,
                                peer_asn: target_peer_asn,
                                peer_group: target_peer_group,
                                metrics: &metrics,
                                policy_stats: &mut *policy_stats,
                                peer_label: target_peer_label,
                            };
                            Self::distribute_single_best_prefix_with_checkpoint(
                                loc_rib,
                                rib_out,
                                &self.peer_is_rr_client,
                                prefix,
                                self.selection_deferral.as_ref().is_some_and(|deferral| {
                                    deferral.selection_deferred(prefix_family(prefix))
                                }),
                                &mut target,
                                target_is_ebgp,
                                interpret_rfc1997,
                                rs_control_asn,
                                target_is_rr_client,
                                cluster_id,
                                sendable.as_ref(),
                                llgr.as_ref(),
                                export_pol.as_ref(),
                                orf,
                                conditional.as_ref(),
                                &mut export_memo,
                                &mut unicast,
                                resend,
                                &mut || checkpoint(),
                            );
                            super::extend_policy_filtered_routes_from_scratch(
                                &mut current_policy_filtered_routes,
                                &mut unicast.policy_filtered,
                                self,
                            );
                        }
                        staged_rows = staged_rows.saturating_add(
                            (unicast.announce.len()
                                + unicast.withdraw.len()
                                + unicast.pcb_otc_blocked.len())
                            .saturating_sub(rows_before),
                        );
                    }

                    // A keyed drain stages its other families' keys within its
                    // budget too; an absorption or close flush is unbounded.
                    let drain_budget = drain
                        .as_deref()
                        .filter(|drain| !drain.whole)
                        .map_or(usize::MAX, |drain| drain.budget);
                    if !effective_flowspec_rules.is_empty() {
                        stale_refusals.extend(Self::stage_flowspec_rules_with_checkpoint(
                            loc_rib,
                            rib_out,
                            &self.peer_is_rr_client,
                            &effective_flowspec_rules,
                            peer,
                            target_peer_asn,
                            target_peer_group,
                            target_is_ebgp,
                            interpret_rfc1997,
                            target_is_rr_client,
                            cluster_id,
                            sendable.as_ref(),
                            llgr.as_ref(),
                            export_pol.as_ref(),
                            &metrics,
                            policy_stats,
                            target_peer_label,
                            &mut fs_announce,
                            &mut fs_withdraw,
                            &mut export_memo,
                            self.peer_unexportable.get(&peer),
                            &mut || checkpoint(),
                        ));
                        Self::hold_learned_flowspec(
                            self.selection_deferral.as_ref(),
                            rib_out,
                            &mut fs_announce,
                            &mut fs_withdraw,
                            &mut || checkpoint(),
                        );
                        if resync {
                            // The resync can follow a policy change, which can
                            // bar this peer from a rule that a settled carry
                            // still protects.
                            if let Some(carried) = self.helper_stale_exempt.get_mut(&peer)
                                && matches!(
                                    carried.keys.last(),
                                    Some(super::ExemptKey::FlowSpec(..))
                                )
                            {
                                carried.settled = false;
                            }
                        } else {
                            // A drain sends what the peer lacks: a rule it
                            // already holds unchanged is not announced again.
                            fs_announce.retain(|route| {
                                checkpoint();
                                !rib_out
                                    .get_flowspec(&route.selection_key())
                                    .is_some_and(|old| old.same_advertisement(route))
                            });
                        }
                    }

                    let mut evpn_complete_feed = None;
                    if let Some(feed) = complete_evpn_feed {
                        evpn_announce = feed.announce;
                        evpn_withdraw = feed.withdraw;
                        evpn_complete_feed = Some(feed.seal);
                    } else if !effective_evpn_keys.is_empty() && !evpn_group_owned {
                        // Ordinary passes leave the set empty: only a resync or
                        // a drain stages here.
                        let rr_clients = &self.peer_is_rr_client;
                        let readiness = &self.replacement_readiness;
                        let refused = self.peer_unexportable.get(&peer);
                        let mut stage =
                            |intern: &mut crate::attr_intern::AttrInternTable,
                             admission: &mut ExportAdmission,
                             live: Option<&Self>| {
                                super::outbound_owing::stage_within_budget(
                                    &effective_evpn_keys,
                                    drain_budget,
                                    |keys| {
                                        let before = evpn_announce.len() + evpn_withdraw.len();
                                        let offered = evpn_announce.len();
                                        let mut checkpoint = || {
                                            super::checkpoint_with_summary_reader(
                                                readiness, None, false, live,
                                            );
                                        };
                                        Self::stage_evpn_routes_with_checkpoint(
                                            loc_rib,
                                            rib_out,
                                            rr_clients,
                                            keys,
                                            &mut crate::manager::distribution::ExportTarget::Peer {
                                                peer,
                                                peer_asn: target_peer_asn,
                                                peer_group: target_peer_group,
                                                metrics: &metrics,
                                                policy_stats: &mut *policy_stats,
                                                peer_label: target_peer_label,
                                            },
                                            target_is_ebgp,
                                            interpret_rfc1997,
                                            target_is_rr_client,
                                            cluster_id,
                                            sendable.as_ref(),
                                            llgr.as_ref(),
                                            export_pol.as_ref(),
                                            rtc_filter.as_ref(),
                                            &mut evpn_announce,
                                            &mut evpn_withdraw,
                                            is_force,
                                            Some((&mut *intern, &mut *admission)),
                                            &mut checkpoint,
                                        );
                                        stale_refusals.extend(Self::stale_evpn_refusals(
                                            refused,
                                            keys,
                                            &evpn_announce[offered..],
                                            &mut checkpoint,
                                        ));
                                        evpn_announce.len() + evpn_withdraw.len() - before
                                    },
                                )
                            };
                        let unstaged = if self.replacement_summary_groups.is_some() {
                            // Only scoped readers need the manager while private export
                            // evaluation owns its two caches.
                            let mut intern = std::mem::take(&mut self.attr_intern);
                            let mut admission = std::mem::take(&mut self.export_admission);
                            let unstaged = stage(&mut intern, &mut admission, Some(self));
                            self.attr_intern = intern;
                            self.export_admission = admission;
                            unstaged
                        } else {
                            stage(&mut self.attr_intern, &mut self.export_admission, None)
                        };
                        drain_unstaged.extend(
                            unstaged
                                .into_iter()
                                .map(super::outbound_owing::OwedKey::Evpn),
                        );
                        if let Some(handle) = private_evpn_recovery
                            && let Ok(Some(proof)) = self.evpn_recovery.proof(handle)
                        {
                            // A dirty leaver retained actual keys, not OLD bodies.
                            // Current eligible candidates get their normal probe;
                            // only the remaining proof-owned keys owe a withdrawal.
                            Self::append_private_evpn_proof_withdrawals(
                                proof,
                                rib_out,
                                &mut evpn_announce,
                                &mut evpn_withdraw,
                                &mut |force| {
                                    self.replacement_checkpoint(force);
                                },
                            );
                        }
                    }

                    if evpn_complete_feed.is_none() {
                        evpn_complete_feed = private_evpn_feed_seal;
                    }
                    let complete_evpn_producer = evpn_complete_feed.is_some();

                    let checkpoint = || self.replacement_checkpoint(false);
                    if !effective_bgpls_keys.is_empty() {
                        stale_refusals.extend(Self::stage_bgpls_routes_with_checkpoint(
                            loc_rib,
                            rib_out,
                            &self.peer_is_rr_client,
                            &effective_bgpls_keys,
                            peer,
                            target_peer_asn,
                            target_peer_group,
                            target_is_ebgp,
                            interpret_rfc1997,
                            target_is_rr_client,
                            cluster_id,
                            sendable.as_ref(),
                            llgr.as_ref(),
                            export_pol.as_ref(),
                            &metrics,
                            policy_stats,
                            target_peer_label,
                            &mut bgpls_announce,
                            &mut bgpls_withdraw,
                            is_force,
                            export_memo.partition(),
                            self.peer_unexportable.get(&peer),
                            &mut || checkpoint(),
                        ));
                    }

                    let vpn_labeled_context = super::VpnLabeledStagingContext {
                        loc_rib,
                        ribs: super::StagingRibs::new(&self.ribs),
                        rib_out,
                        peer_is_rr_client: &self.peer_is_rr_client,
                        target_is_ebgp,
                        interpret_rfc1997,
                        target_is_rr_client,
                        cluster_id,
                        sendable: sendable.as_ref(),
                        llgr: llgr.as_ref(),
                        orr_ctx,
                        add_path_send_limits: peer_add_path_send_limits,
                        add_path_send_families: &peer_add_path_send_families,
                        export_pol: export_pol.as_ref(),
                        force: is_force,
                    };

                    let refused = (self.peer_unexportable.get(&peer))
                        .map(|keys| (keys, self.refused_labeled_path_id_max));
                    // A VPN-staging group member's VPN resync was assembled from
                    // the group table above — no per-peer staging, no policy
                    // re-evaluation.
                    if vpn_grouped.is_none() && !effective_l3vpn_keys.is_empty() {
                        let unstaged = super::outbound_owing::stage_within_budget(
                            &effective_l3vpn_keys,
                            drain_budget,
                            |keys| {
                                let before = vpn_announce.len() + vpn_withdraw.len();
                                let mut target = ExportTarget::Peer {
                                    peer,
                                    peer_asn: target_peer_asn,
                                    peer_group: target_peer_group,
                                    metrics: &metrics,
                                    policy_stats: &mut *policy_stats,
                                    peer_label: target_peer_label,
                                };
                                let stale = Self::stage_vpn_routes_with_checkpoint(
                                    &vpn_labeled_context,
                                    keys,
                                    &mut target,
                                    rtc_filter.as_ref(),
                                    &mut vpn_announce,
                                    &mut vpn_withdraw,
                                    refused,
                                    Some(export_memo.partition()),
                                    &mut || checkpoint(),
                                );
                                stale_refusals.extend(stale);
                                vpn_announce.len() + vpn_withdraw.len() - before
                            },
                        );
                        drain_unstaged.extend(
                            unstaged
                                .into_iter()
                                .map(super::outbound_owing::OwedKey::Vpn),
                        );
                    }

                    if !effective_labeled_keys.is_empty() {
                        let unstaged = super::outbound_owing::stage_within_budget(
                            &effective_labeled_keys,
                            drain_budget,
                            |keys| {
                                let before = labeled_announce.len() + labeled_withdraw.len();
                                let mut target = ExportTarget::Peer {
                                    peer,
                                    peer_asn: target_peer_asn,
                                    peer_group: target_peer_group,
                                    metrics: &metrics,
                                    policy_stats: &mut *policy_stats,
                                    peer_label: target_peer_label,
                                };
                                let stale = Self::stage_labeled_routes_with_checkpoint(
                                    &vpn_labeled_context,
                                    keys,
                                    &mut target,
                                    &mut labeled_announce,
                                    &mut labeled_withdraw,
                                    refused,
                                    Some(export_memo.partition()),
                                    &mut || checkpoint(),
                                );
                                stale_refusals.extend(stale);
                                labeled_announce.len() + labeled_withdraw.len() - before
                            },
                        );
                        drain_unstaged.extend(
                            unstaged
                                .into_iter()
                                .map(super::outbound_owing::OwedKey::Labeled),
                        );
                    }

                    if !effective_rtc_keys.is_empty() {
                        stale_refusals.extend(Self::stage_rtc_routes_with_checkpoint(
                            loc_rib,
                            rib_out,
                            &self.peer_is_rr_client,
                            &effective_rtc_keys,
                            peer,
                            target_peer_asn,
                            target_peer_group,
                            target_is_ebgp,
                            interpret_rfc1997,
                            target_is_rr_client,
                            cluster_id,
                            sendable.as_ref(),
                            llgr.as_ref(),
                            export_pol.as_ref(),
                            &metrics,
                            policy_stats,
                            target_peer_label,
                            &mut rtc_announce,
                            &mut rtc_withdraw,
                            is_force,
                            export_memo.partition(),
                            self.peer_unexportable.get(&peer),
                            &mut || checkpoint(),
                        ));
                    }

                    crate::manager::add_export_tally(
                        &mut self.export_policy_counters,
                        peer,
                        export_tally,
                    );

                    // A dirty group leaver can hold keys absent from its
                    // private bodies. Complete proof remains authoritative;
                    // after proof refusal, retain its existing conservative
                    // extra-key withdrawal duties through final selection.
                    // An announced key needs none here: a commit gate that
                    // drops the announcement withdraws the key.
                    if is_dirty && member_of.is_none() {
                        use crate::update::ExactExportKey;
                        let admitted = self.pending_group_admitted.get(&peer);
                        let extras = (admitted.is_none() && common_recovery_fallback)
                            .then(|| self.pending_extra_withdraws.get(&peer))
                            .flatten();
                        if admitted.is_some() || extras.is_some() {
                            let mut announced: HashSet<_> = unicast
                                .announce
                                .iter()
                                .map(|r| ExactExportKey::Unicast(r.prefix, r.path_id))
                                .chain(vpn_announce.iter().map(|r| ExactExportKey::Vpn(r.key())))
                                .inspect(|_| self.replacement_checkpoint(false))
                                .collect();
                            let mut staged: HashSet<_> = unicast
                                .withdraw
                                .iter()
                                .map(|&(prefix, path_id)| ExactExportKey::Unicast(prefix, path_id))
                                .chain(vpn_withdraw.iter().cloned().map(ExactExportKey::Vpn))
                                .inspect(|_| self.replacement_checkpoint(false))
                                .collect();
                            let mut stage_missing = |key| {
                                self.replacement_checkpoint(false);
                                if announced.contains(&key) || staged.contains(&key) {
                                    return;
                                }
                                match key {
                                    ExactExportKey::Unicast(prefix, path_id)
                                        if rib_out.get(&prefix, path_id).is_none() =>
                                    {
                                        unicast.withdraw.push((prefix, path_id));
                                    }
                                    ExactExportKey::Vpn(key) if rib_out.get_vpn(&key).is_none() => {
                                        vpn_withdraw.push(key);
                                    }
                                    _ => {}
                                }
                            };
                            if let Some(admitted) = admitted {
                                for key in admitted
                                    .iter_with_checkpoint(|_| self.replacement_checkpoint(false))
                                {
                                    stage_missing(key);
                                }
                            } else if let Some(extras) = extras {
                                for &(prefix, path_id) in &extras.unicast {
                                    stage_missing(ExactExportKey::Unicast(prefix, path_id));
                                }
                                for &nlri_key in &extras.vpn {
                                    stage_missing(ExactExportKey::Vpn(
                                        crate::route::VpnRibRouteKey {
                                            nlri_key,
                                            path_id: 0,
                                        },
                                    ));
                                }
                            }
                            super::retire_hash_set(&mut announced, &mut || {
                                self.replacement_checkpoint(false);
                            });
                            super::retire_hash_set(&mut staged, &mut || {
                                self.replacement_checkpoint(false);
                            });
                        }
                    }

                    if let Some(rib) = first_rib_out {
                        self.adj_ribs_out.insert(peer, rib);
                    }

                    #[cfg(feature = "bench-internals")]
                    if let Some(started) = bench_staging_started {
                        super::bench_support::bench_record_per_client_best_staging(
                            effective_prefixes.len(),
                            started.elapsed(),
                        );
                    }
                    // Close flush (`BeginClose`): withdrawals go, with the
                    // announcements of keys they move (an Add-Path or RTBH
                    // move); a key that only announces stays owed.
                    if drain.as_deref().is_some_and(|drain| drain.close) {
                        let withdrawn: HashSet<Prefix> =
                            unicast.withdraw.iter().map(|(prefix, _)| *prefix).collect();
                        unicast.retain_unicast(|route| {
                            let moved = withdrawn.contains(&route.prefix);
                            if !moved {
                                unstaged_prefixes.push(route.prefix);
                            }
                            moved
                        });
                        unicast.pcb_otc_blocked.retain(|route| {
                            let moved = withdrawn.contains(&route.prefix);
                            if !moved {
                                unstaged_prefixes.push(route.prefix);
                            }
                            moved
                        });
                        let withdrawn: HashSet<_> = evpn_withdraw.iter().copied().collect();
                        evpn_announce.retain(|route| {
                            let moved = withdrawn.contains(&route.key());
                            if !moved {
                                drain_unstaged
                                    .push(super::outbound_owing::OwedKey::Evpn(route.key()));
                            }
                            moved
                        });
                        let withdrawn: HashSet<_> =
                            vpn_withdraw.iter().map(|key| key.nlri_key).collect();
                        vpn_announce.retain(|route| {
                            let key = route.key().nlri_key;
                            let moved = withdrawn.contains(&key);
                            if !moved {
                                drain_unstaged.push(super::outbound_owing::OwedKey::Vpn(key));
                            }
                            moved
                        });
                        let withdrawn: HashSet<_> =
                            labeled_withdraw.iter().map(|key| key.prefix).collect();
                        labeled_announce.retain(|route| {
                            let prefix = route.key().prefix;
                            let moved = withdrawn.contains(&prefix);
                            if !moved {
                                drain_unstaged
                                    .push(super::outbound_owing::OwedKey::Labeled(prefix));
                            }
                            moved
                        });
                        // One path per rule: none is both withdrawn and announced.
                        fs_announce.clear();
                        bgpls_announce.retain(|route| bgpls_withdraw.contains(&route.key()));
                        rtc_announce.retain(|route| rtc_withdraw.contains(&route.key()));
                    }
                    // Keys left unstaged stay owed: a drain re-inserts them,
                    // an ordinary pass marks them, and either way they leave
                    // this pass's reconciliation scope.
                    if !unstaged_prefixes.is_empty() {
                        let prefixes = effective_prefixes.to_mut();
                        for prefix in &unstaged_prefixes {
                            prefixes.remove(prefix);
                        }
                    }
                    if private_unicast {
                        // A held family's routes were not staged.
                        let handled =
                            |prefix: &&Prefix| !self.selection_deferred(prefix_family(prefix));
                        stale_refusals.extend(self::stale_refusals(
                            (self.peer_unexportable.get(&peer))
                                .map(|keys| (keys, self.refused_path_id_max)),
                            peer_add_path_send_limits,
                            effective_prefixes.iter().filter(handled).map(|&prefix| {
                                let key_at =
                                    move |path_id| ExactExportKey::Unicast(prefix, path_id);
                                (prefix_family(&prefix), key_at)
                            }),
                            |key| {
                                matches!(key, ExactExportKey::Unicast(prefix, _)
                                    if effective_prefixes.contains(prefix) && handled(&prefix))
                            },
                            (unicast.announce.iter())
                                .map(|row| ExactExportKey::Unicast(row.prefix, row.path_id)),
                            &mut || self.replacement_checkpoint(false),
                        ));
                    }
                    if let Some(drain) = drain.as_deref_mut() {
                        drain.unstaged.extend(
                            unstaged_prefixes
                                .drain(..)
                                .map(super::outbound_owing::OwedKey::Unicast),
                        );
                        drain.unstaged.append(&mut drain_unstaged);
                    } else if !unstaged_prefixes.is_empty() && !parked_orr_budgeted {
                        self.mark_owed(
                            peer,
                            unstaged_prefixes
                                .drain(..)
                                .map(super::outbound_owing::OwedKey::Unicast),
                        );
                    }
                    // The outbound payload: the group-shared Arc for a covered
                    // member, otherwise this peer's own staged vectors. A shared
                    // member never stages per-peer unicast (grouped + in-sync),
                    // so the locals are empty by construction when it is taken.
                    debug_assert!(
                        shared_unicast.is_none()
                            || (unicast.announce.is_empty()
                                && unicast.next_hop_override.is_empty()),
                        "shared group payload must not coexist with per-peer staged unicast"
                    );
                    super::retire_vec(&mut unicast.policy_filtered, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    self.replacement_capacity(
                        "private_announce",
                        unicast.announce.len(),
                        unicast.announce.capacity(),
                    );
                    self.replacement_capacity(
                        "private_withdraw",
                        unicast.withdraw.len(),
                        unicast.withdraw.capacity(),
                    );
                    self.replacement_checkpoint(true);
                    let shared_unicast_cache_group = shared_unicast.as_ref().and(member_of);
                    let (announce, nh_override_flags): super::update_groups::SharedUnicastPayload =
                        match shared_unicast {
                            Some(shared) => shared,
                            None => (unicast.announce.into(), unicast.next_hop_override.into()),
                        };
                    self.replacement_checkpoint(true);
                    if !announce.is_empty()
                        || !unicast.pcb_otc_blocked.is_empty()
                        || shared_withdraw
                            .as_ref()
                            .is_some_and(|rows| !rows.is_empty())
                        || !unicast.withdraw.is_empty()
                        || !fs_announce.is_empty()
                        || !fs_withdraw.is_empty()
                        || !evpn_announce.is_empty()
                        || !evpn_withdraw.is_empty()
                        || evpn_complete_feed.is_some()
                        || !bgpls_announce.is_empty()
                        || !bgpls_withdraw.is_empty()
                        || !vpn_announce.is_empty()
                        || !vpn_withdraw.is_empty()
                        || !labeled_announce.is_empty()
                        || !labeled_withdraw.is_empty()
                        || !rtc_announce.is_empty()
                        || !rtc_withdraw.is_empty()
                        || self.pending_otc_blocked.contains_key(&peer)
                    {
                        // If a prior initial dump / route-refresh EoR was deferred,
                        // piggyback only convergence-ready families on the successful
                        // dirty resync update so they cannot be starved behind the
                        // resync message on a small queue. Collision-failback holds
                        // stay pending until peer EoRR or the original timer, and
                        // RFC 4684 §6 VPN/EVPN holds until the peer's RT-Constrain
                        // EoR or the hold cap.
                        // EoR piggyback only attaches to *dirty* resyncs (the
                        // dump-deferral pattern). A force-only resync is a
                        // GShut-style outbound-attribute refresh and never
                        // carries pending EoR by definition.
                        let mut pending_eor: Vec<_> = if is_dirty {
                            self.eor_resync_ready(peer)
                        } else {
                            vec![]
                        };
                        if evpn_coverage_required && pending_eor.contains(&(Afi::L2Vpn, Safi::Evpn))
                        {
                            if let Some(seal) = evpn_complete_feed.as_mut() {
                                seal.required_markers |= Self::evpn_admitted_marker_bits(
                                    &[(Afi::L2Vpn, Safi::Evpn)],
                                    &[],
                                );
                            }
                            // Enqueue succeeds before the post-admission coverage
                            // check. Its EVPN terminal needs a later current receipt.
                            pending_eor.retain(|&family| family != (Afi::L2Vpn, Safi::Evpn));
                        }
                        let announced_count = announce.len();
                        let withdrawn_count = unicast.withdraw.len()
                            + shared_withdraw.as_ref().map_or(0, |rows| rows.len());
                        let has_non_unicast_route_payload = !fs_announce.is_empty()
                            || !fs_withdraw.is_empty()
                            || !evpn_announce.is_empty()
                            || !evpn_withdraw.is_empty()
                            || !bgpls_announce.is_empty()
                            || !bgpls_withdraw.is_empty()
                            || !vpn_announce.is_empty()
                            || !vpn_withdraw.is_empty()
                            || !labeled_announce.is_empty()
                            || !labeled_withdraw.is_empty()
                            || !rtc_announce.is_empty()
                            || !rtc_withdraw.is_empty();
                        // Only the ordinary, clean, shared-unicast path may defer
                        // its advertised-state delta walk. Every exception/resync,
                        // regroup, overlay, VPN-bearing, or mixed-family envelope
                        // retains the existing eager prior and authoritative slow
                        // path.
                        let clean_sibling_delta = change_event
                            && !draining
                            && !RELEASING
                            && !resync
                            && self.selection_deferred_any()
                            && member_of.is_some_and(|gid| group_stage.contains_key(&gid))
                            && self.admission_proof_refused(peer)
                            && !self.owes_live_limit_recovery(peer)
                            && self.selection_resync_held(peer)
                            && !self.pending_regroup_baseline.contains_key(&peer);
                        let lazy_group_prior_eligible = !resync
                            && !clean_sibling_delta
                            && shared_unicast_cache_group.is_some()
                            && !has_non_unicast_route_payload
                            && !self.pending_regroup_baseline.contains_key(&peer)
                            && !self.peer_unexportable.contains_key(&peer);
                        // Resolve the optional borrowed stage before deciding whether
                        // eager prior construction may be suppressed. Missing group
                        // identity or staging must take the authoritative slow path.
                        let lazy_group_prior = resolve_lazy_clean_group_prior(
                            lazy_group_prior_eligible,
                            peer,
                            shared_unicast_cache_group,
                            |group_id| {
                                group_stage
                                    .get(&group_id)
                                    .map(|stage| stage.deltas.as_slice())
                            },
                        );
                        let defer_clean_group_prior = lazy_group_prior.is_some();
                        let group_prior = if let Some(gid) = member_of {
                            let mut prior = FastSet::default();
                            // Every reader consults a complete proof before this
                            // prior, and a refused proof leaves a fallback in its
                            // place. Copy the proof only when a refusal could not
                            // be recorded as that fallback.
                            let durable = (is_dirty || is_force)
                                && self.group_recovery_fallback_durable(peer);
                            if is_dirty || is_force {
                                if !durable
                                    && let Some(admitted) = self.pending_group_admitted.get(&peer)
                                {
                                    self.replacement_checkpoint(true);
                                    prior.reserve(admitted.len());
                                    self.replacement_checkpoint(true);
                                    prior.extend(admitted.iter_with_checkpoint(|_| {
                                        self.replacement_checkpoint(false);
                                    }));
                                }
                            } else if !defer_clean_group_prior
                                && let Some(stage) = group_stage.get(&gid)
                            {
                                for delta in &stage.deltas {
                                    self.replacement_checkpoint(false);
                                    if self.clean_group_delta_was_admitted(peer, delta) {
                                        prior.insert(crate::update::ExactExportKey::Unicast(
                                            delta.prefix,
                                            delta.path_id,
                                        ));
                                    }
                                }
                                for delta in &stage.lane_deltas {
                                    self.replacement_checkpoint(false);
                                    if let Some(entry) = &delta.prior
                                        && entry.winner_source == peer
                                        && self.clean_group_route_was_admitted(
                                            peer,
                                            &entry.route,
                                            entry.source_attrs.as_ref(),
                                        )
                                    {
                                        prior.insert(crate::update::ExactExportKey::Unicast(
                                            delta.prefix,
                                            0,
                                        ));
                                    }
                                }
                                for transition in &stage.rs_transitions {
                                    self.replacement_checkpoint(false);
                                    if self.clean_group_route_was_admitted(
                                        peer,
                                        &transition.route,
                                        transition.prior_source_attrs.as_ref(),
                                    ) {
                                        prior.insert(crate::update::ExactExportKey::Unicast(
                                            transition.prefix,
                                            transition.path_id,
                                        ));
                                    }
                                }
                                for (prefix, slots) in &stage.rs_priors {
                                    self.replacement_checkpoint(false);
                                    if slots.as_deref().is_some_and(|slots| {
                                        self.clean_group_prior_was_admitted(peer, slots)
                                    }) {
                                        prior.insert(crate::update::ExactExportKey::Unicast(
                                            *prefix, 0,
                                        ));
                                    }
                                }
                            }
                            if let Some(base) = self.pending_regroup_baseline.get(&peer) {
                                prior.extend(base.unicast.keys().map(|(prefix, path_id)| {
                                    crate::update::ExactExportKey::Unicast(*prefix, *path_id)
                                }));
                                // Only the exact-export gates read VPN prior keys.
                                // They use the proof first, then its refusal fallback.
                                if !durable || !self.pending_group_admitted.contains_key(&peer) {
                                    prior.extend(base.vpn.keys().map(|key| {
                                        #[cfg(test)]
                                        super::slice_timing::record_work("vpn_baseline_prior", 1);
                                        crate::update::ExactExportKey::Vpn(
                                            crate::route::VpnRibRouteKey {
                                                nlri_key: *key,
                                                path_id: 0,
                                            },
                                        )
                                    }));
                                }
                            }
                            prior
                        } else {
                            FastSet::default()
                        };
                        // A refusal can mark the member dirty before it
                        // returns, so read the handover state first.
                        let handed_over = (RELEASING || owing_streamed)
                            && (self.dirty_peers.contains(&peer)
                                || self.force_outbound_peers.contains(&peer));
                        let commit = self
                            .try_send_and_commit_outbound_update_with_group_prior_and_otc_scope(
                                peer,
                                OutboundCommitBatch {
                                    local_sources: unicast.local_sources,
                                    fresh_unicast: release.as_ref().and_then(|page| {
                                        let stage = page.stage.get(&shared_unicast_cache_group?)?;
                                        if !Arc::ptr_eq(&announce, &stage.shared_announce) {
                                            return None;
                                        }
                                        page.proof?.for_member(self, peer)
                                    }),
                                    clean_sibling_delta,
                                    complete: resync.then_some([true; 2]),
                                    otc_blocked: unicast.pcb_otc_blocked,
                                    force_unicast_replay: resend,
                                    staged_departure_group: member_of.filter(|gid| {
                                        RELEASING
                                            && self.source_departure.is_some()
                                            && !resync
                                            && group_stage.contains_key(gid)
                                    }),
                                    unicast_otc_prechecked,
                                    announce_source_exclusion,
                                    shared_group_encode,
                                    exact_export_snapshot: unicast.exact_export_snapshot,
                                    shared_withdraw,
                                    withdraw: unicast.withdraw,
                                    end_of_rib: pending_eor.clone(),
                                    flowspec_announce: fs_announce,
                                    flowspec_withdraw: fs_withdraw,
                                    evpn_announce: evpn_announce.into(),
                                    evpn_withdraw,
                                    evpn_complete_feed,
                                    bgpls_announce,
                                    bgpls_withdraw,
                                    vpn_announce: vpn_announce.into(),
                                    vpn_withdraw,
                                    labeled_announce,
                                    labeled_withdraw,
                                    rtc_announce,
                                    rtc_withdraw,
                                    slot: drain
                                        .as_deref_mut()
                                        .and_then(|drain| drain.slot.take())
                                        .or_else(|| {
                                            resync_operation.as_mut().and_then(
                                                crate::outbound_credit::OutboundOperation::slot,
                                            )
                                        }),
                                    ..OutboundCommitBatch::with_unicast_and_sources(
                                        announce,
                                        nh_override_flags,
                                        unicast.received_source_path_ids,
                                    )
                                },
                                group_prior,
                                shared_unicast_cache_group.map(|group_id| SharedUnicastPrecommit {
                                    group_id,
                                    probe_cache: &mut shared_unicast_probe_cache,
                                    lazy_group_prior,
                                    paced_job: if DRAINING {
                                        super::initial_member_replay::PacedJob::OwedRows
                                    } else if RELEASING {
                                        if release_departure {
                                            super::initial_member_replay::PacedJob::SourceDeparture
                                        } else {
                                            super::initial_member_replay::PacedJob::ReleaseFanout
                                        }
                                    } else {
                                        super::initial_member_replay::PacedJob::GroupedDistribution
                                    },
                                }),
                                member_of.is_none().then_some(effective_prefixes.as_ref()),
                                member_of.and_then(|gid| group_stage.get(&gid)),
                                None,
                            );
                        if commit.is_ok() {
                            self.update_policy_filtered_routes_for_prefixes(
                                peer,
                                &effective_prefixes,
                                &current_policy_filtered_routes,
                            );
                            if let Some(drain) = drain.as_deref_mut() {
                                drain.outcome = Some(Ok(()));
                            }
                            if resync {
                                // Before any marker below: the resync covered
                                // every owed key of the families it enumerated.
                                self.owing_resync_covered(peer);
                                info!(
                                    %peer,
                                    announced = announced_count,
                                    withdrawn = withdrawn_count,
                                    dirty = is_dirty,
                                    force = is_force,
                                    "outbound routes resynced"
                                );
                                let evpn_covered = !evpn_coverage_required
                                    || self
                                        .evpn_resync_data_is_covered(peer, complete_evpn_producer);
                                if is_dirty {
                                    // Other-family markers in this admitted envelope
                                    // are done even if EVPN coverage was rejected.
                                    self.eor_discharged(peer, &pending_eor);
                                    if evpn_covered && !self.selection_resync_held(peer) {
                                        #[cfg(test)]
                                        {
                                            self.dirty_resync_commits += 1;
                                        }
                                        self.dirty_peers.remove(&peer);
                                        self.clear_grouped_member_synced(peer);
                                        self.resync_settles_eor(peer, resync_operation.as_mut());
                                        self.retry_pending_refresh_in(
                                            peer,
                                            resync_operation.as_mut(),
                                        );
                                    } else if evpn_covered {
                                        self.set_selection_partial_caught_up(peer, true);
                                        self.resync_settles_eor(peer, resync_operation.as_mut());
                                    }
                                }
                                // A force request is complete only when every covered
                                // family's data reached its actual admission boundary.
                                if is_force && evpn_covered && !self.selection_resync_held(peer) {
                                    self.finish_forced_resync(peer);
                                    // A forced resync alone held the markers
                                    // a release found behind it.
                                    if is_dirty {
                                        self.refresh_eor_retry(peer);
                                    } else {
                                        self.resync_settles_eor(peer, resync_operation.as_mut());
                                    }
                                }
                                // A forced resync a selection gate held for one
                                // family is caught up for the rest, as at the
                                // other two exits.
                                if is_force
                                    && !is_dirty
                                    && evpn_covered
                                    && self.selection_resync_held(peer)
                                {
                                    self.forced_resync_caught_up(
                                        peer,
                                        false,
                                        resync_operation.as_mut(),
                                    );
                                }
                            }
                        } else if let Err(failure) = commit {
                            commit_refused = true;
                            if let Some(drain) = drain.as_deref_mut() {
                                // The drain re-owes or escalates; it never
                                // takes a pass's dirty path.
                                drain.outcome = Some(Err(failure));
                            } else {
                                // The reservation warning already identified this
                                // parked writer. Live deltas can keep arriving.
                                if !matches!(
                                    failure,
                                    OutboundCommitFailure::Refused(
                                        OutboundCommitRefusal::SelectionGate
                                    )
                                ) || !self.held_policy_retry_parked(peer)
                                {
                                    warn!(%peer, reason = failure.as_str(), "outbound update not sent — marking dirty for resync");
                                }
                                self.defer_unsent_outbound_pass(
                                    peer,
                                    member_of,
                                    group_stage,
                                    &mut deferred_groups,
                                );
                                let owing_credit = super::outbound_owing::owes_refused_rows(
                                    owing_streamed,
                                    failure,
                                );
                                if (RELEASING || owing_credit)
                                    && !handed_over
                                    && self.dirty_peers.contains(&peer)
                                {
                                    // The private stream owns a refused gated envelope even if a
                                    // release page drove the pass. Only one job hands it to resync.
                                    let job = if owing_credit {
                                        PacedJob::OwedRows
                                    } else if release_departure {
                                        PacedJob::SourceDeparture
                                    } else {
                                        PacedJob::ReleaseFanout
                                    };
                                    self.note_paced_fallback(
                                        job,
                                        failure.paced_fallback_cause(),
                                        peer,
                                    );
                                }
                            }
                        }
                    } else {
                        // A blocked path can leave while the paths already sent stay as
                        // they are. Clear the remembered edge for the next block.
                        if member_of.is_none() && self.peer_otc_blocked.contains_key(&peer) {
                            self.reconcile_peer_otc_blocked(peer, &effective_prefixes, Vec::new());
                        }
                        super::retire_vec(&mut unicast.withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut fs_announce, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut fs_withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut evpn_announce, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut evpn_withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut bgpls_announce, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut bgpls_withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut vpn_announce, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut vpn_withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut labeled_announce, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut labeled_withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut rtc_announce, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        super::retire_vec(&mut rtc_withdraw, &mut || {
                            self.replacement_checkpoint(false);
                        });
                        self.replacement_checkpoint(true);
                        drop((announce, nh_override_flags));
                        self.replacement_checkpoint(true);
                        self.update_policy_filtered_routes_for_prefixes(
                            peer,
                            &effective_prefixes,
                            &current_policy_filtered_routes,
                        );
                        if let Some(drain) = drain.as_deref_mut() {
                            drain.outcome = Some(Ok(()));
                        }
                        if resync {
                            self.owing_resync_covered(peer);
                            // Resync triggered but no diff — already in sync.
                            debug!(%peer, "outbound routes unchanged after resync");
                            let evpn_covered = !evpn_coverage_required
                                || self.evpn_resync_data_is_covered(peer, complete_evpn_producer);
                            if is_dirty && evpn_covered && !self.selection_resync_held(peer) {
                                self.dirty_peers.remove(&peer);
                                self.clear_grouped_member_synced(peer);
                                self.resync_settles_eor(peer, resync_operation.as_mut());
                                if !self.dirty_peers.contains(&peer) {
                                    self.retry_pending_refresh_in(peer, resync_operation.as_mut());
                                }
                            } else if is_dirty && evpn_covered {
                                self.resync_settles_eor(peer, resync_operation.as_mut());
                            }
                            if is_force && evpn_covered && !self.selection_resync_held(peer) {
                                self.finish_forced_resync(peer);
                                if is_dirty {
                                    self.refresh_eor_retry(peer);
                                } else {
                                    self.resync_settles_eor(peer, resync_operation.as_mut());
                                }
                            }
                            if resync && evpn_covered && self.selection_resync_held(peer) {
                                self.forced_resync_caught_up(
                                    peer,
                                    is_dirty,
                                    resync_operation.as_mut(),
                                );
                            }
                        }
                    }
                    self.replacement_capacity(
                        "current_policy_filtered",
                        current_policy_filtered_routes.len(),
                        current_policy_filtered_routes.capacity(),
                    );
                    super::retire_policy_filtered_routes_with_readiness(
                        &mut current_policy_filtered_routes,
                        &self.replacement_readiness,
                    );
                    if resync
                        && !commit_refused
                        && !self.resync_pending(peer)
                        && let Some(gid) = member_of
                    {
                        self.retire_unoffered_refusals(peer, gid, None);
                    }
                    if !commit_refused {
                        self.clear_exact_export_rejections(peer, stale_refusals);
                    }
                    super::retire_hash_set(&mut effective_flowspec_rules, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut effective_evpn_keys, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut effective_bgpls_keys, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut effective_l3vpn_keys, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut effective_labeled_keys, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    super::retire_hash_set(&mut effective_rtc_keys, &mut || {
                        self.replacement_checkpoint(false);
                    });
                    if let Cow::Owned(prefixes) = &mut effective_prefixes {
                        super::retire_hash_set(prefixes, &mut || {
                            self.replacement_checkpoint(false);
                        });
                    }
                    self.replacement_checkpoint(true);
                }
                // The release inventory omits withdrawals only the receiver
                // still holds. Keep each skipped diff due across other resyncs.
                if skipped_rebuilds.contains(&true) && !self.dirty_peers.contains(&peer) {
                    self.record_held_rebuilds(peer, skipped_rebuilds);
                }
                self.finish_readiness_owner(installed);
                if let Some(started) = eviction_started {
                    let elapsed = started.elapsed();
                    self.metrics
                        .observe_rib_outbound_eviction_recovery(commit_refused, elapsed);
                    debug!(%peer, commit_refused, elapsed_seconds = elapsed.as_secs_f64(), "owed-row cap eviction recovery built");
                }
                if let (Some(started), Some(slot)) = (
                    paced_member_started,
                    self.paced_member_costs
                        .as_mut()
                        .and_then(|costs| costs.get_mut(&peer)),
                ) {
                    *slot = Some(started.elapsed());
                }
            }
        };
        if fanout_handoff {
            super::with_executor_handoff(distribute_peers);
        } else {
            distribute_peers();
        }
        // Once per pass, not per deferred member: each refresh scans every
        // member's residue.
        if !deferred_groups.is_empty() {
            self.refresh_group_residue_gauge();
        }
        // After the member loop, so an evicted receiver's resync is a unit
        // of the dirty ring and never part of this pass.
        if !draining && !RELEASING {
            self.cap_owed_rows();
        }
        for (peer, basis) in clean_evpn_regroups {
            let started = std::time::Instant::now();
            self.settle_clean_evpn_regroup(peer, &basis);
            // A missed mover's capture is part of its share of this pass:
            // the paced walk budgets the next command from it.
            if let Some(Some(share)) = self
                .paced_member_costs
                .as_mut()
                .and_then(|costs| costs.get_mut(&peer))
            {
                *share += started.elapsed();
            }
        }
        export_memo.detach(&mut self.export_intern);
        // Shared cleanup is owned when it releases inventory: an owned pass,
        // more memoized source attribute sets than staged prefixes (several
        // candidates per prefix, as Add-Path or per-client-best export
        // memoizes, or FlowSpec source sets a resync stages, which the
        // prefix count leaves out), captured admitted keys, or a peer made
        // dirty during the pass (conditional advertisement or a failed send).
        // Up to one memo entry per changed prefix is ordinary pass-sized work.
        let retirement_owned = owned
            || replay_handoff
            || export_memo.len() > best_changed.len().saturating_add(all_affected.len())
            || !speculative_group_admitted.is_empty()
            || !self.dirty_peers.is_empty()
            || !self.force_outbound_peers.is_empty();
        let retire = || {
            let retirement_installed = retirement_owned && self.begin_replacement_readiness();
            // One line per pass that mixes unicast withdrawals and announcements
            // in a group (a failover), so a daemon-level benchmark can count the
            // members on each path without per-pass churn noise.
            #[cfg(feature = "bench-internals")]
            if staged_here
                .values()
                .any(|stage| !stage.shared_withdraw.is_empty() && !stage.shared_announce.is_empty())
            {
                info!(
                    shared_members = bench_grouped_paths.0,
                    per_member_walks = bench_grouped_paths.1,
                    "bench: grouped mixed pass fanout paths"
                );
            }
            if let Some(prefixes) = widened {
                self.replacement_checkpoint(true);
                drop(prefixes);
                self.replacement_checkpoint(true);
            }
            shared_unicast_probe_cache
                .retire_with(&mut || self.replacement_checkpoint_at("retirement", false));
            for (_, mut stage) in staged_here.drain() {
                stage.retire_with(&mut |force| self.replacement_checkpoint_at("retirement", force));
            }
            crate::adj_rib_out::release_hash_map(&mut staged_here, &mut || {
                self.replacement_checkpoint(false);
            });
            // A departure stages one bounded page per delivery unit. Its
            // memos repeat the same shape, so record ordinary passes only.
            #[cfg(feature = "bench-internals")]
            if !(RELEASING && self.source_departure.is_some()) {
                export_memo.record_replacement_capacities(self);
            }
            export_memo.retire_with(&mut || self.replacement_checkpoint_at("retirement", false));
            crate::adj_rib_out::release_hash_map(&mut local_rs_verdicts, &mut || {
                self.replacement_checkpoint(false);
            });
            self.release_speculative_group_admitted_keys(&speculative_group_admitted);
            self.replacement_checkpoint(true);
            self.finish_readiness_owner(retirement_installed);
        };
        if retirement_owned && !release_departure {
            super::with_executor_handoff(retire);
        } else {
            retire();
        }
        #[cfg(feature = "bench-internals")]
        if let Some(done) = capture_pass_done {
            done(
                self.dirty_peers.len(),
                self.pending_group_admitted.bytes(),
                self.pending_group_admitted.peak_bytes(),
            );
        }
        resync_built
    }
}

#[cfg(test)]
impl RibManager {
    /// Call the private shared-cohort transition exactly as the batch
    /// entrypoint does, so tests can pin each guarded precheck and its
    /// attributed cause without widening production visibility.
    pub(in crate::manager) fn apply_batched_group_transition_for_test(
        &mut self,
        source: usize,
        destination: usize,
        members: &[PeerId],
    ) -> (bool, usize) {
        let mut receipt = AuthoritativeTransitionReceipt::default();
        let applied = self.apply_batched_group_transition(
            source,
            destination,
            &mut members.to_vec(),
            None,
            &mut receipt,
        );
        (applied, receipt.destination_ensures)
    }

    /// Drive the private RTBH withdrawal plan against a synthetic receipt,
    /// without widening the production seam's visibility.
    pub(in crate::manager) fn removed_rtbh_withdrawal_counts_for_test(
        &self,
        peer: PeerId,
        withdraw: &[(Prefix, u32)],
    ) -> (Option<[usize; 8]>, Vec<Prefix>) {
        self.removed_rtbh_withdrawal_counts(peer, withdraw)
    }
}

#[cfg(test)]
mod receipt_and_filter_tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use rustbgpd_wire::Ipv4Prefix;
    use tokio::sync::mpsc;

    use super::super::LiveSessionRecord;
    use super::*;
    use crate::test_support::{make_route_with_path_id, peer_v4};

    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 21);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

    fn manager() -> RibManager {
        let (_, rx) = mpsc::channel(1);
        let (_, query_rx) = mpsc::channel(1);
        RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
    }

    /// `PEER`, still waiting for its release, with one admitted IPv4 row, and
    /// a route to that row's prefix.
    fn held_receipt() -> (RibManager, [usize; 8], crate::route::Route) {
        let mut manager = manager();
        let (tx, _) = mpsc::channel(4);
        let receipt = [1, 0, 0, 0, 1, 0, 0, 0];
        let mut record = LiveSessionRecord::test_record(65001, tx);
        record.session_id = 7;
        record.selection_initial_pending = true;
        record.selection_initial_admitted = receipt;
        record.selection_initial_admitted_valid = true;
        manager.outbound_session_ids.insert(peer_v4(PEER), 7);
        manager
            .outbound_peers
            .insert(peer_v4(PEER), record.outbound_tx.clone());
        manager.live_sessions.insert(peer_v4(PEER), vec![record]);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        (
            manager,
            receipt,
            make_route_with_path_id(Prefix::V4(prefix), 0),
        )
    }

    /// A withdrawn prefix gives up its place under the prefix limit unless
    /// the same page announces it again. A row that is not sent to its own
    /// source does not count as announced.
    #[test]
    fn a_reannounced_prefix_frees_no_place_under_the_limit() {
        let (manager, _, route) = held_receipt();
        for (source_exclusion, expected) in [(None, vec![]), (Some(route.peer), vec![route.prefix])]
        {
            let freed = manager.held_admission_pre_limiter_freed(
                peer_v4(PEER),
                &[(route.prefix, 0)],
                std::slice::from_ref(&route),
                source_exclusion,
                None,
                [true, true],
            );
            assert_eq!(freed.into_iter().collect::<Vec<_>>(), expected);
        }
    }

    /// A row that is not sent to its own source leaves the receipt alone.
    #[test]
    fn a_row_kept_from_its_source_does_not_change_the_receipt() {
        let (manager, receipt, route) = held_receipt();
        let source = Some(route.peer);
        let counts = manager.proofless_admitted_counts(
            peer_v4(PEER),
            receipt,
            [false, false],
            &[route],
            &[],
            source,
        );
        assert_eq!(counts, Some(receipt));
    }

    /// Dropping an empty prefix filter keeps the peer's filter for the other
    /// family.
    #[test]
    fn an_emptied_orf_filter_keeps_the_other_family() {
        let mut manager = manager();
        let peer = peer_v4(PEER);
        let mut filter = crate::orf::OrfFilterSet::default();
        filter
            .apply(&[AddressPrefixOrf {
                action: OrfAction::Add,
                match_: OrfMatch::Permit,
                sequence: 1,
                min_len: 0,
                max_len: 0,
                prefix: Some(Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                    "2001:db8::".parse().unwrap(),
                    32,
                ))),
            }])
            .unwrap();
        let filters = HashMap::from([(V4, crate::orf::OrfFilterSet::default()), (V6, filter)]);
        manager.peer_orf_filters.insert(peer, filters);
        manager.reap_empty_orf_filter(peer, V4);
        let left: Vec<_> = manager.peer_orf_filters[&peer].keys().collect();
        assert_eq!(left, [&V6]);
    }
}
