//! rustbgpd-rib — RIB data structures
//!
//! Adj-RIB-In per neighbor, managed by a single tokio task.
//! Peer sessions send updates via bounded `mpsc` channel.
//! Queries use embedded `oneshot` for response.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

/// How long an inbound Enhanced Route Refresh window may remain open before
/// unreplayed state is reconciled. Shared by the RIB stale-route owner and the
/// transport max-prefix mirror so both use the same bounded lifecycle.
pub const ERR_REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(5);

/// Per-peer inbound RIB storage.
pub mod adj_rib_in;
/// Per-peer outbound RIB storage.
pub mod adj_rib_out;
/// Global cross-peer path-attribute interning (LAN-336).
pub mod attr_intern;
/// Path-attribute sets with a cached best-path selection summary.
pub mod attr_set;
/// Best-path selection algorithm (RFC 4271 §9.1.2).
pub mod best_path;
/// RFC 9069 Loc-RIB BMP synthesis (UPDATE PDUs + fabricated OPEN).
pub mod bmp_sync;
/// Route flap accounting and internal ownership controls; runtime enablement stays off.
pub mod dampening;
/// Route change event types for broadcast subscribers.
pub mod event;
/// The RIB's published export-policy counter roster (ADR-0136).
pub mod export_roster;
/// The route-bearing maps' hasher aliases.
mod fast_hash;
/// Received `FlowSpec` feasibility against the unicast RIB.
mod flowspec_validation;
/// Per-session bound on route input the RIB has not finished.
pub mod ingest_budget;
/// Owner-scoped leases on controller-injected routes (ADR-0141).
pub mod injection_lease;
/// Loc-RIB: best route per prefix.
pub mod loc_rib;
/// RIB manager task and submodules.
pub mod manager;
/// Per-peer Outbound Route Filtering (ORF) state (RFC 5291 + RFC 5292).
mod orf;
/// Optimal Route Reflection topology graph + SPF engine (RFC 9107).
pub mod orr;
/// Payload-lifetime credit and whole-table operation latches for the route
/// updates the RIB hands to sessions.
pub mod outbound_credit;
/// Opaque neighbor identity keying every per-peer RIB structure.
pub mod peer_id;
/// Family-split prefix-trie map backing the compact prefix-keyed RIB indexes.
mod prefix_map;
/// Route and `FlowSpec` route data types.
pub mod route;
/// Slab storage for route bodies behind `u32` handles (LAN-335).
mod slab;
/// `SRv6` service SID eligibility before selection and export.
mod srv6;
/// Shared unit-test fixtures (canonical test route builders).
#[cfg(test)]
mod test_support;
/// RIB update messages and outbound route structures.
pub mod update;

pub use attr_intern::AttrInternTable;
pub use attr_set::{AttrSet, SelectionSummary};
pub use best_path::{
    BestPathReason, MultipathEligibility, ValidationRanking, best_path_cmp,
    best_path_reason_detail, multipath_eligibility, multipath_equal,
};
pub use event::{EvpnRouteEvent, EvpnRouteEventHistoryPage, RouteEvent, RouteEventType};
/// Shared with transport's address-keyed outbound maps.
pub use fast_hash::AddrHasher;
pub use loc_rib::{LocRib, evpn_stale_rank, evpn_tiebreak_simple, vpn_tiebreak};
pub use manager::RibManager;
pub use manager::{
    ConditionEntryStatus, ConditionalAdvertiseIf, ConditionalAdvertisement,
    ConditionalAdvertisementCapture, ConditionalAdvertisementSet, ConditionalAdvertisementStatus,
};
#[cfg(feature = "bench-internals")]
pub use manager::{
    DataplanePrefixIndexBenchReceipt, EvpnDataplaneQueryBenchReceipt, EvpnGroupBenchReceipt,
    EvpnPeerBenchReceipt, RecoveryScanReceipt, RecoveryScanSpec,
    bench_evpn_dataplane_generation_query, bench_evpn_dataplane_generation_snapshot,
    bench_recovery_capture_scan,
};
pub use manager::{
    EOR_SOURCE_RETURN_LIMIT, EorGraceConfig, EorGracePeerConfig, EorGraceTarget, FibRestartStatus,
    ReplayComplete, SelectionDeferralConfig, SelectionDeferralWaiterConfig,
};
#[cfg(feature = "bench-internals")]
pub use manager::{SourceDepartureProbe, SourceDepartureSnapshot};
#[cfg(feature = "bench-internals")]
pub use manager::{authoritative_reload_build_pages, source_retirement_policy_deferrals};
#[cfg(feature = "bench-internals")]
pub use orf::bench_orf_filter;
pub use orr::{
    NodeDescriptors, NodeIx, OrrLink, OrrLinkSnapshot, OrrNodeSnapshot, OrrState,
    OrrStatusSnapshot, OrrTopology, OrrVantageStatus, SpfResult,
};
pub use outbound_credit::{OperationLatch, OutboundCharge, OutboundCredit};
pub use peer_id::{PeerEndpoint, PeerId, PeerScope};
pub use route::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FibInstallCandidate,
    FibInstallNextHop, FlowSpecKey, FlowSpecRoute, FlowSpecRouteKey, LabeledRibRoute,
    LabeledRibRouteKey, LocalVpnRoute, NextHopScope, Route, RouteOrigin, RtcRibRoute,
    RtcRibRouteKey, VpnRibRoute, VpnRibRouteKey, requests_route_refresh,
};
pub use srv6::{VpnSidRestoreError, restore_vpn_srv6_sid};
pub use update::{
    AdjRibInRpkiCounts, AdjRibOutCounts, BestPathCandidate, BestRoutesPage, BgpLsRouteQueryKey,
    BmpPeerStats, CONFIGURED_ROUTES_PAGE, DataplaneExactQueryError, DataplanePageError,
    DataplaneVersions, DatasetSwap, EffectiveDistributionMode, EvpnDataplaneRoutesResponse,
    EvpnEsSnapshot, EvpnRecoveryExhaustionCause, EvpnRecoveryReset, EvpnRecoveryResetFn,
    EvpnRecoveryResetOutcome, EvpnRoutePage, EvpnRouteQueryKey, EvpnSessionsSync, ExactBestRoutes,
    ExactExportCandidate, ExactExportEncoder, ExactExportError, ExactExportErrorCode,
    ExactExportKey, ExactExportResult, ExactExportSnapshot, ExactFibInstallCandidates,
    ExplainAdvertisedRoute, ExplainAdvertisedRouteError, ExplainBestPath, ExplainDecision,
    ExplainEvpnExport, ExplainEvpnRoute, ExplainReason, ExportGateStep, ExportGateVerdict,
    ExportPolicyCohortOutcome, ExportPolicyCounters, ExportPolicyRestoreOutcome,
    FibInstallCandidatesPage, FlowSpecRouteQueryKey, FlowSpecValidationStatus,
    GrRetentionFamilyState, GrRetentionPhase, ImportRollbackTeardown, InjectOutcome,
    InjectedRemoval, InstalledExportChain, LabeledRouteQueryKey, LocalEvpnOrigin,
    MRT_SNAPSHOT_CHUNK_BYTES, MrtPeerEntry, MrtSnapshotChunk, MrtSnapshotCursor, MrtSnapshotData,
    NeighborPolicyStats, NeighborRibSnapshot, NeighborRibSnapshotResponse,
    OUTBOUND_PREFIX_LIMIT_REACHED, OrrExplainCandidate, OrrLinkQueryKey, OrrNodeQueryKey,
    OutboundConvergence, OutboundPrefixLimitConfig, OutboundPrefixLimitFamilyState,
    OutboundPrefixLimitOwner, OutboundPrefixLimitPair, OutboundPrefixLimitViolation,
    OutboundResyncState, OutboundRouteUpdate, PacedApplyOutcome, PacedMemberCost, PageSource,
    PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt, PeerOutboundState, PeerRetention,
    PlannedGroupability, ReceivedFlowSpecRoute, RetainedEnd, RetainedRows, Rfc1997Export,
    RibCommandError, RibReadinessError, RibReadinessQuery, RibRowFilter, RibRowsPage,
    RibSummaryQuery, RibUpdate, RoutePage, RoutePageError, RoutePageVersion, RouteQueryFilter,
    RouteQueryKey, RouteQueryPlanKind, RouteQueryScope, RouteSourceIdentity, RpkiValidationCounts,
    RtcRouteQueryKey, RuleExclusion, SelectionDeferralPeerFamilyState, SharedGroupEncode,
    SharedWithdrawals, UpdateGroupClassification, UpdateGroupClassifierInput,
    UpdateGroupComparisonDifference, UpdateGroupComparisonMembership, UpdateGroupComparisonVerdict,
    UpdateGroupFamilyImpact, UpdateGroupFingerprint, UpdateGroupImpactPlan,
    UpdateGroupImpactRollup, UpdateGroupPeerComparison, UpdateGroupPeerSnapshot,
    UpdateGroupSnapshot, VersionedPeerGroups, VpnRouteQueryKey, WarmMrtSnapshotBudget,
    WarmMrtSnapshotView, classify_update_group, route_query_key, route_query_key_in,
    route_query_plan_kind,
};
