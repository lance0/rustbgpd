//! The RIB manager's message surface: [`RibUpdate`] from sessions, the API
//! and other daemon tasks, the separate readiness and summary query lanes,
//! and the query, explain, paging and update-group planning types they carry.

use crate::PeerId;
use crate::peer_id::{PeerEndpoint, PeerScope};
use std::any::Any;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use rustbgpd_policy::PolicyChain;
use rustbgpd_rpki::{AspaTable, VrpTable};
use rustbgpd_telemetry::metrics::RibActorTurnKind;
use rustbgpd_wire::{
    AddressPrefixOrf, Afi, BgpRole, EvpnRouteKey, Prefix, RouteRefreshSubtype, RpkiValidation,
    Safi, WhenToRefresh,
};
use tokio::sync::{broadcast, mpsc, oneshot};

pub use rustbgpd_telemetry::reason_labels::EvpnRecoveryExhaustionCause;

/// Actual execution result from the captured session, not queue admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvpnRecoveryResetOutcome {
    /// The session accepted the guard and completed its reset command.
    Executed,
    /// The lifecycle/session owner refused the captured request.
    Rejected,
}

/// Ask the session lifecycle owner to reset exactly the exhausted generation.
#[derive(Clone, Debug)]
pub struct EvpnRecoveryReset {
    pub peer: PeerId,
    pub session_id: u64,
    /// The outbound channel changes on reconnect even when the actor ID stays
    /// the same. The session validates this token when executing the reset.
    pub outbound: mpsc::Sender<OutboundRouteUpdate>,
    pub cause: EvpnRecoveryExhaustionCause,
    /// The peer whose temporary metadata/key charge refused admission. This
    /// can differ from the initiating peer during a shared metadata resize.
    pub limiting_peer: Option<PeerId>,
    pub attempted_peer_bytes: usize,
    pub attempted_daemon_bytes: usize,
    pub peer_limit_bytes: usize,
    pub daemon_limit_bytes: usize,
}

/// Nonblocking admission to the existing session lifecycle owner. A refused
/// admission stays owned by the RIB and is retried; it is not a reset receipt.
pub type EvpnRecoveryResetFn =
    Arc<dyn Fn(EvpnRecoveryReset, oneshot::Sender<EvpnRecoveryResetOutcome>) -> bool + Send + Sync>;

/// Failure returned by the dedicated, type-narrow RIB readiness lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RibReadinessError {
    /// An actor-owned export-policy transition exceeded its maximum healthy
    /// ownership age, so ordinary RIB work may be wedged behind its fence.
    PolicyTransitionStalled,
    /// Ordinary RIB ingest exceeded the healthy age at a readiness checkpoint.
    IngestStalled,
    /// Synchronous RIB work holding a fixed Loc-RIB count exceeded the healthy age.
    WorkStalled,
    /// Synchronous work that changes selected routes, such as a
    /// selection-deferral release or a graceful-restart sweep, exceeded the
    /// same maximum healthy ownership age, so ordinary RIB work may be wedged
    /// behind it.
    SelectionReleaseStalled,
    /// Source-peer teardown exceeded the maximum healthy ownership age while
    /// collecting affected keys, recomputing selection and distributing changes.
    PeerTeardownStalled,
}

/// Type-narrow readiness queries serviced independently of the general RIB
/// query lane.
///
/// Keeping this channel separate lets the actor prove liveness while an
/// atomic policy transition deliberately fences route queries and mutations
/// behind its terminal commit or fail-closed fallback handoff.
#[derive(Debug)]
pub enum RibReadinessQuery {
    /// Return the last complete Loc-RIB best-path count during a startup release,
    /// or the current count otherwise.
    LocRibCount {
        /// Response channel.
        reply: oneshot::Sender<Result<usize, RibReadinessError>>,
        /// Monotonic stamp taken as the query is handed to the readiness
        /// lane after channel admission. The actor observes the elapsed delta
        /// when it serves the query. This excludes admission wait, prior
        /// peer-manager work, and reply delivery.
        enqueued: std::time::Instant,
    },
}

/// The neighbors with GR/LLGR retention that a snapshot reports besides those
/// it names: a down dynamic neighbor has left the neighbor inventory. Bounded
/// by the number of kept neighbors; no per-route work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedRows {
    /// No others.
    None,
    /// Every one.
    All,
    /// Those at one address; no row is built for another.
    At(IpAddr),
}

/// Operator summaries served at synchronous export-policy checkpoints.
/// Named peers and members of their source and destination update groups
/// retain their command-entry rows. Other peers return current RIB state.
/// Group comparisons use entry memberships and keys when both peers are
/// captured. A comparison involving any other peer reads both live.
#[derive(Debug)]
pub enum RibSummaryQuery {
    /// Snapshot the RIB-owned portion of neighbor state.
    NeighborRibSnapshots {
        /// Requested peers in response order.
        peers: Vec<PeerId>,
        /// Optional update-group comparison.
        comparison: Option<(PeerId, PeerId)>,
        /// Also return rows for neighbors with GR/LLGR retention that
        /// `peers` does not name.
        include_retained: RetainedRows,
        /// Response channel.
        reply: oneshot::Sender<NeighborRibSnapshotResponse>,
    },
}

impl From<RibSummaryQuery> for RibUpdate {
    fn from(query: RibSummaryQuery) -> Self {
        match query {
            RibSummaryQuery::NeighborRibSnapshots {
                peers,
                comparison,
                include_retained,
                reply,
            } => Self::QueryNeighborRibSnapshots {
                peers,
                comparison,
                include_retained,
                reply,
            },
        }
    }
}

/// One published dataset content swap: the live handle and the snapshot it
/// held immediately before the swap.
#[derive(Clone, Debug)]
pub struct DatasetSwap {
    /// The handle installed chains share.
    pub handle: Arc<rustbgpd_policy::datasets::DatasetHandle>,
    /// The content the targets' exports were settled against.
    pub prior: Arc<rustbgpd_policy::datasets::DatasetSnapshot>,
}

/// How export toward one session treats the RFC 1997 well-known communities,
/// from its `interpret_rfc1997` setting and its role.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rfc1997Export {
    /// Setting on: `NO_EXPORT` stops at eBGP, `NO_ADVERTISE` everywhere.
    Enforce,
    /// Setting off: `NO_EXPORT` passes, `NO_ADVERTISE` does not.
    RelayNoExport,
    /// Setting off toward a route-server client: a `NO_ADVERTISE` that came
    /// from another client passes too.
    RelayReceived,
}

impl Rfc1997Export {
    /// Resolve the setting for a session.
    #[must_use]
    pub const fn new(interpret_rfc1997: bool, route_server_client: bool) -> Self {
        match (interpret_rfc1997, route_server_client) {
            (true, _) => Self::Enforce,
            (false, false) => Self::RelayNoExport,
            (false, true) => Self::RelayReceived,
        }
    }
}

/// Canonical, side-effect-free input to update-group eligibility.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the independent runtime update-group predicates"
)]
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpdateGroupClassifierInput {
    /// Fixed when the session task is created; policy changes keep it.
    pub sole_neighbor: bool,
    pub policy_fingerprint: Option<String>,
    pub policy_provenance: Option<String>,
    pub policy_requires_peer_context: bool,
    pub target_is_ebgp: bool,
    pub target_is_rr_client: bool,
    /// Local RFC 9234 role. OTC egress eligibility is a RIB-staging
    /// decision, so groups with different roles must never share a table.
    pub target_local_role: Option<u8>,
    /// RFC 1997 `NO_EXPORT` egress enforcement. A staging gate whose
    /// outcome differs per peer (honor vs transparent), so peers that
    /// differ must never share a staged winner.
    pub interpret_rfc1997: Rfc1997Export,
    pub sendable_families: Vec<(u16, u8)>,
    pub llgr_families: Vec<(u16, u8)>,
    pub add_path_send: bool,
    pub per_client_best: bool,
    pub orr_vantage: Option<IpAddr>,
    pub orf_installed: bool,
    /// ADR-0137: the peer has conditional advertisements attached. The gate's
    /// outcome depends on per-definition applied state that `GroupKey` does
    /// not cover, so attached peers take the per-peer path.
    pub conditional_advertisement: bool,
}

/// Exact runtime grouping key, excluding diagnostics and non-staging families.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the independent fields of the runtime GroupKey"
)]
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpdateGroupFingerprint {
    pub policy_fingerprint: Option<String>,
    pub target_is_ebgp: bool,
    pub target_is_rr_client: bool,
    pub target_local_role: Option<u8>,
    pub interpret_rfc1997: Rfc1997Export,
    pub sendable_ipv4_unicast: bool,
    pub sendable_ipv6_unicast: bool,
    pub sendable_vpnv4: bool,
    pub sendable_vpnv6: bool,
    pub rtc_negotiated: bool,
    /// ADR-0126 Decision 1: RFC 7947 §2.3.2 per-client best-path is a
    /// key dimension for unicast-only sessions — a mitigated group
    /// stages the first *permitted* candidate where a plain group
    /// stages Loc-RIB-best-or-nothing, so the two must never share a
    /// table.
    pub per_client_best: bool,
    pub llgr_families: Vec<(u16, u8)>,
}

/// Stable classifier result shared by live registration and config planning.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum UpdateGroupClassification {
    Groupable(UpdateGroupFingerprint),
    PolicyPeerContext,
    AddPathSend,
    PerClientBest,
    OrrVantage,
    OrfInstalled,
    ConditionalAdvertisement,
    SoleNeighbor,
}

impl UpdateGroupClassification {
    #[must_use]
    pub const fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Groupable(_) => None,
            Self::PolicyPeerContext => Some("policy_peer_context"),
            Self::AddPathSend => Some("add_path_send"),
            Self::PerClientBest => Some("per_client_best"),
            Self::OrrVantage => Some("orr_vantage"),
            Self::OrfInstalled => Some("orf_installed"),
            Self::ConditionalAdvertisement => Some("conditional_advertisement"),
            Self::SoleNeighbor => Some("sole_neighbor"),
        }
    }
}

/// Apply the runtime eligibility precedence without reading or mutating RIB state.
#[must_use]
pub fn classify_update_group(mut input: UpdateGroupClassifierInput) -> UpdateGroupClassification {
    input.sendable_families.sort_unstable();
    input.sendable_families.dedup();
    input.llgr_families.sort_unstable();
    input.llgr_families.dedup();
    let contains = |family| input.sendable_families.contains(&family);
    // The runtime `GroupKey::is_unicast_only` predicate on classifier
    // inputs: at least one unicast family sendable, no VPNv4/VPNv6/RTC.
    let unicast_only = (contains((1, 1)) || contains((2, 1)))
        && !contains((1, 128))
        && !contains((2, 128))
        && !contains((1, 132));
    if input.policy_requires_peer_context {
        UpdateGroupClassification::PolicyPeerContext
    } else if input.add_path_send {
        UpdateGroupClassification::AddPathSend
    } else if input.per_client_best && !unicast_only {
        // ADR-0126 Decision 1: `per_client_best` groups on unicast-only
        // keys (the bit joins the fingerprint below). VPN/RTC
        // participation keeps today's per-peer fallback under the SAME
        // reason string — no new reason surface.
        UpdateGroupClassification::PerClientBest
    } else if input.orr_vantage.is_some() {
        UpdateGroupClassification::OrrVantage
    } else if input.orf_installed {
        UpdateGroupClassification::OrfInstalled
    } else if input.conditional_advertisement {
        UpdateGroupClassification::ConditionalAdvertisement
    } else if input.sole_neighbor {
        UpdateGroupClassification::SoleNeighbor
    } else {
        UpdateGroupClassification::Groupable(UpdateGroupFingerprint {
            policy_fingerprint: input.policy_fingerprint,
            target_is_ebgp: input.target_is_ebgp,
            target_is_rr_client: input.target_is_rr_client,
            target_local_role: input.target_local_role,
            interpret_rfc1997: input.interpret_rfc1997,
            sendable_ipv4_unicast: contains((1, 1)),
            sendable_ipv6_unicast: contains((2, 1)),
            sendable_vpnv4: contains((1, 128)),
            sendable_vpnv6: contains((2, 128)),
            rtc_negotiated: contains((1, 132)),
            per_client_best: input.per_client_best,
            llgr_families: input.llgr_families,
        })
    }
}

/// One established peer in the side-effect-free planner snapshot.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct UpdateGroupPeerSnapshot {
    pub peer: PeerId,
    pub input: UpdateGroupClassifierInput,
    pub classification: UpdateGroupClassification,
    pub runtime_membership: String,
}

#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct UpdateGroupSnapshot {
    pub peers: Vec<UpdateGroupPeerSnapshot>,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
/// Stable relationship between two live update-group memberships.
pub enum UpdateGroupComparisonVerdict {
    Unknown,
    Private,
    Shared,
    Separate,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
/// Stable membership state without internal group identifiers.
pub enum UpdateGroupComparisonMembership {
    Unknown,
    Grouped,
    PolicyPeerContext,
    AddPathSend,
    PerClientBest,
    OrrVantage,
    OrfInstalled,
    SlowPeer,
    ConditionalAdvertisement,
    SoleNeighbor,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
/// Semantic staging input that separates two groupable peers.
pub enum UpdateGroupComparisonDifference {
    ExportPolicy,
    SessionKind,
    RouteReflectorClient,
    LocalRole,
    Rfc1997Mode,
    NegotiatedFamilies,
    /// ADR-0126 Decision 1: the `per_client_best` group-key bit — a
    /// mitigated and an unmitigated group never share a staged table.
    PerClientBest,
    LlgrFamilies,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
/// One actor-owned comparison of two configured peers.
pub struct UpdateGroupPeerComparison {
    pub primary_update_group: String,
    pub verdict: UpdateGroupComparisonVerdict,
    pub primary_membership: UpdateGroupComparisonMembership,
    pub comparison_membership: UpdateGroupComparisonMembership,
    pub differences: Vec<UpdateGroupComparisonDifference>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedGroupability {
    Group { id: String },
    Private { reason: String, fingerprint: String },
    Indeterminate { reason: String },
    Absent,
}

impl PlannedGroupability {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Group { id } => id.clone(),
            Self::Private { reason, .. } | Self::Indeterminate { reason } => reason.clone(),
            Self::Absent => "absent".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateGroupFamilyImpact {
    /// The neighbor, scoped to its interface when it has one, so neighbors
    /// sharing a link-local address stay apart.
    pub peer: crate::PeerEndpoint,
    pub afi: u16,
    pub safi: u8,
    pub current: PlannedGroupability,
    pub candidate: PlannedGroupability,
    pub transition: String,
    pub reason: String,
    pub provenance: String,
    pub local_resync: bool,
    pub remote_route_refresh: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateGroupImpactRollup {
    pub affected_peers: u32,
    pub affected_families: u32,
    pub no_op: u32,
    pub regroup: u32,
    pub shared_migration: u32,
    pub private_resync: u32,
    pub indeterminate: u32,
    pub projected_shared_groups: u32,
    pub projected_private_views: u32,
    pub local_resyncs: u32,
    pub remote_route_refreshes: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateGroupImpactPlan {
    pub schema_version: u32,
    pub entries: Vec<UpdateGroupFamilyImpact>,
    pub rollup: UpdateGroupImpactRollup,
    pub capacity_class: String,
    pub capacity_basis: String,
}

#[cfg(test)]
mod update_group_classifier_tests {
    use super::*;

    fn input() -> UpdateGroupClassifierInput {
        UpdateGroupClassifierInput {
            sole_neighbor: false,
            policy_fingerprint: Some("permit-all".to_string()),
            policy_provenance: Some("toml_compiled_ir".to_string()),
            policy_requires_peer_context: false,
            target_is_ebgp: false,
            target_is_rr_client: true,
            target_local_role: None,
            interpret_rfc1997: Rfc1997Export::Enforce,
            sendable_families: vec![(2, 1), (1, 1), (1, 1)],
            llgr_families: vec![],
            add_path_send: false,
            per_client_best: false,
            orr_vantage: None,
            orf_installed: false,
            conditional_advertisement: false,
        }
    }

    #[test]
    fn classifier_canonicalizes_families() {
        let UpdateGroupClassification::Groupable(result) = classify_update_group(input()) else {
            panic!("uniform input must group");
        };
        assert!(result.sendable_ipv4_unicast);
        assert!(result.sendable_ipv6_unicast);
    }

    #[test]
    fn classifier_uses_runtime_fallback_precedence() {
        let mut value = input();
        value.policy_requires_peer_context = true;
        value.add_path_send = true;
        value.orf_installed = true;
        assert_eq!(
            classify_update_group(value),
            UpdateGroupClassification::PolicyPeerContext
        );
    }

    #[test]
    fn overlapping_fallbacks_report_the_first_applicable_reason() {
        let mut value = input();
        value.policy_requires_peer_context = true;
        value.per_client_best = true;
        assert_eq!(
            classify_update_group(value),
            UpdateGroupClassification::PolicyPeerContext
        );

        let mut value = input();
        value.add_path_send = true;
        value.conditional_advertisement = true;
        assert_eq!(
            classify_update_group(value),
            UpdateGroupClassification::AddPathSend
        );
    }

    #[test]
    fn classifier_golden_groupability_scenarios() {
        let cases: Vec<(&str, UpdateGroupClassifierInput, Option<&str>)> = vec![
            ("uniform", input(), None),
            (
                "rtc_membership",
                UpdateGroupClassifierInput {
                    sendable_families: vec![(1, 132), (1, 128)],
                    ..input()
                },
                None,
            ),
            // ADR-0126 Decision 1: unicast-only per-client-best groups
            // (the bit joins the fingerprint); VPN/RTC participation
            // keeps the per-peer fallback under the unchanged reason.
            (
                "per_client_best_unicast_only",
                UpdateGroupClassifierInput {
                    per_client_best: true,
                    ..input()
                },
                None,
            ),
            (
                "per_client_best_vpn",
                UpdateGroupClassifierInput {
                    per_client_best: true,
                    sendable_families: vec![(1, 1), (1, 128)],
                    ..input()
                },
                Some("per_client_best"),
            ),
            (
                "per_client_best_rtc",
                UpdateGroupClassifierInput {
                    per_client_best: true,
                    sendable_families: vec![(1, 1), (1, 132)],
                    ..input()
                },
                Some("per_client_best"),
            ),
            (
                "orf",
                UpdateGroupClassifierInput {
                    orf_installed: true,
                    ..input()
                },
                Some("orf_installed"),
            ),
            (
                "conditional_advertisement",
                UpdateGroupClassifierInput {
                    conditional_advertisement: true,
                    ..input()
                },
                Some("conditional_advertisement"),
            ),
            (
                "orr",
                UpdateGroupClassifierInput {
                    orr_vantage: Some("192.0.2.9".parse().unwrap()),
                    ..input()
                },
                Some("orr_vantage"),
            ),
            (
                "sole_neighbor",
                UpdateGroupClassifierInput {
                    sole_neighbor: true,
                    ..input()
                },
                Some("sole_neighbor"),
            ),
            (
                "toml_peer_context",
                UpdateGroupClassifierInput {
                    policy_requires_peer_context: true,
                    policy_provenance: Some("toml_compiled_ir".to_string()),
                    ..input()
                },
                Some("policy_peer_context"),
            ),
            (
                "rpol_peer_context",
                UpdateGroupClassifierInput {
                    policy_requires_peer_context: true,
                    policy_provenance: Some("rpol_compiled_ir".to_string()),
                    ..input()
                },
                Some("policy_peer_context"),
            ),
        ];
        for (name, value, expected_reason) in cases {
            let result = classify_update_group(value);
            assert_eq!(result.reason(), expected_reason, "scenario {name}");
        }
    }

    #[test]
    fn per_client_best_key_bit_separates_mitigated_and_plain_groups() {
        let plain = input();
        let mut mitigated = plain.clone();
        mitigated.per_client_best = true;
        assert_ne!(
            classify_update_group(plain),
            classify_update_group(mitigated),
            "a mitigated and an unmitigated group must never share a table (ADR-0126)"
        );
    }

    #[test]
    fn per_client_best_keeps_precedence_around_orf() {
        // ORF still disqualifies a groupable per-client-best key with
        // its own reason (ADR-0126 Decision 1: precedence above the
        // per-client-best arm is unchanged, and the arm itself now
        // passes unicast-only keys through).
        let mut unicast_only = input();
        unicast_only.per_client_best = true;
        unicast_only.orf_installed = true;
        assert_eq!(
            classify_update_group(unicast_only),
            UpdateGroupClassification::OrfInstalled
        );
        // A residually disqualified (VPN) per-client-best peer keeps
        // its historical precedence over ORF.
        let mut vpn = input();
        vpn.per_client_best = true;
        vpn.orf_installed = true;
        vpn.sendable_families = vec![(1, 1), (1, 128)];
        assert_eq!(
            classify_update_group(vpn),
            UpdateGroupClassification::PerClientBest
        );
    }

    #[test]
    fn canonical_fingerprint_ignores_non_key_family_and_provenance() {
        let left = input();
        let mut right = left.clone();
        right.sendable_families.push((25, 70));
        right.policy_provenance = Some("rpol_compiled_ir".to_string());
        assert_eq!(classify_update_group(left), classify_update_group(right));
    }

    #[test]
    fn canonical_fingerprint_separates_rfc9234_local_roles() {
        let mut customer = input();
        customer.target_local_role = Some(BgpRole::Customer.to_u8());
        let mut provider = customer.clone();
        provider.target_local_role = Some(BgpRole::Provider.to_u8());

        assert_ne!(
            classify_update_group(customer),
            classify_update_group(provider),
            "peers with different OTC egress semantics must not share a table"
        );
    }
}

use crate::best_path::BestPathReason;
use crate::event::{EvpnRouteEvent, EvpnRouteEventHistoryPage, RouteEvent};
use crate::route::{
    BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FibInstallCandidate, FlowSpecRoute,
    LabeledRibRoute, LabeledRibRouteKey, Route, RtcRibRoute, RtcRibRouteKey, VpnRibRoute,
    VpnRibRouteKey,
};

/// Last completed receive-side `FlowSpec` validation, or no result yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowSpecValidationStatus {
    /// Receive-side validation is disabled.
    Disabled,
    /// No validation result has completed for this candidate.
    Pending,
    /// Trusted local origination, not received-route RFC validation.
    Local,
    /// All receive-side feasibility checks completed successfully.
    Feasible,
    /// A completed check failed; the candidate remains retained for diagnosis.
    Infeasible,
}

/// One retained received `FlowSpec` candidate and its validation diagnostics.
#[derive(Debug, Clone)]
pub struct ReceivedFlowSpecRoute {
    /// Full candidate, including the received Add-Path identifier.
    pub route: FlowSpecRoute,
    /// Whether this candidate currently owns the selected Loc-RIB entry.
    pub selected: bool,
    /// Last completed result, or `Pending` when none has completed.
    pub validation: FlowSpecValidationStatus,
    /// Stable snake-case failure reason for an infeasible result.
    pub reason: Option<&'static str>,
    /// Whether validation against the current unicast dependencies is pending.
    pub pending: bool,
    /// ADR-0141 lease tag of a locally injected rule, captured with the row.
    pub injection: Option<crate::injection_lease::InjectionTag>,
}

/// Stable identity of one route tested by the exact outbound encoder.
///
/// The key deliberately contains no attributes or next-hop data: it is used
/// to maintain a per-peer rejected overlay alongside the ordinary
/// Adj-RIB-Out identity maps.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExactExportKey {
    /// IPv4/IPv6 unicast prefix plus Add-Path identifier.
    Unicast(Prefix, u32),
    /// RFC 8955/8956 `FlowSpec` identity.
    FlowSpec(crate::route::FlowSpecKey),
    /// RFC 7432 EVPN identity.
    Evpn(EvpnRouteKey),
    /// RFC 9552 BGP-LS identity.
    BgpLs(BgpLsRouteKey),
    /// VPNv4/VPNv6 identity.
    Vpn(VpnRibRouteKey),
    /// Labeled-unicast identity.
    Labeled(LabeledRibRouteKey),
    /// RT-Constrain identity.
    Rtc(RtcRibRouteKey),
}

impl ExactExportKey {
    /// Compact diagnostic identity that never formats peer-controlled NLRI
    /// payloads. The hash is for local correlation only, not a stable API.
    #[must_use]
    pub fn bounded_log_identity(&self) -> String {
        use std::hash::{Hash, Hasher};

        if let Self::Unicast(prefix, path_id) = self {
            return format!("prefix={prefix} path_id={path_id}");
        }
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.hash(&mut hasher);
        let path_id = match self {
            Self::BgpLs(key) => key.path_id,
            Self::Vpn(key) => key.path_id,
            Self::Labeled(key) => key.path_id,
            Self::Rtc(key) => key.path_id,
            Self::Unicast(_, path_id) => *path_id,
            Self::FlowSpec(_) | Self::Evpn(_) => 0,
        };
        format!(
            "family={} path_id={path_id} key_hash={:016x}",
            self.family_label(),
            hasher.finish()
        )
    }

    /// Family NLRI identity without a session-local outbound Add-Path rank.
    ///
    /// Invariant: `RibManager::exact_export_nlri_is_live`
    /// (crates/rib/src/manager/mod.rs) decides liveness per NLRI, ignoring
    /// the path id, to match this normalization. Changing the Add-Path
    /// keying here requires changing that probe too.
    #[must_use]
    pub fn nlri_identity(&self) -> Self {
        self.with_path_id(0)
    }

    /// The key of the same NLRI at another outbound path ID. `FlowSpec` and
    /// EVPN keys have none.
    pub(crate) fn with_path_id(&self, path_id: u32) -> Self {
        match self {
            Self::Unicast(prefix, _) => Self::Unicast(*prefix, path_id),
            Self::FlowSpec(key) => Self::FlowSpec(key.clone()),
            Self::Evpn(key) => Self::Evpn(*key),
            Self::BgpLs(key) => Self::BgpLs(crate::route::BgpLsRouteKey {
                family: key.family,
                nlri: key.nlri.clone(),
                path_id,
            }),
            Self::Vpn(key) => Self::Vpn(crate::route::VpnRibRouteKey {
                nlri_key: key.nlri_key,
                path_id,
            }),
            Self::Labeled(key) => Self::Labeled(crate::route::LabeledRibRouteKey {
                prefix: key.prefix,
                path_id,
            }),
            Self::Rtc(key) => Self::Rtc(crate::route::RtcRibRouteKey {
                nlri: key.nlri,
                path_id,
            }),
        }
    }

    /// Stable low-cardinality family label used by exact-export rejection
    /// metrics. The values are deliberately constrained to the telemetry
    /// allow-list; no NLRI or peer-controlled text enters a label.
    #[must_use]
    pub fn family_label(&self) -> &'static str {
        match self {
            Self::Unicast(Prefix::V4(_), _) => "ipv4_unicast",
            Self::Unicast(Prefix::V6(_), _) => "ipv6_unicast",
            Self::FlowSpec(key) if key.rd.is_some() && key.afi == Afi::Ipv6 => {
                "l3vpn_ipv6_flowspec"
            }
            Self::FlowSpec(key) if key.rd.is_some() => "l3vpn_ipv4_flowspec",
            Self::FlowSpec(key) if key.afi == Afi::Ipv4 => "ipv4_flowspec",
            Self::FlowSpec(_) => "ipv6_flowspec",
            Self::Evpn(_) => "l2vpn_evpn",
            Self::BgpLs(key) if key.family == crate::route::BgpLsFamily::LinkState => "linkstate",
            Self::BgpLs(_) => "linkstate_vpn",
            Self::Vpn(key) if key.afi_safi().0 == Afi::Ipv4 => "l3vpn_ipv4_unicast",
            Self::Vpn(_) => "l3vpn_ipv6_unicast",
            Self::Labeled(key) if key.afi_safi().0 == Afi::Ipv4 => "ipv4_labeled_unicast",
            Self::Labeled(_) => "ipv6_labeled_unicast",
            Self::Rtc(_) => "rtc",
        }
    }
}

/// Borrowed, family-complete input to a session's exact export probe.
///
/// Candidates are already post-policy. The unicast next-hop override is kept
/// beside the route because it is part of the final wire representation.
#[derive(Clone, Copy)]
pub enum ExactExportCandidate<'a> {
    /// IPv4/IPv6 unicast.
    Unicast {
        /// Post-policy route.
        route: &'a Route,
        /// Post-policy next-hop action for this route.
        next_hop_override: Option<&'a rustbgpd_policy::NextHopAction>,
    },
    /// RFC 8955/8956 `FlowSpec`.
    FlowSpec(&'a FlowSpecRoute),
    /// RFC 7432 EVPN.
    Evpn(&'a EvpnRibRoute),
    /// RFC 9552 BGP-LS.
    BgpLs(&'a BgpLsRibRoute),
    /// VPNv4/VPNv6.
    Vpn(&'a VpnRibRoute),
    /// Labeled-unicast.
    Labeled(&'a LabeledRibRoute),
    /// RT-Constrain.
    Rtc(&'a RtcRibRoute),
}

impl ExactExportCandidate<'_> {
    /// Return the canonical Adj-RIB-Out identity for this candidate.
    #[must_use]
    pub fn key(&self) -> ExactExportKey {
        match self {
            Self::Unicast { route, .. } => ExactExportKey::Unicast(route.prefix, route.path_id),
            Self::FlowSpec(route) => ExactExportKey::FlowSpec(route.selection_key()),
            Self::Evpn(route) => ExactExportKey::Evpn(route.key()),
            Self::BgpLs(route) => ExactExportKey::BgpLs(route.key()),
            Self::Vpn(route) => ExactExportKey::Vpn(route.key()),
            Self::Labeled(route) => ExactExportKey::Labeled(route.key()),
            Self::Rtc(route) => ExactExportKey::Rtc(route.key()),
        }
    }
}

/// Bounded machine-readable reason for rejecting an exact export candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExactExportErrorCode {
    /// A structured wire encoder rejected the candidate.
    Encoding,
    /// No usable IPv6 next-hop exists for this session and route.
    MissingIpv6NextHop,
    /// The route needs the session's own IPv4 next hop, and the session runs
    /// over IPv6 without Extended Next Hop, so it has no local IPv4 address.
    MissingIpv4NextHop,
    /// IPv4 unicast or `VPNv4` export requires peer RFC 8950 receive support.
    Ipv4RequiresExtendedNextHop,
    /// The one-route UPDATE exceeds the negotiated message ceiling.
    MessageTooLong,
    /// A labeled-unicast or VPN route binds more than one label, and the peer
    /// has not negotiated the RFC 8277 Multiple Labels Capability.
    MultipleLabelsNotNegotiated,
}

impl ExactExportErrorCode {
    /// Canonical typed observability reason for this failure class.
    #[must_use]
    pub const fn reason(self) -> rustbgpd_telemetry::reason_labels::ExactExportReason {
        use rustbgpd_telemetry::reason_labels::ExactExportReason;
        match self {
            Self::Encoding => ExactExportReason::Encoding,
            Self::MissingIpv6NextHop => ExactExportReason::MissingIpv6NextHop,
            Self::MissingIpv4NextHop => ExactExportReason::MissingIpv4NextHop,
            Self::Ipv4RequiresExtendedNextHop => ExactExportReason::Ipv4RequiresExtendedNextHop,
            Self::MessageTooLong => ExactExportReason::MessageTooLong,
            Self::MultipleLabelsNotNegotiated => ExactExportReason::MultipleLabelsNotNegotiated,
        }
    }

    /// Stable low-cardinality label suitable for metrics and API projection.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.reason().as_str()
    }
}

/// Exact export rejection with a low-cardinality code and bounded detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactExportError {
    code: ExactExportErrorCode,
    // The stable missing_ipv6_next_hop label also covers malformed
    // individual routes. Keep failures that can recur across a whole family
    // distinct without parsing detail.
    ipv6_next_hop_action: Option<&'static str>,
    detail: String,
}

impl ExactExportError {
    const MAX_DETAIL_CHARS: usize = 256;

    /// Construct an error while enforcing the diagnostic cardinality bound.
    #[must_use]
    pub fn new(code: ExactExportErrorCode, detail: impl std::fmt::Display) -> Self {
        let detail = detail
            .to_string()
            .chars()
            .take(Self::MAX_DETAIL_CHARS)
            .collect();
        Self {
            code,
            ipv6_next_hop_action: None,
            detail,
        }
    }

    /// The route's link-local next hop cannot leave its original link.
    /// Keep the same code for counters and export explanations.
    #[must_use]
    pub fn link_local_scope(detail: impl std::fmt::Display) -> Self {
        Self {
            ipv6_next_hop_action: Some(
                "supply a reachable global IPv6 next hop or keep the route on its original link",
            ),
            ..Self::new(ExactExportErrorCode::MissingIpv6NextHop, detail)
        }
    }

    /// The route needs the session's own IPv6 next hop and there is none.
    #[must_use]
    pub fn no_local_ipv6(detail: impl std::fmt::Display) -> Self {
        Self {
            ipv6_next_hop_action: Some("set local_ipv6_nexthop to a usable IPv6 address"),
            ..Self::new(ExactExportErrorCode::MissingIpv6NextHop, detail)
        }
    }

    /// Operator action for a mismatch that can recur across a whole family.
    #[must_use]
    pub fn session_advice(&self) -> Option<&'static str> {
        match self.code {
            ExactExportErrorCode::Ipv4RequiresExtendedNextHop => {
                Some("negotiate Extended Next Hop for this family or supply an IPv4 next hop")
            }
            _ => self.ipv6_next_hop_action,
        }
    }

    /// Stable rejection category.
    #[must_use]
    pub const fn code(&self) -> ExactExportErrorCode {
        self.code
    }

    /// Human-readable detail, bounded to 256 Unicode scalar values.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl std::fmt::Display for ExactExportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for ExactExportError {}

/// Successful exact one-route export probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactExportResult {
    /// Encoded BGP message length including the fixed header.
    pub encoded_len: usize,
    /// Negotiated message ceiling used by the same immutable snapshot.
    pub max_len: usize,
    /// Immutable session export-profile generation used by the probe.
    pub generation: u64,
}

/// Shared by the live transport warning and the export explanation.
pub const IPV6_NEXT_HOP_FALLBACK: &str = "export policy set IPv6 next-hop for classic IPv4 NLRI; \
     requires Extended Next Hop (RFC 8950) — using default next-hop instead";

/// Immutable exact-export view captured once for a whole outbound envelope.
///
/// `as_any` is intentionally part of the contract: the transport must verify
/// that a RIB envelope was probed with its own concrete session profile before
/// using that same profile for live encoding.
pub trait ExactExportSnapshot: Any + Send + Sync {
    /// Stable identity of the encoder/session that produced this snapshot.
    fn owner_id(&self) -> u64;

    /// Monotonic generation of the immutable session export profile.
    fn generation(&self) -> u64;

    /// Does a withdrawal carry a path ID even though the session withholds
    /// announcements for this family? Such families have no `PeerUp` send
    /// limit. Encoders that negotiate Add-Path for them must report it here.
    fn withheld_family_add_path(&self, _family: (Afi, Safi)) -> bool {
        false
    }

    /// Resolve the primary next hop of a staged route for operator reads.
    /// `None` means no wire form is available; retain the staged value.
    fn unicast_wire_next_hop(
        &self,
        _route: &Route,
        _action: Option<&rustbgpd_policy::NextHopAction>,
    ) -> Option<IpAddr> {
        None
    }

    /// Compare unicast next-hop actions under this immutable profile after
    /// route fields compare equal. Failed preparation cannot prove equality.
    /// The default conservatively preserves action distinctions for embedders.
    fn unicast_next_hop_actions_equal(
        &self,
        route: &Route,
        old: Option<&rustbgpd_policy::NextHopAction>,
        new: Option<&rustbgpd_policy::NextHopAction>,
    ) -> bool {
        let _ = route;
        old == new
    }

    /// Probe one post-policy route using the exact live message builder.
    ///
    /// # Errors
    ///
    /// Returns a bounded typed error when preparation or encoding fails, or
    /// when the exact single-route message exceeds the snapshot's negotiated
    /// ceiling.
    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError>;

    /// Probe an ordered batch of post-policy routes. The default preserves
    /// scalar semantics exactly; implementations may override it to share
    /// preparation work within this call. Results must have the same length
    /// and order as `candidates`.
    fn probe_announcements(
        &self,
        candidates: &[ExactExportCandidate<'_>],
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        candidates
            .iter()
            .copied()
            .map(|candidate| self.probe_announcement(candidate))
            .collect()
    }

    /// Probe with synchronous actor checkpoints between individual candidates.
    /// The default brackets the existing batch method, preserving custom batch
    /// implementations. Implementations can override this method to checkpoint
    /// each candidate while keeping whole-call caches and their cleanup.
    /// The callback must not mutate or query the candidate tables.
    fn probe_announcements_with_checkpoint(
        &self,
        candidates: &[ExactExportCandidate<'_>],
        checkpoint: &mut dyn FnMut(),
    ) -> Vec<Result<ExactExportResult, ExactExportError>> {
        checkpoint();
        let results = self.probe_announcements(candidates);
        checkpoint();
        results
    }

    /// Reapply this target snapshot's ceiling and generation to successful
    /// exact probes produced by `source`.
    ///
    /// Implementations must return `None` unless they can prove that both
    /// snapshots produce identical wire bytes for the same candidate after
    /// excluding only the target-owned message ceiling and identity fields.
    /// Probe failures are deliberately not representable here: callers may
    /// reuse only encoded lengths from successful source probes. For a
    /// wire-equivalent source/target pair, acceptance must be monotone in the
    /// encoded length: every value at or below the target's negotiated ceiling
    /// succeeds, and every longer value fails. The returned vector must
    /// preserve the input lengths' cardinality and order.
    fn reuse_successful_probes(
        &self,
        source: &dyn ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        let _ = (source, encoded_lengths);
        None
    }

    /// Reuse successful probes with synchronous actor checkpoints. The default
    /// preserves existing snapshot overrides; implementations may checkpoint
    /// individual lengths while keeping their wire-equivalence proof intact.
    fn reuse_successful_probes_with_checkpoint(
        &self,
        source: &dyn ExactExportSnapshot,
        encoded_lengths: &[usize],
        checkpoint: &mut dyn FnMut(),
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        checkpoint();
        let results = self.reuse_successful_probes(source, encoded_lengths);
        checkpoint();
        results
    }

    /// Concrete type hook used by the owning transport at the trust boundary.
    fn as_any(&self) -> &dyn Any;
}

/// Replaceable owner of immutable exact-export snapshots.
pub trait ExactExportEncoder: Send + Sync {
    /// Stable identity used by transport to reject another session's snapshot.
    fn owner_id(&self) -> u64;

    /// Capture the profile that both RIB precommit and live envelope encoding
    /// must use without observing a mid-envelope runtime change.
    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot>;
}

/// Per-peer post-policy Adj-RIB-Out route counts per AFI/SAFI —
/// the RFC 8671 BMP stat type 15/17 source.
pub type AdjRibOutCounts = HashMap<PeerId, Vec<((Afi, Safi), u64)>>;

/// Exact post-policy Adj-RIB-In path counts by RPKI origin-validation state.
///
/// Each stored `(prefix, path_id)` identity contributes one count, so these
/// gauges remain exact when Add-Path receive is negotiated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RpkiValidationCounts {
    /// Routes whose origin is covered by RPKI data but is not authorized.
    pub invalid: u64,
    /// Routes whose origin and prefix length are authorized by RPKI data.
    pub valid: u64,
    /// Routes with no covering RPKI origin authorization.
    pub not_found: u64,
}

impl RpkiValidationCounts {
    /// Increment the bucket for one stored path identity.
    pub(crate) fn increment(&mut self, state: RpkiValidation) {
        let bucket = match state {
            RpkiValidation::Invalid => &mut self.invalid,
            RpkiValidation::Valid => &mut self.valid,
            RpkiValidation::NotFound => &mut self.not_found,
        };
        *bucket = bucket
            .checked_add(1)
            .expect("Adj-RIB-In RPKI counter overflow");
    }

    /// Decrement the bucket for one removed or reclassified path identity.
    pub(crate) fn decrement(&mut self, state: RpkiValidation) {
        let bucket = match state {
            RpkiValidation::Invalid => &mut self.invalid,
            RpkiValidation::Valid => &mut self.valid,
            RpkiValidation::NotFound => &mut self.not_found,
        };
        *bucket = bucket
            .checked_sub(1)
            .expect("Adj-RIB-In RPKI counter underflow");
    }

    /// Whether every RPKI validation bucket is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.invalid == 0 && self.valid == 0 && self.not_found == 0
    }
}

/// Exact post-policy Adj-RIB-In RPKI counts for every peer and family.
pub type AdjRibInRpkiCounts = HashMap<PeerId, Vec<((Afi, Safi), RpkiValidationCounts)>>;

/// One actor-owned snapshot used by the periodic per-peer BMP statistics tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BmpPeerStats {
    /// Post-policy Adj-RIB-Out counts for RFC 8671 stat types 15/17.
    pub adj_rib_out_post: AdjRibOutCounts,
    /// Post-policy Adj-RIB-In RPKI counts for RFC 9972 stat types 35/36/37.
    /// `None` means no authoritative VRP table has been installed. An empty
    /// map inside `Some` is authoritative and projects as zero for negotiated
    /// IPv4/IPv6 unicast families.
    pub rpki_adj_rib_in_post: Option<AdjRibInRpkiCounts>,
}

/// One peer's export-policy replacement inside a grouped RIB batch.
///
/// A compatible clean cohort commits atomically inside the RIB actor. An
/// ineligible or stale batch instead returns a cleaned-up handoff; the caller's
/// subsequent ordinary per-peer applies are rollback-capable, but are not
/// fleet-wide observationally atomic.
#[derive(Clone)]
pub struct PeerExportPolicyReplacement {
    /// The target peer.
    pub peer: PeerId,
    /// New effective export policy (`None` = permit-all/global fallback resolved already).
    pub export_policy: Option<PolicyChain>,
    /// Only a rollback snapshot with outstanding OLD export work supplies this
    /// witness. It qualifies the receipt, not whether to repair the active peer.
    pub original_registration: Option<ExportRegistration>,
}

/// One outbound registration. A reconnect in the same task reuses its session
/// ID but replaces the queue. A weak sender does not keep that queue open.
#[derive(Clone, Debug)]
pub struct ExportRegistration {
    /// Peer that registered this writer.
    pub peer: PeerId,
    /// The registering manager task's generation.
    pub session_id: u64,
    writer: tokio::sync::mpsc::WeakSender<OutboundRouteUpdate>,
}

impl ExportRegistration {
    /// Capture the writer supplied in this registration's `PeerUp`.
    #[must_use]
    pub fn new(
        peer: PeerId,
        session_id: u64,
        writer: &tokio::sync::mpsc::Sender<OutboundRouteUpdate>,
    ) -> Self {
        Self {
            peer,
            session_id,
            writer: writer.downgrade(),
        }
    }

    /// Check the stable identifiers, which alone do not distinguish reconnects.
    #[must_use]
    pub fn names(&self, peer: PeerId, session_id: u64) -> bool {
        (self.peer, self.session_id) == (peer, session_id)
    }

    /// Compare a live writer without retaining it beyond this synchronous check.
    #[must_use]
    pub fn matches_writer(&self, writer: &tokio::sync::mpsc::Sender<OutboundRouteUpdate>) -> bool {
        self.writer
            .upgrade()
            .is_some_and(|original| original.same_channel(writer))
    }
}

/// The largest per-member cost a paced export-policy walk has measured so
/// far: a member's recompute, and that member's own time in the shared
/// distribution pass. The walk carries it from one
/// [`RibUpdate::ApplyPacedExportPolicies`] reply into the next command.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PacedMemberCost {
    /// Slowest single-member recompute.
    pub recompute: std::time::Duration,
    /// Slowest single member's own time in a command's distribution pass.
    pub pass_share: std::time::Duration,
}

/// Reply to one [`RibUpdate::ApplyPacedExportPolicies`] command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacedApplyOutcome {
    /// Members left unapplied, in caller order; the caller sends them next.
    pub pending: Vec<PeerId>,
    /// Members no longer registered, in caller order: neither applied nor
    /// pending (a reconnect installs the session's accepted chain).
    pub skipped: Vec<PeerId>,
    /// Members this command applied: every sent member that is neither
    /// pending nor skipped, all before the first pending one.
    pub applied: usize,
    /// Applied peers whose supplied original registration matched at commit,
    /// in caller order. Ordinary forward commands collect no evidence.
    pub restored_sessions: Vec<PeerId>,
    /// The walk's cost estimate, updated with this command's measurements;
    /// `None` until a pass has measured an applied member.
    pub cost: Option<PacedMemberCost>,
}

/// One connection boundary within a reused session ID. The session queues
/// the capture before its new `PeerUp`; the RIB alone stamps the generation.
#[derive(Debug, Default)]
pub struct RetainedRedial(pub(crate) OnceLock<usize>);

/// Answer to [`RibUpdate::EndRetainedThrough`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedEnd {
    /// This many retained routes ended; nothing else changed.
    Ended {
        /// Routes removed.
        routes: usize,
    },
    /// No retained route was supplied by the named session or an earlier
    /// one. Nothing changed.
    Nothing,
    /// Some retained route's supplier is not tracked (a family other than
    /// unicast, or an emitter without session identity), so the end would
    /// have to guess. Nothing changed.
    Unproven,
}

/// Ordered acknowledgement for one member of an exact rollback-only export
/// policy batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerExportPolicyRestoreReceipt {
    /// The peer was registered and its prior export policy was restored.
    Restored {
        peer: PeerId,
        /// True only if this member supplied a witness and the writer that
        /// completed the restore was the same registration. A successor can
        /// legitimately be restored without discharging prior OLD work.
        original_matched: bool,
    },
    /// The peer was no longer registered when the rollback batch executed.
    NotFound { peer: PeerId },
    /// The peer is registered and still holds the chain being rolled back:
    /// its restore resyncs its whole table, so the batch left it for a
    /// [`RibUpdate::RestorePacedExportPolicies`] command.
    Deferred { peer: PeerId },
}

impl PeerExportPolicyRestoreReceipt {
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        match self {
            Self::Restored { peer, .. } | Self::NotFound { peer } | Self::Deferred { peer } => {
                *peer
            }
        }
    }
}

/// A completed destination can serve an ordinary batch even when the
/// unfenced comparison already rules out a clean transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationPreparation {
    /// No known mismatch. The fenced commit still checks the live rows.
    Staged,
    /// Keep the staged table, but do not promote another cohort.
    InventoryRejected,
}

/// A forward cohort may release the commit fence once. The next command
/// brings a fresh inventory, not the reservations from the first command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CohortPreparation {
    /// First attempt, eligible to yield to an ordered event.
    Initial(std::num::NonZeroU64),
    /// Finish the unsent suffix, even if another event arrives.
    Resume(std::num::NonZeroU64),
    /// Restore the whole cohort under one fence, retaining the batch for cleanup.
    Restore(std::num::NonZeroU64),
}

impl CohortPreparation {
    /// Batch to settle if the caller cannot consume the prepared table.
    pub(crate) const fn id(self) -> std::num::NonZeroU64 {
        match self {
            Self::Initial(id) | Self::Resume(id) | Self::Restore(id) => id,
        }
    }
}

/// Result of attempting an optimized export-policy cohort transition.
///
/// A whole-cohort handoff is fail-closed: the RIB has removed every uncommitted destination
/// and has not changed any peer policy, group membership, counter, or wire
/// state. The caller must then apply the replacements through one
/// [`RibUpdate::ReplacePeerExportPoliciesAuthoritatively`] batch (or ordinary
/// per-peer [`RibUpdate::ReplacePeerExportPolicy`] commands for genuinely
/// single-peer operations).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportPolicyCohortOutcome {
    /// The cohort transition committed atomically.
    Committed,
    /// A prefix committed. Keep every prior and prepare the remaining suffix
    /// before dispatching it once with [`CohortPreparation::Resume`].
    Yielded {
        /// First unsent replacement in the original caller order.
        first: PeerId,
        /// Member to prepare from, excluding the departure at the FIFO head.
        exemplar: PeerId,
    },
    /// These registered peers remain unchanged and require individual admission in caller order.
    CommittedExcept {
        /// Registered peers that still need the ordinary admission writer.
        peers: Vec<PeerId>,
        /// Release this batch's completed preparation after the ordinary walk settles.
        prepared_batch: Option<std::num::NonZeroU64>,
    },
    /// The optimized transition was ineligible or became stale before commit.
    RequiresAuthoritativePerPeerApply {
        /// Release this batch's completed preparation after the authoritative fallback settles.
        prepared_batch: Option<std::num::NonZeroU64>,
    },
}

/// Reply of [`RibUpdate::RestorePeerExportPolicies`]: a rollback restore run
/// as the clean transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportPolicyRestoreOutcome {
    /// The transition committed. One receipt per input member, in rollback
    /// execution order: `Restored`, `NotFound` for a member that was not
    /// registered when the command was accepted, or `Deferred` for a member
    /// the transition handed back for individual admission, which still holds
    /// the chain being rolled back.
    Committed(Vec<PeerExportPolicyRestoreReceipt>),
    /// The transition handed the whole batch back before its commit, as
    /// [`ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply`] does:
    /// no member moved, so the caller follows it with
    /// [`RibUpdate::RestorePeerExportPoliciesAuthoritatively`] once.
    RequiresAuthoritativeRestore,
}

/// Once-per-update-group cell through which the first consuming session task
/// (the elected encoder) publishes its progressively encoded wire chunks so
/// every other member of the group can stream the bytes instead of
/// re-encoding the same shared announce inventory.
///
/// The payload is transport-owned and deliberately opaque here (the same
/// trust-boundary pattern as [`ExactExportSnapshot::as_any`]): the RIB only
/// guarantees that every member envelope of one grouped fanout carries the
/// same cell. Transport downcasts, proves wire-equivalence between its own
/// export profile and the encoder's, and falls back to its ordinary
/// per-session encode when the proof fails.
///
/// The synchronous lock only constructs the empty progressive stream state.
/// Transport installs its terminal guard after election, before the first
/// suspension, and retains it across slice yields. Cancelling the producer
/// future publishes a failed terminal and notifies waiting members: an
/// initialized cell has either a live encoder or a terminal stream.
#[derive(Default)]
pub struct SharedGroupEncode {
    /// First-consumer-initializes cell; losers stream instead of re-encoding.
    pub cell: std::sync::OnceLock<Arc<dyn Any + Send + Sync>>,
}

/// Shared unicast withdrawals; an empty payload retains no allocation.
#[derive(Clone, Default)]
pub struct SharedWithdrawals(Option<Arc<Vec<(Prefix, u32)>>>);

impl SharedWithdrawals {
    pub(crate) fn from_shared(rows: &Arc<Vec<(Prefix, u32)>>) -> Self {
        Self((!rows.is_empty()).then(|| Arc::clone(rows)))
    }

    /// The immutable withdrawal inventory, empty when no shared owner is needed.
    #[must_use]
    #[inline]
    pub fn as_slice(&self) -> &[(Prefix, u32)] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    pub(crate) fn as_shared(&self) -> Option<&Arc<Vec<(Prefix, u32)>>> {
        self.0.as_ref()
    }
}

impl From<Arc<Vec<(Prefix, u32)>>> for SharedWithdrawals {
    fn from(rows: Arc<Vec<(Prefix, u32)>>) -> Self {
        Self((!rows.is_empty()).then_some(rows))
    }
}

impl std::ops::Deref for SharedWithdrawals {
    type Target = [(Prefix, u32)];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

/// RFC 7947 control rule classes one member skips in a shared unicast
/// announce payload ([`OutboundRouteUpdate::announce_rules`]).
///
/// The RIB interns each distinct set of route-server control communities on
/// a shared clean policy transition as a rule id and decides, per member,
/// which rules it must not receive from the shared rows. Rule `0` marks a
/// row that carries no control community and is never excluded. Transport
/// only reads the ids; it never evaluates control communities itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleExclusion {
    every_rule: bool,
    words: Vec<u64>,
}

impl RuleExclusion {
    /// Excludes every nonzero rule: the member takes those rows elsewhere.
    #[must_use]
    pub fn every_rule() -> Self {
        Self {
            every_rule: true,
            words: Vec::new(),
        }
    }

    /// Whether rows of `rule` are skipped.
    #[must_use]
    #[inline]
    pub fn excludes(&self, rule: u32) -> bool {
        rule != 0
            && (self.every_rule
                || self
                    .words
                    .get(rule as usize / 64)
                    .is_some_and(|word| word & (1 << (rule % 64)) != 0))
    }

    pub(crate) fn set(&mut self, rule: u32, excluded: bool) {
        debug_assert!(rule != 0 && !self.every_rule);
        let index = rule as usize / 64;
        if self.words.len() <= index {
            if !excluded {
                return;
            }
            self.words.resize(index + 1, 0);
        }
        if excluded {
            self.words[index] |= 1 << (rule % 64);
        } else {
            self.words[index] &= !(1 << (rule % 64));
        }
    }
}

/// Routes to be sent outbound to a peer.
#[derive(Default)]
pub struct OutboundRouteUpdate {
    /// Exact session export snapshot used to preflight every announcement in
    /// this envelope. Transport rejects an envelope whose snapshot is absent
    /// or belongs to another encoder implementation.
    pub exact_export_snapshot: Option<Arc<dyn ExactExportSnapshot>>,
    /// Optional source peer omitted from the shared unicast or VPN announce view.
    /// Set by preflighted shared group fanout when transport-side exclusion
    /// is exactly equivalent to materializing the member's split-horizon
    /// view.
    pub announce_source_exclusion: Option<PeerId>,
    /// RFC 7947 control rule id of each `announce` row, parallel to it, on a
    /// shared clean policy transition. Empty means every row is rule `0`.
    pub announce_rules: Arc<Vec<u32>>,
    /// The rules this member skips in `announce`, decided by the RIB. `None`
    /// skips nothing.
    pub announce_rule_exclusion: Option<Arc<RuleExclusion>>,
    /// Routes to announce to this peer. `Arc`-shared so an update-group
    /// fanout enqueues ONE staged announce vector to every in-sync
    /// member instead of cloning the `Route` shells per member
    /// (transport only ever reads it). Retaining the vector's allocation
    /// also avoids copying its rows when the payload becomes shared.
    pub announce: Arc<Vec<Route>>,
    /// Withdrawals an update-group fanout stages once for every member,
    /// `Arc`-shared so a stalled member pins the group's vector rather than
    /// its own copy. Empty payloads retain no shared owner. Sent in the
    /// unicast withdraw phase, before `withdraw`.
    pub shared_withdraw: SharedWithdrawals,
    /// Withdrawn routes with their path IDs. For non-Add-Path peers,
    /// `path_id` is always 0.
    pub withdraw: Vec<(Prefix, u32)>,
    /// End-of-RIB markers to send for these families after the route updates.
    pub end_of_rib: Vec<(Afi, Safi)>,
    /// Explicit one-peer replay completion; present only on its terminal envelope.
    pub replay: Option<Arc<rustbgpd_bmp::BmpReplay>>,
    /// RFC 7313 route-refresh demarcation markers to emit around the update.
    /// `BoRR` markers are sent before route payloads; `EoRR` markers after.
    pub refresh_markers: Vec<(Afi, Safi, RouteRefreshSubtype)>,
    /// Per-route next-hop override from export policy. Parallel to `announce` —
    /// `next_hop_override[i]` applies to `announce[i]`. Shared alongside it.
    pub next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    /// `FlowSpec` routes to announce (RFC 8955).
    pub flowspec_announce: Vec<FlowSpecRoute>,
    /// `FlowSpec` rules to withdraw.
    pub flowspec_withdraw: Vec<crate::route::FlowSpecKey>,
    /// EVPN routes to announce (RFC 7432).
    pub evpn_announce: Arc<Vec<EvpnRibRoute>>,
    /// EVPN route keys to withdraw.
    pub evpn_withdraw: Vec<EvpnRouteKey>,
    /// BGP-LS routes to announce (RFC 9552).
    pub bgpls_announce: Vec<BgpLsRibRoute>,
    /// BGP-LS route keys to withdraw.
    pub bgpls_withdraw: Vec<BgpLsRouteKey>,
    /// VPNv4/VPNv6 routes to announce (RFC 4364 / RFC 4659), shared across
    /// clean group members with an identical source/RT-filtered view.
    pub vpn_announce: Arc<Vec<VpnRibRoute>>,
    /// VPNv4/VPNv6 route keys to withdraw.
    pub vpn_withdraw: Vec<VpnRibRouteKey>,
    /// IPv4/IPv6 labeled-unicast routes to announce (RFC 8277).
    pub labeled_announce: Vec<LabeledRibRoute>,
    /// IPv4/IPv6 labeled-unicast route keys to withdraw.
    pub labeled_withdraw: Vec<LabeledRibRouteKey>,
    /// RT-Constrain routes to announce (RFC 4684).
    pub rtc_announce: Vec<RtcRibRoute>,
    /// RT-Constrain route keys to withdraw.
    pub rtc_withdraw: Vec<RtcRibRouteKey>,
    /// Unicast routes rejected by the pre-commit RFC 9234 OTC egress gate.
    /// Transport publishes the existing per-route metric/event diagnostics
    /// but never attempts to encode these routes.
    pub otc_blocked: Vec<Route>,
    /// Ask the session task to send a ROUTE-REFRESH *request* toward the
    /// peer (RFC 2918) for **every negotiated family**, so the peer
    /// re-advertises its routes. Used by the RIB manager's
    /// outbound-registration failover: the survivor's Adj-RIB-In was
    /// cleared by the superseded session's replacement reset (the
    /// Adj-RIB-In is keyed by peer address, and while superseded the
    /// survivor's stamped `RoutesReceived` are discarded by the
    /// session-identity gate) and must be re-learned from the peer.
    ///
    /// Family selection is deliberately delegated to the session task:
    /// the manager cannot know the receive-side family set, because
    /// `PeerUp` carries only the *sendable* subset (families with a
    /// usable local next-hop), while the refresh repopulates inbound
    /// state — a family negotiated for receive but pruned from the
    /// sendable set must still be refreshed. The session task iterates
    /// its authoritative negotiated set and enforces the Route Refresh
    /// capability; for a peer without the capability the request is
    /// skipped with a warning and inbound state recovers only on the
    /// peer's natural re-advertisement.
    pub request_refresh_all_negotiated: bool,
    /// Encode-once cell shared by every member envelope of one grouped
    /// fanout whose exact-export preflight retained the identical announce
    /// inventory. `None` = ordinary per-session encode.
    pub shared_group_encode: Option<Arc<SharedGroupEncode>>,
    /// How many leading `announce` rows blackhole their prefix (deferral
    /// exempt or carrying BLACKHOLE). An Add-Path receiver's envelope lists
    /// them first and transport sends them in slices of their own, before
    /// any ordinary row, so a peer still holding an RTBH path never sees an
    /// ordinary row replace it ahead of the RTBH path's own announcement.
    /// `0` = no ordering requirement.
    pub exempt_announce: usize,
    /// Private-family rows this envelope holds against its peer's outbound
    /// credit, released when it drops. `None` for an uncharged envelope.
    pub credit: Option<crate::outbound_credit::OutboundCharge>,
    /// The whole-table operation this envelope belongs to; the operation is
    /// live until its last envelope drops. `None` outside one.
    pub latch: Option<Arc<crate::outbound_credit::OperationLatch>>,
}

impl OutboundRouteUpdate {
    /// Every unicast withdrawal in wire order: the shared rows, then this
    /// envelope's own.
    pub fn unicast_withdrawals(&self) -> impl Iterator<Item = &(Prefix, u32)> {
        self.shared_withdraw.iter().chain(&self.withdraw)
    }

    /// The control rule of `announce[index]`.
    #[must_use]
    #[inline]
    pub fn announce_rule(&self, index: usize) -> u32 {
        self.announce_rules.get(index).copied().unwrap_or(0)
    }

    /// Whether `announce[index]` reaches this member: neither its own source
    /// (split horizon) nor a rule the RIB excluded for it.
    #[must_use]
    #[inline]
    pub fn announces(&self, index: usize) -> bool {
        self.announce_source_exclusion != Some(self.announce[index].peer)
            && self
                .announce_rule_exclusion
                .as_deref()
                .is_none_or(|exclusion| !exclusion.excludes(self.announce_rule(index)))
    }
}

/// TEST ONLY: outbound work still owed to one peer
/// ([`RibUpdate::TestQueryPeerOutboundOwed`]).
#[cfg(test)]
#[expect(clippy::struct_excessive_bools, reason = "independent kinds of work")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboundOwed {
    /// The session waits for its turn to register and get its first table.
    pub registering: bool,
    /// A dirty or forced resync is owed.
    pub resync: bool,
    /// Refresh responses deferred behind a live whole-table operation or a
    /// full channel.
    pub refresh: Vec<(Afi, Safi)>,
    /// End-of-RIB markers not yet sent.
    pub end_of_rib: Vec<(Afi, Safi)>,
    /// A whole-table operation is still queued or being sent.
    pub live_operation: bool,
    /// The unicast table is going out in pages.
    pub paged: bool,
    /// Private rows the peer's queued envelopes hold against its credit.
    pub credit_rows: usize,
    /// Owed private-family keys, as `(family, key)` with the key rendered as
    /// the oracles render it, or `None` for a family owed whole: everything
    /// owed now or marked since the previous query of this peer.
    pub owed: Vec<((u16, u8), Option<String>)>,
    /// Keys and whole families still owed at this query, excluding settled log entries.
    pub owed_pending: Vec<((u16, u8), Option<String>)>,
    /// Active marker sweeps (`None`) and their as-yet unread keys.
    pub sweep_unread: std::collections::BTreeSet<((u16, u8), Option<String>)>,
    /// Unicast and EVPN changes still pending after a completed marker sweep.
    pub post_marker_keys: Vec<((u16, u8), String)>,
}

/// Aggregate route-policy evaluation counters for one neighbor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NeighborPolicyStats {
    /// Import policy evaluations that permitted a route.
    pub import_policy_routes_permitted: u64,
    /// Import policy evaluations that denied a route.
    pub import_policy_routes_denied: u64,
    /// Export policy evaluations that permitted a route.
    pub export_policy_routes_permitted: u64,
    /// Export policy evaluations that denied a route.
    pub export_policy_routes_denied: u64,
}

/// Export-policy totals of one neighbor, shared between the peer manager
/// (which owns one per configured or dynamic neighbor, keyed by its full
/// identity: address plus interface for a scoped address) and every session
/// the RIB attaches for it. The RIB adds each batch's tally once per peer, so
/// the totals survive session resets, replacement sessions and reconfigures,
/// and end only when the peer manager deletes the neighbor.
///
/// Runtime state, not configuration: two handles compare equal regardless of
/// contents.
#[derive(Clone, Debug, Default)]
pub struct ExportPolicyCounters(Arc<ExportPolicyCounterBlock>);

#[derive(Debug, Default)]
struct ExportPolicyCounterBlock {
    permitted: std::sync::atomic::AtomicU64,
    denied: std::sync::atomic::AtomicU64,
}

impl ExportPolicyCounters {
    /// Add one batch's export tally (its `export_*` fields).
    pub fn add(&self, tally: NeighborPolicyStats) {
        if tally.export_policy_routes_permitted != 0 {
            self.0
                .permitted
                .fetch_add(tally.export_policy_routes_permitted, Ordering::Relaxed);
        }
        if tally.export_policy_routes_denied != 0 {
            self.0
                .denied
                .fetch_add(tally.export_policy_routes_denied, Ordering::Relaxed);
        }
    }

    /// The totals as export fields of a [`NeighborPolicyStats`].
    #[must_use]
    pub fn snapshot(&self) -> NeighborPolicyStats {
        NeighborPolicyStats {
            export_policy_routes_permitted: self.0.permitted.load(Ordering::Relaxed),
            export_policy_routes_denied: self.0.denied.load(Ordering::Relaxed),
            ..NeighborPolicyStats::default()
        }
    }

    /// Whether both handles share one block.
    #[must_use]
    pub fn same_block(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl PartialEq for ExportPolicyCounters {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ExportPolicyCounters {}

/// Per-term hit-counter snapshot for one installed export chain, captured
/// from the published export roster
/// ([`capture_export`](crate::export_roster::capture_export)).
#[derive(Debug, Clone)]
pub struct ExportPolicyTermHits {
    /// Peer the chain is installed for; `None` = the shared global
    /// fallback chain instance (peers evaluated against the fallback
    /// before any per-peer install).
    pub peer: Option<PeerId>,
    /// Process-wide id of the counter instance
    /// ([`PolicyHitCounters::id`](rustbgpd_policy::PolicyHitCounters::id)):
    /// nonzero, and a new id means the counters restarted.
    pub counter_instance: u64,
    /// Routes evaluated through the chain since install.
    pub evals: u64,
    /// Routes denied by an evaluation error since install (ADR-0103
    /// Decision 4 fail-closed rail).
    pub eval_errors: u64,
    /// Most recent evaluation error, rendered (`None` = no evaluation
    /// has errored since install).
    pub last_error: Option<String>,
    /// Per-term labeled hit counts, in chain walk order.
    pub terms: Vec<rustbgpd_policy::TermHitRow>,
}

/// A local delete's result: whether an entry was removed and, when it was
/// owned, the ADR-0141 owner and generation it held, read in the deleting
/// turn so an audit names the owner a delete or an override removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectedRemoval {
    /// Whether a local entry was removed.
    pub removed: bool,
    /// The removed entry's lease tag; `None` when unowned or not removed.
    pub tag: Option<crate::injection_lease::InjectionTag>,
}

/// Outcome of a local unicast or `FlowSpec` injection, decided against the
/// local Adj-RIB-In rather than Loc-RIB, so a received route that out-selects
/// the local one cannot mask a real replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectOutcome {
    /// No local route had this key.
    Created,
    /// A local route with this key existed with a different payload.
    Replaced,
    /// An identical local route existed; nothing changed.
    Unchanged,
}

/// Who owns a locally-originated EVPN route in `LOCAL_PEER`'s Adj-RIB-In.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalEvpnOrigin {
    /// Injected through `InjectionService::AddEvpnRoute` / removed through
    /// `InjectionService::DeleteEvpnRoute`.
    Api,
    /// Originated and withdrawn by the daemon's own EVPN actors (IMET, local
    /// Type 2, Type 5 IP-VRF, Ethernet Segment Type 1/4).
    Native,
    /// Originated and withdrawn by the daemon's EVPN SVI gateway MAC actor
    /// (`advertise_svi_mac`).
    NativeSvi,
}

impl LocalEvpnOrigin {
    /// True for any daemon-owned EVPN origin (as opposed to API injection).
    #[must_use]
    pub const fn is_native(self) -> bool {
        matches!(self, Self::Native | Self::NativeSvi)
    }
}

/// The injection limit reached at admission, independent of the diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionLimit {
    Owners,
    KeysPerOwner,
    WindowsPerOwner,
    Windows,
}

/// Typed error for API-visible RIB command replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RibCommandError {
    /// Requested RIB object does not exist.
    NotFound(String),
    /// Unexpected RIB command failure.
    Internal(String),
    /// The command conflicts with injection ownership (ADR-0141); nothing
    /// changed. The conflict is the machine-readable reason; the message is
    /// for people.
    FailedPrecondition(crate::injection_lease::LeaseConflict, String),
    /// The command violates a non-lease precondition (for example, an API
    /// add or delete targeting a daemon-originated EVPN route); nothing
    /// changed.
    PreconditionFailed(String),
    /// A bounded resource, such as the live lease owners, is full; nothing
    /// changed.
    ResourceExhausted(InjectionLimit, String),
}

impl From<crate::injection_lease::LeaseRejection> for RibCommandError {
    fn from(rejection: crate::injection_lease::LeaseRejection) -> Self {
        use crate::injection_lease::{
            LeaseConflict, LeaseRejection, MAX_LIVE_OWNERS, MAX_LIVE_WINDOWS,
            MAX_LIVE_WINDOWS_PER_OWNER,
        };
        match rejection {
            LeaseRejection::OwnerCap => Self::ResourceExhausted(
                InjectionLimit::Owners,
                format!("at most {MAX_LIVE_OWNERS} owners can hold a live injection lease"),
            ),
            LeaseRejection::WindowCap => Self::ResourceExhausted(
                InjectionLimit::WindowsPerOwner,
                format!("at most {MAX_LIVE_WINDOWS_PER_OWNER} live mutation windows per owner"),
            ),
            LeaseRejection::TotalWindowCap => Self::ResourceExhausted(
                InjectionLimit::Windows,
                format!("at most {MAX_LIVE_WINDOWS} live mutation windows in total"),
            ),
            LeaseRejection::WindowNotLive => Self::FailedPrecondition(
                LeaseConflict::WindowNotLive,
                "the mutation window is not live for this owner".to_string(),
            ),
        }
    }
}

impl RibCommandError {
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    #[must_use]
    pub fn precondition_failed(message: impl Into<String>) -> Self {
        Self::PreconditionFailed(message.into())
    }
}

impl std::fmt::Display for RibCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message)
            | Self::Internal(message)
            | Self::FailedPrecondition(_, message)
            | Self::PreconditionFailed(message)
            | Self::ResourceExhausted(_, message) => f.write_str(message),
        }
    }
}

impl std::error::Error for RibCommandError {}

/// Failure returned by an export-explain query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainAdvertisedRouteError {
    /// Target peer or selected source path does not exist.
    NotFound(String),
    /// The selected explain mode was not negotiated for the target peer.
    FailedPrecondition(String),
}

impl std::fmt::Display for ExplainAdvertisedRouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message) | Self::FailedPrecondition(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ExplainAdvertisedRouteError {}

/// Stable identity of one unicast path in an Adj-RIB-In.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteSourceIdentity {
    /// Peer that advertised the path.
    pub peer: PeerId,
    /// RFC 7911 inbound path identifier. Zero is a valid identity.
    pub path_id: u32,
}

/// Structured explanation for whether a route would be advertised to a peer.
#[derive(Debug, Clone)]
pub struct ExplainAdvertisedRoute {
    /// Final decision for this peer/prefix.
    pub decision: ExplainDecision,
    /// Target peer address.
    pub peer: PeerId,
    /// Prefix being explained.
    pub prefix: Prefix,
    /// Resolved next-hop if the route would be advertised.
    pub next_hop: Option<IpAddr>,
    /// Add-Path identifier for the advertised route.
    pub path_id: u32,
    /// Effective unicast send limit for this family, even for a denied path.
    /// Zero without Add-Path send; `u32::MAX` means unlimited.
    pub add_path_send_max: u32,
    /// Peer that originated the selected best route.
    pub route_peer: Option<PeerId>,
    /// Adj-RIB-In path ID of the selected unicast route at `route_peer`,
    /// its source identity together with `route_peer`. `None` before the
    /// ladder selects a route, and for other families.
    pub route_path_id: Option<u32>,
    /// Interface of `route_peer` when it is a scoped (IPv6 link-local)
    /// neighbor: a unicast route's recorded source provenance, or the
    /// neighbor's own interface for a VPN or labeled route. `None` for
    /// numbered peers.
    pub route_peer_interface: Option<Arc<str>>,
    /// Selected best route type.
    pub route_type: Option<rustbgpd_policy::RouteType>,
    /// Explanation reasons, in order. Most entries are decisive; stable
    /// aggregate diagnostics may be non-decisive and say so explicitly.
    pub reasons: Vec<ExplainReason>,
    /// Export modifications that would be applied.
    pub modifications: rustbgpd_policy::RouteModifications,
    /// RFC 9107 ORR vantage the target peer is bound to. `None` when
    /// the peer has no *resolved* vantage — non-ORR explains are
    /// byte-for-byte the pre-ORR shape.
    pub orr_vantage: Option<IpAddr>,
    /// Per-vantage candidate ranking behind an ORR explain, best
    /// first — the same candidate set and order distribution would
    /// use. Empty for non-ORR explains.
    pub orr_candidates: Vec<OrrExplainCandidate>,
    /// For a `policy_denied` export-policy stop: one `rpki_<state>` /
    /// `aspa_<state>` code, with the route's state, for each validation
    /// state the deciding statement's match tests. Empty otherwise.
    pub deny_validation: Vec<String>,
    /// Statement-level trace of the export policy chain the dry run
    /// evaluated: one step per policy consulted, with the same fields as
    /// the import explain trace. Empty when no export policy was
    /// evaluated.
    pub statements: Vec<rustbgpd_policy::StatementAttribution>,
    /// The full export gate ladder in the exact order the live export
    /// path evaluates it, one step per gate with a pass/stop verdict.
    /// The single-best unicast and VPN ladders come from a dry-run of
    /// the *same* staging body live distribution uses.
    pub gates: Vec<ExportGateStep>,
    /// Prefix-level gate blocking every new path for this prefix, separate
    /// from the explained candidate's own first stop. `None` when admission
    /// passed or no prefix-level check applied.
    pub prefix_admission: Option<ExportGateStep>,
    /// Update group the target peer's unicast export is staged under,
    /// when grouped (shared staging + per-member source-flip emit).
    /// `None` = per-peer export path.
    pub update_group_id: Option<u64>,
    /// `true` when the decision is `Advertise` but an identical route
    /// already sits in the advertised state (Adj-RIB-Out / group
    /// table), so the live path suppresses re-announcement. `false` on
    /// `Advertise` means the staged route differs and would be sent.
    /// Local send-side state only — remote acceptance is not observable.
    pub already_advertised: bool,
    /// Route Distinguisher for a VPN explain; `None` for unicast.
    pub rd: Option<rustbgpd_wire::RouteDistinguisher>,
    /// Requested Adj-RIB-In identity. `None` preserves the legacy
    /// winner-oriented explanation.
    pub source: Option<RouteSourceIdentity>,
    /// The peer table as of this reply, for rendering its handles and
    /// building continuation cursors after the RIB moves on.
    pub peer_scope: PeerScope,
}

/// A negotiated family a session withholds from export, with the reason.
pub type WithheldFamily = ((Afi, Safi), ExactExportErrorCode);

/// Export state of one locally injected unicast route toward one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteExportDisposition {
    /// The route sits in the peer's Adj-RIB-Out: committed to its outbound
    /// path. Remote receipt is not observable.
    Committed,
    /// The route is not exported to this peer.
    Withheld,
    /// Export has not settled: selection, an ORF gate or outbound delivery is
    /// still outstanding.
    Pending,
    /// A managed peer with no session registered for outbound updates, so
    /// nothing is exported to it. Listed only when the query names the
    /// managed peers.
    NotEstablished,
}

/// One peer's export disposition for a locally injected unicast route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRouteExport {
    /// Destination at evaluation time. A registered neighbor can rebind
    /// before the caller renders this row.
    pub peer: IpAddr,
    /// Interface of `peer` when it is a scoped (IPv6 link-local) neighbor,
    /// from its registered session's accepted source context.
    pub peer_interface: Option<Arc<str>>,
    /// The one disposition this peer has.
    pub disposition: RouteExportDisposition,
    /// Bounded reason: empty for `Committed`, otherwise a fixed code such as
    /// `export_policy` or `family_suppressed:missing_ipv6_next_hop`.
    pub reason: String,
    /// Stop code of the export explain ladder behind the reason, when one
    /// applies (the `ExplainAdvertisedRoute` vocabulary).
    pub explain_code: &'static str,
    /// Human-readable detail.
    pub detail: String,
    /// Outbound Add-Path identifier when committed (0 on single-best).
    pub advertised_path_id: u32,
    /// [`ExplainAdvertisedRoute::deny_validation`] when `explain_code` is
    /// `policy_denied`; empty otherwise.
    pub deny_validation: Vec<String>,
}

/// A destination of an export walk: the peer address and, for a scoped
/// (IPv6 link-local) neighbor, its interface. Walks list destinations in
/// this tuple's order.
pub type ExportDestination = (IpAddr, Option<Arc<str>>);

/// The rows one page lists for one queried local route key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRouteExports {
    /// Index of the key in the query's keys.
    pub key: usize,
    /// Whether a local route had this key when this page read it. `false`
    /// carries no rows. A resumed walk's version check also ensures the key
    /// had no route on the first page, but not in between.
    pub found: bool,
    /// Rows for this key on this page, in destination order. A key whose
    /// rows continue on the next page is listed there again.
    pub peers: Vec<PeerRouteExport>,
}

/// One page of an export walk over one or more local route keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteExportPage {
    /// Keys this page lists, in query order.
    pub routes: Vec<LocalRouteExports>,
    /// Where the next page resumes; `None` when the walk is complete.
    pub next: Option<RouteExportCursor>,
    /// State this page was read from; a later page resumes only while it
    /// is unchanged.
    pub version: RouteExportVersion,
}

/// Position of an export walk: the index of the next key to list and, when
/// that key's rows already began, the last destination listed for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteExportCursor {
    /// Index into the query's keys.
    pub key: usize,
    /// Resume this key after this destination; `None` starts the key.
    pub after: Option<ExportDestination>,
}

/// Process-local consistency fence for a paged [`RouteExportPage`] walk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteExportVersion {
    /// Generation of the outbound peer roster; it advances whenever a peer
    /// registers for or leaves outbound updates, so a flap advances it too.
    pub roster: u64,
    /// Fingerprint of every queried key's local route: absent, or its next
    /// hops, attributes and validation states. Content, not identity:
    /// removing a route and restoring identical content leaves it unchanged.
    pub route: u64,
    /// Export-policy state of the registered peers: the installed chains'
    /// change version, the generations of the datasets they and the peers'
    /// attached conditional-advertisement `advertise_policy` chains read and
    /// of their sessions' exact export encoders, and the generation of their
    /// other export settings (outbound prefix limits, conditional
    /// advertisement, peer group, Add-Path send limits, sendable families
    /// and ORF state).
    pub policy: u64,
    /// Fingerprint of the managed peers the query named; 0 when it named
    /// none.
    pub managed: u64,
}

/// Why a [`RouteExportPage`] was not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteExportPageError {
    /// A resumed walk's route content changed (or a route appeared or was
    /// removed), the outbound peer roster changed, the peers' export policy
    /// or another export setting changed or the named managed peers differ
    /// since its first page; or, on any page, a dataset the policy reads or
    /// a session's export encoder profile changed while the page's rows
    /// were evaluated.
    Invalidated,
}

/// Outcome of explicit RFC 9819 cross-route Argument inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Srv6ArgumentStatus {
    /// The caller-selected companion supplies the Argument.
    Composed,
    /// RFC 9819 section 3.3 prescribes only the IMET Locator and Function.
    LocFuncOnly,
    /// Both routes advertise nonzero, unequal Argument lengths.
    Conflict,
    /// Required route or valid SID information is unavailable.
    Unavailable,
    /// More than one interpretation remains; no SID was chosen.
    Ambiguous,
}

/// One explicit companion read atomically with the primary EVPN explain.
#[derive(Debug, Clone)]
pub struct ExplainSrv6Argument {
    /// Exact caller-selected Ethernet A-D per ES identity, even when absent.
    pub companion_key: EvpnRouteKey,
    pub companion: Option<EvpnRibRoute>,
    pub scope: RouteQueryScope,
    pub status: Srv6ArgumentStatus,
    pub detail: String,
    pub sid: Option<std::net::Ipv6Addr>,
    pub association: &'static str,
}

/// Bounded exact-key EVPN selection and optional export snapshot.
#[derive(Debug, Clone)]
pub struct ExplainEvpnRoute {
    /// The peer table as of this reply, for rendering its handles after the
    /// RIB moves on.
    pub peer_scope: PeerScope,
    pub key: EvpnRouteKey,
    pub received_from: Option<PeerId>,
    /// Retained accepted source route; absence is not import-rejection history.
    pub received: Option<EvpnRibRoute>,
    /// Installed Loc-RIB route, which may lag current candidates during deferral.
    pub best: Option<EvpnRibRoute>,
    /// Winner of a fresh comparison over currently retained candidates.
    pub selection_best: Option<EvpnRibRoute>,
    /// Requested retained source, or runner-up when the source is the winner/unspecified.
    pub compared: Option<EvpnRibRoute>,
    pub candidate_count: usize,
    /// Decisive comparison of `selection_best` against `compared`; absent without a pair.
    pub reason: Option<crate::best_path::BestPathReason>,
    pub reason_detail: String,
    pub selection_deferred: bool,
    pub export: Option<ExplainEvpnExport>,
    /// Explicit RFC 9819 pair inspection; ordinary route views stay unchanged.
    pub srv6_argument: Option<ExplainSrv6Argument>,
}

/// Current installed-best export eligibility alongside committed send-side state.
#[derive(Debug, Clone)]
pub struct ExplainEvpnExport {
    pub peer: PeerId,
    pub decision: ExplainDecision,
    pub reasons: Vec<ExplainReason>,
    pub gates: Vec<ExportGateStep>,
    pub modifications: rustbgpd_policy::RouteModifications,
    /// Post-policy candidate; absent when a gate or retained encoder rejection stops it.
    pub staged: Option<EvpnRibRoute>,
    /// Committed Adj-RIB-Out state; not proof of remote receipt or acceptance.
    pub advertised: Option<EvpnRibRoute>,
    pub already_advertised: bool,
    pub outbound_dirty: bool,
}

/// Verdict of one export gate for one (route, peer) explain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportGateVerdict {
    /// The route cleared this gate.
    Pass,
    /// This gate stopped the route — nothing past it was evaluated.
    Stop,
    /// The gate does not apply to this peer (e.g. no export policy
    /// configured, no ORF filter installed).
    NotApplicable,
}

impl ExportGateVerdict {
    /// Stable lowercase label used by the API/CLI surfaces.
    ///
    /// The CLI's `gate_verdict_label` maps the proto enum (which adds an
    /// `Unspecified` variant) rather than reusing this across the
    /// client/server boundary — keep the two label sets in sync.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Stop => "stop",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// One rung of the export decision ladder a route traverses toward a
/// peer, in live evaluation order.
#[derive(Debug, Clone)]
pub struct ExportGateStep {
    /// Stable gate name (ladder rung), e.g. `split_horizon`,
    /// `export_policy`, `adj_rib_out`.
    pub gate: &'static str,
    /// Reason code for this step — matches the legacy
    /// `ExplainReason::code` vocabulary where one existed (e.g.
    /// `rr_non_client_to_non_client`, `policy_denied`).
    pub code: &'static str,
    /// Verdict for this gate.
    pub verdict: ExportGateVerdict,
    /// Human-readable detail (which ORF entry semantics, which policy
    /// term decided, the compared advertised state, ...).
    pub detail: String,
}

/// One candidate in an ORR (RFC 9107) advertised-route explanation.
#[derive(Debug, Clone)]
pub struct OrrExplainCandidate {
    /// Adj-RIB-In source peer of this candidate path.
    pub peer: PeerId,
    /// Interface of `peer` when it is a scoped (IPv6 link-local) neighbor,
    /// from the candidate route's recorded source provenance.
    pub peer_interface: Option<Arc<str>>,
    /// Add-Path identifier of the candidate in its Adj-RIB-In.
    pub path_id: u32,
    /// Candidate's `NEXT_HOP` — the input to the vantage cost lookup.
    pub next_hop: IpAddr,
    /// Vantage interior (SPF) cost to `next_hop`. `None` = unknown /
    /// unreachable, ranked least preferred (RFC 9107 §3.1).
    pub cost: Option<u64>,
    /// True for the per-vantage winner (first in ORR best-path order).
    pub selected: bool,
}

/// Final decision for an advertised-route explanation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplainDecision {
    Advertise,
    Deny,
    NoBestRoute,
    UnsupportedFamily,
}

/// One reason in an advertised-route explanation. A reason may be an
/// explicitly labeled aggregate/non-decisive diagnostic.
#[derive(Debug, Clone)]
pub struct ExplainReason {
    pub code: &'static str,
    pub message: String,
}

/// Structured explanation of why a particular route was or was not selected as best.
#[derive(Debug, Clone)]
pub struct ExplainBestPath {
    /// Prefix being explained.
    pub prefix: Prefix,
    /// The best route for this prefix, if one exists. A peer-scoped
    /// explanation with a resolved ORR vantage reports that peer's
    /// reflection-eligible per-vantage best; other explanations report
    /// the ordinary Loc-RIB best.
    pub best: Option<Route>,
    /// First proven ASPA failure on the winner's received path, if any.
    pub best_aspa_invalid_hop: Option<rustbgpd_rpki::AspaInvalidHop>,
    /// Candidates with their comparison against the best route. An ORR
    /// peer scope contains the same split-horizon / reflection-eligible
    /// candidate set as live ORR distribution; other scopes retain every
    /// non-best Adj-RIB-In route for the prefix.
    pub candidates: Vec<BestPathCandidate>,
    /// Peer this explanation was scoped to, when the request named one.
    /// `None` = global Loc-RIB view (the pre-Add-Path explain shape).
    pub peer: Option<PeerId>,
    /// Resolved RFC 9107 ORR vantage used for this peer-scoped
    /// explanation. `None` for the global view, a non-ORR peer, or an
    /// ORR peer whose vantage has no usable SPF result (which falls back
    /// to the ordinary Loc-RIB best).
    pub orr_vantage: Option<IpAddr>,
    /// Peer's Add-Path `send_max` when scoped to a peer (`0` = no
    /// Add-Path send for the family, or global view). When non-zero,
    /// the top `add_path_send_max` gate-permitted candidates by the
    /// effective peer-aware best-path preference get a non-zero
    /// `BestPathCandidate::advertised_path_id`.
    pub add_path_send_max: u32,
    /// The decision step that selected the winner over the runner-up —
    /// the last surviving competitor by best-path order. `None` when
    /// the prefix has no competing path (single-path trivial winner) or
    /// no best route at all.
    pub best_reason: Option<BestPathReason>,
    /// Compared values behind `best_reason`, winner's value first
    /// (e.g. `"local_pref 200 > 100"`). Empty when `best_reason` is
    /// `None`.
    pub best_reason_detail: String,
    /// Whether validation states took part in the ranking. Off means that a
    /// state differing between two paths did not decide between them.
    pub validation_ranking: crate::best_path::ValidationRanking,
    /// The peer table as of this reply, for rendering its handles and
    /// building continuation cursors after the RIB moves on.
    pub peer_scope: PeerScope,
}

/// A candidate route with its comparison result against the best route.
#[derive(Debug, Clone)]
pub struct BestPathCandidate {
    /// The candidate route.
    pub route: Route,
    /// First proven ASPA failure on the candidate's received path, if any.
    pub aspa_invalid_hop: Option<rustbgpd_rpki::AspaInvalidHop>,
    /// Which decision step determined the ordering vs. the best route.
    pub vs_best_reason: BestPathReason,
    /// How this candidate compares to the best route.
    pub vs_best_ordering: std::cmp::Ordering,
    /// When the explain was scoped to a peer with Add-Path send mode
    /// (`add_path_send_max > 0`), non-zero = the outbound Add-Path path
    /// ID this candidate has or would get (a stable key, not a rank);
    /// zero = filtered out by the peer's RFC 5291 §6 refresh gate /
    /// family check / Address-Prefix ORF filter / split-horizon / iBGP
    /// or RFC 4456 route-reflector suppression / the source-route gates
    /// live staging applies (RFC 1997, route-server control, LLGR) /
    /// conditional advertisement / export policy, beyond `send_max`, or
    /// withheld at commit (RFC 9234 OTC egress, outbound prefix limit).
    /// Always zero without Add-Path send (`add_path_send_max == 0`) and
    /// on a global-view explain: such a peer is sent one path at
    /// `path_id = 0` — the Loc-RIB best for an ordinary single-best
    /// peer, the first permitted candidate (possibly non-best) for a
    /// per-client-best peer. `ExplainAdvertisedRoute` answers what
    /// those peers are sent.
    pub advertised_path_id: u32,
    /// Compared values behind `vs_best_reason`, candidate's value
    /// first (e.g. `"local_pref 100 < 200"`).
    pub vs_best_detail: String,
    /// Whether this candidate survives the equal-cost multipath cut
    /// vs the best route (strict / relax-only / not at all).
    pub multipath: crate::best_path::MultipathEligibility,
}

/// A registered peer's installed export chain
/// ([`RibUpdate::QueryInstalledExportChain`]).
#[derive(Debug, Clone)]
pub struct InstalledExportChain {
    /// The compiled IR the live distribution path evaluates, or `None`
    /// when no chain applies.
    pub chain: Option<Arc<rustbgpd_policy::ir::CompiledChain>>,
    /// Interface of the registered session's scoped (IPv6 link-local)
    /// neighbor, `None` for a numbered one, so a caller can check that the
    /// chain belongs to the neighbor its selector named.
    pub peer_interface: Option<Arc<str>>,
}

/// Which table a paged route query ([`RibUpdate::QueryRoutesPage`]) reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteQueryScope {
    /// Adj-RIB-In routes, optionally narrowed to one peer.
    Received {
        /// Optional peer filter; `None` reads all peers.
        peer: Option<PeerId>,
    },
    /// Loc-RIB best routes.
    Best,
    /// Routes advertised to a specific peer (Adj-RIB-Out, or the
    /// synthesized view for an update-grouped member).
    Advertised {
        /// The target peer.
        peer: PeerId,
    },
}

/// A route source's position in a paged listing: its address, then the
/// neighbor's handle. Two neighbors on one link-local address share the
/// address but never the handle, so their rows never share a cursor key.
/// The handle order carries no routing meaning; it only cuts ties. Page
/// tokens carry it as `address@handle`, the handle in hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageSource {
    /// The source's address.
    pub addr: IpAddr,
    /// The source neighbor.
    pub peer: PeerId,
}

impl PageSource {
    /// `peer`'s position, with its address as the peer table has it now.
    #[must_use]
    pub fn of(peer: PeerId) -> Self {
        Self {
            addr: peer.addr(),
            peer,
        }
    }

    /// `peer`'s position, with the address `peer_scope` recorded.
    #[must_use]
    pub fn in_scope(peer: PeerId, peer_scope: &PeerScope) -> Self {
        Self {
            addr: peer_scope.addr(peer),
            peer,
        }
    }
}

impl std::fmt::Display for PageSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{:x}", self.addr, self.peer.to_raw())
    }
}

impl std::str::FromStr for PageSource {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const INVALID: &str = "a page source is `address@handle`";
        let (addr, peer) = value.split_once('@').ok_or(INVALID)?;
        Ok(Self {
            addr: addr.parse().map_err(|_| INVALID)?,
            peer: u64::from_str_radix(peer, 16)
                .ok()
                .and_then(PeerId::from_raw)
                .ok_or(INVALID)?,
        })
    }
}

/// Resume cursor for a paged route query: the identity key of the last
/// route on the previous page. The tuple's derived total order carries
/// no routing meaning; it exists so stable cursors can be cut through
/// the unordered route tables (see the `Ord` note on [`Prefix`]).
pub type RouteQueryKey = (Prefix, PageSource, u32);

/// Identity key of a route within a paged-query scope.
#[must_use]
pub fn route_query_key(route: &Route) -> RouteQueryKey {
    (route.prefix, PageSource::of(route.peer), route.path_id)
}

/// [`route_query_key`] with the source address `peer_scope` recorded, for a
/// cursor built from a page after the RIB has moved on.
#[must_use]
pub fn route_query_key_in(route: &Route, peer_scope: &PeerScope) -> RouteQueryKey {
    (
        route.prefix,
        PageSource::in_scope(route.peer, peer_scope),
        route.path_id,
    )
}

/// Row filter evaluated inside the RIB task during a paged route query.
pub type RouteQueryFilter = Box<dyn Fn(&Route) -> bool + Send + Sync>;

type OrderedRouteQuery = (Option<Afi>, Option<u64>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrefixRouteQuery {
    pub(crate) prefix: Prefix,
    pub(crate) known_total: Option<u64>,
    pub(crate) filter_is_prefix_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteQueryPlan {
    Ordered(OrderedRouteQuery),
    Prefix(PrefixRouteQuery),
    /// An opaque filter that matches only this unicast family.
    Family(Afi),
}

/// Test-facing identity of a paged route filter's registered plan.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteQueryPlanKind {
    Ordered,
    Prefix,
    Family,
}

static ROUTE_QUERY_PLANS: OnceLock<Mutex<HashMap<usize, RouteQueryPlan>>> = OnceLock::new();

struct RouteQueryRegistration {
    filter_identity: AtomicUsize,
}

impl Drop for RouteQueryRegistration {
    fn drop(&mut self) {
        let identity = self.filter_identity.load(Ordering::Relaxed);
        if let Some(registry) = ROUTE_QUERY_PLANS.get() {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&identity);
        }
    }
}

fn route_query_filter_identity(filter: &RouteQueryFilter) -> usize {
    let pointer: *const (dyn Fn(&Route) -> bool + Send + Sync) = &**filter;
    pointer.cast::<()>() as usize
}

/// Build the trusted family-only closure used by the API's ordered continuations.
#[doc(hidden)]
#[must_use = "the filter must be passed to a paged route query"]
pub fn ordered_route_query_filter(
    family: Option<Afi>,
    known_total: Option<u64>,
) -> RouteQueryFilter {
    registered_route_query_filter(
        move |route| {
            family.is_none_or(|family| match family {
                Afi::Ipv4 => matches!(route.prefix, Prefix::V4(_)),
                Afi::Ipv6 => matches!(route.prefix, Prefix::V6(_)),
                _ => false,
            })
        },
        RouteQueryPlan::Ordered((family, known_total)),
    )
}

/// Restrict a paged query to an exact prefix before evaluating its row filter.
#[doc(hidden)]
#[must_use = "the filter must be passed to a paged route query"]
pub fn prefix_route_query_filter(
    prefix: Prefix,
    filter: impl Fn(&Route) -> bool + Send + Sync + 'static,
) -> RouteQueryFilter {
    prefix_route_query_filter_with_total(prefix, filter, None, false)
}

/// Build an exact-prefix filter that carries a continuation page's known total
/// and whether the predicate is only the prefix equality.
#[doc(hidden)]
#[must_use = "the filter must be passed to a paged route query"]
pub fn prefix_route_query_filter_with_total(
    prefix: Prefix,
    filter: impl Fn(&Route) -> bool + Send + Sync + 'static,
    known_total: Option<u64>,
    filter_is_prefix_only: bool,
) -> RouteQueryFilter {
    registered_route_query_filter(
        move |route| route.prefix == prefix && filter(route),
        RouteQueryPlan::Prefix(PrefixRouteQuery {
            prefix,
            known_total,
            filter_is_prefix_only,
        }),
    )
}

/// Mark an opaque paged-query filter as matching only `family`, so a fenced
/// continuation ignores the other family's selection-release edges, as the
/// reply's `releasing` flags do.
#[doc(hidden)]
#[must_use = "the filter must be passed to a paged route query"]
pub fn family_route_query_filter(
    family: Afi,
    filter: impl Fn(&Route) -> bool + Send + Sync + 'static,
) -> RouteQueryFilter {
    registered_route_query_filter(filter, RouteQueryPlan::Family(family))
}

fn registered_route_query_filter(
    matches: impl Fn(&Route) -> bool + Send + Sync + 'static,
    plan: RouteQueryPlan,
) -> RouteQueryFilter {
    let registration = Arc::new(RouteQueryRegistration {
        filter_identity: AtomicUsize::new(0),
    });
    let keep_registered = Arc::clone(&registration);
    let filter: RouteQueryFilter = Box::new(move |route| {
        let _ = &keep_registered;
        matches(route)
    });
    let identity = route_query_filter_identity(&filter);
    registration
        .filter_identity
        .store(identity, Ordering::Relaxed);
    let replaced = ROUTE_QUERY_PLANS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(identity, plan);
    debug_assert!(
        replaced.is_none(),
        "live route-query filter identity reused"
    );
    filter
}

fn route_query_plan(filter: &RouteQueryFilter) -> Option<RouteQueryPlan> {
    ROUTE_QUERY_PLANS
        .get()?
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&route_query_filter_identity(filter))
        .copied()
}

/// The registered plan kind for `filter`, for API-level wiring tests.
#[doc(hidden)]
#[must_use]
pub fn route_query_plan_kind(filter: &RouteQueryFilter) -> Option<RouteQueryPlanKind> {
    match route_query_plan(filter)? {
        RouteQueryPlan::Ordered(_) => Some(RouteQueryPlanKind::Ordered),
        RouteQueryPlan::Prefix(_) => Some(RouteQueryPlanKind::Prefix),
        RouteQueryPlan::Family(_) => Some(RouteQueryPlanKind::Family),
    }
}

pub(crate) fn ordered_route_query(filter: &RouteQueryFilter) -> Option<OrderedRouteQuery> {
    match route_query_plan(filter)? {
        RouteQueryPlan::Ordered(query) => Some(query),
        RouteQueryPlan::Prefix(_) | RouteQueryPlan::Family(_) => None,
    }
}

pub(crate) fn prefix_route_query_plan(filter: &RouteQueryFilter) -> Option<PrefixRouteQuery> {
    match route_query_plan(filter)? {
        RouteQueryPlan::Prefix(query) => Some(query),
        RouteQueryPlan::Ordered(_) | RouteQueryPlan::Family(_) => None,
    }
}

/// The one unicast family a paged query's filter can match, when its
/// builder registered one; `None` when it may match both.
pub(crate) fn route_query_family(filter: &RouteQueryFilter) -> Option<Afi> {
    match route_query_plan(filter)? {
        RouteQueryPlan::Ordered((family, _)) => family,
        RouteQueryPlan::Prefix(PrefixRouteQuery {
            prefix: Prefix::V4(_),
            ..
        }) => Some(Afi::Ipv4),
        RouteQueryPlan::Prefix(PrefixRouteQuery {
            prefix: Prefix::V6(_),
            ..
        }) => Some(Afi::Ipv6),
        RouteQueryPlan::Family(family) => Some(family),
    }
}

/// Seek to the requested family without turning its first prefix into an exclusive cursor.
pub(crate) fn route_query_start_prefix(
    after: Option<RouteQueryKey>,
    family: Option<Afi>,
) -> Option<Prefix> {
    let start = (family == Some(Afi::Ipv6)).then(|| {
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            0,
        ))
    });
    after.map(|cursor| cursor.0).max(start)
}

#[cfg(test)]
mod ordered_route_query_filter_tests {
    use super::*;

    #[test]
    fn metadata_is_factory_only_and_scoped_to_each_live_closure() {
        let filter = ordered_route_query_filter(Some(Afi::Ipv4), Some(7));
        let all_routes = ordered_route_query_filter(None, Some(11));
        assert_eq!(
            ordered_route_query(&filter),
            Some((Some(Afi::Ipv4), Some(7)))
        );
        assert_eq!(ordered_route_query(&all_routes), Some((None, Some(11))));
        drop(filter);
        assert_eq!(ordered_route_query(&all_routes), Some((None, Some(11))));

        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        let exact = prefix_route_query_filter(prefix, |_| true);
        assert_eq!(
            prefix_route_query_plan(&exact).map(|q| q.prefix),
            Some(prefix)
        );
        assert_eq!(ordered_route_query(&exact), None);
        assert!(prefix_route_query_plan(&all_routes).is_none());
        let ordinary: RouteQueryFilter = Box::new(|_: &Route| true);
        assert_eq!(ordered_route_query(&ordinary), None);
        assert!(prefix_route_query_plan(&ordinary).is_none());
    }

    /// The family a fenced received walk masks release edges by.
    #[test]
    fn each_plan_names_the_family_its_filter_can_match() {
        let v6 = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            0,
        ));
        let opaque = family_route_query_filter(Afi::Ipv6, |_| true);
        assert_eq!(route_query_family(&opaque), Some(Afi::Ipv6));
        assert_eq!(ordered_route_query(&opaque), None);
        assert!(prefix_route_query_plan(&opaque).is_none());
        let exact = prefix_route_query_filter(v6, |_| true);
        assert_eq!(route_query_family(&exact), Some(Afi::Ipv6));
        let ordered = ordered_route_query_filter(Some(Afi::Ipv4), None);
        assert_eq!(route_query_family(&ordered), Some(Afi::Ipv4));
        let both = ordered_route_query_filter(None, None);
        assert_eq!(route_query_family(&both), None);
        let unregistered: RouteQueryFilter = Box::new(|_: &Route| true);
        assert_eq!(route_query_family(&unregistered), None);
    }

    #[test]
    fn registration_drop_removes_its_registry_entry() {
        let identity = usize::MAX;
        let registry = ROUTE_QUERY_PLANS.get_or_init(|| Mutex::new(HashMap::new()));
        let replaced = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(identity, RouteQueryPlan::Ordered((None, Some(1))));
        assert_eq!(replaced, None);

        drop(RouteQueryRegistration {
            filter_identity: AtomicUsize::new(identity),
        });
        assert!(
            !registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&identity)
        );
    }
}

/// Row filter evaluated inside the RIB task while copying one non-unicast
/// Loc-RIB table (EVPN, BGP-LS, VPN, labeled-unicast, RT-Constrain,
/// `FlowSpec`). `None` copies every row.
///
/// The listing RPCs for these families all narrow their result after the
/// fact — by peer, by address family, by route/NLRI type, by RD. Handing
/// that predicate to the RIB task means only matching rows are cloned, so
/// the actor is not occupied building a snapshot the caller discards. These
/// families' Loc-RIB tables are unordered, so this bounds the copy, not the
/// walk; unicast listings use the ordered, resumable [`RibUpdate::QueryRoutesPage`]
/// path instead.
pub type RibRowFilter<T> = Box<dyn Fn(&T) -> bool + Send + Sync>;

/// Process-local scope-class mutation version bound into an opaque route-page
/// token. The manager owns one conservative version for the Received and Best
/// views and one for Advertised views, so a walk of one of those views may be
/// invalidated by an unrelated mutation in the same class. A fenced walk of
/// one source's unicast Received view is the exception: its pages report the
/// first page's version, and only a change to that source's rows or a
/// visible selection-release edge after it refuses the walk. `epoch` advances
/// when the generation counter rolls over; exhausting both words disables
/// continuation rather than silently reusing a version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoutePageVersion {
    pub epoch: u64,
    pub generation: u64,
}

/// A route-page continuation could not be served safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePageError {
    /// A group-owned advertised projection is still settling after missed
    /// delivery. Callers must retry after recovery rather than read desired
    /// state as admitted output.
    ResyncInProgress,
    /// The requested scope class changed after the preceding page. Callers
    /// must restart from an empty token rather than risk skipped or duplicate
    /// rows.
    Invalidated,
    /// The process-local version space was exhausted. This fail-closed state
    /// is reachable only through fault injection in practice.
    GenerationExhausted,
}

/// One page of a resumable route query.
#[derive(Debug, Clone, Default)]
pub struct RoutePage {
    /// Startup unicast selection release in progress at this read, IPv4 then IPv6.
    pub releasing: [bool; 2],
    /// Routes on this page, ascending by identity key.
    pub routes: Vec<Route>,
    /// Total filter-matching routes in scope (cursor-independent).
    pub total: u64,
    /// Whether matching routes remain beyond this page.
    pub has_more: bool,
    /// Mutation version that must accompany the next continuation request.
    pub version: RoutePageVersion,
    /// ADR-0141 lease tags of locally injected rows, aligned with `routes`
    /// and captured in the same RIB turn; empty when no row is owned.
    pub injection: Vec<Option<crate::injection_lease::InjectionTag>>,
    /// The peer table as of this reply, for rendering its handles and
    /// building continuation cursors after the RIB moves on.
    pub peer_scope: PeerScope,
}

/// One bounded family page; only returned rows are cloned.
#[derive(Debug, Clone, Default)]
pub struct RibRowsPage<T> {
    /// Rows ascending by NLRI, source peer and path identifier.
    pub routes: Vec<T>,
    /// Filtered scope count, independent of the cursor.
    pub total: u64,
    /// Whether another page exists.
    pub has_more: bool,
    /// Conservative scope mutation version.
    pub version: RoutePageVersion,
    /// The peer table as of this reply, for rendering its handles and
    /// building continuation cursors after the RIB moves on.
    pub peer_scope: PeerScope,
}

/// One unpaged `FlowSpec` query reply with the peer table as of the same
/// RIB turn.
#[derive(Debug, Clone)]
pub struct FlowSpecQueryRows<T> {
    /// Matching rows, in table order.
    pub routes: Vec<T>,
    /// The peer table as of this reply, for rendering its handles after
    /// the RIB moves on.
    pub peer_scope: PeerScope,
}

/// VPN page identity, excluding mutable labels.
pub type VpnRouteQueryKey = (rustbgpd_wire::VpnRouteKey, PageSource, u32);
/// Labeled-unicast page identity, excluding mutable labels.
pub type LabeledRouteQueryKey = (Prefix, PageSource, u32);
/// RTC page identity, including partial membership prefixes.
pub type RtcRouteQueryKey = (rustbgpd_wire::RtcNlri, PageSource, u32);
/// BGP-LS page identity: family, raw NLRI type, optional RD and opaque
/// payload, then source and path.
pub type BgpLsRouteQueryKey = (
    crate::route::BgpLsFamily,
    u16,
    Option<[u8; 8]>,
    bytes::Bytes,
    PageSource,
    u32,
);

/// `FlowSpec` page identity: AFI number, optional Route Distinguisher and
/// typed rule, then source and path.
pub type FlowSpecRouteQueryKey = (
    u16,
    Option<[u8; 8]>,
    rustbgpd_wire::FlowSpecRule,
    PageSource,
    u32,
);

/// ORR topology node page identity: the canonical node key bytes.
pub type OrrNodeQueryKey = Vec<u8>;
/// ORR topology link page identity: local and remote canonical node keys,
/// then the Link NLRI Route Distinguisher and bytes that separate parallel
/// links.
pub type OrrLinkQueryKey = (Vec<u8>, Vec<u8>, Option<[u8; 8]>, bytes::Bytes);

/// Identity ordering for EVPN pages, including the source peer for all-peer queries.
pub type EvpnRouteQueryKey = (EvpnRouteKey, PageSource);

/// One bounded page of accepted or committed EVPN routes.
#[derive(Debug, Clone, Default)]
pub struct EvpnRoutePage {
    /// Routes ascending by typed NLRI key and source peer.
    pub routes: Vec<EvpnRibRoute>,
    /// Total matching routes, independent of the cursor.
    pub total: u64,
    /// Whether matching routes remain beyond this page.
    pub has_more: bool,
    /// Conservative scope-class mutation version.
    pub version: RoutePageVersion,
    /// The peer table as of this reply, for rendering its handles and
    /// building continuation cursors after the RIB moves on.
    pub peer_scope: PeerScope,
}

/// A bounded internal dataplane page could not be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataplanePageError {
    /// The manager was not started with eager dataplane prefix indexing.
    IndexDisabled,
    /// The process-local route-page version space was exhausted.
    GenerationExhausted,
}

/// A bounded exact internal dataplane query could not be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataplaneExactQueryError {
    /// The requested prefix/path budget exceeds the actor's bounded contract.
    BudgetExceeded,
    /// The process-local route-page version space was exhausted.
    GenerationExhausted,
}

/// Current process-local versions used to seal dataplane planning walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataplaneVersions {
    pub routes: RoutePageVersion,
    pub peer_groups: RoutePageVersion,
}

/// Versioned snapshot of per-peer peer-group membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedPeerGroups {
    pub groups: HashMap<PeerId, String>,
    pub observed_version: RoutePageVersion,
}

/// Input-aligned exact Loc-RIB best-route results.
#[derive(Debug, Clone)]
pub struct ExactBestRoutes {
    pub routes: Vec<Option<Route>>,
    pub observed_version: RoutePageVersion,
}

/// Input-aligned exact FIB install-candidate results.
#[derive(Debug, Clone)]
pub struct ExactFibInstallCandidates {
    pub candidates: Vec<Option<FibInstallCandidate>>,
    /// All unicast best routes at that moment, `[IPv4, IPv6]`.
    pub best_routes: [usize; 2],
    pub observed_version: RoutePageVersion,
}

/// One bounded page of Loc-RIB best routes for internal dataplane consumers.
#[derive(Debug, Clone)]
pub struct BestRoutesPage {
    /// Live best routes, strictly ascending by prefix.
    pub routes: Vec<Route>,
    /// Exclusive continuation cursor, present only when another prefix remains.
    pub next_cursor: Option<Prefix>,
    /// Conservative table version observed when the actor entered the handler.
    /// This is a churn signal, not a continuation fence.
    pub observed_version: RoutePageVersion,
}

/// One bounded page of per-prefix FIB install candidates.
#[derive(Debug, Clone)]
pub struct FibInstallCandidatesPage {
    /// Complete candidates, strictly ascending by their best route's prefix.
    pub candidates: Vec<FibInstallCandidate>,
    /// Exclusive continuation cursor, present only when another prefix remains.
    pub next_cursor: Option<Prefix>,
    /// Conservative table version observed when the actor entered the handler.
    /// This is a churn signal, not a continuation fence.
    pub observed_version: RoutePageVersion,
}

/// Effective live unicast distribution mode for a registered peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveDistributionMode {
    /// The peer has no active outbound registration.
    Unknown,
    /// Ordinary Loc-RIB single-best distribution.
    SingleBest,
    /// Negotiated Add-Path send is active for at least one family.
    AddPath,
    /// RFC 9107 ORR is active with a resolved vantage.
    Orr,
    /// RFC 7947 per-client-best export is active.
    PerClientBest,
}

/// Atomic neighbor-facing snapshot of live outbound RIB state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerOutboundState {
    /// Update-group membership label, or empty when unregistered.
    pub update_group: String,
    /// Effective live distribution mode.
    pub effective_distribution_mode: EffectiveDistributionMode,
    /// Process-start RFC 4724 selection-deferral state, one row per family.
    pub selection_deferral: Vec<SelectionDeferralPeerFamilyState>,
    /// ADR-0113 outbound unicast capacity, one row per limited family.
    pub outbound_prefix_limits: Vec<OutboundPrefixLimitFamilyState>,
    /// Accepted route target memberships, which select the VPN and EVPN routes sent to
    /// this peer; `None` unless the session negotiated RT-Constrain.
    pub rtc_memberships: Option<usize>,
}

/// One neighbor's RIB-owned fields returned by the aggregate operator
/// snapshot query.  These fields must be read in one RIB actor turn so an
/// API response never joins advertised, policy, and outbound state from
/// different generations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborRibSnapshot {
    /// Peer whose outbound state was read.
    pub peer: PeerId,
    /// IPv4 and IPv6 unicast routes currently advertised to this peer.
    pub advertised_count: usize,
    /// Routes currently advertised to this peer per family, in no order.
    /// Families without a route are left out.
    pub advertised_families: Vec<((Afi, Safi), u64)>,
    /// Route-policy evaluation counters for this peer.
    pub policy_stats: NeighborPolicyStats,
    /// Live outbound registration and capacity state.
    pub outbound: PeerOutboundState,
    /// Peer ASN the RIB last recorded for this peer; kept while its routes
    /// are retained after the session went down.
    pub remote_asn: Option<u32>,
    /// RFC 4724 / RFC 9494 helper-side stale-route retention, one row per
    /// family the RIB tracks in a GR or LLGR phase. Empty when nothing is
    /// retained.
    pub gr_retention: Vec<GrRetentionFamilyState>,
    /// Outbound resync and update-group recovery state.
    pub outbound_resync: OutboundResyncState,
}

/// Every peer's pending outbound resync, in one actor turn: the values the
/// `bgp_rib_outbound_dirty_peers` and `bgp_rib_outbound_dirty_oldest_seconds`
/// gauges sample.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboundConvergence {
    /// Peers marked dirty and awaiting an outbound resync, including a
    /// grouped member whose resync is reconciling in pages.
    pub pending_peers: usize,
    /// Whole seconds since the oldest current dirty episode began; 0 when
    /// no peer is dirty. A reconciling resync keeps its episode's start.
    pub oldest_pending_secs: u64,
}

/// A peer's outbound resync state, read in the same actor turn as its
/// advertised count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundResyncState {
    /// The peer missed outbound delivery and waits for a full export resync,
    /// or its resync is reconciling in pages.
    pub pending: bool,
    /// Whole seconds the current resync has been pending; `None` when not
    /// pending.
    pub dirty_secs: Option<u64>,
    /// `advertised_count` is not the routes the peer is known to hold: it is
    /// the update group's desired count for a member whose delivery is
    /// unconfirmed, or it leaves out routes whose withdrawal is still owed.
    pub advertised_count_pending: bool,
    /// Update-group recovery fallback cause label recorded for the current
    /// session (`bgp_update_group_recovery_fallback_total{cause}`).
    pub recovery_fallback: Option<&'static str>,
}

/// A peer's GR/LLGR stale-route retention, as `QueryPeerRetention` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRetention {
    /// Routes still held GR- or LLGR-stale.
    pub stale_routes: usize,
    /// The peer's earliest GR or LLGR timer: expiry sweeps the stale routes
    /// or promotes them to LLGR. `None` when no timer is armed.
    pub next_deadline: Option<tokio::time::Instant>,
}

/// Reply to [`RibUpdate::ConfirmImportRollbackTeardown`].
///
/// Read at one primary-FIFO position. The RIB attests only the state it holds
/// there: no registration and no rows does not by itself prove that a teardown
/// happened. The caller pairs [`Self::Confirmed`] with the ordered transport
/// proof that the query was enqueued behind the original session's terminal
/// messages, including any detached tail. Fixed-size: no route is copied and
/// no table is walked beyond the seven length counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRollbackTeardown {
    /// At this FIFO position no live, deferred or staged session of any id
    /// owns the peer, and every Adj-RIB-In family is empty. `peer` and
    /// `session_id` echo the request exactly so the caller can bind the
    /// positive result to its own capture.
    Confirmed {
        /// The peer whose state was read.
        peer: PeerId,
        /// The original session id the state was read for.
        session_id: u64,
    },
    /// A live or deferred session owns the peer: the original session still
    /// present, or a replacement — possibly with zero rows. Never treat it as
    /// the original being gone. `session_id` is the observed owner's actual
    /// id.
    SessionPresent {
        /// The peer whose state was read.
        peer: PeerId,
        /// The exact id the caller asked about.
        requested_session_id: u64,
        /// The registered or deferred owner's session id.
        session_id: u64,
        /// Live Adj-RIB-In lengths in GR retention's family-table order:
        /// unicast, `FlowSpec`, EVPN, BGP-LS, VPN, labeled-unicast, RTC.
        families: [usize; 7],
    },
    /// One or more session ids have registration context staged before their
    /// `PeerUp` (any id refuses; no representative id is selected). No live
    /// or deferred registration owns the peer. Never treat it as the original
    /// being gone.
    StagingPresent {
        /// The peer whose state was read.
        peer: PeerId,
        /// The exact id the caller asked about.
        requested_session_id: u64,
        /// Live Adj-RIB-In lengths in GR retention's family-table order:
        /// unicast, `FlowSpec`, EVPN, BGP-LS, VPN, labeled-unicast, RTC.
        families: [usize; 7],
    },
    /// No session owns the peer, but rows remain in its Adj-RIB-In families
    /// (for example GR or LLGR retention, or an otherwise non-stale row).
    RowsRemain {
        /// The peer whose state was read.
        peer: PeerId,
        /// The exact id the caller asked about.
        requested_session_id: u64,
        /// Live Adj-RIB-In lengths in GR retention's family-table order:
        /// unicast, `FlowSpec`, EVPN, BGP-LS, VPN, labeled-unicast, RTC.
        families: [usize; 7],
    },
    /// The read was admitted while earlier primary work was still held for
    /// paced work, so the RIB cannot attest this message's FIFO position.
    /// Never a confirmation; the caller keeps its safety stop.
    Unconfirmed {
        /// The peer whose state was read.
        peer: PeerId,
        /// The exact id the caller asked about.
        requested_session_id: u64,
        /// Live Adj-RIB-In lengths in GR retention's family-table order:
        /// unicast, `FlowSpec`, EVPN, BGP-LS, VPN, labeled-unicast, RTC.
        families: [usize; 7],
    },
}

/// Helper-side retention phase of one family's stale routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrRetentionPhase {
    /// Session down; the peer's GR restart timer is running.
    GrRestart,
    /// Session re-established; waiting for the family's End-of-RIB.
    GrAwaitingEor,
    /// RFC 9494 long-lived stale phase.
    Llgr,
}

impl GrRetentionPhase {
    /// Stable operator label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GrRestart => "gr_restart",
            Self::GrAwaitingEor => "gr_awaiting_eor",
            Self::Llgr => "llgr",
        }
    }
}

/// Neighbor-facing GR/LLGR retention state for one family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrRetentionFamilyState {
    pub afi: Afi,
    pub safi: Safi,
    pub phase: GrRetentionPhase,
    /// Whole seconds, rounded up, until the RIB's next retention deadline
    /// for this family: GR timer expiry (sweep, or promotion when LLGR is
    /// negotiated) or the LLGR sweep, whichever is first. `None` when no
    /// deadline is armed.
    pub remaining_secs: Option<u64>,
    /// Routes of this family still held GR- or LLGR-stale, from the
    /// Adj-RIB-In's maintained counters (no route scan).
    pub stale_routes: u64,
}

/// RIB-owned neighbor observations in one response. During synchronous policy
/// replacement, [`RibSummaryQuery`] selects the read boundary per peer.
#[derive(Debug, Clone)]
pub struct NeighborRibSnapshotResponse {
    /// Snapshot rows in request order.
    pub snapshots: Vec<NeighborRibSnapshot>,
    /// Optional update-group comparison requested with the primary snapshot.
    pub comparison: Option<UpdateGroupPeerComparison>,
    /// The rows [`RetainedRows`] asked for: peers the request did not name
    /// whose GR/LLGR stale routes the RIB still retains. Every row has a
    /// non-empty `gr_retention`. An identity whose address another one has
    /// taken has no row.
    pub retained: Vec<NeighborRibSnapshot>,
    /// The peer table as of this reply, for resolving row handles after the
    /// RIB moves on.
    pub peer_scope: PeerScope,
}

/// Neighbor-facing ADR-0113 outbound capacity for one unicast family.
///
/// `usage` is the post-policy, post-OTC, post-exact-export admitted
/// unique-prefix count — the same truth advertised-route queries report,
/// never the shared update-group table's count. Unavailable usage during
/// recovery is represented by `u64::MAX`, with no numeric headroom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPrefixLimitFamilyState {
    /// `ipv4_unicast` or `ipv6_unicast`.
    pub family: String,
    /// Distinct prefixes currently admitted, or `u64::MAX` while unknown.
    pub usage: u64,
    /// Configured maximum; `None` is unlimited, never a synthesized zero.
    pub limit: Option<u32>,
    /// Saturating `limit - usage`; `None` while unlimited or usage is unknown.
    pub headroom: Option<u32>,
    /// Whether a blocking episode is open for this family.
    pub blocking: bool,
}

/// Stable reason reported while a family's outbound limit is blocking.
pub const OUTBOUND_PREFIX_LIMIT_REACHED: &str = "outbound_prefix_limit_reached";

/// One configuration level's outbound unicast maxima (ADR-0113).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboundPrefixLimitPair {
    /// IPv4-unicast maximum (`None` = unlimited).
    pub ipv4: Option<NonZeroU32>,
    /// IPv6-unicast maximum (`None` = unlimited).
    pub ipv6: Option<NonZeroU32>,
}

impl OutboundPrefixLimitPair {
    /// This level's value for one family, or `None` outside unicast.
    #[must_use]
    pub fn family(self, afi: Afi) -> Option<NonZeroU32> {
        match afi {
            Afi::Ipv4 => self.ipv4,
            Afi::Ipv6 => self.ipv6,
            _ => None,
        }
    }
}

/// The resolver tables an outbound prefix-limit edit installs.
///
/// The RIB manager resolves each live peer itself — per family, a neighbor
/// entry overrides its peer group and a family it leaves unset inherits the
/// group's, and an absent effective value is unlimited — so an accepted dynamic child
/// inherits the same effective values as a static member of its group
/// without the caller enumerating live sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundPrefixLimitConfig {
    /// Per-neighbor overrides, keyed by the configured neighbor endpoint:
    /// address and, for a link-local neighbor, interface (configuration
    /// compares equal across reloads; handles are runtime).
    pub neighbors: HashMap<PeerEndpoint, OutboundPrefixLimitPair>,
    /// Per-neighbor overrides of interface-only neighbors, keyed by
    /// interface name: such a neighbor has no configured address, so each
    /// endpoint it learns on the interface takes this entry (ADR-0142).
    pub interfaces: HashMap<String, OutboundPrefixLimitPair>,
    /// Peer-group defaults, keyed by group name.
    pub groups: HashMap<String, OutboundPrefixLimitPair>,
}

impl OutboundPrefixLimitConfig {
    /// Remove `owner`'s entry; whether there was one.
    pub fn remove(&mut self, owner: &OutboundPrefixLimitOwner) -> bool {
        match owner {
            OutboundPrefixLimitOwner::Neighbor(endpoint) => self.neighbors.remove(endpoint),
            OutboundPrefixLimitOwner::Interface(interface) => self.interfaces.remove(interface),
            OutboundPrefixLimitOwner::Group(name) => self.groups.remove(name),
        }
        .is_some()
    }
}

/// Whose entry of [`OutboundPrefixLimitConfig`] a runtime delete removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundPrefixLimitOwner {
    /// A neighbor with a configured address.
    Neighbor(PeerEndpoint),
    /// The interface-only neighbor of this interface.
    Interface(String),
    /// A peer group.
    Group(String),
}

/// One family that cannot accept its candidate limit because the peer
/// already advertises more than it (ADR-0113: lowering is not an implicit
/// pruning policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPrefixLimitViolation {
    /// The peer whose advertised state blocks the edit.
    pub peer: PeerId,
    /// `ipv4_unicast` or `ipv6_unicast`.
    pub family: String,
    /// Distinct prefixes currently advertised, or `u64::MAX` while unknown.
    pub usage: u64,
    /// The candidate the operator asked for.
    pub requested: u32,
}

/// Names the peer by its scoped label (`fe80::2%swp1`, or `interface:swp1`
/// for an interface-only neighbor), so a refusal on a fabric that reuses
/// link-local addresses still says which link's session blocks it.
impl std::fmt::Display for OutboundPrefixLimitViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.usage == u64::MAX {
            return write!(
                f,
                "{} {} advertised prefix usage is unknown during recovery; cannot apply the requested maximum {}",
                self.peer.label(),
                self.family,
                self.requested
            );
        }
        write!(
            f,
            "{} {} advertises {} prefixes, above the requested maximum {}",
            self.peer.label(),
            self.family,
            self.usage,
            self.requested
        )
    }
}

/// Neighbor-facing RFC 4724 selection-deferral state for one family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionDeferralPeerFamilyState {
    pub afi: Afi,
    pub safi: Safi,
    pub active: bool,
    pub waiter_state: String,
    pub waiter_session_id: Option<u64>,
    pub blocking_waiters: u64,
    pub remaining_millis: u64,
    pub release_reason: String,
}

/// The RPKI and ASPA tables a session validated a batch against, by identity
/// only. The RIB keeps the session's verdicts when it still holds the same
/// table and re-validates otherwise.
///
/// The references are weak, so a batch waiting in a queue never keeps a
/// replaced table's data alive. A weak reference still keeps the table's
/// allocation from being reused, so a pointer match always names the same
/// table.
#[derive(Debug, Clone, Default)]
pub struct ValidationProvenance {
    /// The VRP table, if the session had one.
    pub vrp_table: Option<std::sync::Weak<VrpTable>>,
    /// The ASPA table, if the session had one.
    pub aspa_table: Option<std::sync::Weak<AspaTable>>,
}

impl From<&rustbgpd_rpki::ValidationSnapshot> for ValidationProvenance {
    fn from(snapshot: &rustbgpd_rpki::ValidationSnapshot) -> Self {
        Self {
            vrp_table: snapshot.vrp_table.as_ref().map(Arc::downgrade),
            aspa_table: snapshot.aspa_table.as_ref().map(Arc::downgrade),
        }
    }
}

/// One original-wire batch, retaining the boundary before synthetic withdrawals.
///
/// This travels on the same primary lane and owns the same vectors as
/// `RoutesReceived`. Legacy/synthetic producers keep that existing variant.
/// No import-policy or validation authority is inferred from this wrapper.
pub struct WireRoutesReceived {
    /// Source transport peer.
    pub peer: PeerId,
    /// Exact sending session.
    pub session_id: u64,
    /// Accepted unicast announcements.
    pub announced: Vec<Route>,
    /// Original wire withdrawals followed by synthetic withdrawals.
    pub withdrawn: Vec<(Prefix, u32)>,
    /// Length of the original-wire prefix of `withdrawn`.
    pub original_unicast_withdrawals: usize,
    /// Accepted `FlowSpec` announcements.
    pub flowspec_announced: Vec<FlowSpecRoute>,
    /// `FlowSpec` withdrawals, outside this unicast history consumer.
    pub flowspec_withdrawn: Vec<crate::route::FlowSpecKey>,
    /// Accepted EVPN announcements.
    pub evpn_announced: Vec<EvpnRibRoute>,
    /// EVPN withdrawals, outside this unicast history consumer.
    pub evpn_withdrawn: Vec<EvpnRouteKey>,
    /// Existing validation provenance, unchanged by history classification.
    pub validated_with: Option<ValidationProvenance>,
}

impl WireRoutesReceived {
    /// Classify a just-built transport batch without cloning its route vectors.
    ///
    /// # Panics
    ///
    /// Panics unless `batch` is `RoutesReceived`, or the original-wire count
    /// exceeds its withdrawal vector. Both are transport construction invariants.
    #[must_use]
    pub fn new(batch: RibUpdate, original_unicast_withdrawals: usize) -> Self {
        let RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced,
            withdrawn,
            flowspec_announced,
            flowspec_withdrawn,
            evpn_announced,
            evpn_withdrawn,
            validated_with,
        } = batch
        else {
            panic!("wire classification requires a received route batch");
        };
        assert!(original_unicast_withdrawals <= withdrawn.len());
        Self {
            peer,
            session_id,
            announced,
            withdrawn,
            original_unicast_withdrawals,
            flowspec_announced,
            flowspec_withdrawn,
            evpn_announced,
            evpn_withdrawn,
            validated_with,
        }
    }
}

/// Reply to [`RibUpdate::QueryEvpnEsSnapshot`]: the session state and the
/// Type 4 rows read in one RIB turn, so no session teardown and its route
/// flush can fall between the two (ADR-0140 decision 4).
#[derive(Debug, Clone, Default)]
pub struct EvpnEsSnapshot {
    /// The same counts [`RibUpdate::QueryEvpnSessionsSynced`] reports.
    pub sessions: EvpnSessionsSync,
    /// Every best Type 4 (Ethernet Segment) route in the Loc-RIB, read in
    /// O(Type 4) through an index, never by walking the EVPN table.
    pub es_routes: Vec<EvpnRibRoute>,
}

/// Reply to [`RibUpdate::QueryEvpnSessionsSynced`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvpnSessionsSync {
    /// Peers whose newest live session negotiated L2VPN/EVPN.
    pub established: usize,
    /// Peers whose L2VPN/EVPN routes are retained as stale under
    /// graceful restart or long-lived graceful restart.
    pub stale: usize,
    /// At least one L2VPN/EVPN session is established, every such
    /// session has sent End-of-RIB, and GR selection deferral does not
    /// hold the family.
    pub synced: bool,
}

// The actor input is borrowed across awaits, so its owned bench receiver needs Sync.
#[cfg(feature = "bench-internals")]
type BenchCreditAcknowledgement = std::sync::Mutex<std::sync::mpsc::Receiver<Result<(), String>>>;

/// Families in one phase of [`retention_phases`], each once.
pub type RetainedFamilies = Vec<(Afi, Safi)>;

/// Split the families a lost session retains into those that enter the
/// Graceful Restart phase and those that skip it for the LLGR phase.
///
/// RFC 9494 §4.2: a family outside the Graceful Restart capability has a
/// Restart Time of zero, and a zero Restart Time skips the GR phase for the
/// listed families too. Only a family with a positive Long-Lived Stale Time
/// on both sides then has a period left. Both lists empty means the end is
/// an ordinary one. Each family appears once: marking it stale twice would
/// delete its routes as left over from a previous restart.
#[must_use]
pub fn retention_phases(
    restart_time: u16,
    gr_families: Vec<(Afi, Safi)>,
    llgr_families: &[rustbgpd_wire::LlgrFamily],
    local_llgr_stale_time: u32,
) -> (RetainedFamilies, RetainedFamilies) {
    let mut gr = Vec::new();
    if restart_time > 0 {
        for family in gr_families {
            if !gr.contains(&family) {
                gr.push(family);
            }
        }
    }
    let mut llgr = Vec::new();
    if local_llgr_stale_time > 0 {
        for listed in llgr_families {
            let family = (listed.afi, listed.safi);
            if !gr.contains(&family) && !llgr.contains(&family) {
                llgr.push(family);
            }
        }
        llgr.retain(|&family| peer_stale_time(llgr_families, family) > Some(0));
    }
    (gr, llgr)
}

/// The Long-Lived Stale Time a peer gave `family`, or `None` if it did not
/// list it. A peer can list a family more than once: the shortest time counts.
#[must_use]
pub fn peer_stale_time(
    llgr_families: &[rustbgpd_wire::LlgrFamily],
    family: (Afi, Safi),
) -> Option<u32> {
    llgr_families
        .iter()
        .filter(|listed| (listed.afi, listed.safi) == family)
        .map(|listed| listed.stale_time)
        .min()
}

/// Messages sent from peer sessions to the RIB manager.
pub enum RibUpdate {
    /// Final configured-owner publication on the primary mutation lane.
    PublishDampeningOwners {
        /// Manager-issued monotonically increasing publication receipt.
        publication: u64,
        /// Exact committed incarnations, including their captured emission handles.
        owners: Vec<Arc<crate::dampening::DampeningOwner>>,
        /// Acknowledges RIB authority installation, not just manager assignment.
        reply: oneshot::Sender<Result<(), crate::dampening::DampeningControlError>>,
    },
    /// Reserve headroom and reopen RIB admission after acknowledged producer
    /// teardown, before the managed peer can accept Start.
    PrepareDampeningEnable {
        /// Exact source retained by the manager-owned disable receipt.
        source: ReceivedRouteSource,
        /// Original capacity failure, retained without inventing a max-prefix event.
        reason: crate::dampening::DampeningCapacityReason,
        /// Ownership of this reservation survives caller response cancellation.
        reply: oneshot::Sender<
            Result<
                crate::dampening::DampeningEnableReceipt,
                crate::dampening::DampeningControlError,
            >,
        >,
    },
    /// Finish or abort the reserved source-local enable after manager settlement.
    CompleteDampeningEnable {
        /// Accepted reservation identity.
        receipt: crate::dampening::DampeningEnableReceipt,
        /// True only after the disabled peer accepted the bounded enable command.
        enabled: bool,
        /// Accepted/reply-lost must fence rather than invent cancellation.
        reply: oneshot::Sender<Result<(), crate::dampening::DampeningControlError>>,
    },
    /// A session's route-bearing message or ORF update, charged to that
    /// session's ingest budget until the RIB finishes it. Everything but the
    /// permit is the wrapped message's; see [`RibUpdate::metered`].
    SessionRoutes {
        /// Returns the routes to the session's budget when dropped.
        permit: crate::ingest_budget::IngestPermit,
        /// One of the route-bearing variants, or `PeerOrfUpdate`.
        routes: Box<RibUpdate>,
    },
    /// Original-wire classification for an installed history consumer.
    WireRoutesReceived(WireRoutesReceived),
    /// Peer session sent us routes.
    RoutesReceived {
        /// Source peer address.
        peer: PeerId,
        /// Transport session identity (peer-manager scoped generation) of
        /// the session that received these routes. The RIB manager
        /// discards a batch whose id doesn't match the peer's registered
        /// session, so routes from a superseded session (RFC 4271 §6.8
        /// collision loser) queued behind the winner's `PeerUp` cannot
        /// land in the replacement session's Adj-RIB-In. `0` = legacy
        /// emitters without identity tracking (degrades to the
        /// pre-stamping accept behavior; see `PeerDown::session_id`).
        session_id: u64,
        /// Newly announced routes.
        announced: Vec<Route>,
        /// Withdrawn prefixes with Add-Path path identifiers.
        /// `(prefix, path_id)` — `path_id = 0` for non-Add-Path peers.
        withdrawn: Vec<(Prefix, u32)>,
        /// `FlowSpec` routes announced (RFC 8955).
        flowspec_announced: Vec<FlowSpecRoute>,
        /// `FlowSpec` rules withdrawn.
        flowspec_withdrawn: Vec<crate::route::FlowSpecKey>,
        /// EVPN routes announced (RFC 7432).
        evpn_announced: Vec<EvpnRibRoute>,
        /// EVPN route keys withdrawn.
        evpn_withdrawn: Vec<EvpnRouteKey>,
        /// The RPKI/ASPA table identities the session validated `announced`
        /// against, or `None` if it did not validate them. The RIB keeps a
        /// stored verdict only for a table it still holds by pointer identity
        /// and re-validates against its own table otherwise.
        validated_with: Option<ValidationProvenance>,
    },
    /// Peer session sent us BGP-LS routes (RFC 9552).
    BgpLsRoutesReceived {
        /// Source peer address.
        peer: PeerId,
        /// Transport session identity of the session that received these routes.
        session_id: u64,
        /// Newly announced BGP-LS routes.
        announced: Vec<BgpLsRibRoute>,
        /// Withdrawn BGP-LS route keys.
        withdrawn: Vec<BgpLsRouteKey>,
    },
    /// Peer session sent us VPNv4/VPNv6 routes (RFC 4364 / RFC 4659).
    VpnRoutesReceived {
        /// Source peer address.
        peer: PeerId,
        /// Transport session identity of the session that received these routes.
        session_id: u64,
        /// Newly announced VPN routes.
        announced: Vec<VpnRibRoute>,
        /// Withdrawn VPN route keys.
        withdrawn: Vec<VpnRibRouteKey>,
    },
    /// Peer session sent us IPv4/IPv6 labeled-unicast routes (RFC 8277).
    LabeledRoutesReceived {
        /// Source peer address.
        peer: PeerId,
        /// Transport session identity of the session that received these routes.
        session_id: u64,
        /// Newly announced labeled routes.
        announced: Vec<LabeledRibRoute>,
        /// Withdrawn labeled route keys.
        withdrawn: Vec<LabeledRibRouteKey>,
    },
    /// Peer session sent us RT-Constrain routes (RFC 4684).
    RtcRoutesReceived {
        /// Source peer address.
        peer: PeerId,
        /// Transport session identity of the session that received these routes.
        session_id: u64,
        /// Newly announced RT-Constrain routes.
        announced: Vec<RtcRibRoute>,
        /// Withdrawn RT-Constrain route keys.
        withdrawn: Vec<RtcRibRouteKey>,
    },
    /// Peer session went down — clear all routes from this peer.
    PeerDown {
        /// The peer whose session went down.
        peer: PeerId,
        /// Transport session identity (peer-manager scoped generation) of
        /// the session that went down. The RIB manager discards a
        /// `PeerDown` whose id doesn't match the currently registered
        /// session, so a stale collision-loser teardown (RFC 4271 §6.8)
        /// processed after the winner's `PeerUp` cannot destroy the
        /// surviving session's state. `0` = legacy emitters without
        /// identity tracking (every session of such an emitter shares
        /// id 0, which degrades to the pre-stamping behavior).
        session_id: u64,
    },
    /// A `PeerDown` or `PeerGracefulRestart` that a session could not
    /// deliver before its task ended, sent afterwards by the session's
    /// hand-off. It can arrive after the peer manager retired the session
    /// and after a later session came and went, so with no session
    /// registered it must not start retention or end another session's;
    /// otherwise it is handled as the end it wraps. Only the hand-off sends
    /// it: every other session end keeps its authoritative handling.
    LateSessionEnd(Box<RibUpdate>),
    /// A staged import still owns the preceding connection's retention.
    /// Split the supplier generation only if this actor drops again.
    CaptureRetainedRedial {
        peer: PeerId,
        session_id: u64,
        boundary: Arc<RetainedRedial>,
    },
    /// End the routes `peer` retains (GR- or LLGR-stale) that session
    /// `through` or an earlier session supplied, and keep those a later
    /// session supplied. Session ids increase over the peer manager's
    /// lifetime. Routes of a registered session are never stale, so a live
    /// successor keeps its own. Whatever cannot be attributed is left alone
    /// and answered [`RetainedEnd::Unproven`]. The reply follows the
    /// removal in the same turn; ending a retired session's whole retention
    /// is the teardown its own `PeerDown` applies, paced the same way.
    EndRetainedThrough {
        /// The peer whose retention is narrowed.
        peer: PeerId,
        /// The newest session whose retained routes end.
        through: u64,
        /// Narrow a reused session ID to its pre-redial connection.
        before_redial: Option<Arc<RetainedRedial>>,
        /// What was ended.
        reply: oneshot::Sender<RetainedEnd>,
    },
    /// Peer was *deleted* from the configuration (not a session flap):
    /// after clearing any remaining per-peer state, remove the peer's
    /// metric label sets so the exposition stops advertising a peer
    /// that no longer exists. The delete path queues this behind the
    /// session's own `PeerDown`, so it is processed after the teardown
    /// emissions it cleans up.
    PeerDeleted {
        /// The peer that was deleted.
        peer: PeerId,
        /// The deleted neighbor's exact `peer` metric value (`addr%if` for
        /// a link-local neighbor). The final reap targets it rather than
        /// the bare address's current registration, which a replacement
        /// on another interface may already own. `None` reaps the bare
        /// address.
        label: Option<Arc<str>>,
        /// Clear the RIB state but keep the metric series: an
        /// interface-only neighbor (ADR-0142) leaving one learned endpoint
        /// for the next, whose series name its interface and outlive it.
        keep_series: bool,
    },
    /// Configuration removed an interface-only neighbor, including one that
    /// never bound and therefore has no peer handle to delete: its startup
    /// End-of-RIB grace window and selection-deferral roster entry end.
    RetireEorGraceInterface {
        /// Configured interface name.
        interface: Arc<str>,
    },
    /// Daemon shutdown has begun. Sent once, on the primary lane, before the
    /// shutdown drains stage their withdrawals: from then on an ordinary
    /// envelope whose private rows withdraw (or move a key they withdraw)
    /// needs channel capacity only, not outbound credit, so the withdrawals
    /// reach the sessions ahead of their Cease.
    BeginClose {
        /// Sent after the RIB has tried to queue the owed withdrawals,
        /// not after the sessions have written them to the wire.
        reply: oneshot::Sender<()>,
    },
    /// Daemon shutdown is about to close the sessions. Sent once, on the
    /// primary lane, after the shutdown drains and before the first session
    /// ends: the RIB sends no session anything more. The sessions close one
    /// batch after another, and a neighbor that keeps our routes through the
    /// restart must not be told to withdraw those of a session closed before
    /// its own. What is already queued still goes out ahead of each close.
    CloseOutbound,
    /// Return a deleted neighbor's handle to the peer table, after the
    /// `PeerDeleted` that cleaned up its state. The peer manager sends it
    /// once the neighbor is gone for good (not across a reconfigure), so
    /// every message its sessions queued earlier is still processed and any
    /// later one carrying the handle is dropped.
    ReleasePeer {
        /// The deleted neighbor.
        peer: PeerId,
    },
    /// Move a live neighbor to a new endpoint: an interface-only neighbor
    /// whose learned address changed. Sent before the new endpoint's session
    /// starts. Routes still retained from the previous endpoint's session
    /// are purged first, so no route ever resolves to an endpoint other than
    /// the one it was learned on.
    RebindPeer {
        /// The neighbor, keeping its handle.
        peer: PeerId,
        /// Its new endpoint.
        endpoint: PeerEndpoint,
    },
    /// Peer session established — register for outbound updates.
    PeerUp {
        /// The peer whose session came up.
        peer: PeerId,
        /// Transport session identity (peer-manager scoped generation).
        /// Recorded by the RIB manager at registration so that later
        /// `PeerDown`/`PeerGracefulRestart` events can be matched to the
        /// session that emitted them (see `PeerDown::session_id`).
        session_id: u64,
        /// The session this one replaces, when the peer manager retired
        /// that session before starting this one (an inbound replacement
        /// of an idle primary, a respawn after an abort). The RIB manager
        /// drops that session's record at once instead of keeping it for a
        /// collision failover, and treats any session end it still
        /// delivers as late. `None` for a first session and for either
        /// side of an RFC 4271 §6.8 collision, where both sessions may
        /// still be Established. Non-zero, so the variant stays within
        /// the message size bound; id 0 names no session.
        supersedes: Option<std::num::NonZeroU64>,
        /// Peer's remote ASN (for MRT `PEER_INDEX_TABLE`).
        peer_asn: u32,
        /// Peer's BGP router ID.
        peer_router_id: Ipv4Addr,
        /// Channel to send outbound route updates to this peer's transport.
        outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
        /// Export policy chain applied before sending routes to this peer.
        export_policy: Option<PolicyChain>,
        /// Address families that the transport can actually serialize for this
        /// peer. Routes whose AFI is not in this list are filtered out of
        /// Adj-RIB-Out, preventing divergence between RIB state and wire.
        sendable_families: Vec<(Afi, Safi)>,
        /// Whether this peer is eBGP (true) or iBGP (false).
        is_ebgp: bool,
        /// Whether this peer is a route reflector client (RFC 4456).
        route_reflector_client: bool,
        /// The peer manager identified this as the only neighbor at session
        /// creation. This affects sharing only, not route eligibility.
        sole_neighbor: bool,
        /// Optimal Route Reflection vantage point (RFC 9107) configured
        /// for this route-reflector-client, if any: an IP identifying the
        /// client's IGP location as a BGP-LS topology node.
        orr_vantage: Option<IpAddr>,
        /// RFC 7947 §2.3.2 per-client best-path for a route-server
        /// client. Unicast export stages the first candidate permitted
        /// by policy and the local role’s OTC egress rule. Families with
        /// negotiated Add-Path send use the multipath path.
        per_client_best: bool,
        /// RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED` egress enforcement
        /// for this peer: when `true` and the peer is eBGP, source routes
        /// carrying either community are suppressed at staging. When
        /// `false` toward a route-server client, a `NO_ADVERTISE` that
        /// another client sent passes too ([`Rfc1997Export`]). Resolved
        /// in config (default `!route_server_client`).
        interpret_rfc1997: bool,
        /// Sendable families for which this peer negotiated Add-Path
        /// Send/Both, each with its effective send limit after applying the
        /// peer's Paths-Limit. Multi-path export is only enabled for these
        /// families.
        add_path_send_families: Vec<((Afi, Safi), u32)>,
        /// Families for which the peer negotiated sending us Address-Prefix ORF
        /// entries (RFC 5291/5292). Initial advertisement for these families is
        /// gated until the peer sends a ROUTE-REFRESH (RFC 5291 §6).
        negotiated_orf_recv: Vec<(Afi, Safi)>,
        /// Eligible for LLGR-stale export: all negotiated families when
        /// the peer sent both GR and LLGR, none otherwise (RFC 9494 §§4.3–4.6).
        /// The actual tuples for rejoin are in `SetPeerGracefulRestartContext`.
        negotiated_llgr_families: Vec<(Afi, Safi)>,
    },
    /// A negotiated family that the session withheld from `PeerUp`'s
    /// `sendable_families` became exportable mid-session, e.g. eBGP IPv6
    /// unicast after a reload supplies `local_ipv6_nexthop`. The RIB adds it
    /// to the session's sendable set and sends the family's full table and
    /// `EoR`. Additive only: a family is never removed mid-session.
    PeerFamilySendable {
        /// Peer address.
        peer: PeerId,
        /// Transport session identity; a superseded session is ignored.
        session_id: u64,
        /// The family to start exporting.
        family: (Afi, Safi),
        /// Effective Add-Path send limit when Add-Path send was negotiated
        /// for `family`, as `PeerUp` would have carried it.
        add_path_send_limit: Option<u32>,
    },
    /// Peer pushed Address-Prefix ORF entries via ROUTE-REFRESH (RFC 5291).
    /// Install/update the per-peer outbound prefix filter for `(afi, safi)` and
    /// re-evaluate this peer's Adj-RIB-Out.
    PeerOrfUpdate {
        /// The peer that sent the ORF entries.
        peer: PeerId,
        /// Transport session identity of the emitting session. ORF state
        /// is per-session (RFC 5291), so a stale ORF push from a
        /// superseded session is discarded rather than installed as the
        /// replacement session's outbound filter (see
        /// `RoutesReceived::session_id`).
        session_id: u64,
        /// Address family of the ORF section.
        afi: Afi,
        /// Sub-address family of the ORF section.
        safi: Safi,
        /// When-to-refresh directive: IMMEDIATE sweeps now, DEFER installs only.
        when: WhenToRefresh,
        /// Every Address-Prefix ORF group of the one ROUTE-REFRESH message,
        /// in wire order; each group's entries are in wire order too (mix
        /// of ADD/REMOVE/REMOVE-ALL). Groups apply in order, each with the
        /// malformed-reset and capacity rules of a single list update, and
        /// the message is followed by at most one resync.
        groups: Vec<Vec<AddressPrefixOrf>>,
        /// Completion reply. The session does not wait for it: the RIB logs
        /// a refusal, and the message's ingest permit paces the peer.
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Peer session's slow-peer flag changed (LAN-470). Sent only when
    /// `slow_peer_isolation` is configured for the peer: `slow = true`
    /// moves the peer onto the per-peer (ungrouped) update path so it
    /// stops holding back its update-group's shared encode; `false`
    /// regroups it through the ordinary regroup baseline-diff seam.
    PeerSlowState {
        /// The peer whose slow flag changed.
        peer: PeerId,
        /// Transport session identity of the emitting session — a stale
        /// signal from a superseded session must not (de)isolate the
        /// replacement session (see `RoutesReceived::session_id`).
        session_id: u64,
        /// The new slow-flag value.
        slow: bool,
    },
    /// Record the export policy accepted by one live transport session for
    /// collision promotion. This does not commit an outbound policy change.
    SetPeerSessionExportPolicy {
        /// Peer whose session accepted the policy.
        peer: PeerId,
        /// Identity of the accepting transport session, including a survivor
        /// temporarily displaced by a newer outbound registration.
        session_id: u64,
        /// Effective policy to replay; `None` explicitly means permit-all.
        export_policy: Option<PolicyChain>,
    },
    /// Stage accepted provenance immediately before `PeerUp`. Only that
    /// session consumes it; collision failback preserves the surviving value.
    SetPeerSourceContext {
        /// Remote transport address.
        peer: PeerId,
        /// Transport session that will register with `PeerUp`.
        session_id: u64,
        /// Immutable accepted provenance; does not authorize dampening.
        context: Arc<PeerSourceContext>,
    },
    /// Stage the peer's BMP post-policy Adj-RIB-In framing immediately
    /// before `PeerUp`. Only the matching session consumes it.
    SetPeerBmpRibInPostContext {
        /// Peer whose session negotiated the framing.
        peer: PeerId,
        /// Transport session that will register with `PeerUp`.
        session_id: u64,
        /// The BGP connection, as in its BMP Peer Up. A session can redial.
        connection_id: u64,
        /// Negotiated RFC 6793 4-octet ASN capability.
        four_octet_as: bool,
        /// Families for which the peer may send Add-Path paths.
        add_path_receive_families: Vec<(Afi, Safi)>,
        /// Address families the session negotiated.
        negotiated_families: Vec<(Afi, Safi)>,
    },
    /// Install or remove the live BMP event taps. A stream passed as `None`
    /// is disconnected and releases the framing it owned; the reply follows
    /// the installation so a collector generation can order its start or
    /// stop against RIB emissions.
    SetBmpSources {
        /// Loc-RIB tap sender and its loss signal; `None` disables it.
        loc_rib: Option<(
            mpsc::Sender<rustbgpd_bmp::BmpEvent>,
            Arc<tokio::sync::Notify>,
        )>,
        /// Post-policy Adj-RIB-In tap sender and its loss signal; `None`
        /// disables it.
        rib_in_post: Option<(
            mpsc::Sender<rustbgpd_bmp::BmpEvent>,
            Arc<tokio::sync::Notify>,
        )>,
        /// Acknowledged after both taps are installed.
        reply: oneshot::Sender<()>,
    },
    /// Install or replace the post-policy Adj-RIB-In BMP framing of an
    /// established session. A stale or unregistered session is ignored.
    SetLiveBmpContext {
        /// Peer whose session negotiated the framing.
        peer: PeerId,
        /// Established transport session identity.
        session_id: u64,
        /// The BGP connection, as in its BMP Peer Up. A session can redial.
        connection_id: u64,
        /// Negotiated RFC 6793 4-octet ASN capability.
        four_octet_as: bool,
        /// Families for which the peer may send Add-Path paths.
        add_path_receive_families: Vec<(Afi, Safi)>,
        /// Address families the session negotiated.
        negotiated_families: Vec<(Afi, Safi)>,
    },
    /// Stage policy identity before the matching `PeerUp`, or update an
    /// existing live session's retained identity. Only the current session
    /// publishes it; a displaced session keeps its value for collision failback.
    SetPeerPolicyContext {
        /// Peer whose policy identity is being updated.
        peer: PeerId,
        /// Transport session identity that emitted the update.
        session_id: u64,
        /// Optional peer-group membership.
        peer_group: Option<String>,
    },
    /// Stage the neighbor's export-policy totals handle immediately before
    /// [`RibUpdate::PeerUp`], so the initial Adj-RIB-Out build already counts
    /// into it. The handle belongs to the neighbor (address plus interface for
    /// a scoped address), not to the session, so the totals survive session
    /// resets and replacement sessions. Only the matching session consumes
    /// it; a session registered without one counts into a fresh handle.
    SetPeerExportPolicyCounters {
        /// Peer whose export totals handle is being staged.
        peer: PeerId,
        /// Transport session identity that will accompany `PeerUp`.
        session_id: u64,
        /// The neighbor's export-policy totals.
        counters: ExportPolicyCounters,
    },
    /// Session-bound export context needed before the initial Adj-RIB-Out
    /// build. Sent immediately before `PeerUp`; the session id prevents a
    /// collision loser from overwriting the winner's role.
    SetPeerExportContext {
        /// Peer whose export context is being staged.
        peer: PeerId,
        /// Transport session identity that will accompany `PeerUp`.
        session_id: u64,
        /// Local RFC 9234 BGP Role, if configured.
        local_role: Option<BgpRole>,
    },
    /// Stage the negotiated families the session withholds from `PeerUp`'s
    /// `sendable_families`, e.g. eBGP IPv6 unicast with no IPv6 next hop.
    /// Sent before `PeerUp`, only when non-empty. The initial dump sends
    /// each an empty `EoR` under the same hold rules as a sendable family,
    /// so a restarting peer need not wait out its RFC 4724 §4.1 selection
    /// deferral for a family we will not advertise. No route is exported.
    SetPeerWithheldFamilies {
        /// Peer whose withheld families are being staged.
        peer: PeerId,
        /// Transport session identity that will accompany `PeerUp`.
        session_id: u64,
        /// Negotiated families absent from `sendable_families`, each with
        /// the reason the session withholds it.
        families: Vec<WithheldFamily>,
    },
    /// Stage the session's RFC 7947 §2.3.2 route-server control-community
    /// context immediately before [`RibUpdate::PeerUp`] builds the initial
    /// Adj-RIB-Out. The session id prevents a collision loser from
    /// overwriting the winner's context. Absent (never sent, or sent as
    /// `None`) means the session does not interpret control communities.
    SetPeerRsControl {
        /// Peer whose control-community context is being staged.
        peer: PeerId,
        /// Transport session identity that will accompany `PeerUp`.
        session_id: u64,
        /// The route server's local ASN for this session when
        /// `rs_control_communities` is enabled; `None` disables
        /// interpretation (full transparency).
        rs_control_asn: Option<u32>,
    },
    /// Stage the session's exact outbound encoder immediately before
    /// [`RibUpdate::PeerUp`] builds the initial Adj-RIB-Out. The session id
    /// prevents a queued collision loser from replacing the winner's encoder.
    SetPeerExportEncoder {
        /// Peer whose exact encoder is being staged.
        peer: PeerId,
        /// Transport session identity that will accompany `PeerUp`.
        session_id: u64,
        /// Session-owned replaceable encoder.
        encoder: Arc<dyn ExactExportEncoder>,
    },
    /// Stage the peer's negotiated GR context before `PeerUp` builds any
    /// outbound state. The startup selection-deferral roster uses this to
    /// exclude Restart-State/non-GR peers and stamp the remaining `EoR` waiter.
    SetPeerGracefulRestartContext {
        /// Peer whose OPEN was negotiated.
        peer: PeerId,
        /// Transport generation that owns this immutable OPEN context.
        session_id: u64,
        /// Peer's RFC 4724 Restart State bit.
        peer_restart_state: bool,
        /// Both speakers advertised Graceful Restart. The peer may be
        /// helper-only, with no listed families (RFC 4724 §3).
        peer_gr_helper: bool,
        /// Restart Time in the peer's GR capability (seconds). Zero skips
        /// the GR phase when this session is lost; the listed families
        /// still count as listed.
        peer_restart_time: u16,
        /// Negotiated families in the peer's GR capability, for retaining
        /// its stale routes on its restart, not for waiting on ours. The
        /// Forwarding State bit is about the restart before this session.
        peer_gr_families: Vec<rustbgpd_wire::GracefulRestartFamily>,
        /// Peer negotiated both basic and enhanced route refresh (RFC 7313), so a
        /// collision-failback convergence wait on `BoRR`/`EoRR` is
        /// fulfillable. For capability 70 alone, transport follows with
        /// [`Self::SetPeerEnhancedRouteRefresh`].
        peer_enhanced_refresh: bool,
        /// Families of the peer's LLGR capability (RFC 9494) with their
        /// Long-Lived Stale Times; empty when LLGR was not negotiated.
        peer_llgr_families: Vec<rustbgpd_wire::LlgrFamily>,
        /// Locally configured `llgr_stale_time` for this session (0 = off).
        local_llgr_stale_time: u32,
    },
    /// Stage the exceptional case of capability 70 without capability 2,
    /// after [`Self::SetPeerGracefulRestartContext`] and before `PeerUp`.
    /// Send markers on operator refresh without arming a wait for a refresh
    /// that we cannot request.
    SetPeerEnhancedRouteRefresh {
        /// Peer whose OPEN was negotiated.
        peer: PeerId,
        /// Transport generation that owns this immutable OPEN context.
        session_id: u64,
    },
    /// Inject a locally-originated route.
    InjectRoute {
        /// The route to inject.
        route: Route,
        /// Completion reply with the local Adj-RIB-In outcome.
        reply: oneshot::Sender<Result<InjectOutcome, RibCommandError>>,
    },
    /// Withdraw a locally-injected route.
    WithdrawInjected {
        /// Prefix to withdraw.
        prefix: Prefix,
        /// Add-Path path identifier (0 = default path).
        path_id: u32,
        /// Reply `Ok(false)` instead of `NotFound` when no local route matches.
        allow_missing: bool,
        /// Owner the caller expects (`""` = unowned); a mismatch is
        /// `FailedPrecondition` unless `override_owner` (ADR-0141).
        owner: String,
        /// Delete regardless of the entry's owner.
        override_owner: bool,
        /// Completion reply: whether a local route was removed, and its tag.
        reply: oneshot::Sender<Result<InjectedRemoval, RibCommandError>>,
    },
    /// Inject a locally-originated route under an owner's lease (ADR-0141).
    InjectLeasedRoute {
        /// The route to inject.
        route: Route,
        /// Lease owner, already validated.
        owner: String,
        /// Lease duration, already validated.
        lease_seconds: u32,
        /// Completion reply with the outcome and the owner's live generation.
        reply: oneshot::Sender<
            Result<(InjectOutcome, crate::injection_lease::LeaseGeneration), RibCommandError>,
        >,
    },
    /// Withdraw every key of each expired lease generation (ADR-0141). Sent
    /// only by the lease expiry task.
    ExpireInjectionLeases {
        /// Expired generations with their deadlines.
        leases: Vec<crate::injection_lease::ExpiredLease>,
    },
    /// Change the own prefixes of the configuration. Sent before the first
    /// session with the whole list, and then for each new configuration in
    /// messages of at most [`CONFIGURED_ROUTES_PAGE`] prefixes. One RIB turn
    /// sends the changes of one message to every neighbor.
    UpdateConfiguredRoutes {
        /// New and changed routes, each local and with
        /// [`crate::route::CONFIGURED_PATH_ID`].
        routes: Vec<Route>,
        /// Prefixes no longer listed.
        withdrawn: Vec<Prefix>,
    },
    /// Query: one bounded page of a resumable route listing. Filtering
    /// and pagination run inside the RIB task with per-page bounded
    /// allocation. Continuations are mutation-fenced unless `live` is set:
    /// a change in the manager's conservative Received, Best, or Advertised
    /// scope class returns [`RoutePageError::Invalidated`] instead of serving
    /// a torn walk. The reply channel doubles as the cancellation token: an
    /// abandoned caller (dropped receiver) skips the scan entirely.
    QueryRoutesPage {
        /// The consumer can display the releasing families captured with this page.
        accept_releasing: bool,
        /// Resume after the cursor in the table as it is now instead of
        /// refusing a continuation whose version changed. The page still
        /// reports its version; every other check is unchanged.
        live: bool,
        /// Which table to read.
        scope: RouteQueryScope,
        /// Optional row filter evaluated inside the RIB task; `None`
        /// keeps every route in scope.
        filter: Option<RouteQueryFilter>,
        /// Resume strictly after this key; `None` starts from the
        /// beginning.
        after: Option<RouteQueryKey>,
        /// Mutation version decoded from the continuation token. `None`
        /// starts a new walk at the scope's current version.
        expected_version: Option<RoutePageVersion>,
        /// Maximum routes on the page (clamped to a server-side cap).
        page_size: usize,
        /// Response channel; a dropped receiver cancels the query.
        reply: oneshot::Sender<Result<RoutePage, RoutePageError>>,
    },
    /// Query: return best routes from the Loc-RIB.
    QueryBestRoutes {
        /// Absolute deadline shared with the caller's complete send-and-reply
        /// wait. The RIB actor cooperatively abandons materialization after it.
        deadline: tokio::time::Instant,
        /// Response channel.
        reply: oneshot::Sender<Vec<Route>>,
    },
    /// Query: return one bounded live-prefix page of Loc-RIB best routes.
    QueryBestRoutesPage {
        /// Resume strictly after this prefix; `None` starts at the beginning.
        after: Option<Prefix>,
        /// Absolute deadline for queued send plus actor materialization.
        deadline: tokio::time::Instant,
        /// Response channel; a dropped receiver cancels the query.
        reply: oneshot::Sender<Result<BestRoutesPage, DataplanePageError>>,
    },
    /// Query: return per-prefix FIB install candidates — the best route plus
    /// its equal-cost (ECMP) next-hop set, bounded by `max_paths`. The
    /// deliberate install-candidate view ADR-0066 builds multipath on.
    QueryFibInstallCandidates {
        /// Max equal-cost next-hops per prefix (per-table `maximum_paths`).
        max_paths: u32,
        /// ADR-0066 multipath-relax: group equal-cost candidates by `AS_PATH`
        /// *length* rather than an exact `AS_PATH` match (global best-path knob).
        relax: bool,
        /// ADR-0068 weighted multipath: when the whole equal-cost group carries a
        /// Link Bandwidth Extended Community, weight next-hops in proportion to
        /// it; otherwise every next-hop stays weight 1 (equal cost).
        weighted: bool,
        /// Absolute deadline shared with the caller's complete send-and-reply
        /// wait. The RIB actor cooperatively abandons materialization after it.
        deadline: tokio::time::Instant,
        /// Response channel.
        reply: oneshot::Sender<Vec<FibInstallCandidate>>,
    },
    /// Query: return one bounded live-prefix page of FIB install candidates.
    QueryFibInstallCandidatesPage {
        /// Resume strictly after this prefix; `None` starts at the beginning.
        after: Option<Prefix>,
        /// Max equal-cost next-hops per prefix, normalized to `1..=256`.
        max_paths: u32,
        /// ADR-0066 multipath-relax selection rule.
        relax: bool,
        /// ADR-0068 weighted multipath selection rule.
        weighted: bool,
        /// Absolute deadline for queued send plus actor materialization.
        deadline: tokio::time::Instant,
        /// Response channel; a dropped receiver cancels the query.
        reply: oneshot::Sender<Result<FibInstallCandidatesPage, DataplanePageError>>,
    },
    /// Query current route and peer-group versions without materializing rows.
    QueryDataplaneVersions {
        deadline: tokio::time::Instant,
        reply: oneshot::Sender<Result<DataplaneVersions, DataplaneExactQueryError>>,
    },
    /// Query the peer-group map and its process-local mutation version.
    QueryPeerGroupsVersioned {
        deadline: tokio::time::Instant,
        reply: oneshot::Sender<Result<VersionedPeerGroups, DataplaneExactQueryError>>,
    },
    /// Query exact Loc-RIB prefixes, preserving input order and absence.
    QueryBestRoutesExact {
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
        reply: oneshot::Sender<Result<ExactBestRoutes, DataplaneExactQueryError>>,
    },
    /// Query exact per-prefix FIB candidates, preserving input order and absence.
    QueryFibInstallCandidatesExact {
        prefixes: Vec<Prefix>,
        max_paths: u32,
        relax: bool,
        weighted: bool,
        deadline: tokio::time::Instant,
        reply: oneshot::Sender<Result<ExactFibInstallCandidates, DataplaneExactQueryError>>,
    },
    /// Query: the compiled export chain installed for one peer, shared
    /// without its live hit counters, for read-only policy comparison.
    /// `None` when the peer has no outbound registration.
    QueryInstalledExportChain {
        /// Target peer.
        peer: PeerId,
        /// Response channel.
        reply: oneshot::Sender<Option<InstalledExportChain>>,
    },
    /// Query: return the current per-peer peer-group map.
    QueryPeerGroups {
        /// Response channel.
        reply: oneshot::Sender<HashMap<PeerId, String>>,
    },
    /// Query: explain why a particular route was selected as best for a prefix.
    ExplainBestPath {
        /// Prefix to explain.
        prefix: Prefix,
        /// Optional peer scope (Add-Path send view). When `Some`, the
        /// response shape is unchanged from the global form: the
        /// Loc-RIB best stays in `best`, and `candidates` lists
        /// every *non-best* route the RIB knows about (the winner is
        /// never repeated in `candidates`). The peer scope adds
        /// per-candidate advertisement tagging:
        /// `advertised_path_id != 0` is set only on candidates that
        /// the named peer would actually receive — i.e. those that
        /// pass the peer's export policy + sendable-family check +
        /// split-horizon / RR suppression and that fall within the
        /// peer's effective `add_path_send_max`. Candidates beyond
        /// the cap or rejected by the filters stay at
        /// `advertised_path_id = 0` so the operator can see *why*
        /// each isn't advertised. Note that ranks in `candidates`
        /// may start at 2 when the Loc-RIB winner (in `best`) is
        /// itself advertised at rank 1 to the peer; rank 1 is
        /// therefore not always present in the candidates list.
        /// When `None`, returns the global Loc-RIB view (every
        /// candidate carries `advertised_path_id = 0`).
        peer: Option<PeerId>,
        /// Response channel. `None` = unknown peer (peer was set but
        /// not registered with this RIB).
        reply: oneshot::Sender<Option<ExplainBestPath>>,
    },
    /// Query: find the closest installed global Loc-RIB ancestor and return
    /// its selected route plus every alternative for that matched prefix.
    LookupBestPath {
        /// Prefix whose canonical ancestors are probed.
        prefix: Prefix,
        /// Response channel. `None` means no installed ancestor exists.
        reply: oneshot::Sender<Option<ExplainBestPath>>,
    },
    /// Query: explain whether the current best route for a prefix would be advertised to a peer.
    ExplainAdvertisedRoute {
        /// The target peer.
        peer: PeerId,
        /// Prefix to explain. For a VPN explain (`rd` set) this is the
        /// RD-scoped inner prefix.
        prefix: Prefix,
        /// `Some` = explain the VPNv4/VPNv6 (SAFI 128) route identified
        /// by `(rd, prefix)` instead of the plain unicast prefix.
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
        /// `true` = explain the labeled-unicast (SAFI 4, RFC 8277) route
        /// for `prefix` instead of the plain unicast prefix. Mutually
        /// exclusive with `rd` (callers validate; `rd` wins here).
        labeled: bool,
        /// Optional exact Adj-RIB-In path to explain. Supported only for
        /// negotiated unicast Add-Path send.
        source: Option<RouteSourceIdentity>,
        /// Response channel.
        reply: oneshot::Sender<Result<ExplainAdvertisedRoute, ExplainAdvertisedRouteError>>,
    },
    /// Per-peer export dispositions of locally injected unicast routes,
    /// identified by their local Adj-RIB-In keys `(prefix, path_id)`.
    /// Destinations are the sessions registered for outbound updates plus,
    /// when `managed` is set, every managed peer without one, in
    /// destination order per key, keys in query order, at most `page_size`
    /// entries per page. The caller bounds `keys` (non-empty, unique parsed
    /// keys, at most [`crate::manager::LOCAL_ROUTE_EXPORT_MAX_KEYS`]).
    QueryLocalRouteExport {
        /// Local route keys, in walk order. `None` holds the place of a key
        /// the caller could not parse: it lists like a key with no local
        /// route.
        keys: Vec<Option<(Prefix, u32)>>,
        /// Managed peers, listed as not Established unless registered.
        managed: Option<Vec<ExportDestination>>,
        /// Resume here, provided the walk's state still matches the version
        /// of the page that returned this cursor.
        resume: Option<(RouteExportCursor, RouteExportVersion)>,
        /// Entries per page, clamped to `1..=ROUTE_QUERY_MAX_PAGE_SIZE`.
        page_size: usize,
        /// Response channel.
        reply: oneshot::Sender<Result<RouteExportPage, RouteExportPageError>>,
    },
    /// [`Self::QueryLocalRouteExport`] for locally injected `FlowSpec`
    /// rules, under the same walk, paging and version contract; the caller
    /// bounds `keys` the same way.
    QueryLocalFlowSpecExport {
        /// The local rules' keys, in walk order. `None` holds the place of
        /// a key the caller could not parse: it lists like a key with no
        /// local rule.
        keys: Vec<Option<crate::route::FlowSpecKey>>,
        /// Managed peers, listed as not Established unless registered.
        managed: Option<Vec<ExportDestination>>,
        /// Resume here, provided the walk's state still matches the version
        /// of the page that returned this cursor.
        resume: Option<(RouteExportCursor, RouteExportVersion)>,
        /// Entries per page, clamped to `1..=ROUTE_QUERY_MAX_PAGE_SIZE`.
        page_size: usize,
        /// Response channel.
        reply: oneshot::Sender<Result<RouteExportPage, RouteExportPageError>>,
    },
    /// One page of the injected keys `owner` holds in
    /// [`crate::injection_lease::InjectedKeyCursor`] order, at most
    /// `page_size` of them. The reply is `None` when `resume` was bound to
    /// another daemon incarnation or owner generation than the current one.
    QueryLeasedKeys {
        /// Lease owner.
        owner: String,
        /// Where a later page resumes; `None` starts a walk.
        resume: Option<crate::injection_lease::LeasedKeysResume>,
        /// Keys per page, clamped to `1..=ROUTE_QUERY_MAX_PAGE_SIZE`.
        page_size: usize,
        /// Response channel.
        reply: oneshot::Sender<Option<crate::injection_lease::LeasedKeysPage>>,
    },
    /// A controller finished replaying its desired state into incarnation
    /// `incarnation` (the planned-restart End-of-RIB grace window). Sent on
    /// the primary channel, so it is applied after the controller's earlier
    /// injections.
    MarkReplayComplete {
        /// Controller (lease owner syntax).
        owner: String,
        /// The daemon incarnation the controller replayed into.
        incarnation: u64,
        /// Response channel; a stale incarnation is
        /// [`RibCommandError::FailedPrecondition`].
        reply: oneshot::Sender<Result<crate::manager::ReplayComplete, RibCommandError>>,
    },
    /// Subscribe to route change events via broadcast channel.
    SubscribeRouteEvents {
        /// Response channel carrying the broadcast receiver.
        reply: oneshot::Sender<broadcast::Receiver<Arc<RouteEvent>>>,
    },
    /// Subscribe to FIB install-candidate changes: `Some(prefix)` marks one
    /// dirty prefix, `None` asks for a full reconcile. The manager sends a
    /// change whenever unicast distribution runs for a prefix set, including
    /// changes that keep the Loc-RIB best (an equal-cost member added,
    /// withdrawn, or re-advertised with a new next hop). Route events only
    /// cover best-path changes. A batch over the channel bound sends one
    /// `None`.
    SubscribeFibCandidateChanges {
        /// Response channel carrying the broadcast receiver.
        reply: oneshot::Sender<broadcast::Receiver<Option<Prefix>>>,
    },
    /// Query recent route change events from the bounded in-memory history.
    QueryRouteEventHistory {
        /// Optional peer filter. Matches both the current and previous
        /// best-path peer so peer-scoped queries include withdraws and
        /// best-path moves away from the peer. An address, not a handle:
        /// history also names neighbors since deleted or re-added.
        peer: Option<IpAddr>,
        /// Interface of a scoped `peer`, matched against the interface each
        /// event recorded. `None` selects a numbered peer.
        peer_interface: Option<Arc<str>>,
        /// Optional address-family filter. `None` = all unicast families.
        afi: Option<Afi>,
        /// Optional exact prefix filter. `None` = all unicast prefixes.
        prefix: Option<Prefix>,
        /// Maximum events to return from the recent window. 0 = manager default.
        limit: usize,
        /// Response channel carrying events ordered oldest-to-newest within
        /// the selected recent window.
        reply: oneshot::Sender<Vec<RouteEvent>>,
    },
    /// Subscribe to VPN best-path change keys. The subscriber keeps its
    /// own view, buffers keys while paging `QueryVpnBestPage`, and resyncs
    /// after `Lagged`. No channel or per-change send exists until the first
    /// subscription, and the channel is dropped when no receiver remains.
    SubscribeVpnChanges {
        /// Response channel carrying the broadcast receiver.
        reply: oneshot::Sender<broadcast::Receiver<rustbgpd_wire::VpnRouteKey>>,
    },
    /// Subscribe to EVPN best-path change events. Distinct from
    /// `SubscribeRouteEvents` because EVPN routes are keyed by
    /// `EvpnRouteKey`, not `Prefix`, and the event payload carries
    /// the full new best path so subscribers (e.g., the daemon's
    /// local-MAC originator) don't need a follow-up RIB query to
    /// build a `RemoteMacView`.
    SubscribeEvpnRouteEvents {
        /// Response channel carrying the broadcast receiver.
        reply: oneshot::Sender<broadcast::Receiver<Arc<EvpnRouteEvent>>>,
    },
    /// Query recent EVPN best-path change events from the bounded in-memory history.
    QueryEvpnRouteEventHistory {
        /// Optional peer filter. Matches both the current and previous best-path peer.
        /// An address, not a handle: history also names neighbors since
        /// deleted or re-added.
        peer: Option<IpAddr>,
        /// Event-time scope of `peer`, empty for a numbered neighbor.
        peer_interface: Option<Arc<str>>,
        /// Optional EVPN route type filter. `None` = all route types.
        route_type: Option<u8>,
        /// Optional Route Distinguisher filter. `None` = all RDs.
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
        /// Optional event type filter. Empty = all EVPN event types.
        event_types: std::collections::BTreeSet<crate::event::RouteEventType>,
        /// Maximum events to return in one page. 0 uses the server page cap,
        /// and larger values clamp to the same cap.
        limit: usize,
        /// Optional exclusive upper sequence bound for paging older retained
        /// events; `None` starts from the newest retained event.
        before_seq: Option<u64>,
        /// Response channel carrying one page of events ordered oldest-to-newest
        /// plus the cursor for older matching events.
        reply: oneshot::Sender<EvpnRouteEventHistoryPage>,
    },
    /// End-of-RIB marker received from a peer for a given address family.
    EndOfRib {
        /// The peer that sent the `EoR`.
        peer: PeerId,
        /// Transport session identity of the emitting session. A stale
        /// `EoR` from a superseded session must not complete the
        /// registered session's GR/LLGR stale sweep for the family (see
        /// `RoutesReceived::session_id`).
        session_id: u64,
        /// Address family identifier.
        afi: Afi,
        /// Subsequent address family identifier.
        safi: Safi,
    },
    /// Peer entered graceful restart — preserve routes but mark stale.
    PeerGracefulRestart {
        /// The restarting peer.
        peer: PeerId,
        /// Transport session identity (peer-manager scoped generation) of
        /// the session that went down with GR. Subject to the same
        /// stale-teardown discard rule as `PeerDown::session_id` — a GR
        /// flap from a superseded session must not mark the surviving
        /// session's routes stale. When the id matches, GR stale-path
        /// retention behaves exactly as before stamping.
        session_id: u64,
        /// Peer's advertised restart time (seconds).
        restart_time: u16,
        /// Our configured stale routes time (seconds).
        stale_routes_time: u64,
        /// Families from the peer's Graceful Restart capability. With a zero
        /// `restart_time` none of them has a GR phase ([`retention_phases`]).
        gr_families: Vec<(Afi, Safi)>,
        /// Both speakers exchanged the RFC 8538 N bit on the ending session.
        peer_notification_gr: bool,
        /// Whether the peer supports Long-Lived Graceful Restart (RFC 9494).
        peer_llgr_capable: bool,
        /// Per-family LLGR stale times from the peer's capability.
        peer_llgr_families: Vec<rustbgpd_wire::LlgrFamily>,
        /// Our configured LLGR stale time (seconds). 0 = disabled.
        llgr_stale_time: u32,
    },
    /// Query the all-family Loc-RIB best-route count. During an incremental
    /// startup release this is the last complete count before publication.
    QueryLocRibCount {
        /// Response channel.
        reply: oneshot::Sender<usize>,
    },
    /// Query one actor-owned snapshot for the periodic per-peer BMP stats
    /// report: post-policy Adj-RIB-Out counts plus exact post-policy
    /// Adj-RIB-In RPKI validation counts.
    QueryBmpPeerStats {
        /// Response channel.
        reply: oneshot::Sender<BmpPeerStats>,
    },
    /// Query: return the number of prefixes advertised to a specific peer.
    QueryAdvertisedCount {
        /// The target peer.
        peer: PeerId,
        /// Response channel.
        reply: oneshot::Sender<usize>,
    },
    /// Query: how many of a peer's Adj-RIB-In routes are still retained as
    /// Graceful Restart or Long-Lived Graceful Restart stale.
    ///
    /// ADR-0112 needs this before it lets a live RFC 8212 import-presence edit
    /// touch a peer that is not Established. Session-local route bookkeeping
    /// cannot answer it: the session actor can have cleared its own route set
    /// while the RIB still serves the routes it learned under the prior policy,
    /// and re-evaluating those against a new verdict is exactly the pairing the
    /// ADR forbids.
    QueryPeerRetainedStale {
        /// The target peer.
        peer: PeerId,
        /// Response channel.
        reply: oneshot::Sender<usize>,
    },
    /// Query: whether a peer's Adj-RIB-In still retains GR or LLGR stale
    /// routes, and when the RIB next acts on them.
    ///
    /// ADR-0142 keeps an unbound interface-only neighbor's last address
    /// reserved until this retention ends; the deadline tells the peer
    /// manager when to ask again instead of polling.
    QueryPeerRetention {
        /// The target peer.
        peer: PeerId,
        /// Response channel.
        reply: oneshot::Sender<PeerRetention>,
    },
    /// Ordered read-only confirmation that an original session's import is
    /// gone from one peer, across every Adj-RIB-In family.
    ///
    /// The peer manager sends this only on the primary lane, after the
    /// original session's terminal messages (including the hand-off's
    /// detached tail) were forwarded, so this message's FIFO position is the
    /// caller's ordered proof. The RIB answers from registration/staging
    /// state plus `AdjRibIn::family_table_lengths`; it never scans routes and
    /// keeps no teardown record. A replacement
    /// registered or staged before this message is
    /// [`ImportRollbackTeardown::SessionPresent`] even with zero rows, so a
    /// reconnect never reads as the old session being gone. During paced work
    /// the message is a read that must not overtake an earlier lifecycle or
    /// data message; the ready/`/readyz` fast lane cannot answer it. If a
    /// selection release has already parked earlier primary work, the read
    /// fails closed with [`ImportRollbackTeardown::Unconfirmed`]; otherwise
    /// its bounded observation is captured at admission and never re-read
    /// after later mutations, so a later state change cannot turn a refusal
    /// into a confirmation.
    ConfirmImportRollbackTeardown {
        /// The peer whose Adj-RIB-In is checked.
        peer: PeerId,
        /// The original session's id, echoed by every reply.
        session_id: u64,
        /// Response channel.
        reply: oneshot::Sender<ImportRollbackTeardown>,
    },
    /// Query: [`Self::QueryPeerRetention`] for several peers in one turn,
    /// answered in the order asked. The peer manager keeps an idle dynamic
    /// neighbor's identity until its retention ends, and checks every due
    /// neighbor with one query.
    QueryPeerRetentions {
        /// The target peers.
        peers: Vec<PeerId>,
        /// Response channel: one retention per peer, in order.
        reply: oneshot::Sender<Vec<PeerRetention>>,
    },
    /// Query a peer's live shared-group label, private-path reason
    /// (`policy_peer_context`, `add_path_send`, `per_client_best`,
    /// `orr_vantage`, `orf_installed`, or recoverable `slow_peer`), or empty
    /// when no outbound registration exists.
    QueryPeerUpdateGroup {
        /// The target peer.
        peer: PeerId,
        /// Response channel.
        reply: oneshot::Sender<String>,
    },
    /// Query: atomically return neighbor-facing live outbound state.
    QueryPeerOutboundState {
        /// The target peer.
        peer: PeerId,
        /// Response channel.
        reply: oneshot::Sender<PeerOutboundState>,
    },
    /// On the general query lane, return the peers' RIB fields and optional
    /// update-group comparison together from one actor turn. Neighbor RPCs
    /// using [`RibSummaryQuery`] at replacement checkpoints follow that
    /// lane's per-peer read boundary.
    QueryNeighborRibSnapshots {
        /// Peers to snapshot, in the desired response order.
        peers: Vec<PeerId>,
        /// Optional `(primary, comparison)` update-group comparison.
        comparison: Option<(PeerId, PeerId)>,
        /// Also return rows for neighbors with GR/LLGR retention that
        /// `peers` does not name.
        include_retained: RetainedRows,
        /// Response channel.
        reply: oneshot::Sender<NeighborRibSnapshotResponse>,
    },
    /// Query: how many peers await an outbound resync, and since when.
    /// A peer marked dirty again before its resync keeps one episode, so a
    /// later generation never queues a second replay.
    QueryOutboundConvergence {
        /// Response channel.
        reply: oneshot::Sender<OutboundConvergence>,
    },
    /// What a neighbor still waits for since the last start, in words for the
    /// operator; `None` once a new restart costs no neighbor its kept routes.
    QueryRestartRecovery {
        /// Response channel.
        reply: oneshot::Sender<Option<String>>,
    },
    /// Side-effect-free snapshot used by config impact planning.
    QueryUpdateGroupSnapshot {
        reply: oneshot::Sender<UpdateGroupSnapshot>,
    },
    /// TEST ONLY: a peer's advertised VPN view recomputed from manager
    /// state — the Φ-filtered group table for a VPN-grouped member, the
    /// per-peer Adj-RIB-Out otherwise. The update-groups oracle's
    /// invariant checker (design §5) compares this against the folded
    /// emitted stream after every scenario step.
    #[cfg(test)]
    TestQueryVpnAdvertised {
        /// The target peer.
        peer: PeerId,
        /// Response channel: `(Debug-formatted VpnRouteKey, source peer)`.
        reply: oneshot::Sender<Vec<(String, PeerId)>>,
    },
    /// Test/benchmark transient outbound-distribution state that must be
    /// empty after a differential-oracle scenario reaches quiescence.
    #[cfg(any(test, feature = "bench-internals"))]
    TestQueryOutboundHealth {
        /// Response channel: dirty peers, forced peers, group-dirty members,
        /// group tombstones, regroup baselines, and carried extra-withdraw
        /// residue, respectively.
        reply: oneshot::Sender<(usize, usize, usize, usize, usize, usize)>,
    },
    /// History capture must wait for the private VPN/EVPN tables started
    /// by new RT membership, even after the initial End-of-RIB.
    #[cfg(feature = "history-pages")]
    HistoryVpnScanPending {
        /// Peer whose RT membership changed.
        peer: PeerId,
        /// Whether the walk still has a cursor in any family.
        reply: oneshot::Sender<bool>,
    },
    /// Benchmark-only transaction: grant one owned receiver credit, then run
    /// the ordinary VPN receipt handler without an intervening retry timer.
    #[cfg(feature = "bench-internals")]
    BenchVpnAdmissionWithCredit {
        /// Each receiver acknowledges exactly one harmless queue filler drain.
        grants: Vec<(oneshot::Sender<()>, BenchCreditAcknowledgement)>,
        /// Must be an ordinary `VpnRoutesReceived` input, never a nested transaction.
        update: Box<RibUpdate>,
        /// Reply after the ordinary handler has observed queue admission.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// TEST ONLY: distinguish a scheduled recovery from an ordinary queue drain.
    #[cfg(test)]
    TestQueryPeerOutboundDirty {
        /// The target peer.
        peer: PeerId,
        /// Whether the peer has a deferred outbound update.
        reply: oneshot::Sender<bool>,
    },
    /// TEST ONLY: every kind of outbound work still owed to a peer, so a
    /// liveness check sees debt that is not a dirty resync.
    #[cfg(test)]
    TestQueryPeerOutboundOwed {
        /// The target peer.
        peer: PeerId,
        /// The owed work.
        reply: oneshot::Sender<OutboundOwed>,
    },
    /// TEST ONLY: evidence that the clean policy transition scales with plans
    /// and compatible wire cohorts rather than members.
    #[cfg(test)]
    TestQueryPolicyTransitionStats {
        /// Plan builds, full probes, route-shell materializations, max actor
        /// poll in nanoseconds, and actual state-machine poll count.
        reply: oneshot::Sender<(usize, usize, usize, u128, usize)>,
    },
    /// TEST ONLY: prospective destination groups that have no committed member.
    #[cfg(test)]
    TestQueryUncommittedPolicyTransitionGroups {
        /// Response channel for the number of still-unowned group RIBs.
        reply: oneshot::Sender<usize>,
    },
    /// Preflight an outbound prefix-limit edit across every affected live
    /// peer and hold it as an inactive prepared transaction (ADR-0113).
    ///
    /// Nothing observable changes: the running limits, admission state,
    /// Adj-RIB-Out, and wire state stay as they are until
    /// the same transaction is staged or activated.
    PrepareOutboundPrefixLimits {
        /// Caller transaction identity; activation is idempotent by it.
        txn: u64,
        /// Candidate resolver tables for the whole running configuration.
        config: OutboundPrefixLimitConfig,
        /// Every family that is already above its candidate, or `Ok`.
        reply: oneshot::Sender<Result<(), Vec<OutboundPrefixLimitViolation>>>,
    },
    /// Enforce only the tightenings of a prepared SIGHUP generation until
    /// `ApplyOutboundPrefixLimits` commits or rolls back the same transaction.
    StageOutboundPrefixLimits {
        /// Transaction identity from the matching prepare.
        txn: u64,
        /// The same all-peer recheck as direct activation.
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Activate or discard a prepared or staged outbound prefix-limit transaction.
    ///
    /// Activation resolves the candidate for every session live now, and
    /// atomically rechecks the admission epoch and the lowering
    /// preconditions; a prepared session that grew past its candidate
    /// rejects the whole activation rather than applying part of it. A
    /// session that registered after preparation, or was still being sent its
    /// initial table then, takes the new limit even when it is already above
    /// it, and withholds net-new prefixes.
    ApplyOutboundPrefixLimits {
        /// Transaction identity from the matching prepare.
        txn: u64,
        /// `true` activates, `false` discards the preparation.
        activate: bool,
        /// Response channel; `Err` describes the drift that rejected it.
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Go back to the outbound maxima of the state that a stopped reload
    /// settles on. Nothing is refused and nothing is withdrawn: a session that
    /// used the reload's room and is now above its maximum keeps its prefixes,
    /// and net-new ones are withheld.
    RestoreOutboundPrefixLimits {
        /// A new transaction identity.
        txn: u64,
        /// Resolver tables for the whole running configuration.
        config: OutboundPrefixLimitConfig,
        /// Response channel.
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// A runtime delete removed this neighbor or peer group from the running
    /// configuration, so its outbound maximum goes too. A replacement deletes
    /// and adds the neighbor again without this message and keeps the limit.
    ForgetOutboundPrefixLimit {
        /// The delete's place among the prefix-limit transactions: a later
        /// one installed its whole table without the deleted entry, or with a
        /// new one, and this changes nothing in it.
        txn: u64,
        /// The deleted neighbor or peer group.
        owner: OutboundPrefixLimitOwner,
    },
    /// Replace the effective export policy for a peer and resync outbound state.
    ReplacePeerExportPolicy {
        /// The target peer.
        peer: PeerId,
        /// When retrying an obligation on one registration, do not mutate a successor.
        expected_registration: Option<ExportRegistration>,
        /// New effective export policy (`None` = permit-all/global fallback resolved already).
        export_policy: Option<PolicyChain>,
        /// Response channel for success/failure.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Replace a cohort of peer export policies as one optimized RIB transaction.
    ///
    /// Clean, equivalent grouped-to-grouped unicast members may share one
    /// transition inventory and exact-probe plan. A partial commit returns the
    /// limited members that still need individual admission. A precommit
    /// fallback hands the caller its whole batch.
    ReplacePeerExportPolicies {
        /// Only an initial prepared forward command may yield a suffix.
        preparation: Option<CohortPreparation>,
        /// Replacements in caller transaction order.
        replacements: Vec<PeerExportPolicyReplacement>,
        /// Response channel for failure or the committed/per-peer-handoff outcome.
        reply: oneshot::Sender<Result<ExportPolicyCohortOutcome, String>>,
    },
    /// Apply a batch of authoritative export-policy replacements in one
    /// actor call with one trailing distribution pass — the batched form
    /// of [`RibUpdate::ReplacePeerExportPolicy`] used when the optimized
    /// clean-transition cohort replies
    /// [`ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply`]
    /// (ADR-0105's complete fallback; per-client-best groups always land
    /// here per ADR-0126 Decision 8).
    ///
    /// Contract: replacements naming peers no longer registered for
    /// outbound updates are skipped (a reconnect installs the desired
    /// policy — the same posture as the serial per-peer loop this
    /// replaces). The reply lists unapplied members in caller order.
    /// They retain their installed chain until the caller sends them through
    /// [`RibUpdate::ApplyPacedExportPolicies`]. This includes changed members
    /// outside a shared cohort, even sessions with no sendable families.
    ///
    /// On large tables a cohort can also hand back individual members. For
    /// example, if a previous policy still owes withdrawals during selection
    /// deferral and the sent-route record cannot grow, the member keeps its
    /// source table and record while ready siblings commit. For members
    /// that do commit, wire delivery is best-effort: a failed send leaves
    /// the member dirty for resync from the committed state.
    ReplacePeerExportPoliciesAuthoritatively {
        /// Replacements in caller transaction order.
        replacements: Vec<PeerExportPolicyReplacement>,
        /// Response channel: the deferred peers in caller order, or failure.
        reply: oneshot::Sender<Result<Vec<PeerId>, RibCommandError>>,
    },
    /// Apply members the authoritative batch handed back, in caller order,
    /// through the batch's per-member body and one shared distribution pass,
    /// for as many members as are predicted to fit the paced turn budget. The
    /// first member always runs. Members not reached keep their installed
    /// chain and come back in `pending`; the caller sends them in the next
    /// command with the returned cost. Unregistered peers come back in
    /// `skipped`. Duplicate peers reject the command before any mutation. A
    /// command whose caller already dropped the reply is skipped whole.
    ApplyPacedExportPolicies {
        /// Remaining members in caller transaction order.
        replacements: Vec<PeerExportPolicyReplacement>,
        /// The walk's cost estimate from the previous reply; `None` on the
        /// first command, which then applies one member.
        cost: Option<PacedMemberCost>,
        /// Response channel: what was applied and what remains.
        reply: oneshot::Sender<Result<PacedApplyOutcome, RibCommandError>>,
    },
    /// Restore prior export policies through the clean transition: the
    /// first command of an exact rollback of two or more members.
    ///
    /// Replacements execute in reverse supplied order, as
    /// [`RibUpdate::RestorePeerExportPoliciesAuthoritatively`] executes them,
    /// in the bounded phases of [`RibUpdate::ReplacePeerExportPolicies`]. A
    /// member not registered at acceptance is acknowledged `NotFound`. The
    /// transition runs to its commit or handoff whether or not its caller
    /// still holds the reply. On a handoff the caller sends the
    /// authoritative restore.
    RestorePeerExportPolicies {
        /// Prior policies in original forward-application order.
        replacements: Vec<PeerExportPolicyReplacement>,
        /// Response channel: the commit's receipts, the handoff, or failure.
        reply: oneshot::Sender<Result<ExportPolicyRestoreOutcome, String>>,
    },
    /// Restore prior export policies: the authoritative command of
    /// an exact rollback, sent first for a single member and after a
    /// zero-move handoff of [`RibUpdate::RestorePeerExportPolicies`].
    ///
    /// Duplicate peer identities reject the complete batch before mutation.
    /// Otherwise replacements execute in reverse supplied order and return one
    /// ordered [`PeerExportPolicyRestoreReceipt`] per input member. A missing
    /// outbound registration is acknowledged as `NotFound`, never silently
    /// collapsed into success. As in the forward batch, a member handed
    /// back even from a shared cohort keeps its installed chain and is
    /// acknowledged as `Deferred`. The caller restores these members through
    /// [`RibUpdate::RestorePacedExportPolicies`]. The command is never
    /// skipped, whether or not its caller still holds the reply.
    RestorePeerExportPoliciesAuthoritatively {
        /// Prior policies in original forward-application order.
        replacements: Vec<PeerExportPolicyReplacement>,
        /// Ordered receipts in rollback execution order.
        reply: oneshot::Sender<Result<Vec<PeerExportPolicyRestoreReceipt>, RibCommandError>>,
    },
    /// Restore members a rollback batch acknowledged as `Deferred`: one
    /// command of the paced restore, with the semantics and reply of
    /// [`RibUpdate::ApplyPacedExportPolicies`], except that it is applied
    /// even when its caller has dropped the reply. A rollback is never
    /// abandoned.
    RestorePacedExportPolicies {
        /// Remaining members, newest first.
        replacements: Vec<PeerExportPolicyReplacement>,
        /// The walk's cost estimate from the previous reply.
        cost: Option<PacedMemberCost>,
        /// Response channel: what was restored and what remains.
        reply: oneshot::Sender<Result<PacedApplyOutcome, RibCommandError>>,
    },
    /// Create and stage the prospective destination update-group of an
    /// upcoming [`RibUpdate::ReplacePeerExportPolicies`] cohort — without
    /// the transition fence.
    ///
    /// Staging proceeds in budgeted actor slices interleaved with ordinary
    /// mutation traffic, and the created group is kept current by the
    /// ordinary all-groups staging pass exactly like any owned group, so
    /// its table is live (not a stale snapshot) whenever the cohort
    /// transition arrives. The transition's `StageDestination` phase then
    /// finds the destination `Maintained` and skips its fenced full-table
    /// staging walk — the dominant share of the fenced reload wall at
    /// route-server scale, during which every queued churn delta stalls.
    ///
    /// Best-effort: an `Err` reply (or a dropped reply) only means the
    /// transition will stage the destination itself under the fence, as
    /// before. The caller owns sending
    /// [`RibUpdate::DiscardPreparedExportPolicyDestination`] if its cohort
    /// transaction fails before the transition command is sent.
    PrepareExportPolicyDestination {
        /// Identity of the optional preparation issued by this transaction.
        preparation: Option<std::num::NonZeroU64>,
        /// Exemplar cohort member; its peer flags seed the group profile.
        peer: PeerId,
        /// The destination export chain (`None` = permit-all resolved).
        export_policy: Option<PolicyChain>,
        /// Both successful outcomes retain the table until adoption or discard.
        reply: oneshot::Sender<Result<DestinationPreparation, String>>,
    },
    /// Release an unused prepared destination when its cohort fails or its
    /// individual admission walk settles. A scoped release identifies the
    /// original preparation even if the same group has since been prepared
    /// again. Occupied groups keep their tables.
    DiscardPreparedExportPolicyDestination {
        /// The exemplar peer passed to the matching prepare.
        peer: PeerId,
        /// The destination export chain passed to the matching prepare.
        export_policy: Option<PolicyChain>,
        /// Restrict settlement of a partial clean batch to its own completed preparation.
        prepared_batch: Option<std::num::NonZeroU64>,
    },
    /// Re-evaluate installed export policies after their shared dataset
    /// contents change. Each affected group is staged once, then its members
    /// receive the resulting view; ungrouped peers re-evaluate individually.
    /// Chain instances and their counters are preserved. The reply acknowledges
    /// recomputation and distribution responsibility, not remote receipt.
    ReevaluatePeerExportPolicies {
        /// Peers whose installed export policies must be re-evaluated.
        peers: Vec<PeerId>,
        /// Every dataset content swap since the targets' exports were last
        /// settled. With `Some`, the RIB re-evaluates only routes whose
        /// prefix or origin AS the swaps answer differently, when it can
        /// prove that bound; otherwise, or with `None`, it re-evaluates
        /// every route.
        swaps: Option<Vec<DatasetSwap>>,
        /// Response channel for success/failure.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Install the complete conditional-advertisement definition and
    /// attachment set (ADR-0137). Definitions with unchanged content keep
    /// their tracker state; changed ones are evaluated immediately, except
    /// that one whose `condition_policy` reads a dataset in
    /// `swapping_datasets` is held: it keeps its prior applied state (a new
    /// one stays pending) and is not observed, even on route churn, until
    /// [`RibUpdate::ReobserveConditionalAdvertisements`] runs after the
    /// dataset publish. Peers whose gate inputs change are resynced through
    /// the bounded resync.
    /// The reply carries the capture that
    /// [`RibUpdate::RestoreConditionalAdvertisements`] reinstates.
    InstallConditionalAdvertisements {
        /// The complete set to install.
        set: crate::ConditionalAdvertisementSet,
        /// Displaced configured names and their private copies. Preserve
        /// the prior applied decisions until the closing install.
        prior_gates: std::collections::BTreeMap<Arc<str>, Arc<str>>,
        /// Datasets the same generation publishes after this install. A new
        /// or changed definition whose `condition_policy` reads one is held
        /// until the re-observation after the publish.
        swapping_datasets: Vec<String>,
        /// Prior tracker state and attachments, for compensation.
        reply: oneshot::Sender<crate::ConditionalAdvertisementCapture>,
    },
    /// Reinstate a captured conditional-advertisement install without
    /// re-evaluating it: applied states and settle deadlines stand. A
    /// definition with the same content, none of whose datasets was published
    /// since the capture, keeps its live state instead.
    RestoreConditionalAdvertisements {
        /// Capture returned by the install being compensated.
        capture: crate::ConditionalAdvertisementCapture,
        /// Acknowledged once the restore has committed.
        reply: oneshot::Sender<()>,
    },
    /// Re-observe conditional-advertisement conditions whose
    /// `condition_policy` references one of the swapped datasets, under the
    /// ordinary settle debounce. The reply carries the tracker state from
    /// before the re-observation. With no dataset named, nothing is
    /// evaluated: a generation takes this capture before it publishes a
    /// dataset, for [`RibUpdate::RestoreConditionalAdvertisements`] to
    /// reinstate if the swap is rolled back.
    ReobserveConditionalAdvertisements {
        /// Swapped dataset names.
        datasets: Vec<String>,
        /// Definitions the same generation's install added or changed. The
        /// install evaluated them against the prior dataset contents, so
        /// they are evaluated again immediately rather than debounced.
        changed: Vec<Arc<str>>,
        /// Acknowledged once the observations are recomputed.
        reply: oneshot::Sender<crate::ConditionalAdvertisementCapture>,
    },
    /// Replace the reload owner's outbound admission holds. A held writer
    /// defers to ordinary backpressure recovery until its policy and wire
    /// profile have both been applied or restored.
    SetExportReloadHolds {
        /// Endpoints also cover dynamic peers still waiting for a RIB ID.
        peers: std::collections::BTreeSet<PeerEndpoint>,
        /// Acknowledged after the admission change, not after replay.
        reply: oneshot::Sender<()>,
    },
    /// Explicit, bounded unicast wire replay for the named live session.
    ReplayPeerOutbound {
        /// Target peer address.
        peer: PeerId,
        /// Exact outbound registration that accepted the operator command.
        session_id: u64,
        /// Complete negotiated unicast set, including unsendable empty families.
        families: Vec<(Afi, Safi)>,
        /// Metadata-only operation token; cancellation suppresses completion.
        replay: Arc<rustbgpd_bmp::BmpReplay>,
        /// Acknowledges scheduling, not socket or collector completion. Sent
        /// before the first replayed table.
        reply: tokio::sync::oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Force re-emission of all currently-advertised routes to a peer
    /// without changing policy. Used when an outbound *attribute*
    /// surface changes (e.g. RFC 8326 `GRACEFUL_SHUTDOWN` community
    /// attach toggle) so the peer sees the updated wire form.
    RefreshPeerOutbound {
        /// The target peer.
        peer: PeerId,
        /// Acknowledges acceptance, not completion of a paged resend.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
        /// Optional pacing signal for the background refresher. Dropped
        /// when the replay finishes, parks on a full queue or hands back.
        done: Option<oneshot::Sender<()>>,
    },
    /// An operator asks for a peer's routes to be sent again. A peer that
    /// advertised Enhanced Route Refresh (RFC 7313, capability 70) gets them as
    /// if it had asked for its families itself, between `BoRR` and `EoRR`. For
    /// any other peer this is [`Self::RefreshPeerOutbound`].
    OperatorRefreshOutbound {
        /// The target peer.
        peer: PeerId,
        /// Acknowledges acceptance, not completion of the resend.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Peer sent us a ROUTE-REFRESH — re-advertise our Loc-RIB for this family.
    RouteRefreshRequest {
        /// The requesting peer.
        peer: PeerId,
        /// Transport session identity of the emitting session. A stale
        /// request from a superseded session would only trigger a
        /// spurious re-advertisement, but it is discarded by the same
        /// rule for consistency (see `RoutesReceived::session_id`).
        session_id: u64,
        /// Address family identifier.
        afi: Afi,
        /// Subsequent address family identifier.
        safi: Safi,
        /// Coalescing flag shared with the session for this family. The
        /// session sets it when it queues this request and drops duplicate
        /// requests while it is set; the RIB clears it when it dequeues the
        /// request, before the replay reads the Loc-RIB. A duplicate queued
        /// earlier is therefore answered by this replay, and a request that
        /// arrives once the replay has started gets exactly one more.
        queued: Arc<AtomicBool>,
    },
    /// Peer sent Beginning-of-RIB-Refresh (RFC 7313) for this family.
    BeginRouteRefresh {
        /// The peer that sent `BoRR`.
        peer: PeerId,
        /// Transport session identity of the emitting session. A stale
        /// `BoRR` from a superseded session must not open an enhanced-
        /// refresh window over the registered session's Adj-RIB-In (see
        /// `RoutesReceived::session_id`).
        session_id: u64,
        /// Address family identifier.
        afi: Afi,
        /// Subsequent address family identifier.
        safi: Safi,
    },
    /// Peer sent End-of-RIB-Refresh (RFC 7313) for this family.
    EndRouteRefresh {
        /// The peer that sent `EoRR`.
        peer: PeerId,
        /// Transport session identity of the emitting session. A stale
        /// `EoRR` from a superseded session must not close the registered
        /// session's enhanced-refresh window early and sweep its
        /// refresh-stale routes (see `RoutesReceived::session_id`).
        session_id: u64,
        /// Address family identifier.
        afi: Afi,
        /// Subsequent address family identifier.
        safi: Safi,
    },
    /// Local enhanced-route-refresh accounting expired for this family.
    /// This synthetic event sweeps the RIB refresh window but cannot stand in
    /// for an RFC 7313 `EoRR` received from the peer.
    RouteRefreshTimeout {
        /// Peer whose refresh accounting window expired.
        peer: PeerId,
        /// Transport session identity owning the accounting window.
        session_id: u64,
        /// Address family identifier.
        afi: Afi,
        /// Subsequent address family identifier.
        safi: Safi,
    },
    /// Publish a complete set of unreachable next hops. An absent address
    /// is neutral; delivery shares the validation walk's ordering fence.
    NextHopSnapshot {
        /// Received global addresses, after import policy.
        down: std::sync::Arc<std::collections::HashSet<std::net::IpAddr>>,
    },
    /// The RPKI caches changed one or both validation tables. Tables that
    /// changed together arrive together, so that no route is judged with a
    /// pair that never existed.
    ValidationTables {
        /// The new tables. The first table of a kind always revalidates in
        /// full, whatever scope comes with it.
        update: rustbgpd_rpki::ValidationTableUpdate,
        /// The sender's admission permit, released when the RIB has published
        /// the last route the update changed. A sender that waits for it
        /// keeps at most one update queued in the mailbox and coalesces newer
        /// ones meanwhile.
        admission: Option<tokio::sync::OwnedSemaphorePermit>,
    },
    /// Inject a locally-originated `FlowSpec` route.
    InjectFlowSpec {
        /// The `FlowSpec` route to inject.
        route: FlowSpecRoute,
        /// Completion reply, carrying the local Adj-RIB-In outcome.
        reply: oneshot::Sender<Result<InjectOutcome, RibCommandError>>,
    },
    /// Withdraw a locally-injected `FlowSpec` route.
    WithdrawFlowSpec {
        /// Family-complete `FlowSpec` identity to withdraw.
        key: crate::route::FlowSpecKey,
        /// Reply `Ok(false)` instead of `NotFound` when no local rule matches.
        allow_missing: bool,
        /// Owner the caller expects (`""` = unowned); a mismatch is
        /// `FailedPrecondition` unless `override_owner` (ADR-0141).
        owner: String,
        /// Delete regardless of the entry's owner.
        override_owner: bool,
        /// Completion reply: whether a local rule was removed, and its tag.
        reply: oneshot::Sender<Result<InjectedRemoval, RibCommandError>>,
    },
    /// Inject a locally-originated `FlowSpec` rule under an owner's lease
    /// (ADR-0141).
    InjectLeasedFlowSpec {
        /// The `FlowSpec` route to inject.
        route: FlowSpecRoute,
        /// Lease owner, already validated.
        owner: String,
        /// Lease duration, already validated.
        lease_seconds: u32,
        /// Completion reply with the outcome and the owner's live generation.
        reply: oneshot::Sender<
            Result<(InjectOutcome, crate::injection_lease::LeaseGeneration), RibCommandError>,
        >,
    },
    /// Inject a locally-originated `FlowSpec` rule under a guarded owner's
    /// lease, fenced by a mutation window and an admission revision
    /// (ADR-0144).
    InjectGuardedFlowSpec {
        /// The `FlowSpec` route to inject.
        route: FlowSpecRoute,
        /// Guarded owner as the client names it, already validated; the RIB
        /// stores it under the guarded namespace.
        owner: String,
        /// Lease duration, already validated.
        lease_seconds: u32,
        /// Window the add must commit within, and its admission revision.
        fence: crate::injection_lease::GuardedFence,
        /// Completion reply with the outcome and the owner's live generation.
        reply: oneshot::Sender<
            Result<(InjectOutcome, crate::injection_lease::LeaseGeneration), RibCommandError>,
        >,
    },
    /// Withdraw a guarded owner's `FlowSpec` rule at one admission revision
    /// (ADR-0144 §3). An absent rule is `removed: false` (`NOT_PRESENT`);
    /// another owner or revision is `FailedPrecondition`.
    WithdrawGuardedFlowSpec {
        /// Family-complete `FlowSpec` identity to withdraw.
        key: crate::route::FlowSpecKey,
        /// Guarded owner as the client names it, already validated.
        owner: String,
        /// The admission revision the delete removes.
        revision: std::num::NonZeroU64,
        /// Completion reply: whether the rule was removed, and its tag.
        reply: oneshot::Sender<Result<InjectedRemoval, RibCommandError>>,
    },
    /// Insert or replace the local path for one VPN RD and prefix.
    InjectVpn {
        route: Box<crate::route::LocalVpnRoute>,
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Withdraw only the local path; a learned path may take its place.
    WithdrawVpn {
        key: rustbgpd_wire::VpnRouteKey,
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Inject a locally-originated EVPN route (RFC 7432).
    ///
    /// Entry point for controller-driven injection — an SDN controller
    /// calls `InjectionService::AddEvpnRoute` which synthesizes an
    /// `EvpnRibRoute` with `origin_type = RouteOrigin::Local` and pushes
    /// it here. The RR then reflects the route to all iBGP peers
    /// negotiating L2VPN/EVPN.
    InjectEvpn {
        /// The EVPN route to inject.
        route: EvpnRibRoute,
        /// Whether the route comes from the injection API or a native daemon
        /// originator.
        origin: LocalEvpnOrigin,
        /// Completion reply.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Withdraw a locally-injected EVPN route.
    WithdrawEvpn {
        /// The EVPN route key to withdraw.
        key: EvpnRouteKey,
        /// Whether the withdrawal comes from the injection API or a native
        /// daemon originator.
        origin: LocalEvpnOrigin,
        /// `Ok` once this origin no longer claims the key, even if the other
        /// daemon role's route stays or takes its place. `NotFound` if this
        /// origin had no claim.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },
    /// Query `FlowSpec` routes from the Loc-RIB.
    QueryFlowSpecRoutes {
        /// Row filter evaluated inside the RIB task; `None` copies every row.
        filter: Option<RibRowFilter<FlowSpecRoute>>,
        /// Response channel.
        reply: oneshot::Sender<FlowSpecQueryRows<FlowSpecRoute>>,
    },
    /// Query committed post-export-policy `FlowSpec` rows toward one peer.
    QueryAdvertisedFlowSpecRoutes {
        /// Destination peer; returned routes retain their source peer.
        peer: PeerId,
        /// Row filter evaluated before copying, inside the RIB task.
        filter: Option<RibRowFilter<FlowSpecRoute>>,
        /// Response channel; abandoning it cancels this diagnostic read.
        reply: oneshot::Sender<FlowSpecQueryRows<FlowSpecRoute>>,
    },
    /// Query retained received `FlowSpec` candidates, including infeasible rows.
    QueryReceivedFlowSpecRoutes {
        /// Exact source peer whose Adj-RIB-In is inspected.
        peer: PeerId,
        /// Row filter evaluated during cancellation-aware RIB traversal.
        filter: Option<RibRowFilter<ReceivedFlowSpecRoute>>,
        /// Response channel; abandoning it cancels only this diagnostic read.
        reply: oneshot::Sender<FlowSpecQueryRows<ReceivedFlowSpecRoute>>,
    },
    /// Query one bounded, version-fenced `FlowSpec` Loc-RIB or advertised page.
    QueryFlowSpecRoutesPage {
        /// Selected best or one destination's committed export table.
        scope: RouteQueryScope,
        /// Predicate applied before cloning.
        filter: Option<RibRowFilter<FlowSpecRoute>>,
        /// Last family/RD/rule/source/path identity returned.
        after: Option<FlowSpecRouteQueryKey>,
        /// Required for continuation; absent for the first page.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<FlowSpecRoute>, RoutePageError>>,
    },
    /// Query one bounded, version-fenced page of one peer's retained
    /// `FlowSpec` candidates, including infeasible and nonselected rows.
    QueryReceivedFlowSpecRoutesPage {
        /// Exact source peer whose Adj-RIB-In is inspected.
        peer: PeerId,
        /// Predicate applied to the stored rule before cloning.
        filter: Option<RibRowFilter<FlowSpecRoute>>,
        /// Last family/RD/rule/source/path identity returned.
        after: Option<FlowSpecRouteQueryKey>,
        /// Required for continuation; absent for the first page.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<ReceivedFlowSpecRoute>, RoutePageError>>,
    },
    /// Explain a typed EVPN key without changing selection, counters, or outbound state.
    ExplainEvpnRoute {
        key: EvpnRouteKey,
        received_from: Option<PeerId>,
        advertised_to: Option<PeerId>,
        srv6_argument_companion: Option<EvpnRouteKey>,
        reply: oneshot::Sender<ExplainEvpnRoute>,
    },
    /// Type 2 best paths for the MAC originator. Excludes the daemon's
    /// own MACs by owner, even during a change of local VTEP address.
    /// API-injected routes still participate in remote-site detection.
    QueryEvpnRemoteMacs {
        /// Response channel.
        reply: oneshot::Sender<Vec<EvpnRibRoute>>,
    },
    /// Query EVPN routes from the Loc-RIB (RFC 7432).
    QueryEvpnRoutes {
        /// Row filter evaluated inside the RIB task; `None` copies every row.
        filter: Option<RibRowFilter<EvpnRibRoute>>,
        /// Response channel.
        reply: oneshot::Sender<Vec<EvpnRibRoute>>,
    },
    /// L2VPN/EVPN session state: the established and stale-retained
    /// session counts, and whether every established session has sent
    /// End-of-RIB for the family while graceful-restart selection
    /// deferral is not holding L2VPN/EVPN (`synced` is `false` while
    /// none is established). Gates the RFC 9785 §4.3 boot-time
    /// Designated Forwarder recovery decision and feeds the ADR-0140
    /// core-isolation signal.
    QueryEvpnSessionsSynced {
        /// Response channel.
        reply: oneshot::Sender<EvpnSessionsSync>,
    },
    /// The L2VPN/EVPN session state together with every best Type 4 route,
    /// answered in one actor turn. Feeds the ADR-0140 core-isolation peer
    /// latch at a per-second cadence, so it reads Type 4 rows through an
    /// index rather than the whole EVPN Loc-RIB.
    QueryEvpnEsSnapshot {
        /// Response channel.
        reply: oneshot::Sender<EvpnEsSnapshot>,
    },
    /// Query one bounded, live-walk EVPN table page. Each page scans the
    /// scope but copies at most the clamped page size, ordered by typed key.
    QueryEvpnRoutesPage {
        /// Received, best, or committed advertised table.
        scope: RouteQueryScope,
        /// Predicate evaluated without cloning nonmatching rows.
        filter: Option<RibRowFilter<EvpnRibRoute>>,
        /// Last identity returned by the preceding page.
        after: Option<EvpnRouteQueryKey>,
        /// Required with a continuation key, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000 inside the actor.
        page_size: usize,
        /// Response channel; closed requests skip the scan.
        reply: oneshot::Sender<Result<EvpnRoutePage, RoutePageError>>,
    },
    /// Query the dataplane-relevant EVPN Loc-RIB projection input.
    ///
    /// This is an internal daemon/RIB seam.  The equality token lets the
    /// dataplane supervisor avoid walking or materializing the table when no
    /// Type 1, 2, 3, or 5 best path changed since its last successful snapshot.
    QueryEvpnDataplaneRoutes {
        /// Last successfully materialized generation, or `None` to force a
        /// complete snapshot after startup or local projection invalidation.
        known_generation: Option<u64>,
        /// Response channel.
        reply: oneshot::Sender<EvpnDataplaneRoutesResponse>,
    },
    /// Query exact selected VPN routes for `keys`, omitting absent keys.
    /// At most 1000 requested keys are inspected, in request order.
    QueryVpnBest {
        /// Selected-route identities to look up.
        keys: Vec<rustbgpd_wire::VpnRouteKey>,
        /// Response channel.
        reply: oneshot::Sender<Vec<VpnRibRoute>>,
    },
    /// One bounded page of selected VPN routes in Loc-RIB slab-slot order.
    /// Scans strictly after `after` (`None` starts at slot 0), reading at
    /// most 1000 routes and 4096 slots. The reply carries the next cursor,
    /// or `None` at the arena end. A concurrent `SubscribeVpnChanges`
    /// receiver covers slots reused behind the cursor.
    QueryVpnBestPage {
        /// Slot cursor returned by the preceding page; `None` starts a walk.
        after: Option<usize>,
        /// Response channel.
        reply: oneshot::Sender<(Vec<VpnRibRoute>, Option<usize>)>,
    },
    /// Explain why one RD+prefix selected its best VPNv4/VPNv6 path, in the
    /// same response shape as [`Self::ExplainBestPath`].
    ExplainVpnBestPath {
        /// RD + inner prefix identity.
        nlri_key: rustbgpd_wire::VpnRouteKey,
        /// Response channel.
        reply: oneshot::Sender<Option<ExplainBestPath>>,
    },
    /// Query one bounded, live-walk Vpn table page.
    QueryVpnRoutesPage {
        /// Accepted input, selected best, or local export table.
        scope: RouteQueryScope,
        /// Predicate applied before cloning.
        filter: Option<RibRowFilter<VpnRibRoute>>,
        /// Last NLRI/source/path identity returned.
        after: Option<VpnRouteQueryKey>,
        /// Required for continuation, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<VpnRibRoute>, RoutePageError>>,
    },
    /// Query one bounded, live-walk Labeled table page.
    QueryLabeledRoutesPage {
        /// Accepted input, selected best, or local export table.
        scope: RouteQueryScope,
        /// Predicate applied before cloning.
        filter: Option<RibRowFilter<LabeledRibRoute>>,
        /// Last NLRI/source/path identity returned.
        after: Option<LabeledRouteQueryKey>,
        /// Required for continuation, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<LabeledRibRoute>, RoutePageError>>,
    },
    /// Query one bounded, live-walk BGP-LS table page.
    QueryBgpLsRoutesPage {
        /// Accepted input, selected best, or local export table.
        scope: RouteQueryScope,
        /// Predicate applied before cloning.
        filter: Option<RibRowFilter<BgpLsRibRoute>>,
        /// Last NLRI/source/path identity returned.
        after: Option<BgpLsRouteQueryKey>,
        /// Required for continuation, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<BgpLsRibRoute>, RoutePageError>>,
    },
    /// Query one bounded, live-walk Rtc table page.
    QueryRtcRoutesPage {
        /// Accepted input, selected best, or local export table.
        scope: RouteQueryScope,
        /// Predicate applied before cloning.
        filter: Option<RibRowFilter<RtcRibRoute>>,
        /// Last NLRI/source/path identity returned.
        after: Option<RtcRouteQueryKey>,
        /// Required for continuation, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<RtcRibRoute>, RoutePageError>>,
    },
    /// Query one bounded, live-walk page of ORR topology nodes,
    /// ordered by canonical node key.
    QueryOrrTopologyNodesPage {
        /// Last node key returned.
        after: Option<OrrNodeQueryKey>,
        /// Required for continuation, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<crate::orr::OrrNodeSnapshot>, RoutePageError>>,
    },
    /// Query one bounded, live-walk page of usable ORR topology links,
    /// ordered by endpoint keys and Link NLRI identity.
    QueryOrrTopologyLinksPage {
        /// Last link identity returned.
        after: Option<OrrLinkQueryKey>,
        /// Required for continuation, absent for the first page; never compared.
        expected_version: Option<RoutePageVersion>,
        /// Clamped to 1..=1000.
        page_size: usize,
        /// Dropped receivers skip queued work.
        reply: oneshot::Sender<Result<RibRowsPage<crate::orr::OrrLinkSnapshot>, RoutePageError>>,
    },
    /// Query per-vantage RFC 9107 ORR status: resolution state, SPF
    /// reach, bound peers, and topology totals — served from the cached
    /// `OrrState` when vantages are configured.
    QueryOrrStatus {
        /// Response channel.
        reply: oneshot::Sender<crate::orr::OrrStatusSnapshot>,
    },
    /// Query the state of every installed ADR-0137 conditional-advertisement
    /// definition, in name order.
    QueryConditionalAdvertisements {
        /// Response channel.
        reply: oneshot::Sender<Vec<crate::ConditionalAdvertisementStatus>>,
    },
    /// One bounded chunk of the Adj-RIB-In copy for an MRT `TABLE_DUMP_V2`
    /// export. The MRT manager streams the chunks to its encoder; live route
    /// processing interleaves between chunks.
    QueryMrtSnapshotChunk {
        /// Resume position from the previous chunk's reply; `None` starts
        /// a fresh dump.
        cursor: Option<MrtSnapshotCursor>,
        /// Response channel.
        reply: oneshot::Sender<Result<MrtSnapshotChunk, String>>,
    },
    /// Query one actor-consistent, session-fenced post-import-policy
    /// Adj-RIB-In snapshot for a shutdown warm checkpoint. The caller supplies
    /// the exact PM/session inventory; any mismatch rejects the complete
    /// snapshot.
    QueryWarmMrtSnapshot {
        /// Strictly sorted, duplicate-free eligible view inventory.
        views: Vec<WarmMrtSnapshotView>,
        /// Cooperative cancellation/deadline and pre-materialization limit.
        /// The RIB actor checks this while counting and cloning routes so a
        /// timed-out shutdown query cannot wedge the actor behind a full-table
        /// synchronous snapshot.
        budget: WarmMrtSnapshotBudget,
        /// Response channel. `Err` is a fail-closed checkpoint result.
        reply: oneshot::Sender<Result<MrtSnapshotData, String>>,
    },
    /// One bounded chunk of an RFC 9069 Loc-RIB table dump for a
    /// (re)connected BMP collector: synthesize at most one chunk of
    /// UPDATE PDUs (unicast + VPN bests, resumed from `cursor`) with
    /// their install times, ending with an End-of-RIB PDU per dumped
    /// family on the final chunk. The BMP dump forwarder drives the
    /// chunk loop, so the full table is never materialized at once and
    /// live route processing interleaves between chunks.
    QueryBmpLocRibDump {
        /// Resume position from the previous chunk's reply; `None`
        /// starts a fresh dump.
        cursor: Option<rustbgpd_bmp::BmpDumpCursor>,
        /// Monotonic instant when the collector's connection generation
        /// began holding live Loc-RIB deltas back. Routes installed after
        /// this instant are excluded from dump content — they reach the
        /// collector only via the post-End-of-RIB live replay (LAN-885).
        started_at: std::time::Instant,
        /// Reply channel for this chunk (from the BMP manager's
        /// `BmpDumpRequest`).
        reply: oneshot::Sender<rustbgpd_bmp::BmpDumpChunk>,
    },
    /// One bounded chunk of a per-neighbor post-policy Adj-RIB-In table
    /// dump for a BMP collector connect or Peer Up.
    QueryBmpInPostDump {
        /// Frozen neighbor identities covered by this dump.
        neighbors: Arc<[u64]>,
        /// Expected BGP connections aligned with `neighbors`.
        connections: Arc<[u64]>,
        /// Resume position from the previous chunk; `None` starts fresh.
        cursor: Option<rustbgpd_bmp::BmpPostDumpCursor>,
        /// Reply channel for this chunk.
        reply: oneshot::Sender<rustbgpd_bmp::BmpPostDumpChunk>,
    },
    /// Query per-AFI/SAFI Loc-RIB route counts for the RFC 9069 BMP
    /// statistics report (stat type 10 entries; type 8 is their sum).
    /// Scope matches the streamed Loc-RIB families (unicast + VPN).
    QueryBmpLocRibStats {
        /// Response channel: `(afi, safi, count)` per family.
        reply: oneshot::Sender<Vec<(u16, u8, u64)>>,
    },
}

impl RibUpdate {
    /// For tests that dispatch the turn directly or only inspect intake.
    #[cfg(test)]
    pub(crate) fn test_begin_close() -> Self {
        Self::BeginClose {
            reply: oneshot::channel().0,
        }
    }

    /// Charge a route-bearing message to its session's `budget`, one route
    /// per announced or withdrawn entry of any family: a withdrawal fans out
    /// to as many receivers as an announcement. An ORF update costs the
    /// whole budget, since it can re-evaluate the peer's whole table, so a
    /// session has one unfinished at a time. Any other message is returned
    /// unchanged and is never held back by the budget.
    #[must_use]
    pub fn metered(self, budget: &Arc<crate::ingest_budget::IngestBudget>) -> Self {
        let routes = match &self {
            Self::PeerOrfUpdate { .. } => crate::ingest_budget::INGEST_BUDGET_ROUTES,
            update => match update.route_rows() {
                Some(routes) => routes,
                None => return self,
            },
        };
        Self::SessionRoutes {
            permit: budget.charge(routes),
            routes: Box::new(self),
        }
    }

    /// Announced and withdrawn entries of every family in a route-bearing
    /// message, as [`Self::metered`] charges them; `None` for any other
    /// message.
    #[must_use]
    pub fn route_rows(&self) -> Option<usize> {
        let routes = match self {
            Self::WireRoutesReceived(batch) => {
                batch.announced.len()
                    + batch.withdrawn.len()
                    + batch.flowspec_announced.len()
                    + batch.flowspec_withdrawn.len()
                    + batch.evpn_announced.len()
                    + batch.evpn_withdrawn.len()
            }
            Self::RoutesReceived {
                announced,
                withdrawn,
                flowspec_announced,
                flowspec_withdrawn,
                evpn_announced,
                evpn_withdrawn,
                ..
            } => {
                announced.len()
                    + withdrawn.len()
                    + flowspec_announced.len()
                    + flowspec_withdrawn.len()
                    + evpn_announced.len()
                    + evpn_withdrawn.len()
            }
            Self::BgpLsRoutesReceived {
                announced,
                withdrawn,
                ..
            } => announced.len() + withdrawn.len(),
            Self::VpnRoutesReceived {
                announced,
                withdrawn,
                ..
            } => announced.len() + withdrawn.len(),
            Self::LabeledRoutesReceived {
                announced,
                withdrawn,
                ..
            } => announced.len() + withdrawn.len(),
            Self::RtcRoutesReceived {
                announced,
                withdrawn,
                ..
            } => announced.len() + withdrawn.len(),
            _ => return None,
        };
        Some(routes)
    }

    /// Split unicast-only route input of more than `max_rows` rows into
    /// chunks of about `max_rows` rows, each a complete message of the same
    /// session. Every row of one prefix (its withdrawals and announcements,
    /// of any path ID) stays in one chunk, so a chunk exceeds `max_rows` only
    /// when one prefix alone has more rows. The RIB applies each chunk as it
    /// applies one message, withdrawals before announcements, so every
    /// prefix goes through the same steps as in the whole message, and a
    /// distribution pass between two chunks only separates prefixes, as one
    /// between two UPDATEs does. Prefixes fill the chunks in order of first
    /// appearance; within a chunk, rows keep their order, and an
    /// original-wire batch keeps its original withdrawals first and counted.
    ///
    /// Returned whole, as its one element: any other message, one within
    /// `max_rows`, and one carrying `FlowSpec` or EVPN rows.
    ///
    /// # Panics
    ///
    /// Never: every prefix is counted and given its chunk before any row is
    /// placed.
    #[must_use]
    pub fn into_row_chunks(self, max_rows: usize) -> Vec<Self> {
        let (wire, batch) = match self {
            Self::WireRoutesReceived(batch) => (true, batch),
            batch @ Self::RoutesReceived { .. } => (false, WireRoutesReceived::new(batch, 0)),
            update => return vec![update],
        };
        let rebuild = |batch: WireRoutesReceived| {
            if wire {
                Self::WireRoutesReceived(batch)
            } else {
                Self::RoutesReceived {
                    peer: batch.peer,
                    session_id: batch.session_id,
                    announced: batch.announced,
                    withdrawn: batch.withdrawn,
                    flowspec_announced: batch.flowspec_announced,
                    flowspec_withdrawn: batch.flowspec_withdrawn,
                    evpn_announced: batch.evpn_announced,
                    evpn_withdrawn: batch.evpn_withdrawn,
                    validated_with: batch.validated_with,
                }
            }
        };
        let total = batch.announced.len() + batch.withdrawn.len();
        if total <= max_rows
            || !batch.flowspec_announced.is_empty()
            || !batch.flowspec_withdrawn.is_empty()
            || !batch.evpn_announced.is_empty()
            || !batch.evpn_withdrawn.is_empty()
        {
            return vec![rebuild(batch)];
        }
        let WireRoutesReceived {
            peer,
            session_id,
            announced,
            withdrawn,
            original_unicast_withdrawals,
            validated_with,
            ..
        } = batch;
        let prefixes = || {
            withdrawn
                .iter()
                .map(|(prefix, _)| *prefix)
                .chain(announced.iter().map(|route| route.prefix))
        };
        // Each prefix's rows, then its chunk, in order of first appearance.
        let mut groups: HashMap<Prefix, (usize, usize)> = HashMap::with_capacity(total);
        for prefix in prefixes() {
            groups.entry(prefix).or_insert((0, usize::MAX)).0 += 1;
        }
        let (mut last, mut filled) = (0, 0);
        for prefix in prefixes() {
            let group = groups.get_mut(&prefix).expect("counted above");
            if group.1 == usize::MAX {
                if filled > 0 && filled + group.0 > max_rows {
                    last += 1;
                    filled = 0;
                }
                filled += group.0;
                group.1 = last;
            }
        }
        let mut chunks: Vec<_> = (0..=last)
            .map(|_| WireRoutesReceived {
                peer,
                session_id,
                announced: Vec::new(),
                withdrawn: Vec::new(),
                original_unicast_withdrawals: 0,
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: validated_with.clone(),
            })
            .collect();
        for (index, row) in withdrawn.into_iter().enumerate() {
            let chunk = &mut chunks[groups[&row.0].1];
            chunk.original_unicast_withdrawals += usize::from(index < original_unicast_withdrawals);
            chunk.withdrawn.push(row);
        }
        for route in announced {
            chunks[groups[&route.prefix].1].announced.push(route);
        }
        let chunks: Vec<_> = chunks.into_iter().map(rebuild).collect();
        debug_assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.route_rows().unwrap_or(0))
                .sum::<usize>(),
            total,
            "the chunks carry exactly the batch's rows"
        );
        chunks
    }

    /// The message itself, without a session's ingest permit around it.
    #[must_use]
    pub fn unmetered(&self) -> &Self {
        match self {
            Self::SessionRoutes { routes, .. } => routes,
            update => update,
        }
    }

    /// The neighbor a session-sourced message belongs to. The RIB drops such
    /// a message when that handle is no longer live: its neighbor was deleted
    /// (and perhaps re-added under a new handle) after the message was sent.
    #[must_use]
    pub fn session_peer(&self) -> Option<PeerId> {
        match self {
            Self::SessionRoutes { routes, .. } => routes.session_peer(),
            Self::WireRoutesReceived(received) => Some(received.peer),
            Self::RoutesReceived { peer, .. }
            | Self::BgpLsRoutesReceived { peer, .. }
            | Self::VpnRoutesReceived { peer, .. }
            | Self::LabeledRoutesReceived { peer, .. }
            | Self::RtcRoutesReceived { peer, .. }
            | Self::PeerDown { peer, .. }
            | Self::PeerUp { peer, .. }
            | Self::PeerFamilySendable { peer, .. }
            | Self::PeerOrfUpdate { peer, .. }
            | Self::PeerSlowState { peer, .. }
            | Self::SetPeerSessionExportPolicy { peer, .. }
            | Self::SetPeerSourceContext { peer, .. }
            | Self::SetPeerBmpRibInPostContext { peer, .. }
            | Self::SetLiveBmpContext { peer, .. }
            | Self::SetPeerPolicyContext { peer, .. }
            | Self::SetPeerExportPolicyCounters { peer, .. }
            | Self::SetPeerExportContext { peer, .. }
            | Self::SetPeerWithheldFamilies { peer, .. }
            | Self::SetPeerRsControl { peer, .. }
            | Self::SetPeerExportEncoder { peer, .. }
            | Self::SetPeerGracefulRestartContext { peer, .. }
            | Self::SetPeerEnhancedRouteRefresh { peer, .. }
            | Self::EndOfRib { peer, .. }
            | Self::PeerGracefulRestart { peer, .. }
            | Self::RouteRefreshRequest { peer, .. }
            | Self::BeginRouteRefresh { peer, .. }
            | Self::EndRouteRefresh { peer, .. }
            | Self::RouteRefreshTimeout { peer, .. } => Some(*peer),
            Self::LateSessionEnd(end) => end.session_peer(),
            _ => None,
        }
    }

    /// The `bgp_rib_actor_turn_duration_seconds` kind of this message.
    ///
    /// Deliberately exhaustive with no wildcard arm: a new variant does not
    /// compile until it is given a kind, so every actor turn stays timed.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per RibUpdate variant keeps the label set exhaustive"
    )]
    pub(crate) const fn actor_turn_kind(&self) -> RibActorTurnKind {
        match self {
            Self::SessionRoutes { .. }
            | Self::WireRoutesReceived(_)
            | Self::RoutesReceived { .. }
            | Self::BgpLsRoutesReceived { .. }
            | Self::VpnRoutesReceived { .. }
            | Self::LabeledRoutesReceived { .. }
            | Self::RtcRoutesReceived { .. } => RibActorTurnKind::Routes,
            // Bench-only wrapper around a route message; the wrapped message
            // is handled, and timed, as its own nested turn.
            #[cfg(feature = "bench-internals")]
            Self::BenchVpnAdmissionWithCredit { .. } => RibActorTurnKind::Routes,
            Self::EndOfRib { .. } => RibActorTurnKind::EndOfRib,
            Self::PeerUp { .. } => RibActorTurnKind::PeerUp,
            Self::PeerDown { .. } => RibActorTurnKind::PeerDown,
            Self::PeerDeleted { .. }
            | Self::LateSessionEnd(_)
            | Self::BeginClose { .. }
            | Self::CloseOutbound
            | Self::RetireEorGraceInterface { .. }
            | Self::ReleasePeer { .. }
            | Self::RebindPeer { .. }
            | Self::CaptureRetainedRedial { .. }
            | Self::EndRetainedThrough { .. }
            | Self::PeerGracefulRestart { .. } => RibActorTurnKind::PeerLifecycle,
            Self::PeerFamilySendable { .. }
            | Self::PeerOrfUpdate { .. }
            | Self::PeerSlowState { .. }
            | Self::SetPeerSessionExportPolicy { .. }
            | Self::SetPeerSourceContext { .. }
            | Self::SetPeerBmpRibInPostContext { .. }
            | Self::SetLiveBmpContext { .. }
            | Self::SetPeerPolicyContext { .. }
            | Self::SetPeerExportPolicyCounters { .. }
            | Self::SetPeerExportContext { .. }
            | Self::SetPeerWithheldFamilies { .. }
            | Self::SetPeerRsControl { .. }
            | Self::SetPeerExportEncoder { .. }
            | Self::SetPeerGracefulRestartContext { .. }
            | Self::SetPeerEnhancedRouteRefresh { .. }
            | Self::SetBmpSources { .. } => RibActorTurnKind::PeerState,
            Self::PrepareOutboundPrefixLimits { .. }
            | Self::StageOutboundPrefixLimits { .. }
            | Self::ApplyOutboundPrefixLimits { .. }
            | Self::RestoreOutboundPrefixLimits { .. }
            | Self::ForgetOutboundPrefixLimit { .. }
            | Self::ReplacePeerExportPolicy { .. }
            | Self::ReplacePeerExportPolicies { .. }
            | Self::ReplacePeerExportPoliciesAuthoritatively { .. }
            | Self::ApplyPacedExportPolicies { .. }
            | Self::RestorePeerExportPolicies { .. }
            | Self::RestorePeerExportPoliciesAuthoritatively { .. }
            | Self::RestorePacedExportPolicies { .. }
            | Self::PrepareExportPolicyDestination { .. }
            | Self::DiscardPreparedExportPolicyDestination { .. }
            | Self::ReevaluatePeerExportPolicies { .. }
            | Self::SetExportReloadHolds { .. }
            | Self::InstallConditionalAdvertisements { .. }
            | Self::RestoreConditionalAdvertisements { .. }
            | Self::ReobserveConditionalAdvertisements { .. } => RibActorTurnKind::OutboundPolicy,
            Self::ReplayPeerOutbound { .. }
            | Self::RefreshPeerOutbound { .. }
            | Self::OperatorRefreshOutbound { .. } => RibActorTurnKind::OutboundReplay,
            Self::RouteRefreshRequest { .. }
            | Self::BeginRouteRefresh { .. }
            | Self::EndRouteRefresh { .. }
            | Self::RouteRefreshTimeout { .. } => RibActorTurnKind::RouteRefresh,
            Self::InjectRoute { .. }
            | Self::WithdrawInjected { .. }
            | Self::InjectLeasedRoute { .. }
            | Self::ExpireInjectionLeases { .. }
            | Self::UpdateConfiguredRoutes { .. }
            | Self::MarkReplayComplete { .. }
            | Self::InjectFlowSpec { .. }
            | Self::WithdrawFlowSpec { .. }
            | Self::InjectLeasedFlowSpec { .. }
            | Self::InjectGuardedFlowSpec { .. }
            | Self::WithdrawGuardedFlowSpec { .. }
            | Self::InjectVpn { .. }
            | Self::WithdrawVpn { .. }
            | Self::InjectEvpn { .. }
            | Self::WithdrawEvpn { .. } => RibActorTurnKind::Injection,
            Self::NextHopSnapshot { .. } | Self::ValidationTables { .. } => {
                RibActorTurnKind::Validation
            }
            Self::PublishDampeningOwners { .. }
            | Self::PrepareDampeningEnable { .. }
            | Self::CompleteDampeningEnable { .. } => RibActorTurnKind::Dampening,
            Self::QueryRoutesPage { .. }
            | Self::QueryBestRoutes { .. }
            | Self::QueryBestRoutesPage { .. }
            | Self::QueryFibInstallCandidates { .. }
            | Self::QueryFibInstallCandidatesPage { .. }
            | Self::QueryDataplaneVersions { .. }
            | Self::QueryPeerGroupsVersioned { .. }
            | Self::QueryBestRoutesExact { .. }
            | Self::QueryFibInstallCandidatesExact { .. }
            | Self::QueryInstalledExportChain { .. }
            | Self::QueryPeerGroups { .. }
            | Self::ExplainBestPath { .. }
            | Self::LookupBestPath { .. }
            | Self::ExplainAdvertisedRoute { .. }
            | Self::QueryLocalRouteExport { .. }
            | Self::QueryLocalFlowSpecExport { .. }
            | Self::QueryLeasedKeys { .. }
            | Self::SubscribeRouteEvents { .. }
            | Self::SubscribeFibCandidateChanges { .. }
            | Self::QueryRouteEventHistory { .. }
            | Self::SubscribeEvpnRouteEvents { .. }
            | Self::SubscribeVpnChanges { .. }
            | Self::QueryEvpnRouteEventHistory { .. }
            | Self::QueryLocRibCount { .. }
            | Self::QueryBmpPeerStats { .. }
            | Self::QueryAdvertisedCount { .. }
            | Self::QueryPeerRetainedStale { .. }
            | Self::QueryPeerRetention { .. }
            | Self::QueryPeerRetentions { .. }
            | Self::ConfirmImportRollbackTeardown { .. }
            | Self::QueryPeerUpdateGroup { .. }
            | Self::QueryPeerOutboundState { .. }
            | Self::QueryNeighborRibSnapshots { .. }
            | Self::QueryOutboundConvergence { .. }
            | Self::QueryRestartRecovery { .. }
            | Self::QueryUpdateGroupSnapshot { .. }
            | Self::QueryFlowSpecRoutes { .. }
            | Self::QueryAdvertisedFlowSpecRoutes { .. }
            | Self::QueryReceivedFlowSpecRoutes { .. }
            | Self::QueryFlowSpecRoutesPage { .. }
            | Self::QueryReceivedFlowSpecRoutesPage { .. }
            | Self::ExplainEvpnRoute { .. }
            | Self::QueryEvpnRoutes { .. }
            | Self::QueryEvpnRemoteMacs { .. }
            | Self::QueryEvpnSessionsSynced { .. }
            | Self::QueryEvpnEsSnapshot { .. }
            | Self::QueryEvpnRoutesPage { .. }
            | Self::QueryEvpnDataplaneRoutes { .. }
            | Self::QueryVpnRoutesPage { .. }
            | Self::QueryVpnBest { .. }
            | Self::QueryVpnBestPage { .. }
            | Self::ExplainVpnBestPath { .. }
            | Self::QueryLabeledRoutesPage { .. }
            | Self::QueryBgpLsRoutesPage { .. }
            | Self::QueryRtcRoutesPage { .. }
            | Self::QueryOrrTopologyNodesPage { .. }
            | Self::QueryOrrTopologyLinksPage { .. }
            | Self::QueryOrrStatus { .. }
            | Self::QueryConditionalAdvertisements { .. }
            | Self::QueryMrtSnapshotChunk { .. }
            | Self::QueryWarmMrtSnapshot { .. }
            | Self::QueryBmpLocRibDump { .. }
            | Self::QueryBmpInPostDump { .. }
            | Self::QueryBmpLocRibStats { .. } => RibActorTurnKind::Query,
            #[cfg(test)]
            Self::TestQueryVpnAdvertised { .. } => RibActorTurnKind::Query,
            #[cfg(any(test, feature = "bench-internals"))]
            Self::TestQueryOutboundHealth { .. } => RibActorTurnKind::Query,
            #[cfg(feature = "history-pages")]
            Self::HistoryVpnScanPending { .. } => RibActorTurnKind::Query,
            #[cfg(test)]
            Self::TestQueryPeerOutboundDirty { .. } => RibActorTurnKind::Query,
            #[cfg(test)]
            Self::TestQueryPeerOutboundOwed { .. } => RibActorTurnKind::Query,
            #[cfg(test)]
            Self::TestQueryPolicyTransitionStats { .. } => RibActorTurnKind::Query,
            #[cfg(test)]
            Self::TestQueryUncommittedPolicyTransitionGroups { .. } => RibActorTurnKind::Query,
        }
    }
}

/// Actor-atomic response for the internal EVPN dataplane snapshot query.
#[derive(Debug)]
pub struct EvpnDataplaneRoutesResponse {
    /// Wrapping equality token owned by the RIB actor.
    pub generation: u64,
    /// Type 1, 2, 3, and 5 Loc-RIB rows when the caller's token differs; `None`
    /// when it is already current.
    pub routes: Option<Vec<EvpnRibRoute>>,
}

/// Peer metadata for MRT `PEER_INDEX_TABLE`.
#[derive(Debug, Clone)]
pub struct MrtPeerEntry {
    /// The neighbor this entry indexes; routes reference their entry through
    /// it, so two neighbors sharing an address get one entry each.
    /// [`PeerId::UNASSIGNED`] for an entry decoded from a file.
    pub peer: PeerId,
    /// Peer's transport address, captured when the snapshot was built.
    pub peer_addr: IpAddr,
    /// Interface of a scoped (link-local) neighbor, captured with
    /// `peer_addr`. Never encoded: it orders same-address entries, so the
    /// encoder never reads the live peer table. `None` for a numbered
    /// neighbor and for an entry decoded from a file.
    pub interface: Option<Arc<str>>,
    /// Peer's BGP router ID.
    pub peer_bgp_id: Ipv4Addr,
    /// Peer's autonomous system number.
    pub peer_asn: u32,
}

impl MrtPeerEntry {
    /// An entry for `peer` with its endpoint as the peer table has it now.
    /// The RIB calls this in the turn that builds a snapshot.
    #[must_use]
    pub fn capture(peer: PeerId, peer_asn: u32, peer_bgp_id: Ipv4Addr) -> Self {
        let endpoint = peer.endpoint();
        Self {
            peer,
            peer_addr: endpoint
                .as_ref()
                .map_or_else(|| peer.addr(), |endpoint| endpoint.addr),
            interface: endpoint.and_then(|endpoint| endpoint.interface),
            peer_bgp_id,
            peer_asn,
        }
    }
}

/// Complete RIB snapshot for MRT dump.
#[derive(Debug, Default)]
pub struct MrtSnapshotData {
    /// All known peers for the `PEER_INDEX_TABLE`, including one for every
    /// neighbor a route below names, with its address as of the snapshot.
    pub peers: Vec<MrtPeerEntry>,
    /// All post-import-policy Adj-RIB-In unicast routes across all peers.
    pub routes: Vec<Route>,
    /// All post-import-policy Adj-RIB-In EVPN routes across all peers. Encoded
    /// as RFC 6396 `RIB_GENERIC` records (AFI 25 / SAFI 70). Empty for
    /// non-EVPN deployments.
    pub evpn_routes: Vec<crate::route::EvpnRibRoute>,
}

/// Most prefixes in one [`RibUpdate::UpdateConfiguredRoutes`] once neighbors
/// can be up.
///
/// One message is one turn. With 1,000 neighbors it takes 14 to 18 ms on
/// average with up to 50 export policies, 29 to 42 ms with 250 and 67 to 105 ms
/// with 1,000. Reads and readiness get in between the messages. Route changes
/// do not: they keep their place in the queue, behind the whole list. That is
/// acceptable for a change that an operator makes once.
pub const CONFIGURED_ROUTES_PAGE: usize = 32;

/// Rows one [`RibUpdate::QueryMrtSnapshotChunk`] turn copies before it stops.
///
/// A unicast turn finishes its current prefix across neighbors. An EVPN turn
/// visits at most this many slots, including vacancies.
pub const MRT_SNAPSHOT_CHUNK_ROWS: usize = 4096;

/// Hard cap on route-vector storage plus cloned next-hop scopes in one MRT
/// query response. Shared attributes and the frozen peer roster are not charged.
/// A single unicast prefix larger than this cap fails the dump.
pub const MRT_SNAPSHOT_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Resume position of a chunked MRT snapshot. Opaque: it comes from one
/// [`MrtSnapshotChunk`] and goes back in the next query.
#[derive(Debug, Clone)]
pub struct MrtSnapshotCursor {
    pub(crate) phase: MrtSnapshotPhase,
    pub(crate) peers: Arc<[MrtSnapshotPeer]>,
}

impl PartialEq for MrtSnapshotCursor {
    fn eq(&self, other: &Self) -> bool {
        self.phase == other.phase && Arc::ptr_eq(&self.peers, &other.peers)
    }
}

impl Eq for MrtSnapshotCursor {}

#[derive(Debug)]
pub(crate) struct MrtSnapshotPeer {
    pub(crate) entry: MrtPeerEntry,
    pub(crate) evpn_identity: Option<Arc<()>>,
    pub(crate) evpn_slots: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MrtSnapshotPhase {
    /// Unicast prefixes after this one remain, then EVPN.
    Unicast(Option<Prefix>),
    /// Index into the frozen peer roster and next EVPN slot within it.
    Evpn { peer: usize, slot: usize },
}

/// One actor turn's share of an MRT snapshot.
///
/// The first query freezes peer identities; late-joining peers are excluded.
/// Every unicast prefix is copied from all captured neighbors in one turn, so
/// its paths are a point-in-time view. Different prefixes and EVPN rows may
/// come from different turns. An unchanged route is copied exactly once.
/// EVPN withdrawal/reinsertion can move a key past the cursor again; the encoder
/// deduplicates these rows. A captured EVPN table that is removed, cleared or
/// replaced mid-walk contributes only the rows read before then.
#[derive(Debug, Default)]
pub struct MrtSnapshotChunk {
    /// The frozen peer roster on the first chunk; empty on later chunks.
    pub peers: Vec<MrtPeerEntry>,
    /// Post-import-policy Adj-RIB-In unicast routes.
    pub routes: Vec<Route>,
    /// Post-import-policy Adj-RIB-In EVPN routes.
    pub evpn_routes: Vec<crate::route::EvpnRibRoute>,
    /// Where the next chunk resumes; `None` once the dump is complete.
    pub next: Option<MrtSnapshotCursor>,
}

/// Gathers the chunks of one MRT snapshot, for tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct MrtSnapshotAssembler {
    data: MrtSnapshotData,
    listed: std::collections::HashSet<PeerId>,
}

#[cfg(test)]
impl MrtSnapshotAssembler {
    /// Append one chunk and return the cursor for the next query. A neighbor
    /// keeps the entry of the first chunk that listed it.
    pub(crate) fn push(&mut self, chunk: MrtSnapshotChunk) -> Option<MrtSnapshotCursor> {
        for entry in chunk.peers {
            if self.listed.insert(entry.peer) {
                self.data.peers.push(entry);
            }
        }
        self.data.routes.extend(chunk.routes);
        self.data.evpn_routes.extend(chunk.evpn_routes);
        chunk.next
    }

    /// The gathered snapshot. Complete once [`Self::push`] returned `None`.
    #[must_use]
    pub(crate) fn finish(self) -> MrtSnapshotData {
        self.data
    }
}

/// Bounded work contract for a shutdown warm snapshot.
///
/// `deadline` is checked inside the synchronous RIB actor loop. `cancelled`
/// additionally lets a caller whose async wait was dropped stop an in-flight
/// actor query from another runtime worker. `max_materialized_bytes` bounds the
/// exact owned route-vector storage reserved before any route clone occurs.
#[derive(Debug, Clone)]
pub struct WarmMrtSnapshotBudget {
    /// Monotonic terminal deadline shared with the shutdown coordinator.
    pub deadline: Instant,
    /// Set when the waiting coordinator is cancelled or times out.
    pub cancelled: Arc<AtomicBool>,
    /// Hard cap for owned snapshot vector storage.
    pub max_materialized_bytes: usize,
}

impl WarmMrtSnapshotBudget {
    /// Fail closed before or during synchronous actor work.
    ///
    /// # Errors
    ///
    /// Returns a bounded diagnostic when the caller cancelled the query or
    /// the shared terminal deadline has elapsed.
    pub fn check(&self) -> Result<(), String> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err("warm checkpoint snapshot was cancelled".to_string());
        }
        if Instant::now() >= self.deadline {
            return Err("warm checkpoint snapshot exceeded its terminal deadline".to_string());
        }
        Ok(())
    }
}

/// One exact peer/family/session view requested for a warm MRT snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmMrtSnapshotView {
    /// Configured numbered peer address.
    pub peer: PeerId,
    /// Peer-manager generation of the active session.
    pub session_id: u64,
    /// Remote ASN negotiated by that session.
    pub peer_asn: u32,
    /// Remote BGP identifier negotiated by that session.
    pub peer_router_id: Ipv4Addr,
    /// Exact supported family.
    pub afi: Afi,
    /// Exact supported SAFI.
    pub safi: Safi,
    /// Whether Add-Path receive/both was negotiated for this view.
    pub add_path_receive: bool,
}

impl WarmMrtSnapshotView {
    /// Stable ordering key independent of enum declaration order.
    #[must_use]
    pub fn sort_key(&self) -> (PeerId, u16, u8, u64, u32, Ipv4Addr, bool) {
        (
            self.peer,
            self.afi as u16,
            self.safi as u8,
            self.session_id,
            self.peer_asn,
            self.peer_router_id,
            self.add_path_receive,
        )
    }
}

/// Canonical dynamic range captured when a transport connection is accepted.
/// Later matcher changes do not reattribute an already accepted session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedDynamicRange {
    /// Canonical network address, with host bits cleared.
    pub addr: IpAddr,
    /// Network prefix length.
    pub prefix_len: u8,
    /// Peer group that accepted this connection.
    pub peer_group: String,
}

/// Connection and negotiated framing of one peer's post-policy Adj-RIB-In
/// BMP stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerBmpRibInPostContext {
    /// The BGP connection, as in its BMP Peer Up.
    pub connection_id: u64,
    /// Negotiated RFC 6793 4-octet ASN capability.
    pub four_octet_as: bool,
    /// Families for which the peer may send Add-Path paths.
    pub add_path_receive_families: Vec<(Afi, Safi)>,
    /// Address families the session negotiated.
    pub negotiated_families: Vec<(Afi, Safi)>,
}

impl PeerBmpRibInPostContext {
    /// Whether the peer negotiated Add-Path receive for this family.
    #[must_use]
    pub fn add_path_for(&self, afi: Afi, safi: Safi) -> bool {
        self.add_path_receive_families
            .iter()
            .any(|&(family_afi, family_safi)| family_afi == afi && family_safi == safi)
    }
}

/// Immutable accepted configuration provenance, independent of policy updates.
/// Captured owner identity does not itself authorize dampening: the RIB also
/// checks final publication when admitting the received batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSourceContext {
    /// Configured incarnation and pre-owned capacity recovery target.
    pub dampening_admission: Option<crate::dampening::DampeningAdmission>,
    /// Configured interface, using the manager's scoped peer identity.
    pub peer_interface: Option<String>,
    /// Accepting range for a dynamic session, absent for configured peers.
    pub accepted_dynamic_range: Option<AcceptedDynamicRange>,
    /// Explicit route-server-client exclusion, independent of negotiated role.
    pub route_server_client: bool,
    /// Configured families the session seeded zero exact-export rejection
    /// series for when it started. The RIB seeds them again on receipt,
    /// in its order: an earlier identity's deletion handled since then
    /// reaped them with the rest of the label's exact-export series.
    pub exact_export_families: Vec<(rustbgpd_wire::Afi, rustbgpd_wire::Safi)>,
}

/// Source/session stamp captured when a received batch is admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedRouteSource {
    /// Remote transport address.
    pub peer: PeerId,
    /// Transport session identity; never an owner incarnation token.
    pub session_id: u64,
    /// Negotiated OPEN ASN, absent for legacy senders without a registration.
    pub peer_asn: Option<u32>,
    /// Accepted provenance, absent when the sender did not supply it.
    pub context: Option<Arc<PeerSourceContext>>,
}
