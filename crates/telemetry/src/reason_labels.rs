//! Canonical reason-label vocabulary for UPDATE-path route rejection,
//! session teardown, inbound connection admission, and management TLS failures.
//!
//! Single source of truth for the `reason` strings that ingress (and
//! the OTC egress sibling) route-rejection mechanisms report across
//! every surface: Prometheus label values, log-line tokens, and
//! structured event payloads. Producers must source the string from
//! the types here rather than repeating a literal, so the surfaces
//! can never drift apart.
//!
//! Contract rules:
//!
//! - Labels are `snake_case`, stable across releases, and
//!   low-cardinality — never a peer address or prefix.
//! - One reason string per mechanism, shared by every surface that
//!   reports that mechanism. The metric label value IS the documented
//!   string; log lines may add detail but carry the canonical token.
//! - Reasons are named for the bounded protocol condition or locally selected
//!   protocol action that initiated the outcome, not for the consumer that
//!   reacts to it.
//!
//! Renaming any string here is a breaking observability change
//! (operators key alerts on these values) and must be called out in
//! the changelog with old → new pairs.
//!
//! Mechanisms with no reason label: `bgp_as_path_loop_detected_total`
//! and `bgp_max_prefix_exceeded_total` encode the mechanism in the
//! metric name itself and carry only a `peer` label — there is no
//! reason string to pin. `bgp_rr_loop_detected_total` likewise has no
//! `reason` label, but the log line emitted alongside it
//! distinguishes the two RFC 4456 §8 loop signals via
//! [`RrLoopReason`].

/// Fixed causes for refusing an EVPN recovery-provenance operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvpnRecoveryExhaustionCause {
    /// The peer's charged capacity would exceed its admission budget.
    PeerLimit,
    /// The daemon's charged capacity would exceed its admission budget.
    DaemonLimit,
    /// A fallible metadata or key allocation failed.
    AllocationFailure,
    /// The old admitted projection could not be captured.
    CaptureUnavailable,
    /// The admitted batch no longer matches its capacity reservation.
    AdmissionInvariant,
}

impl EvpnRecoveryExhaustionCause {
    /// Every stable metric cause, also used to initialize the series.
    pub const ALL: [Self; 5] = [
        Self::PeerLimit,
        Self::DaemonLimit,
        Self::AllocationFailure,
        Self::CaptureUnavailable,
        Self::AdmissionInvariant,
    ];

    /// Canonical bounded metric and log vocabulary.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerLimit => "peer_limit",
            Self::DaemonLimit => "daemon_limit",
            Self::AllocationFailure => "allocation_failure",
            Self::CaptureUnavailable => "capture_unavailable",
            Self::AdmissionInvariant => "admission_invariant",
        }
    }
}

/// Causes for conservative unicast/VPN update-group recovery when complete
/// admitted-key proof is unavailable. EVPN recovery uses its own contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateGroupRecoveryFallbackCause {
    /// The owned peer's recovery allocation would exceed its internal cap.
    PeerLimit,
    /// Recovery allocations would exceed the process-wide internal cap.
    DaemonLimit,
    /// An allocation or checked capacity calculation failed.
    AllocationFailure,
    /// A truthful pre-commit proof or valid admitted batch was unavailable.
    MissingProof,
}

impl UpdateGroupRecoveryFallbackCause {
    /// Every bounded fallback cause.
    pub const ALL: [Self; 4] = [
        Self::PeerLimit,
        Self::DaemonLimit,
        Self::AllocationFailure,
        Self::MissingProof,
    ];

    /// Canonical cause label shared by metrics and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerLimit => "peer_limit",
            Self::DaemonLimit => "daemon_limit",
            Self::AllocationFailure => "allocation_failure",
            Self::MissingProof => "missing_proof",
        }
    }
}

/// Why an inbound route message was held before the RIB admitted it, the
/// `cause` of `bgp_inbound_rib_backpressure_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundRibBackpressureCause {
    /// The RIB's input channel was full (ADR-0078).
    ChannelFull,
    /// Bulk route input queued across all sessions had reached its bound.
    FleetBudget,
}

impl InboundRibBackpressureCause {
    /// Every cause label.
    pub const ALL: [Self; 2] = [Self::ChannelFull, Self::FleetBudget];

    /// Canonical cause label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChannelFull => "channel_full",
            Self::FleetBudget => "fleet_budget",
        }
    }
}

/// Paced RIB jobs whose fallbacks `bgp_rib_paced_fallback_total` counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacedJob {
    /// Updating unicast origin validation after a VRP cache change.
    VrpValidation,
    /// A cold registration's first group table, built a page at a time.
    FirstGroupBuild,
    /// A per-client-best founder's first group table.
    PerClientBestBuild,
    /// An export-policy reload's destination table, or the table of a client
    /// without an update group.
    ReloadBuild,
    /// A grouped member's initial table, replayed a page at a time.
    InitialReplay,
    /// A departed source's withdrawals, delivered to members in pages.
    SourceDeparture,
    /// Best-path selection during an IPv4 or IPv6 unicast release.
    ReleaseSelection,
    /// A selection-release fan-out, delivered to members in pages.
    ReleaseFanout,
    /// A grouped member's resync after it fell behind, reconciled in pages.
    GroupedResync,
    /// The emptied source group of a clean export-policy transition,
    /// retired in pages after the commit.
    SourceRetirement,
    /// A fenced export-policy cohort.
    CleanTransition,
    /// An optional destination prepared before a policy transition.
    DestinationPrestage,
    /// The prepared inventory for a clean policy transition.
    PolicyInventory,
    /// A receiver draining its shared owed-row cursor.
    OwedRows,
    /// A shared cohort of an authoritative export-policy batch, refused
    /// before any membership moved.
    AuthoritativeCohort,
    /// Ordinary grouped unicast route distribution.
    GroupedDistribution,
}

impl PacedJob {
    /// Every job label.
    pub const ALL: [Self; 16] = [
        Self::VrpValidation,
        Self::FirstGroupBuild,
        Self::PerClientBestBuild,
        Self::ReloadBuild,
        Self::InitialReplay,
        Self::SourceDeparture,
        Self::ReleaseSelection,
        Self::ReleaseFanout,
        Self::GroupedResync,
        Self::SourceRetirement,
        Self::CleanTransition,
        Self::DestinationPrestage,
        Self::PolicyInventory,
        Self::OwedRows,
        Self::AuthoritativeCohort,
        Self::GroupedDistribution,
    ];

    /// Canonical job label shared by metrics and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VrpValidation => "vrp_validation",
            Self::FirstGroupBuild => "first_group_build",
            Self::PerClientBestBuild => "per_client_best_build",
            Self::ReloadBuild => "reload_build",
            Self::InitialReplay => "initial_replay",
            Self::SourceDeparture => "source_departure",
            Self::ReleaseSelection => "release_selection",
            Self::ReleaseFanout => "release_fanout",
            Self::GroupedResync => "grouped_resync",
            Self::SourceRetirement => "source_retirement",
            Self::CleanTransition => "clean_transition",
            Self::DestinationPrestage => "destination_prestage",
            Self::PolicyInventory => "policy_inventory",
            Self::OwedRows => "owed_rows",
            Self::AuthoritativeCohort => "authoritative_cohort",
            Self::GroupedDistribution => "grouped_distribution",
        }
    }
}

/// Why a paced RIB job declined, retried, or handed off its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacedFallbackCause {
    /// The member's group or its published table changed under the job.
    GroupChanged,
    /// The member was already marked for an outbound resync.
    AlreadyDirty,
    /// Changes behind the scan overflowed its repair log.
    ScanRepairLimit,
    /// The member fell a whole log behind the Loc-RIB scan its join cohort
    /// shares.
    CohortLag,
    /// A change reached the member outside its scan's repair scope.
    ChangeOutsideScan,
    /// The member's admitted-key proof was missing or incomplete.
    MissingProof,
    /// The member's proof would exceed the per-peer recovery cap.
    PeerLimit,
    /// All proofs would exceed the per-daemon recovery cap.
    DaemonLimit,
    /// A proof allocation or capacity calculation failed.
    AllocationFailure,
    /// The member's writer was full, closed or not registered.
    WriterUnavailable,
    /// A fail-closed outbound commit gate refused the page.
    CommitRefused,
    /// A selection-release fan-out reached the member.
    ReleaseFanout,
    /// An outbound refresh or ORF change forced the member's resync.
    ForcedResync,
    /// A family selection release, or a partial one, was pending.
    SelectionRelease,
    /// A registration's or cohort's shape cannot take a paced job.
    IneligibleShape,
    /// The member has no update group.
    Ungrouped,
    /// Every paced replay slot was taken.
    ReplayCap,
    /// The member's group table, or a cohort's source table, was not published yet.
    UnpublishedTable,
    /// The member has an outbound prefix limit.
    PrefixLimit,
    /// The member's admitted proof is held while selection deferral holds
    /// its initial table.
    RetainedProof,
    /// The member's initial table waits for its ORF ROUTE-REFRESH.
    OrfPending,
    /// An admitted proof could not start replay, or a prestaged export proof became invalid.
    ProofState,
    /// The replay's proof fits under neither recovery cap.
    ProofBudget,
    /// The export policy could not be evaluated privately.
    PolicyEvaluation,
    /// A session or validation snapshot the job depends on changed.
    SourceChanged,
    /// The job reached its lag, restart, or precommit time limit.
    Lag,
    /// Another paced build held the build slot.
    SlotBusy,
    /// A clean policy transition was in progress.
    CleanTransition,
    /// The receiver fell behind the shared owed-row cap and was evicted.
    OwedRowCap,
    /// No prepared inventory was available.
    InventoryMissing,
    /// The prepared inventory was incomplete or no longer covered the cohort.
    InventoryIncomplete,
    /// The fenced or shared inventory failed its route or group checks.
    InventoryRejected,
    /// A changed key's source RFC 7947 control communities differ between
    /// the current and destination groups.
    RsControlChanged,
    /// A route-server member held by selection deferral, or holding an
    /// exact-export refusal, could not take rule-class rows from a shared
    /// move and resynced alone.
    RsControlMember,
    /// A dirty prestaged export proof could no longer certify the payload.
    DirtyProofRetired,
    /// An exact export probe or encoded length rejected a route.
    ExactExport,
    /// A source departure fits the synchronous receiver-key threshold.
    SmallDeparture,
    /// A page could not acquire outbound queue credit.
    OutboundCredit,
    /// A shared unicast exact-export probe could not be retained because the
    /// group's probe cache reached its per-variant profile cap or per-group
    /// total entry cap.
    ProbeCacheCap,
}

impl PacedFallbackCause {
    /// Every bounded fallback cause.
    pub const ALL: [Self; 39] = [
        Self::GroupChanged,
        Self::AlreadyDirty,
        Self::ScanRepairLimit,
        Self::CohortLag,
        Self::ChangeOutsideScan,
        Self::MissingProof,
        Self::PeerLimit,
        Self::DaemonLimit,
        Self::AllocationFailure,
        Self::WriterUnavailable,
        Self::CommitRefused,
        Self::ReleaseFanout,
        Self::ForcedResync,
        Self::SelectionRelease,
        Self::IneligibleShape,
        Self::Ungrouped,
        Self::ReplayCap,
        Self::UnpublishedTable,
        Self::PrefixLimit,
        Self::RetainedProof,
        Self::OrfPending,
        Self::ProofState,
        Self::ProofBudget,
        Self::PolicyEvaluation,
        Self::SourceChanged,
        Self::Lag,
        Self::SlotBusy,
        Self::CleanTransition,
        Self::OwedRowCap,
        Self::InventoryMissing,
        Self::InventoryIncomplete,
        Self::InventoryRejected,
        Self::RsControlChanged,
        Self::RsControlMember,
        Self::DirtyProofRetired,
        Self::ExactExport,
        Self::SmallDeparture,
        Self::OutboundCredit,
        Self::ProbeCacheCap,
    ];

    /// Canonical cause label shared by metrics and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GroupChanged => "group_changed",
            Self::AlreadyDirty => "already_dirty",
            Self::ScanRepairLimit => "scan_repair_limit",
            Self::CohortLag => "cohort_lag",
            Self::ChangeOutsideScan => "change_outside_scan",
            Self::MissingProof => "missing_proof",
            Self::PeerLimit => "peer_limit",
            Self::DaemonLimit => "daemon_limit",
            Self::AllocationFailure => "allocation_failure",
            Self::WriterUnavailable => "writer_unavailable",
            Self::CommitRefused => "commit_refused",
            Self::ReleaseFanout => "release_fanout",
            Self::ForcedResync => "forced_resync",
            Self::SelectionRelease => "selection_release",
            Self::IneligibleShape => "ineligible_shape",
            Self::Ungrouped => "ungrouped",
            Self::ReplayCap => "replay_cap",
            Self::UnpublishedTable => "unpublished_table",
            Self::PrefixLimit => "prefix_limit",
            Self::RetainedProof => "retained_proof",
            Self::OrfPending => "orf_pending",
            Self::ProofState => "proof_state",
            Self::ProofBudget => "proof_budget",
            Self::PolicyEvaluation => "policy_evaluation",
            Self::SourceChanged => "source_changed",
            Self::Lag => "lag",
            Self::SlotBusy => "slot_busy",
            Self::CleanTransition => "clean_transition",
            Self::OwedRowCap => "owed_row_cap",
            Self::InventoryMissing => "inventory_missing",
            Self::InventoryIncomplete => "inventory_incomplete",
            Self::InventoryRejected => "inventory_rejected",
            Self::RsControlChanged => "rs_control_changed",
            Self::RsControlMember => "rs_control_member",
            Self::DirtyProofRetired => "dirty_proof_retired",
            Self::ExactExport => "exact_export",
            Self::SmallDeparture => "small_departure",
            Self::OutboundCredit => "outbound_credit",
            Self::ProbeCacheCap => "probe_cache_cap",
        }
    }
}

impl From<UpdateGroupRecoveryFallbackCause> for PacedFallbackCause {
    fn from(cause: UpdateGroupRecoveryFallbackCause) -> Self {
        match cause {
            UpdateGroupRecoveryFallbackCause::PeerLimit => Self::PeerLimit,
            UpdateGroupRecoveryFallbackCause::DaemonLimit => Self::DaemonLimit,
            UpdateGroupRecoveryFallbackCause::AllocationFailure => Self::AllocationFailure,
            UpdateGroupRecoveryFallbackCause::MissingProof => Self::MissingProof,
        }
    }
}

/// Bounded causes reported while processing a malformed UPDATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MalformedUpdateReason {
    /// Malformed attribute list or framing.
    AttributeList,
    /// Unrecognized well-known attribute.
    UnrecognizedWellKnown,
    /// Missing mandatory attribute.
    MissingWellKnown,
    /// Invalid attribute flags.
    AttributeFlags,
    /// Invalid attribute length.
    AttributeLength,
    /// Invalid ORIGIN value.
    InvalidOrigin,
    /// Invalid next-hop address.
    InvalidNextHop,
    /// Malformed optional attribute.
    OptionalAttribute,
    /// Invalid NLRI encoding.
    InvalidNetwork,
    /// Malformed AS path other than a typed prohibited set.
    MalformedAsPath,
    /// RFC 9774 prohibited `AS_SET` or `AS_CONFED_SET`.
    AsSetProhibited,
    /// Configured AS-path length ceiling exceeded.
    AsPathLimit,
    /// ASPA first-AS precondition failed.
    AspaFirstAsMismatch,
    /// Malformed recognized `SRv6` Service TLV.
    Srv6ServiceTlv,
    /// Another typed decode failure.
    Other,
}

impl MalformedUpdateReason {
    /// Every stable cause label.
    pub const ALL: [Self; 15] = [
        Self::AttributeList,
        Self::UnrecognizedWellKnown,
        Self::MissingWellKnown,
        Self::AttributeFlags,
        Self::AttributeLength,
        Self::InvalidOrigin,
        Self::InvalidNextHop,
        Self::OptionalAttribute,
        Self::InvalidNetwork,
        Self::MalformedAsPath,
        Self::AsSetProhibited,
        Self::AsPathLimit,
        Self::AspaFirstAsMismatch,
        Self::Srv6ServiceTlv,
        Self::Other,
    ];

    /// Canonical bounded Prometheus label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttributeList => "attribute_list",
            Self::UnrecognizedWellKnown => "unrecognized_well_known",
            Self::MissingWellKnown => "missing_well_known",
            Self::AttributeFlags => "attribute_flags",
            Self::AttributeLength => "attribute_length",
            Self::InvalidOrigin => "invalid_origin",
            Self::InvalidNextHop => "invalid_next_hop",
            Self::OptionalAttribute => "optional_attribute",
            Self::InvalidNetwork => "invalid_network",
            Self::MalformedAsPath => "malformed_as_path",
            Self::AsSetProhibited => "as_set_prohibited",
            Self::AsPathLimit => "as_path_limit",
            Self::AspaFirstAsMismatch => "aspa_first_as_mismatch",
            Self::Srv6ServiceTlv => "srv6_service_tlv",
            Self::Other => "other",
        }
    }
}

/// Bounded reasons for a failed inbound management-plane TLS handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrpcTlsHandshakeFailureReason {
    /// The peer did not present a required client certificate.
    MissingCertificate,
    /// A certificate has expired.
    CertificateExpired,
    /// A certificate is not valid yet.
    CertificateNotYetValid,
    /// The client certificate's issuer is not trusted.
    UnknownIssuer,
    /// Another certificate validation error.
    InvalidCertificate,
    /// Another TLS protocol error.
    TlsError,
    /// A transport error without a typed TLS error.
    IoError,
    /// The handshake exceeded the listener's deadline.
    Timeout,
}

impl GrpcTlsHandshakeFailureReason {
    /// Every stable Prometheus label value.
    pub const ALL: [Self; 8] = [
        Self::MissingCertificate,
        Self::CertificateExpired,
        Self::CertificateNotYetValid,
        Self::UnknownIssuer,
        Self::InvalidCertificate,
        Self::TlsError,
        Self::IoError,
        Self::Timeout,
    ];

    /// The canonical bounded label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingCertificate => "missing_certificate",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateNotYetValid => "certificate_not_yet_valid",
            Self::UnknownIssuer => "unknown_issuer",
            Self::InvalidCertificate => "invalid_certificate",
            Self::TlsError => "tls_error",
            Self::IoError => "io_error",
            Self::Timeout => "timeout",
        }
    }
}

/// Active-primary Established-session teardown reasons.
///
/// This vocabulary is deliberately independent of BMP's raw-PDU-bearing
/// `PeerDownReason`: Prometheus needs a closed, low-cardinality answer even
/// when BMP is disabled. One Established epoch contributes at most one sample
/// to `bgp_session_down_total{peer,interface,reason}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionDownReason {
    /// The local speaker initiated a NOTIFICATION teardown.
    ///
    /// The label describes the selected protocol action even when the
    /// best-effort enqueue or TCP write cannot deliver the NOTIFICATION.
    LocalNotification,
    /// The local speaker closed without a NOTIFICATION.
    LocalNoNotification,
    /// The remote speaker sent a BGP NOTIFICATION before teardown.
    RemoteNotification,
    /// The remote speaker closed the TCP stream without a NOTIFICATION.
    RemoteNoNotification,
    /// The reader, writer, connect task, or enqueue path failed.
    TransportError,
    /// Defensive fallback for abrupt actor loss without a classified cause.
    Unknown,
}

impl SessionDownReason {
    /// Every stable Prometheus label value.
    pub const ALL: [Self; 6] = [
        Self::LocalNotification,
        Self::LocalNoNotification,
        Self::RemoteNotification,
        Self::RemoteNoNotification,
        Self::TransportError,
        Self::Unknown,
    ];

    /// The canonical bounded label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalNotification => "local_notification",
            Self::LocalNoNotification => "local_no_notification",
            Self::RemoteNotification => "remote_notification",
            Self::RemoteNoNotification => "remote_no_notification",
            Self::TransportError => "transport_error",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for SessionDownReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Only-to-Customer route-leak block reasons (ADR-0071).
///
/// Surfaces sharing this vocabulary:
///
/// - `bgp_otc_routes_blocked_total{peer, reason}` label values
///   ([`crate::BgpMetrics::record_otc_routes_blocked`]);
/// - the `reason` token on the transport warn/debug log lines;
/// - the documented values in `docs/reference/operations.md` and ADR-0071.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OtcBlockReason {
    /// Ingress: a route carrying OTC arrived while we act as
    /// Provider or Route Server — the route was only ever meant to
    /// travel toward customers (RFC 9234 §5 I1).
    IngressFromCustomerRsclient,
    /// Ingress: a route carrying OTC arrived on a lateral Peer
    /// session with an OTC value that is not the peer's ASN
    /// (RFC 9234 §5 I2).
    IngressPeerMismatch,
    /// Ingress: as an RS client, we received OTC unequal to the
    /// route server's ASN (draft-ietf-idr-otc-rs-verification-02 §3).
    IngressRsMismatch,
    /// Ingress: the OTC attribute had a malformed length, so the
    /// announcements were dropped treat-as-withdraw style
    /// (RFC 9234 §5 + RFC 7606).
    MalformedLength,
    /// Egress: a unicast route carrying OTC was about to be
    /// advertised up to a Provider / lateral Peer / Route Server,
    /// which RFC 9234 §5 prohibits.
    EgressToUpstreamViaOtc,
}

impl OtcBlockReason {
    /// Every canonical OTC block reason, for vocabulary walks in
    /// tests and docs.
    pub const ALL: [Self; 5] = [
        Self::IngressFromCustomerRsclient,
        Self::IngressPeerMismatch,
        Self::IngressRsMismatch,
        Self::MalformedLength,
        Self::EgressToUpstreamViaOtc,
    ];

    /// The canonical reason string shared by every surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IngressFromCustomerRsclient => "ingress_from_customer_rsclient",
            Self::IngressPeerMismatch => "ingress_peer_mismatch",
            Self::IngressRsMismatch => "ingress_rs_mismatch",
            Self::MalformedLength => "malformed_length",
            Self::EgressToUpstreamViaOtc => "egress_to_upstream_via_otc",
        }
    }
}

impl std::fmt::Display for OtcBlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// ADR-0107 route-server strict-peer `NEXT_HOP` ownership rejection
/// reasons (RFC 7948 §4.8).
///
/// Surfaces sharing this vocabulary today:
///
/// - the `reason` token on the transport warn log line emitted when the
///   pre-policy ownership gate rejects an UPDATE's unicast announcements;
/// - `bgp_next_hop_ownership_blocked_total{peer, reason}` label values
///   ([`crate::BgpMetrics::record_next_hop_ownership_blocked`]).
///
/// A structured event remains a planned follow-up; it must consume these
/// exact strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NextHopOwnershipBlockReason {
    /// The primary wire next hop is not the advertising session's own
    /// address.
    ForeignNextHop,
    /// A link-local session received a next hop with a link-local
    /// companion. Export could forward that companion on the interface and
    /// it cannot be verified. Other sessions never report this: they drop
    /// the companion of an accepted route (ADR-0107 amendment).
    UnverifiedLinkLocalCompanion,
    /// A link-local next-hop arrived on a session without a scoped
    /// link-local identity, so `fe80::/10` + interface scope cannot be
    /// mapped to the advertising session.
    UnscopedLinkLocal,
}

impl NextHopOwnershipBlockReason {
    /// Every canonical ownership block reason, for vocabulary walks in
    /// tests and docs.
    pub const ALL: [Self; 3] = [
        Self::ForeignNextHop,
        Self::UnverifiedLinkLocalCompanion,
        Self::UnscopedLinkLocal,
    ];

    /// The canonical reason string shared by every surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForeignNextHop => "foreign_next_hop",
            Self::UnverifiedLinkLocalCompanion => "unverified_link_local_companion",
            Self::UnscopedLinkLocal => "unscoped_link_local",
        }
    }
}

impl std::fmt::Display for NextHopOwnershipBlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 4456 §8 route-reflection loop signals.
///
/// `bgp_rr_loop_detected_total{peer}` counts both signals together
/// (the mechanism lives in the metric name; the label set is
/// unchanged since the metric shipped). The log line emitted with
/// each increment carries this token as its `reason` field so
/// operators can tell which attribute evidenced the loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RrLoopReason {
    /// The received `ORIGINATOR_ID` equals our own router-id.
    OriginatorId,
    /// Our cluster-id is already present in the received
    /// `CLUSTER_LIST`.
    ClusterList,
}

impl RrLoopReason {
    /// Every canonical RR loop reason, for vocabulary walks in tests
    /// and docs.
    pub const ALL: [Self; 2] = [Self::OriginatorId, Self::ClusterList];

    /// The canonical reason token used on the log surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginatorId => "originator_id",
            Self::ClusterList => "cluster_list",
        }
    }
}

impl std::fmt::Display for RrLoopReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a planned-restart End-of-RIB grace window released its held
/// End-of-RIB (`bgp_gr_eor_grace_released_total{reason}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GrEorGraceReleaseReason {
    /// The window's absolute deadline passed. Replay completion is not
    /// verified.
    Deadline,
    /// Every controller listed in `gr_eor_replay_owners` signalled replay
    /// complete for this daemon incarnation.
    ReplayComplete,
}

impl GrEorGraceReleaseReason {
    /// Every canonical release reason, for vocabulary walks in tests and
    /// docs.
    pub const ALL: [Self; 2] = [Self::Deadline, Self::ReplayComplete];

    /// The canonical reason token used as the metric label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::ReplayComplete => "replay_complete",
        }
    }
}

impl std::fmt::Display for GrEorGraceReleaseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reasons an inbound connection was dropped, on accept (ADR-0120) or later
/// as a collision candidate.
///
/// Surfaces sharing this vocabulary:
///
/// - `bgp_inbound_connections_dropped_total{reason}` label values
///   ([`crate::BgpMetrics::record_inbound_connection_drop`]);
/// - the `reason` token on the peer-manager accept-path log lines;
/// - the documented values in `docs/reference/operations.md` and ADR-0120.
///
/// The vocabulary is closed and label-free beyond `reason` — never a
/// source address, which is unbounded exactly under the flood these
/// drops account for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InboundConnectionDropReason {
    /// The source matched no configured static neighbor and no
    /// `[[dynamic_neighbors]]` range. This includes a link-local connection
    /// that an interface-only neighbor refused to learn on its interface
    /// (ADR-0142).
    Unconfigured,
    /// The ADR-0120 per-source token bucket was empty for the source's
    /// aggregate.
    RateLimited,
    /// The process-global `dynamic_neighbor_limit` slots were all
    /// occupied.
    DynamicLimit,
    /// A configured neighbor dialled in while its session waited out an
    /// escalated reconnect wait after consecutive NOTIFICATION teardowns.
    NotificationBackoff,
    /// A deleted neighbor's RIB cleanup was still waiting for room in the
    /// RIB mailbox: under the connection's own label, or under any label
    /// for a connection that would admit a new dynamic neighbor.
    RibCleanupPending,
    /// A `[[dynamic_neighbors]]` range runs BFD, but the new session's BFD
    /// session could not be registered without waiting on the BFD actor: a
    /// BFD membership change was in progress, or the range's socket family
    /// is not open.
    BfdUnavailable,
    /// The neighbor's existing session did not answer a state query in time
    /// and may be Established, so it was kept: on accept, when the new
    /// connection's OPEN was handled, or after the existing session reported
    /// that it went idle.
    SessionStateUnknown,
}

impl InboundConnectionDropReason {
    /// Every canonical inbound drop reason, for vocabulary walks in
    /// tests and docs.
    pub const ALL: [Self; 7] = [
        Self::Unconfigured,
        Self::RateLimited,
        Self::DynamicLimit,
        Self::NotificationBackoff,
        Self::RibCleanupPending,
        Self::BfdUnavailable,
        Self::SessionStateUnknown,
    ];

    /// The canonical reason string shared by every surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::RateLimited => "rate_limited",
            Self::DynamicLimit => "dynamic_limit",
            Self::NotificationBackoff => "notification_backoff",
            Self::RibCleanupPending => "rib_cleanup_pending",
            Self::BfdUnavailable => "bfd_unavailable",
            Self::SessionStateUnknown => "session_state_unknown",
        }
    }
}

/// Closed `reason` vocabulary of `bgp_readiness_probe_failures_total`: one
/// row per failed `/readyz` probe, grouped by the failing component. The
/// rendered 503 body and the WARN log carry the exact error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadinessProbeFailureReason {
    /// The probe as a whole missed the shared readiness deadline, or
    /// succeeded only after it.
    Deadline,
    /// The peer manager's command channel or reply channel is closed.
    PeerManagerUnavailable,
    /// The peer manager did not answer before its deadline.
    PeerManagerTimeout,
    /// The RIB manager's command channel or reply channel is closed.
    RibUnavailable,
    /// The RIB manager did not answer before its deadline.
    RibTimeout,
    /// The RIB answered, but a policy transition, selection-deferral
    /// release or source-peer teardown has exceeded its stall bound.
    RibStalled,
    /// The daemon recorded a fatal availability fault (runtime-config
    /// settlement recovery fence or coordinated shutdown).
    DaemonUnavailable,
}

impl ReadinessProbeFailureReason {
    /// Every canonical reason, preinitialized at zero.
    pub const ALL: [Self; 7] = [
        Self::Deadline,
        Self::PeerManagerUnavailable,
        Self::PeerManagerTimeout,
        Self::RibUnavailable,
        Self::RibTimeout,
        Self::RibStalled,
        Self::DaemonUnavailable,
    ];

    /// The canonical reason label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::PeerManagerUnavailable => "peer_manager_unavailable",
            Self::PeerManagerTimeout => "peer_manager_timeout",
            Self::RibUnavailable => "rib_unavailable",
            Self::RibTimeout => "rib_timeout",
            Self::RibStalled => "rib_stalled",
            Self::DaemonUnavailable => "daemon_unavailable",
        }
    }
}

impl std::fmt::Display for InboundConnectionDropReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Import reject-reason vocabulary for the looking-glass filtered-route
/// retention surface (LAN-472).
///
/// One token per inbound rejection *mechanism*, mirroring the reject
/// classes the import path actually implements. Sub-mechanism detail
/// (which OTC rule, which ownership violation, which policy) travels in
/// a separate free-form detail field sourced from the sibling enums in
/// this module or the matched policy name — the token itself stays
/// low-cardinality and stable.
///
/// Surfaces sharing this vocabulary:
///
/// - the `reason` field of `PolicyService.ListRejectedRoutes` /
///   `rbgp rib received <peer> --rejected`;
/// - the retention-store log lines.
///
/// Max-prefix is deliberately absent: exceeding a limit either tears the
/// session down or, under `block`, withholds the route without retaining
/// it (ADR-0108), so there is no per-route rejection to retain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImportRejectReason {
    /// The import policy chain denied the route (including RPKI/ASPA
    /// driven denies — the entry's validation states carry that
    /// context; the deciding policy travels in the detail field).
    PolicyReject,
    /// RFC 9234 Only-to-Customer route-leak protection dropped the
    /// announcement ([`OtcBlockReason`] detail).
    OtcRouteLeak,
    /// ADR-0107 strict-peer `NEXT_HOP` ownership gate
    /// ([`NextHopOwnershipBlockReason`] detail).
    NextHopOwnership,
    /// RFC 4271 §9.1.2 `AS_PATH` loop — our ASN in the received path.
    AsPathLoop,
    /// RFC 4456 §8 route-reflection loop ([`RrLoopReason`] detail).
    RrLoop,
    /// RFC 7606 treat-as-withdraw: a malformed attribute forced every
    /// route in the UPDATE to be handled as withdrawn.
    TreatAsWithdraw,
}

impl ImportRejectReason {
    /// Every canonical import reject reason, for vocabulary walks in
    /// tests and docs.
    pub const ALL: [Self; 6] = [
        Self::PolicyReject,
        Self::OtcRouteLeak,
        Self::NextHopOwnership,
        Self::AsPathLoop,
        Self::RrLoop,
        Self::TreatAsWithdraw,
    ];

    /// The canonical reason string shared by every surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyReject => "policy_reject",
            Self::OtcRouteLeak => "otc_route_leak",
            Self::NextHopOwnership => "next_hop_ownership",
            Self::AsPathLoop => "as_path_loop",
            Self::RrLoop => "rr_loop",
            Self::TreatAsWithdraw => "treat_as_withdraw",
        }
    }
}

impl std::fmt::Display for ImportRejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 7606 revised-error-handling disposition applied to a malformed
/// UPDATE, from weakest to strongest action.
///
/// One label value per UPDATE — the RFC 7606 §3 (h) strongest-action
/// rule has already been applied by the time the disposition is
/// recorded, so an UPDATE with several malformed attributes counts
/// once under the disposition that actually governed it.
///
/// Surfaces sharing this vocabulary:
///
/// - `bgp_update_malformed_total{peer, disposition}` label values
///   ([`crate::BgpMetrics::record_update_malformed`]);
/// - the documented values in `docs/reference/operations.md`.
///
/// The transport warn/debug log lines render the wire crate's
/// hyphenated `ErrorDisposition::as_str` tokens; the metric label is
/// the `snake_case` form pinned here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MalformedUpdateDisposition {
    /// RFC 7606 §2: the malformed attribute was discarded and the
    /// UPDATE processed without it.
    AttributeDiscard,
    /// RFC 7606 §2: every route carried in the UPDATE was handled as
    /// withdrawn; the session stayed Established.
    TreatAsWithdraw,
    /// RFC 4271 §6.3 NOTIFICATION + session reset, retained where the
    /// NLRI cannot be trusted (RFC 7606 §3 (j), §5) — including the
    /// §5.2 no-reachable-NLRI escalation of a treat-as-withdraw-class
    /// error.
    SessionReset,
}

impl MalformedUpdateDisposition {
    /// Every canonical disposition, for vocabulary walks in tests and
    /// docs.
    pub const ALL: [Self; 3] = [
        Self::AttributeDiscard,
        Self::TreatAsWithdraw,
        Self::SessionReset,
    ];

    /// The canonical label string shared by every surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttributeDiscard => "attribute_discard",
            Self::TreatAsWithdraw => "treat_as_withdraw",
            Self::SessionReset => "session_reset",
        }
    }
}

impl std::fmt::Display for MalformedUpdateDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exact outbound encoder rejection reasons shared by metrics and RIB logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExactExportReason {
    Encoding,
    MissingIpv6NextHop,
    Ipv4RequiresExtendedNextHop,
    MessageTooLong,
    /// RFC 8277 §2.1 / §3.2.1: more than one label toward a peer without the
    /// Multiple Labels Capability for the family. Labeled-unicast and VPN only.
    MultipleLabelsNotNegotiated,
    /// An IPv4 unicast route needs the session's own IPv4 next hop, and the
    /// session runs over IPv6 without Extended Next Hop. IPv4 unicast only.
    MissingIpv4NextHop,
}

impl ExactExportReason {
    pub const ALL: [Self; 6] = [
        Self::Encoding,
        Self::MissingIpv6NextHop,
        Self::Ipv4RequiresExtendedNextHop,
        Self::MessageTooLong,
        Self::MultipleLabelsNotNegotiated,
        Self::MissingIpv4NextHop,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::MissingIpv6NextHop => "missing_ipv6_next_hop",
            Self::Ipv4RequiresExtendedNextHop => "ipv4_requires_extended_next_hop",
            Self::MessageTooLong => "message_too_long",
            Self::MultipleLabelsNotNegotiated => "multiple_labels_not_negotiated",
            Self::MissingIpv4NextHop => "missing_ipv4_next_hop",
        }
    }
}

impl std::fmt::Display for ExactExportReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed refusals of an outbound transaction before it reaches the peer
/// writer. A refusal is not a writer-channel drop: the RIB keeps the peer dirty
/// and its automatic resync retries once the refusing condition clears.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundCommitRefusal {
    /// The batch intersects an active RFC 4724 selection-deferral gate.
    SelectionGate,
    /// A route-bearing batch has no exact export encoder for the peer.
    MissingEncoder,
    /// EVPN recovery admission declined the batch.
    EvpnRecovery,
    /// The peer's queued envelopes already hold its whole outbound row
    /// credit, or another whole-table operation for it is still live.
    OutboundCredit,
}

impl OutboundCommitRefusal {
    pub const ALL: [Self; 4] = [
        Self::SelectionGate,
        Self::MissingEncoder,
        Self::EvpnRecovery,
        Self::OutboundCredit,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelectionGate => "selection_gate",
            Self::MissingEncoder => "missing_encoder",
            Self::EvpnRecovery => "evpn_recovery",
            Self::OutboundCredit => "outbound_credit",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EvpnRecoveryExhaustionCause, ExactExportReason, GrEorGraceReleaseReason,
        ImportRejectReason, MalformedUpdateDisposition, MalformedUpdateReason,
        NextHopOwnershipBlockReason, OtcBlockReason, OutboundCommitRefusal, PacedFallbackCause,
        PacedJob, RrLoopReason, SessionDownReason,
    };

    fn assert_snake_case(label: &str) {
        assert!(!label.is_empty(), "reason label must not be empty");
        assert!(
            label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "reason label {label:?} must be snake_case ([a-z0-9_])"
        );
        assert!(
            !label.starts_with('_') && !label.ends_with('_'),
            "reason label {label:?} must not start or end with '_'"
        );
    }

    #[test]
    fn paced_fallback_labels_are_snake_case_distinct_and_documented() {
        let operations = include_str!("../../../docs/reference/operations.md");
        let section = operations
            .split_once("### Paced-job fallbacks")
            .and_then(|(_, rest)| rest.split("\n### ").next())
            .expect("operations reference documents paced-job fallbacks");
        assert!(section.contains("`bgp_rib_paced_fallback_total{job,cause}`"));
        let jobs = PacedJob::ALL.map(PacedJob::as_str);
        let causes = PacedFallbackCause::ALL.map(PacedFallbackCause::as_str);
        for labels in [&jobs[..], &causes[..]] {
            let mut seen = std::collections::HashSet::new();
            for label in labels {
                assert_snake_case(label);
                assert!(seen.insert(label), "duplicate label {label}");
                assert!(
                    section.contains(&format!("`{label}`")),
                    "undocumented paced-fallback label {label}"
                );
            }
        }
    }

    #[test]
    fn otc_block_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in OtcBlockReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
    }

    #[test]
    fn session_down_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in SessionDownReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
    }

    #[test]
    fn next_hop_ownership_block_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in NextHopOwnershipBlockReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
    }

    #[test]
    fn gr_eor_grace_release_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in GrEorGraceReleaseReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
        assert_eq!(GrEorGraceReleaseReason::Deadline.as_str(), "deadline");
        assert_eq!(
            GrEorGraceReleaseReason::ReplayComplete.as_str(),
            "replay_complete"
        );
    }

    #[test]
    fn rr_loop_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in RrLoopReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
    }

    #[test]
    fn import_reject_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in ImportRejectReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
    }

    #[test]
    fn malformed_update_reasons_are_pinned_and_documented() {
        let labels: Vec<_> = MalformedUpdateReason::ALL
            .into_iter()
            .map(MalformedUpdateReason::as_str)
            .collect();
        assert_eq!(
            labels,
            [
                "attribute_list",
                "unrecognized_well_known",
                "missing_well_known",
                "attribute_flags",
                "attribute_length",
                "invalid_origin",
                "invalid_next_hop",
                "optional_attribute",
                "invalid_network",
                "malformed_as_path",
                "as_set_prohibited",
                "as_path_limit",
                "aspa_first_as_mismatch",
                "srv6_service_tlv",
                "other",
            ]
        );
        let operations = include_str!("../../../docs/reference/operations.md");
        for label in labels {
            assert_snake_case(label);
            assert!(
                operations.contains(&format!("`{label}`")),
                "undocumented reason {label}"
            );
        }
    }

    #[test]
    fn malformed_update_dispositions_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for disposition in MalformedUpdateDisposition::ALL {
            assert_snake_case(disposition.as_str());
            assert!(seen.insert(disposition.as_str()), "duplicate label");
        }
    }

    #[test]
    fn exact_export_reasons_are_snake_case_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for reason in ExactExportReason::ALL {
            assert_snake_case(reason.as_str());
            assert!(seen.insert(reason.as_str()), "duplicate label");
        }
    }

    #[test]
    fn evpn_recovery_causes_are_pinned_and_distinct() {
        let recovery: Vec<_> = EvpnRecoveryExhaustionCause::ALL
            .iter()
            .map(|cause| cause.as_str())
            .collect();
        assert_eq!(
            recovery,
            [
                "peer_limit",
                "daemon_limit",
                "allocation_failure",
                "capture_unavailable",
                "admission_invariant"
            ]
        );
        let mut seen = std::collections::HashSet::new();
        for label in recovery {
            assert_snake_case(label);
            assert!(seen.insert(label), "duplicate recovery cause");
        }
    }

    /// Pins the exact strings: these are operator-facing stable
    /// identifiers (alert expressions key on them). Renaming one is a
    /// breaking observability change — if this test fails, the rename
    /// must be deliberate and called out in the changelog with the
    /// old → new pair.
    #[test]
    fn canonical_reason_strings_are_pinned() {
        let session_down: Vec<&str> = SessionDownReason::ALL
            .iter()
            .map(|reason| reason.as_str())
            .collect();
        assert_eq!(
            session_down,
            [
                "local_notification",
                "local_no_notification",
                "remote_notification",
                "remote_no_notification",
                "transport_error",
                "unknown",
            ]
        );
        let otc: Vec<&str> = OtcBlockReason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(
            otc,
            [
                "ingress_from_customer_rsclient",
                "ingress_peer_mismatch",
                "ingress_rs_mismatch",
                "malformed_length",
                "egress_to_upstream_via_otc",
            ]
        );
        let ownership: Vec<&str> = NextHopOwnershipBlockReason::ALL
            .iter()
            .map(|r| r.as_str())
            .collect();
        assert_eq!(
            ownership,
            [
                "foreign_next_hop",
                "unverified_link_local_companion",
                "unscoped_link_local",
            ]
        );
        let rr: Vec<&str> = RrLoopReason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(rr, ["originator_id", "cluster_list"]);
        let import_reject: Vec<&str> = ImportRejectReason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(
            import_reject,
            [
                "policy_reject",
                "otc_route_leak",
                "next_hop_ownership",
                "as_path_loop",
                "rr_loop",
                "treat_as_withdraw",
            ]
        );
        let dispositions: Vec<&str> = MalformedUpdateDisposition::ALL
            .iter()
            .map(|r| r.as_str())
            .collect();
        assert_eq!(
            dispositions,
            ["attribute_discard", "treat_as_withdraw", "session_reset"]
        );
        let exact: Vec<&str> = ExactExportReason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(
            exact,
            [
                "encoding",
                "missing_ipv6_next_hop",
                "ipv4_requires_extended_next_hop",
                "message_too_long",
                "multiple_labels_not_negotiated",
                "missing_ipv4_next_hop",
            ]
        );
        let refusals: Vec<&str> = OutboundCommitRefusal::ALL
            .iter()
            .map(|r| r.as_str())
            .collect();
        assert_eq!(
            refusals,
            [
                "selection_gate",
                "missing_encoder",
                "evpn_recovery",
                "outbound_credit"
            ]
        );
    }
}
