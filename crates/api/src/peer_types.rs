//! Shared types for peer management across the API and `PeerManager`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU8;
use std::sync::Arc;

use bytes::Bytes;
use rustbgpd_fsm::SessionState;
use rustbgpd_policy::PolicyChain;
use rustbgpd_transport::{
    AllPathMatchLimitExceeded, ImportExplainReply, NegotiatedSessionState, RejectedRoutesReply,
    RemovePrivateAs, SessionOptions, SessionQueryOutcome, TcpAoInfoSnapshot, TcpAoKeyring,
    TransportAuthSecret,
};
use rustbgpd_wire::{Afi, BgpRole, Prefix, Safi};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, oneshot};

/// Maximum number of recent session lifecycle events retained in memory.
pub const SESSION_EVENT_HISTORY_CAPACITY: usize = 4096;

/// Maximum number of recent policy mutation events retained in memory.
pub const POLICY_EVENT_HISTORY_CAPACITY: usize = 4096;

/// Start of a neighbor's last error after its session task crashed, followed
/// by the time. `rbgp doctor` matches this and [`SESSION_CRASH_LATCHED`] to
/// date the hold.
pub const SESSION_CRASHED_AT: &str = "session task crashed at unix time ";

/// The part of that error that says the neighbor is now held down.
pub const SESSION_CRASH_LATCHED: &str = "; peer latched disabled;";

/// Stable identity for a configured BGP peer.
///
/// Numbered peers use only `address`. IPv6 link-local peers must also carry
/// the configured interface name because `fe80::/10` addresses are scoped and
/// not globally unique. Neighbors in different VRFs can share an address, so a
/// neighbor in a VRF also carries that VRF's name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerKey {
    pub address: IpAddr,
    pub interface: Option<String>,
    /// VRF the neighbor belongs to, `None` for the global table.
    pub vrf: Option<Arc<str>>,
}

impl PeerKey {
    #[must_use]
    pub fn new(address: IpAddr, interface: Option<String>, vrf: Option<Arc<str>>) -> Self {
        Self {
            address,
            interface: interface.and_then(|s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }),
            vrf,
        }
    }

    #[must_use]
    pub fn label(&self) -> String {
        rustbgpd_telemetry::scoped_peer_label(
            self.address,
            self.interface.as_deref(),
            self.vrf.as_deref(),
        )
    }

    /// How log lines name the neighbor in their `peer` field: the address,
    /// after the VRF if it is in one.
    #[must_use]
    pub fn log_name(&self) -> String {
        match &self.vrf {
            None => self.address.to_string(),
            Some(_) => self.label(),
        }
    }

    /// The RIB endpoint this key names: the key that configured
    /// per-neighbor RIB state (outbound limits, conditional attachments)
    /// uses.
    #[must_use]
    pub fn rib_endpoint(&self) -> rustbgpd_rib::PeerEndpoint {
        rustbgpd_rib::PeerEndpoint::new(
            self.address,
            self.interface.as_deref(),
            self.vrf.as_deref(),
        )
    }

    /// The interface in an operator label rendered by [`Self::label`]
    /// (`address%interface`); empty for a numbered neighbor's label.
    #[must_use]
    pub fn label_interface(label: Option<&str>) -> &str {
        label
            .and_then(|label| label.split_once('%'))
            .map_or("", |(_, interface)| interface)
    }

    /// The VRF in an operator label rendered by [`Self::label`]
    /// (`vrf=name/address`); `None` for a neighbor of the global table.
    #[must_use]
    pub fn label_vrf(label: Option<&str>) -> Option<&str> {
        let (vrf, _) = label?
            .strip_prefix(rustbgpd_telemetry::VRF_LABEL_PREFIX)?
            .split_once('/')?;
        Some(vrf)
    }

    /// Whether an event recorded for `address` with operator label `label`
    /// (`address%interface` for a scoped neighbor) belongs to this neighbor.
    /// A key with an interface or a VRF matches only the label it would
    /// render. A bare address never matches a neighbor in a VRF.
    #[must_use]
    pub fn names_event(&self, address: IpAddr, label: Option<&str>) -> bool {
        self.address == address
            && if self.interface.is_none() && self.vrf.is_none() {
                !label.is_some_and(|label| label.starts_with(rustbgpd_telemetry::VRF_LABEL_PREFIX))
            } else {
                label == Some(self.label().as_str())
            }
    }
}

impl std::fmt::Display for PeerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label())
    }
}

/// Kind of reconciliation failure returned to config reload callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileFailureKind {
    /// Failed to add a new peer.
    Add,
    /// Failed to remove an existing peer.
    Remove,
    /// Failed to remove the old config during a peer change.
    ChangeRemove,
    /// Failed to add the new config during a peer change.
    ChangeAdd,
}

/// One failed peer reconciliation operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileFailure {
    /// Which reconciliation step failed.
    pub kind: ReconcileFailureKind,
    /// Peer identity that failed.
    pub peer: PeerKey,
    /// Human-readable error description.
    pub error: String,
}

/// One peer-table effect acknowledged by the manager during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerReconcileEffect {
    Added(PeerKey),
    Removed(PeerKey),
    Replaced(PeerKey),
    RemovedForFailedReplacement(PeerKey),
}

/// Whether the receipt is sufficient to reconstruct the live peer table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PeerReconcileAuthority {
    #[default]
    Known,
    Diverged,
}

/// Typed reconciliation receipt used by cancellation-safe SIGHUP settlement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerReconcileOutcome {
    pub effects: Vec<PeerReconcileEffect>,
    pub failures: Vec<ReconcileFailure>,
    pub authority: PeerReconcileAuthority,
}

/// Session lifecycle event type published by `PeerManager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionLifecycleEventType {
    /// Peer was authoritatively added to the managed peer set.
    PeerAdded,
    /// Peer was authoritatively removed from the managed peer set.
    PeerRemoved,
    /// BGP FSM state changed.
    StateChanged,
    /// Session reached Established.
    Established,
    /// Session left Established.
    Lost,
    /// Peer reported as administratively enabled, including on initial add.
    PeerEnabled,
    /// Peer reported as administratively disabled, including on initial add.
    PeerDisabled,
    /// A max-prefix warning threshold was crossed (once per crossing).
    MaxPrefixWarning,
}

/// Bounded session-event history answer: the matching events plus what the
/// ring has lost.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionEventHistory {
    /// Matching events, oldest to newest.
    pub events: Vec<SessionLifecycleEvent>,
    /// Events evicted from the ring since daemon start, all peers.
    pub evicted_total: u64,
    /// Timestamp of the oldest retained event, before filtering; 0 if empty.
    pub oldest_retained_unix_ms: i64,
}

/// Structured session event broadcast by `PeerManager` and bridged by
/// `EventService.WatchEvents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLifecycleEvent {
    /// Event type.
    pub event_type: SessionLifecycleEventType,
    /// Peer address associated with the event.
    pub peer: IpAddr,
    /// Operator-facing peer label. Scoped IPv6 link-local peers render as
    /// `address%interface`; numbered peers may leave this absent.
    pub peer_label: Option<String>,
    /// Event time in Unix epoch milliseconds, captured when the event is
    /// built.
    pub timestamp_unix_ms: i64,
    /// Previous BGP FSM state, when this is a session transition.
    pub old_state: Option<SessionState>,
    /// New BGP FSM state, when this is a session transition.
    pub new_state: Option<SessionState>,
    /// Session role (`primary` / `inbound_candidate`) for FSM events.
    pub session_role: Option<String>,
    /// Operator-facing reason/summary.
    pub reason: String,
}

/// Direction for a BGP NOTIFICATION event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionNotificationEventType {
    /// The writer accepted the NOTIFICATION, not proof of wire delivery.
    Sent,
    /// rustbgpd received the NOTIFICATION from the peer.
    Received,
}

/// BGP NOTIFICATION metadata broadcast by `PeerManager` and bridged by
/// `EventService.WatchEvents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNotificationEvent {
    /// Event type / direction.
    pub event_type: SessionNotificationEventType,
    /// Peer address associated with the event.
    pub peer: IpAddr,
    /// Operator-facing peer label. Scoped IPv6 link-local peers render as
    /// `address%interface`, matching lifecycle events so streams correlate.
    pub peer_label: Option<String>,
    /// Event time in Unix epoch milliseconds, captured when the event is
    /// built.
    pub timestamp_unix_ms: i64,
    /// BGP NOTIFICATION error code.
    pub code: u8,
    /// BGP NOTIFICATION error subcode.
    pub subcode: u8,
    /// Human-readable code/subcode description.
    pub description: String,
    /// Session role (`primary` / `inbound_candidate`) for this event.
    pub session_role: Option<String>,
    /// RFC 9003 shutdown communication reason, when present.
    pub shutdown_reason: Option<String>,
    /// Operator-facing reason/summary.
    pub reason: String,
}

/// Structured policy/config mutation event broadcast by `PeerManager` and
/// bridged by `EventService.WatchEvents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvent {
    /// Operation label such as `set`, `delete`, or `clear`.
    pub operation: &'static str,
    /// Target class such as `policy`, `neighbor_set`, or `peer_group`.
    pub target_type: &'static str,
    /// Target name or address-scoped target string.
    pub target: String,
    /// Peer address when this mutation is scoped to one peer.
    pub peer: Option<IpAddr>,
    /// Operator-facing peer label for `peer`. Scoped IPv6 link-local peers
    /// render as `address%interface`, matching lifecycle events so streams
    /// correlate.
    pub peer_label: Option<String>,
    /// Distinct affected peers. On a generation-route reload, policies and
    /// neighbor sets include dependencies from both generations, including
    /// removed neighbors.
    pub affected_peer_count: usize,
    /// Event time in Unix epoch milliseconds, captured when the event is
    /// built.
    pub timestamp_unix_ms: i64,
    /// Operator-facing reason/summary.
    pub reason: String,
}

/// One finite inbound max-prefix bound's live capacity for a neighbor
/// (ADR-0108 amendment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundPrefixLimitState {
    /// `aggregate` or the bound's canonical family label, as on the
    /// `bgp_max_prefix_*` metrics.
    pub family: String,
    /// `accepted` (counted after import policy) or `received` (before it).
    pub stage: String,
    /// The session actor's enforcement count for the bound.
    pub usage: u64,
    /// Configured bound.
    pub limit: u32,
    /// Saturating `limit - usage`.
    pub headroom: u32,
    /// Whether a `block` episode is open for the bound.
    pub blocking: bool,
}

/// Stable reason reported while an inbound bound is blocking.
pub const INBOUND_PREFIX_LIMIT_REACHED: &str = "inbound_prefix_limit_reached";

/// Session-scoped event broadcast by `PeerManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// BGP FSM or peer enable/disable lifecycle event.
    Lifecycle(SessionLifecycleEvent),
    /// BGP NOTIFICATION sent/received event.
    Notification(SessionNotificationEvent),
}

/// Commands sent to the `PeerManager` task.
/// Failure modes for `SetGracefulShutdown`. Surfaced through the
/// `oneshot` reply on the command so the gRPC handler can map to the
/// correct `tonic::Status` code (`NOT_FOUND` vs `UNAVAILABLE`).
#[derive(Debug)]
pub enum SetGshutError {
    /// Operator addressed a specific peer that isn't currently managed.
    /// Maps to gRPC `NOT_FOUND`.
    PeerNotFound(PeerKey),
    /// The setting is stored for every addressed peer, but some live sessions
    /// did not take it: busy past the deadline, or ending. A repeat is safe
    /// and can reach them; else they take it at their next session start.
    /// Maps to gRPC `UNAVAILABLE`.
    Unavailable(String),
}

impl std::fmt::Display for SetGshutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerNotFound(peer) => write!(f, "peer {peer} not found"),
            Self::Unavailable(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SetGshutError {}

/// Failure modes for an operator-requested outbound refresh or replay.
///
/// The distinction between an unknown peer and a managed peer without an
/// active outbound RIB registration is operator-visible through gRPC.
#[derive(Debug, Clone)]
pub enum OutboundRefreshError {
    /// Operator addressed a peer that is not currently managed.
    PeerNotFound(PeerKey),
    /// The peer is managed but has no active outbound session or RIB registration.
    PeerUnavailable(PeerKey),
    /// This session can never admit an explicit replay as configured and
    /// negotiated (gRPC callers map to `FAILED_PRECONDITION`).
    ReplayUnsupported(String),
    /// The RIB, the BMP queue or an earlier replay cannot take the request
    /// now, or did not take it in time. Repeating it is safe and can succeed
    /// (gRPC callers map to `UNAVAILABLE`).
    Unavailable(String),
    /// Peer-manager/RIB dispatch or reply failure.
    Internal(String),
}

impl std::fmt::Display for OutboundRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerNotFound(peer) => write!(f, "peer {peer} not found"),
            Self::PeerUnavailable(peer) => {
                write!(f, "peer {peer} has no active outbound session")
            }
            Self::ReplayUnsupported(message)
            | Self::Unavailable(message)
            | Self::Internal(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for OutboundRefreshError {}

/// Typed failure for static peer lifecycle/admin commands.
///
/// These commands are called by gRPC services, config transactions, and reload
/// paths. Keeping the failure class in the reply avoids fragile substring
/// checks when the caller needs to choose a stable gRPC status code.
#[derive(Debug, Clone)]
pub enum PeerLifecycleError {
    /// Static peer already exists (gRPC callers map to `ALREADY_EXISTS`).
    AlreadyExists(PeerKey),
    /// Target peer is not managed (gRPC callers map to `NOT_FOUND`).
    NotFound(PeerKey),
    /// Operator supplied invalid peer/config input (gRPC callers map to
    /// `INVALID_ARGUMENT`).
    Invalid(String),
    /// Operation requires daemon/session reconstruction outside this hot path
    /// (gRPC callers map to `FAILED_PRECONDITION`).
    RestartRequired(String),
    /// A precondition outside the request is not met, such as a missing
    /// host capability or an address another neighbor holds; nothing changed
    /// (gRPC callers map to `FAILED_PRECONDITION`).
    Precondition(String),
    /// The session, the RIB or the daemon is busy or restarting; repeating
    /// the request can succeed. A reset can first have closed the neighbor's
    /// pending inbound connection, which its message then says (gRPC callers
    /// map to `UNAVAILABLE`).
    Unavailable(String),
    /// A command may have been delivered but its reply was lost; the caller
    /// must not assume nothing happened. A disable that returns this has
    /// disabled the peer, and its session has not stopped yet (gRPC callers
    /// map to `DEADLINE_EXCEEDED`).
    DeadlineExceeded(String),
    /// An interface-only neighbor (ADR-0142) is already configured on this
    /// interface (gRPC callers map to `ALREADY_EXISTS`).
    InterfaceOnlyExists(String),
    /// No interface-only neighbor is configured on this interface (gRPC
    /// callers map to `NOT_FOUND`).
    InterfaceOnlyNotFound(String),
    /// Session, RIB, restore, or internal snapshot failure (gRPC callers map
    /// to `INTERNAL`).
    Internal(String),
}

impl PeerLifecycleError {
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

impl std::fmt::Display for PeerLifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExists(peer) => write!(f, "peer {peer} already exists"),
            Self::NotFound(peer) => write!(f, "peer {peer} not found"),
            Self::InterfaceOnlyExists(interface) => {
                write!(
                    f,
                    "an interface-only neighbor on {interface} already exists"
                )
            }
            Self::InterfaceOnlyNotFound(interface) => {
                write!(f, "no interface-only neighbor on {interface}")
            }
            Self::Invalid(message)
            | Self::RestartRequired(message)
            | Self::Precondition(message)
            | Self::Unavailable(message)
            | Self::DeadlineExceeded(message)
            | Self::Internal(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PeerLifecycleError {}

/// Settlement result for source-capacity disable and explicit enable.
#[derive(Debug)]
pub enum OwnedDampeningControlOutcome {
    /// No runtime change was accepted; the source remains in its prior state.
    RejectedNoEffect(PeerLifecycleError),
    /// Session and primary-RIB acknowledgements are complete.
    Applied,
    /// An accepted actor operation could not establish a determinate result.
    Ambiguous(PeerLifecycleError),
}

/// A best-effort honor-knob fan-out, a knob change or a re-drive, that left
/// some EBGP peers behind. The knob value is installed in the peer manager's
/// snapshot either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HonorKnobPartial {
    /// EBGP peers the fan-out targeted.
    pub targeted: usize,
    /// Each failed install or withdrawal, with the reason.
    pub failed: Vec<(PeerKey, String)>,
}

impl std::fmt::Display for HonorKnobPartial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} of {} EBGP peers failing (the knob value is installed)",
            self.failed.len(),
            self.targeted
        )?;
        for (index, (peer, reason)) in self.failed.iter().enumerate() {
            f.write_str(if index == 0 { ": " } else { "; " })?;
            write!(f, "{peer}: {reason}")?;
        }
        Ok(())
    }
}

/// Typed failure for runtime catalog mutations.
///
/// These commands are surfaced by gRPC services. Keeping the failure class in
/// the peer-manager reply lets API handlers choose stable status codes without
/// parsing operator-facing error text.
#[derive(Debug, Clone)]
pub enum CatalogMutationError {
    /// Target object or neighbor was not found (maps to gRPC `NOT_FOUND`).
    NotFound(String),
    /// Target object is still referenced and cannot be deleted
    /// (maps to gRPC `FAILED_PRECONDITION`).
    StillReferenced {
        /// Human-readable catalog object kind.
        kind: &'static str,
        /// Object name.
        name: String,
        /// References blocking deletion.
        references: Vec<String>,
    },
    /// Operator supplied invalid catalog data (maps to gRPC
    /// `INVALID_ARGUMENT`).
    Invalid(String),
    /// A valid mutation cannot be applied in the current runtime state
    /// (maps to gRPC `FAILED_PRECONDITION`).
    FailedPrecondition(String),
    /// A session or the RIB was too busy to check the mutation and nothing
    /// changed (maps to gRPC `UNAVAILABLE`).
    Unavailable(String),
    /// Applying the mutation would reconfigure something only a daemon
    /// restart can change, e.g. a TCP-AO delta on a reshaped peer-group
    /// member (maps to gRPC `FAILED_PRECONDITION`).
    RestartRequired(String),
    /// Runtime/session failure while applying otherwise-valid catalog data
    /// (maps to gRPC `INTERNAL`).
    Internal(String),
}

impl CatalogMutationError {
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    #[must_use]
    pub fn failed_precondition(message: impl Into<String>) -> Self {
        Self::FailedPrecondition(message.into())
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

/// Maximum number of referencing owners rendered inline in a
/// [`CatalogMutationError::StillReferenced`] error message before summarizing
/// the remaining count (`", and N more"`). Combined with
/// [`MAX_DISPLAYED_REFERENCE_BYTES`] and [`MAX_DISPLAYED_NAME_BYTES`], this
/// keeps gRPC status headers bounded even for very long TOML policy or
/// peer-group names.
const MAX_DISPLAYED_REFERENCES: usize = 16;

/// Byte budget for the rendered object name in
/// [`CatalogMutationError::StillReferenced`]. Matches `MAX_PEER_GROUP_NAME_BYTES`
/// so valid peer-group names render intact while unbounded TOML policy names
/// stay within status-header limits.
const MAX_DISPLAYED_NAME_BYTES: usize = 1024;

/// Byte budget for the rendered reference list in
/// [`CatalogMutationError::StillReferenced`]. The first reference is always
/// shown (shortened at a UTF-8 character boundary ending in `"..."` if it
/// exceeds this budget); subsequent whole references are included until
/// appending `", <ref>"` would exceed this budget.
const MAX_DISPLAYED_REFERENCE_BYTES: usize = 2048;

/// Write `text` to `f`, shortening at a UTF-8 character boundary with `"..."`
/// when `text.len() > max_bytes`. Returns the number of bytes written.
fn write_bounded_str(
    f: &mut std::fmt::Formatter<'_>,
    text: &str,
    max_bytes: usize,
) -> Result<usize, std::fmt::Error> {
    if text.len() <= max_bytes {
        f.write_str(text)?;
        return Ok(text.len());
    }
    let prefix_limit = max_bytes.saturating_sub(3);
    let cutoff = text.floor_char_boundary(prefix_limit);
    f.write_str(&text[..cutoff])?;
    f.write_str("...")?;
    Ok(cutoff + 3)
}

impl std::fmt::Display for CatalogMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message)
            | Self::Invalid(message)
            | Self::FailedPrecondition(message)
            | Self::RestartRequired(message)
            | Self::Unavailable(message)
            | Self::Internal(message) => f.write_str(message),
            Self::StillReferenced {
                kind,
                name,
                references,
            } => {
                write!(f, "{kind} ")?;
                write_bounded_str(f, name, MAX_DISPLAYED_NAME_BYTES)?;
                f.write_str(" is still referenced by ")?;
                let mut shown = 0usize;
                let mut list_bytes = 0usize;
                for reference in references.iter().take(MAX_DISPLAYED_REFERENCES) {
                    if shown == 0 {
                        list_bytes =
                            write_bounded_str(f, reference, MAX_DISPLAYED_REFERENCE_BYTES)?;
                        shown = 1;
                        continue;
                    }
                    let added_bytes = 2 + reference.len();
                    if list_bytes + added_bytes > MAX_DISPLAYED_REFERENCE_BYTES {
                        break;
                    }
                    f.write_str(", ")?;
                    f.write_str(reference)?;
                    list_bytes += added_bytes;
                    shown += 1;
                }
                let omitted = references.len().saturating_sub(shown);
                if omitted > 0 {
                    write!(f, ", and {omitted} more")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for CatalogMutationError {}

/// Lifecycle failures surface through catalog mutations when a peer-group
/// change commits its member fan-out via the captured-prior reshape
/// primitive (ADR-0081). Preserve the failure class so the gRPC layer keeps
/// stable status codes: a TCP-AO delta stays `FAILED_PRECONDITION`, a
/// missing member stays `NOT_FOUND`.
impl From<PeerLifecycleError> for CatalogMutationError {
    fn from(error: PeerLifecycleError) -> Self {
        match error {
            PeerLifecycleError::RestartRequired(message)
            | PeerLifecycleError::Precondition(message) => Self::RestartRequired(message),
            PeerLifecycleError::NotFound(peer) => Self::NotFound(format!("peer {peer} not found")),
            error @ PeerLifecycleError::InterfaceOnlyNotFound(_) => {
                Self::NotFound(error.to_string())
            }
            PeerLifecycleError::Invalid(message) => Self::Invalid(message),
            PeerLifecycleError::Unavailable(message) => Self::Unavailable(message),
            error @ (PeerLifecycleError::AlreadyExists(_)
            | PeerLifecycleError::InterfaceOnlyExists(_)
            | PeerLifecycleError::DeadlineExceeded(_)
            | PeerLifecycleError::Internal(_)) => Self::Internal(error.to_string()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors stable ConfigDiff summary predicates exposed in the proto"
)]
pub struct RuntimeConfigDiff {
    pub has_actionable_changes: bool,
    pub has_reload_applied_changes: bool,
    pub has_restart_required_changes: bool,
    pub has_informational_changes: bool,
    pub has_any_changes: bool,
    pub human_text: String,
    pub diff_json: String,
}

/// Validate-only diff failure returned by the peer manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeConfigDiffError {
    /// Candidate TOML/config failed validation.
    InvalidCandidate(String),
    /// Internal diff rendering or serialization failed.
    Internal(String),
    /// The daemon could not take the request now; retrying can succeed.
    Unavailable(String),
}

/// Validate-only classification for the config transaction model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeConfigTransactionStatus {
    /// Candidate matches the runtime snapshot.
    Noop,
    /// Candidate contains only sections the v1 transaction model can commit.
    Committable,
    /// Candidate is valid TOML/config but contains unsupported or
    /// restart-required sections.
    Rejected,
}

/// Exact normalized candidate selected by the transaction planner.
///
/// The document can contain transport authentication secrets. Its `Debug`
/// implementation is deliberately redacted so deriving `Debug` on the plan
/// cannot disclose candidate content in logs or assertion failures.
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeConfigTransactionCandidate(String);

impl RuntimeConfigTransactionCandidate {
    #[must_use]
    pub fn new(candidate_toml: String) -> Self {
        Self(candidate_toml)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for RuntimeConfigTransactionCandidate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RuntimeConfigTransactionCandidate(<redacted>)")
    }
}

/// Validate-only transaction plan returned by the peer manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConfigTransactionPlan {
    pub status: RuntimeConfigTransactionStatus,
    pub runtime_snapshot_token: String,
    /// Keyed token the live runtime config would carry once this candidate is
    /// committed if the negotiated snapshot is unchanged. Live policy apply
    /// refreshes the authoritative token after RIB convergence before returning
    /// it, so clients can safely chain a follow-up plan. Not surfaced in the
    /// gRPC plan response.
    pub post_commit_runtime_snapshot_token: String,
    /// Exact canonical document every apply stage must consume if this plan
    /// commits. Not surfaced through the public API.
    pub committed_candidate: Option<RuntimeConfigTransactionCandidate>,
    pub diff: RuntimeConfigDiff,
    pub supported_sections: Vec<String>,
    /// The sections take more than one single-family executor, so the peer
    /// manager applies the candidate as one generation. Not surfaced through
    /// the public API.
    pub generation: bool,
    pub unsupported_sections: Vec<String>,
    pub restart_required_sections: Vec<String>,
    pub human_text: String,
    /// Side-effect-free update-group projection from the same runtime snapshot.
    pub update_group_impact: rustbgpd_rib::UpdateGroupImpactPlan,
}

/// Validate-only transaction planning error returned by the peer manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeConfigTransactionPlanError {
    /// Caller planned against an older runtime config snapshot.
    StaleSnapshot { expected: String, current: String },
    /// Candidate TOML/config failed validation.
    InvalidCandidate(String),
    /// A concurrent config owner prevents observing a committed baseline.
    Unavailable(String),
    /// Internal serialization / diff rendering failed.
    Internal(String),
}

impl RuntimeConfigTransactionPlanError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::StaleSnapshot { expected, current } => {
                format!(
                    "runtime config snapshot changed: expected {expected}, current {current}; plan again"
                )
            }
            Self::InvalidCandidate(message)
            | Self::Unavailable(message)
            | Self::Internal(message) => message.clone(),
        }
    }
}

impl std::fmt::Display for RuntimeConfigTransactionPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for RuntimeConfigTransactionPlanError {}

/// Import-policy validation state that can change route admissibility after an
/// external cache update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportValidationDependency {
    /// RPKI origin-validation state (`match_rpki_validation`).
    Rpki,
    /// ASPA path-validation state (`match_aspa_validation`).
    Aspa,
}

/// Canonical `[[dynamic_neighbors]]` range selector identifying the live
/// dynamic sessions a command targets.
///
/// Carried by [`PeerManagerCommand::ApplyPolicyImpactSnapshot`] (re-apply
/// resolved policy chains) and [`PeerManagerCommand::BounceDynamicRangePeers`]
/// (graceful session reset after a peer-group reshape). The peer manager
/// expands these selectors against its live `ManagedPeer` map. A policy
/// re-apply targets every dynamic session of the range's peer group, since a
/// session can outlive the range that accepted it; a reset targets the
/// group's sessions that the impacted range would accept again now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicRangeTarget {
    /// Canonical network address of the accepted dynamic range.
    pub addr: IpAddr,
    /// Prefix length of the accepted dynamic range.
    pub prefix_len: u8,
    /// Peer group inherited by sessions accepted by this range.
    pub peer_group: String,
}

/// Outcome of [`PeerManagerCommand::BounceDynamicRangePeers`].
///
/// The bounce is deliberately best-effort: it runs only after the owning
/// config transaction has persisted, so a per-peer signaling failure must not
/// fail (or roll back) the already-committed transaction. A peer that could
/// not be signaled keeps its running session config until it reconnects —
/// the same documented semantics SIGHUP and the targeted peer-group RPCs
/// apply to live dynamic sessions — and is reported here instead of being
/// silently swallowed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DynamicPeerBounceOutcome {
    /// Live dynamic sessions that were signaled to gracefully reset.
    pub signaled: usize,
    /// Per-peer signaling failures (`"<peer>: <error>"`). These peers keep
    /// their running config until they reconnect.
    pub failures: Vec<String>,
    /// Members of a changed group left running because no configured range
    /// would accept them into it again, each with what it kept:
    /// `"<peer> (policy)"`.
    pub kept: Vec<String>,
    /// Members that ended before their reset, whose routes the changed import
    /// policy withdraws, but the RIB did not confirm it (`"<peer>: <error>"`).
    pub not_withdrawn: Vec<String>,
    /// The check for [`Self::kept`] got no answer, so there may be some.
    pub unchecked: bool,
}

impl DynamicPeerBounceOutcome {
    /// The first ten [`Self::kept`] members, and how many more there are.
    #[must_use]
    pub fn kept_names(&self) -> String {
        first_ten(&self.kept, ", ")
    }

    /// The first ten [`Self::failures`], and how many more there are.
    #[must_use]
    pub fn failure_list(&self) -> String {
        first_ten(&self.failures, "; ")
    }

    /// The first ten [`Self::not_withdrawn`], and how many more there are.
    #[must_use]
    pub fn not_withdrawn_list(&self) -> String {
        first_ten(&self.not_withdrawn, "; ")
    }
}

fn first_ten(items: &[String], separator: &str) -> String {
    match items.get(..10) {
        Some(named) if items.len() > 10 => {
            format!("{} and {} more", named.join(separator), items.len() - 10)
        }
        _ => items.join(separator),
    }
}

/// Resolved import/export policy chains for one live peer session.
///
/// Carried by [`PeerManagerCommand::ApplyPolicyImpactSnapshot`]. The same
/// shape is reused for the captured PRIOR chains a forward apply returns,
/// which a rollback hands back through
/// [`PeerManagerCommand::RestoreResolvedPolicySnapshot`].
#[derive(Clone, Debug)]
pub struct ResolvedPeerPolicy {
    /// Peer address (with `interface` for IPv6 link-local) identifying the live session.
    pub address: IpAddr,
    /// Interface name for IPv6 link-local peers; `None` for numbered peers.
    pub interface: Option<String>,
    /// VRF of the peer, `None` for the global table.
    pub vrf: Option<Arc<str>>,
    /// Resolved import chain to apply (`None` clears the peer's import policy).
    pub import_policy: Option<PolicyChain>,
    /// Resolved export chain to apply (`None` clears the peer's export policy).
    pub export_policy: Option<PolicyChain>,
}

impl ResolvedPeerPolicy {
    /// Identity of the peer.
    #[must_use]
    pub fn key(&self) -> PeerKey {
        PeerKey::new(self.address, self.interface.clone(), self.vrf.clone())
    }
}

/// A completed [`PeerManagerCommand::RestoreResolvedPolicySnapshot`].
#[derive(Clone, Debug)]
pub struct RestoredPolicySnapshot {
    /// The chains the restore replaced, one entry per live peer, in the
    /// shape a forward apply returns: restoring them puts back what the
    /// restore removed.
    pub priors: Vec<ResolvedPeerPolicy>,
    /// Sessions the restore reset because their peers did not negotiate
    /// Route Refresh, in the order they were reset.
    pub reset_sessions: Vec<PeerKey>,
}

/// The gRPC-classified reason a policy snapshot was rejected before any
/// session effect, preserved across the peer-manager reply so a config
/// transaction can return the same status instead of collapsing it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicySnapshotRejectionClass {
    /// The target was not found (`NOT_FOUND`).
    NotFound,
    /// The request failed validation (`INVALID_ARGUMENT`).
    InvalidArgument,
    /// A runtime precondition refused the change (`FAILED_PRECONDITION`).
    FailedPrecondition,
    /// A session or the RIB was busy; a retry can succeed (`UNAVAILABLE`).
    Unavailable,
    /// An unexpected internal failure (`INTERNAL`).
    Internal,
}

impl PolicySnapshotRejectionClass {
    /// Classify a catalog mutation rejection.
    #[must_use]
    pub fn from_catalog_error(error: &CatalogMutationError) -> Self {
        match error {
            CatalogMutationError::NotFound(_) => Self::NotFound,
            CatalogMutationError::Invalid(_) => Self::InvalidArgument,
            CatalogMutationError::StillReferenced { .. }
            | CatalogMutationError::FailedPrecondition(_)
            | CatalogMutationError::RestartRequired(_) => Self::FailedPrecondition,
            CatalogMutationError::Unavailable(_) => Self::Unavailable,
            CatalogMutationError::Internal(_) => Self::Internal,
        }
    }

    /// Rebuild the closed catalog error for the given failure code.
    #[must_use]
    pub fn closed_catalog_error(
        self,
        code: crate::runtime_config_settlement::RuntimeConfigPolicyFailureCode,
    ) -> CatalogMutationError {
        match self {
            Self::NotFound => CatalogMutationError::not_found(code.as_str()),
            Self::InvalidArgument => CatalogMutationError::invalid(code.as_str()),
            Self::FailedPrecondition => CatalogMutationError::failed_precondition(code.as_str()),
            Self::Unavailable => CatalogMutationError::Unavailable(code.as_str().to_owned()),
            Self::Internal => CatalogMutationError::internal(code.as_str()),
        }
    }
}

/// A failed [`PeerManagerCommand::ApplyPolicyImpactSnapshot`] or
/// [`PeerManagerCommand::RestoreResolvedPolicySnapshot`], classified by what it
/// left on the live sessions, so the caller can settle without parsing text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicySnapshotApplyError {
    /// Rejected before any session effect.
    NoEffect {
        /// Human-readable failure text.
        message: String,
        /// The refusal class to preserve as the RPC status.
        rejection: PolicySnapshotRejectionClass,
    },
    /// Peers already changed were all restored; their peers saw the change
    /// and its reversal.
    FullyCompensated(String),
    /// A restore of a peer already changed failed: a live session may still
    /// run the requested chains.
    CompensationAmbiguous(String),
}

impl std::fmt::Display for PolicySnapshotApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEffect { message, .. }
            | Self::FullyCompensated(message)
            | Self::CompensationAmbiguous(message) => f.write_str(message),
        }
    }
}

/// A failed [`PeerManagerCommand::AddPeer`],
/// [`PeerManagerCommand::ReconfigurePeer`] or
/// [`PeerManagerCommand::ApplyPeerReshapeSnapshot`], classified by what it
/// left on the live sessions, so a config transaction can settle without
/// parsing text.
#[derive(Debug)]
pub enum PeerReconfigureError {
    /// Rejected before any session was replaced.
    NoEffect(PeerLifecycleError),
    /// Sessions were replaced and every one was restored; their peers saw
    /// the reset. A failed add ended the dynamic peer at its address, which
    /// can connect again.
    FullyCompensated(PeerLifecycleError),
    /// A restore failed: a live session's final state is unknown.
    CompensationAmbiguous(PeerLifecycleError),
}

impl std::fmt::Display for PeerReconfigureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEffect(error)
            | Self::FullyCompensated(error)
            | Self::CompensationAmbiguous(error) => error.fmt(f),
        }
    }
}

/// Reply payload of [`PeerManagerCommand::RuntimeConfigSnapshot`]: the
/// normalized runtime TOML plus the live compiled `.rpol` registry
/// (which the TOML deliberately excludes — see the command docs).
#[derive(Clone)]
pub struct RuntimeConfigSnapshotReply {
    /// Normalized TOML for the current runtime snapshot.
    pub toml: String,
    /// Live `[policy] rpol_files` list (absolute paths).
    pub rpol_files: Vec<String>,
    /// Live compiled `.rpol` policy registry.
    pub rpol: rustbgpd_policy::rpol::RpolPolicySet,
}

// Manual Debug: the runtime TOML carries live secret material
// (`md5_password`, `tcp_ao` keys) and must never be rendered.
impl std::fmt::Debug for RuntimeConfigSnapshotReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeConfigSnapshotReply")
            .field("toml", &"<redacted>")
            .field("rpol_files", &self.rpol_files)
            .field("rpol", &self.rpol)
            .finish()
    }
}

/// Current static-session negotiation identity captured for one coordinated
/// warm checkpoint. This is daemon-internal plumbing, not a public API view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmCheckpointSession {
    /// Unambiguous configured peer identity (V1 admits numbered peers only).
    pub peer: PeerKey,
    /// The peer's RIB identity.
    pub rib_peer: rustbgpd_rib::PeerId,
    /// Peer-manager generation of the exact active transport session.
    pub session_id: u64,
    /// Remote ASN negotiated in the current OPEN exchange.
    pub peer_asn: u32,
    /// Remote BGP identifier negotiated in the current OPEN exchange.
    pub peer_router_id: std::net::Ipv4Addr,
    /// Address families negotiated on this exact session.
    pub negotiated_families: Vec<(Afi, Safi)>,
    /// GR families advertised by this exact session's peer OPEN.
    pub peer_gr_families: Vec<(Afi, Safi)>,
    /// Families for which Add-Path receive/both was negotiated.
    pub add_path_receive_families: Vec<(Afi, Safi)>,
    /// Canonical, redacted identity of the effective import policy captured
    /// from the same peer-manager actor state as the session generation.
    pub canonical_import_policy: Vec<u8>,
}

/// One peer-manager-actor-consistent checkpoint capture. The effective
/// redacted config and resolved policies are sampled in the same blocked actor
/// command, so a reload cannot pair routes with a different config identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmCheckpointCapture {
    /// Authoritative local ASN from the live runtime config snapshot.
    pub local_asn: u32,
    /// Authoritative local router ID from the live runtime config snapshot.
    pub local_router_id: std::net::Ipv4Addr,
    /// Deterministic effective config with defaults resolved, selected
    /// default-empty policy lists omitted, and secrets redacted, captured from
    /// the live peer-manager config actor.
    pub effective_config_toml: String,
    /// Longest time a current configured GR neighbor may keep our routes
    /// after shutdown: `gr_restart_time` plus `llgr_stale_time`. `None` means
    /// no marker/cache is useful.
    pub restart_time_secs: Option<u64>,
    /// Current session generations plus their exact resolved import policies.
    pub sessions: Vec<WarmCheckpointSession>,
}

/// Actor-issued identity of one final configured-owner publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfiguredOwnerPublicationReceipt(pub u64);

/// One coordinator-owned configured-owner publication scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfiguredOwnerPublicationOperation {
    /// Reserve a scope before any tentative sessions are constructed.
    Begin,
    /// Publish only after outer runtime and durable authority settles.
    Publish(ConfiguredOwnerPublicationReceipt),
    /// Discard reservations after a proved clean/compensated outcome.
    Discard(ConfiguredOwnerPublicationReceipt),
}

/// Publication failures retain the distinction between rejection and reply loss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfiguredOwnerPublicationError {
    /// Another publication owns the pending scope, or the receipt is stale.
    StaleAuthority,
    /// A never-reused identity counter is exhausted.
    IdentityExhausted,
    /// The RIB did not accept the final publication command.
    RibNotAccepted(String),
    /// The RIB accepted publication but its acknowledgement was lost.
    RibAcknowledgementLost,
    /// The RIB determinately rejected publication.
    RibRejected(String),
}

impl std::fmt::Display for ConfiguredOwnerPublicationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleAuthority => f.write_str("configured-owner publication authority changed"),
            Self::IdentityExhausted => f.write_str("configured-owner identity exhausted"),
            Self::RibNotAccepted(error) | Self::RibRejected(error) => f.write_str(error),
            Self::RibAcknowledgementLost => {
                f.write_str("RIB configured-owner publication acknowledgement lost")
            }
        }
    }
}

impl std::error::Error for ConfiguredOwnerPublicationError {}

/// Policy inputs carried only by one sequential honor operation.
pub struct HonorPolicyRow {
    pub remote_asn: u32,
    pub asn_mode: RemoteAsnMode,
    pub peer_group: Option<String>,
    pub import_names: Vec<String>,
    pub export_names: Vec<String>,
    pub import: Vec<PolicyStatementDefinition>,
    pub export: Vec<PolicyStatementDefinition>,
}

/// Address, interface and VRF of a neighbor stanza. An absent address denotes
/// an interface-only one.
pub type HonorPolicyKey = (Option<IpAddr>, Option<String>, Option<Arc<str>>);

pub type HonorPolicyRows = std::collections::BTreeMap<HonorPolicyKey, HonorPolicyRow>;

pub enum SequentialHonor {
    GracefulShutdown(bool),
    Blackhole(bool),
}

pub enum PeerManagerCommand {
    /// Apply an honor setting using the neighbor effects already acknowledged by this reload.
    SequentialHonor {
        setting: SequentialHonor,
        rows: Box<HonorPolicyRows>,
        reply: oneshot::Sender<Result<(), HonorKnobPartial>>,
    },
    /// Begin, publish or discard one final configured-owner authority scope.
    ConfiguredOwnerPublication {
        operation: ConfiguredOwnerPublicationOperation,
        reply: oneshot::Sender<
            Result<ConfiguredOwnerPublicationReceipt, ConfiguredOwnerPublicationError>,
        >,
    },
    /// Confirm that the peer-manager actor can service its ordinary command
    /// lane without collecting per-peer session state.
    Ping {
        /// Reply channel acknowledging actor responsiveness.
        reply: oneshot::Sender<()>,
    },
    /// Count configured peers whose session is Established, from the state
    /// each session publishes, without querying any session.
    ActivePeers {
        /// Reply channel returning the Established-peer count.
        reply: oneshot::Sender<usize>,
    },
    /// Add a new peer with the given configuration.
    AddPeer {
        /// Neighbor configuration.
        config: PeerManagerNeighborConfig,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerReconfigureError>>,
    },
    /// Add the configured peers at startup as one operation, in order,
    /// without updating the live config snapshot. Stops at the first
    /// failure and reports its index; the peers before it stay added.
    AddConfiguredPeers {
        /// Neighbor configurations, in registration order.
        configs: Vec<PeerManagerNeighborConfig>,
        /// Reply channel: success, or the failing index and its error.
        reply: oneshot::Sender<Result<(), (usize, PeerLifecycleError)>>,
    },
    /// Remove an existing peer by address.
    DeletePeer {
        /// Peer identity to remove.
        peer: PeerKey,
        /// Reply channel returning the removed config on success.
        reply: oneshot::Sender<Result<PeerManagerNeighborConfig, PeerLifecycleError>>,
    },
    OwnedNeighborMutation {
        mutation: OwnedNeighborMutation,
        reply: oneshot::Sender<OwnedNeighborMutationOutcome>,
    },
    /// Settlement-owned peer-group or policy-catalog mutation.
    OwnedCatalogMutation {
        mutation: OwnedCatalogMutation,
        reply: oneshot::Sender<OwnedCatalogMutationOutcome>,
    },
    /// Apply a peer-group definition whose listener-enforced fields a SIGHUP
    /// reload already converged on the live listener. The RPC guard that
    /// refuses `md5_password` / `ttl_security` changes does not apply here;
    /// the reload owns the listener replacement that precedes this step.
    SequentialSetPeerGroup {
        name: String,
        definition: Box<PeerGroupDefinition>,
        reply: oneshot::Sender<OwnedCatalogMutationOutcome>,
    },
    /// Reconfigure an existing static peer by replacing its live session with
    /// a newly resolved configuration.
    ReconfigurePeer {
        /// Replacement neighbor configuration.
        config: PeerManagerNeighborConfig,
        /// The replacement undoes an edit in place. It keeps the admin state
        /// and scope, and accepts a missing link-local interface.
        undo: bool,
        /// Reply channel returning the previous config on success.
        reply: oneshot::Sender<Result<PeerManagerNeighborConfig, PeerReconfigureError>>,
    },
    /// List all configured peers and their state.
    ListPeers {
        /// Reply channel returning all peer snapshots.
        reply: oneshot::Sender<Vec<PeerInfo>>,
    },
    /// Capture all checkpoint-eligible static sessions under the peer-manager
    /// actor. Any candidate query timeout rejects the entire reply.
    QueryWarmCheckpointCapture {
        /// Reply channel returning one actor-consistent config/session capture.
        reply: oneshot::Sender<Result<WarmCheckpointCapture, String>>,
    },
    /// Subscribe to live session lifecycle events.
    SubscribeSessionEvents {
        /// Reply channel returning a fresh broadcast receiver.
        reply: oneshot::Sender<broadcast::Receiver<Arc<SessionEvent>>>,
    },
    /// Subscribe to live policy mutation events.
    SubscribePolicyEvents {
        /// Reply channel returning a fresh broadcast receiver.
        reply: oneshot::Sender<broadcast::Receiver<Arc<PolicyEvent>>>,
    },
    /// Query recent policy mutation events from the bounded in-memory history.
    QueryPolicyEventHistory {
        /// Optional peer filter. Matches only peer-scoped policy events; a
        /// scoped neighbor matches only on its recorded label.
        peer: Option<PeerKey>,
        /// Maximum events to return. 0 uses [`POLICY_EVENT_HISTORY_CAPACITY`].
        limit: usize,
        /// Reply channel returning matching events.
        reply: oneshot::Sender<Vec<PolicyEvent>>,
    },
    /// Query recent session lifecycle events from the bounded in-memory history.
    QuerySessionEventHistory {
        /// Optional peer filter; a scoped neighbor matches only on its
        /// recorded label.
        peer: Option<PeerKey>,
        /// Optional event-type filter.
        event_types: BTreeSet<SessionLifecycleEventType>,
        /// Maximum events to return. 0 uses [`SESSION_EVENT_HISTORY_CAPACITY`].
        limit: usize,
        /// Reply channel returning matching events and eviction state.
        reply: oneshot::Sender<SessionEventHistory>,
    },
    /// Diff candidate TOML against the live runtime config snapshot.
    DiffRuntimeConfig {
        /// Candidate TOML content supplied by the caller.
        candidate_toml: String,
        /// The caller holds `operator_only` authority, so the candidate's
        /// `.rpol`, policy-root and dataset paths may name any file the
        /// daemon can read. Otherwise they must resolve under the accepted
        /// config's policy directories. Either way the reads are bounded,
        /// refuse non-regular files, and errors quote no file text.
        operator_sources: bool,
        /// Reply channel returning redacted diff output only.
        reply: oneshot::Sender<Result<RuntimeConfigDiff, RuntimeConfigDiffError>>,
    },
    /// Validate and classify a candidate config transaction without mutating
    /// daemon state.
    PlanConfigTransaction {
        /// Candidate TOML content supplied by the caller.
        candidate_toml: String,
        /// Optional optimistic-concurrency token the caller expects to plan
        /// against.
        expected_runtime_snapshot_token: Option<String>,
        /// Whether the planner may capture the candidate's declared external
        /// policy sources and, on a byte-identical match with the accepted
        /// snapshot, classify them as verified-unchanged. The
        /// config-transaction plan/apply paths set this; the gNMI Set bridge
        /// leaves it false so gNMI full-snapshot candidates keep the
        /// external-input presence fence.
        verify_external_inputs: bool,
        /// The caller holds `operator_only` authority, so the candidate's
        /// `.rpol`, policy-root and dataset paths may name any file the
        /// daemon can read. Otherwise they must resolve under the accepted
        /// config's policy directories. Either way the reads are bounded,
        /// refuse non-regular files, and errors quote no file text.
        operator_sources: bool,
        /// Reply channel returning the transaction plan.
        reply: oneshot::Sender<
            Result<RuntimeConfigTransactionPlan, RuntimeConfigTransactionPlanError>,
        >,
    },
    /// Mark the currently staged runtime config snapshot as durably committed.
    ///
    /// The transaction controller sends this after the config writer has
    /// acked persistence. Until then the peer manager treats the snapshot as
    /// provisional and refuses dynamic inbound accepts that would be born from
    /// candidate-only ranges.
    CommitConfigSnapshotStage {
        /// Sent after publication and settlement. An error means the persisted
        /// policy's retained-route withdrawals could not all be confirmed.
        reply: oneshot::Sender<
            Result<(), crate::runtime_config_settlement::RuntimeConfigPolicyFailureCode>,
        >,
    },
    /// Return the current normalized runtime config snapshot as TOML.
    ///
    /// Internal SIGHUP code uses this after taking the shared runtime-config
    /// coordinator so reload diffing starts from the latest transaction-updated
    /// peer-manager snapshot, not from main.rs' process-local startup/reload
    /// copy.
    ///
    /// The reply also carries the LIVE compiled `.rpol` registry
    /// (ADR-0096): the registry is derived state excluded from the
    /// TOML, and re-loading the TOML would recompile the `.rpol` files
    /// from disk — masking exactly the disk edits a SIGHUP diff must
    /// detect. Callers overlay it onto the re-loaded snapshot config.
    RuntimeConfigSnapshot {
        /// Reply returns normalized TOML plus the live rpol registry.
        reply: oneshot::Sender<Result<RuntimeConfigSnapshotReply, String>>,
    },
    /// Return the effective running config as normalized TOML with defaults
    /// materialized and secret material redacted, for
    /// `ConfigService.GetEffectiveConfig`. Unlike
    /// [`PeerManagerCommand::RuntimeConfigSnapshot`], the reply is safe to
    /// hand to `sensitive_read` API callers: secrets never leave the daemon.
    EffectiveRuntimeConfig {
        /// Reply returns the redacted effective config TOML.
        reply: oneshot::Sender<Result<String, String>>,
    },
    /// Put back the prior chains a forward policy apply returned, after a
    /// later step of the same config transaction failed (a publication
    /// failure).
    ///
    /// Unlike a forward apply, a restore is not qualified and its import
    /// installs are never refused: a peer that came up without Route Refresh
    /// while holding the candidate chain still gets its prior chain back.
    /// Such a peer cannot be asked to resend its routes under that chain, so
    /// its session is reset once the chain is installed, and the peer resends
    /// them on reconnect. A restore that fails partway, including a reset the
    /// session does not admit, is never unwound back to the candidate; it
    /// leaves the restored chains in place and replies
    /// [`PolicySnapshotApplyError::CompensationAmbiguous`]. Never mutates
    /// `current_config`.
    ///
    /// A commit-confirmed abort, gNMI cancel or timeout auto-revert restores
    /// the prior config's chains the same way: `priors` then holds the prior
    /// config's resolved static targets (an interface-only neighbor by its
    /// interface with an unspecified address, as in
    /// [`PeerManagerCommand::ApplyPolicyImpactSnapshot`]) and
    /// `dynamic_ranges` the ranges whose accepted peers are expanded against
    /// the staged prior config.
    RestoreResolvedPolicySnapshot {
        /// The chains to put back, one entry per live peer.
        priors: Vec<ResolvedPeerPolicy>,
        /// Dynamic-range selectors to expand against live dynamic peers;
        /// empty for a publication rollback, whose priors are concrete.
        dynamic_ranges: Vec<DynamicRangeTarget>,
        /// Reply carries whether the restore completed, the chains it
        /// replaced, and the sessions it reset.
        reply: oneshot::Sender<Result<RestoredPolicySnapshot, PolicySnapshotApplyError>>,
    },
    /// Apply resolved import/export policy chains for a live-impact
    /// transaction that may include static neighbors and dynamic ranges.
    ///
    /// `static_targets` are already resolved by the transaction controller.
    /// `dynamic_ranges` are expanded inside the peer-manager actor against live
    /// dynamic peers of the target's peer group; those already running their
    /// chains are skipped.
    /// Each expanded target's prior chains are captured before the new ones
    /// are hot-applied through the same per-peer path SIGHUP uses. On the
    /// first per-peer apply failure the command attempts to restore the peers
    /// it already changed (reverse order). A successful restore replies
    /// [`PolicySnapshotApplyError::FullyCompensated`]; a compound rollback
    /// failure is included in the returned `Err` and may leave per-peer retry
    /// intent armed. On success it returns the
    /// captured priors, which a later rollback hands to
    /// [`PeerManagerCommand::RestoreResolvedPolicySnapshot`]. Targets not
    /// currently live (e.g. a dynamic peer that disconnected) are skipped and
    /// absent from the returned priors. Never mutates `current_config`;
    /// snapshot staging owns that, keeping a single token-advance point.
    ApplyPolicyImpactSnapshot {
        /// Concrete static-neighbor targets.
        static_targets: Vec<ResolvedPeerPolicy>,
        /// Dynamic-range selectors to expand against live dynamic peers.
        dynamic_ranges: Vec<DynamicRangeTarget>,
        /// Reply returns the captured prior chains (the rollback token).
        reply: oneshot::Sender<Result<Vec<ResolvedPeerPolicy>, PolicySnapshotApplyError>>,
    },
    /// Gracefully reset the live dynamic sessions that the given
    /// `[[dynamic_neighbors]]` ranges would accept again now, so they
    /// re-accept under the committed runtime config. A member of `groups`
    /// that no configured range would accept into its group again stays up
    /// and is named in the outcome if it does not run the committed config.
    ///
    /// The dynamic counterpart of [`PeerManagerCommand::ApplyPeerReshapeSnapshot`]:
    /// an accepted dynamic peer cannot be delete/re-added (it exists only
    /// because the remote dialed in), so a peer-group session reshape reaches
    /// it by sending a graceful stop (Cease NOTIFICATION with an RFC 9003
    /// shutdown communication). The normal `BackToIdle` auto-removal then
    /// reaps the `ManagedPeer` and frees its `dynamic_neighbor_limit` slot,
    /// and the remote's reconnect is re-accepted through `handle_inbound`,
    /// which resolves the session config from the already-staged candidate
    /// snapshot. Issued only after the owning transaction has persisted;
    /// per-peer failures are reported in the outcome, never as a command
    /// error. Admin-disabled dynamic peers are skipped (they have no running
    /// session to reset and `BackToIdle` deliberately does not reap them).
    BounceDynamicRangePeers {
        /// Dynamic-range selectors to expand against live dynamic peers.
        ranges: Vec<DynamicRangeTarget>,
        /// Subset that must purge GR-retained routes rather than gracefully stop.
        purge_ranges: Vec<DynamicRangeTarget>,
        /// Every peer group whose dynamic members' settings or policies the
        /// commit changed, whether or not a range uses it.
        groups: Vec<String>,
        /// Reply returns the per-peer signaling outcome.
        reply: oneshot::Sender<DynamicPeerBounceOutcome>,
    },
    /// Reconfigure a set of live static peers and return each peer's
    /// PRIOR neighbor config for rollback.
    ///
    /// Used by the config-transaction peer-group/session reshape executor. Each
    /// target is a fully resolved replacement config. The command reuses the
    /// same delete/re-add semantics as [`PeerManagerCommand::ReconfigurePeer`],
    /// including disabled-state and graceful-shutdown preservation. On the first
    /// per-peer failure, peers already changed by this command are restored in
    /// reverse order and the command returns `Err`, classified by whether the
    /// restore completed. On success, replaying the
    /// returned prior configs through this same command rolls back a later
    /// persistence failure. Never mutates `current_config`; snapshot staging
    /// owns the config-token advance.
    ApplyPeerReshapeSnapshot {
        /// Fully resolved replacement configs, one entry per concrete live peer.
        targets: Vec<PeerManagerNeighborConfig>,
        /// Reply returns captured prior configs (the rollback token), in the
        /// same order as `targets` — replaying them as a fresh
        /// `ApplyPeerReshapeSnapshot` restores the pre-apply state.
        reply: oneshot::Sender<Result<Vec<PeerManagerNeighborConfig>, PeerReconfigureError>>,
    },
    /// Atomically validate a candidate `[[fib_tables]]` set against the live
    /// runtime config (peer-group references, reserved/duplicate table ids,
    /// families, ECMP caps) and, on success, stage it into
    /// `current_config.fib_tables`. Used by the gRPC FIB-table CRUD control
    /// path before it reaches the FIB reconciler. Validating and staging in one
    /// command (the peer manager processes commands serially) closes the TOCTOU
    /// against a concurrent peer-group deletion that would otherwise check a
    /// snapshot that doesn't yet reflect the in-flight table's references.
    StageFibTables {
        /// The full candidate table set (already merged with the upsert/delete).
        tables: Vec<FibTableSnapshot>,
        /// Reply: `Ok(())` if it validated and was staged, else `Err(msg)`
        /// (nothing staged).
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Refresh the peer manager's runtime config snapshot with the accepted
    /// `[[fib_tables]]` set after a successful gRPC CRUD mutation, so the
    /// snapshot the live `DiffRuntimeConfig` compares against doesn't report
    /// the just-applied set as a pending change. The control path awaits the
    /// ack (while holding the FIB coordinator lock) so the snapshot is applied
    /// before the mutation returns and before a concurrent SIGHUP reload can
    /// run — keeping the two snapshot writers serialized.
    SetFibTablesSnapshot {
        /// The full accepted table set the FIB reconciler acknowledged.
        tables: Vec<FibTableSnapshot>,
        /// Acknowledgement, sent after `current_config.fib_tables` is assigned.
        reply: oneshot::Sender<()>,
    },
    /// Query a single peer's state by address.
    GetPeerState {
        /// Peer identity to query.
        peer: PeerKey,
        /// Reply channel returning the peer snapshot (None if not found).
        reply: oneshot::Sender<Option<PeerInfo>>,
    },
    /// Check whether any managed peer uses an address, without querying its
    /// session task. This includes accepted dynamic peers, and every neighbor
    /// on a link-local address that several interfaces share.
    HasPeerAddress {
        /// Peer address to resolve.
        address: IpAddr,
        /// Reply channel.
        reply: oneshot::Sender<bool>,
    },
    /// Explicit enable retained by the existing runtime-config settlement owner.
    EnablePeerOwned {
        /// Managed peer to recover, including any capacity-blocked source.
        peer: PeerKey,
        /// Complete actor result, including primary-RIB credit settlement.
        reply: oneshot::Sender<OwnedDampeningControlOutcome>,
    },
    /// Join every producer of one exhausted source and retain a disabled target.
    DisableDampeningCapacity {
        /// Original accepted-source identity; delayed notices cannot retarget.
        notice: rustbgpd_rib::dampening::DampeningCapacityNotice,
        /// Complete disable result for the retained settlement owner.
        reply: oneshot::Sender<OwnedDampeningControlOutcome>,
    },
    /// Start (enable) a previously disabled peer.
    EnablePeer {
        /// Peer identity to enable.
        peer: PeerKey,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerLifecycleError>>,
    },
    /// Disable (stop) a peer, optionally with a shutdown reason.
    DisablePeer {
        /// Peer identity to disable.
        peer: PeerKey,
        /// RFC 9003 shutdown communication reason (pre-encoded).
        reason: Option<Bytes>,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerLifecycleError>>,
    },
    /// Reset one enabled peer's session without changing its enable/disable
    /// state. Static active-open sessions retry normally; accepted dynamic
    /// peers must redial inbound.
    ResetPeer {
        /// Peer identity.
        peer: PeerKey,
        /// RFC 9003 shutdown communication reason (pre-encoded).
        reason: Option<Bytes>,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerLifecycleError>>,
    },
    /// Retry a resource-exhaustion reset only for its captured actor and
    /// connection. Command admission is retained by the existing peer owner.
    ResetEvpnRecoverySession {
        /// Exact EVPN recovery owner and bounded exhaustion evidence.
        request: rustbgpd_rib::EvpnRecoveryReset,
        /// Receipt for actual guarded execution, including refusal.
        reply: oneshot::Sender<rustbgpd_rib::EvpnRecoveryResetOutcome>,
    },
    /// Trigger a soft inbound reset (route refresh) for the given families.
    SoftResetIn {
        /// Peer identity.
        peer: PeerKey,
        /// Families to refresh (empty = all configured).
        families: Vec<(Afi, Safi)>,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerLifecycleError>>,
    },
    /// Re-emit the current exportable Adj-RIB-Out inventory for one peer.
    RefreshOutbound {
        /// Peer identity.
        peer: PeerKey,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), OutboundRefreshError>>,
    },
    /// Schedule one session's negotiated IPv4/IPv6 unicast replay with terminal `EoRs`.
    ReplayOutbound {
        /// Peer identity, including the interface for scoped peers.
        peer: PeerKey,
        /// Scheduling acknowledgement; does not wait for replay completion.
        reply: oneshot::Sender<Result<(), OutboundRefreshError>>,
    },
    /// Re-evaluate established peers whose resolved import policy depends on
    /// an external validation cache: locally (RFC 9324, `[rpki]
    /// local_revalidation`) or by inbound Route Refresh.
    SoftResetImportValidationDependents {
        /// What changed in the validation cache.
        delta: rustbgpd_transport::ValidationDelta,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// RFC 8326 graceful-shutdown initiator: toggle attaching the
    /// `GRACEFUL_SHUTDOWN` community on outbound updates for one peer
    /// (`Some(addr)`) or every currently-managed peer (`None`).
    SetGracefulShutdown {
        /// Peer identity; `None` applies to all peers.
        peer: Option<PeerKey>,
        /// `true` attaches the community; `false` clears it.
        enabled: bool,
        /// Reply channel; the error type distinguishes
        /// "peer not found" (operator typo, maps to gRPC `NOT_FOUND`)
        /// from "internal failure" (session/RIB dispatch issue, maps
        /// to gRPC `INTERNAL`) so the handler doesn't conflate them.
        reply: oneshot::Sender<Result<(), SetGshutError>>,
    },
    /// Accept an inbound TCP connection for a known peer.
    AcceptInbound {
        /// Already-accepted TCP stream.
        stream: TcpStream,
        /// Remote peer socket address, including IPv6 scope for link-local.
        peer_addr: std::net::SocketAddr,
        /// Initial TCP-AO inspection tied to this accepted stream. The session
        /// refreshes it when state is queried.
        tcp_ao_info: Option<rustbgpd_transport::TcpAoInfoSnapshot>,
        /// Listener generation that reconciled this protected child. `None`
        /// for plaintext/MD5 accepts.
        tcp_ao_generation: Option<rustbgpd_transport::TcpAoRotationGeneration>,
        /// VRF of the listener that accepted the connection, `None` for the
        /// global table.
        vrf: Option<Arc<str>>,
    },
    /// Apply the established-session portion of one globally preflighted
    /// ordered TCP-AO rotation generation.
    ApplyTcpAoRotation {
        generation: rustbgpd_transport::TcpAoRotationGeneration,
        /// Internal mutation shape; this is actor plumbing, not an RPC field.
        operation: rustbgpd_transport::TcpAoRotationOperation,
        /// Complete desired listener owner inventory. The peer manager derives
        /// exact active-open and covering accepted-socket projections from it.
        listener_keys: Vec<rustbgpd_transport::TcpAoListenerKey>,
        /// Exact applied listener inventory before a deletion generation;
        /// empty for add-only and selection operations.
        current_listener_keys: Vec<rustbgpd_transport::TcpAoListenerKey>,
        /// Desired exact keyrings for static active-open peers, including
        /// families that do not share the process listener socket.
        static_keyrings: Vec<(PeerKey, TcpAoKeyring)>,
        /// Exact applied static keyrings before deletion; empty for other
        /// operations.
        current_static_keyrings: Vec<(PeerKey, TcpAoKeyring)>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Validate every affected managed protected-session target before the
    /// listener socket is mutated.
    PreflightTcpAoRotation {
        generation: rustbgpd_transport::TcpAoRotationGeneration,
        /// Internal mutation shape; this is actor plumbing, not an RPC field.
        operation: rustbgpd_transport::TcpAoRotationOperation,
        listener_keys: Vec<rustbgpd_transport::TcpAoListenerKey>,
        current_listener_keys: Vec<rustbgpd_transport::TcpAoListenerKey>,
        static_keyrings: Vec<(PeerKey, TcpAoKeyring)>,
        current_static_keyrings: Vec<(PeerKey, TcpAoKeyring)>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Publish a failed global rotation phase when listener application fails
    /// after session preflight has already advertised the desired generation.
    MarkTcpAoRotationFailed {
        generation: rustbgpd_transport::TcpAoRotationGeneration,
        /// Internal mutation shape; this is actor plumbing, not an RPC field.
        operation: rustbgpd_transport::TcpAoRotationOperation,
        error: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Reconcile peers after config reload (add/remove/change).
    ReconcilePeers {
        /// Neighbors to add.
        added: Vec<PeerManagerNeighborConfig>,
        /// Neighbor addresses to remove.
        removed: Vec<PeerKey>,
        /// Neighbors whose config changed (remove + re-add).
        changed: Vec<PeerManagerNeighborConfig>,
        /// Reply channel with reconciliation results.
        reply: oneshot::Sender<PeerReconcileOutcome>,
    },
    /// LAN-341: apply a config change whose every edited field is
    /// reload-matrix `live` (hot-applied) to an existing static peer in
    /// place — no session-task delete/re-add, no TCP/FSM impact. The
    /// SIGHUP reload path routes a changed neighbor here instead of
    /// `ReconcilePeers.changed` when the changed-field set is entirely
    /// hot-applicable (`description`, `max_prefixes`,
    /// `gr_peer_restart_time_max`, `gr_stale_routes_time`, `local_ipv6_nexthop`,
    /// `remove_private_as`, `log_level`, import/export policies and
    /// chains).
    HotUpdatePeer {
        /// Full replacement neighbor configuration (only hot-applicable
        /// fields may differ from the live peer's).
        config: PeerManagerNeighborConfig,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<OwnedHotUpdatePeerOutcome>,
    },
    /// ADR-0073: refresh the peer manager's `[policy.explain]` snapshot
    /// (`enabled` / `cache_size`) ahead of any reload step that
    /// constructs sessions. `build_transport_config` reads these from
    /// the peer manager's `current_config`, which is otherwise replaced
    /// only *after* reconcile — so a peer re-added mid-reload would read
    /// stale explain settings. reload sends this first on the FIFO
    /// command channel (awaited) when explain changed, so both the
    /// neighbor-reconcile and peer-group re-add paths see the new
    /// values. Carries primitives (not the config type) to respect the
    /// api → binary crate-dependency direction.
    SyncExplainConfig {
        /// New `[policy.explain].enabled`.
        enabled: bool,
        /// New `[policy.explain].cache_size`.
        cache_size: usize,
        /// New `[policy.reject_retention].enabled` (LAN-472; same
        /// read-at-construction contract as the explain knobs).
        reject_retention_enabled: bool,
        /// New `[policy.reject_retention].capacity`.
        reject_retention_capacity: usize,
        /// Reply channel acknowledging the snapshot update.
        reply: oneshot::Sender<()>,
    },
    /// List all named policy definitions.
    ListPolicies {
        /// Reply channel returning all named policies.
        reply: oneshot::Sender<Vec<NamedPolicySnapshot>>,
    },
    /// Snapshot the installed and prospective import-policy disposition for
    /// invalid RPKI and ASPA validation results.
    GetValidationPolicyPosture {
        reply: oneshot::Sender<ValidationPolicyPostureSnapshot>,
    },
    /// ADR-0073: query a peer's per-session import-decision cache.
    /// Side-effect-free. The typed reply keeps a stalled live session
    /// distinct from an exited session task (LAN-661).
    ExplainImportPolicy {
        /// Neighbor whose import-decision cache to consult, with the
        /// selector's interface scope.
        peer: PeerKey,
        /// Address family of the queried NLRI.
        afi: Afi,
        /// Subsequent address family of the queried NLRI.
        safi: Safi,
        /// Queried prefix.
        prefix: Prefix,
        /// Optional Add-Path identifier; `None` = all paths.
        path_id: Option<u32>,
        /// Reply channel carrying the bounded session-query outcome, or
        /// `None` when `peer`'s address is now managed only on other
        /// interfaces (a stale scope, `NOT_FOUND`).
        reply: oneshot::Sender<
            Option<SessionQueryOutcome<Result<ImportExplainReply, AllPathMatchLimitExceeded>>>,
        >,
    },
    /// LAN-472: list a peer's retained rejected routes with their
    /// reject reasons (the looking-glass filtered-route surface).
    /// Side-effect-free. The typed reply keeps timeout distinct from
    /// an exited session task.
    ListRejectedRoutes {
        /// Neighbor whose retention store to consult, with the selector's
        /// interface scope.
        peer: PeerKey,
        /// Optional exclusive lower-bound key for paged reads.
        after: Option<rustbgpd_transport::ImportDecisionKey>,
        /// Optional maximum entries to clone and return per page.
        page_size: Option<usize>,
        /// Reply channel carrying the bounded session-query outcome, or
        /// `None` for a stale scope, as for `ExplainImportPolicy`.
        reply: oneshot::Sender<Option<SessionQueryOutcome<RejectedRoutesReply>>>,
    },
    /// Find the session whose retained pre-policy input a caller will read.
    /// The caller pages from the session itself, so a long read never waits
    /// in the peer manager.
    GetPrePolicyReader {
        /// Neighbor, with the selector's interface scope.
        peer: PeerKey,
        /// `None` without a session for exactly that neighbor.
        reply: oneshot::Sender<Option<rustbgpd_transport::PrePolicyReader>>,
    },
    /// Query a single named policy definition.
    GetPolicy {
        /// Policy definition name.
        name: String,
        /// Reply channel returning the definition if found.
        reply: oneshot::Sender<Option<NamedPolicyDefinition>>,
    },
    /// List all named neighbor sets.
    ListNeighborSets {
        /// Reply channel returning all named neighbor sets.
        reply: oneshot::Sender<Vec<NamedNeighborSetSnapshot>>,
    },
    /// Query a single named neighbor set.
    GetNeighborSet {
        /// Neighbor-set name.
        name: String,
        /// Reply channel returning the definition if found.
        reply: oneshot::Sender<Option<NeighborSetDefinition>>,
    },
    /// Query global named import/export chains.
    GetGlobalPolicyChains {
        /// Reply channel returning configured chain names.
        reply: oneshot::Sender<PolicyChainAssignment>,
    },
    /// Hot-apply `[global] honor_graceful_shutdown` by recomputing
    /// effective runtime policies for EBGP peers. When the knob already has
    /// this value, retarget only the EBGP peers still behind the snapshot
    /// (a SIGHUP re-drive of an earlier partial fan-out).
    SetHonorGracefulShutdown {
        /// Whether RFC 8326 receiver behavior is enabled.
        enabled: bool,
        /// Reply channel: success, or the peers left on their prior chains.
        reply: oneshot::Sender<Result<(), HonorKnobPartial>>,
    },
    /// Hot-apply `[global] honor_blackhole` by recomputing effective runtime
    /// policies for EBGP peers. When the knob already has this value,
    /// retarget only the EBGP peers still behind the snapshot.
    SetHonorBlackhole {
        /// Whether RFC 7999 receiver scoping behavior is enabled.
        enabled: bool,
        /// Reply channel: success, or the peers left on their prior chains.
        reply: oneshot::Sender<Result<(), HonorKnobPartial>>,
    },
    /// Query per-neighbor named import/export chains.
    GetNeighborPolicyChains {
        /// Neighbor, with the selector's interface scope.
        peer: PeerKey,
        /// Reply channel returning configured chain names if the neighbor
        /// exists on that address and interface.
        reply: oneshot::Sender<Option<PolicyChainAssignment>>,
    },
    /// List all peer groups.
    ListPeerGroups {
        /// Reply channel returning all peer-group definitions.
        reply: oneshot::Sender<Vec<NamedPeerGroupSnapshot>>,
    },
    /// Query a single peer group.
    GetPeerGroup {
        /// Peer-group name.
        name: String,
        /// Reply channel returning the definition if found.
        reply: oneshot::Sender<Option<PeerGroupDefinition>>,
    },
    /// Shut down all peers and exit the peer manager task.
    Shutdown,
    /// [`Self::Shutdown`] for a prepared restart: each session ends in the
    /// way that keeps our routes at its neighbor, where there is one.
    ShutdownForRestart,
    /// List configured dynamic neighbor ranges.
    ListDynamicRanges {
        reply: oneshot::Sender<Vec<DynamicNeighborInfo>>,
    },
}

pub enum OwnedNeighborMutation {
    Add(Box<PresenceAwareNeighborCreate>),
    Delete(PeerKey),
    /// Delete the interface-only neighbor (ADR-0142) configured on this
    /// interface, bound or not.
    DeleteInterfaceOnly(String),
    /// Add a dynamic-neighbor range.
    DynamicAdd {
        /// IP prefix range.
        prefix: String,
        /// Inherited peer group.
        peer_group: String,
        /// Expected remote ASN (0 = wildcard subject to the group's eBGP requirements).
        remote_asn: u32,
        /// Optional range description.
        description: Option<String>,
    },
    DynamicDelete {
        prefix: String,
    },
}

/// Typed error returned by an owned Neighbor4 actor command.
#[derive(Debug)]
pub enum OwnedNeighborMutationError {
    /// Static-neighbor lifecycle failure.
    Peer(PeerLifecycleError),
    /// Dynamic-neighbor range failure.
    Dynamic(DynamicRangeError),
}

/// Actor-owned settlement proof for a Neighbor4 mutation.
#[derive(Debug)]
pub enum OwnedNeighborMutationOutcome {
    /// The requested runtime mutation completed.
    Success,
    /// The actor rejected before producing any runtime effect.
    RejectedNoEffect(OwnedNeighborMutationError),
    /// The actor acknowledged restoration of every forward effect.
    FullyCompensated(OwnedNeighborMutationError),
    /// A compensation send, reply, or effect failed and final state is unknown.
    CompensationAmbiguous(OwnedNeighborMutationError),
}

/// Compiled registry and the inputs needed to reload it from effective TOML.
pub struct RpolSnapshot {
    pub rpol_files: Vec<String>,
    pub rpol_roots: Vec<String>,
    pub rpol_max_graph_bytes: usize,
    pub require_passing_tests: bool,
    pub rpol: rustbgpd_policy::rpol::RpolPolicySet,
    /// Dataset edits require generation settlement; these handles stay live.
    pub dataset_bindings: rustbgpd_policy::datasets::DatasetBindings,
}

/// One of the catalog mutations protected by settlement ownership.
pub enum OwnedCatalogMutation {
    /// ADR-0096: replace the compiled `.rpol` registry and re-resolve every
    /// live peer through the rollback-capable policy snapshot path.
    SyncRpolPolicies(RpolSnapshot),
    SetPeerGroup {
        name: String,
        definition: Box<PeerGroupDefinition>,
    },
    DeletePeerGroup {
        name: String,
    },
    SetNeighborPeerGroup {
        address: IpAddr,
        /// Selector scope of a link-local neighbor; see
        /// [`OwnedCatalogMutation::neighbor`].
        interface: Option<String>,
        peer_group: String,
    },
    ClearNeighborPeerGroup {
        address: IpAddr,
        interface: Option<String>,
    },
    SetPolicy {
        name: String,
        definition: Box<NamedPolicyDefinition>,
    },
    /// Apply several named-policy additions/changes as one resolved snapshot.
    SetPolicies {
        /// Full replacement definitions in application order.
        definitions: Vec<(String, NamedPolicyDefinition)>,
    },
    DeletePolicy {
        name: String,
    },
    SetNeighborSet {
        name: String,
        definition: NeighborSetDefinition,
    },
    DeleteNeighborSet {
        name: String,
    },
    SetGlobalImportChain {
        policy_names: Vec<String>,
    },
    SetGlobalExportChain {
        policy_names: Vec<String>,
    },
    ClearGlobalImportChain,
    ClearGlobalExportChain,
    SetNeighborImportChain {
        address: IpAddr,
        interface: Option<String>,
        policy_names: Vec<String>,
    },
    SetNeighborExportChain {
        address: IpAddr,
        interface: Option<String>,
        policy_names: Vec<String>,
    },
    ClearNeighborImportChain {
        address: IpAddr,
        interface: Option<String>,
    },
    ClearNeighborExportChain {
        address: IpAddr,
        interface: Option<String>,
    },
}

impl OwnedCatalogMutation {
    /// The neighbor a per-neighbor mutation selects, with the selector's
    /// scope. The owning actor checks it against the configured neighbor
    /// when it applies the mutation, so a scope that a concurrent change
    /// made stale is `NOT_FOUND` instead of reaching another neighbor.
    #[must_use]
    pub fn neighbor(&self) -> Option<PeerKey> {
        match self {
            Self::SetNeighborPeerGroup {
                address, interface, ..
            }
            | Self::ClearNeighborPeerGroup { address, interface }
            | Self::SetNeighborImportChain {
                address, interface, ..
            }
            | Self::SetNeighborExportChain {
                address, interface, ..
            }
            | Self::ClearNeighborImportChain { address, interface }
            | Self::ClearNeighborExportChain { address, interface } => {
                Some(PeerKey::new(*address, interface.clone(), None))
            }
            _ => None,
        }
    }
}

/// Actor-owned settlement proof for a catalog mutation.
#[derive(Debug)]
pub enum OwnedCatalogMutationOutcome {
    /// The requested runtime mutation completed.
    Success,
    /// The actor rejected before producing any runtime effect.
    RejectedNoEffect(CatalogMutationError),
    /// The actor acknowledged restoration of every forward effect.
    FullyCompensated(CatalogMutationError),
    /// A forward or compensation effect left final runtime state unknown.
    CompensationAmbiguous(CatalogMutationError),
}

/// Actor-owned settlement proof for a SIGHUP hot peer update.
#[derive(Debug)]
pub enum OwnedHotUpdatePeerOutcome {
    Success {
        /// The update disabled the peer, and its session has not taken the
        /// stop yet.
        stop_pending: bool,
    },
    RejectedNoEffect(PeerLifecycleError),
    KnownDivergence(PeerLifecycleError),
}

/// Operator reads that can be serviced before a policy reload starts applying
/// session changes. Mutations remain on [`PeerManagerCommand`].
pub enum PeerManagerOperatorQuery {
    /// Return all peer snapshots.
    ListPeers {
        reply: oneshot::Sender<Vec<PeerInfo>>,
    },
    /// Return one peer snapshot, if present.
    GetPeerState {
        peer: PeerKey,
        reply: oneshot::Sender<Option<PeerInfo>>,
    },
    /// Whether any managed peer uses an address, including dynamic peers.
    HasPeerAddress {
        address: IpAddr,
        reply: oneshot::Sender<bool>,
    },
    /// Subscribe to live session lifecycle events.
    SubscribeSessionEvents {
        reply: oneshot::Sender<broadcast::Receiver<Arc<SessionEvent>>>,
    },
    /// Subscribe to live policy events.
    SubscribePolicyEvents {
        reply: oneshot::Sender<broadcast::Receiver<Arc<PolicyEvent>>>,
    },
}

/// One operator query stamped with its send instant, so the peer manager can
/// time send to service, including bounded-channel admission wait. Every
/// operator-lane sender constructs this (or converts with `.into()`) before
/// awaiting the send. Sends canceled before admission contribute no sample.
pub struct EnqueuedOperatorQuery {
    pub enqueued: tokio::time::Instant,
    pub query: PeerManagerOperatorQuery,
}

impl From<PeerManagerOperatorQuery> for EnqueuedOperatorQuery {
    fn from(query: PeerManagerOperatorQuery) -> Self {
        Self {
            enqueued: tokio::time::Instant::now(),
            query,
        }
    }
}

impl From<PeerManagerOperatorQuery> for PeerManagerCommand {
    fn from(query: PeerManagerOperatorQuery) -> Self {
        match query {
            PeerManagerOperatorQuery::ListPeers { reply } => Self::ListPeers { reply },
            PeerManagerOperatorQuery::GetPeerState { peer, reply } => {
                Self::GetPeerState { peer, reply }
            }
            PeerManagerOperatorQuery::HasPeerAddress { address, reply } => {
                Self::HasPeerAddress { address, reply }
            }
            PeerManagerOperatorQuery::SubscribeSessionEvents { reply } => {
                Self::SubscribeSessionEvents { reply }
            }
            PeerManagerOperatorQuery::SubscribePolicyEvents { reply } => {
                Self::SubscribePolicyEvents { reply }
            }
        }
    }
}

/// Read-only peer-manager queries admitted between bounded policy-transaction
/// steps. This separate lane is intentionally narrow: mutation commands remain
/// ordered on [`PeerManagerCommand`] and cannot observe or alter a partially
/// applied transaction.
pub enum PeerManagerReadinessQuery {
    /// Confirm that the peer-manager actor can service the dedicated readiness
    /// lane without collecting per-peer session state.
    Ping {
        /// Reply channel acknowledging actor responsiveness.
        reply: oneshot::Sender<()>,
    },
    /// Count configured peers whose session is Established (the `GetHealth`
    /// active-peer count), from the state each session publishes, without
    /// querying any session.
    ActivePeers {
        /// Reply channel returning the Established-peer count.
        reply: oneshot::Sender<usize>,
    },
}

/// Information about a configured dynamic neighbor range.
#[derive(Debug, Clone)]
pub struct DynamicNeighborInfo {
    pub prefix: String,
    pub peer_group: String,
    pub remote_asn: u32,
    pub description: String,
}

/// Internal disposition used by the validation-policy posture RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationPolicyDisposition {
    Enforced,
    Unenforced,
    Unknown,
    NotApplicable,
}

/// One dimension's result and stable explanatory token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationPolicyDimensionSnapshot {
    pub disposition: ValidationPolicyDisposition,
    pub reason: &'static str,
}

/// One installed peer or prospective dynamic-range policy scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationPolicyScopeSnapshot {
    pub scope: String,
    pub kind: &'static str,
    pub rpki_invalid: ValidationPolicyDimensionSnapshot,
    pub aspa_invalid: ValidationPolicyDimensionSnapshot,
}

/// Actor-consistent fleet posture snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationPolicyPostureSnapshot {
    pub scopes: Vec<ValidationPolicyScopeSnapshot>,
    pub rpki_invalid: ValidationPolicyDimensionSnapshot,
    pub aspa_invalid: ValidationPolicyDimensionSnapshot,
    pub complete: bool,
    pub omitted: u32,
}

/// Typed failure for runtime dynamic-range mutations so the gRPC layer maps
/// to status codes deterministically, instead of substring-matching an opaque
/// message. Each variant carries a human-readable detail for the status body.
#[derive(Debug, Clone)]
pub enum DynamicRangeError {
    /// A range with the same effective prefix already exists (→ `ALREADY_EXISTS`).
    AlreadyExists(String),
    /// No range with the given effective prefix exists, or an add references a
    /// peer group that does not exist (→ `NOT_FOUND`).
    NotFound(String),
    /// The request was malformed — a bad prefix, host address or limit
    /// (→ `INVALID_ARGUMENT`). A well-formed request the live listener,
    /// peer-group or BFD state forbids is [`Self::Precondition`].
    Invalid(String),
    /// The request is valid but the live listener or peer-group state forbids
    /// it right now (→ `FAILED_PRECONDITION`).
    Precondition(String),
    /// The edit would enable behavior this process cannot adopt without a
    /// restart (→ `FAILED_PRECONDITION`).
    RestartRequired(String),
}

impl std::fmt::Display for DynamicRangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExists(m)
            | Self::NotFound(m)
            | Self::Invalid(m)
            | Self::Precondition(m)
            | Self::RestartRequired(m) => f.write_str(m),
        }
    }
}

/// `AS_PATH` prepend configuration for policy modifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAsPathPrependConfig {
    /// ASN to prepend.
    pub asn: u32,
    /// Number of times to prepend.
    pub count: u8,
}

/// Add-Path settings in config-shaped form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddPathDefinition {
    /// Enable Add-Path receive.
    pub receive: bool,
    /// Enable Add-Path send.
    pub send: bool,
    /// Maximum paths to send (`None` = default/unlimited).
    pub send_max: Option<u32>,
    /// Experimental Paths-Limit receiver preference.
    pub receive_max: Option<u16>,
}

/// One policy statement in config-shaped form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStatementDefinition {
    /// `"permit"` or `"deny"`.
    pub action: String,
    /// Optional prefix match in CIDR form.
    pub prefix: Option<String>,
    /// Optional minimum prefix length.
    pub ge: Option<u8>,
    /// Optional maximum prefix length.
    pub le: Option<u8>,
    /// Community match clauses.
    pub match_community: Vec<String>,
    /// Optional Cisco/Quagga style `AS_PATH` regex.
    pub match_as_path: Option<String>,
    /// Optional named neighbor-set match.
    pub match_neighbor_set: Option<String>,
    /// Optional route-source type match (`"local"`, `"internal"`, `"external"`).
    pub match_route_type: Option<String>,
    /// Optional EVPN route-type match (supported Types 1-6).
    /// `None` means no constraint; non-EVPN routes never match a set value.
    pub match_evpn_route_type: Option<u8>,
    /// Optional minimum `AS_PATH` length.
    pub match_as_path_length_ge: Option<u32>,
    /// Optional maximum `AS_PATH` length.
    pub match_as_path_length_le: Option<u32>,
    /// Optional minimum `LOCAL_PREF` match.
    pub match_local_pref_ge: Option<u32>,
    /// Optional maximum `LOCAL_PREF` match.
    pub match_local_pref_le: Option<u32>,
    /// Optional minimum MED match.
    pub match_med_ge: Option<u32>,
    /// Optional maximum MED match.
    pub match_med_le: Option<u32>,
    /// Optional exact next-hop match.
    pub match_next_hop: Option<String>,
    /// Optional RPKI validation state match.
    pub match_rpki_validation: Option<String>,
    /// Optional ASPA validation state match.
    pub match_aspa_validation: Option<String>,
    /// Optional `LOCAL_PREF` rewrite.
    pub set_local_pref: Option<u32>,
    /// Optional `MED` rewrite.
    pub set_med: Option<u32>,
    /// Optional next-hop rewrite (`"self"` or IP string).
    pub set_next_hop: Option<String>,
    /// Communities to add.
    pub set_community_add: Vec<String>,
    /// Communities to remove.
    pub set_community_remove: Vec<String>,
    /// Optional `AS_PATH` prepend rewrite.
    pub set_as_path_prepend: Option<PolicyAsPathPrependConfig>,
}

/// Full replacement definition for one named neighbor set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborSetDefinition {
    /// Exact peer addresses.
    pub addresses: Vec<String>,
    /// Remote ASNs in the set.
    pub remote_asns: Vec<u32>,
    /// Peer-group names in the set.
    pub peer_groups: Vec<String>,
}

/// Named neighbor-set definition with its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedNeighborSetSnapshot {
    /// Neighbor-set name.
    pub name: String,
    /// Full definition payload.
    pub definition: NeighborSetDefinition,
}

/// Full replacement definition for one named policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPolicyDefinition {
    /// `"permit"` or `"deny"` when no statement matches.
    pub default_action: String,
    /// Ordered policy statements.
    pub statements: Vec<PolicyStatementDefinition>,
}

/// Named policy definition with its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPolicySnapshot {
    /// Policy definition name.
    pub name: String,
    /// Full definition payload.
    pub definition: NamedPolicyDefinition,
}

/// Replacement definition for one peer-group. Every field here replaces
/// the stored value; group fields this type does not carry keep their
/// configured values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerGroupDefinition {
    /// Override hold time.
    pub hold_time: Option<u16>,
    /// Minimum hold time accepted from group members.
    pub min_hold_time: Option<u16>,
    /// Override RFC 9687 send hold time in seconds; 0 disables (None =
    /// derive the RFC 9687 §6 default from the hold time).
    pub send_hold_time: Option<u32>,
    /// Override max prefixes.
    pub max_prefixes: Option<u32>,
    /// Optional timed max-prefix restart inherited by group members.
    pub max_prefix_restart_seconds: Option<u32>,
    /// Optional TCP MD5 password.
    pub md5_password: Option<TransportAuthSecret>,
    /// Optional TTL-security override.
    pub ttl_security: Option<bool>,
    /// Optional maximum GTSM peer distance in IP hops.
    pub ttl_security_hops: Option<NonZeroU8>,
    /// Address families override.
    pub families: Vec<String>,
    /// Families every inheriting session must negotiate.
    pub required_families: Vec<String>,
    /// Optional GR enable override.
    pub graceful_restart: Option<bool>,
    /// Optional GR restart time override.
    pub gr_restart_time: Option<u16>,
    /// Optional upper bound on peer-advertised GR Restart Time.
    pub gr_peer_restart_time_max: Option<u16>,
    /// Optional GR stale-routes-time override.
    pub gr_stale_routes_time: Option<u64>,
    /// Optional LLGR stale-time override.
    pub llgr_stale_time: Option<u32>,
    /// Optional local source and inbound destination IP address.
    pub local_address: Option<String>,
    /// Optional local ASN override (eBGP-only).
    pub local_asn: Option<u32>,
    /// Optional `AS_PATH` mode for `local_asn` (`replace`, `keep-global`, or
    /// `prepend-both`).
    pub local_asn_mode: Option<String>,
    /// Session options as configured; `None` means unset.
    pub session_options: SessionOptions,
    /// Optional explicit IPv6 next-hop.
    pub local_ipv6_nexthop: Option<String>,
    /// Optional route-reflector-client override.
    pub route_reflector_client: Option<bool>,
    /// Optional RFC 9107 ORR vantage inherited by neighbors in this group:
    /// an IP address, or `"peer_address"` for each peer's own peering
    /// address. Unresolved — the config layer collapses and validates it.
    /// Requires `route_reflector_client`.
    pub orr_vantage: Option<String>,
    /// Optional route-server-client override.
    pub route_server_client: Option<bool>,
    /// Optional RFC 7947 §2.3.2 per-client best-path override
    /// (path-hiding mitigation). Requires `route_server_client`.
    pub per_client_best: Option<bool>,
    /// Optional private-AS removal mode.
    pub remove_private_as: Option<String>,
    /// Canonical inbound attribute type codes discarded by group members.
    pub discard_path_attributes: Vec<u8>,
    /// Optional Add-Path override.
    pub add_path: Option<AddPathDefinition>,
    /// Inline import policy.
    pub import_policy: Vec<PolicyStatementDefinition>,
    /// Inline export policy.
    pub export_policy: Vec<PolicyStatementDefinition>,
    /// Named import chain.
    pub import_policy_chain: Vec<String>,
    /// Named export chain.
    pub export_policy_chain: Vec<String>,
}

/// Named peer-group definition with its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPeerGroupSnapshot {
    /// Peer-group name.
    pub name: String,
    /// Full definition payload.
    pub definition: PeerGroupDefinition,
}

/// Ordered import/export chain assignment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyChainAssignment {
    /// Global or per-neighbor import chain names.
    pub import_policy_names: Vec<String>,
    /// Global or per-neighbor export chain names.
    pub export_policy_names: Vec<String>,
}

/// Atomic Add-Path override carried by a presence-aware neighbor create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborCreateAddPath {
    /// Enable Add-Path receive.
    pub receive: bool,
    /// Enable Add-Path send.
    pub send: bool,
    /// Maximum paths to advertise (`None` keeps the config model's default).
    pub send_max: Option<u32>,
    /// Paths-Limit receive preference (`None` disables it).
    pub receive_max: Option<u16>,
}

/// Raw, presence-preserving runtime neighbor-create intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceAwareNeighborCreate {
    /// Remote peer IP address; `None` for an interface-only neighbor
    /// (ADR-0142), which `interface` identifies and discovery binds.
    pub address: Option<IpAddr>,
    /// Interface of an IPv6 link-local peer, or of an interface-only
    /// neighbor.
    pub interface: Option<String>,
    /// Remote autonomous system number; 0 with a non-numeric mode.
    pub remote_asn: u32,
    /// How `remote_asn` matches the peer's OPEN.
    pub remote_asn_mode: RemoteAsnMode,
    /// Optional operator description.
    pub description: Option<String>,
    /// Optional peer-group reference.
    pub peer_group: Option<String>,
    /// Optional explicit per-neighbor local source/inbound destination address.
    pub local_address: Option<IpAddr>,
    /// Optional explicit per-neighbor local ASN override (eBGP-only).
    pub local_asn: Option<u32>,
    /// Optional explicit per-neighbor `local_asn_mode` override.
    pub local_asn_mode: Option<String>,
    /// Explicit per-neighbor session options; `None` inherits the group's.
    pub session_options: SessionOptions,
    /// Explicit hold-time override.
    pub hold_time: Option<u16>,
    /// Explicit minimum hold-time override.
    pub min_hold_time: Option<u16>,
    /// Explicit send-hold-time override, including zero.
    pub send_hold_time: Option<u32>,
    /// Explicit aggregate max-prefix override.
    pub max_prefixes: Option<u32>,
    /// Explicit max-prefix restart override.
    pub max_prefix_restart_seconds: Option<u32>,
    /// Explicit private-AS removal mode.
    pub remove_private_as: Option<String>,
    /// Masked canonical inbound attribute discard replacement; absence inherits.
    pub discard_path_attributes: Option<Vec<u8>>,
    /// Explicit local BGP role.
    pub local_role: Option<BgpRole>,
    /// Masked family replacement; absence inherits.
    pub families: Option<Vec<(Afi, Safi)>>,
    /// Masked required-family replacement; absence inherits.
    pub required_families: Option<Vec<(Afi, Safi)>>,
    /// Masked route-server-client override, preserving false.
    pub route_server_client: Option<bool>,
    /// Masked per-client-best override, preserving false.
    pub per_client_best: Option<bool>,
    /// Masked strict-role override, preserving false.
    pub strict_role: Option<bool>,
    /// Atomic masked Add-Path override.
    pub add_path: Option<NeighborCreateAddPath>,
}

/// A peer's max-prefix restart countdown as it was before a replacement
/// changed it, for replaying that replacement's prior to put back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreMaxPrefixCountdown {
    /// The latch generation before the replacement.
    pub generation: u64,
    /// The countdown's deadline before the replacement; `None` when the
    /// replacement armed a countdown that was canceled before.
    pub deadline: Option<tokio::time::Instant>,
    /// The latch generation the replacement left. A restore applies only
    /// while the latch still has it, so an enable, a disable or a new
    /// incident in between wins.
    pub replaced_generation: u64,
}

/// A peer's max-prefix latch, kept across session lifetimes and carried on a
/// deleted peer's rollback prior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaxPrefixLatch {
    pub error: String,
    pub generation: u64,
    pub source_session_id: u64,
    pub deadline: Option<tokio::time::Instant>,
    /// Whether this stop may still get its one automatic restart when a
    /// rollback restores an interval. False once the attempt was used, or
    /// when only an explicit enable may end the stop.
    pub restart_owed: bool,
}

impl MaxPrefixLatch {
    /// An indefinite or consumed hold-down never gains a new automatic attempt.
    pub fn reschedule(&mut self, generation: u64, seconds: Option<u32>) -> bool {
        if self.deadline.is_none() {
            return false;
        }
        self.generation = generation;
        self.deadline = seconds.map(|seconds| {
            tokio::time::Instant::now() + std::time::Duration::from_secs(seconds.into())
        });
        true
    }

    /// Settle the countdown after a rollback restored a `seconds` interval:
    /// none without one, else the running countdown, or a new one if this
    /// stop is still owed its attempt. A neighbor restored to disabled
    /// (`admin_down`) gets no new one.
    pub fn settle_deadline(&mut self, admin_down: bool, seconds: Option<u32>) {
        if self.deadline.is_none() && (admin_down || !self.restart_owed) {
            return;
        }
        self.deadline = seconds.map(|seconds| {
            self.deadline.unwrap_or_else(|| {
                tokio::time::Instant::now() + std::time::Duration::from_secs(seconds.into())
            })
        });
    }
}

/// A deleted peer's session-task crash history, carried on a rollback prior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreSessionCrashes {
    pub recent: Vec<tokio::time::Instant>,
    pub last_error: String,
    pub latched: bool,
}

/// Incident state removed by a peer deletion, carried on the returned prior
/// so a rollback re-add puts it back before admission checks the hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreDeletedIncidents {
    pub max_prefix_latch: Option<MaxPrefixLatch>,
    pub session_crashes: Option<RestoreSessionCrashes>,
}

/// Configuration for adding a peer dynamically.
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "neighbor config mirrors independent protocol flags from config/proto"
)]
pub struct PeerManagerNeighborConfig {
    /// Remote peer IP address (used as peer identifier).
    pub address: IpAddr,
    /// Configured interface for IPv6 link-local peers.
    pub interface: Option<String>,
    /// VRF of the peer, `None` for the global table.
    pub vrf: Option<Arc<str>>,
    /// Resolved interface index for scoped IPv6 link-local peers.
    pub scope_id: Option<u32>,
    /// Remote autonomous system number (0 with `remote_asn_external`).
    pub remote_asn: u32,
    /// `remote_asn = "external"`: accept any ASN in OPEN except the local
    /// one. `remote_asn` is 0 and not compared.
    pub remote_asn_external: bool,
    /// Human-readable peer description.
    pub description: String,
    /// Optional peer-group reference used to derive defaults.
    pub peer_group: Option<String>,
    /// Explicitly configured or peer-group-inherited per-neighbor local
    /// source and inbound destination IP address.
    pub local_address: Option<IpAddr>,
    /// Explicitly configured or peer-group-inherited per-neighbor local ASN.
    pub local_asn: Option<u32>,
    /// Effective `local_asn_mode` when `local_asn` is set.
    pub local_asn_mode: Option<rustbgpd_fsm::LocalAsnMode>,
    /// Effective session options; `None` is the default behavior.
    pub session_options: SessionOptions,
    /// Config-owned administrative-down state: `Some(reason)` adds the peer
    /// disabled (an empty reason sends no RFC 9003 shutdown communication);
    /// `None` adds it enabled.
    pub admin_down: Option<String>,
    /// Set only on a captured rollback prior: the administrative state the
    /// peer had when the prior was captured. Replaying the prior restores
    /// this state instead of applying the `admin_down` change rule, so a
    /// compensated reload leaves the runtime enable/disable toggle as it was.
    pub restore_admin_enabled: Option<bool>,
    /// Set only on a captured rollback prior: whether the peer was
    /// advertising the graceful-shutdown community (RFC 8326) when the prior
    /// was captured. Replaying the prior through an add starts the session
    /// with that intent, so a compensated delete leaves a drained peer
    /// drained.
    pub restore_graceful_shutdown: bool,
    /// Set only on a prior returned by a successful replacement that changed
    /// the peer's max-prefix restart countdown. Replaying the prior puts the
    /// countdown back as it was, unless the latch changed in between.
    /// Boxed: most configs never carry one, and a wider config enlarges
    /// every reload future that holds several.
    pub restore_max_prefix_countdown: Option<Box<RestoreMaxPrefixCountdown>>,
    /// Set only on a prior returned by a peer deletion that removed a
    /// max-prefix latch or session-crash record; replaying it through an add
    /// puts both back before admission checks the hold.
    pub restore_deleted_incidents: Option<Box<RestoreDeletedIncidents>>,
    /// Override hold time (None = use default).
    pub hold_time: Option<u16>,
    /// Minimum hold time accepted from the peer.
    pub min_hold_time: Option<u16>,
    /// Override RFC 9687 send hold time in seconds; 0 disables (None =
    /// derive the RFC 9687 §6 default from the hold time).
    pub send_hold_time: Option<u32>,
    /// Maximum prefixes accepted before Cease/1 (None = unlimited).
    pub max_prefixes: Option<u32>,
    /// Independent IPv4-unicast prefix limit (ADR-0108; None = unlimited).
    pub max_prefixes_ipv4: Option<u32>,
    /// Independent IPv6-unicast prefix limit (ADR-0108; None = unlimited).
    pub max_prefixes_ipv6: Option<u32>,
    /// Pre-policy IPv4-unicast received-prefix limit (ADR-0108 amendment;
    /// None = unlimited). Counts announced prefixes, accepted or rejected.
    pub max_prefixes_received_ipv4: Option<u32>,
    /// IPv6-unicast sibling of `max_prefixes_received_ipv4`.
    pub max_prefixes_received_ipv6: Option<u32>,
    /// Non-unicast per-family accepted bounds (`max_prefixes_<family>`).
    pub max_prefixes_family: rustbgpd_transport::FamilyPrefixLimits,
    /// Response to a crossed inbound max-prefix bound (ADR-0108 amendment).
    pub max_prefix_action: rustbgpd_transport::MaxPrefixAction,
    /// Warning threshold percentage of every finite bound (1..=100).
    pub max_prefix_warning_percent: Option<u8>,
    /// Non-zero hold-down before one automatic max-prefix restart attempt.
    /// `None` preserves the fail-closed shutdown latch.
    pub max_prefix_restart_seconds: Option<u32>,
    /// Optional TCP MD5 password.
    pub md5_password: Option<TransportAuthSecret>,
    /// Optional ordered TCP-AO keyring for static-neighbor runtime sockets.
    pub tcp_ao: Option<TcpAoKeyring>,
    /// TCP MSS clamp for active opens; passive accepts inherit the listener-wide minimum.
    pub tcp_mss: Option<u16>,
    /// Maximum GTSM peer distance in IP hops. `None` disables GTSM.
    pub ttl_security_hops: Option<NonZeroU8>,
    /// Negotiated address families for this peer.
    pub families: Vec<(Afi, Safi)>,
    /// Families that must be present in the final negotiated intersection.
    pub required_families: Vec<(Afi, Safi)>,
    /// Whether to advertise Graceful Restart capability.
    pub graceful_restart: bool,
    /// GR restart time value advertised in OPEN (seconds).
    pub gr_restart_time: u16,
    /// Local upper bound on the peer-advertised GR Restart Time used for
    /// disconnected stale-route retention.
    pub gr_peer_restart_time_max: u16,
    /// Time to retain stale routes after peer restart (seconds).
    pub gr_stale_routes_time: u64,
    /// Long-lived stale routes time (RFC 9494, seconds). 0 = disabled.
    pub llgr_stale_time: u32,
    /// Whether this interface-only binding belongs to the current local
    /// restarting-speaker GR window's roster. The peer manager derives a
    /// static neighbor's membership from its startup roster instead.
    pub gr_restart_eligible: bool,
    /// Explicit IPv6 next-hop for eBGP (None = derive from socket).
    pub local_ipv6_nexthop: Option<Ipv6Addr>,
    /// Whether this peer is a route reflector client (RFC 4456).
    pub route_reflector_client: bool,
    /// RFC 9107 ORR vantage point (IGP location) for this RR client.
    pub orr_vantage: Option<IpAddr>,
    /// Whether this eBGP peer is a transparent route-server client.
    pub route_server_client: bool,
    /// Whether a plain eBGP session may export non-transitive Extended
    /// Communities. iBGP and route-server-client sessions always preserve them.
    pub send_non_transitive_extended_communities: bool,
    /// RFC 7947 §2.3.2 per-client best-path (path-hiding mitigation
    /// for route-server clients without Add-Path). Requires
    /// `route_server_client`.
    pub per_client_best: bool,
    /// ADR-0107 strict-peer `NEXT_HOP` ownership enforcement for a
    /// route-server client (resolved from `next_hop_ownership =
    /// "strict_peer"`). Requires `route_server_client`.
    pub next_hop_ownership_strict_peer: bool,
    /// RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED` egress enforcement
    /// (resolved; config default `!route_server_client`).
    pub interpret_rfc1997: bool,
    /// RFC 8097 origin-validation-state extended-community opt-out for
    /// ordinary eBGP sessions (resolved; config default `false`).
    pub accept_origin_validation_state: bool,
    /// Keep the unicast input of import policy (resolved; config default
    /// `false`).
    pub retain_pre_policy: bool,
    /// RFC 7947 §2.3.2 route-server control communities: per-target
    /// announce/prepend steering plus outbound scrub (resolved; config
    /// default `route_server_client`).
    pub rs_control_communities: bool,
    /// Private AS removal mode for eBGP outbound `AS_PATH`.
    pub remove_private_as: RemovePrivateAs,
    /// Canonical inbound attribute type codes discarded for route-server clients.
    pub discard_path_attributes: std::sync::Arc<[u8]>,
    /// Enable Add-Path receive capability.
    pub add_path_receive: bool,
    /// Enable Add-Path send capability.
    pub add_path_send: bool,
    /// Maximum number of paths to advertise per prefix (Add-Path).
    pub add_path_send_max: u32,
    /// Experimental Paths-Limit receiver preference (0 = disabled).
    pub paths_limit_receive_max: u16,
    /// Local BGP Role advertised to this peer (RFC 9234).
    pub local_role: Option<BgpRole>,
    /// Require the peer to advertise a compatible BGP Role.
    pub strict_role: bool,
    /// Advertise willingness to receive Address-Prefix ORF entries and apply
    /// them to this peer's outbound advertisements (RFC 5291/5292).
    pub prefix_orf_receive: bool,
    /// Never treat IPv4 unicast as available on this session (IPv6-only
    /// peering): excluded from our `MultiProtocol` capability and the
    /// RFC 4760 §8 implicit-IPv4 fallback is suppressed.
    pub disable_ipv4_unicast: bool,
    /// Advertise Link-Local Next Hop capability 77. Transport ignores it
    /// unless the peer is an interface-bound IPv6 link-local neighbor.
    pub link_local_next_hop: bool,
    /// Import policy chain applied to inbound routes.
    pub import_policy: Option<PolicyChain>,
    /// Export policy chain applied to outbound routes.
    pub export_policy: Option<PolicyChain>,
    /// Slow-peer backlog threshold as a percentage of the outbound
    /// writer buffer (resolved; config default 50).
    pub slow_peer_threshold_pct: u8,
    /// Seconds the backlog must persist before the peer is flagged
    /// slow; 0 disables detection (resolved; config default 30).
    pub slow_peer_duration: u32,
    /// Move a flagged-slow peer onto the per-peer update path
    /// (resolved; config default false).
    pub slow_peer_isolation: bool,
    /// Forward confirmed interface-down events to this peer's session (fast
    /// external failover; resolved, config default true).
    pub fast_external_failover: bool,
}

impl PeerManagerNeighborConfig {
    /// Identity of the peer.
    #[must_use]
    pub fn key(&self) -> PeerKey {
        PeerKey::new(self.address, self.interface.clone(), self.vrf.clone())
    }
}

/// Crate-boundary mirror of a binary `FibTableConfig` (`[[fib_tables]]`).
///
/// `ConfigEvent` lives in this API crate but the binary owns the real config
/// types, so FIB-table persistence events carry this plain snapshot instead of
/// the binary struct. The binary's `apply_config_event` converts it back to a
/// `FibTableConfig`, validating the candidate config before assigning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibTableSnapshot {
    /// Operator-facing handle, unique across the table set.
    pub name: String,
    /// Linux route table id.
    pub table_id: u32,
    /// Kernel route metric / priority for daemon-owned rows.
    pub metric: u32,
    /// Linux route protocol number stamped on daemon-owned kernel rows.
    pub protocol: u8,
    /// Optional Linux routing table used to resolve non-direct next hops.
    /// `None` disables recursive resolution.
    pub resolve_via_table: Option<u32>,
    /// Address families eligible for install (empty = both unicast families).
    pub families: Vec<String>,
    /// Optional peer-group allow-list (empty = all peer groups).
    pub allowed_peer_groups: Vec<String>,
    /// Optional neighbor-address allow-list (empty = all neighbors).
    pub allowed_neighbors: Vec<String>,
    /// Optional hard row cap (None = no cap).
    pub max_routes: Option<u32>,
    /// Optional ECMP caps (ADR-0066); None = single next-hop / fallback.
    pub maximum_paths: Option<u32>,
    /// Per-class eBGP ECMP cap; None falls back to `maximum_paths`.
    pub maximum_paths_ebgp: Option<u32>,
    /// Per-class iBGP ECMP cap; None falls back to `maximum_paths`.
    pub maximum_paths_ibgp: Option<u32>,
    /// Optional decision-only rpol policy name evaluated on the best route.
    /// None means no policy filter.
    pub policy: Option<String>,
    /// Main table only: install a default route learned from BGP.
    pub allow_default_route: bool,
    /// Preferred source addresses, at most one per address family.
    pub preferred_sources: Vec<std::net::IpAddr>,
}

/// Why a config event never reached the config file. Either way nothing was
/// written, and — because staging runs before the caller's runtime change —
/// nothing was mutated.
#[derive(Debug, Clone)]
pub enum ConfigPersistError {
    /// The candidate config did not validate. Staging is now the first thing
    /// a mutating RPC does, so this is where a bad request is caught; it
    /// carries the same typed error the runtime apply would have produced, so
    /// the caller still answers `NOT_FOUND` / `INVALID_ARGUMENT` rather than
    /// dressing a rejected request up as a persistence fault.
    Rejected(CatalogMutationError),
    /// The durable write itself failed (unwritable directory, read-only
    /// mount, full filesystem).
    Write(String),
}

impl std::fmt::Display for ConfigPersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(error) => write!(f, "{error}"),
            Self::Write(message) => write!(f, "{message}"),
        }
    }
}

/// Exact result of attempting to publish a config candidate.
///
/// The persister selects this at the atomic rename boundary. Receivers must
/// not reconstruct it from errno, strings, or channel state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigPersistCommitOutcome {
    /// The candidate is on disk; adopt it as the bridge snapshot.
    PublishedDurable,
    /// Nothing was written; keep the previous snapshot.
    NotPublished(String),
    PublicationAmbiguous(String),
}

/// Two-phase persistence acknowledgement carried by a [`ConfigEvent`].
///
/// `FAILED_PRECONDITION` from a mutating RPC means the request did nothing.
/// Honouring that on a persistence failure requires reserving the on-disk
/// write *before* the runtime change, because the runtime changes a mutating
/// RPC makes are not undoable: re-adding a deleted neighbor starts a new
/// session with a new identity, a zeroed uptime, zeroed counters, and a fresh
/// metric series — the operator's flap accounting never even records it.
///
/// So the config bridge folds the event onto the config snapshot, serializes
/// it, and durably stages the result next to the config file, then reports on
/// `staged`. Nothing is observable on disk yet. The caller applies its runtime
/// change and returns its commit channel through `commit`; dropping that
/// channel discards the staged write instead.
pub enum ConfigPersistAck {
    /// Stage first, then wait for the runtime owner to request publication.
    /// Fires once the candidate is durably staged, or with the staging
    /// failure. A failure here means nothing was written and — because the
    /// caller has not applied yet — nothing was mutated.
    /// Carries the caller's reply channel once its runtime change landed,
    /// which publishes the staged write. Dropping it discards the stage.
    Staged {
        /// Fires once the candidate is durably staged, or with the staging
        /// failure. A failure here means nothing was written and — because the
        /// caller has not applied yet — nothing was mutated.
        staged: oneshot::Sender<Result<(), ConfigPersistError>>,
        /// Carries the caller's reply channel once its runtime change landed,
        /// which publishes the staged write. Dropping it discards the stage.
        commit: oneshot::Receiver<oneshot::Sender<ConfigPersistCommitOutcome>>,
        /// Authenticated caller to record in the configuration history, or
        /// the empty label for a timer rollback; `None` if not known.
        principal: Option<std::sync::Arc<str>>,
    },
    /// Publish immediately for an owner that supplies its own compensation
    /// protocol (config transactions and FIB-table CRUD).
    ///
    /// `None` requests single-phase persistence: the bridge publishes as soon
    /// as the candidate is staged and reports the durable outcome on `staged`.
    /// Used by the paths that own an apply/rollback executor of their own
    /// (ADR-0076 config transactions, FIB-table CRUD).
    Immediate(oneshot::Sender<ConfigPersistCommitOutcome>),
}

/// A reserved place in the configuration-event queue, with the caller whose
/// change will use it.
#[derive(Debug)]
pub struct ConfigEventPermit {
    slot: tokio::sync::mpsc::OwnedPermit<ConfigEvent>,
    principal: Option<std::sync::Arc<str>>,
}

impl ConfigEventPermit {
    /// `principal` is the authenticated caller, or the empty label for a
    /// timer rollback; `None` if not known.
    #[must_use]
    pub fn new(
        slot: tokio::sync::mpsc::OwnedPermit<ConfigEvent>,
        principal: Option<std::sync::Arc<str>>,
    ) -> Self {
        Self { slot, principal }
    }

    /// Send the event `build` makes, asking for a two-phase write. The first
    /// channel reports the stage; the second takes the caller's commit.
    pub fn stage(
        self,
        build: impl FnOnce(ConfigPersistAck) -> ConfigEvent,
    ) -> (
        oneshot::Receiver<Result<(), ConfigPersistError>>,
        oneshot::Sender<oneshot::Sender<ConfigPersistCommitOutcome>>,
    ) {
        let (staged, staged_rx) = oneshot::channel();
        let (commit_tx, commit) = oneshot::channel();
        self.slot.send(build(ConfigPersistAck::Staged {
            staged,
            commit,
            principal: self.principal,
        }));
        (staged_rx, commit_tx)
    }
}

impl ConfigPersistAck {
    /// Single-phase acknowledgement: stage and publish in one step, reporting
    /// the durable outcome on the supplied channel.
    #[must_use]
    pub fn immediate(commit: oneshot::Sender<ConfigPersistCommitOutcome>) -> Self {
        Self::Immediate(commit)
    }

    /// Drive the handshake to a successful persist, the way the config bridge
    /// does: acknowledge the stage, then acknowledge the caller's commit.
    ///
    /// Returns whether the caller committed. `false` means it dropped the
    /// staged write, so nothing was persisted.
    pub async fn accept(self) -> bool {
        match self {
            Self::Immediate(reply) => {
                let _ = reply.send(ConfigPersistCommitOutcome::PublishedDurable);
                true
            }
            Self::Staged { staged, commit, .. } => {
                let _ = staged.send(Ok(()));
                match commit.await {
                    Ok(reply) => {
                        let _ = reply.send(ConfigPersistCommitOutcome::PublishedDurable);
                        true
                    }
                    Err(_) => false,
                }
            }
        }
    }

    /// Fail the handshake the way an unwritable config file does: the durable
    /// write never landed, and the caller has not mutated anything yet.
    pub fn fail_write(self, message: impl Into<String>) {
        let message = message.into();
        match self {
            Self::Staged { staged, .. } => {
                let _ = staged.send(Err(ConfigPersistError::Write(message)));
            }
            Self::Immediate(reply) => {
                let _ = reply.send(ConfigPersistCommitOutcome::NotPublished(message));
            }
        }
    }
}

/// A config persistence event sent after successful peer add/delete.
///
/// The binary crate converts these into config file mutations.
/// Kept simple — only the data the neighbor service already has.
#[expect(
    clippy::large_enum_variant,
    reason = "config persistence events are rare control-plane messages; boxing the neighbor definition would churn every constructor and match for no hot-path gain"
)]
pub enum ConfigEvent {
    /// The `[[fib_tables]]` set was replaced at runtime (gRPC FIB-table CRUD).
    /// Carries the full accepted table set the FIB reconciler acknowledged, so
    /// persistence writes exactly what the runtime applied. The optional ack is
    /// used by the FIB-table CRUD path to keep its coordinator lock held until
    /// the config bridge and persister have absorbed the accepted set.
    FibTablesReplaced {
        /// Full accepted table set.
        tables: Vec<FibTableSnapshot>,
        /// Optional persistence acknowledgement.
        ack: Option<ConfigPersistAck>,
    },
    /// A presence-aware neighbor create whose raw intent must reach disk and
    /// the peer-manager actor unchanged.
    PresenceAwareNeighborAdded {
        /// Boxed raw create intent, preserved without default materialization.
        spec: Box<PresenceAwareNeighborCreate>,
        /// Optional two-phase persistence acknowledgement.
        ack: Option<ConfigPersistAck>,
    },
    /// A neighbor was successfully deleted at runtime.
    NeighborDeleted {
        /// Peer identity that was deleted.
        peer: PeerKey,
        /// Optional persistence acknowledgement (see `PresenceAwareNeighborAdded`).
        ack: Option<ConfigPersistAck>,
    },
    /// The interface-only neighbor (ADR-0142) on `interface` was deleted at
    /// runtime.
    InterfaceOnlyNeighborDeleted {
        /// Interface whose `[[neighbors]] interface = ...` stanza was removed.
        interface: String,
        /// Optional persistence acknowledgement (see `PresenceAwareNeighborAdded`).
        ack: Option<ConfigPersistAck>,
    },
    /// A dynamic neighbor range was successfully added at runtime.
    DynamicNeighborAdded {
        /// IP prefix range (e.g., `10.0.0.0/24`).
        prefix: String,
        /// Peer group whose config dynamic peers inherit.
        peer_group: String,
        /// Expected remote ASN (0 = wildcard subject to the group's eBGP requirements).
        remote_asn: u32,
        /// Optional description.
        description: Option<String>,
        /// Optional persistence acknowledgement. The dynamic-neighbor CRUD path
        /// holds the shared runtime-config lock until this fires, so a SIGHUP
        /// reload cannot read a stale TOML between the runtime mutation and the
        /// on-disk commit.
        ack: Option<ConfigPersistAck>,
    },
    /// A dynamic neighbor range was successfully removed at runtime.
    DynamicNeighborDeleted {
        /// IP prefix range that was removed (matched by effective prefix).
        prefix: String,
        /// Optional persistence acknowledgement (see `DynamicNeighborAdded`).
        ack: Option<ConfigPersistAck>,
    },
    /// A config transaction committed a full candidate snapshot. This event is
    /// daemon-internal: transaction apply has already proven the live diff is a
    /// supported transaction family, and the config bridge parses this TOML back
    /// into the exact candidate before persistence.
    ConfigTransactionCommitted {
        /// Complete candidate TOML to parse, validate, and persist.
        candidate_toml: String,
        /// Optional persistence acknowledgement.
        ack: Option<ConfigPersistAck>,
    },
    /// Create or replace a named policy definition.
    SetPolicy {
        /// Policy definition name.
        name: String,
        /// Full replacement definition.
        definition: NamedPolicyDefinition,
        /// Optional persistence acknowledgement. Catalog CRUD paths hold
        /// the shared runtime-config lock until this fires (see
        /// `PresenceAwareNeighborAdded`).
        ack: Option<ConfigPersistAck>,
    },
    /// Delete a named policy definition.
    DeletePolicy {
        /// Policy definition name.
        name: String,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Create or replace a named neighbor set.
    SetNeighborSet {
        /// Neighbor-set name.
        name: String,
        /// Full replacement definition.
        definition: NeighborSetDefinition,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Delete a named neighbor set.
    DeleteNeighborSet {
        /// Neighbor-set name.
        name: String,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Replace the global import policy chain.
    SetGlobalImportChain {
        /// Ordered policy names.
        policy_names: Vec<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Replace the global export policy chain.
    SetGlobalExportChain {
        /// Ordered policy names.
        policy_names: Vec<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Clear the global import policy chain.
    ClearGlobalImportChain {
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Clear the global export policy chain.
    ClearGlobalExportChain {
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Replace the per-neighbor import policy chain.
    SetNeighborImportChain {
        /// Neighbor address.
        address: IpAddr,
        /// Interface scope of a link-local neighbor; `None` for an unscoped
        /// neighbor. Selects one of several neighbors sharing `address`.
        interface: Option<String>,
        /// Ordered policy names.
        policy_names: Vec<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Replace the per-neighbor export policy chain.
    SetNeighborExportChain {
        /// Neighbor address.
        address: IpAddr,
        /// Interface scope of a link-local neighbor; `None` for an unscoped
        /// neighbor. Selects one of several neighbors sharing `address`.
        interface: Option<String>,
        /// Ordered policy names.
        policy_names: Vec<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Clear the per-neighbor import policy chain.
    ClearNeighborImportChain {
        /// Neighbor address.
        address: IpAddr,
        /// Interface scope of a link-local neighbor; `None` for an unscoped
        /// neighbor. Selects one of several neighbors sharing `address`.
        interface: Option<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Clear the per-neighbor export policy chain.
    ClearNeighborExportChain {
        /// Neighbor address.
        address: IpAddr,
        /// Interface scope of a link-local neighbor; `None` for an unscoped
        /// neighbor. Selects one of several neighbors sharing `address`.
        interface: Option<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Create or replace a peer-group definition.
    SetPeerGroup {
        /// Peer-group name.
        name: String,
        /// Full replacement definition.
        definition: PeerGroupDefinition,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Delete a peer-group definition.
    DeletePeerGroup {
        /// Peer-group name.
        name: String,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Set a neighbor's peer-group membership.
    SetNeighborPeerGroup {
        /// Neighbor address.
        address: IpAddr,
        /// Interface scope of a link-local neighbor; `None` for an unscoped
        /// neighbor. Selects one of several neighbors sharing `address`.
        interface: Option<String>,
        /// Peer-group name.
        peer_group: String,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
    /// Clear a neighbor's peer-group membership.
    ClearNeighborPeerGroup {
        /// Neighbor address.
        address: IpAddr,
        /// Interface scope of a link-local neighbor; `None` for an unscoped
        /// neighbor. Selects one of several neighbors sharing `address`.
        interface: Option<String>,
        /// Optional persistence acknowledgement (see `SetPolicy`).
        ack: Option<ConfigPersistAck>,
    },
}

/// Snapshot of a peer's state for queries.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "peer status DTO mirrors independent runtime/config booleans for API consumers"
)]
pub struct PeerInfo {
    /// Remote peer IP address.
    pub address: IpAddr,
    /// Configured interface for IPv6 link-local peers.
    pub interface: Option<String>,
    /// VRF of the peer, `None` for the global table.
    pub vrf: Option<Arc<str>>,
    /// Remote autonomous system number.
    pub remote_asn: u32,
    /// Human-readable peer description.
    pub description: String,
    /// Optional peer-group reference.
    pub peer_group: Option<String>,
    /// Configured or peer-group-inherited per-neighbor local address, if any.
    pub local_address: Option<IpAddr>,
    /// Configured or peer-group-inherited per-neighbor local ASN, if any.
    pub local_asn: Option<u32>,
    /// Effective `local_asn_mode` when `local_asn` is set, if any.
    pub local_asn_mode: Option<rustbgpd_fsm::LocalAsnMode>,
    /// Effective session options; `None` is the default behavior.
    pub session_options: SessionOptions,
    /// Current FSM state.
    pub state: SessionState,
    /// Whether the peer is administratively enabled.
    pub enabled: bool,
    /// Which owner holds a disabled peer down; `None` while `enabled`.
    pub admin_down_reason: Option<AdminDownReason>,
    /// Local RFC 8326 graceful-shutdown advertisement intent; this is not
    /// evidence of receiver-side delivery or downstream convergence.
    pub graceful_shutdown_advertise_intent: bool,
    /// Number of accepted prefixes from this peer.
    pub prefix_count: usize,
    /// Actor-authoritative retained-reject count, absent when the snapshot is stale.
    pub rejected_routes_retained: Option<usize>,
    /// Number of accepted unique IPv4-unicast prefixes from this peer.
    pub prefix_count_ipv4: usize,
    /// Number of accepted unique IPv6-unicast prefixes from this peer.
    pub prefix_count_ipv6: usize,
    /// One row per finite inbound max-prefix bound (ADR-0108 amendment);
    /// empty when the snapshot is stale or no bound is configured.
    pub inbound_prefix_limits: Vec<InboundPrefixLimitState>,
    /// Configured hold time override (None = default).
    pub hold_time: Option<u16>,
    /// Configured minimum accepted peer hold time.
    pub min_hold_time: Option<u16>,
    /// Effective RFC 9687 send hold time in seconds (0 = disabled).
    pub send_hold_time: u32,
    /// Maximum prefix limit (None = unlimited).
    pub max_prefixes: Option<u32>,
    /// Effective current max-prefix action: `shutdown`, `restart`, `block`, or
    /// `warning`.
    pub max_prefix_action: String,
    /// Configured hold-down for the `restart` action.
    pub max_prefix_restart_seconds: Option<u32>,
    /// Remaining hold-down while a max-prefix restart is pending.
    pub max_prefix_restart_remaining_millis: Option<u64>,
    /// Configured address families.
    pub families: Vec<(Afi, Safi)>,
    /// Effective configured families that must be negotiated.
    pub required_families: Vec<(Afi, Safi)>,
    /// Actor-authoritative values for the current Established session. Absent
    /// while down, while the actor query is stale, or before establishment.
    pub negotiated_session: Option<NegotiatedSessionState>,
    /// Private AS removal mode.
    pub remove_private_as: RemovePrivateAs,
    /// Effective canonical inbound path-attribute discard list.
    pub discard_path_attributes: std::sync::Arc<[u8]>,
    /// Whether this eBGP peer is a transparent route-server client.
    pub route_server_client: bool,
    /// RFC 7947 §2.3.2 per-client best-path enabled for this
    /// route-server client.
    pub per_client_best: bool,
    /// ADR-0107 strict-peer `NEXT_HOP` ownership enforcement resolved into the
    /// running transport config.
    pub next_hop_ownership_strict_peer: bool,
    /// Effective RFC 1997 `NO_EXPORT` / `NO_EXPORT_SUBCONFED` interpretation.
    pub interpret_rfc1997: bool,
    /// Effective RFC 8097 origin-validation-state extended-community opt-out.
    pub accept_origin_validation_state: bool,
    /// Effective RFC 7947 / RFC 8195 route-server control-community handling.
    pub rs_control_communities: bool,
    /// Effective RFC 9107 ORR vantage inherited by this running peer.
    pub orr_vantage: Option<IpAddr>,
    /// Locally configured BGP Role, if advertised.
    pub local_role: Option<BgpRole>,
    /// Require a compatible remote BGP Role.
    pub strict_role: bool,
    /// Remote BGP Role advertised in OPEN, if present in the current session.
    pub remote_role: Option<BgpRole>,
    /// True when both sides advertised compatible BGP Roles.
    pub role_negotiated: bool,
    /// Add-Path receive enabled.
    pub add_path_receive: bool,
    /// Add-Path send enabled.
    pub add_path_send: bool,
    /// Maximum paths to advertise per prefix (Add-Path).
    pub add_path_send_max: u32,
    /// Configured Paths-Limit receiver preference.
    pub paths_limit_receive_max: u16,
    /// Peer-advertised Paths-Limit values by family.
    pub peer_paths_limits: Vec<((Afi, Safi), u16)>,
    /// Effective outbound Add-Path cap by family.
    pub effective_add_path_send_limits: Vec<((Afi, Safi), u32)>,
    /// Total UPDATE messages received.
    pub updates_received: u64,
    /// Total UPDATE messages sent.
    pub updates_sent: u64,
    /// Total NOTIFICATION messages received.
    pub notifications_received: u64,
    /// Total NOTIFICATION messages sent.
    pub notifications_sent: u64,
    /// Total BGP messages received, all types (daemon-lifetime;
    /// persists across session flaps and includes KEEPALIVEs).
    pub messages_received: u64,
    /// Total BGP messages sent, all types (daemon-lifetime).
    pub messages_sent: u64,
    /// Whether this iBGP peer is configured as a route-reflector client.
    pub route_reflector_client: bool,
    /// Number of unicast route announcements blocked by RFC 9234 OTC rules.
    pub otc_routes_blocked: u64,
    /// Import policy evaluations that permitted a route.
    pub import_policy_routes_permitted: u64,
    /// Import policy evaluations that denied a route.
    pub import_policy_routes_denied: u64,
    /// Export policy evaluations that permitted a route.
    pub export_policy_routes_permitted: u64,
    /// Export policy evaluations that denied a route.
    pub export_policy_routes_denied: u64,
    /// Number of Established→non-Established transitions.
    pub flap_count: u64,
    /// Seconds since last Established transition (0 if never).
    pub uptime_secs: u64,
    /// Seconds until the next automatic reconnect attempt while the session
    /// waits in Idle after an unplanned teardown (0 when none is pending).
    pub reconnect_in_secs: u64,
    /// Human-readable last error description.
    pub last_error: String,
    /// When `last_error` was recorded, Unix epoch milliseconds; 0 if unknown.
    pub last_error_unix_ms: i64,
    /// Effective transport authentication: plaintext, MD5, or `tcp_ao`.
    /// Protected accepted dynamic sessions derive this from durable live
    /// transport identity rather than a per-neighbor key configuration.
    pub authentication: String,
    /// Query-time TCP-AO inspection snapshot for the currently owned stream,
    /// including `KeyID` validity flags and cumulative verification counters.
    /// Health classification is derived at the protobuf/API boundary.
    pub tcp_ao_info: Option<TcpAoInfoSnapshot>,
    /// Desired/applied ordered TCP-AO rotation generation and actionable failure.
    pub tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus,
    /// True for peers auto-created from a `[[dynamic_neighbors]]` range.
    pub is_dynamic: bool,
    /// Canonical range and peer group that accepted this dynamic peer.
    ///
    /// This is captured at accept time and never recomputed from the current
    /// matcher, so an established session retains truthful provenance after a
    /// range is edited or removed. Static peers are `None`.
    pub accepted_dynamic_range: Option<DynamicRangeTarget>,
    /// True when the per-peer session-state query did not complete in time
    /// (e.g. the session task is parked on TCP write back-pressure). The
    /// `state` field falls back to `Idle` in that case, so consumers that
    /// care about liveness, such as `ListNeighbors` observability, should
    /// treat `stale = true` as "state unknown" rather than as an
    /// authoritative Idle reading.
    pub stale: bool,
    /// Slow-peer flag (LAN-470): the session is alive but its outbound
    /// queue has stayed above the configured backlog threshold for the
    /// configured duration. Clears when the queue drains and on session
    /// teardown.
    pub slow_peer: bool,
    /// The neighbor's session reports nothing to BMP: another BMP-monitored
    /// neighbor held its address when it was admitted, and every collector
    /// sets `on_identity_conflict = "exclude"` (ADR-0142).
    pub bmp_identity_excluded: bool,
    /// ADR-0112 RFC 8212 explicit-policy status for the import direction,
    /// read from the chain installed on this peer.
    pub rfc8212_import_policy: Rfc8212PolicyStatus,
    /// ADR-0112 RFC 8212 explicit-policy status for the export direction.
    pub rfc8212_export_policy: Rfc8212PolicyStatus,
    /// How the configured `remote_asn` matches the peer's OPEN. Reads report
    /// `remote_asn` = 0 for a non-numeric mode.
    pub remote_asn_mode: RemoteAsnMode,
    /// The ASN the peer sent in its OPEN, while a session is Established.
    pub negotiated_remote_asn: Option<u32>,
    /// Set for an interface-only neighbor (ADR-0142): its discovery state
    /// and the address bound to it.
    pub interface_only: Option<InterfaceOnlyState>,
}

impl PeerInfo {
    /// Identity of the peer.
    #[must_use]
    pub fn key(&self) -> PeerKey {
        PeerKey::new(self.address, self.interface.clone(), self.vrf.clone())
    }
}

/// The owner holding a disabled neighbor down. When several hold it, the
/// first of: session crash latch, max-prefix latch, config `admin_down`,
/// operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminDownReason {
    /// A runtime operator disable.
    Operator,
    /// The neighbor's configured `admin_down`.
    ConfigAdminDown,
    /// A max-prefix shutdown latch.
    MaxPrefixLatched,
    /// The latch after repeated session task crashes.
    SessionCrashLatched,
}

/// How a neighbor's `remote_asn` matches the ASN in the peer's OPEN.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RemoteAsnMode {
    /// The configured number (the only mode before ADR-0142).
    #[default]
    Numeric,
    /// Any ASN except the local ASN.
    External,
    /// The local ASN.
    Internal,
}

/// Discovery state of an interface-only neighbor (ADR-0142).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborDiscoveryState {
    /// The interface does not exist.
    InterfaceMissing,
    /// The interface is down.
    LinkDown,
    /// The link is up and no peer address is bound.
    AwaitingDiscovery,
    /// A learned peer address is bound.
    Bound,
}

/// What an interface-only neighbor's row reports beyond an ordinary
/// neighbor's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceOnlyState {
    /// Where discovery stands.
    pub discovery: NeighborDiscoveryState,
    /// The bound IPv6 link-local address, without a scope.
    pub learned_address: Option<std::net::Ipv6Addr>,
}

/// RFC 8212 explicit-policy status for one direction of one session
/// (ADR-0112).
///
/// The wire enum additionally carries `UNSPECIFIED`, which is not producible
/// here: it means "an older daemon left this field empty", and this daemon
/// always answers for a peer it manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rfc8212PolicyStatus {
    /// The verdict cannot be determined. Reserved for the unreachable state
    /// where enforcement governs a direction that has no chain installed at
    /// all — reported rather than rounded to `Present`.
    Unknown,
    /// Enforcement is disabled process-wide, or this session is iBGP.
    NotRequired,
    /// Enforcement applies and explicit operator policy is installed.
    Present,
    /// Enforcement applies and the reserved internal deny is installed.
    Missing,
}

#[cfg(test)]
mod tests {
    /// A filter for a global neighbor must not show events of a neighbor
    /// with the same address in a VRF, and the other way round.
    #[test]
    fn events_of_one_address_stay_with_their_vrf() {
        let address = "192.0.2.1".parse().unwrap();
        let keys = [None, Some("blue"), Some("red")]
            .map(|vrf| super::PeerKey::new(address, None, vrf.map(Into::into)));
        for key in &keys {
            for other in &keys {
                let label = other.label();
                assert_eq!(key.names_event(address, Some(&label)), key == other);
                assert_eq!(
                    super::PeerKey::label_vrf(Some(&label)),
                    other.vrf.as_deref()
                );
            }
        }
        assert!(keys[0].names_event(address, None));
        assert!(!keys[1].names_event(address, None));
        assert_eq!(keys[1].label(), keys[1].rib_endpoint().to_string());
    }

    #[test]
    fn kept_and_failed_members_are_named_up_to_ten() {
        let mut outcome = super::DynamicPeerBounceOutcome {
            kept: (0..10).map(|n| n.to_string()).collect(),
            ..Default::default()
        };
        assert_eq!(outcome.kept_names(), "0, 1, 2, 3, 4, 5, 6, 7, 8, 9");
        outcome.kept.push("10".to_string());
        assert_eq!(
            outcome.kept_names(),
            "0, 1, 2, 3, 4, 5, 6, 7, 8, 9 and 1 more"
        );
        outcome.failures = outcome.kept.clone();
        assert_eq!(
            outcome.failure_list(),
            "0; 1; 2; 3; 4; 5; 6; 7; 8; 9 and 1 more"
        );
    }

    #[test]
    fn runtime_config_snapshot_reply_debug_redacts_toml() {
        let reply = super::RuntimeConfigSnapshotReply {
            toml: "md5_password = \"hunter2-secret\"".to_string(),
            rpol_files: vec!["/etc/rustbgpd/policy.rpol".to_string()],
            rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
        };
        let rendered = format!("{reply:?}");
        assert!(!rendered.contains("hunter2-secret"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("policy.rpol"), "{rendered}");
    }

    #[test]
    fn still_referenced_display_bounds_reference_list_by_bytes_and_count() {
        let short_refs: Vec<String> = (1..=16).map(|i| format!("neighbor 10.0.0.{i}")).collect();
        let short_rendered = super::CatalogMutationError::StillReferenced {
            kind: "peer group",
            name: "edge".into(),
            references: short_refs.clone(),
        }
        .to_string();
        for reference in &short_refs {
            assert!(
                short_rendered.contains(reference),
                "expected all 16 short references, missing {reference:?}"
            );
        }
        assert!(
            !short_rendered.contains(", and "),
            "16 short references must not be truncated: {short_rendered}"
        );

        let long_refs: Vec<String> = (0..16)
            .map(|i| {
                let prefix = format!("g{i:02}-");
                let group = format!("{prefix}{}", "a".repeat(1024 - prefix.len()));
                format!("peer_group {group} import_policy_chain")
            })
            .collect();
        let long_rendered = super::CatalogMutationError::StillReferenced {
            kind: "policy",
            name: "shared".into(),
            references: long_refs.clone(),
        }
        .to_string();
        assert!(
            long_rendered.contains(&long_refs[0]),
            "at least the first whole reference must be shown"
        );
        assert!(
            !long_rendered.contains(&long_refs[1]),
            "second 1 KiB reference must not be added past the 2 KiB budget"
        );
        assert!(
            long_rendered.ends_with(", and 15 more"),
            "omitted count must reflect the remaining 15 references: {long_rendered}"
        );
        let list_part = long_rendered
            .strip_prefix("policy shared is still referenced by ")
            .unwrap()
            .strip_suffix(", and 15 more")
            .unwrap();
        assert!(
            list_part.len() <= super::MAX_DISPLAYED_REFERENCE_BYTES,
            "rendered list ({} bytes) exceeded budget",
            list_part.len()
        );
    }

    #[test]
    fn still_referenced_display_shortens_oversized_multibyte_name_and_first_reference() {
        // 16 KiB of 4-byte UTF-8 characters so byte cutoffs land mid-scalar unless
        // rounded to a character boundary.
        let huge_name = "🔥".repeat(4096);
        assert_eq!(huge_name.len(), 16 * 1024);
        let huge_ref = format!("policy definition {}", "é".repeat(8192));
        assert!(huge_ref.len() > 16 * 1024);
        let err = super::CatalogMutationError::StillReferenced {
            kind: "neighbor set",
            name: huge_name.clone(),
            references: vec![huge_ref.clone(), "neighbor 10.0.0.2 import_policy".into()],
        };
        let rendered = err.to_string();

        // Stored fields remain complete; only the rendered output is shortened.
        if let super::CatalogMutationError::StillReferenced {
            name, references, ..
        } = &err
        {
            assert_eq!(name.len(), huge_name.len());
            assert_eq!(references[0].len(), huge_ref.len());
        }

        let rest = rendered
            .strip_prefix("neighbor set ")
            .expect("prefix matches");
        let (rendered_name, rendered_tail) = rest
            .split_once(" is still referenced by ")
            .expect("separator present");
        assert!(
            rendered_name.ends_with("..."),
            "oversized name must end with ellipsis"
        );
        assert!(
            rendered_name.len() <= super::MAX_DISPLAYED_NAME_BYTES,
            "rendered name ({} bytes) exceeded budget",
            rendered_name.len()
        );

        let rendered_ref = rendered_tail
            .strip_suffix(", and 1 more")
            .expect("second reference must be counted in omitted suffix");
        assert!(
            rendered_ref.ends_with("..."),
            "oversized first reference must end with ellipsis"
        );
        assert!(
            rendered_ref.len() <= super::MAX_DISPLAYED_REFERENCE_BYTES,
            "rendered first reference ({} bytes) exceeded budget",
            rendered_ref.len()
        );
    }

    #[test]
    fn catalog_mutation_from_peer_lifecycle_preserves_not_found_and_invalid() {
        let peer = super::PeerKey::new("10.0.0.1".parse().unwrap(), None, None);
        match super::CatalogMutationError::from(super::PeerLifecycleError::NotFound(peer)) {
            super::CatalogMutationError::NotFound(message) => {
                assert_eq!(message, "peer 10.0.0.1 not found");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        match super::CatalogMutationError::from(super::PeerLifecycleError::InterfaceOnlyNotFound(
            "eth0".into(),
        )) {
            super::CatalogMutationError::NotFound(message) => {
                assert_eq!(message, "no interface-only neighbor on eth0");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        match super::CatalogMutationError::from(super::PeerLifecycleError::Invalid(
            "bad input".into(),
        )) {
            super::CatalogMutationError::Invalid(message) => {
                assert_eq!(message, "bad input");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[tokio::test]
    async fn immediate_persist_ack_accepts_and_reports_write_failure() {
        let (reply, outcome) = tokio::sync::oneshot::channel();
        assert!(super::ConfigPersistAck::Immediate(reply).accept().await);
        assert_eq!(
            outcome.await.unwrap(),
            super::ConfigPersistCommitOutcome::PublishedDurable
        );

        let (reply, outcome) = tokio::sync::oneshot::channel();
        super::ConfigPersistAck::Immediate(reply).fail_write("disk full");
        assert_eq!(
            outcome.await.unwrap(),
            super::ConfigPersistCommitOutcome::NotPublished("disk full".into())
        );
    }
}
