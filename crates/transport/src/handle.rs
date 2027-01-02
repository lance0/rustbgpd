//! Peer session handle and command types.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rustbgpd_bmp::{BmpEvent, BmpMonitorFilter};
use rustbgpd_fsm::SessionState;
use rustbgpd_policy::PolicyChain;
use rustbgpd_rib::update::RetainedRedial;
use rustbgpd_rib::{PeerId, RetainedEnd, RibUpdate};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{Afi, BgpRole, Prefix, Safi};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;

use tracing::Instrument;

use crate::ImportDecisionKey;
use crate::config::TransportConfig;
use crate::error::TransportError;
use crate::session::PeerSession;
use crate::session::import_decision_cache::{AllPathMatchLimitExceeded, ImportExplainReply};
use crate::session::pre_policy::{PrePolicyNextHopSelf, PrePolicyPage, PrePolicyReader};
use crate::session::rejected_routes::RejectedRoutesReply;

/// Why a [`PeerCommand::UpdateImportPolicy`] is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportPolicyInstall {
    /// A forward change. An Established session that did not negotiate Route
    /// Refresh, and does not keep all its input under `retain_pre_policy`,
    /// refuses a chain that differs from the one it holds with
    /// [`PeerCommandError::RouteRefreshUnsupported`], or with
    /// [`PeerCommandError::AwaitingEndOfRib`]: the routes it already
    /// accepted could never be re-evaluated, and every UPDATE judged under
    /// the new chain would stay accepted after a rollback. The check runs in
    /// the session, so no state change between a caller's probe and this
    /// command can slip past it. A session that holds its peer's input
    /// because the RIB has no room for it refuses a change with
    /// [`PeerCommandError::PendingRibAdmission`].
    Change,
    /// Reinstating the chain the manager already records as running
    /// (rollback, compensation, adoption). Never refused for missing Route
    /// Refresh or for held input.
    Restore,
}

impl ImportPolicyInstall {
    /// Whether a session refuses this install: a [`Self::Change`] to a
    /// different chain on an Established session whose routes can be neither
    /// requested again nor replayed from kept input
    /// ([`NegotiatedSessionState::import_replay_available`]).
    #[must_use]
    pub fn refused(self, established: bool, replay_available: bool, changes_chain: bool) -> bool {
        self == Self::Change && established && !replay_available && changes_chain
    }
}

/// What a [`PeerCommand::SendRouteRefresh`] did for its family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefreshAnswer {
    /// The kept routes are evaluated again instead of asking the peer.
    KeptRoutes,
    /// The peer is asked for its routes.
    Requested,
    /// Nothing was sent or replayed: the family is never requested, or the
    /// connection owes no replay for it.
    NothingToSend,
}

/// Error returned by a peer-session command round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCommandError {
    /// The session task exited before accepting the command.
    SessionExited,
    /// The session task accepted the command but dropped the reply channel.
    ReplyDropped,
    /// The command did not complete before the caller's deadline.
    TimedOut {
        /// Stable operation name used in operator-facing error text.
        operation: &'static str,
        /// Deadline that expired.
        deadline: Duration,
    },
    /// The command requires an Established BGP session.
    NotEstablished,
    /// This session, as configured and negotiated, cannot replay outbound.
    ReplayUnsupported(String),
    /// Explicit outbound replay is unavailable now; a repeat can succeed.
    ReplayUnavailable(String),
    /// The peer did not negotiate Route Refresh.
    RouteRefreshUnsupported,
    /// The peer did not negotiate Route Refresh, and routes from before its
    /// graceful restart, which the session does not keep, can still be in the
    /// RIB. A new import policy can be installed from its End-of-RIB on.
    AwaitingEndOfRib,
    /// The requested AFI/SAFI is not negotiated on this session.
    FamilyNotNegotiated {
        /// Address Family Identifier.
        afi: Afi,
        /// Subsequent Address Family Identifier.
        safi: Safi,
    },
    /// The encoded message could not be queued to the session writer.
    SendFailed(String),
    /// Session-side command rejection that does not have a more specific
    /// transport variant yet.
    CommandFailed(String),
    /// The session still holds messages for a full RIB mailbox, and refused
    /// the command before it changed anything. The same command can succeed
    /// once the RIB admits those messages.
    PendingRibAdmission,
    /// A TCP-AO live mutation may have changed the connected socket before
    /// verification failed. The session has already discarded that stream;
    /// the peer manager must reset every sibling collision candidate too.
    TcpAoMutationFailed(String),
    /// Local `RNext` is selected, but the peer has not yet proved bidirectional
    /// successor use. A later identical SIGHUP should observe once again.
    TcpAoAwaitingPeer(String),
}

impl fmt::Display for PeerCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionExited => f.write_str("session task exited"),
            Self::ReplyDropped => f.write_str("session task dropped reply"),
            Self::TimedOut {
                operation,
                deadline,
            } => write!(f, "{operation} timed out after {deadline:?}"),
            Self::ReplayUnsupported(message) | Self::ReplayUnavailable(message) => {
                f.write_str(message)
            }
            Self::NotEstablished => f.write_str("session not Established"),
            Self::RouteRefreshUnsupported => f.write_str("peer lacks Route Refresh capability"),
            Self::AwaitingEndOfRib => {
                f.write_str("the peer has not sent its End-of-RIB; retry the command after it")
            }
            Self::FamilyNotNegotiated { afi, safi } => write!(f, "{afi:?}/{safi:?} not negotiated"),
            Self::SendFailed(error) => write!(f, "send failed: {error}"),
            Self::PendingRibAdmission => {
                f.write_str("session has pending RIB admission; retry the command")
            }
            Self::CommandFailed(error)
            | Self::TcpAoMutationFailed(error)
            | Self::TcpAoAwaitingPeer(error) => f.write_str(error),
        }
    }
}

impl std::error::Error for PeerCommandError {}

/// Error returned by bounded peer-session shutdown.
#[derive(Debug)]
pub enum PeerShutdownError {
    /// Shutdown command delivery or task join did not complete before the
    /// caller's deadline. The session task has been aborted before returning
    /// this error.
    TimedOut {
        /// Stable operation name used in operator-facing error text.
        operation: &'static str,
        /// Deadline that expired.
        deadline: Duration,
    },
    /// The session task joined with an error before the deadline.
    Join(JoinError),
}

impl fmt::Display for PeerShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut {
                operation,
                deadline,
            } => write!(f, "{operation} timed out after {deadline:?}"),
            Self::Join(error) => write!(f, "session task join error: {error}"),
        }
    }
}

impl std::error::Error for PeerShutdownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Join(error) => Some(error),
            Self::TimedOut { .. } => None,
        }
    }
}

/// Role of a session relative to the `PeerManager` entry that owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// The current primary peer session.
    Primary,
    /// A temporary inbound collision candidate.
    InboundCandidate,
}

/// Identity attached to `PeerManager` notifications so stale transitions from
/// a superseded collision candidate cannot mutate the current peer entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdentity {
    /// Peer-manager scoped session generation.
    pub id: u64,
    /// Session role when the handle was spawned.
    pub role: SessionRole,
}

/// Direction of a BGP NOTIFICATION observed by a peer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionNotificationDirection {
    /// The writer accepted the NOTIFICATION, not proof of wire delivery.
    Sent,
    /// The peer sent the NOTIFICATION to rustbgpd.
    Received,
}

/// Bounded, secret-free cause for a locally detected session failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFailureCause {
    /// TCP reader failed with the named stable I/O error kind.
    ReaderIo(std::io::ErrorKind),
    /// TCP writer failed with the named stable I/O error kind.
    WriterIo(std::io::ErrorKind),
    /// The writer task panicked.
    WriterPanicked,
    /// The writer task was cancelled.
    WriterCancelled,
    /// The bounded outbound writer queue saturated.
    OutboundSaturation,
    /// RIB admission stayed blocked past the session's local hold budget.
    RibAdmissionStalled,
    /// A route-bearing envelope omitted its exact export snapshot.
    ExportSnapshotMissing,
    /// An exact export snapshot had an incompatible concrete type.
    ExportSnapshotIncompatible,
    /// An exact export snapshot belonged to another session.
    ExportSnapshotWrongOwner,
    /// Exact export failed after the RIB had committed the update.
    PostCommitInvariant,
}

impl std::fmt::Display for SessionFailureCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReaderIo(kind) => write!(f, "TCP reader I/O failure ({kind:?})"),
            Self::WriterIo(kind) => write!(f, "TCP writer I/O failure ({kind:?})"),
            Self::WriterPanicked => f.write_str("TCP writer task panicked"),
            Self::WriterCancelled => f.write_str("TCP writer task cancelled"),
            Self::OutboundSaturation => f.write_str("outbound writer queue saturated"),
            Self::RibAdmissionStalled => f.write_str("RIB admission stalled past local budget"),
            Self::ExportSnapshotMissing => f.write_str("exact export snapshot missing"),
            Self::ExportSnapshotIncompatible => {
                f.write_str("exact export snapshot type incompatible")
            }
            Self::ExportSnapshotWrongOwner => {
                f.write_str("exact export snapshot owned by another session")
            }
            Self::PostCommitInvariant => f.write_str("post-commit exact export invariant failed"),
        }
    }
}

/// Metadata-only BGP NOTIFICATION event emitted by a peer session for
/// operator-facing observability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNotificationEvent {
    /// Peer-manager scoped session generation.
    pub session_id: u64,
    /// Role at the time of the event, including a committed promotion.
    pub role: SessionRole,
    /// IP address of the remote peer.
    pub peer_addr: IpAddr,
    /// Scope captured before the session can retire.
    pub peer_interface: Option<String>,
    /// The VRF of the neighbor; none for the global table.
    pub vrf: Option<Arc<str>>,
    /// Whether the NOTIFICATION was sent or received.
    pub direction: SessionNotificationDirection,
    /// BGP NOTIFICATION error code.
    pub code: u8,
    /// BGP NOTIFICATION error subcode.
    pub subcode: u8,
    /// Human-readable code/subcode description.
    pub description: String,
    /// RFC 9003 shutdown communication reason, when present.
    pub shutdown_reason: Option<String>,
    /// Bounded local failure cause; present only on locally sent Cease/8.
    pub failure_cause: Option<SessionFailureCause>,
}

impl SessionIdentity {
    /// Default identity for sessions whose caller does not need collision
    /// generation tracking.
    #[must_use]
    pub const fn primary(id: u64) -> Self {
        Self {
            id,
            role: SessionRole::Primary,
        }
    }

    /// Identity for a live inbound collision candidate.
    #[must_use]
    pub const fn inbound_candidate(id: u64) -> Self {
        Self {
            id,
            role: SessionRole::InboundCandidate,
        }
    }
}

impl Default for SessionIdentity {
    fn default() -> Self {
        Self::primary(0)
    }
}

/// Settles a command between the session and the caller waiting for its reply.
/// Whichever side claims it first decides: a session that claims it acts and
/// replies synchronously in that turn; a caller whose wait ended claims it to
/// withdraw the command, so a session that reaches it later does nothing. A
/// reply timeout then proves the command never acts.
#[derive(Clone, Debug, Default)]
pub struct CommandTicket(Arc<AtomicBool>);

impl CommandTicket {
    /// Claim the ticket; `true` for the first claimant only.
    #[must_use]
    pub fn claim(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Whether either side has claimed the ticket. This only looks: a session
    /// decides a command by claiming its ticket when it dispatches it.
    pub(crate) fn is_claimed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// See [`PeerHandle::owed_import_refresh`].
#[derive(Debug, Default)]
pub struct OwedImportRefresh {
    wake: Notify,
    every_family: AtomicBool,
}

impl OwedImportRefresh {
    /// Fill the slot. `every_family` also refreshes every negotiated family
    /// when the kept routes can be re-evaluated locally. That is for a policy
    /// or dataset change whose own refresh is still owed: input kept for
    /// validation lacks the routes that were rejected whatever their
    /// validation state.
    pub fn ask(&self, every_family: bool) {
        if every_family {
            self.every_family.store(true, Ordering::Release);
        }
        self.wake.notify_one();
    }

    /// Wait until the slot is filled, and empty it. Returns `every_family`.
    pub(crate) async fn asked(&self) -> bool {
        self.wake.notified().await;
        self.every_family.swap(false, Ordering::AcqRel)
    }

    /// Empty the slot. Returns its `every_family`, or `None` if it was empty.
    #[must_use]
    pub fn take(&self) -> Option<bool> {
        let filled = std::pin::pin!(self.wake.notified()).enable();
        filled.then(|| self.every_family.swap(false, Ordering::AcqRel))
    }
}

/// Lossless notifications sent from a peer session to the `PeerManager` for
/// TCP collision coordination.
///
/// This path is intentionally unbounded so collision decisions never block or
/// drop. High-volume operator lifecycle events use
/// [`SessionLifecycleNotification`] instead.
#[derive(Debug)]
pub enum SessionNotification {
    /// Session received a valid OPEN and transitioned to `OpenConfirm`.
    OpenReceived {
        /// Peer-manager scoped session generation.
        session_id: u64,
        /// Role the session had when spawned.
        role: SessionRole,
        /// IP address of the remote peer.
        peer_addr: IpAddr,
        /// Router ID from the peer's OPEN message.
        remote_router_id: Ipv4Addr,
        /// Peer ASN from OPEN negotiation, including a four-octet capability.
        peer_asn: u32,
        /// Whether the OPEN carried the Graceful Restart capability (RFC 4724
        /// §3), whatever its Restart State bit and families.
        graceful_restart: bool,
    },
    /// Session fell back to Idle.
    BackToIdle {
        /// Peer-manager scoped session generation.
        session_id: u64,
        /// Role the session had when spawned.
        role: SessionRole,
        /// IP address of the remote peer.
        peer_addr: IpAddr,
    },
    /// The session crossed a configured inbound max-prefix bound.
    ///
    /// This uses the lossless collision-coordination lane because the peer
    /// manager must latch every breached session administratively down before
    /// any passive or collision path can re-establish it. `session_id` fences
    /// a delayed notification; `role` is diagnostic because a promoted
    /// candidate retains its original spawn role.
    MaxPrefixExceeded {
        /// Peer-manager scoped session generation.
        session_id: u64,
        /// Role the session had when the bound was crossed.
        role: SessionRole,
        /// IP address of the remote peer.
        peer_addr: IpAddr,
        /// Count that crossed the bound: prefixes for ordinary limits, or
        /// retained identities for one prefix when `path_limit` is true.
        count: usize,
        /// Configured maximum that was crossed.
        bound: u32,
        /// Violating family for a per-family limit; `None` for the aggregate.
        family: Option<(Afi, Safi)>,
        /// The crossed bound was the pre-policy `max_prefixes_received_*`
        /// limit, so `count` is announced (accepted plus rejected) prefixes.
        received: bool,
        /// This was the per-prefix Add-Path receive cap rather than a
        /// unique-prefix bound. The family and bound remain available for
        /// the same administrative latch and Cease/1 recovery contract.
        path_limit: bool,
    },
    /// Usage crossed one scope's max-prefix warning threshold. Emitted once
    /// per crossing; the session keeps running and nothing is latched.
    MaxPrefixWarning {
        /// Peer-manager scoped session generation.
        session_id: u64,
        /// Role the session had when the threshold was crossed.
        role: SessionRole,
        /// IP address of the remote peer.
        peer_addr: IpAddr,
        /// `aggregate` or the bound's canonical family label, as on the
        /// `bgp_max_prefix_*` metrics.
        family: &'static str,
        /// `accepted` (counted after import policy) or `received` (before).
        stage: &'static str,
        /// Usage that crossed the threshold.
        usage: usize,
        /// Configured bound for the scope.
        bound: u32,
        /// Threshold percentage that was crossed.
        percent: u8,
        /// Crossings this notification stands for, at least one. A crossing
        /// while an earlier one for the same scope is still queued adds to
        /// that one instead of queueing another; the other fields describe
        /// the first.
        crossings: u64,
    },
    /// The session task ended without a shutdown request: it panicked, or
    /// its run loop returned an error. The task sends this after the
    /// session's drop has queued its RIB and BMP hand-off. A task canceled
    /// by an abort sends nothing: whoever aborted it already owns it. No run
    /// loop path returns an error today; one that does later is a crash
    /// here, not a silent stop.
    TaskExited {
        /// Peer-manager scoped session generation.
        session_id: u64,
        /// Role the session had when spawned.
        role: SessionRole,
        /// IP address of the remote peer.
        peer_addr: IpAddr,
        /// `panicked`, or the run loop's error.
        cause: String,
    },
}

/// Reports a session task that ends without a shutdown request as a
/// [`SessionNotification::TaskExited`]. Create it before the session, so the
/// session's drop runs first, and pass the run loop's result to
/// [`Self::finish`]. Dropping it while unwinding reports a panic; dropping
/// it otherwise (a canceled task) reports nothing.
#[doc(hidden)]
#[derive(Debug)]
pub struct SessionTaskExitNotice {
    notify: Option<SessionNotificationSender>,
    identity: SessionIdentity,
    peer_addr: IpAddr,
}

impl SessionTaskExitNotice {
    /// Watch one session task. Without a sender it reports nothing.
    #[must_use]
    pub fn new(
        notify: Option<SessionNotificationSender>,
        identity: SessionIdentity,
        peer_addr: IpAddr,
    ) -> Self {
        Self {
            notify,
            identity,
            peer_addr,
        }
    }

    /// The run loop returned: report an error, then pass the result on.
    ///
    /// # Errors
    ///
    /// Returns the run loop's own error unchanged.
    pub fn finish(mut self, result: Result<(), TransportError>) -> Result<(), TransportError> {
        if let Err(error) = &result {
            self.send(error.to_string());
        }
        self.notify = None;
        result
    }

    fn send(&mut self, cause: String) {
        if let Some(notify) = self.notify.take() {
            let _ = notify.send(SessionNotification::TaskExited {
                session_id: self.identity.id,
                role: self.identity.role,
                peer_addr: self.peer_addr,
                cause,
            });
        }
    }
}

impl Drop for SessionTaskExitNotice {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.send("panicked".to_owned());
        }
    }
}

/// Release accounting with the queued value, including when Tokio destroys it
/// after receiver cleanup races with an already-admitted synchronous send.
/// A coalesced warning also carries its scope's pending-crossing count.
#[derive(Debug)]
struct SessionNotificationReservation(BgpMetrics, Option<MaxPrefixWarningCrossings>);

impl Drop for SessionNotificationReservation {
    fn drop(&mut self) {
        self.0.release_session_notification();
    }
}

/// One session scope's max-prefix warning crossings not yet received by the
/// peer manager. Nonzero while that scope's warning is queued.
#[derive(Debug, Clone, Default)]
pub(crate) struct MaxPrefixWarningCrossings(Arc<AtomicU64>);

/// Lossless, nonblocking sender for peer-session coordination notifications.
#[derive(Debug, Clone)]
pub struct SessionNotificationSender {
    inner: mpsc::UnboundedSender<(SessionNotification, SessionNotificationReservation)>,
    metrics: BgpMetrics,
}

impl SessionNotificationSender {
    /// Send exactly one notification while accounting for its outstanding lifetime.
    ///
    /// # Errors
    ///
    /// Returns the original notification when the receiver is closed.
    pub fn send(
        &self,
        notification: SessionNotification,
    ) -> Result<(), mpsc::error::SendError<SessionNotification>> {
        self.send_with(notification, None)
    }

    /// Send a [`SessionNotification::MaxPrefixWarning`] unless one for the
    /// same scope is still queued, in which case the crossing is added to
    /// that one. At most one warning per scope is queued.
    ///
    /// A closed receiver dropped whatever was queued, so a crossing then
    /// tries to send and reports the failure rather than adding to a warning
    /// nobody will receive.
    pub(crate) fn send_max_prefix_warning(
        &self,
        notification: SessionNotification,
        crossings: &MaxPrefixWarningCrossings,
    ) -> Result<(), mpsc::error::SendError<SessionNotification>> {
        if crossings.0.fetch_add(1, Ordering::AcqRel) > 0 && !self.inner.is_closed() {
            return Ok(());
        }
        // A failed send leaves the count nonzero; the channel stays closed,
        // so every later crossing still reaches this send.
        self.send_with(notification, Some(crossings.clone()))
    }

    fn send_with(
        &self,
        notification: SessionNotification,
        crossings: Option<MaxPrefixWarningCrossings>,
    ) -> Result<(), mpsc::error::SendError<SessionNotification>> {
        self.metrics.reserve_session_notification();
        self.inner
            .send((
                notification,
                SessionNotificationReservation(self.metrics.clone(), crossings),
            ))
            .map_err(|error| mpsc::error::SendError(error.0.0))
    }
}

/// A dequeued notification, with a coalesced warning's crossing count taken
/// so the scope's next crossing queues a new one.
fn dequeued(
    (mut notification, reservation): (SessionNotification, SessionNotificationReservation),
) -> SessionNotification {
    if let (Some(pending), SessionNotification::MaxPrefixWarning { crossings, .. }) =
        (&reservation.1, &mut notification)
    {
        *crossings = pending.0.swap(0, Ordering::AcqRel).max(1);
    }
    notification
}

/// Receiver half of the lossless session-notification channel.
#[derive(Debug)]
pub struct SessionNotificationReceiver {
    inner: mpsc::UnboundedReceiver<(SessionNotification, SessionNotificationReservation)>,
}

impl SessionNotificationReceiver {
    /// Snapshot the number of notices already queued for one finite drain.
    #[doc(hidden)]
    #[must_use]
    pub fn ready_count(&self) -> usize {
        self.inner.len()
    }

    /// Receive one notification, releasing its reservation only after dequeue.
    pub async fn recv(&mut self) -> Option<SessionNotification> {
        self.inner.recv().await.map(dequeued)
    }

    /// Try to receive one notification without waiting.
    ///
    /// # Errors
    ///
    /// Returns `Empty` when no notification is queued and `Disconnected` when
    /// every sender has closed and the queue is drained.
    pub fn try_recv(&mut self) -> Result<SessionNotification, mpsc::error::TryRecvError> {
        self.inner.try_recv().map(dequeued)
    }
}

/// The `peer` span a session runs in. An interface-only neighbor also
/// records `peer = interface:<name>`, its stable label, so a per-neighbor
/// log level keyed by that label applies whatever address the neighbor
/// binds. So does a neighbor in a VRF, whose address another table can have
/// too. For other neighbors the field stays empty and is not logged.
#[must_use]
pub fn peer_session_span(config: &TransportConfig) -> tracing::Span {
    let span = tracing::info_span!(
        "peer",
        peer_addr = %config.remote_addr.ip(),
        remote_asn = config.peer.remote_asn,
        peer_group = %config.peer_group.as_deref().unwrap_or_default(),
        peer = tracing::field::Empty,
    );
    if config.interface_only || config.vrf.is_some() {
        span.record("peer", tracing::field::display(config.peer_label()));
    }
    span
}

/// Create the intentionally unbounded lossless session-notification lane.
#[must_use]
pub fn session_notification_channel(
    metrics: BgpMetrics,
) -> (SessionNotificationSender, SessionNotificationReceiver) {
    // Unbounded: a bounded `send().await` from a session would deadlock with
    // the peer manager's synchronous `QueryState` during collision
    // resolution. Per session: one max-prefix breach (which latches the
    // session down) and at most one queued warning per max-prefix scope,
    // which counts any crossings made while it waits
    // (`send_max_prefix_warning`), are bounded by state. The OpenConfirm and
    // BackToIdle notifications are bounded by rate instead: one pair per
    // FSM cycle, and a session waits for its connect-retry time (5 s unless
    // configured, at least 1 s) before its next cycle, so they accumulate
    // only while the peer manager is stalled. The reservation accounting exports the queued depth's
    // high-water mark.
    let (sender, receiver) = mpsc::unbounded_channel();
    (
        SessionNotificationSender {
            inner: sender,
            metrics,
        },
        SessionNotificationReceiver { inner: receiver },
    )
}

/// Bounded lifecycle notification sent from a peer session to `PeerManager`.
///
/// These events back operator-facing streams such as
/// `EventService.WatchEvents`. They may be dropped under sustained churn rather
/// than allowing observability traffic to grow the lossless collision channel.
#[derive(Debug)]
pub enum SessionLifecycleNotification {
    /// FSM transition (including re-entry), or a promotion snapshot.
    StateChanged {
        /// Peer-manager scoped session generation.
        session_id: u64,
        /// Role at the time of the event, including a committed promotion.
        role: SessionRole,
        /// IP address of the remote peer.
        peer_addr: IpAddr,
        /// Peer's ASN learned from OPEN negotiation, if available.
        peer_asn: Option<u32>,
        /// Previous FSM state, absent only for a promotion snapshot.
        old: Option<SessionState>,
        /// New FSM state.
        new: SessionState,
        /// Bounded teardown cause captured when this transition left
        /// `Established`: the sent or received NOTIFICATION (with any valid
        /// RFC 9003 shutdown communication), a transport cause, or
        /// `closed without NOTIFICATION`. `None` for every other transition.
        teardown_cause: Option<String>,
    },
}

/// Inbound admission settings that must move with a changed import chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportLimits {
    /// Aggregate accepted prefixes.
    pub max_prefixes: Option<u32>,
    /// Accepted IPv4 unicast prefixes.
    pub max_prefixes_ipv4: Option<u32>,
    /// Accepted IPv6 unicast prefixes.
    pub max_prefixes_ipv6: Option<u32>,
    /// Received IPv4 unicast prefixes, before policy.
    pub max_prefixes_received_ipv4: Option<u32>,
    /// Received IPv6 unicast prefixes, before policy.
    pub max_prefixes_received_ipv6: Option<u32>,
    /// Accepted non-unicast prefixes.
    pub max_prefixes_family: crate::config::FamilyPrefixLimits,
    /// Response to a crossed bound.
    pub max_prefix_action: crate::config::MaxPrefixAction,
    /// Warning threshold percentage.
    pub max_prefix_warning_percent: Option<u8>,
}

impl From<&TransportConfig> for ImportLimits {
    fn from(config: &TransportConfig) -> Self {
        Self {
            max_prefixes: config.max_prefixes,
            max_prefixes_ipv4: config.max_prefixes_ipv4,
            max_prefixes_ipv6: config.max_prefixes_ipv6,
            max_prefixes_received_ipv4: config.max_prefixes_received_ipv4,
            max_prefixes_received_ipv6: config.max_prefixes_received_ipv6,
            max_prefixes_family: config.max_prefixes_family,
            max_prefix_action: config.max_prefix_action,
            max_prefix_warning_percent: config.max_prefix_warning_percent,
        }
    }
}

impl ImportLimits {
    /// Keep session and peer-manager configuration in sync at acknowledgement.
    pub fn apply(self, config: &mut TransportConfig) {
        config.max_prefixes = self.max_prefixes;
        config.max_prefixes_ipv4 = self.max_prefixes_ipv4;
        config.max_prefixes_ipv6 = self.max_prefixes_ipv6;
        config.max_prefixes_received_ipv4 = self.max_prefixes_received_ipv4;
        config.max_prefixes_received_ipv6 = self.max_prefixes_received_ipv6;
        config.max_prefixes_family = self.max_prefixes_family;
        config.max_prefix_action = self.max_prefix_action;
        config.max_prefix_warning_percent = self.max_prefix_warning_percent;
    }

    /// The `(family, stage)` label pairs of every configured inbound
    /// max-prefix bound, for reconciling event series before enforcement.
    pub fn configured_max_prefix_bounds(
        &self,
    ) -> impl Iterator<Item = (&'static str, &'static str)> + Clone + '_ {
        use crate::session::MaxPrefixScope as Scope;
        Scope::ALL.into_iter().filter_map(|scope| {
            let bound = match scope {
                Scope::Aggregate => self.max_prefixes,
                Scope::Ipv4 => self.max_prefixes_ipv4,
                Scope::Ipv6 => self.max_prefixes_ipv6,
                Scope::Ipv4Received => self.max_prefixes_received_ipv4,
                Scope::Ipv6Received => self.max_prefixes_received_ipv6,
                Scope::Family(family) => self.max_prefixes_family.get(family),
            };
            bound.map(|_| (scope.family_label(), scope.stage()))
        })
    }
}

/// Runtime knobs applied to an established peer without restarting its session.
#[derive(Debug)]
pub struct PeerRuntimeConfigUpdate {
    /// Maximum prefixes accepted before Cease/1 (None = unlimited). Lowering
    /// this aggregate limit retains its historical next-UPDATE enforcement.
    pub max_prefixes: Option<u32>,
    /// Independent IPv4-unicast prefix limit (ADR-0108). Lowering below the
    /// current count enforces immediately on apply.
    pub max_prefixes_ipv4: Option<u32>,
    /// Independent IPv6-unicast prefix limit (ADR-0108). Lowering below the
    /// current count enforces immediately on apply.
    pub max_prefixes_ipv6: Option<u32>,
    /// Pre-policy IPv4-unicast received-prefix limit (ADR-0108 amendment).
    /// Enabling it on a live session requests a route refresh so already
    /// rejected announcements are recounted; lowering enforces immediately.
    pub max_prefixes_received_ipv4: Option<u32>,
    /// IPv6-unicast sibling of `max_prefixes_received_ipv4`.
    pub max_prefixes_received_ipv6: Option<u32>,
    /// Non-unicast per-family accepted bounds. Lowering one below the
    /// family's current count enforces immediately on apply.
    pub max_prefixes_family: crate::config::FamilyPrefixLimits,
    /// Response to a crossed bound; switching to `Shutdown` re-evaluates
    /// every bound immediately.
    pub max_prefix_action: crate::config::MaxPrefixAction,
    /// Warning threshold percentage; see `TransportConfig`.
    pub max_prefix_warning_percent: Option<u8>,
    /// Stale-route retention after peer restart (seconds).
    pub gr_stale_routes_time: u64,
    /// Upper bound on the peer-advertised GR Restart Time.
    pub gr_peer_restart_time_max: u16,
    /// Explicit IPv6 next-hop for eBGP (None = derive from socket).
    pub local_ipv6_nexthop: Option<std::net::Ipv6Addr>,
    /// Private AS removal mode for outbound `AS_PATH`.
    pub remove_private_as: crate::config::RemovePrivateAs,
    /// Retain pre-policy unicast input; see `TransportConfig`. Enabling it on
    /// a live session requests the enhanced route refresh that completes it.
    pub retain_pre_policy: bool,
}

/// Why a peer is leaving for good (RFC 4486 §4).
#[derive(Debug)]
pub enum FinalStop {
    /// Administrative Shutdown, with optional encoded RFC 9003 communication.
    Disable(Option<Bytes>),
    /// Peer De-configured. This subcode carries no shutdown communication.
    PeerDeconfigured,
}

/// Commands sent to a running peer session.
#[derive(Debug)]
pub enum PeerCommand {
    /// Start the BGP session (`ManualStart`). In Idle, an operator start also
    /// clears the NOTIFICATION reconnect-backoff streak. In Established it
    /// only lifts a BFD admission hold on the next dial.
    Start,
    /// Start a session that replaces this peer's previous one with an accepted
    /// inbound connection. The previous session's NOTIFICATION streak carries
    /// over, so a neighbor that keeps reconnecting inbound still escalates.
    StartInbound {
        /// The replaced session's NOTIFICATION error count.
        notification_idle_failures: u32,
    },
    /// Tear down the session for good (`ManualStop`): a disable or a
    /// deletion. When the peer negotiated the RFC 8538 N bit the Cease goes out
    /// as a Hard Reset, and routes retained from an earlier session loss are
    /// purged, so neither side keeps the other's routes.
    Stop {
        /// Selects the Cease subcode and any shutdown communication.
        reason: FinalStop,
    },
    /// [`Self::Stop`] for a peer expected to reconnect at once, such as a
    /// dynamic peer bounced onto new peer-group configuration: a plain
    /// Cease/Administrative Shutdown, so both sides may retain routes under
    /// Notification Graceful Restart.
    StopForReconnect {
        /// Shutdown communication reason (pre-encoded), or None.
        reason: Option<Bytes>,
    },
    /// Stop new attempts and handshakes, but preserve an Established session.
    BfdWithhold,
    /// Tear down an established session because BFD transitioned to Down.
    BfdDown,
    /// Fast external failover: the kernel link state changed. The session
    /// re-reads the current [`crate::LinkSnapshot`] and, only if the interface
    /// carrying its own connection is down now, closes it locally without a
    /// NOTIFICATION and without Graceful Restart retention (or purges routes
    /// it retained from a lost connection on that interface). The session
    /// stays administratively up and reconnects normally.
    CheckLinks,
    /// Shut down the task entirely.
    Shutdown,
    /// [`Self::Shutdown`] for a prepared restart: an Established session
    /// whose peer keeps our routes only when the connection ends without a
    /// NOTIFICATION sends what is queued and closes that way. Any other
    /// session stops as for [`Self::Shutdown`].
    ShutdownForRestart,
    /// Shut down the task for a replacement that re-adds the peer under the
    /// same RIB slot. The actor first ends GR/LLGR retention an earlier
    /// connection left behind, against that retention's own session id, and
    /// then stops like [`Self::Stop`] when `hard_reset` is set (a
    /// replacement that disables the peer) or [`Self::Shutdown`] otherwise.
    /// Retention this stop itself creates — the session was Established and
    /// not hard-reset when it arrived — is not earlier retention and
    /// survives to the replacement. `purged` fires once that earlier
    /// retention is queued for the RIB, before any stop action; a caller
    /// whose receiver never fires knows the actor did not reach it.
    ShutdownForReplacement {
        /// Shutdown communication for a replacement that disables the peer.
        reason: Option<Bytes>,
        /// Whether the stop keeps neither side's routes (a disable).
        hard_reset: bool,
        /// Sent once earlier retention is enqueued.
        purged: oneshot::Sender<()>,
    },
    /// Tear down the task with an administrative reset that cannot retain
    /// stale routes under Graceful Restart.
    PurgeReset,
    /// Operator session reset: send Cease/Administrative Reset with the
    /// optional RFC 9003 shutdown communication and close TCP. The session
    /// actor returns to its normal reconnect path; its owner decides whether
    /// to retain it. Administrative state is untouched.
    AdministrativeReset {
        /// Shutdown communication reason (pre-encoded), or None.
        reason: Option<Bytes>,
    },
    /// Reset only the captured EVPN outbound connection. A reconnect changes
    /// the token even when the session actor retains its generation ID.
    ResetEvpnRecoverySession {
        /// Connection token and bounded resource-exhaustion evidence.
        request: rustbgpd_rib::EvpnRecoveryReset,
        /// Receipt for actual guarded execution, including refusal.
        reply: oneshot::Sender<rustbgpd_rib::EvpnRecoveryResetOutcome>,
    },
    /// Query the current session state.
    QueryState {
        /// Oneshot channel to receive the session state snapshot.
        reply: oneshot::Sender<PeerSessionState>,
    },
    /// Ask a down actor for an ordered observation of its RIB registration and rows.
    ConfirmDownImport {
        /// Dropped if the actor cannot establish FIFO order.
        reply: oneshot::Sender<rustbgpd_rib::ImportRollbackTeardown>,
    },
    /// Query the negotiated identity needed by a coordinated warm checkpoint.
    /// This is separate from operator state so checkpoint-only fields do not
    /// silently become a public API contract.
    QueryWarmCheckpointState {
        /// Oneshot channel to receive one actor-consistent negotiation view.
        reply: oneshot::Sender<WarmCheckpointSessionState>,
    },
    /// Schedule an explicit complete IPv4/IPv6 unicast wire replay.
    ReplayOutbound {
        /// Scheduling acknowledgement; terminal BMP `EoRs` certify completion.
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Switch this session's BMP event channel and monitored route views.
    SetBmpViews {
        /// BMP event sender, or `None` to stop BMP emission.
        tx: Option<mpsc::Sender<BmpEvent>>,
        /// Union of route-monitoring views selected by configured collectors.
        filter: BmpMonitorFilter,
        /// Result of applying the swap and queuing any live RIB context.
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Send a ROUTE-REFRESH message to the peer (RFC 2918).
    SendRouteRefresh {
        /// Address Family Identifier.
        afi: Afi,
        /// Subsequent Address Family Identifier.
        safi: Safi,
        /// Import policy or its data changed: run the input
        /// `retain_pre_policy` keeps through it again instead, if that covers
        /// the family. False asks the peer in any case.
        replay_retained: bool,
        /// The import policy changed: do nothing for a family that this
        /// connection doesn't owe a replay. It started under the installed
        /// chain, or has replayed the family since.
        only_if_owed: bool,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
        /// Reply with what settled the family.
        reply: oneshot::Sender<Result<RefreshAnswer, PeerCommandError>>,
    },
    /// RFC 9324: a validation snapshot changed. The session answers at once
    /// whether it can re-evaluate locally, then replays the affected
    /// retained routes through its inbound path.
    RevalidateImport {
        /// What changed.
        delta: ValidationDelta,
        /// The session's answer, sent before the re-evaluation runs.
        reply: oneshot::Sender<ImportRevalidation>,
    },
    /// Replace the import policy chain for future inbound UPDATE processing.
    UpdateImportPolicy {
        /// New effective import policy chain (`None` = permit-all).
        policy: Option<Box<PolicyChain>>,
        /// Changed limits for this same install, including compensation.
        limits: Option<Box<ImportLimits>>,
        /// Whether this is a change the session may refuse.
        install: ImportPolicyInstall,
        /// Decides between the session and a caller whose deadline passed.
        ticket: CommandTicket,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// End GR/LLGR retention an acknowledged forward import change owes: the
    /// retention that predated an install made while the session was not
    /// Established, or the one an uncommitted Established install left when
    /// its connection ended before the change committed. A committed
    /// Established install instead withholds retention at the connection's
    /// own end while its replay is owed, so it never needs this command.
    /// The peer manager sends this only after the whole
    /// policy transaction committed, through this session's ordered queue:
    /// the session's own earlier RIB messages, including a
    /// `PeerGracefulRestart` still held in its backlog, reach the RIB ahead
    /// of the end. A redial requires the RIB's selective end receipt.
    PurgeImportRetention {
        /// An owner-checked down end needs only ordered admission.
        reply: oneshot::Sender<Result<Option<oneshot::Receiver<RetainedEnd>>, PeerCommandError>>,
    },
    /// A dynamic member ended before the manager processed its idle notice.
    /// Order the committed withdrawal behind that end. Only the RIB can
    /// acknowledge it; dropping the reply leaves settlement unconfirmed.
    EndRetainedThrough {
        /// The exact registration and supplier captured at commit.
        peer: rustbgpd_rib::PeerId,
        /// This actor's session id.
        through: u64,
        /// Forwarded intact to the RIB.
        reply: oneshot::Sender<rustbgpd_rib::RetainedEnd>,
    },
    /// Replace the export policy chain used on future `PeerUp` registration
    /// and by the accepting live session during collision recovery. The
    /// session answers at once; its report to the RIB may still wait for
    /// room.
    UpdateExportPolicy {
        /// New effective export policy chain (`None` = permit-all).
        policy: Option<Box<PolicyChain>>,
        /// Decides between the session and a caller whose deadline passed.
        ticket: CommandTicket,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Hot-apply reload-matrix `live` per-session runtime knobs without
    /// tearing the session task down (LAN-341). Every carried field is
    /// re-read from the session config on each evaluation (inbound UPDATE
    /// for `max_prefixes`, outbound emission for `local_ipv6_nexthop` /
    /// `remove_private_as`, GR peer-down for `gr_stale_routes_time` and
    /// `gr_peer_restart_time_max`), so
    /// the swap takes effect on the next evaluation.
    UpdateRuntimeConfig {
        /// Runtime configuration carried out of the inline command envelope.
        config: Box<PeerRuntimeConfigUpdate>,
        /// Whether a session that holds its peer's input may refuse the
        /// update. False for a restore, and for an update that follows a
        /// policy step the session accepted in the same edit: refusing
        /// either would leave the edit half applied.
        refusable: bool,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
        /// Whether this update queued an IPv6 family unlock and no other
        /// sendable family's wire form requires a refresh.
        reply: oneshot::Sender<Result<bool, PeerCommandError>>,
    },
    /// Install the add-only portion of one immutable TCP-AO generation on the
    /// currently owned connected socket, then advance future active-open
    /// configuration. Current/RNext and existing MKTs are untouched.
    ApplyTcpAoAddOnly {
        desired: Box<crate::TcpAoSessionGeneration>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Validate a desired add-only generation against this session's current
    /// immutable owner inventory without mutating its socket or configuration.
    PreflightTcpAoAddOnly {
        desired: Box<crate::TcpAoSessionGeneration>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Validate exact unchanged inventory and explicit owner selection before
    /// any local `RNext` mutation.
    PreflightTcpAoSelection {
        desired: Box<crate::config::TcpAoSessionSelection>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Select the already-installed successor as local `RNext` once.
    ApplyTcpAoSelection {
        desired: Box<crate::config::TcpAoSessionSelection>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Observe peer-driven successor use once without polling.
    ObserveTcpAoSelection {
        desired: Box<crate::config::TcpAoSessionSelection>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Commit declaration-only preferred/deprecated metadata after the whole
    /// cohort has passed observation.
    CommitTcpAoSelection {
        desired: Box<crate::config::TcpAoSessionSelection>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Validate an exact current-to-survivor deletion without mutating the
    /// currently owned connected socket.
    PreflightTcpAoDelete {
        desired: Box<crate::TcpAoSessionDeletion>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Delete deprecated, unselected MKTs from the currently owned connected
    /// socket and advance future active-open configuration.
    ApplyTcpAoDelete {
        desired: Box<crate::TcpAoSessionDeletion>,
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Discard this session's connected stream after any sibling may have
    /// partially mutated the immutable TCP-AO generation.
    ResetTcpAoAfterFailedMutation {
        desired_generation: crate::TcpAoRotationGeneration,
        reply: oneshot::Sender<()>,
    },
    /// RFC 8326 graceful-shutdown initiator: toggle attaching the
    /// `GRACEFUL_SHUTDOWN` community to outbound updates from this
    /// session. Receiver behavior on the *other* side of the session
    /// is what makes this useful — they de-prefer paths carrying the
    /// community ahead of planned maintenance.
    UpdateGracefulShutdown {
        /// `true` attaches the community; `false` clears it.
        enabled: bool,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
        /// Reply channel for success/failure.
        reply: oneshot::Sender<Result<(), PeerCommandError>>,
    },
    /// Transfer ownership of shared max-prefix capacity gauges to a promoted
    /// inbound collision candidate after the old primary has quiesced.
    ActivateMaxPrefixMetrics {
        /// The retiring primary's NOTIFICATION streak, carried into the
        /// promoted session (the larger of the two is kept).
        notification_idle_failures: u32,
        /// Acknowledges that actor ownership is active and any Established
        /// snapshot has been published.
        reply: oneshot::Sender<()>,
    },
    /// Reserve an inbound collision candidate for promotion before the
    /// manager retires the primary. Replies `true` when the candidate still
    /// has its connection; a candidate waiting for its verdict stops the
    /// verdict close and keeps holding its KEEPALIVE until
    /// [`Self::ActivateMaxPrefixMetrics`]. `false` means it already fell to
    /// Idle, so the manager keeps the primary.
    ClaimCollisionPromotion {
        /// Whether the candidate was reserved.
        reply: oneshot::Sender<bool>,
    },
    /// Shut the task down unless its session is Established, deciding in one
    /// actor turn so no KEEPALIVE can land between the check and the
    /// shutdown. Replies `Ok(false)` and keeps running when Established;
    /// otherwise replies `Ok(true)` and ends exactly as [`Self::Shutdown`]
    /// would for a session that is not Established, so it can never establish.
    /// While RIB admission is held, a retirement is refused before it happens.
    ShutdownUnlessEstablished {
        /// Whether the task was shut down, or why retirement was refused.
        reply: oneshot::Sender<Result<bool, PeerCommandError>>,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
    },
    /// Like [`Self::ShutdownUnlessEstablished`], but also keeps a session in
    /// `OpenSent` or `OpenConfirm`: only an Idle, Connect or Active session,
    /// with no connection past TCP, is shut down.
    ShutdownUnlessConnected {
        /// Whether the task was shut down, or why retirement was refused.
        reply: oneshot::Sender<Result<bool, PeerCommandError>>,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
    },
    /// Collision resolution: send Cease/7 NOTIFICATION and tear down.
    CollisionDump,
    /// [`Self::CollisionDump`] unless the session is Established, deciding in
    /// one actor turn so no KEEPALIVE can land between the check and the
    /// dump. RFC 4271 §6.8: an Established connection wins a collision, so a
    /// primary that established while the manager resolved the collision is
    /// kept. Replies `Ok(false)` and keeps running when Established; otherwise
    /// replies `Ok(true)` and ends as [`Self::CollisionDump`] does, also
    /// while RIB admission is held: the held messages are still delivered,
    /// after the reply.
    CollisionDumpUnlessEstablished {
        /// Whether the session was dumped.
        reply: oneshot::Sender<Result<bool, PeerCommandError>>,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
    },
    /// RFC 4724 §4.2: the peer opened a new connection while this session
    /// is still Established, which marks the old connection as terminated.
    /// When the session is Established and the peer negotiated Graceful
    /// Restart for at least one family, it closes the connection without a
    /// NOTIFICATION and runs the TCP failure, so the RIB retains the peer's
    /// routes stale exactly as for a lost connection; it then ends as
    /// [`Self::ShutdownUnlessEstablished`] does and replies `Ok(true)`.
    /// Otherwise it replies `Ok(false)` and keeps running. Decided in one
    /// actor turn. While RIB admission is held, a close is refused before it
    /// happens.
    CloseForGracefulRestart {
        /// Whether the connection was closed, or why retirement was refused.
        reply: oneshot::Sender<Result<bool, PeerCommandError>>,
        /// Withdrawn by a caller whose wait ended: the command is then a
        /// no-op.
        ticket: CommandTicket,
    },
    /// ADR-0073: query this session's import-decision cache. Read-only
    /// — must not mutate session state or counters. `path_id = None`
    /// returns every cached path for the prefix (Add-Path
    /// disambiguation), or an error above 4096 matches; `Some(id)`
    /// resolves the single key.
    ExplainImportPolicy {
        /// Address family of the queried NLRI.
        afi: Afi,
        /// Subsequent address family of the queried NLRI.
        safi: Safi,
        /// Queried prefix.
        prefix: Prefix,
        /// Optional Add-Path identifier. `None` = all paths.
        path_id: Option<u32>,
        /// Reply channel carrying the resolved matches plus this
        /// session's current import-policy generation.
        reply: oneshot::Sender<Result<ImportExplainReply, AllPathMatchLimitExceeded>>,
    },
    /// LAN-472: list this session's retained rejected routes with their
    /// reject reasons — the looking-glass filtered-route surface.
    /// Read-only — must not mutate session state or counters.
    ListRejectedRoutes {
        /// Exclusive lower-bound key for paged reads (`None` starts at the
        /// smallest key in canonical `(AFI, SAFI, prefix, path_id)` order).
        after: Option<ImportDecisionKey>,
        /// Maximum entries to clone and return (`None` returns the whole
        /// retention store).
        page_size: Option<usize>,
        /// Reply channel carrying the retention snapshot plus whether
        /// retention is enabled at all on this session.
        reply: oneshot::Sender<RejectedRoutesReply>,
    },
    /// Read one page of the input `retain_pre_policy` keeps.
    /// Read-only — must not mutate session state or counters.
    ListPrePolicyRoutes {
        /// One unicast family, or both.
        afi: Option<Afi>,
        /// Exclusive lower bound in `(prefix, path_id)` order.
        after: Option<(Prefix, u32)>,
        /// Most routes to return.
        page_size: usize,
        /// Reply channel.
        reply: oneshot::Sender<PrePolicyPage>,
    },
    /// One bounded pre-policy Adj-RIB-In page for BMP.
    /// Read-only - must not mutate session state or counters.
    BmpPrePolicyPage {
        /// One neighbor and its connection; the reply carries the chunk.
        request: Box<rustbgpd_bmp::BmpPostDumpRequest>,
    },
    /// Snapshot this session's live import-chain per-term hit counters
    /// (ADR-0096 Decision 3.3, the import-side read surface). Read-only
    /// — must not mutate session state or counters. `None` when no
    /// import chain is installed (permit-all sessions have nothing to
    /// count).
    QueryImportPolicyTermHits {
        /// Reply channel.
        reply: oneshot::Sender<Option<ImportPolicyTermHits>>,
    },
}

impl PeerCommand {
    /// Stop a configured peer with optional encoded shutdown communication.
    #[must_use]
    pub fn disable(reason: Option<Bytes>) -> Self {
        Self::Stop {
            reason: FinalStop::Disable(reason),
        }
    }

    /// Only abandoned snapshots may be discarded. A lost mutation acknowledgement
    /// does not cancel the command or relinquish its place in the session FIFO.
    pub(crate) fn is_canceled_read(&self) -> bool {
        match self {
            Self::QueryState { reply } => reply.is_closed(),
            Self::ConfirmDownImport { reply } => reply.is_closed(),
            Self::QueryWarmCheckpointState { reply } => reply.is_closed(),
            Self::ExplainImportPolicy { reply, .. } => reply.is_closed(),
            Self::ListRejectedRoutes { reply, .. } => reply.is_closed(),
            Self::ListPrePolicyRoutes { reply, .. } => reply.is_closed(),
            Self::BmpPrePolicyPage { request } => request.reply.is_closed(),
            Self::QueryImportPolicyTermHits { reply } => reply.is_closed(),
            _ => false,
        }
    }

    /// Ready once a queued snapshot's caller has gone. Commands outside the
    /// snapshot allowlist remain owned until execution and never wake.
    pub(crate) fn poll_read_canceled(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        match self {
            Self::QueryState { reply } => reply.poll_closed(cx).is_ready(),
            Self::ConfirmDownImport { reply } => reply.poll_closed(cx).is_ready(),
            Self::QueryWarmCheckpointState { reply } => reply.poll_closed(cx).is_ready(),
            Self::ExplainImportPolicy { reply, .. } => reply.poll_closed(cx).is_ready(),
            Self::ListRejectedRoutes { reply, .. } => reply.poll_closed(cx).is_ready(),
            Self::ListPrePolicyRoutes { reply, .. } => reply.poll_closed(cx).is_ready(),
            Self::BmpPrePolicyPage { request } => request.reply.poll_closed(cx).is_ready(),
            Self::QueryImportPolicyTermHits { reply } => reply.poll_closed(cx).is_ready(),
            _ => false,
        }
    }

    /// Commands that tear the session down or reset it. Owned output work
    /// must not make them wait. `CheckLinks` and `CloseForGracefulRestart`
    /// depend on session state, which `deferred_commands_stop` checks. The
    /// other conditional retirements keep an Established session, the only
    /// kind that owns output work.
    pub(crate) fn closes_session(&self) -> bool {
        matches!(
            self,
            Self::Stop { .. }
                | Self::StopForReconnect { .. }
                | Self::BfdDown
                | Self::Shutdown
                | Self::ShutdownForRestart
                | Self::ShutdownForReplacement { .. }
                | Self::PurgeReset
                | Self::AdministrativeReset { .. }
                | Self::CollisionDump
                | Self::ResetTcpAoAfterFailedMutation { .. }
                | Self::ResetEvpnRecoverySession { .. }
        )
    }
}

/// What changed in the validation snapshot, for RFC 9324 local
/// re-evaluation ([`PeerCommand::RevalidateImport`]).
#[derive(Debug, Clone)]
pub enum ValidationDelta {
    /// VRPs changed. `Some` lists every added or removed VRP, with the table
    /// they lead to; `None` (full snapshot, cache reset, or first table)
    /// re-evaluates every retained route.
    Rpki(
        Option<(
            Arc<[rustbgpd_rpki::VrpEntry]>,
            Weak<rustbgpd_rpki::VrpTable>,
        )>,
    ),
    /// ASPA records changed. `Some` holds the changed customer ASNs, with the
    /// table they lead to; `None` re-evaluates every retained route.
    Aspa(
        Option<(
            Arc<rustc_hash::FxHashSet<u32>>,
            Weak<rustbgpd_rpki::AspaTable>,
        )>,
    ),
}

/// A session's answer to [`PeerCommand::RevalidateImport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportRevalidation {
    /// Not Established: nothing to re-evaluate.
    NotEstablished,
    /// Retained unicast input is complete and is being re-evaluated locally.
    /// `refresh_families` lists negotiated families outside the store whose
    /// import can still depend on the change (`FlowSpec` destination RPKI).
    Local {
        /// Families that still need inbound Route Refresh.
        refresh_families: Vec<(Afi, Safi)>,
    },
    /// No complete retained input (disabled, reject bound exceeded, or
    /// retention started mid-session): fall back to Route Refresh.
    Incomplete,
}

/// Per-term hit-counter snapshot for one session's installed import
/// chain (`PeerCommand::QueryImportPolicyTermHits`).
#[derive(Debug, Clone)]
pub struct ImportPolicyTermHits {
    /// Session-local import-policy generation (ADR-0073): starts at 0
    /// at session-task construction and advances on every chain
    /// install — including a content-equal reinstall — so counters
    /// that reset to zero read as "new chain instance", not continuous
    /// history.
    pub generation: u64,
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

/// Failure to observe a selected session's installed import counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportPolicyStatsError {
    /// The original collection deadline expired.
    TimedOut,
    /// The selected session task exited.
    SessionGone,
    /// The live counter state is poisoned or has inconsistent metadata.
    CountersUnavailable,
}

impl fmt::Display for ImportPolicyStatsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "import policy counters deadline exceeded",
            Self::SessionGone => "selected import policy session exited",
            Self::CountersUnavailable => "installed import policy counters unavailable",
        })
    }
}

impl std::error::Error for ImportPolicyStatsError {}

/// Identity and live counters of one actually installed import policy.
///
/// This retains the counter instance, which carries its own immutable labels,
/// never a policy or compiled IR. Numeric fields are observed during
/// collection, not cached.
#[derive(Debug)]
pub struct InstalledImportPolicy {
    /// Identity of the session task that installed this policy.
    pub session_identity: SessionIdentity,
    generation: u64,
    counters: Option<Arc<rustbgpd_policy::PolicyHitCounters>>,
    #[cfg(test)]
    test_error_busy: std::sync::atomic::AtomicBool,
    /// Test clock: the deadline counts as passed once this many term rows
    /// have been read.
    #[cfg(test)]
    test_deadline_after_rows: std::sync::atomic::AtomicUsize,
}

/// Term rows read between deadline checks in one installed publication. A
/// row costs about 30 ns with short labels and 250 ns with 256-byte labels
/// (release, one core: 500,000 terms in 14.2 ms; 32,000 rows with 256-byte
/// labels in 7.7 ms), so one clock read per stride is well under 1% of the
/// pass, and the pass stops within about 30 to 250 us of its deadline. A
/// chain can hold about 500,000 terms (`MAX_CHAIN_NODES` at two IR nodes per
/// term).
const DEADLINE_CHECK_ROWS: usize = 1024;

impl InstalledImportPolicy {
    /// Capture the installed identity and counter ownership, creating the
    /// chain's counter instance if it does not exist yet.
    #[must_use]
    pub fn new(
        session_identity: SessionIdentity,
        generation: u64,
        chain: Option<&PolicyChain>,
    ) -> Self {
        Self {
            session_identity,
            generation,
            counters: chain.map(|chain| Arc::clone(chain.hit_counters())),
            #[cfg(test)]
            test_error_busy: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            test_deadline_after_rows: std::sync::atomic::AtomicUsize::new(usize::MAX),
        }
    }

    /// Read each counter of the installed instance once. The only
    /// suspension is a busy error mutex (`try_lock`, yield, retry under the
    /// caller's deadline); every other step runs without yielding, checking
    /// the deadline every [`DEADLINE_CHECK_ROWS`] term rows.
    async fn observe(
        &self,
        deadline: tokio::time::Instant,
        yields: &AtomicU64,
    ) -> Result<Option<ImportPolicyTermHits>, ImportPolicyStatsError> {
        let Some(counters) = &self.counters else {
            return Ok(None);
        };
        let (eval_errors, last_error) = loop {
            if deadline <= tokio::time::Instant::now() {
                return Err(ImportPolicyStatsError::TimedOut);
            }
            let error_snapshot = counters.try_snapshot_error();
            #[cfg(test)]
            let error_snapshot = if self
                .test_error_busy
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                Err(std::sync::TryLockError::WouldBlock)
            } else {
                error_snapshot
            };
            match error_snapshot {
                Ok(snapshot) => break snapshot,
                Err(std::sync::TryLockError::WouldBlock) => {
                    yields.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(ImportPolicyStatsError::CountersUnavailable);
                }
            }
        };
        let labels = counters.labels();
        let mut terms = Vec::with_capacity(labels.iter().map(|(_, terms)| terms.len()).sum());
        for (policy_index, (policy, labels)) in labels.iter().enumerate() {
            for (term_index, term) in labels.iter().enumerate() {
                // No await in this pass, so the caller's `timeout_at` cannot
                // interrupt it: bound a large chain here, without yielding.
                if terms.len() % DEADLINE_CHECK_ROWS == DEADLINE_CHECK_ROWS - 1 {
                    let expired = deadline <= tokio::time::Instant::now();
                    #[cfg(test)]
                    let expired = expired
                        || terms.len() >= self.test_deadline_after_rows.load(Ordering::Relaxed);
                    if expired {
                        return Err(ImportPolicyStatsError::TimedOut);
                    }
                }
                let hits = counters
                    .term_hits(policy_index, term_index)
                    .ok_or(ImportPolicyStatsError::CountersUnavailable)?;
                terms.push(rustbgpd_policy::TermHitRow {
                    policy_index,
                    policy: policy.as_ref().map(ToString::to_string),
                    term_index,
                    term: term.clone(),
                    hits,
                });
            }
        }
        Ok(Some(ImportPolicyTermHits {
            generation: self.generation,
            evals: counters.evals(),
            eval_errors,
            last_error: last_error.map(|error| error.to_string()),
            terms,
        }))
    }
}

/// Outcome of a bounded read from a peer-session task.
///
/// A deadline expiry is not evidence that the session is gone: the task may
/// still own an Established connection while parked on writer back-pressure.
/// Callers must therefore keep [`Self::TimedOut`] distinct from
/// [`Self::SessionGone`] instead of flattening both into an absent reply.
#[derive(Debug, Clone)]
pub enum SessionQueryOutcome<T> {
    /// The session task answered within the deadline.
    Reply(T),
    /// The command was not accepted or answered before the deadline.
    TimedOut,
    /// The session task exited before accepting or answering the command.
    SessionGone,
}

/// Outcome of a bounded session-state query
/// ([`PeerHandle::query_state_outcome`]) that keeps "the task did not answer
/// in time" separate from "the task is gone". The distinction is load-bearing
/// for collision resolution: a dead task safely yields to a new inbound
/// connection, while a merely unresponsive task may still be an Established
/// session that RFC 4271 §6.8 says must win against the new connection.
#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "state queries are transient command replies; boxing every successful reply would add allocation to the common path"
)]
pub enum StateQueryOutcome {
    /// The session task answered within the deadline.
    State(PeerSessionState),
    /// The deadline expired before the session task answered (or before the
    /// bounded command channel accepted the query). The task may still be
    /// alive and its session in any state, including Established.
    TimedOut,
    /// The session task has exited: the command channel is closed or the
    /// reply was dropped during task teardown.
    SessionGone,
}

/// One finite inbound max-prefix bound's live capacity (ADR-0108 amendment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaxPrefixScopeState {
    /// `aggregate` or the bound's canonical family label, such as
    /// `ipv4_unicast` or `l3vpn_ipv4_unicast`, as on the `bgp_max_prefix_*`
    /// metrics.
    pub family: &'static str,
    /// `accepted` (counted after import policy) or `received` (before it);
    /// only the unicast families have a `received` bound.
    pub stage: &'static str,
    /// The session actor's enforcement count for the bound.
    pub usage: usize,
    /// Configured bound.
    pub limit: u32,
    /// Saturating `limit - usage`.
    pub headroom: u32,
    /// Whether a `block` episode is open for the bound.
    pub blocking: bool,
}

/// O(1) max-prefix accounting captured with a peer's runtime state.
#[derive(Debug, Clone, Default)]
pub struct MaxPrefixState {
    /// One row per finite bound, in enforcement order.
    pub scopes: Vec<MaxPrefixScopeState>,
    /// Effective response to a crossed bound.
    pub action: crate::config::MaxPrefixAction,
    /// Number of accepted unique IPv4-unicast prefixes from this peer.
    pub prefix_count_ipv4: usize,
    /// Number of accepted unique IPv6-unicast prefixes from this peer.
    pub prefix_count_ipv6: usize,
}

/// Graceful Restart values negotiated for the current Established session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedGracefulRestartState {
    /// Usable peer GR families: mutually negotiated and supported by the
    /// local helper implementation.
    pub peer_families: Vec<(Afi, Safi)>,
    /// Restart Time advertised by the peer in its current OPEN.
    pub peer_restart_time: u16,
    /// Initial disconnected retention after applying the live local cap.
    /// Absent when the local GR helper is disabled.
    pub effective_retention_time: Option<u16>,
}

/// How a prepared restart closes one Established session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreparedRestartClose {
    /// Close without a NOTIFICATION; otherwise with the ordinary Cease.
    pub without_notification: bool,
    /// How long the peer is known to keep our routes after that close: by our
    /// settings and the long-lived stale times in its OPEN, for the family that
    /// goes first. Zero when it removes them at once.
    pub keeps_routes_for: Duration,
    /// Why, in words for the operator.
    pub reason: &'static str,
    /// We forward for a negotiated family: that state goes away with the
    /// daemon, so traffic on routes the peer keeps is lost.
    pub kernel_routes: bool,
}

/// Authoritative negotiation values for the current Established session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "query DTO mirrors independent peer capability results"
)]
pub struct NegotiatedSessionState {
    /// Ordinary or long-lived Graceful Restart is negotiated and on locally,
    /// so a new connection from the peer ends this session.
    #[doc(hidden)]
    pub restart_negotiated: bool,
    /// The periodic BMP sampler must not report this connection before Peer Up.
    #[doc(hidden)]
    pub bmp_peer_up_pending: bool,
    /// Negotiated IPv6 unicast export lacks a usable local next hop.
    pub ipv6_unicast_withheld: bool,
    /// What a prepared restart would do with this session now.
    #[doc(hidden)]
    pub prepared_restart: PreparedRestartClose,
    /// Cached local IP address for the current connection. Absent when
    /// the established export profile could not read it.
    pub local_address: Option<IpAddr>,
    /// What `next-hop self` in import policy installs on this session.
    pub import_next_hop_self: PrePolicyNextHopSelf,
    /// Negotiated Hold Time in seconds.
    pub hold_time: u16,
    /// Negotiated KEEPALIVE cadence in seconds, including zero when the
    /// negotiated Hold Time disables both timers.
    pub keepalive_interval: u16,
    /// Remote BGP Identifier.
    pub remote_router_id: Ipv4Addr,
    /// Whether both speakers negotiated four-octet AS support.
    pub four_octet_as: bool,
    /// Address families mutually negotiated in the OPEN exchange.
    pub families: Vec<(Afi, Safi)>,
    /// Families for which this session negotiated Add-Path receive/both.
    pub add_path_receive_families: Vec<(Afi, Safi)>,
    /// Whether the peer advertised the RFC 2918 Route Refresh capability, so a
    /// `SendRouteRefresh` command against this session can be delivered rather
    /// than rejected as `RouteRefreshUnsupported`.
    pub peer_route_refresh: bool,
    /// Whether a new import chain can be applied to the routes already
    /// received: the peer supports Route Refresh, or `retain_pre_policy` keeps
    /// all of them.
    pub import_replay_available: bool,
    /// Whether only the peer's End-of-RIB after a graceful restart is missing
    /// for that.
    pub import_replay_awaits_end_of_rib: bool,
    /// The same for new data under the same chain: a dataset, or RPKI or ASPA
    /// tables. That can also run over the kept routes of a peer that has yet
    /// to send its End-of-RIB after a graceful restart.
    pub import_data_replay_available: bool,
    /// Whether the peer advertised Enhanced Route Refresh (RFC 7313).
    pub peer_enhanced_route_refresh: bool,
    /// Whether the peer advertised Extended Messages (RFC 8654).
    pub peer_extended_message: bool,
    /// Maximum BGP message size this session may send to the peer. This is
    /// directional: the peer's Extended Messages capability controls it.
    pub outbound_max_message_bytes: u16,
    /// Both sides advertised RFC 8538 notification support, independent of
    /// the families the neighbor itself can preserve.
    pub notification_graceful_restart: bool,
    /// Usable peer Graceful Restart coverage, when any exists.
    pub graceful_restart: Option<NegotiatedGracefulRestartState>,
}

/// Exact retained policy-rejection counts by supported unicast family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyRejectCounts {
    /// Retained IPv4-unicast policy rejections.
    pub ipv4_unicast: u64,
    /// Retained IPv6-unicast policy rejections.
    pub ipv6_unicast: u64,
}

/// Exact pre-policy Adj-RIB-In route counts by supported unicast family:
/// accepted routes plus retained rejections the peer still announces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrePolicyRouteCounts {
    /// Pre-policy IPv4-unicast routes.
    pub ipv4_unicast: u64,
    /// Pre-policy IPv6-unicast routes.
    pub ipv6_unicast: u64,
}

/// Snapshot of a peer session's runtime state.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "query DTO reports independent session facts"
)]
pub struct PeerSessionState {
    /// Current FSM state.
    pub fsm_state: SessionState,
    /// Whether the neighbor opened this session's latest TCP connection.
    pub connection_accepted: bool,
    /// Whether the session has been in `OpenSent` for 5 s or longer: the
    /// neighbor has not answered our OPEN.
    pub open_unanswered: bool,
    /// Remote peer IP address.
    pub peer_ip: IpAddr,
    /// Peer's ASN learned from OPEN negotiation, if available.
    pub peer_asn: Option<u32>,
    /// Number of accepted prefixes from this peer.
    pub prefix_count: usize,
    /// Number of rejected routes retained by this peer session's bounded store.
    pub rejected_routes_retained: usize,
    /// Exact retained policy-rejection counts while the bounded store remains
    /// authoritative. Absent when retention is disabled or any entry has been
    /// evicted since the current session began.
    pub policy_reject_counts: Option<PolicyRejectCounts>,
    /// Exact pre-policy unicast route counts. Present only when rejected-route
    /// retention is enabled with no eviction, unicast Add-Path receive is not
    /// negotiated, and neither max-prefix `Block` withholding nor a unicast
    /// enhanced route refresh has happened since the current session began.
    pub pre_policy_route_counts: Option<PrePolicyRouteCounts>,
    /// Family-local counts, effective finite limits, and remaining capacity.
    pub max_prefix: MaxPrefixState,
    /// Whether 4-octet AS was negotiated, if session reached `OpenConfirm`.
    pub four_octet_as: Option<bool>,
    /// Remote BGP router ID, if session reached `OpenConfirm`.
    pub remote_router_id: Option<Ipv4Addr>,
    /// Established-only negotiated runtime state. This deliberately remains
    /// absent during `OpenConfirm` even though collision handling can already
    /// observe the identity fields above.
    pub negotiated_session: Option<NegotiatedSessionState>,
    /// Locally configured BGP Role, if advertised.
    pub local_role: Option<BgpRole>,
    /// Remote BGP Role advertised in OPEN, if present.
    pub remote_role: Option<BgpRole>,
    /// True when both sides advertised compatible BGP Roles.
    pub role_negotiated: bool,
    /// Peer-advertised experimental Paths-Limit values.
    pub peer_paths_limits: Vec<((Afi, Safi), u16)>,
    /// Effective family-local outbound Add-Path caps.
    pub effective_add_path_send_limits: Vec<((Afi, Safi), u32)>,
    /// Total UPDATE messages received. Like every counter here except
    /// `messages_*`, it is read from the neighbor's
    /// [`crate::NeighborCounters`], so it persists across session resets and
    /// replacement sessions until the neighbor is deleted.
    pub updates_received: u64,
    /// Total UPDATE messages sent (same scope).
    pub updates_sent: u64,
    /// Total NOTIFICATION messages received from this neighbor, all codes.
    /// Read from the neighbor's [`crate::NeighborCounters`], so it persists
    /// across session resets and replacement sessions until the neighbor is
    /// deleted.
    pub notifications_received: u64,
    /// Total NOTIFICATION messages sent to this neighbor, all codes (same
    /// scope).
    pub notifications_sent: u64,
    /// Total BGP messages received, all types. Read from the per-peer
    /// telemetry counters, so the value is daemon-lifetime (persists
    /// across session flaps) and includes KEEPALIVEs.
    pub messages_received: u64,
    /// Total BGP messages sent, all types (daemon-lifetime; includes
    /// writer-task cadence KEEPALIVEs).
    pub messages_sent: u64,
    /// Number of times this neighbor's session went from Established to
    /// non-Established (same scope as the NOTIFICATION totals).
    pub flap_count: u64,
    /// Seconds since last transition to Established (0 if never established).
    pub uptime_secs: u64,
    /// Seconds until the next automatic reconnect attempt while the session
    /// waits in Idle after an unplanned teardown (0 when none is pending).
    pub reconnect_in_secs: u64,
    /// NOTIFICATION errors that count toward the inbound hold in the current
    /// reconnect streak. Excludes received Cease/2–7 and /10, including
    /// those wrapped in Hard Reset.
    pub notification_idle_failures: u32,
    /// Human-readable description of the last error (empty if none).
    pub last_error: String,
    /// When `last_error` was recorded, Unix epoch milliseconds (0 if none).
    pub last_error_unix_ms: i64,
    /// Query-time TCP-AO socket inspection. Refreshed by `QueryState` and
    /// cleared on disconnect or inspection failure.
    pub tcp_ao_info: Option<Box<crate::TcpAoInfoSnapshot>>,
    /// Whether this session is TCP-AO protected, independent of whether the
    /// latest read-only socket inspection succeeded.
    pub tcp_ao_protected: bool,
    /// Number of unicast route announcements blocked by RFC 9234 OTC rules
    /// (neighbor lifetime, like `updates_*`).
    pub otc_routes_blocked: u64,
    /// Import policy evaluations that permitted a route (neighbor lifetime).
    pub import_policy_routes_permitted: u64,
    /// Import policy evaluations that denied a route (neighbor lifetime).
    pub import_policy_routes_denied: u64,
    /// Slow-peer flag (LAN-470): the session is alive but its outbound
    /// queue has stayed above the configured backlog threshold for the
    /// configured duration. Clears on drain and on session teardown.
    pub slow_peer: bool,
}

/// Actor-consistent negotiated session identity used only while publishing a
/// shutdown warm checkpoint. No route or restore behavior lives here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmCheckpointSessionState {
    /// Current FSM state; only `Established` is checkpoint-eligible.
    pub fsm_state: SessionState,
    /// Peer's ASN learned from the current OPEN exchange.
    pub peer_asn: Option<u32>,
    /// Peer's BGP identifier learned from the current OPEN exchange.
    pub peer_router_id: Option<Ipv4Addr>,
    /// Address families negotiated on the current session.
    pub negotiated_families: Vec<(Afi, Safi)>,
    /// GR families advertised by the current peer OPEN.
    pub peer_gr_families: Vec<(Afi, Safi)>,
    /// Whether the current peer OPEN advertised usable GR capability.
    pub peer_gr_capable: bool,
    /// Restart time advertised in the current peer GR capability.
    pub peer_gr_restart_time: u16,
    /// Families for which this session negotiated Add-Path receive/both.
    pub add_path_receive_families: Vec<(Afi, Safi)>,
}

/// Link provenance of routes retained under GR/LLGR after this actor's TCP
/// loss, plus any acknowledged import change that still owes a replay or such
/// a retention's end. Keep a clone through actor shutdown, then transfer its
/// final value before an untouched replacement progresses. Collision
/// candidates keep independent state.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct RetainedConnectionState(Arc<Mutex<RetainedConnectionValue>>);

/// One family's progress through the replay a changed import chain owes on
/// this connection.
#[derive(Debug)]
struct FamilyReplay {
    family: (Afi, Safi),
    progress: ReplayProgress,
}

#[derive(Debug)]
enum ReplayProgress {
    Awaiting,
    EnhancedWindow,
    /// The session is running its own kept input through the chain. A peer
    /// refresh that starts meanwhile takes over: the walk skips what the peer
    /// has yet to re-send.
    Local,
    Basic {
        // The writer stamps only this install's request after a successful write.
        sent: Arc<OnceLock<Instant>>,
        saw_update: bool,
    },
}

impl FamilyReplay {
    /// Why the family still owes its replay, for the operator's log.
    fn pending(&self, now: Instant) -> &'static str {
        match &self.progress {
            ReplayProgress::Awaiting => "replay not started",
            ReplayProgress::EnhancedWindow => "Enhanced Route Refresh not finished",
            ReplayProgress::Local => "replay of kept routes not finished",
            ReplayProgress::Basic { sent, .. } => match sent.get() {
                None => "refresh request not sent",
                Some(sent) if now < *sent + rustbgpd_rib::ERR_REFRESH_TIMEOUT => {
                    "no Enhanced Route Refresh, so the wait lasts up to five minutes"
                }
                Some(_) => "no UPDATE within five minutes of the refresh request",
            },
        }
    }
}

/// What an acknowledged forward import change still owes a replay on this
/// connection. The cell belongs to one session actor, and every Established
/// transition and non-retaining end clears it, so a claim can only ever
/// describe the connection this actor currently owns. The manager and the
/// session both read this one value; there is no second roster to sync.
#[derive(Debug)]
struct ReplayClaim {
    /// Families the last committed install still owes. This obligation
    /// survives provisional installs until commit or a fresh replay
    /// obligation under the restored chain replaces it.
    committed: Vec<FamilyReplay>,
    /// The newest uncommitted install's families. Even a completed replay
    /// under the candidate cannot prove the restored chain's verdicts.
    provisional: Option<Vec<FamilyReplay>>,
}

impl ReplayClaim {
    /// The roster a window boundary applies to: the provisional install's
    /// while one stands (the peer is replaying under that chain), otherwise
    /// the committed one.
    fn live_roster(&mut self) -> &mut Vec<FamilyReplay> {
        match &mut self.provisional {
            Some(roster) => roster,
            None => &mut self.committed,
        }
    }
}

/// What an acknowledged forward import change may still owe this actor's
/// retention.
#[derive(Debug, Default)]
enum ImportClaim {
    /// No acknowledged change still owes anything.
    #[default]
    None,
    /// A changed install this Established connection acknowledged whose
    /// replay has not provably completed. A retaining end with a committed
    /// obligation still owed keeps nothing: the manager has moved on, so the
    /// peer has not replayed the rows the chain selects. A provisional
    /// install that has not committed instead keeps the retention and binds
    /// it for the enclosing operation's commit.
    Replay(ReplayClaim),
    /// Commit ends this retention. Rollback can spare it only if the install
    /// found it already down. A redial saves the cutoff before clearing it.
    Bound { predates_change: bool },
    /// The live restore cancelled the purge, but a delayed idle notice can
    /// still retire this supplier before the snapshot rollback settles it.
    /// Keep only the proof of continuous downtime, never a redial cutoff.
    RestoredPreChange,
}

#[derive(Debug, Default)]
struct RetainedConnectionValue {
    retained: Option<crate::session::RetainedConnection>,
    /// What a new connection cleared from `retained`, until the RIB admits its
    /// `PeerUp`. This session's purges never read it, so they cannot end the
    /// new connection's routes. A `PeerUp` that is not admitted dies with the
    /// session, and then its successor still has to end the old routes.
    unregistered: Option<crate::session::RetainedConnection>,
    /// Even clearing retention is actor progress that inheritance must preserve.
    session_written: bool,
    claim: ImportClaim,
    /// Kept across subsequent connections until commit is confirmed or discarded.
    /// A different actor already has a distinct supplier ID; only a reused
    /// ID needs a generation boundary stamped before the next `PeerUp`.
    redial: Option<(u64, Option<Arc<RetainedRedial>>)>,
}

/// One basic ROUTE-REFRESH request's completion receipt.
///
/// The session creates it per changed install and attaches it to the queued
/// request; the writer publishes its window start only in the poll that
/// completes that exact request's write. That poll and the publication run
/// under this cell's lock, which UPDATE observation also takes, so an UPDATE
/// the peer sends after the request cannot fall into a gap between the write
/// and its receipt. A pending poll holds the lock for the poll alone, never
/// across an await, so activity while the write is blocked is not credited.
#[derive(Clone)]
pub(crate) struct RefreshReceipt {
    state: RetainedConnectionState,
    sent: Arc<OnceLock<Instant>>,
}

impl RefreshReceipt {
    /// Poll the request's write. The poll that completes it stamps the
    /// window start before it returns, still under the cell lock.
    pub(crate) fn poll_write<W: Future<Output = std::io::Result<()>>>(
        &self,
        write: Pin<&mut W>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let _current = self.state.lock_ref();
        let poll = write.poll(cx);
        if let Poll::Ready(Ok(())) = &poll {
            // The Arc names this install's slot: an install replaced between
            // the lookup and this poll stamps an orphan, and observation only
            // reads the live roster's own Arc.
            let _ = self.sent.set(Instant::now());
        }
        poll
    }

    /// Whether this request's write has completed and published its window
    /// start. False while it is queued, in flight, or if it never reached
    /// the wire.
    pub(crate) fn is_stamped(&self) -> bool {
        self.sent.get().is_some()
    }

    /// Test support: whether both handles name the same request receipt.
    #[cfg(test)]
    pub(crate) fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.sent, &other.sent)
    }

    /// Test support: publish as the completing poll would.
    #[cfg(test)]
    pub(crate) fn stamp_for_test(&self) {
        let _current = self.state.lock_ref();
        let _ = self.sent.set(Instant::now());
    }
}

impl RetainedConnectionState {
    fn lock_ref(&self) -> std::sync::MutexGuard<'_, RetainedConnectionValue> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self) -> Option<crate::session::RetainedConnection> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retained
    }

    /// A new connection clears link provenance and replay state, not a
    /// staged withdrawal. Publish its cutoff atomically with that transition.
    pub(crate) fn establish(&self, id: u64) -> Option<Arc<RetainedRedial>> {
        let mut current = self.lock_ref();
        let retained = current.retained.take();
        current.unregistered = current.unregistered.or(retained);
        let bound = matches!(current.claim, ImportClaim::Bound { .. });
        current.claim = ImportClaim::None;
        current.session_written = true;
        if bound && let Some(retained) = retained {
            let through = retained.session_id;
            let boundary = (through == id).then(Arc::default);
            current.redial = Some((through, boundary.clone()));
            return boundary;
        }
        None
    }

    /// The RIB admitted this connection's `PeerUp`: its end covers all routes.
    pub(crate) fn registered(&self) {
        self.lock_ref().unregistered = None;
    }

    pub(crate) fn redial(&self) -> Option<(u64, Option<Arc<RetainedRedial>>)> {
        self.lock_ref().redial.clone()
    }

    /// Release the transaction's cutoff and any pre-change proof left by
    /// its live restore. Keep any committed replay.
    #[doc(hidden)]
    pub fn settle_redial(&self) {
        let mut current = self.lock_ref();
        current.redial = None;
        match &mut current.claim {
            ImportClaim::Replay(claim) if !claim.committed.is_empty() => claim.provisional = None,
            _ => current.claim = ImportClaim::None,
        }
    }

    /// Write the retention value generically: a carrier refresh updates the
    /// stamp of the retention already named, and existing callers seed one.
    /// A retention-less write is an administrative purge or this actor's
    /// own late end. It invalidates the link claim even when the cell was already
    /// empty. Only a changed install while down or a retaining end can bind
    /// a claim; this generic provenance write cannot.
    pub(crate) fn set(&self, retained: Option<crate::session::RetainedConnection>) {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if retained.is_none() {
            current.claim = ImportClaim::None;
        }
        current.retained = retained;
        current.session_written = true;
    }

    /// Publish what this connection's Established period left retained, as
    /// the FSM ends it, and decide atomically whether it may retain at all.
    /// The decision and the write share one lock, so a commit racing this
    /// end cannot change which of them owns the outcome.
    ///
    /// A still-uncommitted install keeps the retention until settlement.
    /// Either commit or restore must end it: this connection could have
    /// accepted input under both chains.
    ///
    /// A committed chain that still owes its replay withholds GR/LLGR: the
    /// manager has already moved on, so this end is the only purge point.
    /// The caller sends an owner-checked end instead of retaining input.
    /// Returns whether retention was kept.
    pub(crate) fn finish_connection(
        &self,
        retained: Option<crate::session::RetainedConnection>,
        peer_label: &str,
        mut has_routes: impl FnMut(Afi, Safi) -> bool,
    ) -> bool {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        current.session_written = true;
        let Some(retained) = retained else {
            current.retained = None;
            current.claim = ImportClaim::None;
            return false;
        };
        if let ImportClaim::Replay(claim) = &mut current.claim {
            let now = Instant::now();
            let mut outstanding = |roster: &mut Vec<FamilyReplay>| {
                roster.retain(|replay| {
                    let ReplayProgress::Basic { sent, saw_update } = &replay.progress else {
                        return true;
                    };
                    if sent.get().is_none_or(|sent| now < *sent + rustbgpd_rib::ERR_REFRESH_TIMEOUT) {
                        return true;
                    }
                    let (afi, safi) = replay.family;
                    if !saw_update && has_routes(afi, safi) {
                        tracing::info!(peer = %peer_label, ?afi, ?safi, reason = "basic_refresh_silent",
                            "no UPDATE for routes held during the basic refresh window; retaining replay debt");
                        return true;
                    }
                    false
                });
                !roster.is_empty()
            };
            if outstanding(&mut claim.committed) {
                let waiting: Vec<_> = claim
                    .committed
                    .iter()
                    .map(|replay| {
                        let (afi, safi) = replay.family;
                        format!(
                            "{}: {}",
                            rustbgpd_wire::family_label(afi, safi).unwrap_or("unknown"),
                            replay.pending(now)
                        )
                    })
                    .collect();
                tracing::info!(peer = %peer_label, reason = "import_replay_owed", waiting = waiting.join("; "),
                    "graceful restart withheld: the import policy changed and the peer's routes were not all replayed under it");
                current.retained = None;
                current.claim = ImportClaim::None;
                return false;
            }
            current.claim = if claim.provisional.as_mut().is_some_and(outstanding) {
                ImportClaim::Bound {
                    predates_change: false,
                }
            } else {
                ImportClaim::None
            };
        }
        current.retained = Some(retained);
        true
    }

    /// Take whatever retention this cell still names, if any. Only a caller
    /// whose actor has joined may use this: a live actor's transitions also
    /// write the cell. A stopped actor's purge obligation does not outlive it.
    #[doc(hidden)]
    pub fn take(&self) -> Option<u64> {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // A stopped actor owes no refresh either, whether or not it retained.
        current.claim = ImportClaim::None;
        let unregistered = current.unregistered.take();
        let retained = unregistered.or(current.retained.take())?;
        current.session_written = true;
        Some(retained.session_id)
    }

    /// Bind the retention this cell holds as the one a forward import change
    /// must end. The install ran while the session was not Established, so no
    /// provisional replay can survive it.
    pub(crate) fn bind_import_purge(&self) {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // An intermediate install on an already bound connection cannot
        // turn exposure to the candidate into proof of continuous downtime.
        // With no claim, the retention predates this change only because a
        // peer has at most one uncommitted import change per operation. Hot
        // updates carry the same chain; a transaction or group edit installs
        // it once. A pending confirmation blocks reloads and new transactions.
        if !matches!(current.claim, ImportClaim::Bound { .. }) && current.retained.is_some() {
            current.claim = ImportClaim::Bound {
                predates_change: true,
            };
        }
    }

    /// Record a changed install this Established connection acknowledged and
    /// still owes a replay for `families`, the full refreshable set of this
    /// connection. An empty set owes nothing and arms nothing. The arm is
    /// provisional until the enclosing operation commits. It replaces an
    /// earlier provisional roster but never the committed obligation, so
    /// intermediate installs cannot discard what the last commit owes.
    pub(crate) fn arm_import_replay_debt(&self, families: impl IntoIterator<Item = (Afi, Safi)>) {
        let roster: Vec<_> = families
            .into_iter()
            .map(|family| FamilyReplay {
                family,
                progress: ReplayProgress::Awaiting,
            })
            .collect();
        if roster.is_empty() {
            return;
        }
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let committed = match &mut current.claim {
            ImportClaim::Replay(claim) => std::mem::take(&mut claim.committed),
            ImportClaim::None | ImportClaim::RestoredPreChange | ImportClaim::Bound { .. } => {
                Vec::new()
            }
        };
        current.claim = ImportClaim::Replay(ReplayClaim {
            committed,
            provisional: Some(roster),
        });
    }

    /// A queued refresh may still be blocked on the socket. Keep its
    /// write receipt on this install, not on the connection or peer.
    pub(crate) fn basic_refresh_receipt(&self, afi: Afi, safi: Safi) -> Option<RefreshReceipt> {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let ImportClaim::Replay(claim) = &mut current.claim else {
            return None;
        };
        let replay = claim
            .live_roster()
            .iter_mut()
            .find(|entry| entry.family == (afi, safi))?;
        let sent = match &replay.progress {
            ReplayProgress::Basic { sent, .. } => Arc::clone(sent),
            // Its own proof is stronger than a quiet window.
            ReplayProgress::Local => return None,
            ReplayProgress::Awaiting | ReplayProgress::EnhancedWindow => {
                let sent = Arc::new(OnceLock::new());
                replay.progress = ReplayProgress::Basic {
                    sent: Arc::clone(&sent),
                    saw_update: false,
                };
                sent
            }
        };
        Some(RefreshReceipt {
            state: self.clone(),
            sent,
        })
    }

    /// Count only family activity *during* the window, under this install.
    /// Return whether a later UPDATE could still supply missing evidence.
    pub(crate) fn observe_basic_update(&self, mut contains: impl FnMut(Afi, Safi) -> bool) -> bool {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let ImportClaim::Replay(claim) = &mut current.claim else {
            return false;
        };
        let now = Instant::now();
        let mut watching = false;
        for replay in claim.live_roster() {
            let ReplayProgress::Basic { sent, saw_update } = &mut replay.progress else {
                continue;
            };
            if *saw_update {
                continue;
            }
            match sent.get() {
                Some(start) if now < *start + rustbgpd_rib::ERR_REFRESH_TIMEOUT => {
                    *saw_update = contains(replay.family.0, replay.family.1);
                    watching |= !*saw_update;
                }
                Some(_) => {} // Too late for a first UPDATE to count.
                None => watching = true,
            }
        }
        watching
    }

    /// Settle a changed restore on a down session. No claim is not a proof:
    /// the candidate may have completed replay or the peer may have reconnected.
    /// Leave any required purge owned until the session queues its end.
    pub(crate) fn restore_requires_purge(&self) -> bool {
        let mut current = self.lock_ref();
        if matches!(
            current.claim,
            ImportClaim::Bound {
                predates_change: true
            }
        ) {
            current.claim = ImportClaim::RestoredPreChange;
            return false;
        }
        current.retained.is_some()
    }

    /// An RFC 7313 `BoRR` opened a family's replay window. Only a window
    /// opened after the family's current chain was installed can prove it;
    /// one already open at the install replayed under the previous chain.
    pub(crate) fn begin_import_replay_window(&self, afi: Afi, safi: Safi) {
        self.set_replay_progress(afi, safi, |_| Some(ReplayProgress::EnhancedWindow));
    }

    /// A family's replay window closed in RIB order: the peer's `EoRR`
    /// arrived, or the window's timeout swept the snapshot the same way.
    /// Either boundary sweeps every snapshot row the peer did not re-send,
    /// so the rows that survive were replayed under the chain in force and
    /// the family's debt is proved. A close with no window opened after the
    /// install proves nothing. When no committed obligation remains and the
    /// live roster is empty, the claim clears.
    pub(crate) fn end_import_replay_window(&self, afi: Afi, safi: Safi) {
        self.settle_import_replay(afi, safi, |progress| {
            matches!(progress, ReplayProgress::EnhancedWindow)
        });
    }

    /// The session starts running a family's kept input through the chain in
    /// force. That input covers every row the RIB holds from this peer.
    pub(crate) fn begin_local_import_replay(&self, afi: Afi, safi: Safi) {
        self.set_replay_progress(afi, safi, |_| Some(ReplayProgress::Local));
    }

    /// All of the family's kept input went through, ahead of any later end of
    /// this connection.
    pub(crate) fn end_local_import_replay(&self, afi: Afi, safi: Safi) {
        self.settle_import_replay(afi, safi, |progress| {
            matches!(progress, ReplayProgress::Local)
        });
    }

    /// Whether a changed chain is still owed the replay of a family `concerns`
    /// picks.
    pub(crate) fn import_replay_owed(&self, concerns: impl Fn((Afi, Safi)) -> bool) -> bool {
        match &mut self.0.lock().unwrap_or_else(PoisonError::into_inner).claim {
            ImportClaim::Replay(claim) => claim
                .live_roster()
                .iter()
                .any(|replay| concerns(replay.family)),
            ImportClaim::None | ImportClaim::RestoredPreChange | ImportClaim::Bound { .. } => false,
        }
    }

    /// The kept input went before all of it was replayed: the peer owes it.
    pub(crate) fn abandon_local_import_replay(&self, afi: Afi, safi: Safi) {
        self.set_replay_progress(afi, safi, |progress| {
            matches!(progress, ReplayProgress::Local).then_some(ReplayProgress::Awaiting)
        });
    }

    fn set_replay_progress(
        &self,
        afi: Afi,
        safi: Safi,
        next: impl FnOnce(&ReplayProgress) -> Option<ReplayProgress>,
    ) {
        let mut current = self.lock_ref();
        if let ImportClaim::Replay(claim) = &mut current.claim
            && let Some(replay) = claim
                .live_roster()
                .iter_mut()
                .find(|replay| replay.family == (afi, safi))
            && let Some(next) = next(&replay.progress)
        {
            replay.progress = next;
        }
    }

    fn settle_import_replay(
        &self,
        afi: Afi,
        safi: Safi,
        proved: impl FnOnce(&ReplayProgress) -> bool,
    ) {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let settled = match &mut current.claim {
            ImportClaim::Replay(claim) => {
                let roster = claim.live_roster();
                let Some(index) = roster
                    .iter()
                    .position(|replay| replay.family == (afi, safi))
                else {
                    return;
                };
                if !proved(&roster[index].progress) {
                    return;
                }
                roster.remove(index);
                claim.committed.is_empty() && claim.provisional.as_ref().is_none_or(Vec::is_empty)
            }
            ImportClaim::None | ImportClaim::RestoredPreChange | ImportClaim::Bound { .. } => false,
        };
        if settled {
            current.claim = ImportClaim::None;
        }
    }

    pub(crate) fn bound_import_purge(&self) -> bool {
        matches!(self.lock_ref().claim, ImportClaim::Bound { .. })
    }

    pub(crate) fn import_purge(&self) -> bool {
        let current = self.lock_ref();
        current.redial.is_some() || matches!(current.claim, ImportClaim::Bound { .. })
    }

    /// Whether this connection was already down before the uncommitted
    /// import change and never became Established since. A retirement in
    /// that state keeps its pre-change retained rows on rollback.
    #[doc(hidden)]
    #[must_use]
    pub fn import_claim_predates_change(&self) -> bool {
        matches!(
            self.lock_ref().claim,
            ImportClaim::RestoredPreChange
                | ImportClaim::Bound {
                    predates_change: true
                }
        )
    }

    /// Any live claim: a retention already bound to the change, or an
    /// Established install still owing its replay.
    pub(crate) fn import_retention_claim(&self) -> bool {
        let current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        current.redial.is_some()
            || matches!(
                current.claim,
                ImportClaim::Bound { .. } | ImportClaim::Replay(_)
            )
    }

    /// Test-support: whether the committed chain still owes a replay,
    /// regardless of a provisional install on top of it.
    #[cfg(test)]
    pub(crate) fn import_retention_claim_committed(&self) -> bool {
        let current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &current.claim {
            ImportClaim::Replay(claim) => !claim.committed.is_empty(),
            ImportClaim::Bound { .. } => true,
            ImportClaim::None | ImportClaim::RestoredPreChange => false,
        }
    }

    /// Return the bound supplier under the same lock that commits a live replay
    /// claim. A provisional roster becomes the committed obligation; the
    /// manager may have armed `pending_refresh` when it could not deliver
    /// the refresh, so the peer can still owe the replay. Cancelling here
    /// was the race that let a later drop retain rows the installed chain
    /// denies.
    pub(crate) fn commit_import_claim(&self) -> Option<u64> {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &mut current.claim {
            ImportClaim::Bound { predates_change } => {
                // A failed purge after commit remains due, even on a later restore.
                *predates_change = false;
                // A promoted actor can still hold its predecessor's retention.
                current.retained.map(|retained| retained.session_id)
            }
            ImportClaim::Replay(claim) => {
                if let Some(provisional) = claim.provisional.take() {
                    claim.committed = provisional;
                }
                if claim.committed.is_empty() {
                    current.claim = ImportClaim::None;
                }
                None
            }
            ImportClaim::None | ImportClaim::RestoredPreChange => None,
        }
        .or_else(|| current.redial.as_ref().map(|(through, _)| *through))
    }

    #[cfg(test)]
    pub(crate) fn import_refresh_owed(&self) -> Option<Vec<(Afi, Safi)>> {
        let current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &current.claim {
            ImportClaim::Replay(claim) => {
                let roster = claim.provisional.as_ref().unwrap_or(&claim.committed);
                Some(roster.iter().map(|replay| replay.family).collect())
            }
            ImportClaim::None | ImportClaim::RestoredPreChange | ImportClaim::Bound { .. } => None,
        }
    }

    /// Carry a stopped predecessor's retention into a replacement that has
    /// not written its own state. The same retained connection keeps a bound
    /// claim; a replay claim never transfers, because only the connection
    /// that acknowledged the install can owe its replay. A retention or an
    /// end this successor creates clears the inherited claim on its own.
    pub(crate) fn inherit(&self, previous: &Self) {
        let (retained, claim, redial) = {
            let value = previous.0.lock().unwrap_or_else(PoisonError::into_inner);
            let claim = match value.claim {
                ImportClaim::Bound { predates_change } => ImportClaim::Bound { predates_change },
                ImportClaim::RestoredPreChange => ImportClaim::RestoredPreChange,
                ImportClaim::None | ImportClaim::Replay(_) => ImportClaim::None,
            };
            let retained = value.unregistered.or(value.retained);
            (retained, claim, value.redial.clone())
        };
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !current.session_written {
            current.retained = retained;
            current.claim = claim;
            current.redial = redial;
        }
    }
}

/// What Graceful Restart may still hold after a session's Established
/// period ended, as the session decided when it left Established.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionEndRetention {
    /// The session reached Established: the rest describes how that period
    /// ended. Published by the session actor itself, never dropped.
    pub established: bool,
    /// The session handed the peer's routes to the RIB for GR or LLGR
    /// retention.
    pub theirs: bool,
    /// How long the peer, as our helper, may hold our routes stale: our
    /// restart time, plus our LLGR stale time when both sides advertised
    /// LLGR. `None` when the peer is not our helper, or after a Hard Reset or
    /// a NOTIFICATION without the RFC 8538 N bit, which make it flush them.
    pub ours_for: Option<Duration>,
}

/// A session's [`SessionEndRetention`] publication, readable after the actor
/// has been joined through shutdown.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct SessionEndRetentionState(Arc<Mutex<SessionEndRetention>>);

impl SessionEndRetentionState {
    #[must_use]
    pub fn get(&self) -> SessionEndRetention {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether one session actor's FSM is Established, published by the actor so
/// the peer manager can count Established peers without a `QueryState` round
/// trip to every session. The actor publishes after every FSM event and
/// clears it when it ends, however it ends. It also publishes what its last
/// Established period left retained, readable after the actor ends, and
/// whether the RIB admitted a `PeerUp` from it.
#[derive(Clone, Debug, Default)]
pub(crate) struct EstablishedPublication {
    // Publish the collision rule and Established together. Two loads could
    // pair a new GR connection with the previous connection's verdict.
    state: Arc<AtomicU8>,
    end_retention: SessionEndRetentionState,
    registration: RibRegistrationState,
}

/// A session's RIB registration publication, kept through its task's shutdown.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct RibRegistrationState(Arc<RibRegistrationPublication>);

#[derive(Debug, Default)]
struct RibRegistrationPublication {
    /// The RIB channel admitted a `PeerUp` from this session. Never cleared.
    registered: AtomicBool,
    /// The manager retired the predecessor and installed its state on this candidate.
    promotion_committed: AtomicBool,
    /// Zero means no predecessor. Updated before starting or promoting a successor.
    supersedes: AtomicU64,
    rollback: Mutex<crate::import_rollback::RollbackEpoch>,
    /// Gate held while a session's RIB-bound messages are still delivered
    /// after its task ended: this session's own hand-off, else the one it
    /// inherited. A successor's `PeerUp` and a retained dynamic neighbor's
    /// retention check wait for the gate's permit, so neither reaches the
    /// RIB ahead of the session end it follows.
    tail: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
}

impl RibRegistrationState {
    fn new(supersedes: Option<u64>) -> Self {
        Self(Arc::new(RibRegistrationPublication {
            registered: AtomicBool::new(false),
            promotion_committed: AtomicBool::new(false),
            supersedes: AtomicU64::new(supersedes.unwrap_or(0)),
            rollback: Mutex::default(),
            tail: Mutex::default(),
        }))
    }

    /// Allow this claimed candidate to complete promotion if activation is lost.
    /// Publish only after the predecessor's retention and registration were inherited.
    pub fn commit_collision_promotion(&self) {
        self.0.promotion_committed.store(true, Ordering::Release);
    }

    /// Whether the manager finished inheriting this candidate's predecessor state.
    #[doc(hidden)]
    #[must_use]
    pub fn promotion_committed(&self) -> bool {
        self.0.promotion_committed.load(Ordering::Acquire)
    }

    fn tail(&self) -> std::sync::MutexGuard<'_, Option<Arc<tokio::sync::Semaphore>>> {
        self.0.tail.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The gate of a session end still being delivered that this session's
    /// `PeerUp` must follow, if one is pending.
    pub(crate) fn pending_tail(&self) -> Option<Arc<tokio::sync::Semaphore>> {
        self.tail()
            .clone()
            .filter(|gate| gate.available_permits() == 0)
    }

    /// Wait until the session end this registration covers has queued for
    /// the RIB everything its hand-off still delivers, such as a restart end
    /// held for fleet rows. A message sent to the RIB afterwards is handled
    /// after them. Returns at once when nothing is pending.
    #[doc(hidden)]
    pub async fn delivered(&self) {
        if let Some(gate) = self.pending_tail() {
            let _ = gate.acquire().await;
        }
    }

    /// Publish this session's own late delivery. The returned permit is
    /// held until its last session message is sent and, when it replaces
    /// an inherited gate still held, until that gate's delivery ends too:
    /// the gates chain, so a successor follows every pending tail.
    pub(crate) fn hold_tail(&self) -> crate::session::inbound::HeldTail {
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let held = Arc::clone(&gate).try_acquire_owned().ok();
        let behind = self.pending_tail();
        *self.tail() = Some(gate);
        crate::session::inbound::HeldTail { held, behind }
    }

    /// End retention a stopped actor left behind, ordered behind its own
    /// pending hand-off and ahead of any successor's `PeerUp`.
    ///
    /// A mailbox with room takes the owner-checked late end immediately; the
    /// successor does not exist yet. When the mailbox is full, or a predecessor
    /// tail is still being delivered, this publishes a tail the successor
    /// inherits, and an owning task waits for that predecessor before sending.
    /// The end keeps its session id, so the RIB applies it only to that
    /// retention owner.
    pub fn enqueue_retained_purge(
        &self,
        rib_tx: mpsc::Sender<RibUpdate>,
        peer: PeerId,
        session_id: u64,
    ) {
        let update =
            crate::session::inbound::late_session_end(RibUpdate::PeerDown { peer, session_id });
        if self.pending_tail().is_none() {
            match rib_tx.try_send(update) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(update)) => {
                    self.spawn_retained_purge(rib_tx, update);
                    return;
                }
            }
        }
        self.spawn_retained_purge(rib_tx, update);
    }

    fn spawn_retained_purge(&self, rib_tx: mpsc::Sender<RibUpdate>, update: RibUpdate) {
        let tail = self.hold_tail();
        tokio::spawn(async move {
            tail.wait_prior().await;
            let _ = rib_tx.send(update).await;
            tail.release().await;
        });
    }

    fn rollback(&self) -> std::sync::MutexGuard<'_, crate::import_rollback::RollbackEpoch> {
        self.0
            .rollback
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Fixture for a scripted session that awaits each RIB send and has no
    /// local backlog. Its read follows the real terminal send; it does not
    /// simulate a parked session or a task exit with held RIB messages.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub async fn send_test_lifecycle(
        &self,
        rib: &mpsc::Sender<RibUpdate>,
        update: RibUpdate,
    ) -> Result<(), mpsc::error::SendError<()>> {
        let registering = matches!(&update, RibUpdate::PeerUp { .. });
        if registering {
            self.rollback().replace(None);
        }
        let permit = rib.reserve().await?;
        let mut epoch = self.rollback();
        let read = match &update {
            RibUpdate::PeerUp {
                peer,
                session_id,
                outbound_tx,
                ..
            } => {
                epoch.replace(Some(rustbgpd_rib::update::ExportRegistration::new(
                    *peer,
                    *session_id,
                    outbound_tx,
                )));
                None
            }
            RibUpdate::PeerDown { peer, session_id }
            | RibUpdate::PeerGracefulRestart {
                peer, session_id, ..
            } => epoch.end(*peer, *session_id),
            _ => None,
        };
        permit.send(update);
        if registering {
            self.publish_registered();
        }
        drop(epoch);
        if let Some(read) = read {
            let mut reserve = tokio_util::sync::PollSender::new(rib.clone());
            tokio::spawn(async move { read.finish(&mut reserve).await });
        }
        Ok(())
    }

    fn publish_registered(&self) {
        self.0.registered.store(true, Ordering::Release);
    }

    fn supersedes(&self) -> Option<u64> {
        std::num::NonZeroU64::new(self.0.supersedes.load(Ordering::Acquire))
            .map(std::num::NonZeroU64::get)
    }

    /// The registered session, or the predecessor it still represents.
    /// Read after joining the old actor for its final publication.
    #[must_use]
    pub fn owner(&self, session_id: u64) -> Option<u64> {
        if self.0.registered.load(Ordering::Acquire) {
            Some(session_id)
        } else {
            self.supersedes()
        }
    }

    pub(crate) fn inherit(&self, previous: &Self, previous_session_id: u64) {
        self.0.supersedes.store(
            previous.owner(previous_session_id).unwrap_or(0),
            Ordering::Release,
        );
        let tail = previous.tail().clone();
        *self.tail() = tail;
    }
}

impl EstablishedPublication {
    const DOWN: u8 = 0;
    const ESTABLISHED: u8 = 1;
    const ESTABLISHED_GR: u8 = 2;

    fn end_retention(&self) -> SessionEndRetention {
        self.end_retention.get()
    }

    fn rib_registration_owner(&self, session_id: u64) -> Option<u64> {
        self.registration.owner(session_id)
    }

    fn set_end_retention(&self, retention: SessionEndRetention) {
        *self
            .end_retention
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = retention;
    }
}

/// The session actor's writer for its [`EstablishedPublication`].
#[derive(Debug, Default)]
pub(crate) struct EstablishedPublisher(EstablishedPublication);

impl EstablishedPublisher {
    pub(crate) fn new(supersedes: Option<u64>) -> Self {
        Self(EstablishedPublication {
            registration: RibRegistrationState::new(supersedes),
            ..EstablishedPublication::default()
        })
    }

    pub(crate) fn rollback(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::import_rollback::RollbackEpoch> {
        self.0.registration.rollback()
    }

    pub(crate) fn supersedes(&self) -> Option<u64> {
        self.0.registration.supersedes()
    }

    pub(crate) fn registration(&self) -> &RibRegistrationState {
        &self.0.registration
    }

    pub(crate) fn publish(&self, established: bool, graceful_restart: bool) {
        let state = if !established {
            EstablishedPublication::DOWN
        } else if graceful_restart {
            EstablishedPublication::ESTABLISHED_GR
        } else {
            EstablishedPublication::ESTABLISHED
        };
        self.0.state.store(state, Ordering::Release);
    }

    pub(crate) fn publish_end_retention(&self, retention: SessionEndRetention) {
        self.0.set_end_retention(retention);
    }

    pub(crate) fn publish_registered(&self) {
        self.0.registration.publish_registered();
    }

    #[cfg(test)]
    pub(crate) fn end_retention(&self) -> SessionEndRetention {
        self.0.end_retention()
    }

    #[cfg(test)]
    pub(crate) fn registered(&self) -> bool {
        self.0.registration.0.registered.load(Ordering::Acquire)
    }

    /// What a replacement of this session (`session_id`) would name.
    #[cfg(test)]
    pub(crate) fn rib_registration_owner(&self, session_id: u64) -> Option<u64> {
        self.0.rib_registration_owner(session_id)
    }
}

impl Drop for EstablishedPublisher {
    /// A stopped, aborted or panicked actor is not Established.
    fn drop(&mut self) {
        self.publish(false, false);
    }
}

/// Handle for controlling a spawned peer session.
///
/// The session exits when its last command sender is dropped. Use
/// [`shutdown`](Self::shutdown) to request shutdown and wait for the task.
pub struct PeerHandle {
    commands: mpsc::Sender<PeerCommand>,
    task: JoinHandle<Result<(), TransportError>>,
    import_policy_counters: watch::Receiver<Option<Arc<InstalledImportPolicy>>>,
    gr_retained_connection: RetainedConnectionState,
    established: EstablishedPublication,
    desired_graceful_shutdown: Arc<AtomicBool>,
    owed_import_refresh: Arc<OwedImportRefresh>,
}

/// Channel buffer size for peer commands.
const COMMAND_BUFFER: usize = 8;

/// Outcome of a bounded replacement shutdown: the task result and whether
/// the actor enqueued earlier retention before it stopped.
#[doc(hidden)]
#[derive(Debug)]
pub struct ReplacementShutdown {
    /// The task join result, as [`PeerHandle::shutdown_timeout`] reports it.
    pub outcome: Result<Result<(), TransportError>, PeerShutdownError>,
    /// The actor ended earlier retention before any stop action.
    pub purged: bool,
}

impl PeerHandle {
    /// Arm a single read for this actor's currently registered connection.
    /// Capture before exposing the session to the candidate import policy.
    /// The caller must still check it owns the original primary after the
    /// RIB reply; transport can detect a new connection within this actor,
    /// not the manager's replacement of the actor itself.
    #[must_use]
    pub fn capture_import_rollback_teardown(
        &self,
        peer: rustbgpd_rib::PeerId,
        session_id: u64,
    ) -> Option<crate::ImportRollbackTeardown> {
        self.established
            .registration
            .rollback()
            .capture(peer, session_id)
    }

    /// Freeze the currently published queue for this primary.
    #[must_use]
    pub fn capture_export_registration(
        &self,
        peer: rustbgpd_rib::PeerId,
        session_id: u64,
    ) -> Option<rustbgpd_rib::update::ExportRegistration> {
        self.established
            .registration
            .rollback()
            .registration(peer, session_id)
            .cloned()
    }

    /// Attach a scripted session's lifecycle publisher to its fixture handle.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_rib_registration(mut self, registration: RibRegistrationState) -> Self {
        self.established.registration = registration;
        self
    }

    pub(crate) async fn query_outcome<T>(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
        build_command: impl FnOnce(oneshot::Sender<T>) -> PeerCommand,
    ) -> SessionQueryOutcome<T> {
        Self::query_outcome_at(
            commands,
            tokio::time::Instant::now() + deadline,
            build_command,
        )
        .await
    }

    async fn query_outcome_at<T>(
        commands: mpsc::Sender<PeerCommand>,
        deadline: tokio::time::Instant,
        build_command: impl FnOnce(oneshot::Sender<T>) -> PeerCommand,
    ) -> SessionQueryOutcome<T> {
        if deadline <= tokio::time::Instant::now() {
            return SessionQueryOutcome::TimedOut;
        }
        let queried = tokio::time::timeout_at(deadline, async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if commands.send(build_command(reply_tx)).await.is_err() {
                return None;
            }
            reply_rx.await.ok()
        })
        .await;
        match queried {
            Err(_elapsed) => SessionQueryOutcome::TimedOut,
            Ok(None) => SessionQueryOutcome::SessionGone,
            Ok(Some(reply)) => SessionQueryOutcome::Reply(reply),
        }
    }

    /// Immediately abort the owned session task for a fail-closed transport
    /// safety boundary. Normal lifecycle code should use bounded shutdown;
    /// this escape hatch is reserved for cases where the command channel
    /// itself cannot acknowledge discarding a potentially mutated socket.
    /// The aborted session still ends in the RIB: the messages it held and
    /// the `PeerDown` of an open Established epoch are delivered after it.
    #[doc(hidden)]
    pub fn abort_for_transport_safety(&self) {
        self.task.abort();
    }

    /// Abort the owned session task and wait until cancellation has completed.
    ///
    /// This consuming variant is for ownership-fence paths that must prove the
    /// old actor no longer runs before transferring its RIB generation. What
    /// it already held for the RIB may still arrive, in session order and
    /// ending with its own `PeerDown`; the RIB orders that tail by session
    /// identity.
    #[doc(hidden)]
    pub async fn abort_for_transport_safety_and_wait(self) {
        self.task.abort();
        let _ = self.task.await;
    }

    /// Join a session task that already ended on its own, for example after
    /// its [`SessionNotification::TaskExited`], and return its panic message
    /// if it panicked. The abort is a no-op for a finished task and bounds
    /// the join for one that has not quite returned.
    #[doc(hidden)]
    pub async fn join_exited(self) -> Option<String> {
        self.task.abort();
        let error = self.task.await.err()?;
        if !error.is_panic() {
            return None;
        }
        let payload = error.into_panic();
        payload
            .downcast_ref::<&str>()
            .map(|message| (*message).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
    }

    /// Abort and join before reading the actor's final RIB registration owner.
    /// An actor that never registered may still own its predecessor's retention.
    #[doc(hidden)]
    pub async fn abort_and_rib_registration_owner(self, session_id: u64) -> Option<u64> {
        self.task.abort();
        let _ = self.task.await;
        self.established.rib_registration_owner(session_id)
    }

    async fn send_simple_command_timeout(
        &self,
        command: PeerCommand,
        operation: &'static str,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        match tokio::time::timeout(deadline, self.commands.send(command)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(PeerCommandError::SessionExited),
            Err(_elapsed) => Err(PeerCommandError::TimedOut {
                operation,
                deadline,
            }),
        }
    }

    /// Test-only constructor that wraps an already-spawned task plus
    /// its command sender. Lets tests in dependent crates substitute a
    /// fake session task for failure-mode coverage that real session
    /// code can't reach reliably (e.g. "import-policy update times
    /// out *and* QueryState then reports Established"). Production
    /// code MUST go through [`Self::spawn`] / [`Self::spawn_inbound`].
    #[doc(hidden)]
    #[must_use]
    pub fn from_parts(
        commands: mpsc::Sender<PeerCommand>,
        task: JoinHandle<Result<(), TransportError>>,
    ) -> Self {
        Self {
            commands,
            task,
            import_policy_counters: watch::channel(None).1,
            gr_retained_connection: RetainedConnectionState::default(),
            established: EstablishedPublication::default(),
            desired_graceful_shutdown: Arc::new(AtomicBool::new(false)),
            owed_import_refresh: Arc::default(),
        }
    }

    /// Test fixture constructor with explicit session-owned counter publication.
    #[doc(hidden)]
    #[must_use]
    pub fn from_parts_with_import_policy_counters(
        commands: mpsc::Sender<PeerCommand>,
        task: JoinHandle<Result<(), TransportError>>,
        import_policy_counters: watch::Receiver<Option<Arc<InstalledImportPolicy>>>,
    ) -> Self {
        Self {
            commands,
            task,
            import_policy_counters,
            gr_retained_connection: RetainedConnectionState::default(),
            established: EstablishedPublication::default(),
            desired_graceful_shutdown: Arc::new(AtomicBool::new(false)),
            owed_import_refresh: Arc::default(),
        }
    }

    /// Share another handle's desired graceful-shutdown atomic with a test
    /// handle built via [`Self::from_parts`].
    #[doc(hidden)]
    pub fn share_desired_graceful_shutdown(&mut self, other: &Self) {
        self.desired_graceful_shutdown = Arc::clone(&other.desired_graceful_shutdown);
    }

    /// Select this exact session incarnation's publication for a fleet read.
    #[must_use]
    pub fn import_policy_counters(&self) -> watch::Receiver<Option<Arc<InstalledImportPolicy>>> {
        self.import_policy_counters.clone()
    }

    /// Observe actual installed counters without requiring a session command.
    /// Startup, acquisition and rendering share the caller's absolute deadline.
    /// Dropping the future releases its publication and descriptor ownership.
    ///
    /// # Errors
    ///
    /// Reports deadline expiry, selected task closure, or unavailable counters.
    pub async fn read_import_policy_counters(
        publication: watch::Receiver<Option<Arc<InstalledImportPolicy>>>,
        deadline: tokio::time::Instant,
    ) -> Result<Option<ImportPolicyTermHits>, ImportPolicyStatsError> {
        Self::read_import_policy_counters_counting(&publication, deadline, &AtomicU64::new(0)).await
    }

    /// [`Self::read_import_policy_counters`] over a shared publication,
    /// adding each wait to `yields`: one per Pending wait for the session's
    /// first publication and one per busy error-mutex retry. An installed
    /// publication whose error mutex is free is read without yielding.
    ///
    /// # Errors
    ///
    /// Reports deadline expiry, selected task closure, or unavailable counters.
    pub async fn read_import_policy_counters_counting(
        publication: &watch::Receiver<Option<Arc<InstalledImportPolicy>>>,
        deadline: tokio::time::Instant,
        yields: &AtomicU64,
    ) -> Result<Option<ImportPolicyTermHits>, ImportPolicyStatsError> {
        if deadline <= tokio::time::Instant::now() {
            return Err(ImportPolicyStatsError::TimedOut);
        }
        let observed = async {
            loop {
                publication
                    .has_changed()
                    .map_err(|_| ImportPolicyStatsError::SessionGone)?;
                // Release the watch guard before reading counters or yielding.
                let installed = publication.borrow().clone();
                if let Some(installed) = installed {
                    let snapshot = installed.observe(deadline, yields).await?;
                    publication
                        .has_changed()
                        .map_err(|_| ImportPolicyStatsError::SessionGone)?;
                    return Ok(snapshot);
                }
                // Pending: the session task has not constructed its session
                // yet. Wait on a private cursor for its first publication.
                let mut pending = publication.clone();
                if pending.borrow_and_update().is_none() {
                    yields.fetch_add(1, Ordering::Relaxed);
                    tokio::time::timeout_at(deadline, pending.changed())
                        .await
                        .map_err(|_| ImportPolicyStatsError::TimedOut)?
                        .map_err(|_| ImportPolicyStatsError::SessionGone)?;
                }
            }
        }
        .await;
        if deadline <= tokio::time::Instant::now() {
            Err(ImportPolicyStatsError::TimedOut)
        } else {
            observed
        }
    }

    /// Spawn a new peer session task and return a handle to control it.
    ///
    /// The session starts in Idle. Send [`PeerCommand::Start`] to initiate
    /// the BGP handshake.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        session_notify_tx: Option<SessionNotificationSender>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
    ) -> Self {
        Self::spawn_with_identity(
            config,
            metrics,
            rib_tx,
            import_policy,
            export_policy,
            session_notify_tx,
            None,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            SessionIdentity::default(),
        )
    }

    /// Spawn a new primary peer session with an explicit notification identity.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_with_identity(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        session_notify_tx: Option<SessionNotificationSender>,
        session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
        session_identity: SessionIdentity,
    ) -> Self {
        Self::spawn_with_identity_and_lifecycle(
            config,
            metrics,
            rib_tx,
            import_policy,
            export_policy,
            session_notify_tx,
            session_event_tx,
            None,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            session_identity,
        )
    }

    /// Spawn a new primary peer session with explicit notification identity and
    /// bounded lifecycle event channel.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_with_identity_and_lifecycle(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        session_notify_tx: Option<SessionNotificationSender>,
        session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
        session_lifecycle_tx: Option<mpsc::Sender<SessionLifecycleNotification>>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
        session_identity: SessionIdentity,
    ) -> Self {
        Self::spawn_at_tcp_ao_generation(
            config,
            metrics,
            rib_tx,
            import_policy,
            export_policy,
            session_notify_tx,
            session_event_tx,
            session_lifecycle_tx,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            session_identity,
            crate::TcpAoRotationGeneration::STARTUP,
            rustbgpd_rib::ingest_budget::FleetIngest::disabled(),
        )
    }

    /// Spawn an active-open session at the peer manager's already-applied
    /// TCP-AO inventory generation. Recreated peers must not fall back to the
    /// startup generation after a successful live rotation.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_at_tcp_ao_generation(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        session_notify_tx: Option<SessionNotificationSender>,
        session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
        session_lifecycle_tx: Option<mpsc::Sender<SessionLifecycleNotification>>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
        session_identity: SessionIdentity,
        tcp_ao_generation: crate::TcpAoRotationGeneration,
        fleet_ingest: rustbgpd_rib::ingest_budget::FleetIngest,
    ) -> Self {
        let (tx, rx) = mpsc::channel(COMMAND_BUFFER);
        let bmp_pre_commands = Some(tx.downgrade());
        let (import_publication, import_policy_counters) = watch::channel(None);
        let gr_retained_connection = RetainedConnectionState::default();
        let retained_connection = gr_retained_connection.clone();
        let established = EstablishedPublication {
            registration: RibRegistrationState::new(config.supersedes_session),
            ..EstablishedPublication::default()
        };
        let publisher = EstablishedPublisher(established.clone());
        let desired_graceful_shutdown = Arc::new(AtomicBool::new(advertise_graceful_shutdown));
        let session_desired_gshut = Arc::clone(&desired_graceful_shutdown);
        let owed_import_refresh = Arc::<OwedImportRefresh>::default();
        let session_owed_refresh = Arc::clone(&owed_import_refresh);
        let span = peer_session_span(&config);
        let exit = SessionTaskExitNotice::new(
            session_notify_tx.clone(),
            session_identity,
            config.remote_addr.ip(),
        );
        let task = tokio::spawn(
            async move {
                let mut session = PeerSession::new_at_tcp_ao_generation(
                    config,
                    metrics,
                    rx,
                    rib_tx,
                    import_policy,
                    export_policy,
                    session_notify_tx,
                    session_event_tx,
                    session_lifecycle_tx,
                    bmp_tx,
                    validation_rx,
                    advertise_graceful_shutdown,
                    session_identity,
                    tcp_ao_generation,
                );
                session.set_bmp_pre_commands(bmp_pre_commands);
                session.set_import_policy_counters(import_publication);
                session.set_fleet_ingest(fleet_ingest);
                session.gr_retained_connection = retained_connection;
                session.established = publisher;
                session.desired_graceful_shutdown = session_desired_gshut;
                session.owed_import_refresh = session_owed_refresh;
                let result = session.run().await;
                // The session's drop queues its hand-off before the notice.
                drop(session);
                exit.finish(result)
            }
            .instrument(span),
        );
        Self {
            commands: tx,
            task,
            import_policy_counters,
            gr_retained_connection,
            established,
            desired_graceful_shutdown,
            owed_import_refresh,
        }
    }

    /// Spawn a new peer session for an inbound (already-connected) TCP stream.
    ///
    /// The session starts with a connected stream and receives
    /// `TcpConnectionConfirmed` to begin the handshake.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_inbound(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        stream: TcpStream,
        session_notify_tx: Option<SessionNotificationSender>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
    ) -> Self {
        Self::spawn_inbound_with_identity(
            config,
            metrics,
            rib_tx,
            import_policy,
            export_policy,
            stream,
            session_notify_tx,
            None,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            SessionIdentity::default(),
        )
    }

    /// Spawn a new inbound peer session with an explicit notification identity.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_inbound_with_identity(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        stream: TcpStream,
        session_notify_tx: Option<SessionNotificationSender>,
        session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
        session_identity: SessionIdentity,
    ) -> Self {
        Self::spawn_inbound_with_identity_and_lifecycle(
            config,
            metrics,
            rib_tx,
            import_policy,
            export_policy,
            stream,
            session_notify_tx,
            session_event_tx,
            None,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            session_identity,
        )
    }

    /// Spawn a new inbound peer session with explicit notification identity and
    /// bounded lifecycle event channel.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_inbound_with_identity_and_lifecycle(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        stream: TcpStream,
        session_notify_tx: Option<SessionNotificationSender>,
        session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
        session_lifecycle_tx: Option<mpsc::Sender<SessionLifecycleNotification>>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
        session_identity: SessionIdentity,
    ) -> Self {
        Self::spawn_inbound_at_tcp_ao_generation(
            config,
            metrics,
            rib_tx,
            import_policy,
            export_policy,
            stream,
            session_notify_tx,
            session_event_tx,
            session_lifecycle_tx,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            session_identity,
            None,
            None,
            crate::TcpAoRotationGeneration::STARTUP,
            rustbgpd_rib::ingest_budget::FleetIngest::disabled(),
        )
    }

    /// Inbound spawn fenced to the immutable listener generation that
    /// reconciled the accepted child.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "spawn wrappers mirror session wiring dependencies; replacing them is API churn"
    )]
    pub fn spawn_inbound_at_tcp_ao_generation(
        config: TransportConfig,
        metrics: BgpMetrics,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        stream: TcpStream,
        session_notify_tx: Option<SessionNotificationSender>,
        session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
        session_lifecycle_tx: Option<mpsc::Sender<SessionLifecycleNotification>>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
        session_identity: SessionIdentity,
        tcp_ao_info: Option<crate::TcpAoInfoSnapshot>,
        tcp_ao_selected_owner: Option<crate::listener::TcpAoSelectedOwner>,
        tcp_ao_generation: crate::TcpAoRotationGeneration,
        fleet_ingest: rustbgpd_rib::ingest_budget::FleetIngest,
    ) -> Self {
        let (tx, rx) = mpsc::channel(COMMAND_BUFFER);
        let bmp_pre_commands = Some(tx.downgrade());
        let (import_publication, import_policy_counters) = watch::channel(None);
        let gr_retained_connection = RetainedConnectionState::default();
        let retained_connection = gr_retained_connection.clone();
        let established = EstablishedPublication {
            registration: RibRegistrationState::new(config.supersedes_session),
            ..EstablishedPublication::default()
        };
        let publisher = EstablishedPublisher(established.clone());
        let desired_graceful_shutdown = Arc::new(AtomicBool::new(advertise_graceful_shutdown));
        let session_desired_gshut = Arc::clone(&desired_graceful_shutdown);
        let owed_import_refresh = Arc::<OwedImportRefresh>::default();
        let session_owed_refresh = Arc::clone(&owed_import_refresh);
        let span = peer_session_span(&config);
        let exit = SessionTaskExitNotice::new(
            session_notify_tx.clone(),
            session_identity,
            config.remote_addr.ip(),
        );
        let task = tokio::spawn(
            async move {
                let mut session = PeerSession::new_inbound_with_identity_and_lifecycle(
                    config,
                    metrics,
                    rx,
                    rib_tx,
                    import_policy,
                    export_policy,
                    stream,
                    session_notify_tx,
                    session_event_tx,
                    session_lifecycle_tx,
                    bmp_tx,
                    validation_rx,
                    advertise_graceful_shutdown,
                    session_identity,
                    tcp_ao_info,
                    tcp_ao_selected_owner,
                    tcp_ao_generation,
                );
                session.set_bmp_pre_commands(bmp_pre_commands);
                session.set_import_policy_counters(import_publication);
                session.set_fleet_ingest(fleet_ingest);
                session.gr_retained_connection = retained_connection;
                session.established = publisher;
                session.desired_graceful_shutdown = session_desired_gshut;
                session.owed_import_refresh = session_owed_refresh;
                let result = session.run().await;
                // The session's drop queues its hand-off before the notice.
                drop(session);
                exit.finish(result)
            }
            .instrument(span),
        );
        Self {
            commands: tx,
            task,
            import_policy_counters,
            gr_retained_connection,
            established,
            desired_graceful_shutdown,
            owed_import_refresh,
        }
    }

    /// Keep this actor's final retained-route provenance through its shutdown.
    #[doc(hidden)]
    #[must_use]
    pub fn retained_connection_state(&self) -> RetainedConnectionState {
        self.gr_retained_connection.clone()
    }

    /// Seed retention from the stopped predecessor before promotion commits.
    /// Reapplying the handoff does not overwrite the successor's own state.
    #[doc(hidden)]
    pub fn inherit_retained_connection(&self, previous: &RetainedConnectionState) {
        self.gr_retained_connection.inherit(previous);
    }

    /// Move a retired supplier's claim to the manager's selective batch
    /// at commit. Only the inherited registration fences its delivery.
    /// This actor's own ends and marked redials need its session FIFO.
    #[doc(hidden)]
    #[must_use]
    pub fn take_inherited_import_supplier(&self) -> Option<u64> {
        let predecessor = self.established.registration.supersedes()?;
        let mut current = self.gr_retained_connection.lock_ref();
        let through = match (&current.claim, &current.redial) {
            (ImportClaim::Bound { .. }, _) if current.retained?.session_id == predecessor => {
                predecessor
            }
            (ImportClaim::None | ImportClaim::RestoredPreChange, Some((through, None))) => *through,
            _ => return None,
        };
        current.claim = ImportClaim::None;
        current.redial = None;
        Some(through)
    }

    /// Whether an acknowledged forward import change still owes a retention's
    /// end, read from the actor's published cell. True only when a retention
    /// exists and is already bound to the change. False when no purge is owed:
    /// no retention predated the change, the Established install still owes
    /// its Route Refresh, or a restore or a stop superseded it. Redial keeps
    /// the preceding supplier's cutoff. The actor re-checks the flag when the
    /// ordered purge command arrives, so this read only decides whether to
    /// send it.
    #[doc(hidden)]
    #[must_use]
    pub fn capture_import_retention_purge(&self) -> bool {
        self.gr_retained_connection.import_purge()
    }

    /// Whether this session was already down before the uncommitted import
    /// change and never reached Established since.
    #[doc(hidden)]
    #[must_use]
    pub fn import_claim_predates_change(&self) -> bool {
        self.gr_retained_connection.import_claim_predates_change()
    }

    /// Whether an import change still owes this session something: a
    /// retention already bound to it, or a changed install this Established
    /// connection acknowledged whose replay is still owed. The manager
    /// records outer-scope membership from this; only
    /// [`Self::commit_import_retention_claim`] decides whether a purge is due.
    #[doc(hidden)]
    #[must_use]
    pub fn capture_import_retention_claim(&self) -> bool {
        self.gr_retained_connection.import_retention_claim()
    }

    /// The outer commit point's decision for one peer. A live awaiting claim
    /// is kept and marked committed, never cancelled: the manager may have
    /// armed `pending_refresh` when it could not deliver the refresh, and
    /// the connection can still drop with the replay owed. Only a bound
    /// retention returns its supplier's session ID for an ordered purge.
    #[doc(hidden)]
    #[must_use]
    pub fn commit_import_retention_claim(&self) -> Option<u64> {
        self.gr_retained_connection.commit_import_claim()
    }

    /// Keep the registration publication readable after joining this actor.
    #[doc(hidden)]
    #[must_use]
    pub fn rib_registration_state(&self) -> RibRegistrationState {
        self.established.registration.clone()
    }

    /// Name the final RIB owner of an actor already joined by the manager.
    /// Install before starting this actor or activating a promoted candidate.
    #[doc(hidden)]
    pub fn inherit_rib_registration(
        &self,
        previous: &RibRegistrationState,
        previous_session_id: u64,
    ) {
        self.established
            .registration
            .inherit(previous, previous_session_id);
    }

    /// Send a Start command to begin the BGP handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has already exited.
    pub async fn start(&self) -> Result<(), mpsc::error::SendError<PeerCommand>> {
        self.commands.send(PeerCommand::Start).await
    }

    /// Send a Start command with a bounded deadline.
    ///
    /// Use this from actor/RPC/admin paths. A session task parked on TCP write
    /// back-pressure may stop draining its bounded command channel; the
    /// unbounded [`Self::start`] helper is retained for call sites that can
    /// tolerate waiting.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has exited or the command is not
    /// accepted before `deadline`.
    pub async fn start_timeout(&self, deadline: Duration) -> Result<(), PeerCommandError> {
        self.send_simple_command_timeout(PeerCommand::Start, "start", deadline)
            .await
    }

    /// Start an inbound replacement session with a bounded deadline, keeping
    /// the replaced session's NOTIFICATION streak.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has exited or the command is not
    /// accepted before `deadline`.
    pub async fn start_inbound_timeout(
        &self,
        notification_idle_failures: u32,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        self.send_simple_command_timeout(
            PeerCommand::StartInbound {
                notification_idle_failures,
            },
            "start_inbound",
            deadline,
        )
        .await
    }

    /// Send a Stop command for graceful teardown.
    ///
    /// The optional `reason` is included in the Cease NOTIFICATION (RFC 9003).
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has already exited.
    pub async fn stop(
        &self,
        reason: Option<Bytes>,
    ) -> Result<(), mpsc::error::SendError<PeerCommand>> {
        self.commands.send(PeerCommand::disable(reason)).await
    }

    /// Send a typed BFD-down command with a bounded deadline.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has exited or the command is not
    /// accepted before `deadline`.
    pub async fn bfd_down_timeout(&self, deadline: Duration) -> Result<(), PeerCommandError> {
        self.send_simple_command_timeout(PeerCommand::BfdDown, "BFD down", deadline)
            .await
    }

    /// Send a Shutdown command and wait for the task to finish.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task panicked.
    pub async fn shutdown(self) -> Result<Result<(), TransportError>, tokio::task::JoinError> {
        let _ = self.commands.send(PeerCommand::Shutdown).await;
        self.task.await
    }

    /// Send a Shutdown command and wait for the task within a single bounded
    /// deadline.
    ///
    /// The `deadline` is a single budget shared across both the bounded
    /// command-channel send and the task join — it is an absolute instant, not
    /// re-applied per phase — so the total wait never exceeds `deadline`. If the
    /// deadline expires in either phase, the session task is aborted before
    /// returning [`PeerShutdownError::TimedOut`]. This avoids the actor-wedge fix
    /// turning into an unowned live-session leak. The aborted session still
    /// ends in the RIB: its held messages, its `PeerDown` included, are
    /// delivered once the RIB channel has room, without the caller waiting.
    ///
    /// # Errors
    ///
    /// Returns [`PeerShutdownError::TimedOut`] after aborting the task when the
    /// deadline expires, or [`PeerShutdownError::Join`] if the task joined with
    /// an error before the deadline.
    pub async fn shutdown_timeout(
        self,
        deadline: Duration,
    ) -> Result<Result<(), TransportError>, PeerShutdownError> {
        let deadline_at = tokio::time::Instant::now() + deadline;
        self.shutdown_at(deadline_at, deadline).await
    }

    /// Stop and join under an existing round deadline, aborting and joining
    /// even when the previous phase consumed the entire window.
    ///
    /// # Errors
    ///
    /// Returns the same outcomes as [`Self::shutdown_timeout`].
    #[doc(hidden)]
    pub async fn shutdown_until(
        self,
        deadline_at: tokio::time::Instant,
    ) -> Result<Result<(), TransportError>, PeerShutdownError> {
        let deadline = deadline_at.saturating_duration_since(tokio::time::Instant::now());
        self.shutdown_at(deadline_at, deadline).await
    }

    /// [`Self::shutdown_until`] with [`PeerCommand::ShutdownForRestart`].
    ///
    /// # Errors
    ///
    /// Returns the same outcomes as [`Self::shutdown_timeout`].
    #[doc(hidden)]
    pub async fn shutdown_for_restart_until(
        self,
        deadline_at: tokio::time::Instant,
    ) -> Result<Result<(), TransportError>, PeerShutdownError> {
        let deadline = deadline_at.saturating_duration_since(tokio::time::Instant::now());
        self.shutdown_command_at(deadline_at, deadline, PeerCommand::ShutdownForRestart, None)
            .await
            .0
    }

    /// Stop and join a session whose peer is being re-added under the same
    /// RIB slot. The actor ends earlier retention under its own owner session
    /// id and reports that before it starts any stop action; the caller then
    /// knows whether the required purge was enqueued instead of inferring it
    /// from a best-effort send. A replacement that disables the peer passes
    /// `hard_reset` and its shutdown communication.
    ///
    /// # Errors
    ///
    /// Returns the same outcomes as [`Self::shutdown_timeout`], in
    /// [`ReplacementShutdown::outcome`].
    #[doc(hidden)]
    pub async fn shutdown_for_replacement_until(
        self,
        reason: Option<Bytes>,
        hard_reset: bool,
        deadline_at: tokio::time::Instant,
    ) -> ReplacementShutdown {
        let deadline = deadline_at.saturating_duration_since(tokio::time::Instant::now());
        let (purged, ack) = oneshot::channel();
        let (outcome, purged) = self
            .shutdown_command_at(
                deadline_at,
                deadline,
                PeerCommand::ShutdownForReplacement {
                    reason,
                    hard_reset,
                    purged,
                },
                Some(ack),
            )
            .await;
        ReplacementShutdown { outcome, purged }
    }

    async fn shutdown_at(
        self,
        deadline_at: tokio::time::Instant,
        deadline: Duration,
    ) -> Result<Result<(), TransportError>, PeerShutdownError> {
        self.shutdown_command_at(deadline_at, deadline, PeerCommand::Shutdown, None)
            .await
            .0
    }

    async fn shutdown_command_at(
        mut self,
        deadline_at: tokio::time::Instant,
        deadline: Duration,
        command: PeerCommand,
        mut ack: Option<oneshot::Receiver<()>>,
    ) -> (Result<Result<(), TransportError>, PeerShutdownError>, bool) {
        if deadline.is_zero() {
            self.task.abort();
            let _ = self.task.await;
            return (
                Err(PeerShutdownError::TimedOut {
                    operation: "shutdown",
                    deadline,
                }),
                false,
            );
        }
        if tokio::time::timeout_at(deadline_at, self.commands.send(command))
            .await
            .is_err()
        {
            self.task.abort();
            let _ = self.task.await;
            return (
                Err(PeerShutdownError::TimedOut {
                    operation: "shutdown",
                    deadline,
                }),
                false,
            );
        }
        let outcome = match tokio::time::timeout_at(deadline_at, &mut self.task).await {
            Ok(result) => result.map_err(PeerShutdownError::Join),
            Err(_elapsed) => {
                self.task.abort();
                let _ = self.task.await;
                Err(PeerShutdownError::TimedOut {
                    operation: "shutdown",
                    deadline,
                })
            }
        };
        // The actor reports the purge before it can finish, so a joined task
        // has already sent it when it did. A recipient that ignored the
        // replacement command drops the report instead.
        let purged = ack
            .as_mut()
            .is_none_or(|receiver| matches!(receiver.try_recv(), Ok(())));
        (outcome, purged)
    }

    /// Request a purge reset with a bounded command-channel deadline.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task exited or cannot accept the
    /// command before `deadline`.
    pub async fn purge_reset_timeout(&self, deadline: Duration) -> Result<(), PeerCommandError> {
        self.send_simple_command_timeout(PeerCommand::PurgeReset, "purge reset", deadline)
            .await
    }

    /// Send a `CollisionDump` command (Cease/7 and tear down).
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has already exited.
    pub async fn collision_dump(&self) -> Result<(), mpsc::error::SendError<PeerCommand>> {
        self.commands.send(PeerCommand::CollisionDump).await
    }

    /// Send a `CollisionDump` command with a bounded deadline.
    ///
    /// # Errors
    ///
    /// Returns an error if the session task has exited or the command is not
    /// accepted before `deadline`.
    pub async fn collision_dump_timeout(&self, deadline: Duration) -> Result<(), PeerCommandError> {
        self.send_simple_command_timeout(PeerCommand::CollisionDump, "collision_dump", deadline)
            .await
    }

    /// Dump the session as a collision loser unless it is Established
    /// ([`PeerCommand::CollisionDumpUnlessEstablished`]). Outcomes as for
    /// [`Self::shutdown_unless_established_timeout`], except that held RIB
    /// admission does not refuse it.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, drops the reply, or
    /// does not answer within `deadline`.
    pub async fn collision_dump_unless_established_timeout(
        &self,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::collision_dump_unless_established_with(self.commands.clone(), deadline).await
    }

    /// Owned sender form of [`Self::collision_dump_unless_established_timeout`].
    #[doc(hidden)]
    pub async fn collision_dump_unless_established_with(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::conditional_shutdown(
            commands,
            |reply, ticket| PeerCommand::CollisionDumpUnlessEstablished { reply, ticket },
            "collision_dump_unless_established",
            deadline,
        )
        .await
    }

    /// Close an Established Graceful Restart session whose peer reconnected
    /// ([`PeerCommand::CloseForGracefulRestart`]). Outcomes as for
    /// [`Self::shutdown_unless_established_timeout`].
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, drops the reply, or
    /// does not answer within `deadline`.
    pub async fn close_for_graceful_restart_timeout(
        &self,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::close_for_graceful_restart_with(self.commands.clone(), deadline).await
    }

    /// Owned sender form of [`Self::close_for_graceful_restart_timeout`].
    #[doc(hidden)]
    pub async fn close_for_graceful_restart_with(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::conditional_shutdown(
            commands,
            |reply, ticket| PeerCommand::CloseForGracefulRestart { reply, ticket },
            "close_for_graceful_restart",
            deadline,
        )
        .await
    }

    /// Reserve an inbound collision candidate for promotion.
    ///
    /// `Ok(false)` means the candidate has already fallen to Idle. Any error
    /// means the reservation is unknown and the candidate must not be
    /// promoted; after a timeout the command may still be handled later.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, drops the reply, or
    /// does not answer within `deadline`.
    pub async fn claim_collision_promotion_timeout(
        &self,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        let commands = self.commands.clone();
        match tokio::time::timeout(deadline, async move {
            let (reply, claimed) = oneshot::channel();
            commands
                .send(PeerCommand::ClaimCollisionPromotion { reply })
                .await
                .map_err(|_| PeerCommandError::SessionExited)?;
            claimed.await.map_err(|_| PeerCommandError::ReplyDropped)
        })
        .await
        {
            Ok(result) => result,
            Err(_elapsed) => Err(PeerCommandError::TimedOut {
                operation: "claim_collision_promotion",
                deadline,
            }),
        }
    }

    /// Shut the session down unless it is Established
    /// ([`PeerCommand::ShutdownUnlessEstablished`]).
    ///
    /// `Ok(false)` means the session is Established and keeps running;
    /// `Ok(true)` means it was shut down and can no longer establish. A
    /// timeout means the session never acted and never will: the command is
    /// withdrawn ([`CommandTicket`]), and the session keeps running in its
    /// current state, which the caller must re-check.
    /// Held RIB admission returns [`PeerCommandError::PendingRibAdmission`] before
    /// retirement, leaving the live session owned by this handle.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, drops the reply, or
    /// does not answer within `deadline`.
    pub async fn shutdown_unless_established_timeout(
        &self,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::conditional_shutdown(
            self.commands.clone(),
            |reply, ticket| PeerCommand::ShutdownUnlessEstablished { reply, ticket },
            "shutdown_unless_established",
            deadline,
        )
        .await
    }

    /// Shut the session down unless it is past TCP: `OpenSent`,
    /// `OpenConfirm` or Established ([`PeerCommand::ShutdownUnlessConnected`]).
    /// Outcomes as for [`Self::shutdown_unless_established_timeout`].
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, drops the reply, or
    /// does not answer within `deadline`.
    pub async fn shutdown_unless_connected_timeout(
        &self,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::conditional_shutdown(
            self.commands.clone(),
            |reply, ticket| PeerCommand::ShutdownUnlessConnected { reply, ticket },
            "shutdown_unless_connected",
            deadline,
        )
        .await
    }

    /// Send a conditional retirement and wait for its outcome. A command
    /// still queued at `deadline` is withdrawn, so `TimedOut` means it never
    /// acts; one the session already claimed has decided in that turn, and
    /// its reply is awaited.
    async fn conditional_shutdown(
        commands: mpsc::Sender<PeerCommand>,
        command: impl FnOnce(
            oneshot::Sender<Result<bool, PeerCommandError>>,
            CommandTicket,
        ) -> PeerCommand,
        operation: &'static str,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            command,
            operation,
            tokio::time::Instant::now() + deadline,
            deadline,
        )
        .await
    }

    /// Owned command sender for a conditional retirement inside a shared round.
    ///
    /// # Errors
    ///
    /// Returns the same outcomes as [`Self::shutdown_unless_established_timeout`].
    #[doc(hidden)]
    pub async fn shutdown_unless_established_until(
        commands: mpsc::Sender<PeerCommand>,
        deadline_at: tokio::time::Instant,
    ) -> Result<bool, PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::ShutdownUnlessEstablished { reply, ticket },
            "shutdown_unless_established",
            deadline_at,
            deadline_at.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await
    }

    /// Owned command sender for a handshake-preserving retirement in a round.
    ///
    /// # Errors
    ///
    /// Returns the same outcomes as [`Self::shutdown_unless_connected_timeout`].
    #[doc(hidden)]
    pub async fn shutdown_unless_connected_until(
        commands: mpsc::Sender<PeerCommand>,
        deadline_at: tokio::time::Instant,
    ) -> Result<bool, PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::ShutdownUnlessConnected { reply, ticket },
            "shutdown_unless_connected",
            deadline_at,
            deadline_at.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await
    }

    async fn send_ticketed_command_until<T>(
        commands: mpsc::Sender<PeerCommand>,
        command: impl FnOnce(oneshot::Sender<Result<T, PeerCommandError>>, CommandTicket) -> PeerCommand,
        operation: &'static str,
        deadline_at: tokio::time::Instant,
        deadline: Duration,
    ) -> Result<T, PeerCommandError> {
        if deadline.is_zero() {
            return Err(PeerCommandError::TimedOut {
                operation,
                deadline,
            });
        }
        let ticket = CommandTicket::default();
        let (reply_tx, mut reply_rx) = oneshot::channel();
        let command = command(reply_tx, ticket.clone());
        let outcome = tokio::time::timeout_at(deadline_at, async {
            commands
                .send(command)
                .await
                .map_err(|_| PeerCommandError::SessionExited)?;
            (&mut reply_rx)
                .await
                .map_err(|_| PeerCommandError::ReplyDropped)?
        })
        .await;
        match outcome {
            Ok(result) => result,
            Err(_elapsed) if ticket.claim() => Err(PeerCommandError::TimedOut {
                operation,
                deadline,
            }),
            // The session claimed the ticket first and replies synchronously in
            // that turn (zero `.await`s between claim and `reply_tx.send`), so
            // awaiting the reply settles the outcome instead of racing it.
            Err(_elapsed) => reply_rx.await.map_err(|_| PeerCommandError::ReplyDropped)?,
        }
    }

    /// Activate shared max-prefix capacity metrics after collision promotion.
    ///
    /// The command is acknowledged only after an already-Established actor has
    /// published its exact current snapshot. The manager sends it after the
    /// retiring primary has terminated, so that primary's final reap cannot erase
    /// the promoted owner.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable or does not acknowledge
    /// within `deadline`.
    pub async fn activate_max_prefix_metrics_timeout(
        &self,
        notification_idle_failures: u32,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        let commands = self.commands.clone();
        match tokio::time::timeout(deadline, async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            commands
                .send(PeerCommand::ActivateMaxPrefixMetrics {
                    notification_idle_failures,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| PeerCommandError::SessionExited)?;
            reply_rx.await.map_err(|_| PeerCommandError::ReplyDropped)
        })
        .await
        {
            Ok(result) => result,
            Err(_elapsed) => Err(PeerCommandError::TimedOut {
                operation: "activate_max_prefix_metrics",
                deadline,
            }),
        }
    }

    /// Send a ROUTE-REFRESH message for the given address family.
    ///
    /// Returns `Ok(())` for a queued request or a family that needs no request.
    /// Returns an error if the session is not Established, the peer lacks
    /// the Route Refresh capability, or the family is not negotiated.
    ///
    /// # Errors
    ///
    /// Returns a typed error describing why the message was not sent.
    pub async fn send_route_refresh(&self, afi: Afi, safi: Safi) -> Result<(), PeerCommandError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.commands
            .send(PeerCommand::SendRouteRefresh {
                afi,
                safi,
                replay_retained: false,
                only_if_owed: false,
                ticket: CommandTicket::default(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| PeerCommandError::SessionExited)?;
        reply_rx
            .await
            .map_err(|_| PeerCommandError::ReplyDropped)?
            .map(|_| ())
    }

    /// Schedule one explicit wire replay within a bounded command deadline.
    ///
    /// This acknowledges scheduling only, not writer drain or collector receipt.
    ///
    /// # Errors
    /// Returns a session refusal, delivery error, or scheduling timeout.
    pub async fn replay_outbound_timeout(
        &self,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        match tokio::time::timeout(deadline, Self::replay_outbound_via(self.commands.clone())).await
        {
            Ok(result) => result,
            Err(_) => Err(PeerCommandError::TimedOut {
                operation: "replay_outbound",
                deadline,
            }),
        }
    }

    /// Schedule replay through an owned command sender. The caller owns the
    /// deadline, including any work it interleaves with this round trip.
    ///
    /// # Errors
    ///
    /// Returns a session refusal, delivery error, or dropped acknowledgement.
    pub async fn replay_outbound_via(
        commands: mpsc::Sender<PeerCommand>,
    ) -> Result<(), PeerCommandError> {
        let (reply, result) = oneshot::channel();
        commands
            .send(PeerCommand::ReplayOutbound { reply })
            .await
            .map_err(|_| PeerCommandError::SessionExited)?;
        result.await.map_err(|_| PeerCommandError::ReplyDropped)?
    }

    /// Switch this session's BMP event channel and monitored route views
    /// without resetting the BGP session.
    ///
    /// A filter change on the same active channel keeps its existing BMP
    /// stream (no second Peer Up). A newly installed channel sends a fresh
    /// Peer Up on an established session. Enabling post-policy Adj-RIB-In
    /// live stages its connection context in the RIB before this returns.
    ///
    /// # Errors
    ///
    /// Returns a session exit, dropped acknowledgement, or session refusal.
    pub async fn set_bmp_views_with(
        commands: &mpsc::Sender<PeerCommand>,
        tx: Option<mpsc::Sender<BmpEvent>>,
        filter: BmpMonitorFilter,
    ) -> Result<(), PeerCommandError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(PeerCommand::SetBmpViews {
                tx,
                filter,
                reply: reply_tx,
            })
            .await
            .map_err(|_| PeerCommandError::SessionExited)?;
        reply_rx.await.map_err(|_| PeerCommandError::ReplyDropped)?
    }

    /// Send a ROUTE-REFRESH command with a bounded deadline.
    ///
    /// Wraps both the command-channel send and the session-side reply wait so a
    /// single stalled peer cannot park the peer-manager actor during
    /// `soft_reset_in`. A command still queued at `deadline` is withdrawn via
    /// [`CommandTicket`], so `TimedOut` proves the session did not send the
    /// refresh and will ignore it later; if the session claimed the ticket
    /// first, its synchronous reply is awaited so the caller learns the actual
    /// outcome.
    ///
    /// # Errors
    ///
    /// Returns a typed error describing why the message was not sent, including
    /// [`PeerCommandError::TimedOut`] when the deadline expires before the
    /// session claims the command.
    pub async fn send_route_refresh_timeout(
        &self,
        afi: Afi,
        safi: Safi,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        Self::send_route_refresh_with(self.commands.clone(), afi, safi, false, false, deadline)
            .await
            .map(|_| ())
    }

    /// Driver-side variant of [`Self::send_route_refresh_timeout`] that takes
    /// an owned command sender, so several sessions' requests can run at once.
    /// `replay_retained` and `only_if_owed` are those fields of
    /// [`PeerCommand::SendRouteRefresh`].
    ///
    /// # Errors
    ///
    /// As [`Self::send_route_refresh_timeout`].
    pub async fn send_route_refresh_with(
        commands: mpsc::Sender<PeerCommand>,
        afi: Afi,
        safi: Safi,
        replay_retained: bool,
        only_if_owed: bool,
        deadline: Duration,
    ) -> Result<RefreshAnswer, PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::SendRouteRefresh {
                afi,
                safi,
                replay_retained,
                only_if_owed,
                ticket,
                reply,
            },
            "send_route_refresh",
            tokio::time::Instant::now() + deadline,
            deadline,
        )
        .await
    }

    /// Query the current session state.
    ///
    /// # Errors
    ///
    /// Returns `None` if the session task has exited or the reply was dropped.
    pub async fn query_state(&self) -> Option<PeerSessionState> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.commands
            .send(PeerCommand::QueryState { reply: reply_tx })
            .await
            .ok()?;
        reply_rx.await.ok()
    }

    /// Query the current session state with a bounded deadline.
    ///
    /// Wraps both the command-channel `send` and the oneshot reply in
    /// `tokio::time::timeout`. Returns `None` on timeout, on a full command
    /// channel that doesn't drain in time, or if the session task has exited.
    ///
    /// Prefer this over [`Self::query_state`] in any RPC or admin path: a session
    /// task parked on TCP write back-pressure cannot service `QueryState`
    /// commands, and the unbounded variant will hang the caller for as long
    /// as the peer's outbound buffer stays full.
    ///
    /// `None` conflates "deadline expired" with "session task gone". Callers
    /// whose action on a dead task differs from their action on a slow one
    /// (e.g. collision resolution, where a timed-out task may still be an
    /// Established session) must use [`Self::query_state_outcome`] instead.
    pub async fn query_state_timeout(&self, deadline: Duration) -> Option<PeerSessionState> {
        Self::query_state_with(self.commands.clone(), deadline).await
    }

    /// Bounded state query that distinguishes a deadline expiry from a dead
    /// session task, unlike [`Self::query_state_timeout`] which flattens both
    /// to `None`.
    ///
    /// - [`StateQueryOutcome::TimedOut`]: the deadline expired before the
    ///   session task answered (or before the bounded command channel
    ///   accepted the query). The task may still be alive — e.g. parked on
    ///   TCP write back-pressure — so its session may be in any state,
    ///   including Established.
    /// - [`StateQueryOutcome::SessionGone`]: the session task has exited
    ///   (command channel closed, or the reply was dropped during task
    ///   teardown). There is no live session behind this handle.
    pub async fn query_state_outcome(&self, deadline: Duration) -> StateQueryOutcome {
        Self::query_state_outcome_with(self.commands.clone(), deadline).await
    }

    /// Driver-side variant of [`Self::query_state_outcome`] that takes an
    /// owned command sender. Unlike [`Self::query_state_with`], this preserves
    /// the distinction between a live session that missed its deadline and a
    /// session task that has exited, so transaction owners can retry only the
    /// former without extending the caller's absolute settlement window.
    pub async fn query_state_outcome_with(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
    ) -> StateQueryOutcome {
        Self::query_state_outcome_until(commands, tokio::time::Instant::now() + deadline).await
    }

    /// Read a captured session within the remaining part of a shared round.
    #[doc(hidden)]
    pub async fn query_state_outcome_until(
        commands: mpsc::Sender<PeerCommand>,
        deadline_at: tokio::time::Instant,
    ) -> StateQueryOutcome {
        if deadline_at <= tokio::time::Instant::now() {
            return StateQueryOutcome::TimedOut;
        }
        let queried = tokio::time::timeout_at(deadline_at, async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if commands
                .send(PeerCommand::QueryState { reply: reply_tx })
                .await
                .is_err()
            {
                return None;
            }
            reply_rx.await.ok()
        })
        .await;
        match queried {
            Err(_elapsed) => StateQueryOutcome::TimedOut,
            Ok(None) => StateQueryOutcome::SessionGone,
            Ok(Some(state)) => StateQueryOutcome::State(state),
        }
    }

    /// Driver-side variant of [`Self::query_state_timeout`] that takes an
    /// owned command sender, so it can run inside a `tokio::spawn`-ed
    /// `'static` future. Use [`Self::commands_sender`] to obtain the
    /// sender, then spawn one task per peer for concurrent fan-out.
    pub async fn query_state_with(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
    ) -> Option<PeerSessionState> {
        // Outer Result is Err on timeout → flatten to None. Inner Option is
        // None when either the send failed (channel closed) or the reply
        // was dropped (session task gone).
        tokio::time::timeout(deadline, async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            commands
                .send(PeerCommand::QueryState { reply: reply_tx })
                .await
                .ok()?;
            reply_rx.await.ok()
        })
        .await
        .ok()
        .flatten()
    }

    /// Bounded checkpoint-only query for current negotiated GR/Add-Path truth.
    ///
    /// Returns `None` on timeout, channel closure, or session exit. Callers
    /// must reject the complete checkpoint rather than publishing a partial
    /// peer inventory when any candidate cannot answer.
    pub async fn query_warm_checkpoint_state_with(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
    ) -> Option<WarmCheckpointSessionState> {
        tokio::time::timeout(deadline, async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            commands
                .send(PeerCommand::QueryWarmCheckpointState { reply: reply_tx })
                .await
                .ok()?;
            reply_rx.await.ok()
        })
        .await
        .ok()
        .flatten()
    }

    /// Clone of the peer command channel sender.
    ///
    /// Use with [`Self::query_state_with`] to drive per-peer queries
    /// from `tokio::spawn`-ed tasks (which require their future to be
    /// `'static`). The command channel is bounded (`COMMAND_BUFFER`),
    /// so callers should still wrap any send in a timeout —
    /// `query_state_with` does this for you.
    #[must_use]
    pub fn commands_sender(&self) -> mpsc::Sender<PeerCommand> {
        self.commands.clone()
    }

    /// Replace the effective import policy chain for this session.
    ///
    /// The new chain applies to future inbound UPDATE processing only.
    ///
    /// # Errors
    ///
    /// Returns [`PeerCommandError::SessionExited`] if the session task's
    /// command channel is closed, or [`PeerCommandError::ReplyDropped`] if the
    /// task accepted the command but dropped the reply before responding.
    pub async fn update_import_policy(
        &self,
        policy: Option<PolicyChain>,
        install: ImportPolicyInstall,
    ) -> Result<(), PeerCommandError> {
        let ticket = CommandTicket::default();
        Self::update_import_policy_via(self.commands.clone(), policy, install, None, ticket).await
    }

    /// Bounded variant of [`Self::update_import_policy`].
    ///
    /// Use this from the peer-manager actor: without a deadline a single
    /// back-pressured peer can park the actor and cascade into a `GetHealth`
    /// wedge. A command still queued at `deadline` is withdrawn via
    /// [`CommandTicket`], so `TimedOut` proves the session kept the chain it
    /// had. If the session claimed the ticket first, its real answer is
    /// returned.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the session is unreachable, replies with one, or
    /// doesn't claim the command inside `deadline`.
    pub async fn update_import_policy_timeout(
        &self,
        policy: Option<PolicyChain>,
        install: ImportPolicyInstall,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        Self::update_import_policy_with(self.commands.clone(), policy, install, None, deadline)
            .await
    }

    /// Owned-sender variant of [`Self::update_import_policy_timeout`]. See
    /// [`Self::update_export_policy_with`] for rationale.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, replies with one, or
    /// does not claim the command inside `deadline`.
    pub async fn update_import_policy_with(
        commands: mpsc::Sender<PeerCommand>,
        policy: Option<PolicyChain>,
        install: ImportPolicyInstall,
        limits: Option<ImportLimits>,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::UpdateImportPolicy {
                policy: policy.map(Box::new),
                limits: limits.map(Box::new),
                install,
                ticket,
                reply,
            },
            "update_import_policy",
            tokio::time::Instant::now() + deadline,
            deadline,
        )
        .await
    }

    /// Owned-sender, deadline-free variant of [`Self::update_import_policy`].
    /// See [`Self::update_export_policy_via`] for rationale.
    ///
    /// # Errors
    ///
    /// Returns [`PeerCommandError::SessionExited`] if the session task's
    /// command channel is closed, or [`PeerCommandError::ReplyDropped`] if the
    /// task accepted the command but dropped the reply before responding.
    pub async fn update_import_policy_via(
        commands: mpsc::Sender<PeerCommand>,
        policy: Option<PolicyChain>,
        install: ImportPolicyInstall,
        limits: Option<ImportLimits>,
        ticket: CommandTicket,
    ) -> Result<(), PeerCommandError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(PeerCommand::UpdateImportPolicy {
                policy: policy.map(Box::new),
                limits: limits.map(Box::new),
                install,
                ticket,
                reply: reply_tx,
            })
            .await
            .map_err(|_| PeerCommandError::SessionExited)?;
        reply_rx.await.map_err(|_| PeerCommandError::ReplyDropped)?
    }

    /// Query this session's import-decision cache (ADR-0073).
    ///
    /// Bounded like [`Self::query_state_outcome`]: a session parked on TCP
    /// write back-pressure cannot service the command, so the caller must not
    /// block indefinitely. The typed result keeps that timeout distinct from
    /// an exited session task.
    pub async fn explain_import_policy_timeout(
        &self,
        afi: Afi,
        safi: Safi,
        prefix: Prefix,
        path_id: Option<u32>,
        deadline: Duration,
    ) -> SessionQueryOutcome<Result<ImportExplainReply, AllPathMatchLimitExceeded>> {
        Self::explain_import_policy_with(
            self.commands.clone(),
            afi,
            safi,
            prefix,
            path_id,
            deadline,
        )
        .await
    }

    /// Owned sender form of [`Self::explain_import_policy_timeout`].
    #[doc(hidden)]
    pub async fn explain_import_policy_with(
        commands: mpsc::Sender<PeerCommand>,
        afi: Afi,
        safi: Safi,
        prefix: Prefix,
        path_id: Option<u32>,
        deadline: Duration,
    ) -> SessionQueryOutcome<Result<ImportExplainReply, AllPathMatchLimitExceeded>> {
        Self::query_outcome(commands, deadline, |reply| {
            PeerCommand::ExplainImportPolicy {
                afi,
                safi,
                prefix,
                path_id,
                reply,
            }
        })
        .await
    }

    /// Read access to the input this session keeps under
    /// `retain_pre_policy`.
    #[must_use]
    pub fn pre_policy_reader(&self) -> PrePolicyReader {
        PrePolicyReader::new(&self.commands)
    }

    /// LAN-472: bounded snapshot of this session's retained rejected
    /// routes. Same timeout contract as
    /// [`Self::explain_import_policy_timeout`].
    pub async fn list_rejected_routes_timeout(
        &self,
        deadline: Duration,
    ) -> SessionQueryOutcome<RejectedRoutesReply> {
        self.list_rejected_routes_page_timeout(deadline, None, None)
            .await
    }

    /// Bounded paged snapshot of this session's retained rejected routes.
    /// Clones only the entries belonging to the requested page.
    pub async fn list_rejected_routes_page_timeout(
        &self,
        deadline: Duration,
        after: Option<ImportDecisionKey>,
        page_size: Option<usize>,
    ) -> SessionQueryOutcome<RejectedRoutesReply> {
        Self::list_rejected_routes_page_with(self.commands.clone(), deadline, after, page_size)
            .await
    }

    /// Owned sender form of [`Self::list_rejected_routes_page_timeout`].
    #[doc(hidden)]
    pub async fn list_rejected_routes_page_with(
        commands: mpsc::Sender<PeerCommand>,
        deadline: Duration,
        after: Option<ImportDecisionKey>,
        page_size: Option<usize>,
    ) -> SessionQueryOutcome<RejectedRoutesReply> {
        Self::query_outcome(commands, deadline, |reply| {
            PeerCommand::ListRejectedRoutes {
                after,
                page_size,
                reply,
            }
        })
        .await
    }

    /// Bounded snapshot of this session's import-chain per-term hit
    /// counters. A successful `Reply(None)` means no import chain is installed;
    /// timeout and task exit remain distinct outcomes.
    pub async fn query_import_policy_term_hits_timeout(
        &self,
        deadline: Duration,
    ) -> SessionQueryOutcome<Option<ImportPolicyTermHits>> {
        Self::query_import_policy_term_hits_with_deadline(
            self.commands.clone(),
            tokio::time::Instant::now() + deadline,
        )
        .await
    }

    /// Owned-sender variant of
    /// [`Self::query_import_policy_term_hits_timeout`] using an absolute
    /// deadline across both bounded-channel admission and the session reply.
    ///
    /// This is intended for concurrent fleet collectors that must share one
    /// aggregate budget instead of granting every peer a fresh duration.
    pub async fn query_import_policy_term_hits_with_deadline(
        commands: mpsc::Sender<PeerCommand>,
        deadline: tokio::time::Instant,
    ) -> SessionQueryOutcome<Option<ImportPolicyTermHits>> {
        Self::query_outcome_at(commands, deadline, |reply| {
            PeerCommand::QueryImportPolicyTermHits { reply }
        })
        .await
    }

    /// Replace the effective export policy chain for future `PeerUp` messages.
    ///
    /// The acknowledgement does not wait for the RIB: the session's
    /// collision-recovery update may still be waiting for room there.
    /// The new chain is also used when the session next registers with the RIB.
    /// The caller must separately commit the current outbound export policy
    /// through the RIB.
    ///
    /// # Errors
    ///
    /// Returns [`PeerCommandError::SessionExited`] if the session task's
    /// command channel is closed, or [`PeerCommandError::ReplyDropped`] if the
    /// task accepted the command but dropped the reply before responding.
    /// Returns [`PeerCommandError::CommandFailed`] if the RIB channel is closed.
    pub async fn update_export_policy(
        &self,
        policy: Option<PolicyChain>,
    ) -> Result<(), PeerCommandError> {
        let ticket = CommandTicket::default();
        Self::update_export_policy_via(self.commands.clone(), policy, ticket).await
    }

    /// Bounded variant of [`Self::update_export_policy`]. See
    /// [`Self::update_import_policy_timeout`] for rationale.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, replies with one,
    /// or doesn't claim the command inside `deadline`.
    pub async fn update_export_policy_timeout(
        &self,
        policy: Option<PolicyChain>,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        Self::update_export_policy_with(self.commands.clone(), policy, deadline).await
    }

    /// Owned-sender variant of [`Self::update_export_policy_timeout`]. This
    /// lets an actor select the bounded session step against its own dedicated
    /// read-only query lane without borrowing the managed peer entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, replies with one, or
    /// does not claim the command inside `deadline`.
    pub async fn update_export_policy_with(
        commands: mpsc::Sender<PeerCommand>,
        policy: Option<PolicyChain>,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::UpdateExportPolicy {
                policy: policy.map(Box::new),
                ticket,
                reply,
            },
            "update_export_policy",
            tokio::time::Instant::now() + deadline,
            deadline,
        )
        .await
    }

    /// Owned-sender, deadline-free variant of [`Self::update_export_policy`].
    ///
    /// The round trip carries no internal wall-clock timeout: a caller that
    /// interleaves other work with this future (the peer-manager actor
    /// servicing its readiness lane) owns the deadline and charges it only
    /// for the time it actually spends driving the round trip. A wall-clock
    /// `tokio::time::timeout` inside the round trip would keep counting
    /// while the caller is busy elsewhere, deducting that time from the
    /// session's allowance. At its deadline that caller claims `ticket` to
    /// withdraw the command; if the session was first, it awaits this future
    /// for the answer.
    ///
    /// # Errors
    ///
    /// Returns [`PeerCommandError::SessionExited`] if the session task's
    /// command channel is closed, or [`PeerCommandError::ReplyDropped`] if the
    /// task accepted the command but dropped the reply before responding.
    /// Returns [`PeerCommandError::CommandFailed`] if the RIB channel is closed.
    pub async fn update_export_policy_via(
        commands: mpsc::Sender<PeerCommand>,
        policy: Option<PolicyChain>,
        ticket: CommandTicket,
    ) -> Result<(), PeerCommandError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(PeerCommand::UpdateExportPolicy {
                policy: policy.map(Box::new),
                ticket,
                reply: reply_tx,
            })
            .await
            .map_err(|_| PeerCommandError::SessionExited)?;
        reply_rx.await.map_err(|_| PeerCommandError::ReplyDropped)?
    }

    /// Bounded hot-apply of reload-matrix `live` per-session runtime
    /// knobs ([`PeerCommand::UpdateRuntimeConfig`]). Mirrors
    /// [`Self::update_graceful_shutdown_timeout`]: a command still queued at
    /// `deadline` is withdrawn via [`CommandTicket`], so `TimedOut` proves the
    /// live session kept its old settings and will ignore the queued command
    /// later. If the session already claimed the ticket first, its synchronous
    /// reply is awaited so the caller learns the real outcome and queues any
    /// required outbound refresh.
    /// `Ok(true)` means an IPv6 unlock was queued, which sends that family's
    /// table once the RIB takes it, and no other family needs a forced refresh.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, replies with one,
    /// or doesn't claim the command inside `deadline`.
    #[expect(
        clippy::too_many_arguments,
        reason = "one parameter per hot-appliable runtime knob, mirroring PeerCommand::UpdateRuntimeConfig"
    )]
    pub async fn update_runtime_config_timeout(
        &self,
        max_prefixes: Option<u32>,
        max_prefixes_ipv4: Option<u32>,
        max_prefixes_ipv6: Option<u32>,
        max_prefixes_received_ipv4: Option<u32>,
        max_prefixes_received_ipv6: Option<u32>,
        max_prefixes_family: crate::config::FamilyPrefixLimits,
        max_prefix_action: crate::config::MaxPrefixAction,
        max_prefix_warning_percent: Option<u8>,
        gr_stale_routes_time: u64,
        gr_peer_restart_time_max: u16,
        local_ipv6_nexthop: Option<std::net::Ipv6Addr>,
        remove_private_as: crate::config::RemovePrivateAs,
        retain_pre_policy: bool,
        refusable: bool,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::update_runtime_config_with(
            self.commands.clone(),
            PeerRuntimeConfigUpdate {
                max_prefixes,
                max_prefixes_ipv4,
                max_prefixes_ipv6,
                max_prefixes_received_ipv4,
                max_prefixes_received_ipv6,
                max_prefixes_family,
                max_prefix_action,
                max_prefix_warning_percent,
                gr_stale_routes_time,
                gr_peer_restart_time_max,
                local_ipv6_nexthop,
                remove_private_as,
                retain_pre_policy,
            },
            refusable,
            deadline,
        )
        .await
    }

    /// Owned sender form of [`Self::update_runtime_config_timeout`].
    ///
    /// After a timeout, the command is withdrawn via [`CommandTicket`] and the
    /// live session keeps its old settings. If the session claimed the ticket
    /// before withdrawal, its synchronous reply is awaited instead of returning
    /// `TimedOut`.
    #[doc(hidden)]
    pub async fn update_runtime_config_with(
        commands: mpsc::Sender<PeerCommand>,
        config: PeerRuntimeConfigUpdate,
        refusable: bool,
        deadline: Duration,
    ) -> Result<bool, PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::UpdateRuntimeConfig {
                config: Box::new(config),
                refusable,
                ticket,
                reply,
            },
            "update_runtime_config",
            tokio::time::Instant::now() + deadline,
            deadline,
        )
        .await
    }

    /// Bounded add-only TCP-AO generation apply.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, rejects the candidate
    /// generation, fails to install or verify an MKT, drops its reply, or does
    /// not acknowledge inside `deadline`.
    pub async fn apply_tcp_ao_add_only_timeout(
        &self,
        desired: crate::TcpAoSessionGeneration,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        let commands = self.commands.clone();
        match tokio::time::timeout(deadline, async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            commands
                .send(PeerCommand::ApplyTcpAoAddOnly {
                    desired: Box::new(desired),
                    reply: reply_tx,
                })
                .await
                .map_err(|_| PeerCommandError::SessionExited)?;
            reply_rx.await.map_err(|_| PeerCommandError::ReplyDropped)?
        })
        .await
        {
            Ok(result) => result,
            Err(_elapsed) => Err(PeerCommandError::TimedOut {
                operation: "apply_tcp_ao_add_only",
                deadline,
            }),
        }
    }

    /// The slot that makes this session run its received routes through its
    /// import policy again when it next has a turn: locally with
    /// `[rpki] local_revalidation`, else as an inbound refresh of every
    /// negotiated family. [`OwedImportRefresh::ask`] fills it. It is for a
    /// caller the session is too busy to answer: it needs no room in the
    /// command queue, waits for nothing, and holds one request however often
    /// it is filled. A session that is not Established empties it and does
    /// nothing, since its next connection sends every route anew.
    #[must_use]
    pub fn owed_import_refresh(&self) -> Arc<OwedImportRefresh> {
        Arc::clone(&self.owed_import_refresh)
    }

    /// Store the desired RFC 8326 graceful-shutdown state for this session
    /// task's next `Established` handshake without mutating an already-live
    /// session. Call before sending [`PeerCommand::UpdateGracefulShutdown`] so
    /// a reconnect picks up the latest value and never regresses an earlier
    /// command.
    pub fn set_desired_graceful_shutdown(&self, enabled: bool) {
        self.desired_graceful_shutdown
            .store(enabled, Ordering::Release);
    }

    /// Bounded toggle of attaching the RFC 8326 `GRACEFUL_SHUTDOWN` community
    /// to outbound updates from this session. See
    /// [`Self::update_import_policy_timeout`] for rationale — same wedge class:
    /// a session task parked on TCP write back-pressure would otherwise park
    /// the peer-manager actor here, blocking every other gRPC RPC for as long
    /// as the session is wedged.
    ///
    /// Stores the desired state for the next `Established` handshake before
    /// sending the command. A command still queued at `deadline` is withdrawn
    /// via [`CommandTicket`], so `TimedOut` proves the live session keeps its
    /// old setting until a retry or its next session. If the session already
    /// claimed the ticket first, its synchronous reply is awaited so the
    /// caller learns the actual outcome and queues any required refresh.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is unreachable, replies with
    /// one, or doesn't claim the command inside `deadline`.
    pub async fn update_graceful_shutdown_timeout(
        &self,
        enabled: bool,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        self.set_desired_graceful_shutdown(enabled);
        Self::update_graceful_shutdown_with(self.commands.clone(), enabled, deadline).await
    }

    /// Driver-side variant of [`Self::update_graceful_shutdown_timeout`] that
    /// takes an owned command sender, so several sessions' toggles can run at
    /// once under one shared deadline. Callers must call
    /// [`Self::set_desired_graceful_shutdown`] on the handle first.
    ///
    /// After a timeout, the command is withdrawn via [`CommandTicket`] and the
    /// live session keeps its old setting until a retry or its next session. If
    /// the session claimed the ticket before withdrawal, its synchronous reply
    /// is awaited instead of returning `TimedOut`.
    ///
    /// # Errors
    ///
    /// As [`Self::update_graceful_shutdown_timeout`].
    pub async fn update_graceful_shutdown_with(
        commands: mpsc::Sender<PeerCommand>,
        enabled: bool,
        deadline: Duration,
    ) -> Result<(), PeerCommandError> {
        Self::send_ticketed_command_until(
            commands,
            |reply, ticket| PeerCommand::UpdateGracefulShutdown {
                enabled,
                ticket,
                reply,
            },
            "update_graceful_shutdown",
            tokio::time::Instant::now() + deadline,
            deadline,
        )
        .await
    }

    /// Check if the session task has finished.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Whether this session's FSM is Established, as the session last
    /// published it. No round trip: a session busy writing still reads true,
    /// and an ended session reads false. Fixture handles built with
    /// [`Self::from_parts`] always read false.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.established.state.load(Ordering::Acquire) != EstablishedPublication::DOWN
    }

    /// An Established session that cannot admit an RFC 4724 reconnect: neither
    /// ordinary nor long-lived Graceful Restart is negotiated.
    /// A negative answer is not proof that the session is down.
    #[must_use]
    pub fn established_without_graceful_restart(&self) -> bool {
        self.established.state.load(Ordering::Acquire) == EstablishedPublication::ESTABLISHED
    }

    /// Handle to this session's [`SessionEndRetention`] publication, kept
    /// across joining the actor through shutdown.
    #[doc(hidden)]
    #[must_use]
    pub fn session_end_retention_state(&self) -> SessionEndRetentionState {
        self.established.end_retention.clone()
    }

    /// What Graceful Restart may still hold after this session's last
    /// Established period, as the session decided when it left Established.
    /// Final once the session reported `BackToIdle`. Fixture handles built
    /// with [`Self::from_parts`] always read the default: nothing held.
    #[must_use]
    pub fn session_end_retention(&self) -> SessionEndRetention {
        self.established.end_retention()
    }

    /// The last session that can own the neighbor's RIB registration, for
    /// a replacement of this session (`session_id`) to name as superseded:
    /// this session once the RIB admitted its `PeerUp`, otherwise the
    /// predecessor inherited on replacement or promotion. A replacement
    /// that never registered does not hide the session before it.
    #[must_use]
    pub fn rib_registration_owner(&self, session_id: u64) -> Option<u64> {
        self.established.rib_registration_owner(session_id)
    }

    /// Record how this session's Established period ended, as the session
    /// would: a seam for peer-manager tests whose sessions never establish.
    #[doc(hidden)]
    pub fn publish_session_end_retention(&self, retention: SessionEndRetention) {
        self.established.set_end_retention(retention);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::future::{Future, poll_fn};
    use std::sync::Barrier;
    use std::task::Poll;

    #[tokio::test]
    async fn abort_reads_the_final_rib_owner_after_publication_settles() {
        struct PublishOnCancel(RibRegistrationState);
        impl Drop for PublishOnCancel {
            fn drop(&mut self) {
                self.0.0.registered.store(true, Ordering::Release);
            }
        }
        let publication = EstablishedPublication {
            registration: RibRegistrationState::new(Some(41)),
            ..EstablishedPublication::default()
        };
        let registered = publication.registration.clone();
        let (entered, ready) = oneshot::channel();
        let (commands, receiver) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let _receiver = receiver;
            let _publication = PublishOnCancel(registered);
            entered.send(()).unwrap();
            std::future::pending::<Result<(), TransportError>>().await
        });
        let mut handle = PeerHandle::from_parts(commands, task);
        handle.established = publication;
        ready.await.unwrap();
        assert_eq!(handle.rib_registration_owner(42), Some(41));
        // The guard establishes the final publication during cancellation,
        // after any premature snapshot but before abort/join returns.
        assert_eq!(handle.abort_and_rib_registration_owner(42).await, Some(42));
    }

    #[tokio::test]
    async fn abort_keeps_an_unregistered_actors_inherited_rib_owner() {
        let (commands, receiver) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let _receiver = receiver;
            std::future::pending::<Result<(), TransportError>>().await
        });
        let mut handle = PeerHandle::from_parts(commands, task);
        handle.established.registration = RibRegistrationState::new(Some(41));
        assert_eq!(handle.abort_and_rib_registration_owner(42).await, Some(41));
    }

    #[tokio::test]
    async fn peer_shutdown_error_preserves_join_source() {
        use std::error::Error;

        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        let join_error = task.await.expect_err("aborted task");
        let expected_display = format!("session task join error: {join_error}");
        let error = PeerShutdownError::Join(join_error);
        let source = error
            .source()
            .and_then(|source| source.downcast_ref::<JoinError>())
            .expect("underlying task error remains accessible");
        assert!(source.is_cancelled());
        assert_eq!(error.to_string(), expected_display);

        let timeout = PeerShutdownError::TimedOut {
            operation: "shutdown",
            deadline: Duration::from_millis(500),
        };
        assert!(timeout.source().is_none());
        assert_eq!(timeout.to_string(), "shutdown timed out after 500ms");
    }

    fn import_counter_descriptor(generation: u64) -> Arc<InstalledImportPolicy> {
        Arc::new(InstalledImportPolicy::new(
            SessionIdentity::default(),
            generation,
            Some(&PolicyChain::new(vec![])),
        ))
    }

    /// A chain with this many terms is read in one synchronous pass.
    fn many_term_descriptor(terms: usize) -> Arc<InstalledImportPolicy> {
        use rustbgpd_policy::rpol::compile_rpol;
        use rustbgpd_policy::sets::SetStore;
        use rustbgpd_policy::{NamedPolicy, PolicyChain};

        use std::fmt::Write as _;

        let mut body = String::new();
        for index in 0..terms {
            writeln!(body, " term t{index} {{ accept }}").expect("writing to a String");
        }
        let compiled = compile_rpol(&format!("policy wide {{\n{body}}}"), &mut SetStore::new())
            .expect("valid wide policy");
        let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "wide".to_string(),
            Arc::new(compiled),
        )]);
        Arc::new(InstalledImportPolicy::new(
            SessionIdentity::default(),
            0,
            Some(&chain),
        ))
    }

    /// The term pass has no await, so the caller's `timeout_at` cannot stop
    /// it: a deadline that passes mid-pass must end it at the next stride
    /// check instead of reading every remaining term. The test clock passes
    /// the deadline after 2,000 rows of 5,000; without the stride check the
    /// pass returns all 5,000 rows.
    #[tokio::test]
    async fn installed_counter_pass_stops_at_a_deadline_passed_mid_pass() {
        let installed = many_term_descriptor(5_000);
        let far = tokio::time::Instant::now() + Duration::from_secs(60);
        let rows = installed
            .observe(far, &AtomicU64::new(0))
            .await
            .unwrap()
            .expect("installed chain");
        assert_eq!(
            rows.terms.len(),
            5_000,
            "an unexpired pass reads every term"
        );

        installed
            .test_deadline_after_rows
            .store(2_000, Ordering::Relaxed);
        let yields = AtomicU64::new(0);
        let outcome = poll_fn(|cx| {
            let observe = installed.observe(far, &yields);
            tokio::pin!(observe);
            Poll::Ready(observe.poll(cx))
        })
        .await;
        assert!(
            matches!(outcome, Poll::Ready(Err(ImportPolicyStatsError::TimedOut))),
            "the pass ran past its deadline: {:?}",
            outcome.map(|result| result.map(|rows| rows.map(|rows| rows.terms.len())))
        );
        assert_eq!(
            yields.load(Ordering::Relaxed),
            0,
            "the check does not yield"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn published_import_counters_pending_busy_deadline_and_closure_are_distinct() {
        let (publication, receiver) = watch::channel(None);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let pending = PeerHandle::read_import_policy_counters(receiver.clone(), deadline);
        tokio::pin!(pending);
        assert!(
            poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        publication.send_replace(Some(Arc::new(InstalledImportPolicy::new(
            SessionIdentity::default(),
            0,
            None,
        ))));
        assert!(
            pending.await.unwrap().is_none(),
            "started chainless is available"
        );

        let installed = import_counter_descriptor(1);
        installed
            .test_error_busy
            .store(true, std::sync::atomic::Ordering::Relaxed);
        publication.send_replace(Some(Arc::clone(&installed)));
        let busy = PeerHandle::read_import_policy_counters(receiver.clone(), deadline);
        tokio::pin!(busy);
        assert!(
            poll_fn(|cx| Poll::Ready(busy.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        tokio::time::advance(Duration::from_millis(50)).await;
        assert!(matches!(
            poll_fn(|cx| Poll::Ready(busy.as_mut().poll(cx))).await,
            Poll::Ready(Err(ImportPolicyStatsError::TimedOut))
        ));

        let closing = PeerHandle::read_import_policy_counters(
            receiver.clone(),
            tokio::time::Instant::now() + Duration::from_secs(1),
        );
        tokio::pin!(closing);
        assert!(
            poll_fn(|cx| Poll::Ready(closing.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(publication);
        installed
            .test_error_busy
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(
            matches!(closing.await, Err(ImportPolicyStatsError::SessionGone)),
            "closure after acquisition must prevent cached success"
        );
        assert!(
            matches!(
                PeerHandle::read_import_policy_counters(receiver, tokio::time::Instant::now(),)
                    .await,
                Err(ImportPolicyStatsError::TimedOut)
            ),
            "deadline precedes closure"
        );

        let (publication, receiver) = watch::channel(None);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let waiting = PeerHandle::read_import_policy_counters(receiver, deadline);
        tokio::pin!(waiting);
        assert!(
            poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(publication);
        tokio::time::advance(Duration::from_millis(50)).await;
        assert!(
            matches!(waiting.await, Err(ImportPolicyStatsError::TimedOut)),
            "an already pending read preserves deadline precedence over closure"
        );
    }

    #[tokio::test]
    async fn published_import_counters_retain_only_active_reader_generations() {
        let (publication, receiver) = watch::channel(None);
        let mut readers = Vec::new();
        let mut generations = Vec::new();
        for generation in 0..4 {
            let installed = import_counter_descriptor(generation);
            installed
                .test_error_busy
                .store(true, std::sync::atomic::Ordering::Relaxed);
            generations.push(Arc::downgrade(&installed));
            publication.send_replace(Some(Arc::clone(&installed)));
            readers.push(tokio::spawn(PeerHandle::read_import_policy_counters(
                receiver.clone(),
                tokio::time::Instant::now() + Duration::from_secs(10),
            )));
            tokio::time::timeout(Duration::from_secs(1), async {
                while Arc::strong_count(&installed) != 3 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("reader pins the installed descriptor before replacement");
        }
        assert!(
            generations
                .iter()
                .all(|generation| generation.upgrade().is_some())
        );
        for reader in readers {
            reader.abort();
            assert!(reader.await.unwrap_err().is_cancelled());
        }
        assert!(
            generations[..3]
                .iter()
                .all(|generation| generation.upgrade().is_none()),
            "cancellation releases every superseded descriptor and its counter ownership"
        );
        drop((publication, receiver));
        assert!(
            generations
                .iter()
                .all(|generation| generation.upgrade().is_none())
        );
    }

    /// The descriptor keeps no label copy: its rows are labeled by the
    /// installed chain's own counter instance (ADR-0136 slice 1).
    /// Break-to-red: giving the descriptor a fresh counter instance instead of
    /// the chain's changes the instance id and splits the counts.
    #[tokio::test]
    async fn published_import_counters_are_labeled_by_the_installed_instance() {
        let file = rustbgpd_policy::rpol::RpolFile::parse(
            "policy member-import { term tag { set med 5; } term deny-all { reject } }",
        )
        .expect("clean rpol");
        let compiled = file
            .compile_policy(
                "member-import",
                &[],
                &mut rustbgpd_policy::sets::SetStore::new(),
            )
            .expect("policy exists");
        let chain = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
            "member-import".to_string(),
            Arc::new(compiled),
        )]);
        let installed = InstalledImportPolicy::new(SessionIdentity::default(), 3, Some(&chain));
        let instance = Arc::clone(chain.hit_counters());
        assert_eq!(
            installed.counters.as_ref().map(|counters| counters.id()),
            Some(instance.id()),
            "the descriptor holds the chain's own counter instance"
        );
        assert_eq!(
            instance.labels(),
            [(
                Some(Arc::from("member-import")),
                vec![Some("tag".to_string()), Some("deny-all".to_string())],
            )]
        );
        let (_publication, receiver) = watch::channel(Some(Arc::new(installed)));
        let snapshot = PeerHandle::read_import_policy_counters(
            receiver,
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(snapshot.generation, 3);
        assert_eq!(snapshot.terms, instance.term_hit_rows());
        assert_eq!(snapshot.terms.len(), 2);
    }

    #[tokio::test]
    async fn published_import_counters_follow_real_task_start_exit_and_replacement() {
        let (rib_tx, _rib_rx) = mpsc::channel(8);
        let config = TransportConfig::new(
            rustbgpd_fsm::PeerConfig::new(65001, 65002, "192.0.2.1".parse().unwrap()),
            "192.0.2.2:179".parse().unwrap(),
        );
        let old = PeerHandle::spawn(
            config.clone(),
            BgpMetrics::new(),
            rib_tx.clone(),
            Some(PolicyChain::new(vec![])),
            None,
            None,
            None,
            None,
            false,
        );
        let old_publication = old.import_policy_counters();
        assert!(
            old_publication.borrow().is_none(),
            "unpolled construction is pending"
        );
        let snapshot = PeerHandle::read_import_policy_counters(
            old_publication.clone(),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(snapshot.generation, 0);
        old.commands_sender()
            .send(PeerCommand::Shutdown)
            .await
            .unwrap();
        while !old.is_finished() {
            tokio::task::yield_now().await;
        }
        let successor = PeerHandle::spawn(
            config,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(
            matches!(
                PeerHandle::read_import_policy_counters(
                    old_publication,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                )
                .await,
                Err(ImportPolicyStatsError::SessionGone)
            ),
            "a completed but unreaped predecessor cannot become its successor"
        );
        assert!(
            PeerHandle::read_import_policy_counters(
                successor.import_policy_counters(),
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap()
            .is_none()
        );
        old.task.await.unwrap().unwrap();
        successor.shutdown().await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn published_import_counters_close_when_the_session_owner_panics() {
        let (publication, receiver) = watch::channel(None);
        let (commands, command_rx) = mpsc::channel(8);
        let (rib_tx, _rib_rx) = mpsc::channel(8);
        let (fail, failure) = oneshot::channel();
        let task = tokio::spawn(async move {
            let config = TransportConfig::new(
                rustbgpd_fsm::PeerConfig::new(65001, 65002, "192.0.2.1".parse().unwrap()),
                "192.0.2.2:179".parse().unwrap(),
            );
            let mut session = PeerSession::new(
                config,
                BgpMetrics::new(),
                command_rx,
                rib_tx,
                Some(PolicyChain::new(vec![])),
                None,
                None,
                None,
                None,
                false,
            );
            session.set_import_policy_counters(publication);
            failure.await.unwrap();
            // The real session owns the sole publisher when its task unwinds.
            panic!("test: session owner panicked");
        });
        let handle = PeerHandle::from_parts_with_import_policy_counters(commands, task, receiver);
        assert!(
            PeerHandle::read_import_policy_counters(
                handle.import_policy_counters(),
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap()
            .is_some()
        );
        fail.send(()).unwrap();
        while !handle.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            PeerHandle::read_import_policy_counters(
                handle.import_policy_counters(),
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await,
            Err(ImportPolicyStatsError::SessionGone)
        ));
        assert!(handle.task.await.unwrap_err().is_panic());
    }

    fn gauge(metrics: &BgpMetrics, name: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .and_then(|family| family.get_metric().first().cloned())
            .map(|metric| metric.get_gauge().get_value())
            .unwrap()
    }

    fn assert_gauge(metrics: &BgpMetrics, name: &str, expected: f64) {
        let actual = gauge(metrics, name);
        assert!((actual - expected).abs() < f64::EPSILON, "{name}: {actual}");
    }

    fn notification(producer: u64, ordinal: u8) -> SessionNotification {
        let host = u8::try_from(producer % 250 + 1).unwrap();
        let peer_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, host));
        match ordinal {
            0 => SessionNotification::OpenReceived {
                session_id: producer,
                role: SessionRole::Primary,
                peer_addr,
                remote_router_id: Ipv4Addr::new(198, 51, 100, 1),
                peer_asn: 65_000,
                graceful_restart: false,
            },
            1 => SessionNotification::BackToIdle {
                session_id: producer,
                role: SessionRole::Primary,
                peer_addr,
            },
            2 => SessionNotification::MaxPrefixExceeded {
                session_id: producer,
                role: SessionRole::Primary,
                peer_addr,
                count: usize::try_from(producer).unwrap(),
                bound: 1,
                family: None,
                received: false,
                path_limit: false,
            },
            _ => unreachable!(),
        }
    }

    fn identity(notification: &SessionNotification) -> (u64, u8) {
        match notification {
            SessionNotification::OpenReceived { session_id, .. } => (*session_id, 0),
            SessionNotification::BackToIdle { session_id, .. } => (*session_id, 1),
            SessionNotification::MaxPrefixExceeded { session_id, .. } => (*session_id, 2),
            SessionNotification::MaxPrefixWarning { session_id, .. } => (*session_id, 3),
            SessionNotification::TaskExited { session_id, .. } => (*session_id, 4),
        }
    }

    fn injected_panic() -> Result<(), TransportError> {
        panic!("injected session panic")
    }

    /// The exit notice reports a panic and an error return, and nothing for
    /// a clean return or an abort. `join_exited` returns the panic message.
    /// Mutation-red: checking only the error return misses the panic, and
    /// sending from every drop reports the aborted task.
    #[tokio::test]
    async fn session_task_exit_notice_reports_panics_and_errors_only() {
        let (sender, mut receiver) = session_notification_channel(BgpMetrics::new());
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let watched = |id| {
            SessionTaskExitNotice::new(Some(sender.clone()), SessionIdentity::primary(id), peer)
        };
        let (keep_open, open_rx) = mpsc::channel::<PeerCommand>(1);

        let exit = watched(1);
        let clean = tokio::spawn(async move { exit.finish(Ok(())) });
        clean.await.unwrap().unwrap();
        let exit = watched(2);
        let failed = tokio::spawn(async move {
            exit.finish(Err(TransportError::Io(std::io::Error::other("boom"))))
        });
        assert!(failed.await.unwrap().is_err());
        let exit = watched(3);
        let (fail, failure) = oneshot::channel::<()>();
        let panicked = tokio::spawn(async move {
            let _exit = exit;
            let _ = failure.await;
            injected_panic()
        });
        let panicked = PeerHandle::from_parts(keep_open.clone(), panicked);
        let exit = watched(4);
        let aborted = tokio::spawn(async move {
            let _exit = exit;
            std::future::pending::<Result<(), TransportError>>().await
        });
        let aborted = PeerHandle::from_parts(keep_open, aborted);
        tokio::task::yield_now().await;
        fail.send(()).unwrap();

        let mut exits = Vec::new();
        while exits.len() < 2 {
            let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
                .await
                .expect("the exits are reported")
                .unwrap();
            let SessionNotification::TaskExited {
                session_id, cause, ..
            } = notification
            else {
                panic!("unexpected {notification:?}");
            };
            exits.push((session_id, cause));
        }
        // The notice is sent while the task unwinds, so its join is the panic.
        assert_eq!(
            panicked.join_exited().await.as_deref(),
            Some("injected session panic")
        );
        assert_eq!(aborted.join_exited().await, None);
        drop(open_rx);
        assert!(receiver.try_recv().is_err(), "the abort reports nothing");
        assert_eq!(
            exits,
            [
                (2, "I/O error: boom".to_owned()),
                (3, "panicked".to_owned())
            ]
        );
    }

    #[tokio::test]
    async fn session_notification_depth_tracks_700_by_3_exact_fifo_roster() {
        let metrics = BgpMetrics::new();
        let (sender, mut receiver) = session_notification_channel(metrics.clone());
        let mut producers = Vec::new();
        for producer in 0..700 {
            let sender = sender.clone();
            producers.push(tokio::spawn(async move {
                for ordinal in 0..3 {
                    sender.send(notification(producer, ordinal)).unwrap();
                }
            }));
        }
        for producer in producers {
            producer.await.unwrap();
        }
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 2_100.0);
        assert_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            2_100.0,
        );

        let mut roster = HashMap::<u64, Vec<u8>>::new();
        while let Ok(notification) = receiver.try_recv() {
            let (producer, ordinal) = identity(&notification);
            roster.entry(producer).or_default().push(ordinal);
        }
        assert_eq!(roster.len(), 700);
        assert!(roster.values().all(|ordinals| ordinals == &[0, 1, 2]));
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
        assert_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            2_100.0,
        );
    }

    #[tokio::test]
    async fn session_notification_async_recv_releases_exactly_once() {
        let metrics = BgpMetrics::new();
        let (sender, mut receiver) = session_notification_channel(metrics.clone());
        sender.send(notification(1, 0)).unwrap();
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 1.0);
        assert_eq!(identity(&receiver.recv().await.unwrap()), (1, 0));
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
    }

    #[test]
    fn session_notification_channel_drop_releases_after_receiver_cleanup() {
        let metrics = BgpMetrics::new();
        let (sender, mut receiver) = session_notification_channel(metrics.clone());
        sender.send(notification(1, 0)).unwrap();

        // Keep Tokio's queued value past wrapper cleanup, as can happen when a
        // send admitted before close finishes enqueueing after the drain loop.
        // This isolates ownership without relying on the producer's scheduling.
        let mut channel = mpsc::unbounded_channel().1;
        std::mem::swap(&mut channel, &mut receiver.inner);
        drop(receiver);
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 1.0);
        drop(channel);
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
        assert_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            1.0,
        );
    }

    #[test]
    fn session_notification_receiver_drop_drains_and_closed_send_rolls_back() {
        let metrics = BgpMetrics::new();
        let (sender, receiver) = session_notification_channel(metrics.clone());
        sender.send(notification(1, 0)).unwrap();
        let remaining = sender.clone();
        drop(receiver);
        assert_eq!(
            identity(&remaining.send(notification(2, 0)).unwrap_err().0),
            (2, 0)
        );
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
        assert_gauge(
            &metrics,
            "bgp_session_notification_outstanding_high_watermark",
            1.0,
        );

        let (sender, receiver) = session_notification_channel(metrics.clone());
        let barrier = Arc::new(Barrier::new(65));
        let mut producers = Vec::new();
        for producer in 0..64 {
            let sender = sender.clone();
            let barrier = Arc::clone(&barrier);
            producers.push(std::thread::spawn(move || {
                barrier.wait();
                sender.send(notification(producer, 0)).is_ok()
            }));
        }
        barrier.wait();
        drop(receiver);
        let outcomes = producers
            .into_iter()
            .map(|producer| producer.join().unwrap())
            .collect::<Vec<_>>();
        drop(sender);
        let succeeded = outcomes.iter().filter(|outcome| **outcome).count();
        let failed = outcomes.len() - succeeded;
        assert_eq!(succeeded + failed, 64);
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
        assert!(
            gauge(
                &metrics,
                "bgp_session_notification_outstanding_high_watermark"
            ) >= 1.0
        );
    }

    /// Dropping the receiver drops a queued warning without dequeueing it, so
    /// its scope's count stays nonzero. Later crossings must still try to send
    /// and report the closed channel instead of adding to that lost warning.
    /// Mutation-red: coalescing without checking the receiver returns `Ok`.
    #[test]
    fn max_prefix_warning_after_receiver_drop_reports_the_closed_channel() {
        let metrics = BgpMetrics::new();
        let (sender, receiver) = session_notification_channel(metrics.clone());
        let crossings = MaxPrefixWarningCrossings::default();
        let warning = || SessionNotification::MaxPrefixWarning {
            session_id: 1,
            role: SessionRole::Primary,
            peer_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            family: "aggregate",
            stage: "accepted",
            usage: 1,
            bound: 2,
            percent: 50,
            crossings: 1,
        };
        sender
            .send_max_prefix_warning(warning(), &crossings)
            .unwrap();
        drop(receiver);
        for _ in 0..2 {
            assert_eq!(
                identity(
                    &sender
                        .send_max_prefix_warning(warning(), &crossings)
                        .unwrap_err()
                        .0
                ),
                (1, 3)
            );
        }
        assert_gauge(&metrics, "bgp_session_notification_outstanding", 0.0);
    }

    #[test]
    fn peer_command_error_display_preserves_operator_text() {
        assert_eq!(
            PeerCommandError::SessionExited.to_string(),
            "session task exited"
        );
        assert_eq!(
            PeerCommandError::ReplyDropped.to_string(),
            "session task dropped reply"
        );
        assert_eq!(
            PeerCommandError::TimedOut {
                operation: "update_import_policy",
                deadline: Duration::from_secs(2),
            }
            .to_string(),
            "update_import_policy timed out after 2s"
        );
        assert_eq!(
            PeerCommandError::NotEstablished.to_string(),
            "session not Established"
        );
        assert_eq!(
            PeerCommandError::RouteRefreshUnsupported.to_string(),
            "peer lacks Route Refresh capability"
        );
        assert_eq!(
            PeerCommandError::FamilyNotNegotiated {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            }
            .to_string(),
            "Ipv4/Unicast not negotiated"
        );
        assert_eq!(
            PeerCommandError::SendFailed("writer closed".to_string()).to_string(),
            "send failed: writer closed"
        );
        assert_eq!(
            PeerCommandError::CommandFailed("export apply failed once".to_string()).to_string(),
            "export apply failed once"
        );
        assert_eq!(
            PeerCommandError::PendingRibAdmission.to_string(),
            "session has pending RIB admission; retry the command"
        );
    }

    /// Runs a bounded handle call on the paused clock and returns its result
    /// with the virtual time it consumed. The outer guard turns a lost bound
    /// into a test failure instead of a hang.
    async fn run_bounded<T>(call: impl Future<Output = T>) -> (T, Duration) {
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(10), call)
            .await
            .expect("bounded call must return at its deadline, not park on the stalled session");
        (result, start.elapsed())
    }

    /// Reproduces the `GetHealth` wedge mode where the session-task's
    /// `select!` is parked on TCP write back-pressure: the command does
    /// reach the receiver, but the reply is never sent. The bounded
    /// variant must surface this as `None` at the deadline,
    /// not hang for as long as the session stays parked.
    #[tokio::test(start_paused = true)]
    async fn query_state_with_bounds_when_reply_is_never_sent() {
        let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
        // Receiver pulls commands off the channel but holds them so the
        // contained reply_tx is never dropped — `reply_rx.await` blocks.
        let _drain = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(cmd) = rx.recv().await {
                held.push(cmd);
            }
        });

        let deadline = Duration::from_millis(50);
        let (result, elapsed) = run_bounded(PeerHandle::query_state_with(tx, deadline)).await;

        assert!(result.is_none(), "stalled reply must surface as None");
        assert_eq!(
            elapsed, deadline,
            "query_state_with must return exactly at its deadline"
        );
    }

    /// Reproduces the second wedge mode: with a command channel buffer
    /// of `COMMAND_BUFFER = 8`, repeated probes during a
    /// stall can fill the channel itself, so `tx.send().await` parks
    /// indefinitely. The bounded variant must surface that as `None` too,
    /// not hang on send.
    #[tokio::test(start_paused = true)]
    async fn query_state_with_bounds_when_command_channel_is_full() {
        let (tx, _rx) = mpsc::channel::<PeerCommand>(1);
        // Pre-fill the single-slot buffer; the receiver is never read, so
        // the next send blocks on permit acquisition forever.
        tx.send(PeerCommand::Start).await.unwrap();

        let deadline = Duration::from_millis(50);
        let (result, elapsed) = run_bounded(PeerHandle::query_state_with(tx, deadline)).await;

        assert!(result.is_none(), "blocked send must surface as None");
        assert_eq!(
            elapsed, deadline,
            "query_state_with must return exactly at its deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn owned_state_query_keeps_timeout_and_session_exit_distinct() {
        let (stalled_tx, _stalled_rx) = mpsc::channel::<PeerCommand>(1);
        stalled_tx.send(PeerCommand::Start).await.unwrap();
        let timed_out = tokio::spawn(PeerHandle::query_state_outcome_with(
            stalled_tx,
            Duration::from_millis(50),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(51)).await;
        assert!(matches!(
            timed_out.await.unwrap(),
            StateQueryOutcome::TimedOut
        ));

        let (gone_tx, gone_rx) = mpsc::channel::<PeerCommand>(1);
        drop(gone_rx);
        assert!(matches!(
            PeerHandle::query_state_outcome_with(gone_tx, Duration::from_millis(50)).await,
            StateQueryOutcome::SessionGone
        ));
    }

    fn handle_with_full_command_channel() -> (PeerHandle, mpsc::Receiver<PeerCommand>) {
        let (tx, rx) = mpsc::channel::<PeerCommand>(1);
        let task = tokio::spawn(async { Ok::<(), TransportError>(()) });
        (PeerHandle::from_parts(tx, task), rx)
    }

    async fn fill_command_channel(handle: &PeerHandle) {
        handle
            .commands
            .send(PeerCommand::Start)
            .await
            .expect("receiver is intentionally kept alive");
    }

    /// LAN-661 red proof: flattening any of these outcomes back to `Option`
    /// makes a stalled live task, an exited task, and a legitimate chainless
    /// reply indistinguishable, so at least one of these three assertions
    /// fails.
    #[tokio::test(start_paused = true)]
    async fn policy_query_outcomes_keep_timeout_exit_and_empty_chain_distinct() {
        let (stalled, _stalled_rx) = handle_with_full_command_channel();
        fill_command_channel(&stalled).await;
        let timeout = stalled
            .explain_import_policy_timeout(
                Afi::Ipv4,
                Safi::Unicast,
                Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                    Ipv4Addr::new(192, 0, 2, 0),
                    24,
                )),
                None,
                Duration::from_millis(50),
            )
            .await;
        assert!(
            matches!(timeout, SessionQueryOutcome::TimedOut),
            "stalled live session must not read as gone"
        );

        let (gone_tx, gone_rx) = mpsc::channel(1);
        drop(gone_rx);
        let gone = PeerHandle::from_parts(
            gone_tx,
            tokio::spawn(async { Ok::<(), TransportError>(()) }),
        )
        .list_rejected_routes_timeout(Duration::from_millis(50))
        .await;
        assert!(
            matches!(gone, SessionQueryOutcome::SessionGone),
            "closed session task must not read as a timeout"
        );

        let (chainless_tx, mut chainless_rx) = mpsc::channel(1);
        let chainless_task = tokio::spawn(async move {
            let Some(PeerCommand::QueryImportPolicyTermHits { reply }) = chainless_rx.recv().await
            else {
                panic!("expected import-policy term-hit query");
            };
            let _ = reply.send(None);
            Ok::<(), TransportError>(())
        });
        let chainless = PeerHandle::from_parts(chainless_tx, chainless_task)
            .query_import_policy_term_hits_timeout(Duration::from_millis(50))
            .await;
        assert!(
            matches!(chainless, SessionQueryOutcome::Reply(None)),
            "a healthy chainless session is an answered query"
        );
    }

    /// LAN-661: an owned sender entering a full command channel late in the
    /// fleet budget gets only the remaining time, not a fresh per-peer wait.
    #[tokio::test(start_paused = true)]
    async fn import_policy_query_full_channel_respects_absolute_deadline() {
        let (handle, _rx) = handle_with_full_command_channel();
        fill_command_channel(&handle).await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        tokio::time::advance(Duration::from_millis(40)).await;

        let start = tokio::time::Instant::now();
        let outcome = PeerHandle::query_import_policy_term_hits_with_deadline(
            handle.commands_sender(),
            deadline,
        )
        .await;

        assert!(matches!(outcome, SessionQueryOutcome::TimedOut));
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(10),
            "the full channel must consume only the remaining aggregate budget"
        );
    }

    /// LAN-661: `timeout_at` polls a ready inner future before observing an
    /// expired timer, so the explicit pre-check is load-bearing here: a closed
    /// session channel after the deadline is timeout, not session exit.
    #[tokio::test(start_paused = true)]
    async fn import_policy_query_expired_deadline_precedes_closed_channel() {
        let (commands, command_rx) = mpsc::channel(1);
        drop(command_rx);

        let outcome = PeerHandle::query_import_policy_term_hits_with_deadline(
            commands,
            tokio::time::Instant::now(),
        )
        .await;

        assert!(
            matches!(outcome, SessionQueryOutcome::TimedOut),
            "an already-expired aggregate deadline must win over a ready send failure"
        );
    }

    fn assert_timed_out(result: &Result<(), PeerCommandError>, operation: &'static str) {
        assert!(
            matches!(
                result,
                Err(PeerCommandError::TimedOut {
                    operation: actual,
                    ..
                }) if *actual == operation
            ),
            "expected {operation} timeout, got {result:?}"
        );
    }

    fn assert_shutdown_timed_out(
        result: &Result<Result<(), TransportError>, PeerShutdownError>,
        operation: &'static str,
    ) {
        assert!(
            matches!(
                result,
                Err(PeerShutdownError::TimedOut {
                    operation: actual,
                    ..
                }) if *actual == operation
            ),
            "expected {operation} timeout, got {result:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn start_with_bounds_when_command_channel_is_full() {
        let (handle, _rx) = handle_with_full_command_channel();
        fill_command_channel(&handle).await;

        let deadline = Duration::from_millis(50);
        let (result, elapsed) = run_bounded(handle.start_timeout(deadline)).await;

        assert_timed_out(&result, "start");
        assert_eq!(
            elapsed, deadline,
            "start_timeout must return exactly at its deadline"
        );
    }

    /// A conditional retirement still queued at its deadline is withdrawn,
    /// so the session reading it later does nothing; one the session claimed
    /// first reports its real outcome even if the reply is late.
    /// Load-bearing proof: returning `TimedOut` without claiming the ticket
    /// leaves the late command live, and returning it after the session
    /// claimed the ticket loses the outcome.
    #[tokio::test(start_paused = true)]
    async fn a_timed_out_conditional_retirement_is_withdrawn() {
        let deadline = Duration::from_millis(50);
        let (tx, mut rx) = mpsc::channel::<PeerCommand>(1);
        let handle = PeerHandle::from_parts(tx, tokio::spawn(async { Ok(()) }));
        let result = handle
            .collision_dump_unless_established_timeout(deadline)
            .await;
        assert!(
            matches!(result, Err(PeerCommandError::TimedOut { .. })),
            "{result:?}"
        );
        let Some(PeerCommand::CollisionDumpUnlessEstablished { ticket, .. }) = rx.recv().await
        else {
            panic!("the command was queued");
        };
        assert!(!ticket.claim(), "the late command is withdrawn");

        let (tx, mut rx) = mpsc::channel::<PeerCommand>(1);
        let handle = PeerHandle::from_parts(tx, tokio::spawn(async { Ok(()) }));
        let session = tokio::spawn(async move {
            let Some(PeerCommand::ShutdownUnlessEstablished { reply, ticket }) = rx.recv().await
            else {
                panic!("the command was queued");
            };
            assert!(ticket.claim(), "the session claims it first");
            tokio::time::sleep(deadline * 2).await;
            let _ = reply.send(Ok(true));
        });
        let result = handle.shutdown_unless_established_timeout(deadline).await;
        assert!(matches!(result, Ok(true)), "{result:?}");
        session.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn collision_dump_with_bounds_when_command_channel_is_full() {
        let (handle, _rx) = handle_with_full_command_channel();
        fill_command_channel(&handle).await;

        let deadline = Duration::from_millis(50);
        let (result, elapsed) = run_bounded(handle.collision_dump_timeout(deadline)).await;

        assert_timed_out(&result, "collision_dump");
        assert_eq!(
            elapsed, deadline,
            "collision_dump_timeout must return exactly at its deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn send_route_refresh_with_bounds_when_command_channel_is_full() {
        let (handle, _rx) = handle_with_full_command_channel();
        fill_command_channel(&handle).await;

        let deadline = Duration::from_millis(50);
        let (result, elapsed) =
            run_bounded(handle.send_route_refresh_timeout(Afi::Ipv4, Safi::Unicast, deadline))
                .await;

        assert_timed_out(&result, "send_route_refresh");
        assert_eq!(
            elapsed, deadline,
            "send_route_refresh_timeout must return exactly at its deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_with_bounds_aborts_when_command_channel_is_full() {
        let (handle, _rx) = handle_with_full_command_channel();
        fill_command_channel(&handle).await;

        let deadline = Duration::from_millis(50);
        let (result, elapsed) = run_bounded(handle.shutdown_timeout(deadline)).await;

        assert_shutdown_timed_out(&result, "shutdown");
        assert_eq!(
            elapsed, deadline,
            "shutdown_timeout must return exactly at its deadline"
        );
    }

    fn assert_retained_purge(update: RibUpdate, session_id: u64) {
        let RibUpdate::LateSessionEnd(inner) = update else {
            panic!("expected a late session end");
        };
        assert!(
            matches!(*inner, RibUpdate::PeerDown { session_id: id, .. } if id == session_id),
            "the purge keeps its retention owner"
        );
    }

    async fn wait_tail_open(registration: &RibRegistrationState) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while registration.pending_tail().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the successor tail opens after the end is admitted");
    }

    #[tokio::test]
    async fn retained_purge_enqueues_immediately_without_a_predecessor() {
        let registration = RibRegistrationState::default();
        let (tx, mut rx) = mpsc::channel(2);

        registration.enqueue_retained_purge(tx, PeerId::UNASSIGNED, 7);

        assert!(
            registration.pending_tail().is_none(),
            "an immediate end must not publish a successor tail"
        );
        assert_retained_purge(rx.try_recv().expect("the end is already queued"), 7);
    }

    #[tokio::test]
    async fn retained_purge_waits_for_the_predecessor_tail_before_sending() {
        let registration = RibRegistrationState::default();
        let prior = registration.hold_tail();
        let (tx, mut rx) = mpsc::channel(2);

        registration.enqueue_retained_purge(tx, PeerId::UNASSIGNED, 7);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            rx.try_recv().is_err(),
            "the end must not be admitted ahead of the predecessor's delivery"
        );
        assert!(registration.pending_tail().is_some());

        prior.release().await;
        let update = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("the end sends after the predecessor")
            .expect("the test channel stays open");
        assert_retained_purge(update, 7);
        wait_tail_open(&registration).await;
    }

    #[tokio::test]
    async fn retained_purge_holds_the_successor_tail_until_a_full_mailbox_drains() {
        let registration = RibRegistrationState::default();
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .await
        .expect("filler");

        registration.enqueue_retained_purge(tx, PeerId::UNASSIGNED, 7);
        assert!(
            registration.pending_tail().is_some(),
            "a full mailbox makes the successor wait behind the end"
        );
        assert!(matches!(rx.try_recv(), Ok(RibUpdate::ReleasePeer { .. })));

        let update = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("the end is admitted once the mailbox drains")
            .expect("the test channel stays open");
        assert_retained_purge(update, 7);
        wait_tail_open(&registration).await;
    }

    /// Boundary case: the session claimed the ticket before the caller's
    /// deadline elapsed, then replies synchronously after the deadline. The
    /// caller takes the session's result instead of reporting `TimedOut`, and
    /// a concurrent sibling that times out still finishes at the shared
    /// deadline.
    #[tokio::test(start_paused = true)]
    async fn update_graceful_shutdown_with_takes_reply_when_session_claims_before_deadline() {
        let deadline = Duration::from_millis(50);

        // (1) Apply arm claimed before deadline -> Ok(()), while a wedged
        // sibling withdraws at the same deadline without extra delay.
        let (claimed_tx, mut claimed_rx) = mpsc::channel(2);
        let (wedged_tx, mut wedged_rx) = mpsc::channel(2);
        let started = tokio::time::Instant::now();
        let fleet = tokio::spawn(async move {
            tokio::join!(
                PeerHandle::update_graceful_shutdown_with(claimed_tx, true, deadline),
                PeerHandle::update_graceful_shutdown_with(wedged_tx, true, deadline),
            )
        });

        let Some(PeerCommand::UpdateGracefulShutdown {
            enabled,
            ticket: claimed_ticket,
            reply: claimed_reply,
        }) = claimed_rx.recv().await
        else {
            panic!("expected UpdateGracefulShutdown on claimed session");
        };
        assert!(enabled);
        assert!(
            claimed_ticket.claim(),
            "session claims ticket before deadline"
        );

        let Some(PeerCommand::UpdateGracefulShutdown {
            ticket: wedged_ticket,
            reply: _wedged_reply,
            ..
        }) = wedged_rx.recv().await
        else {
            panic!("expected UpdateGracefulShutdown on wedged session");
        };

        // Pass the deadline before the claimed session sends its reply.
        tokio::time::advance(deadline + Duration::from_millis(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(
            !wedged_ticket.claim(),
            "caller withdrew wedged session's ticket at the deadline"
        );
        claimed_reply.send(Ok(())).unwrap();

        let (claimed_res, wedged_res) = fleet.await.unwrap();
        assert_eq!(claimed_res, Ok(()));
        assert!(matches!(
            wedged_res,
            Err(PeerCommandError::TimedOut {
                operation: "update_graceful_shutdown",
                ..
            })
        ));
        assert_eq!(
            started.elapsed(),
            deadline + Duration::from_millis(1),
            "lost claim settles synchronously without extending the shared fleet deadline"
        );

        // (2) Held-RIB refusal arm claimed before deadline -> PendingRibAdmission.
        let (refused_tx, mut refused_rx) = mpsc::channel(2);
        let call = tokio::spawn(PeerHandle::update_graceful_shutdown_with(
            refused_tx, true, deadline,
        ));
        let Some(PeerCommand::UpdateGracefulShutdown { ticket, reply, .. }) =
            refused_rx.recv().await
        else {
            panic!("expected UpdateGracefulShutdown on refused session");
        };
        assert!(ticket.claim());
        tokio::time::advance(deadline + Duration::from_millis(1)).await;
        reply
            .send(Err(PeerCommandError::PendingRibAdmission))
            .unwrap();
        assert_eq!(
            call.await.unwrap(),
            Err(PeerCommandError::PendingRibAdmission)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn update_runtime_config_with_takes_reply_when_session_claims_before_deadline() {
        let deadline = Duration::from_millis(50);
        let update = || PeerRuntimeConfigUpdate {
            max_prefixes: Some(7),
            max_prefixes_ipv4: None,
            max_prefixes_ipv6: None,
            max_prefixes_received_ipv4: None,
            max_prefixes_received_ipv6: None,
            max_prefixes_family: crate::config::FamilyPrefixLimits::default(),
            max_prefix_action: crate::config::MaxPrefixAction::Shutdown,
            max_prefix_warning_percent: None,
            gr_stale_routes_time: 360,
            gr_peer_restart_time_max: 4095,
            local_ipv6_nexthop: None,
            remove_private_as: crate::config::RemovePrivateAs::All,
            retain_pre_policy: false,
        };

        let (claimed_tx, mut claimed_rx) = mpsc::channel(2);
        let (wedged_tx, mut wedged_rx) = mpsc::channel(2);
        let fleet = tokio::spawn({
            let update_a = update();
            let update_b = update();
            async move {
                tokio::join!(
                    PeerHandle::update_runtime_config_with(claimed_tx, update_a, true, deadline),
                    PeerHandle::update_runtime_config_with(wedged_tx, update_b, true, deadline),
                )
            }
        });

        let Some(PeerCommand::UpdateRuntimeConfig {
            ticket: claimed_ticket,
            reply: claimed_reply,
            ..
        }) = claimed_rx.recv().await
        else {
            panic!("expected UpdateRuntimeConfig on claimed session");
        };
        assert!(
            claimed_ticket.claim(),
            "session claims ticket before deadline"
        );

        let Some(PeerCommand::UpdateRuntimeConfig {
            ticket: wedged_ticket,
            reply: _wedged_reply,
            ..
        }) = wedged_rx.recv().await
        else {
            panic!("expected UpdateRuntimeConfig on wedged session");
        };

        tokio::time::advance(deadline + Duration::from_millis(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(
            !wedged_ticket.claim(),
            "caller withdrew wedged session's ticket at the deadline"
        );
        claimed_reply.send(Ok(false)).unwrap();

        let (claimed_res, wedged_res) = fleet.await.unwrap();
        assert_eq!(claimed_res, Ok(false));
        assert!(matches!(
            wedged_res,
            Err(PeerCommandError::TimedOut {
                operation: "update_runtime_config",
                ..
            })
        ));

        // Held-RIB refusal claimed before deadline -> PendingRibAdmission.
        let (refused_tx, mut refused_rx) = mpsc::channel(2);
        let call = tokio::spawn(PeerHandle::update_runtime_config_with(
            refused_tx,
            update(),
            true,
            deadline,
        ));
        let Some(PeerCommand::UpdateRuntimeConfig { ticket, reply, .. }) = refused_rx.recv().await
        else {
            panic!("expected UpdateRuntimeConfig on refused session");
        };
        assert!(ticket.claim());
        tokio::time::advance(deadline + Duration::from_millis(1)).await;
        reply
            .send(Err(PeerCommandError::PendingRibAdmission))
            .unwrap();
        assert_eq!(
            call.await.unwrap(),
            Err(PeerCommandError::PendingRibAdmission)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn send_route_refresh_with_takes_reply_when_session_claims_before_deadline() {
        let deadline = Duration::from_millis(50);
        let (claimed_tx, mut claimed_rx) = mpsc::channel(2);
        let (wedged_tx, mut wedged_rx) = mpsc::channel(2);
        let fleet = tokio::spawn(async move {
            tokio::join!(
                PeerHandle::send_route_refresh_with(
                    claimed_tx,
                    Afi::Ipv4,
                    Safi::Unicast,
                    false,
                    false,
                    deadline,
                ),
                PeerHandle::send_route_refresh_with(
                    wedged_tx,
                    Afi::Ipv4,
                    Safi::Unicast,
                    false,
                    false,
                    deadline,
                ),
            )
        });

        let Some(PeerCommand::SendRouteRefresh {
            ticket: claimed_ticket,
            reply: claimed_reply,
            ..
        }) = claimed_rx.recv().await
        else {
            panic!("expected SendRouteRefresh on claimed session");
        };
        assert!(claimed_ticket.claim());

        let Some(PeerCommand::SendRouteRefresh {
            ticket: wedged_ticket,
            reply: _wedged_reply,
            ..
        }) = wedged_rx.recv().await
        else {
            panic!("expected SendRouteRefresh on wedged session");
        };

        tokio::time::advance(deadline + Duration::from_millis(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(!wedged_ticket.claim());
        claimed_reply.send(Ok(RefreshAnswer::Requested)).unwrap();

        let (claimed_res, wedged_res) = fleet.await.unwrap();
        assert_eq!(claimed_res, Ok(RefreshAnswer::Requested));
        assert!(matches!(
            wedged_res,
            Err(PeerCommandError::TimedOut {
                operation: "send_route_refresh",
                ..
            })
        ));
    }

    /// A read whose caller left gives up its place in the session's queue, so
    /// it cannot delay the commands behind it.
    #[test]
    fn a_queued_read_notices_that_its_caller_left() {
        use std::task::{Context, Waker};
        let mut cx = Context::from_waker(Waker::noop());

        let (reply, caller) = oneshot::channel();
        let mut read = PeerCommand::QueryImportPolicyTermHits { reply };
        assert!(!read.poll_read_canceled(&mut cx));
        drop(caller);
        assert!(read.poll_read_canceled(&mut cx));

        let (reply, caller) = oneshot::channel();
        let mut read = PeerCommand::ConfirmDownImport { reply };
        assert!(!read.poll_read_canceled(&mut cx));
        drop(caller);
        assert!(read.poll_read_canceled(&mut cx));
    }

    /// A refresh request that never reached the peer must not count as sent:
    /// the silent-refresh rule would later remove routes nobody re-announced.
    #[tokio::test]
    async fn only_a_written_refresh_request_starts_its_replay_window() {
        let family = (Afi::Ipv4, Safi::Unicast);
        for (written, stamped) in [
            (Err(std::io::ErrorKind::BrokenPipe.into()), false),
            (Ok(()), true),
        ] {
            let cell = RetainedConnectionState::default();
            cell.arm_import_replay_debt([family]);
            let receipt = cell
                .basic_refresh_receipt(family.0, family.1)
                .expect("the family owes a replay");
            let mut write = std::pin::pin!(std::future::ready(written));
            let _: std::io::Result<()> =
                std::future::poll_fn(|cx| receipt.poll_write(write.as_mut(), cx)).await;
            assert_eq!(receipt.is_stamped(), stamped);
        }
    }
}
