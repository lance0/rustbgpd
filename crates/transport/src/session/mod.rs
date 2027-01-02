/// A line about this accepted connection: at debug while the peer manager has
/// stopped reporting this neighbor's connections, else at `$level`.
macro_rules! connection_log {
    ($session:expr, $level:ident, $($line:tt)*) => {
        quiet_log!($session.config.quiet_connection, $level, $($line)*)
    };
}

macro_rules! quiet_log {
    ($quiet:expr, $level:ident, $($line:tt)*) => {
        if $quiet {
            tracing::debug!($($line)*);
        } else {
            tracing::$level!($($line)*);
        }
    };
}

#[cfg(feature = "bench-internals")]
pub(crate) mod bench_outbound;
mod bmp_live;
mod bmp_pre;
mod commands;
pub(crate) mod export;
mod family_limits;
mod fsm;
pub mod import_decision_cache;
pub(crate) mod inbound;
mod io;
pub mod offline;
mod outbound;
mod packing;
pub mod pre_policy;
mod refresh_accounting;
pub mod rejected_routes;
mod replay;
mod shared_group;
pub(crate) mod validation_retention;
mod writer;

pub use io::{connect_authenticated, preflight_authenticated_dial};

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::ControlFlow;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use rustbgpd_bmp::{BmpEvent, BmpPeerInfo, BmpPeerType, PeerDownReason};
use rustbgpd_fsm::{Action, Event, LocalAsnMode, NegotiatedSession, Session, SessionState};
use rustbgpd_policy::PolicyChain;
use rustbgpd_rib::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FlowSpecKey, FlowSpecRoute,
    LabeledRibRoute, LabeledRibRouteKey, NextHopScope, OutboundRouteUpdate, PeerId, RibUpdate,
    Route, RtcRibRoute, RtcRibRouteKey, VpnRibRoute, VpnRibRouteKey,
};
use rustbgpd_telemetry::{BgpMetrics, LogThrottle, reason_labels::SessionDownReason};
use rustbgpd_wire::notification::{NotificationCode, cease_subcode};
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, BgpRole, Capability, EvpnRoute, EvpnRouteKey, FlowSpecRule,
    Ipv4NlriEntry, Ipv4UnicastMode, Message, MpReachNlri, MpUnreachNlri, NlriEntry,
    NotificationMessage, PathAttribute, Prefix, RouteRefreshMessage, RouteRefreshSubtype, Safi,
    UpdateMessage, is_private_asn,
};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedReadHalf;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Sleep;
use tracing::{debug, error, info, warn};

use crate::config::{
    MaxPrefixAction, NeighborCounters, PrefixLimitFamily, RemovePrivateAs, TransportConfig,
};
use crate::error::TransportError;
use crate::framing::ReadBuffer;
use crate::handle::{
    PeerCommand, PeerSessionState, SessionIdentity, SessionLifecycleNotification,
    SessionNotification, SessionNotificationDirection, SessionNotificationEvent,
    SessionNotificationSender, SessionRole,
};
use crate::timer::{Timers, poll_timer};

use self::io::read_tcp;

#[cfg(test)]
use self::export::remove_private_asns;
use self::export::{SessionExportEncoder, SessionExportProfile};
#[cfg(test)]
use self::fsm::{hard_reset_notification_in_actions, notification_teardown_event};

/// Final cleanup for shared session-owned max-prefix gauge series.
///
/// Keeping this as a field guard, rather than implementing `Drop` on the
/// complete session, preserves callers' ability to move owned diagnostic
/// fields out of a stopped `PeerSession` while still covering task abort.
struct MaxPrefixMetricLease {
    metrics: BgpMetrics,
    peer: String,
    active: bool,
}

impl MaxPrefixMetricLease {
    fn new(metrics: BgpMetrics, peer: String, active: bool) -> Self {
        Self {
            metrics,
            peer,
            active,
        }
    }

    fn reap(&self) {
        if self.active {
            self.metrics.reap_max_prefix_capacity(&self.peer);
        }
    }
}

impl Drop for MaxPrefixMetricLease {
    fn drop(&mut self) {
        self.reap();
    }
}

/// Ownership guard for active-primary session telemetry.
///
/// Collision candidates remain inactive until the manager has quiesced the
/// retiring primary. It owns the exact FSM one-hot vector, the Established
/// compatibility gauge, and one classified down event per Established epoch.
/// Dropping an active owner publishes Idle; peer deletion is reaped later by
/// `PeerManager`.
struct SessionTelemetryMetricLease {
    metrics: BgpMetrics,
    peer: String,
    interface: String,
    /// The neighbor's lifetime flap counter, the source of the operator's
    /// `flap_count`; shared with the peer manager across session restarts.
    flap_counter: NeighborCounters,
    active: bool,
    outbound: Option<(prometheus::IntGauge, prometheus::IntGauge)>,
    state: SessionState,
    established_epoch_open: bool,
    down_reason: Option<SessionDownReason>,
}

impl SessionTelemetryMetricLease {
    fn new(
        metrics: BgpMetrics,
        peer: String,
        interface: String,
        flap_counter: NeighborCounters,
        active: bool,
    ) -> Self {
        Self {
            outbound: active.then(|| metrics.claim_outbound_gauges(&peer)),
            metrics,
            peer,
            interface,
            flap_counter,
            active,
            state: SessionState::Idle,
            established_epoch_open: false,
            down_reason: None,
        }
    }

    fn publish(&self) {
        if self.active {
            self.metrics
                .set_peer_session_state(&self.peer, &self.interface, self.state.as_str());
            self.metrics.set_peer_session_established(
                &self.peer,
                &self.interface,
                self.state == SessionState::Established,
            );
        }
    }

    fn set_state(&mut self, state: SessionState) {
        let entering_established =
            state == SessionState::Established && self.state != SessionState::Established;
        self.state = state;
        if entering_established {
            self.established_epoch_open = true;
            self.down_reason = None;
        }
        self.publish();
    }

    fn claim_outbound(&mut self) {
        self.outbound
            .get_or_insert_with(|| self.metrics.claim_outbound_gauges(&self.peer));
    }

    fn set_slow(&self, slow: bool) {
        if let Some((flag, _)) = &self.outbound {
            flag.set(i64::from(slow));
        }
    }

    fn activate(&mut self, state: SessionState) {
        self.claim_outbound();
        self.active = true;
        self.state = state;
        self.established_epoch_open = state == SessionState::Established;
        self.down_reason = None;
        self.publish();
    }

    /// Latch the first classified cause for the current teardown. Follow-up
    /// `TcpConnectionFails` events must not overwrite a preceding local or
    /// remote NOTIFICATION classification.
    fn latch_down_reason(&mut self, reason: SessionDownReason) {
        if self.down_reason.is_none() {
            self.down_reason = Some(reason);
        }
    }

    /// Close the current Established epoch. Inactive collision candidates
    /// consume their latch without emitting shared active-primary telemetry.
    fn record_down(&mut self) {
        let reason = self
            .down_reason
            .take()
            .unwrap_or(SessionDownReason::Unknown);
        if self.active && self.established_epoch_open {
            self.metrics
                .record_session_down(&self.peer, &self.interface, reason);
        }
        self.established_epoch_open = false;
    }
}

impl Drop for SessionTelemetryMetricLease {
    fn drop(&mut self) {
        if self.active {
            // An Established actor that disappears without its ordinary
            // SessionDown action is the sole defensive `unknown` path. A
            // preclassified cause survives here and remains truthful.
            self.record_down();
            if self.state == SessionState::Established {
                // The FSM's transition out of Established records itself and
                // the flap; a crashed task never gets there, even when it
                // had begun its SessionDown, so count the teardown here.
                self.metrics.record_state_transition(
                    &self.peer,
                    SessionState::Established.as_str(),
                    SessionState::Idle.as_str(),
                );
                self.flap_counter.record_flap();
            }
            self.state = SessionState::Idle;
            self.publish();
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum ConnectFailureSource {
    Socket,
    Task,
}

#[derive(Default)]
struct ConnectFailureEpisode {
    socket_reported: bool,
    task_reported: bool,
}

impl ConnectFailureEpisode {
    fn mark_reported(&mut self, source: ConnectFailureSource) -> bool {
        let reported = match source {
            ConnectFailureSource::Socket => &mut self.socket_reported,
            ConnectFailureSource::Task => &mut self.task_reported,
        };
        let first = !*reported;
        *reported = true;
        first
    }
}

/// Hold expiries that waits for RIB admission may defer since the last peer
/// PDU processed (ADR-0078 amendment). A session whose RIB admission stays
/// blocked for about three hold times since then is closed with
/// Cease/Out of Resources, as a local overload.
const MAX_PARKED_HOLD_RENEWALS: u8 = 2;
/// Consecutive hold expiries that may each admit one frame past a closed
/// ingest gate. After them the wait uses the bounded policy above, so a peer
/// that sent many complete frames and then went away does not stay
/// Established for one hold time per frame. Eight hold times is 12 minutes
/// at hold 90 and 24 s at hold 3; a bound near three would let one local RIB
/// stall of a few hold times close every session behind its gate.
const MAX_GATE_HOLD_ADMISSIONS: u8 = 8;
/// Bytes one parked hold expiry may read from the socket looking for new
/// input.
const PARKED_HOLD_PROBE: usize = 4096;

/// Initial poll interval for checking `TCP_INFO.tcpi_bytes_acked` on a gated
/// inbound GTSM connection after our outbound `OPEN` is queued.
const GTSM_ACK_POLL_INITIAL: Duration = Duration::from_millis(1);
/// Maximum poll interval while awaiting a GTSM-verified ACK for our `OPEN`.
/// Total wait duration is bounded by the existing `OpenSent` Hold timer.
const GTSM_ACK_POLL_MAX: Duration = Duration::from_millis(50);

/// Inbound GTSM read gate (RFC 5082 passive-open defense).
///
/// Holds the TCP read arm closed until Linux `TCP_INFO.tcpi_bytes_acked`
/// advances by at least our outbound `OPEN`'s encoded length, proving the
/// peer delivered an ACK that survived `IP_MINTTL` / `IPV6_MINHOPCOUNT`
/// before any pipelined first-flight bytes are read or parsed.
struct GtsmOpenAckGate {
    baseline_bytes_acked: u64,
    required_bytes: u64,
    poll_delay: Duration,
    next_poll: Pin<Box<Sleep>>,
}

impl GtsmOpenAckGate {
    fn new(baseline_bytes_acked: u64, required_bytes: u64) -> Self {
        Self {
            baseline_bytes_acked,
            required_bytes,
            poll_delay: GTSM_ACK_POLL_INITIAL,
            next_poll: Box::pin(tokio::time::sleep(GTSM_ACK_POLL_INITIAL)),
        }
    }

    fn advance_poll(&mut self) {
        self.poll_delay = self.poll_delay.saturating_mul(2).min(GTSM_ACK_POLL_MAX);
        self.next_poll = Box::pin(tokio::time::sleep(self.poll_delay));
    }
}

async fn poll_gtsm_open_ack_gate_timer(gate: &mut Option<GtsmOpenAckGate>) {
    match gate.as_mut() {
        Some(gate) => gate.next_poll.as_mut().await,
        None => std::future::pending().await,
    }
}

/// Runtime for a single BGP peer session.
///
/// Owns the FSM, TCP stream, timers, and read buffer. Runs as a single
/// tokio task driven by `select!` over TCP reads, timer expirations,
/// and external commands.
#[expect(
    clippy::struct_excessive_bools,
    reason = "per-session protocol flags are intentionally explicit state-machine latches"
)]
pub(crate) struct PeerSession {
    config: TransportConfig,
    fsm: Session,
    /// Owned read half of the TCP stream — `Some` when the session has
    /// an active TCP connection. The matching write half lives inside
    /// the per-peer writer task, reachable via `writer_bulk_tx` /
    /// `writer_priority_tx`.
    ///
    /// **Lifecycle invariants** (subtle — these three groups are
    /// distinct, see `close_tcp` / `handle_tcp_disconnect` /
    /// `trigger_outbound_out_of_resources_teardown`):
    ///
    /// - **At connect**: `read_half`, both writer senders, and
    ///   `writer_join` are all set together.
    /// - **At teardown**: `read_half` and both writer senders are
    ///   dropped synchronously. `writer_join` is **intentionally
    ///   retained** so the run-loop's writer-exit `select!` arm can
    ///   observe the writer task exiting — cleanly after draining its
    ///   priority queue on ordinary closes, or with
    ///   `WriterExit::TornDown` after a local hard close (bulk
    ///   backlog discarded, `Cease/8` flushed best-effort). The arm body
    ///   clears `writer_join = None` after `JoinHandle::await` resolves
    ///   exactly once — polling a completed `JoinHandle` again panics.
    /// - **Steady state**: `read_half.is_some() ==
    ///   writer_bulk_tx.is_some() == writer_priority_tx.is_some()`.
    ///   `writer_join` may be `Some` while the others are `None`
    ///   during the brief window between teardown and observed exit.
    read_half: Option<OwnedReadHalf>,
    /// Whether the neighbor opened the latest TCP connection. A session that
    /// was accepted dials for itself after a loss.
    connection_accepted: bool,
    /// Bounded outbound message channel handed to the writer task.
    /// Bounded by `OUTBOUND_BUFFER`; `try_send` returning `Full` is the
    /// saturation signal that triggers `Cease/8` (Out of Resources,
    /// RFC 4486 §4 subcode 8) + session teardown.
    writer_bulk_tx: Option<mpsc::Sender<Bytes>>,
    writer_completed: Option<watch::Receiver<u64>>,
    writer_bulk_admitted: u64,
    /// The writer backlog this session publishes as it admits.
    writer_bytes: Option<Arc<writer::WriterBytes>>,
    // Keep the large explicit replay operation off idle sessions. The reader
    // for retained BMP input and this pointer together fit its old slot.
    pending_replay: Option<Box<replay::PendingReplay>>,
    pending_outbound: Option<outbound::PendingOutbound>,
    outbound_admission_timer: Option<Pin<Box<Sleep>>>,
    /// The writer's completion watermark while the admission deadline runs;
    /// each completed write re-arms the deadline.
    admission_progress: Option<watch::Receiver<u64>>,
    replay_eor_suppressed: bool,
    /// Unbounded priority channel handed to the writer task. Carries
    /// OPEN, KEEPALIVE, NOTIFICATION, normal ROUTE-REFRESH requests (at
    /// most one queued per family, see `writer_refresh_pending`), and the
    /// `Cease/8` we emit on a local Out-of-Resources teardown.
    writer_priority_tx: Option<mpsc::UnboundedSender<Bytes>>,
    /// The current writer's queued normal ROUTE-REFRESH requests, by family.
    writer_refresh_pending: Option<writer::RefreshPending>,
    /// KEEPALIVE cadence control for the writer task (ADR-0078). The
    /// session sends `Some(interval)` when the FSM starts the keepalive
    /// timer and `None` when it stops it; dropping the sender (TCP
    /// teardown) also stops the cadence.
    writer_keepalive_tx: Option<tokio::sync::watch::Sender<Option<std::time::Duration>>>,
    /// Hard-teardown signal for the writer task. Signalled (before the
    /// senders are dropped) by the Cease/Out-of-Resources teardown path:
    /// the writer discards its bulk backlog so the `Cease/8` is the final
    /// frame on the wire, then exits `WriterExit::TornDown`, which the
    /// writer-exit arm maps to `TcpConnectionFails`. Ordinary close paths
    /// drop it unsignalled (drain semantics preserved).
    writer_teardown_tx: Option<watch::Sender<bool>>,
    /// Start of an ordinary close, shared with the writer: its close flush
    /// budget runs from here (see `drain_outbound_before_close`).
    writer_close_started: Option<writer::CloseStarted>,
    /// The writer's copy of `quiet_connection` for its own lines.
    writer_quiet: Option<Arc<AtomicBool>>,
    /// `JoinHandle` of the writer task. Polled by the session's
    /// `select!` so writer-exit (clean shutdown, TCP error, or RFC 9687
    /// send-hold expiry) surfaces as a TCP-disconnect event.
    writer_join: Option<writer::WriterJoin>,
    /// Whether a new dial has started since the current `writer_join`'s
    /// connection was installed. A reader that sees a plain end of stream
    /// records no error, so the writer's I/O error is the only reason that
    /// connection ended and is kept in `last_error`. Once a dial has started
    /// the exit is an old connection's and must not touch the new attempt.
    /// Set at dial start, cleared when a writer is installed.
    writer_superseded: bool,
    /// Test-only: fired after the run loop has fully handled one observed
    /// writer exit, so a test can order its assertions without a sleep. The
    /// value is whether that exit was a write I/O error.
    #[cfg(test)]
    pub(super) writer_exit_observed: Option<tokio::sync::mpsc::UnboundedSender<bool>>,
    read_buf: ReadBuffer,
    timers: Timers,
    metrics: BgpMetrics,
    commands: mpsc::Receiver<PeerCommand>,
    /// Commands read during owned work (a shared encode, replay admission)
    /// that it cannot answer inline, in arrival order. The run loop runs them
    /// before reading the channel again. At most
    /// [`shared_group::DEFERRED_COMMAND_LIMIT`].
    deferred_commands: VecDeque<PeerCommand>,
    /// Shared encodes this session abandoned for its commands, by reason.
    shared_encode_stops: shared_group::SharedEncodeStops,
    /// Test-only pause before a bounded control attempt.
    #[cfg(test)]
    checkpoint_gate: Option<shared_group::ControlCheckpointGate>,
    /// Test-only pause before the post-yield control attempt.
    #[cfg(test)]
    postcheck_gate: Option<shared_group::ControlCheckpointGate>,
    /// Test-only pause after the bounded step, before another outbound step.
    #[cfg(test)]
    next_step_gate: Option<shared_group::ControlCheckpointGate>,
    rib_tx: mpsc::Sender<RibUpdate>,
    /// RIB-bound messages held in emission order while the RIB channel is
    /// full (ADR-0078). Non-empty means parked: later messages queue behind
    /// these, and no further peer input is read or processed, so the kernel
    /// receive window paces the peer. The run loop keeps servicing outbound,
    /// timers and terminal commands meanwhile.
    rib_backlog: VecDeque<(RibUpdate, inbound::OnRibAdmission)>,
    /// Reservation for the head of `rib_backlog`. It keeps its place in the
    /// channel's FIFO of waiting senders across run-loop turns.
    rib_reserve: Option<tokio_util::sync::PollSender<RibUpdate>>,
    /// The daemon-wide bound on bulk route input queued for the RIB, shared
    /// with every other session. A held message waits for it in
    /// `rib_backlog` exactly as for channel room, so session order holds.
    fleet_ingest: rustbgpd_rib::ingest_budget::FleetIngest,
    /// Fleet rows the head of `rib_backlog` waits for. It keeps its place in
    /// the fleet's FIFO of waiting sessions across run-loop turns. A held
    /// `PeerUp` waits here instead for the replaced session's late delivery.
    fleet_acquire: Option<rustbgpd_rib::ingest_budget::FleetAcquire>,
    /// The RIB peer of an Established epoch whose `PeerUp` this session
    /// emitted and whose `PeerDown` or `PeerGracefulRestart` it has not. A
    /// session dropped inside one closes it (see the `Drop` impl).
    rib_epoch: Option<PeerId>,
    /// Transaction request released by the captured connection's end. Only
    /// this FIFO owner (or its detached successor) may submit the read.
    rollback_read: Option<crate::import_rollback::OrderedRead>,
    /// This session's bound on routes sent to the RIB and not yet finished
    /// there; every route-bearing message and ORF update carries a permit
    /// from it. Replaced
    /// when the Established epoch ends, so routes of an earlier connection
    /// never pace a later one. `None` only under the unit-test constructors,
    /// whose tests read the plain messages.
    ingest_budget: Option<Arc<rustbgpd_rib::ingest_budget::IngestBudget>>,
    /// The budget was spent and the run loop has not yet seen it fall to its
    /// resume mark; see [`Self::reopen_ingest_gate`].
    ingest_gate_closed: bool,
    /// Hold renewals spent while peer input waits for the RIB, since the
    /// last peer PDU processed.
    parked_hold_renewals: u8,
    /// Consecutive hold expiries that admitted a frame past the closed
    /// ingest gate, since the gate last reopened.
    gate_hold_admissions: u8,
    /// Canonical `peer` metric/log label from
    /// [`TransportConfig::peer_label`]: the neighbor address, scoped to its
    /// interface for a link-local neighbor (`interface:<name>` for an
    /// interface-only one), never the
    /// transport endpoint's `addr:port`. It must equal what the RIB manager
    /// and the BFD runtime emit for the same neighbor, or `by (peer)`
    /// queries split. Diagnostics only; nothing dials or compares against
    /// it.
    peer_label: String,
    peer_ip: IpAddr,
    /// Cached scope for IPv6 link-local next-hop recursion on static
    /// interface-bound peers. Built once from immutable transport config.
    link_local_next_hop_scope: Option<NextHopScope>,
    /// Negotiated session parameters (set when `SessionEstablished`).
    negotiated: Option<Arc<NegotiatedSession>>,
    /// The last ASPA validation context this session interned, and its id.
    /// Inbound UPDATEs reuse the id while the context is unchanged, so the
    /// process-wide context table is not locked per UPDATE.
    aspa_context_id: (
        rustbgpd_wire::AspaValidationContext,
        rustbgpd_rib::route::AspaContextId,
    ),
    /// Families for which Add-Path receive was negotiated. Built once at
    /// `SessionEstablished` and reused by inbound UPDATE decode instead of
    /// rebuilding from `NegotiatedSession::add_path_families` per UPDATE.
    add_path_receive_families: Vec<(Afi, Safi)>,
    /// This Established session withheld negotiated IPv6 unicast from its
    /// `PeerUp` for lack of a next hop and has not yet unlocked it.
    ipv6_unicast_withheld: bool,
    /// Per-family flags for plain ROUTE-REFRESH requests queued to the RIB
    /// and not yet started (see `RibUpdate::RouteRefreshRequest::queued`).
    /// Reset per session epoch so a request left from a torn-down session
    /// cannot suppress the next session's first refresh.
    route_refresh_queued: HashMap<(Afi, Safi), Arc<AtomicBool>>,
    /// A basic (RFC 2918) ROUTE-REFRESH carrying a changed install's replay
    /// debt was queued, so inbound UPDATEs may attest that replay. This is
    /// the O(1) hot-path gate: an idle claim costs one bool read per UPDATE
    /// and never takes the retained-connection cell's lock. Set when the
    /// request is queued, kept while the claim's roster is live, cleared by
    /// the claim's own end paths.
    observing_basic_refresh: bool,
    /// A previous connection supplied retained routes, or this speaker
    /// reconnected during its local restart. Captured at Established before
    /// the link-retention handoff is cleared; not a prefix inventory.
    inherited_stale_replay: bool,
    /// Families whose End-of-RIB marker has been received on this session.
    /// RFC 7313 requires a GR-capable peer's `BoRR` to be ignored until the
    /// corresponding initial GR replay has completed.
    received_eor_families: HashSet<(Afi, Safi)>,
    /// Suppresses automatic restart when the FSM transitions to Idle.
    /// Also set for a strict BFD hold, which can leave Established running.
    stop_requested: bool,
    /// Deferred reconnect timer. When the FSM falls to Idle unexpectedly,
    /// this timer fires after the connect-retry interval to avoid a hot
    /// reconnect loop (e.g., persistent OPEN validation failures).
    reconnect_timer: Option<Pin<Box<Sleep>>>,
    /// NOTIFICATION errors in the reconnect streak. Only these count toward
    /// the inbound hold and carry into an inbound replacement session.
    notification_idle_failures: u32,
    /// Peer TCP losses and received Cease/2, /3 and /5 lengthen our own
    /// retry wait without adding to the inbound hold.
    outbound_only_failures: u32,
    /// How this FSM batch changes the streak if it falls to Idle.
    batch_reconnect: fsm::Reconnect,
    /// A local Cease/8 went out outside the FSM, or an automated recovery
    /// reset is driving `Event::AdministrativeReset`, so the teardown batch
    /// counts as a sent NOTIFICATION. Taken by that batch.
    local_notification_teardown: bool,
    /// The peer side ended the connection without a NOTIFICATION (EOF or a
    /// socket error on read or write), so the `TcpConnectionFails` batch that
    /// follows joins the reconnect backoff streak. Taken by that batch.
    peer_tcp_loss: bool,
    /// RFC 4271 §6.8 gate for an unpromoted inbound collision candidate: its
    /// KEEPALIVE and further input wait in `OpenConfirm` for `PeerManager`'s
    /// verdict, so a collision loser never reaches Established.
    collision_hold: fsm::CollisionHold,
    /// The current FSM state was successfully queued in the primary role.
    primary_state_reported: bool,
    /// Bounds the `OpenConfirm` wait for a collision verdict that never comes.
    collision_verdict_timer: Option<Pin<Box<Sleep>>>,
    /// An unpromoted inbound candidate fell to Idle, so its accepted
    /// connection is gone and it can no longer be claimed for promotion.
    collision_candidate_lost: bool,
    /// Whether this accepted inbound GTSM connection still needs to arm
    /// [`Self::gtsm_open_ack_gate`] when it sends its initial `OPEN`. Cleared
    /// once armed or when the accepted socket disconnects, so later active
    /// outbound reconnects (which install `IP_MINTTL` before `connect(2)`) do
    /// not wait for an inbound gate.
    inbound_gtsm_gate_pending: bool,
    /// Inbound GTSM read gate (RFC 5082 passive-open defense). While `Some`,
    /// `read_tcp` and `handle_hold_timer_expiry`'s pending-input probe stay
    /// closed so zero bytes from a pipelined first flight are processed until
    /// Linux `TCP_INFO.tcpi_bytes_acked` advances across our outbound `OPEN`.
    /// Wait duration is bounded by the existing `OpenSent` Hold timer.
    gtsm_open_ack_gate: Option<GtsmOpenAckGate>,
    /// In-flight outbound TCP connect attempt. Polled by the main event loop
    /// so control commands remain responsive during connection establishment.
    connect_task: Option<ConnectTask>,
    /// Visibility latch for one failed-connect episode. Ordinary socket errors
    /// and internal task failures each get one default-visible record; a
    /// successful TCP connection re-arms both without changing retry behavior.
    connect_failure_episode: ConnectFailureEpisode,
    /// Receiver for outbound route updates from the RIB manager.
    outbound_rx: mpsc::Receiver<OutboundRouteUpdate>,
    /// Sender clone held to give to RIB manager on `PeerUp`.
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    /// Import policy (prefix filter applied to inbound UPDATEs).
    import_policy: Option<PolicyChain>,
    /// Whether the inbound hot path must build the per-UPDATE `AS_PATH`
    /// match string (`PolicyAttrSummary::as_path_str`). Derived from
    /// the import chain via `PolicyChain::requires_as_path_string`,
    /// mirroring the export-side gate in the RIB distribution modules.
    /// Recomputed once per chain install (`install_import_policy`), not
    /// per UPDATE.
    import_needs_as_path_string: bool,
    /// Export policy (sent to RIB manager on `PeerUp` for per-peer filtering).
    export_policy: Option<PolicyChain>,
    /// Authoritative immutable snapshot owner for outbound wire encoding.
    /// Each RIB envelope captures one snapshot before any preparation/build.
    export_encoder: Arc<SessionExportEncoder>,
    /// RFC 8326 graceful-shutdown initiator toggle: when `true`, every
    /// outbound update gets `COMMUNITY_GRACEFUL_SHUTDOWN` (`0xFFFF_0000`)
    /// added to its Communities attribute (creating one if absent).
    /// Operator-runtime state (set via gRPC, not policy).
    ///
    /// **Authority lives on `ManagedPeer` in `PeerManager`.** This
    /// per-session bool is a mirror — `PeerSession::new` /
    /// `new_inbound` take the desired value as a constructor arg, so
    /// a session restart (collision-replace, inbound-accept,
    /// reconnect after flap) replays the toggle from `ManagedPeer`
    /// and the new session comes up with the correct state. The
    /// daemon-restart case is the only documented loss class
    /// (`docs/reference/known-issues.md`): operators re-issue `rbgp gshut` after
    /// daemon restart if the maintenance window is still active.
    advertise_graceful_shutdown: bool,
    /// Shared desired RFC 8326 state written by `PeerManager` before sending
    /// [`PeerCommand::UpdateGracefulShutdown`]. Loaded only when entering
    /// `Established` so a reconnect (TCP flap or disable/enable) within this
    /// task picks up a timed-out toggle without mutating an already-Established
    /// session between connections.
    pub(crate) desired_graceful_shutdown: Arc<AtomicBool>,
    /// See [`crate::PeerHandle::owed_import_refresh`].
    pub(crate) owed_import_refresh: Arc<crate::handle::OwedImportRefresh>,
    /// Channel to notify `PeerManager` of lossless collision-coordination events.
    /// Unbounded so notifications are never dropped and never block (avoids
    /// deadlock with `QueryState`).
    session_notify_tx: Option<SessionNotificationSender>,
    /// Bounded operator-facing lifecycle event channel.
    ///
    /// This carries ordinary FSM `StateChanged` observations used by
    /// `EventService.WatchEvents`. It is intentionally lossy under sustained
    /// churn so observability cannot grow the collision-coordination channel.
    session_lifecycle_tx: Option<mpsc::Sender<SessionLifecycleNotification>>,
    /// Bounded metadata channel for operator-facing NOTIFICATION events.
    /// Dropping from this path is acceptable; protocol counters and teardown
    /// behavior remain authoritative.
    session_event_tx: Option<mpsc::Sender<SessionNotificationEvent>>,
    session_identity: SessionIdentity,
    /// Whether this actor owns the shared per-peer max-prefix gauge series.
    /// Live collision candidates stay inactive until `PeerManager` has fully
    /// quiesced the old primary, preventing either loser from erasing the
    /// surviving actor's values.
    max_prefix_metric_lease: MaxPrefixMetricLease,
    /// Active-primary ownership for exact FSM state and classified downs.
    session_telemetry_metric_lease: SessionTelemetryMetricLease,
    /// Optional BMP event sender (None when BMP not configured).
    bmp_tx: Option<mpsc::Sender<BmpEvent>>,
    /// Peer Up is pending, or a live stream lost a mirror. The repair
    /// sends Down only for a published epoch, then Up, before any more
    /// monitoring. Retry on a timer too, even if the peer goes quiet.
    bmp_stream_diverged: bool,
    /// Bounded-latency retry for the forced peer-state reset above.
    /// Armed whenever `bmp_stream_diverged` is set and the reset could
    /// not be emitted yet (BMP channel still full).
    bmp_repair_timer: Option<Pin<Box<Sleep>>>,
    /// A Peer Down that found the BMP channel full, handed to a task that
    /// awaits room so the close does not. Defer the next Peer Up until
    /// it finishes. The session task joins it on exit; Drop aborts it.
    bmp_peer_down_handoff: Option<JoinHandle<()>>,
    /// The queued Peer Up until its Peer Down is queued or its hand-off
    /// settles. On abort this also invalidates the manager's cached copy.
    bmp_epoch: Option<Arc<rustbgpd_bmp::types::BmpPeerEpoch>>,
    /// The current BGP connection in BMP. A redial keeps the session identity,
    /// and the RIB can still work through the changes of the old connection.
    bmp_connection: u64,
    /// Weak route back to this session for BMP pre-policy pages.
    bmp_pre_commands: Option<mpsc::WeakSender<PeerCommand>>,
    /// A BMP view switch that waits for the RIB mailbox, apart from
    /// `rib_backlog`: it does not stop reads of the peer's input.
    pending_bmp_context: Option<Box<bmp_live::PendingBmpContext>>,
    /// RPKI/ASPA validation snapshot for import policy evaluation.
    /// `None` when RPKI not configured or in tests.
    validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
    /// Cached local OPEN PDU bytes for BMP Peer Up.
    local_open_pdu: Option<Bytes>,
    /// Cached remote OPEN PDU bytes for BMP Peer Up.
    remote_open_pdu: Option<Bytes>,
    /// Last session-down cause for BMP Peer Down reason classification.
    /// Set by `SendNotification` (local) or inbound Notification (remote).
    last_down_reason: Option<PeerDownReason>,
    /// Slow-peer detector (LAN-470): when the outbound bulk backlog
    /// first crossed the configured threshold fraction of the writer
    /// buffer. `None` = below threshold at the last evaluation.
    slow_peer_backlog_since: Option<std::time::Instant>,
    /// Whether this peer is currently flagged slow: Established and
    /// alive but persistently not draining its outbound queue.
    /// Surfaced in `PeerSessionState`, `bgp_peer_slow`, and a warn log
    /// on both transitions.
    slow_peer: bool,
    /// Last slow-state value successfully delivered to the RIB manager
    /// for update-group isolation. Only meaningful when
    /// `slow_peer_isolation` is configured; lets a `try_send` that hit
    /// RIB backpressure be retried from the re-check timer instead of
    /// silently desynchronizing isolation from the flag.
    slow_peer_isolation_sent: bool,
    /// Re-evaluation timer for the slow-peer detector. Armed only
    /// while a backlog episode is in progress (or an isolation signal
    /// is pending), so the detector both fires and clears even when no
    /// new outbound envelopes arrive — and costs nothing when healthy.
    slow_peer_timer: Option<Pin<Box<Sleep>>>,
    /// Accepted plain (non-Add-Path receive) unicast prefixes.
    ///
    /// The negotiated receive direction, not the wire `path_id` value, selects
    /// this compact store. In particular, Add-Path identity zero is valid and
    /// must remain in `known_paths` instead.
    known_plain_prefixes: HashSet<Prefix>,
    /// Accepted Add-Path receive unicast paths keyed by `(prefix, path_id)`.
    ///
    /// This remains the authoritative Add-Path identity set; the unique-prefix
    /// max-prefix count is maintained in `known_prefix_refcounts`.
    known_paths: HashSet<(Prefix, u32)>,
    /// Reference count of accepted Add-Path receive unicast paths per prefix.
    ///
    /// Kept in sync with `known_paths` so max-prefix enforcement can count
    /// unique prefixes without rebuilding a temporary set on every UPDATE.
    known_prefix_refcounts: HashMap<Prefix, usize>,
    /// Unique accepted IPv4-unicast prefixes (plain + Add-Path collapsed),
    /// maintained alongside `known_plain_prefixes` / `known_prefix_refcounts`
    /// so `max_prefixes_ipv4` enforcement is O(1) per UPDATE (ADR-0108).
    known_unicast_v4: usize,
    /// IPv6-unicast sibling of `known_unicast_v4` for `max_prefixes_ipv6`.
    known_unicast_v6: usize,
    /// Rejected plain (non-Add-Path receive) unicast prefixes the peer still
    /// announces. Populated only while a `max_prefixes_received_*` bound is
    /// configured for the family; disjoint from
    /// `known_plain_prefixes` by construction (an accept retires the
    /// rejected identity and a reject retires the accepted one).
    rejected_plain_prefixes: HashSet<Prefix>,
    /// Rejected Add-Path receive unicast identities `(prefix, path_id)`,
    /// the rejected sibling of `known_paths`.
    rejected_paths: HashSet<(Prefix, u32)>,
    /// Rejected Add-Path identities per prefix, the sibling of
    /// `known_prefix_refcounts`.
    rejected_prefix_refcounts: HashMap<Prefix, usize>,
    /// One structured warning per family and session; the counter records
    /// every later over-limit NLRI attempt without log amplification.
    path_receive_limit_logged: [bool; PATH_CAP_FAMILIES.len()],
    /// Unique IPv4-unicast prefixes with a rejected identity and no accepted
    /// one. `known_unicast_v4 + rejected_only_v4` is the pre-policy received
    /// count enforced by `max_prefixes_received_ipv4`; the split keeps both
    /// counters O(1) at every accept/reject/withdraw transition.
    rejected_only_v4: usize,
    /// IPv6-unicast sibling of `rejected_only_v4`.
    rejected_only_v6: usize,
    /// Per-scope warning latch: set when usage crosses the warning threshold,
    /// cleared when it falls back under, so each crossing warns once.
    max_prefix_warned: [bool; MaxPrefixScope::ALL.len()],
    /// What the accepted-prefix limits allow while import policy runs over
    /// routes again.
    import_allowance: Option<Box<ImportAllowance>>,
    /// Per-scope warning crossings queued for the peer manager and not yet
    /// received: a crossing while one is queued adds to it, so at most one
    /// warning per scope is queued.
    max_prefix_warning_crossings:
        [crate::handle::MaxPrefixWarningCrossings; MaxPrefixScope::ALL.len()],
    /// Per-scope blocking episode under `MaxPrefixAction::Block`: set by the
    /// first dropped net-new prefix, cleared when usage falls back under the
    /// bound (which also requests one route refresh so the peer replays what
    /// was withheld).
    max_prefix_blocking: [bool; MaxPrefixScope::ALL.len()],
    /// Set when `Block` withholds a unicast announcement, including a
    /// rejection; cleared only on session reset. Such a route is in neither the
    /// accepted set nor the rejected-route store, so the pre-policy
    /// Adj-RIB-In count is unknown until the session restarts.
    unicast_announcement_withheld: bool,
    /// Accepted `FlowSpec` rules from this peer. Counted toward
    /// max-prefix enforcement so a peer can't bypass the cap by
    /// flooding `FlowSpec` rules.
    known_flowspec: HashSet<FlowSpecKey>,
    /// Accepted EVPN routes from this peer (RFC 7432 keys). Counted
    /// toward max-prefix enforcement for the same reason.
    known_evpn: HashSet<EvpnRouteKey>,
    /// One warning per unsupported wire route type per TCP connection.
    evpn_discard_warned: [bool; 256],
    /// Peer-repeatable inbound warnings on this TCP connection; each class
    /// logs independently at its powers of two.
    inbound_warning_updates: [u64; inbound::InboundWarningClass::COUNT],
    /// Throttle the lines about refresh and End-of-RIB markers, per
    /// negotiated family and kind: a peer repeats a 23-byte marker at will.
    marker_logs: HashMap<(Afi, Safi, inbound::MarkerLog), LogThrottle>,
    /// Accepted RFC 9552 keys split by `BgpLsFamily` so each SAFI's
    /// max-prefix usage is the size of its own set.
    known_bgpls: [HashSet<BgpLsRouteKey>; 2],
    /// Accepted VPNv4/VPNv6 routes from this peer (RFC 4364 / RFC 4659 keys).
    /// Counted toward max-prefix enforcement for the same reason.
    known_vpn: HashSet<VpnRibRouteKey>,
    /// Labeled-unicast route keys received from this peer (max-prefix
    /// accounting, keyed by prefix + `path_id` like the VPN sibling).
    known_labeled: HashSet<LabeledRibRouteKey>,
    /// Accepted RT-Constrain routes from this peer (RFC 4684 keys). Counted
    /// toward max-prefix enforcement for the same reason.
    known_rtc: HashSet<RtcRibRouteKey>,
    /// Unique accepted VPNv4/VPNv6 routes (RD + prefix, Add-Path collapsed)
    /// for the per-family `max_prefixes_l3vpn_*` bounds, maintained with
    /// `known_vpn`.
    vpn_counts: family_limits::UniqueAfiCounts<rustbgpd_wire::VpnRouteKey>,
    /// Labeled-unicast sibling of `vpn_counts`, maintained with
    /// `known_labeled`.
    labeled_counts: family_limits::UniqueAfiCounts<Prefix>,
    /// Accepted IPv4/IPv6 `FlowSpec` rules, maintained with `known_flowspec`.
    flowspec_counts: [usize; 2],
    /// Ephemeral RFC 7313 stale-identity snapshots used to keep transport-owned
    /// max-prefix accounting aligned with the RIB's refresh sweep.
    refresh_accounting: refresh_accounting::RefreshMaxPrefixAccounting,
    /// Set only by the offline import, whose result must not depend on how
    /// fast it reads a recording. See [`Self::deadline_now`].
    frozen_clock: Option<tokio::time::Instant>,
    /// Earliest active refresh-accounting deadline. Kept separate from the
    /// snapshot owner so the run loop can borrow it independently in `select!`.
    refresh_accounting_timer: Option<Pin<Box<Sleep>>>,
    /// Times this actor left Established; only for connect-failure logging.
    /// The operator-facing count is the neighbor's `NeighborCounters`.
    flap_count: u64,
    established_at: Option<tokio::time::Instant>,
    last_error: String,
    /// Whether a NOTIFICATION ended the current connection. A later write or
    /// read error from that same connection is secondary, including when the
    /// NOTIFICATION was a local maintenance Cease that intentionally leaves
    /// `last_error` alone.
    notification_ended_connection: bool,
    /// Unix epoch milliseconds when `last_error` was last set (0 if never).
    last_error_unix_ms: i64,
    /// Bounded cause of the teardown in progress, captured where it happens
    /// and attached to the loss of `Established`. Unlike `last_error`, it
    /// never outlives the transition it explains.
    teardown_cause: Option<String>,
    /// Root cause of an in-flight local Cease/8 teardown.
    pending_outbound_teardown_cause: Option<crate::handle::SessionFailureCause>,
    /// Test-only export socket-address override; production captures it from
    /// the installed stream.
    #[cfg(test)]
    export_local_addr_override: Option<IpAddr>,
    /// Test-only: runs once an UPDATE has read the validation tables.
    #[cfg(test)]
    after_validation_read: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    tcp_ao_apply_selection_override: Option<
        Box<
            dyn FnOnce() -> Result<
                    crate::socket_opts::TcpAoRnextApplied,
                    crate::handle::PeerCommandError,
                > + Send,
        >,
    >,
    /// Latest query-time TCP-AO inspection for the currently owned stream.
    tcp_ao_info: Option<crate::TcpAoInfoSnapshot>,
    /// Secret-free configured MKT identity/rollover metadata. This survives
    /// inspection failures so recovered snapshots retain their annotations.
    tcp_ao_key_metadata: Vec<TcpAoKeyMetadata>,
    /// Durable protection identity for this session. Unlike `tcp_ao_info`,
    /// inspection failure never clears this bit, so a protected accepted
    /// session keeps retrying read-only inspection on later queries.
    tcp_ao_protected: bool,
    /// Generation of the immutable TCP-AO inventory applied to this session.
    tcp_ao_generation: crate::TcpAoRotationGeneration,
    /// True only while the currently owned stream came from the shared
    /// listener. After disconnect, a reconnect is active-open and uses the
    /// exact static owner instead of the listener covering-owner union.
    tcp_ao_stream_was_accepted: bool,
    /// True until an accepted session is replaced by an active-open socket.
    /// This carries no listener owner identity across disconnect.
    tcp_ao_accept_only_session: bool,
    /// Listener-resolved owner that controls selection for the current
    /// accepted stream. Kept independently from the full owner-union metadata.
    tcp_ao_selected_owner: Option<crate::listener::TcpAoSelectedOwner>,
    /// Immutable final selection/deprecation candidate retained between
    /// one-shot SIGHUP observation attempts.
    tcp_ao_pending_selection: Option<crate::config::TcpAoSessionSelection>,
    /// Per-MKT proof for this stream and selection only. Identical retries
    /// retain it; a reconnect or another generation must start afresh.
    tcp_ao_successor_baseline: Option<crate::socket_opts::TcpAoSuccessorBaseline>,
    tcp_ao_selection_observed: bool,
    /// Teardown was triggered by NOTIFICATION semantics (inbound or outbound).
    /// RFC 8538: only preserves routes when Notification GR was negotiated.
    notification_teardown: bool,
    /// RFC 8538: peer sent Cease/Hard Reset — skip GR on this teardown.
    received_hard_reset: bool,
    /// RFC 8538: we sent Cease/Hard Reset — skip GR on this teardown.
    sent_hard_reset: bool,
    /// Fast external failover is closing this session: the interface that
    /// carried it is down, so retained routes would point into a dead link.
    /// Skip GR/LLGR retention on this teardown.
    suppress_gr_retention: bool,
    /// An administrative reset or stop is ending the session: a Cease/8 its
    /// drain raises, and a final stop's Cease, go out as a Hard
    /// Reset when the N bit was negotiated, so neither side's routes stay
    /// retained (RFC 8538 §3.1, §4, §5.1). Without the N bit the plain Cease
    /// already purges them.
    hard_reset_teardown: bool,
    /// A BFD admission hold is stopping this pre-Established handshake:
    /// keep a predecessor's GR/LLGR retention instead of ending it with this
    /// unestablished session's `PeerDown`.
    preserve_retained_on_bfd_withhold: bool,
    /// The current TCP connection, if any (fast external failover).
    connection: Option<ConnectionStamp>,
    /// The previous connection while its routes are retained under GR/LLGR,
    /// so a confirmed interface-down that arrives after the TCP loss can
    /// still purge them.
    pub(crate) gr_retained_connection: crate::handle::RetainedConnectionState,
    /// Whether the FSM is Established, for [`crate::PeerHandle::is_established`].
    pub(crate) established: crate::handle::EstablishedPublisher,
    /// The FSM reached `OpenConfirm` or `Established`: judge the connection once
    /// against the current link state at the top of the next run-loop turn.
    link_check_due: bool,
    /// Whether the import-decision cache is populated (ADR-0073
    /// `[policy.explain].enabled`). Read on the inbound UPDATE hot path
    /// to skip the decision snapshot build/clone entirely when explain
    /// is disabled.
    import_explain_enabled: bool,
    /// Per-session import-policy decision cache (ADR-0073). Records
    /// every import evaluation — permit and deny — so
    /// `PolicyService.ExplainImportPolicy` can answer "why didn't this
    /// prefix come in?". Owned outright by the session, but a peer flap
    /// does NOT reconstruct the `PeerSession` task, so the ADR-0073
    /// "resets on peer session reset" contract is enforced **explicitly**:
    /// the cache is cleared in the `Action::SessionDown` handler alongside
    /// the per-session import counters (see `fsm.rs`). A daemon restart
    /// drops it with the process.
    import_decision_cache: import_decision_cache::ImportDecisionCache,
    /// Whether rejected inbound routes are retained (LAN-472
    /// `[policy.reject_retention].enabled`). Read on the inbound UPDATE
    /// path to skip retention entirely when disabled.
    reject_retention_enabled: bool,
    #[cfg(test)]
    rejected_route_prototype_builds: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    explain_overlap_builds: usize,
    /// Bounded per-session store of rejected inbound routes with their
    /// reject reason (LAN-472) — the looking-glass filtered-route
    /// surface behind `PolicyService.ListRejectedRoutes`. Cleared on
    /// session reset alongside the import-decision cache (`fsm.rs`).
    rejected_routes: rejected_routes::RejectedRouteStore,
    /// Session-local import-policy generation. Bumped whenever the
    /// effective import chain is hot-applied
    /// ([`PeerCommand::UpdateImportPolicy`]). Cache entries stamp the
    /// value current at evaluation time; an explain lookup compares it
    /// to this counter and reports `STALE` when they disagree. Local
    /// rather than a global registry counter so a policy edit to an
    /// unrelated peer can't false-`STALE` this peer's decisions.
    import_policy_generation: u64,
    /// Sole publisher owned by the session task. `None` before a handle
    /// attaches its initially pending publication, without an intervening await.
    import_policy_counters:
        Option<watch::Sender<Option<Arc<crate::handle::InstalledImportPolicy>>>>,
    /// `[rpki] local_revalidation`: retain validation-dependent input for
    /// RFC 9324 local re-evaluation. Fixed for the daemon's lifetime.
    local_revalidation: bool,
    /// Retained import-policy input; `Some` only while `retain_pre_policy` is
    /// on, or `local_revalidation` is and the import chain matches RPKI or
    /// ASPA state.
    validation_retention: Option<validation_retention::ValidationRetention>,
    /// `bgp_import_retained_routes` as this session last set it.
    retained_routes_published: Option<prometheus::IntGauge>,
}

/// What the accepted-prefix limits allow on top while import policy runs over
/// routes again. Received prefixes are counted before policy and get nothing.
/// Later changes can raise a bound, but never move the deadline.
struct ImportAllowance {
    /// A joint import edit can lower a limit below the count *before* the newly
    /// denied routes replay. These bounds, 0 for none, shrink with the count.
    inherited: PrefixBounds,
    /// Bounds while routes kept here are evaluated again.
    held: Option<PrefixBounds>,
    deadline: tokio::time::Instant,
    expires: Pin<Box<Sleep>>,
    /// The deadline passed before all kept routes were done. Nothing more is
    /// allowed until they are, whatever changes.
    expired: bool,
    /// The action alone changed to `"shutdown"` after the last import policy.
    /// The path limit then also covers paths that the peer owes again.
    stops: bool,
}

type PrefixBounds = [usize; MaxPrefixScope::ALL.len()];

impl ImportAllowance {
    // Let withdrawals in the read buffer or socket run when input resumes.
    // Even a session with no Hold Timer must eventually enforce the limit.
    const PARK_GRACE: Duration = Duration::from_secs(5);

    fn new() -> Self {
        let expires = Box::pin(tokio::time::sleep(rustbgpd_rib::ERR_REFRESH_TIMEOUT));
        Self {
            inherited: PrefixBounds::default(),
            held: None,
            deadline: expires.deadline(),
            expires,
            expired: false,
            stops: false,
        }
    }

    async fn wait(&mut self, parked: bool) {
        let extended = self.expires.deadline() != self.deadline;
        if parked && !extended {
            self.expires
                .as_mut()
                .reset(self.deadline + Self::PARK_GRACE);
        } else if !parked && extended && tokio::time::Instant::now() < self.deadline {
            // Undo an early park, but never race a socket read against an
            // already elapsed deadline once the grace period has started.
            self.expires.as_mut().reset(self.deadline);
        }
        self.expires.as_mut().await;
    }
}

/// A per-prefix path cap has no RFC 4486 prefix bound or prefix counter.
enum ExceededBound {
    Prefixes(MaxPrefixScope),
    Paths((Afi, Safi)),
}

struct MaxPrefixViolation {
    count: usize,
    bound: u32,
    kind: ExceededBound,
}

/// Reservations for one UPDATE after its explicit withdrawals have been
/// accounted. Accepted identities and rejected identities retained by a
/// received-prefix bound share the per-prefix budget. Excess IDs are never
/// retained as tombstones. Each exceeded attempt records the action applied
/// to it: the configured one, or `Block` past the safety ceiling.
#[derive(Default)]
struct PathReceiveAdmission {
    reserved: HashSet<(Prefix, u32)>,
    reserved_counts: HashMap<Prefix, usize>,
    exceeded: Vec<ExceededPath>,
}

/// One net-new Add-Path ID that arrived past the per-key receive cap, and
/// the action applied to it.
#[derive(Clone, Copy)]
pub(super) struct ExceededPath {
    pub(super) family: (Afi, Safi),
    /// The prefix (unicast, labeled) or RD + prefix (VPN) the ID is for.
    pub(super) key: PathCapKey,
    pub(super) path_id: u32,
    /// Retained paths for `key` including this one.
    pub(super) count: usize,
    pub(super) action: MaxPrefixAction,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PathCapKey {
    Prefix(Prefix),
    Vpn(rustbgpd_wire::VpnRouteKey),
}

impl std::fmt::Display for PathCapKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prefix(prefix) => write!(f, "{prefix}"),
            Self::Vpn(key) => write!(f, "{} {}", key.route_distinguisher, key.prefix),
        }
    }
}

impl PathReceiveAdmission {
    fn permits(
        &mut self,
        session: &PeerSession,
        prefix: Prefix,
        path_id: u32,
        accepted: bool,
    ) -> bool {
        let retaining = accepted || session.tracks_received(prefix);
        if !retaining || !session.receives_add_path_for_prefix(prefix) {
            return true;
        }
        let identity = (prefix, path_id);
        if session.known_paths.contains(&identity) || self.reserved.contains(&identity) {
            return true;
        }
        let mut count = session.counted_paths(prefix);
        if session.rejected_paths.contains(&identity) {
            // Counted already. Routes kept from before a received-prefix limit
            // can be more than the path limit, which then holds for those that
            // import policy accepts.
            if !accepted || count <= usize::from(session.path_cap()) {
                return true;
            }
            count = session.accepted_paths(prefix);
        }
        count += self.reserved_counts.get(&prefix).copied().unwrap_or(0);
        if let Some(action) = session.path_cap_action(count) {
            self.exceeded.push(ExceededPath {
                family: (prefix_afi(prefix), Safi::Unicast),
                key: PathCapKey::Prefix(prefix),
                path_id,
                count: count + 1,
                action,
            });
            if action != MaxPrefixAction::Warning {
                return false;
            }
        }
        self.reserved.insert(identity);
        *self.reserved_counts.entry(prefix).or_default() += 1;
        true
    }

    fn retained(&self, session: &PeerSession, prefix: Prefix, path_id: u32) -> bool {
        !session.tracks_received(prefix)
            || !session.receives_add_path_for_prefix(prefix)
            || self.reserved.contains(&(prefix, path_id))
            || session.known_paths.contains(&(prefix, path_id))
            || session.rejected_paths.contains(&(prefix, path_id))
    }
}

/// One inbound max-prefix bound, in enforcement order. The index doubles as
/// the per-scope latch slot and `as_str` as the metric `scope` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MaxPrefixScope {
    Aggregate,
    Ipv4,
    Ipv6,
    Ipv4Received,
    Ipv6Received,
    /// A non-unicast per-family accepted bound (`max_prefixes_<family>`).
    Family(PrefixLimitFamily),
}

impl MaxPrefixScope {
    pub(super) const ALL: [Self; 5 + PrefixLimitFamily::ALL.len()] = [
        Self::Aggregate,
        Self::Ipv4,
        Self::Ipv6,
        Self::Ipv4Received,
        Self::Ipv6Received,
        Self::Family(PrefixLimitFamily::L3vpnIpv4),
        Self::Family(PrefixLimitFamily::L3vpnIpv6),
        Self::Family(PrefixLimitFamily::Ipv4LabeledUnicast),
        Self::Family(PrefixLimitFamily::Ipv6LabeledUnicast),
        Self::Family(PrefixLimitFamily::L2vpnEvpn),
        Self::Family(PrefixLimitFamily::Ipv4Flowspec),
        Self::Family(PrefixLimitFamily::Ipv6Flowspec),
        Self::Family(PrefixLimitFamily::Rtc),
        Self::Family(PrefixLimitFamily::LinkState),
        Self::Family(PrefixLimitFamily::LinkStateVpn),
    ];

    /// `aggregate` or the canonical family label of the bound.
    pub(super) const fn family_label(self) -> &'static str {
        match self {
            Self::Aggregate => "aggregate",
            Self::Ipv4 | Self::Ipv4Received => "ipv4_unicast",
            Self::Ipv6 | Self::Ipv6Received => "ipv6_unicast",
            Self::Family(family) => family.label(),
        }
    }

    /// `received` for a pre-import-policy bound, else `accepted`.
    pub(super) const fn stage(self) -> &'static str {
        match self {
            Self::Ipv4Received | Self::Ipv6Received => "received",
            _ => "accepted",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Aggregate => 0,
            Self::Ipv4 => 1,
            Self::Ipv6 => 2,
            Self::Ipv4Received => 3,
            Self::Ipv6Received => 4,
            Self::Family(family) => 5 + family as usize,
        }
    }

    /// The family a recovered `block` episode asks the peer to replay.
    const fn family(self) -> Option<(Afi, Safi)> {
        match self {
            Self::Aggregate => None,
            Self::Ipv4 | Self::Ipv4Received => Some((Afi::Ipv4, Safi::Unicast)),
            Self::Ipv6 | Self::Ipv6Received => Some((Afi::Ipv6, Safi::Unicast)),
            Self::Family(family) => Some(family.afi_safi()),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct TcpAoKeyMetadata {
    peer: IpAddr,
    prefix_len: u8,
    send_id: u8,
    recv_id: u8,
    algorithm: crate::TcpAoAlgorithm,
    preferred: bool,
    deprecated: bool,
}

fn tcp_ao_key_metadata(
    config: &TransportConfig,
    initial: Option<&crate::TcpAoInfoSnapshot>,
    accepted_selected_owner: Option<crate::listener::TcpAoSelectedOwner>,
) -> Vec<TcpAoKeyMetadata> {
    let config_peer = accepted_selected_owner.map_or_else(
        || {
            (
                config.remote_addr.ip(),
                if config.remote_addr.is_ipv4() {
                    32
                } else {
                    128
                },
            )
        },
        |owner| (owner.peer, owner.prefix_len),
    );
    let mut metadata: Vec<_> = config
        .tcp_ao
        .as_ref()
        .into_iter()
        .flat_map(|keyring| keyring.iter())
        .map(|key| TcpAoKeyMetadata {
            peer: config_peer.0,
            prefix_len: config_peer.1,
            send_id: key.send_id,
            recv_id: key.recv_id,
            algorithm: key.algorithm,
            preferred: key.preferred,
            deprecated: key.deprecated,
        })
        .collect();
    for key in initial.into_iter().flat_map(|snapshot| &snapshot.keys) {
        let already_configured = metadata.iter().any(|configured| {
            configured.peer == key.peer
                && configured.prefix_len == key.prefix_len
                && configured.send_id == key.send_id
                && configured.recv_id == key.recv_id
                && configured.algorithm == key.algorithm
        });
        if !already_configured {
            metadata.push(TcpAoKeyMetadata {
                peer: key.peer,
                prefix_len: key.prefix_len,
                send_id: key.send_id,
                recv_id: key.recv_id,
                algorithm: key.algorithm,
                preferred: key.preferred,
                deprecated: key.deprecated,
            });
        }
    }
    metadata
}

/// Outbound channel buffer size.
const OUTBOUND_BUFFER: usize = 4096;

/// Per-key Add-Path receive cap for every family in [`PATH_CAP_FAMILIES`]
/// when `add_path.receive_max` is unset or zero, and the floor of the safety
/// ceiling `max(receive_max, this)` that even `"warning"` cannot lift. The
/// Adj-RIB-In finds one path of a key in logarithmic time, but best-path
/// selection can read every stored path of the key: in every family when the
/// key's selected path is replaced or withdrawn, and in unicast on any
/// announcement for the key, which reads all of the announcing peer's paths
/// and rescans every path when the selected path is that peer's. An uncapped
/// peer can therefore make those UPDATEs linear in the key's path count.
const DEFAULT_ADD_PATH_RECEIVE_MAX: u16 = 1024;

/// Every family Add-Path receive is advertised for, each with its own
/// per-key receive cap: unicast, VPN (SAFI 128) and labeled unicast (SAFI 4).
const PATH_CAP_FAMILIES: [(Afi, Safi); 6] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
    (Afi::Ipv4, Safi::LabeledUnicast),
    (Afi::Ipv6, Safi::LabeledUnicast),
];

fn prefix_afi(prefix: Prefix) -> Afi {
    match prefix {
        Prefix::V4(_) => Afi::Ipv4,
        Prefix::V6(_) => Afi::Ipv6,
    }
}

/// Retry cadence for the forced BMP peer-state reset after a dropped
/// `RouteMonitoring` event (see `PeerSession::bmp_stream_diverged`).
/// Short enough that a diverged-then-quiet session is repaired promptly;
/// long enough not to spin while the BMP channel stays saturated.
const BMP_STREAM_REPAIR_RETRY: Duration = Duration::from_secs(1);

/// FSM event code carried in the BMP Peer Down reason-2 body when the
/// send hold timer expires: Event 29, `SendHoldTimer_Expires` (RFC 9687
/// §4.2, extending the RFC 4271 §8.1 event numbering that RFC 7854 §4.9
/// references for "Local system closed, no NOTIFICATION").
const SEND_HOLD_TIMER_EXPIRES_FSM_EVENT: u16 = 29;

/// FSM event code carried in the BMP Peer Down reason-2 body when fast
/// external failover closes the session: RFC 4271 §8.1 Event 8,
/// `AutomaticStop` (the local system stops the connection on its own).
const AUTOMATIC_STOP_FSM_EVENT: u16 = 8;

/// How a connection ended that the peer closed with no NOTIFICATION: the words
/// of the session event, the `session down` log line and `last_error`.
const CLOSED_WITHOUT_NOTIFICATION: &str = "closed without NOTIFICATION";

/// Endpoints of the session's current TCP connection, captured when it is
/// installed so fast external failover can still judge it after the socket
/// is gone, plus the interface last proven to carry it.
#[derive(Clone, Copy, Debug)]
pub(super) struct ConnectionStamp {
    pub(super) local: SocketAddr,
    pub(super) remote: SocketAddr,
    /// VRF device the socket is bound to.
    pub(super) vrf: Option<u32>,
    pub(super) carrier: Option<u32>,
}

impl ConnectionStamp {
    fn of(read_half: &OwnedReadHalf, link_state: &crate::link::LinkStateFeed) -> Option<Self> {
        let (local, remote) = (read_half.local_addr().ok()?, read_half.peer_addr().ok()?);
        let socket = socket2::SockRef::from(read_half.as_ref());
        let vrf = (crate::socket_opts::bound_device(&socket).ok().flatten())
            .and_then(|device| crate::socket_opts::interface_index(&device));
        Some(Self {
            local,
            remote,
            vrf,
            carrier: link_state.current().carrier(local, remote, vrf),
        })
    }
}

/// The connection whose routes the RIB is holding under GR/LLGR after an
/// ordinary transport loss, and whether that session was eBGP.
///
/// The connection stamp is optional: a socket whose local/peer address cannot
/// be read still retains its routes in the RIB and must retain its owner
/// session id, so the session id is authoritative even when link failover has
/// no connection identity to match.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetainedConnection {
    pub(super) connection: Option<ConnectionStamp>,
    pub(super) ebgp: bool,
    pub(super) session_id: u64,
}

/// The writer's RFC 9687 `SendHoldTime` for this session, as a
/// `Duration`. `0` in config means disabled (`None`).
fn send_hold_duration(config: &TransportConfig) -> Option<Duration> {
    (config.peer.send_hold_time > 0)
        .then(|| Duration::from_secs(u64::from(config.peer.send_hold_time)))
}

/// Bounded family vocabulary shared with exact-export rejection telemetry.
/// Multicast and invalid AFI/SAFI pairs have no exact-export candidate type.
fn configured_exact_export_family_label((afi, safi): (Afi, Safi)) -> Option<&'static str> {
    rustbgpd_wire::family_label(afi, safi)
}

fn initialize_route_safety_metric_series(
    config: &TransportConfig,
    metrics: &BgpMetrics,
    peer_label: &str,
) {
    let families = config.peer.effective_families();
    metrics.initialize_exact_export_rejection_series(
        peer_label,
        families
            .iter()
            .copied()
            .filter_map(configured_exact_export_family_label),
    );
    if families.contains(&(Afi::Ipv6, Safi::Unicast)) {
        metrics.initialize_export_family_suppressed_series(
            peer_label,
            "ipv6_unicast",
            rustbgpd_telemetry::reason_labels::ExactExportReason::MissingIpv6NextHop,
        );
    }
    metrics.initialize_update_malformed_series(peer_label);
}

#[cfg(test)]
thread_local! {
    static IMPORT_NEXTHOP_LOCAL_ADDR_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_import_nexthop_local_addr_lookups() {
    IMPORT_NEXTHOP_LOCAL_ADDR_LOOKUPS.with(|count| count.set(0));
}

#[cfg(test)]
fn import_nexthop_local_addr_lookups() -> usize {
    IMPORT_NEXTHOP_LOCAL_ADDR_LOOKUPS.with(std::cell::Cell::get)
}

/// Per-UPDATE lazy lookup for the session's local TCP address.
///
/// Lives on the stack for a single `process_update` call rather than on
/// `PeerSession`, so it cannot go stale across reconnects, never invokes
/// `getsockname(2)` when no route uses `NextHopAction::Self_`, and calls
/// `getsockname(2)` at most once per UPDATE even when many routes rewrite
/// their next hop to self.
#[derive(Clone, Copy, Default)]
enum LazyLocalAddr {
    #[default]
    Unresolved,
    Resolved(Option<IpAddr>),
}

impl LazyLocalAddr {
    fn get(&mut self, read_half: Option<&OwnedReadHalf>) -> Option<IpAddr> {
        match *self {
            Self::Resolved(addr) => addr,
            Self::Unresolved => {
                let addr = read_half
                    .and_then(|h| {
                        #[cfg(test)]
                        IMPORT_NEXTHOP_LOCAL_ADDR_LOOKUPS.with(|count| count.set(count.get() + 1));
                        h.local_addr().ok()
                    })
                    .map(|a| a.ip());
                *self = Self::Resolved(addr);
                addr
            }
        }
    }
}

/// Resolve next-hop for import policy modifications.
///
/// `NextHopAction::Self_` uses the local TCP address (or router-id as
/// fallback). For an IPv6 prefix it must be an IPv6 address (RFC 2545 §3):
/// the local TCP address if IPv6, else `local_ipv6_nexthop`, else the route
/// keeps `original`. For an IPv4 prefix an IPv6 address needs
/// `extended_nexthop_ipv4` (RFC 8950 negotiated on this session); without it
/// the route keeps `original`, which peers without RFC 8950 can receive.
/// `NextHopAction::Specific` uses the given address.
/// `None` keeps the original next-hop from the UPDATE.
fn resolve_import_nexthop(
    nh_action: Option<&rustbgpd_policy::NextHopAction>,
    original: IpAddr,
    prefix: Prefix,
    read_half: Option<&OwnedReadHalf>,
    local_addr: &mut LazyLocalAddr,
    extended_nexthop_ipv4: bool,
    config: &TransportConfig,
) -> IpAddr {
    match nh_action {
        Some(rustbgpd_policy::NextHopAction::Self_) => {
            let local = local_addr.get(read_half);
            if matches!(prefix, Prefix::V6(_)) {
                local
                    .filter(IpAddr::is_ipv6)
                    .or(config.local_ipv6_nexthop.map(IpAddr::V6))
                    .unwrap_or(original)
            } else {
                match local {
                    Some(IpAddr::V6(_)) if !extended_nexthop_ipv4 => original,
                    Some(local) => local,
                    None => IpAddr::V4(config.peer.local_router_id),
                }
            }
        }
        Some(rustbgpd_policy::NextHopAction::Specific(addr)) => *addr,
        None => original,
    }
}

fn is_ipv6_link_local(addr: &Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// Transport state that exists only for a passively accepted session: the
/// connected stream plus the TCP-AO identity the listener resolved for it.
/// An actively dialed session has none of this at construction time and
/// attaches its stream halves once the connect completes.
struct AcceptedTransport {
    stream: TcpStream,
    tcp_ao_info: Option<crate::TcpAoInfoSnapshot>,
    tcp_ao_selected_owner: Option<crate::listener::TcpAoSelectedOwner>,
}

/// A dropped session must not free a whole outbound inventory in that one
/// turn, whether its task returned from `run()` or was cancelled at an await
/// point (`abort_for_transport_safety`, a `shutdown_timeout` expiry): the remainder
/// goes to the paced release task. Any in-flight `connect_task` is also aborted
/// on drop so an aborted session never leaves an old-inventory dial detached. A
/// cancelled or panicked session must also
/// still end in the RIB and at the BMP collectors: the RIB-bound messages it
/// held, and the end of an Established epoch it never closed, are delivered
/// by their own task (see [`PeerSession::hand_off_rib_backlog`]), and the
/// epoch's BMP Peer Down is queued here (see
/// [`PeerSession::close_bmp_epoch`]). The paced release is skipped while
/// unwinding, so freeing an inventory the panic may have left mid-step
/// cannot panic again; the session ends are not, since a panicked session
/// would otherwise stay live in the RIB with nothing left to retire it.
/// Spawning hand-offs is skipped without a runtime, where `tokio::spawn`
/// would panic and nothing could run them. A runtime that is shutting down
/// cancels the spawned tasks at once instead of panicking, which drops the
/// inventory in that turn and the held messages with the RIB actor they
/// were bound for.
impl Drop for PeerSession {
    fn drop(&mut self) {
        // A task that crashed or was aborted never left Established: report
        // the loss here, as the metric lease counts its flap.
        if self.session_telemetry_metric_lease.state == SessionState::Established {
            let cause = if std::thread::panicking() {
                "session task crashed"
            } else {
                "session task aborted before it reported its end"
            };
            self.try_send_lifecycle_state_changed(
                Some(SessionState::Established),
                SessionState::Idle,
                Some(cause.to_owned()),
            );
        }
        if let Some(gauge) = &self.retained_routes_published {
            gauge.set(0);
        }
        self.reset_slow_peer_state();
        if let Some(bytes) = &self.writer_bytes {
            bytes.retire();
        }
        if let Some(connect_task) = self.connect_task.take() {
            connect_task.abort();
        }
        self.clear_bmp_stream_repair();
        self.abandon_bmp_peer_down();
        self.close_bmp_epoch();
        if tokio::runtime::Handle::try_current().is_ok() {
            if !std::thread::panicking() {
                self.hand_off_retirement();
            }
            self.hand_off_rib_backlog();
        }
    }
}

impl PeerSession {
    /// This session's neighbor identity in the RIB. A dynamic neighbor gets
    /// its handle (a new one, or the retained one its slot resumes for the
    /// same AS) only once an OPEN validates; before that every caller reads the slot without
    /// resolving it, so an unvalidated connection names
    /// [`PeerId::UNASSIGNED`] (which the RIB drops) and never enters the
    /// peer table.
    pub(super) fn rib_peer(&self) -> PeerId {
        let Some(negotiated) = self.negotiated.as_deref().or(self.fsm.negotiated()) else {
            return self.config.rib_peer.current(self.peer_ip);
        };
        self.config.rib_peer.resolve(
            || {
                rustbgpd_rib::PeerEndpoint::new(
                    self.peer_ip,
                    self.config.peer_interface.as_deref(),
                    self.config.vrf.as_deref(),
                )
            },
            negotiated.peer_asn,
        )
    }

    /// Exact per-prefix admission for an UPDATE announcing `prefixes`, or
    /// `None` when no Add-Path prefix can reach the cap even if every
    /// announcement were a net-new ID. Skipping it then is equivalent to
    /// running it, and spares the per-NLRI reservation bookkeeping.
    fn path_receive_admission(
        &self,
        mut prefixes: impl Iterator<Item = Prefix> + Clone,
    ) -> Option<PathReceiveAdmission> {
        if ![Afi::Ipv4, Afi::Ipv6]
            .into_iter()
            .any(|afi| self.receives_add_path_for_family((afi, Safi::Unicast)))
        {
            return None;
        }
        let bound = usize::from(self.path_receive_limit().0);
        let announced = prefixes.clone().count();
        let fits = |prefix: Prefix| {
            !self.receives_add_path_for_prefix(prefix)
                || self.counted_paths(prefix) + announced <= bound
        };
        (!prefixes.all(fits)).then(PathReceiveAdmission::default)
    }

    fn accepted_paths(&self, prefix: Prefix) -> usize {
        self.known_prefix_refcounts
            .get(&prefix)
            .copied()
            .unwrap_or(0)
    }

    /// Paths of `prefix` that take up its Add-Path receive limit.
    fn counted_paths(&self, prefix: Prefix) -> usize {
        [
            &self.known_prefix_refcounts,
            &self.rejected_prefix_refcounts,
        ]
        .into_iter()
        .filter_map(|paths| paths.get(&prefix))
        .sum()
    }

    /// Per-prefix Add-Path receive cap and the action applied past it. A
    /// configured `receive_max` follows `max_prefix_action`; without one the
    /// default cap always withholds the excess, so an unconfigured peer is
    /// not torn down. Either way, admission withholds anything past the
    /// safety ceiling `max(cap, DEFAULT_ADD_PATH_RECEIVE_MAX)`.
    fn path_receive_limit(&self) -> (u16, MaxPrefixAction) {
        match self.config.peer.paths_limit_receive_max {
            0 => (DEFAULT_ADD_PATH_RECEIVE_MAX, MaxPrefixAction::Block),
            bound => (bound, self.config.max_prefix_action),
        }
    }

    /// The action for a net-new Add-Path ID arriving when `retained` paths
    /// are already held for its key, or `None` while under the cap.
    /// `"warning"` admits the ID only below the safety ceiling
    /// `max(cap, DEFAULT_ADD_PATH_RECEIVE_MAX)`; at or past it the ID is
    /// withheld as `"block"`. `"block"` and `"shutdown"` act at the cap.
    pub(super) fn path_cap_action(&self, retained: usize) -> Option<MaxPrefixAction> {
        let (bound, action) = self.path_receive_limit();
        let bound = usize::from(bound);
        (retained >= bound).then(|| {
            if action == MaxPrefixAction::Warning
                && retained >= bound.max(usize::from(DEFAULT_ADD_PATH_RECEIVE_MAX))
            {
                MaxPrefixAction::Block
            } else {
                action
            }
        })
    }
    /// The clock for every deadline that processing a received message sets or
    /// checks. It stands still in an offline import, so none of them passes
    /// there; the timers of the run loop do not run there at all.
    fn deadline_now(&self) -> tokio::time::Instant {
        self.frozen_clock.unwrap_or_else(tokio::time::Instant::now)
    }

    fn local_gr_restart_active(&mut self) -> bool {
        if let Some(deadline) = self.config.gr_restart_until {
            if Instant::now() < deadline {
                return true;
            }
            self.config.gr_restart_until = None;
        }
        false
    }

    fn apply_local_gr_restart_state(&mut self, open: &mut rustbgpd_wire::OpenMessage) {
        let restart_state = self.local_gr_restart_active();
        if let Some(source) = &self.config.local_forwarding_state {
            let seconds = open.capabilities.iter().map(|capability| match capability {
                Capability::GracefulRestart { restart_time, .. } => u64::from(*restart_time),
                Capability::LongLivedGracefulRestart(families) => families
                    .iter()
                    .map(|family| u64::from(family.stale_time))
                    .max()
                    .unwrap_or(0),
                _ => 0,
            });
            source.advertise_retention(Duration::from_secs(seconds.sum()));
        }
        // One committed snapshot for both capabilities, even if roles change
        // concurrently. This does not depend on the local restart-state bit.
        let kernel_families = self
            .config
            .local_forwarding_state
            .as_ref()
            .map(crate::ForwardingStateSource::kernel_families);
        for capability in &mut open.capabilities {
            match capability {
                Capability::GracefulRestart {
                    restart_state: r,
                    families,
                    ..
                } => {
                    *r = restart_state;
                    if let Some(kernel) = &kernel_families {
                        for family in families {
                            family.forwarding_preserved =
                                !kernel.contains(&(family.afi, family.safi));
                        }
                    }
                }
                Capability::LongLivedGracefulRestart(families) => {
                    if let Some(kernel) = &kernel_families {
                        for family in families {
                            family.forwarding_preserved =
                                !kernel.contains(&(family.afi, family.safi));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Whether dropping this connection could retain routes in one family:
    /// accepted rows this connection holds, or rows the RIB may still hold
    /// from the previous connection for a GR/LLGR family without an
    /// End-of-RIB. A silent peer whose current epoch accepted nothing must
    /// still fail closed when the RIB kept the earlier rows.
    ///
    /// Read at the disconnect decision only, from accounting that already
    /// exists: the unicast unique-prefix counters, the per-family accepted
    /// sets, their Add-Path-collapsed counts, and [`Self::rib_may_retain`].
    /// It adds no mirrored count and never runs on the UPDATE path.
    /// A family neither side stores reports false; rejected-only
    /// identities are not accepted rows, so they do not count here.
    pub(super) fn has_routes_in_family(&self, afi: Afi, safi: Safi) -> bool {
        let accepted = match (afi, safi) {
            (Afi::Ipv4, Safi::Unicast) => self.known_unicast_v4 != 0,
            (Afi::Ipv6, Safi::Unicast) => self.known_unicast_v6 != 0,
            _ => PrefixLimitFamily::ALL
                .iter()
                .copied()
                .find(|family| family.afi_safi() == (afi, safi))
                .is_some_and(|family| self.family_prefix_usage(family) != 0),
        };
        accepted || self.rib_may_retain((afi, safi))
    }

    /// Total accepted route count across all negotiated families: unicast
    /// (unique prefixes, ignoring Add-Path multiplicity), `FlowSpec` rules,
    /// EVPN keys, BGP-LS objects, VPN routes, labeled-unicast routes, and
    /// RT-Constrain membership. Used by max-prefix enforcement so a peer cannot
    /// slip past the cap by flooding non-unicast NLRI.
    pub(super) fn known_prefix_count(&self) -> usize {
        self.known_plain_prefixes.len()
            + self.known_prefix_refcounts.len()
            + self.known_flowspec.len()
            + self.known_evpn.len()
            + self.known_bgpls.iter().map(HashSet::len).sum::<usize>()
            + self.known_vpn.len()
            + self.known_labeled.len()
            + self.known_rtc.len()
    }

    /// Publish all three bounded max-prefix scopes from the session actor's
    /// O(1) enforcement accounting. Never derive these values from the RIB:
    /// its rows have different Add-Path and lifecycle semantics.
    fn sync_max_prefix_capacity_metrics(&self) {
        if !self.max_prefix_metric_lease.active || self.fsm.state() != SessionState::Established {
            return;
        }
        self.metrics.set_max_prefix_capacity(
            &self.peer_label,
            "aggregate",
            "accepted",
            self.known_prefix_count(),
            self.config.max_prefixes,
        );
        self.metrics.set_max_prefix_capacity(
            &self.peer_label,
            "ipv4_unicast",
            "accepted",
            self.known_unicast_v4,
            self.config.max_prefixes_ipv4,
        );
        self.metrics.set_max_prefix_capacity(
            &self.peer_label,
            "ipv6_unicast",
            "accepted",
            self.known_unicast_v6,
            self.config.max_prefixes_ipv6,
        );
        // The received scopes exist only while their bound is configured:
        // without one, rejected identities are not tracked and the usage
        // would silently equal the accepted count.
        for scope in [MaxPrefixScope::Ipv4Received, MaxPrefixScope::Ipv6Received] {
            let (usage, limit) = self.max_prefix_scope_usage(scope);
            if limit.is_some() {
                self.metrics.set_max_prefix_capacity(
                    &self.peer_label,
                    scope.family_label(),
                    scope.stage(),
                    usage,
                    limit,
                );
            } else {
                self.metrics.remove_max_prefix_capacity(
                    &self.peer_label,
                    scope.family_label(),
                    scope.stage(),
                );
            }
        }
        // A family scope exists only while its bound is configured; removing
        // a bound at runtime drops its series (`UpdateRuntimeConfig`).
        for family in PrefixLimitFamily::ALL {
            if let limit @ Some(_) = self.config.max_prefixes_family.get(family) {
                self.metrics.set_max_prefix_capacity(
                    &self.peer_label,
                    family.label(),
                    "accepted",
                    self.family_prefix_usage(family),
                    limit,
                );
            }
        }
        for scope in MaxPrefixScope::ALL {
            if self.max_prefix_scope_usage(scope).1.is_some() {
                self.metrics.set_max_prefix_blocking(
                    &self.peer_label,
                    scope.family_label(),
                    scope.stage(),
                    self.max_prefix_blocking[scope.index()],
                );
            }
        }
    }

    /// Current usage and configured bound of one scope.
    pub(super) fn max_prefix_scope_usage(&self, scope: MaxPrefixScope) -> (usize, Option<u32>) {
        match scope {
            MaxPrefixScope::Aggregate => (self.known_prefix_count(), self.config.max_prefixes),
            MaxPrefixScope::Ipv4 => (self.known_unicast_v4, self.config.max_prefixes_ipv4),
            MaxPrefixScope::Ipv6 => (self.known_unicast_v6, self.config.max_prefixes_ipv6),
            MaxPrefixScope::Ipv4Received => (
                self.received_unicast_v4(),
                self.config.max_prefixes_received_ipv4,
            ),
            MaxPrefixScope::Ipv6Received => (
                self.received_unicast_v6(),
                self.config.max_prefixes_received_ipv6,
            ),
            MaxPrefixScope::Family(family) => (
                self.family_prefix_usage(family),
                self.config.max_prefixes_family.get(family),
            ),
        }
    }

    pub(super) fn max_prefix_scope_blocking(&self, scope: MaxPrefixScope) -> bool {
        self.max_prefix_blocking[scope.index()]
    }

    /// Warning threshold in percent for the configured action: an explicit
    /// percentage, else the bound itself under `Warning`, else none.
    fn max_prefix_warning_percent(&self) -> Option<u8> {
        self.config
            .max_prefix_warning_percent
            .or_else(|| (self.config.max_prefix_action == MaxPrefixAction::Warning).then_some(100))
    }

    /// Evaluate the non-teardown max-prefix modes against current accounting:
    /// warning-threshold crossings (latched once per crossing per scope) and
    /// block-episode recovery (usage fell back under the bound or blocking was
    /// disabled). Runs at every
    /// accounting boundary before the capacity gauges are published.
    fn reconcile_max_prefix_modes(&mut self) {
        self.reduce_import_replay_excess(None);
        let percent = self.max_prefix_warning_percent();
        let mut recovered_families: Vec<(Afi, Safi)> = Vec::new();
        for scope in MaxPrefixScope::ALL {
            let index = scope.index();
            let (usage, bound) = self.max_prefix_scope_usage(scope);
            if percent.is_none() {
                self.max_prefix_warned[index] = false;
            }
            let (kept, withholds) = self.kept_withheld(scope);
            if withholds == Some(true) && bound.is_some() && self.blocks_over_limit() {
                // Also if the count was below the bound during a refresh.
                self.note_max_prefix_block(scope);
            }
            if self.max_prefix_blocking[index]
                && (self.config.max_prefix_action != MaxPrefixAction::Block
                    || bound.is_none_or(|bound| {
                        withholds.map_or(usage < bound as usize, |withholds| !withholds)
                    }))
            {
                self.max_prefix_blocking[index] = false;
                info!(
                    peer = %self.peer_label,
                    family = scope.family_label(),
                    stage = scope.stage(),
                    usage,
                    bound,
                    "max prefix blocking ended{}",
                    if kept { "" } else { "; requesting route replay" }
                );
                if !kept
                    && let Some(family) = scope.family()
                    && !recovered_families.contains(&family)
                {
                    recovered_families.push(family);
                }
            }
            let Some(bound) = bound else {
                self.max_prefix_warned[scope.index()] = false;
                continue;
            };
            if let Some(percent) = percent {
                let crossed = (usage as u64) * 100 >= u64::from(bound) * u64::from(percent);
                let warned = &mut self.max_prefix_warned[index];
                if crossed && !*warned {
                    *warned = true;
                    warn!(
                        peer = %self.peer_label,
                        family = scope.family_label(),
                    stage = scope.stage(),
                        usage,
                        bound,
                        percent,
                        "max prefix warning threshold crossed"
                    );
                    self.metrics.record_max_prefix_warning(
                        &self.peer_label,
                        scope.family_label(),
                        scope.stage(),
                    );
                    if let Some(ref notify_tx) = self.session_notify_tx
                        && let Err(error) = notify_tx.send_max_prefix_warning(
                            SessionNotification::MaxPrefixWarning {
                                session_id: self.session_identity.id,
                                role: self.event_role(),
                                peer_addr: self.peer_ip,
                                family: scope.family_label(),
                                stage: scope.stage(),
                                usage,
                                bound,
                                percent,
                                crossings: 1,
                            },
                            &self.max_prefix_warning_crossings[index],
                        )
                    {
                        warn!(
                            peer = %self.peer_label,
                            %error,
                            "failed to send max-prefix warning notification"
                        );
                    }
                } else if !crossed && *warned {
                    *warned = false;
                    debug!(
                        peer = %self.peer_label,
                        family = scope.family_label(),
                    stage = scope.stage(),
                        usage,
                        bound,
                        "max prefix warning threshold re-armed"
                    );
                }
            }
        }
        for family in recovered_families {
            self.request_family_reannouncement(family, "max-prefix blocking ended");
        }
    }

    /// Open a scope's blocking episode on its first withheld prefix.
    /// The gauge, log, and counter transition together; later drops in the
    /// same episode are no-ops until the scope recovers.
    fn note_max_prefix_block(&mut self, scope: MaxPrefixScope) {
        if !self.max_prefix_blocking[scope.index()] {
            self.max_prefix_blocking[scope.index()] = true;
            self.metrics.record_max_prefix_blocked(
                &self.peer_label,
                scope.family_label(),
                scope.stage(),
            );
            let (usage, bound) = self.max_prefix_scope_usage(scope);
            warn!(
                peer = %self.peer_label,
                family = scope.family_label(),
                    stage = scope.stage(),
                usage,
                bound = bound.unwrap_or(0),
                "max prefix blocking started; net-new prefixes are withheld"
            );
        }
    }

    fn blocks_over_limit(&self) -> bool {
        self.config.max_prefix_action == MaxPrefixAction::Block
    }

    /// Under `Block`, whether a prefix with no accepted or rejected identity
    /// may take a pre-policy received slot in its family.
    fn received_slot_available(&self, prefix: Prefix, reserved: usize) -> bool {
        let scope = match prefix {
            Prefix::V4(_) => MaxPrefixScope::Ipv4Received,
            Prefix::V6(_) => MaxPrefixScope::Ipv6Received,
        };
        let (usage, bound) = self.max_prefix_scope_usage(scope);
        bound.is_none_or(|bound| usage.saturating_add(reserved) < bound as usize)
    }

    /// Whether everything an accepted-prefix limit withholds is kept, and if
    /// that can say so, whether it withholds any.
    fn kept_withheld(&self, scope: MaxPrefixScope) -> (bool, Option<bool>) {
        let afi = match scope {
            MaxPrefixScope::Ipv4 => Afi::Ipv4,
            MaxPrefixScope::Ipv6 => Afi::Ipv6,
            _ => return (false, None),
        };
        self.validation_retention
            .as_ref()
            .map_or((false, None), |store| {
                (store.holds_family(afi), store.withholds(afi))
            })
    }

    /// How many more prefixes of each family the accepted-prefix limits admit
    /// under `Block`. No other action withholds any.
    fn free_accepted_slots(&self) -> [usize; 2] {
        [MaxPrefixScope::Ipv4, MaxPrefixScope::Ipv6].map(|scope| {
            let (usage, bound) = self.max_prefix_scope_usage(scope);
            bound
                .filter(|_| self.blocks_over_limit())
                .map_or(usize::MAX, |bound| (bound as usize).saturating_sub(usage))
        })
    }

    /// Under `Block`, drop every announced unicast route whose prefix would
    /// take a net-new slot beyond a full bound. A prefix already accepted
    /// (attribute change, new Add-Path identity) always passes; a prefix
    /// blocked by its accepted-route bound is still a received rejection.
    /// Returns the latter if `retain_pre_policy` keeps them.
    fn block_over_limit_announcements(
        &mut self,
        announced: &mut Vec<Route>,
        withdrawn: &mut Vec<(Prefix, u32)>,
    ) -> HashSet<(Prefix, u32)> {
        let mut keep = HashSet::new();
        if !self.blocks_over_limit() || announced.is_empty() {
            return keep;
        }
        let keeps_withheld = self.keeps_withheld();
        let mut append = Self::withdrawal_batch(withdrawn);
        let mut withhold = |session: &mut Self, route: &Route| {
            session.unicast_announcement_withheld = true;
            if session.rib_may_retain((prefix_afi(route.prefix), Safi::Unicast)) {
                append((route.prefix, route.path_id), false);
            }
        };
        let mut kept = Vec::with_capacity(announced.len());
        let mut reserved = HashSet::new();
        let mut reserved_accepted = [0_usize; 2];
        let mut reserved_received = [0_usize; 2];
        for route in announced.drain(..) {
            let prefix = route.prefix;
            if self.has_accepted_identity(prefix) || reserved.contains(&prefix) {
                kept.push(route);
                continue;
            }
            let (family_index, accepted_scope, received_scope) = match prefix {
                Prefix::V4(_) => (0, MaxPrefixScope::Ipv4, MaxPrefixScope::Ipv4Received),
                Prefix::V6(_) => (1, MaxPrefixScope::Ipv6, MaxPrefixScope::Ipv6Received),
            };
            let has_rejected = self.has_rejected_identity(prefix);
            if !has_rejected
                && !self.received_slot_available(prefix, reserved_received[family_index])
            {
                self.note_max_prefix_block(received_scope);
                withhold(self, &route);
                continue;
            }
            let (usage, bound) = self.max_prefix_scope_usage(accepted_scope);
            if bound.is_some_and(|bound| {
                usage.saturating_add(reserved_accepted[family_index]) >= bound as usize
            }) {
                self.note_max_prefix_block(accepted_scope);
                self.remember_rejected_path(prefix, route.path_id);
                withhold(self, &route);
                if keeps_withheld {
                    keep.insert((prefix, route.path_id));
                }
                continue;
            }
            reserved.insert(prefix);
            reserved_accepted[family_index] += 1;
            if !has_rejected {
                reserved_received[family_index] += 1;
            }
            kept.push(route);
        }
        *announced = kept;
        keep
    }

    fn reap_max_prefix_capacity_metrics(&self) {
        self.max_prefix_metric_lease.reap();
    }

    /// Replay may drain accepted routes inherited from the prior policy.
    fn allow_import_replay_excess(&mut self) {
        let mut inherited = PrefixBounds::default();
        for scope in MaxPrefixScope::ALL {
            let (usage, bound) = self.max_prefix_scope_usage(scope);
            if self.config.max_prefix_action == MaxPrefixAction::Shutdown
                && !matches!(
                    scope,
                    MaxPrefixScope::Ipv4Received | MaxPrefixScope::Ipv6Received
                )
                && let Some(limit) = bound
                && usage > limit as usize
            {
                if self
                    .import_allowance
                    .as_ref()
                    .is_none_or(|prior| prior.inherited[scope.index()] == 0)
                {
                    info!(peer = %self.peer_label, family = scope.family_label(), count = usage, limit,
                        "allowing inherited prefixes to drain during import replay");
                }
                inherited[scope.index()] = usage;
            }
        }
        self.set_inherited_excess(inherited);
    }

    fn set_inherited_excess(&mut self, inherited: PrefixBounds) {
        let none = inherited == PrefixBounds::default();
        if none && self.import_allowance.is_none() {
            return;
        }
        let allowance = self
            .import_allowance
            .get_or_insert_with(|| Box::new(ImportAllowance::new()));
        if !allowance.expired {
            allowance.inherited = inherited;
            // A new one would start the time again for routes that are over a
            // limit already.
            if none
                && allowance.held.is_none()
                && !(self.config.max_prefix_action == MaxPrefixAction::Shutdown
                    && self.over_accepted_limit())
            {
                self.import_allowance = None;
            }
        }
    }

    /// Kept routes are evaluated again after a change, in an order of our
    /// own. A route the change will refuse can still be accepted when one it
    /// allows arrives, so until all are done the accepted-prefix limits allow
    /// for what is accepted now on top.
    fn hold_import_limits(&mut self) {
        if self.config.max_prefix_action != MaxPrefixAction::Shutdown
            || self.import_allowance.as_ref().is_some_and(|a| a.expired)
        {
            return;
        }
        let mut held = self
            .import_allowance
            .as_ref()
            .and_then(|allowance| allowance.held)
            .unwrap_or_default();
        for scope in [
            MaxPrefixScope::Aggregate,
            MaxPrefixScope::Ipv4,
            MaxPrefixScope::Ipv6,
        ] {
            if let (usage, Some(limit)) = self.max_prefix_scope_usage(scope) {
                let held = &mut held[scope.index()];
                *held = (*held).max(limit as usize + usage);
            }
        }
        self.import_allowance
            .get_or_insert_with(|| Box::new(ImportAllowance::new()))
            .held = Some(held);
    }

    /// Whether [`Self::hold_import_limits`] has yet to be settled.
    fn holds_import_limits(&self) -> bool {
        self.import_allowance
            .as_ref()
            .is_some_and(|allowance| allowance.held.is_some())
    }

    /// Every kept route has its result: the limits apply as configured. Only
    /// routes the peer was asked to send again may still drain.
    async fn settle_import_allowance(&mut self) {
        let awaits_peer = !self.import_allowance.as_ref().is_some_and(|a| a.stops);
        if let Some(allowance) = &mut self.import_allowance {
            allowance.held = None;
            allowance.expired = false;
            for scope in MaxPrefixScope::ALL {
                let concerns = |family| scope.family().is_none_or(|only| only == family);
                if !self.gr_retained_connection.import_replay_owed(concerns) {
                    allowance.inherited[scope.index()] = 0;
                }
            }
        }
        // For a change since then, which gets what is left of the time.
        if (self.over_accepted_limit() || self.over_path_limit(awaits_peer).is_some())
            && self.hold_limits_for_replay()
        {
            return;
        }
        self.reduce_import_replay_excess(None);
        self.enforce_limits_after_replay(awaits_peer).await;
    }

    async fn enforce_limits_after_replay(&mut self, awaits_peer: bool) {
        // At the deadline, paths over the path limit wait for the work that is
        // left: most may only wait for their turn, or to be refused.
        if !self.enforce_prefix_limits(true, false).await && !self.revalidation_pending() {
            self.enforce_path_limit(awaits_peer).await;
        }
    }

    /// The action changed to `"shutdown"`, or kept routes count as received now.
    /// That also covers the paths over the path limit that were let in or kept
    /// waiting before, once a replay in progress is done. An import policy that
    /// came along can still refuse some, which helps only where refused paths
    /// do not count.
    async fn enforce_path_limit_now(&mut self, with_policy: bool) {
        if with_policy {
            let excess = self.path_limit_excess(|family| match family {
                (Afi::Ipv4, Safi::Unicast) => self.config.max_prefixes_received_ipv4.is_none(),
                (Afi::Ipv6, Safi::Unicast) => self.config.max_prefixes_received_ipv6.is_none(),
                _ => true,
            });
            self.shutdown_over_path_limit(excess).await;
            return;
        }
        if self.over_path_limit(false).is_none() {
            return;
        }
        if !self.holds_import_limits() && !self.hold_limits_for_replay() {
            self.enforce_path_limit(false).await;
        } else if let Some(allowance) = &mut self.import_allowance {
            allowance.stops = true;
        }
    }

    async fn enforce_path_limit(&mut self, awaits_peer: bool) {
        let excess = self.over_path_limit(awaits_peer);
        self.shutdown_over_path_limit(excess).await;
    }

    async fn shutdown_over_path_limit(&mut self, excess: Option<(usize, (Afi, Safi))>) {
        if let (bound, MaxPrefixAction::Shutdown) = self.path_receive_limit()
            && let Some((count, family)) = excess
        {
            self.shutdown_for_prefix_violation(MaxPrefixViolation {
                count,
                bound: u32::from(bound),
                kind: ExceededBound::Paths(family),
            })
            .await;
        }
    }

    /// Paths and family of a prefix over the path limit: it has too many, or
    /// is full while a further one is kept. `awaits_peer` leaves out families
    /// the peer has yet to send again for a new import policy.
    fn over_path_limit(&self, awaits_peer: bool) -> Option<(usize, (Afi, Safi))> {
        self.path_limit_excess(|family| {
            awaits_peer
                && self
                    .gr_retained_connection
                    .import_replay_owed(|owed| owed == family)
        })
        .or_else(|| {
            let afi = self.capped_family()?;
            let count = usize::from(self.path_receive_limit().0) + 1;
            Some((count, (afi, Safi::Unicast)))
        })
    }

    /// The deadline passed: the limits apply as configured, also to the rest
    /// of a replay that is not done.
    async fn expire_import_allowance(&mut self) {
        if !self.revalidation_pending() {
            self.import_allowance = None;
        } else if let Some(allowance) = &mut self.import_allowance {
            allowance.inherited = PrefixBounds::default();
            allowance.held = Some(PrefixBounds::default());
            allowance.expired = true;
        }
        self.enforce_limits_after_replay(false).await;
    }

    /// Whether an accepted-route bound a local replay can bring down again is
    /// exceeded.
    fn over_accepted_limit(&self) -> bool {
        self.max_prefix_violation(true).is_some_and(|violation| {
            matches!(
                violation.kind,
                ExceededBound::Prefixes(
                    MaxPrefixScope::Aggregate | MaxPrefixScope::Ipv4 | MaxPrefixScope::Ipv6
                )
            )
        })
    }

    fn reduce_import_replay_excess(
        &mut self,
        prior: Option<&[Option<u32>; MaxPrefixScope::ALL.len()]>,
    ) {
        let Some(mut inherited) = self.import_allowance.as_ref().map(|a| a.inherited) else {
            return;
        };
        for scope in MaxPrefixScope::ALL {
            let ceiling = &mut inherited[scope.index()];
            if *ceiling != 0 {
                let (usage, bound) = self.max_prefix_scope_usage(scope);
                *ceiling = if prior.is_none_or(|old| old[scope.index()] == bound)
                    && bound.is_some_and(|max| usage > max as usize)
                {
                    (*ceiling).min(usage)
                } else {
                    0
                };
            }
        }
        self.set_inherited_excess(inherited);
    }

    fn replay_covers(&self, scope: MaxPrefixScope, usage: usize) -> bool {
        self.import_allowance.as_ref().is_some_and(|allowance| {
            let held = allowance.held.unwrap_or_default();
            usage <= allowance.inherited[scope.index()].max(held[scope.index()])
        })
    }

    /// First exceeded max-prefix bound, checked in a fixed order: the
    /// legacy aggregate `max_prefixes` (all counted families), then
    /// `max_prefixes_ipv4`, then `max_prefixes_ipv6` (unique unicast
    /// prefixes per family), the received bounds, then each non-unicast
    /// `max_prefixes_<family>` in [`PrefixLimitFamily::ALL`] order.
    /// Aggregate and per-family limits are independent — ADR-0108.
    fn max_prefix_violation(&self, include_aggregate: bool) -> Option<MaxPrefixViolation> {
        if include_aggregate
            && let Some(max) = self.config.max_prefixes
            && self.known_prefix_count() > max as usize
            && !self.replay_covers(MaxPrefixScope::Aggregate, self.known_prefix_count())
        {
            return Some(MaxPrefixViolation {
                count: self.known_prefix_count(),
                bound: max,
                kind: ExceededBound::Prefixes(MaxPrefixScope::Aggregate),
            });
        }
        if let Some(max) = self.config.max_prefixes_ipv4
            && self.known_unicast_v4 > max as usize
            && !self.replay_covers(MaxPrefixScope::Ipv4, self.known_unicast_v4)
        {
            return Some(MaxPrefixViolation {
                count: self.known_unicast_v4,
                bound: max,
                kind: ExceededBound::Prefixes(MaxPrefixScope::Ipv4),
            });
        }
        if let Some(max) = self.config.max_prefixes_ipv6
            && self.known_unicast_v6 > max as usize
            && !self.replay_covers(MaxPrefixScope::Ipv6, self.known_unicast_v6)
        {
            return Some(MaxPrefixViolation {
                count: self.known_unicast_v6,
                bound: max,
                kind: ExceededBound::Prefixes(MaxPrefixScope::Ipv6),
            });
        }
        if let Some(max) = self.config.max_prefixes_received_ipv4
            && self.received_unicast_v4() > max as usize
        {
            return Some(MaxPrefixViolation {
                count: self.received_unicast_v4(),
                bound: max,
                kind: ExceededBound::Prefixes(MaxPrefixScope::Ipv4Received),
            });
        }
        if let Some(max) = self.config.max_prefixes_received_ipv6
            && self.received_unicast_v6() > max as usize
        {
            return Some(MaxPrefixViolation {
                count: self.received_unicast_v6(),
                bound: max,
                kind: ExceededBound::Prefixes(MaxPrefixScope::Ipv6Received),
            });
        }
        PrefixLimitFamily::ALL.into_iter().find_map(|family| {
            let max = self.config.max_prefixes_family.get(family)?;
            let count = self.family_prefix_usage(family);
            (count > max as usize && !self.replay_covers(MaxPrefixScope::Family(family), count))
                .then_some(MaxPrefixViolation {
                    count,
                    bound: max,
                    kind: ExceededBound::Prefixes(MaxPrefixScope::Family(family)),
                })
        })
    }

    /// Enforce max-prefix limits against the current accounting: on a
    /// violation, log it, count the metric, and tear the session down with
    /// Cease/1 (RFC 4486). A per-family violation carries the optional
    /// RFC 4486 data field — AFI (2 octets), SAFI (1 octet), upper bound
    /// (4 octets); the aggregate keeps its historical empty data. Returns
    /// `true` when a teardown was driven.
    async fn enforce_max_prefix_limits(&mut self, include_aggregate: bool) -> bool {
        self.enforce_prefix_limits(include_aggregate, true).await
    }

    /// `may_hold` is false for the check that ends a hold: it is final.
    async fn enforce_prefix_limits(&mut self, include_aggregate: bool, may_hold: bool) -> bool {
        self.reconcile_max_prefix_modes();
        self.sync_max_prefix_capacity_metrics();
        if self.config.max_prefix_action != MaxPrefixAction::Shutdown {
            // `Block` withholds at admission and `Warning` only reports;
            // neither tears the session down or latches the peer.
            return false;
        }
        if may_hold && self.over_accepted_limit() {
            self.hold_limits_for_replay();
        }
        let Some(violation) = self.max_prefix_violation(include_aggregate) else {
            return false;
        };
        self.shutdown_for_prefix_violation(violation).await
    }

    fn prefix_cease_data(
        &self,
        violation: &MaxPrefixViolation,
        family: Option<(Afi, Safi)>,
        received: bool,
        path_limit: bool,
    ) -> Bytes {
        match family {
            None => {
                warn!(
                    peer = %self.peer_label,
                    count = violation.count,
                    max = violation.bound,
                    "max prefix exceeded"
                );
                Bytes::new()
            }
            Some((afi, safi)) if path_limit => {
                warn!(
                    peer = %self.peer_label,
                    count = violation.count,
                    max = violation.bound,
                    afi = afi as u16,
                    safi = safi as u8,
                    "per-prefix Add-Path receive limit exceeded"
                );
                // RFC 4486 §4's optional Cease/1 data means a *prefix* upper
                // bound. A per-prefix path-ID cap has no matching wire field.
                Bytes::new()
            }
            Some((afi, safi)) if received => {
                warn!(
                    peer = %self.peer_label,
                    count = violation.count,
                    max = violation.bound,
                    afi = afi as u16,
                    safi = safi as u8,
                    "pre-policy received max prefix exceeded"
                );
                let mut data = Vec::with_capacity(7);
                data.extend_from_slice(&(afi as u16).to_be_bytes());
                data.push(safi as u8);
                data.extend_from_slice(&violation.bound.to_be_bytes());
                Bytes::from(data)
            }
            Some((afi, safi)) => {
                warn!(
                    peer = %self.peer_label,
                    count = violation.count,
                    max = violation.bound,
                    afi = afi as u16,
                    safi = safi as u8,
                    "per-family max prefix exceeded"
                );
                let mut data = Vec::with_capacity(7);
                data.extend_from_slice(&(afi as u16).to_be_bytes());
                data.push(safi as u8);
                data.extend_from_slice(&violation.bound.to_be_bytes());
                Bytes::from(data)
            }
        }
    }

    async fn shutdown_for_prefix_violation(&mut self, violation: MaxPrefixViolation) -> bool {
        let (family, received, path_limit) = match violation.kind {
            ExceededBound::Paths(family) => (Some(family), true, true),
            ExceededBound::Prefixes(scope) => {
                self.metrics.record_max_prefix_exceeded(
                    &self.peer_label,
                    scope.family_label(),
                    scope.stage(),
                );
                (
                    scope.family(),
                    matches!(
                        scope,
                        MaxPrefixScope::Ipv4Received | MaxPrefixScope::Ipv6Received
                    ),
                    false,
                )
            }
        };
        let data = self.prefix_cease_data(&violation, family, received, path_limit);

        // A max-prefix shutdown is operator-latched, not a transient session
        // failure. Suppress this session actor's normal deferred reconnect
        // before driving the FSM to Idle; PeerManager owns the durable latch,
        // passive/collision fencing, and explicit-enable recovery.
        self.stop_requested = true;
        self.reconnect_timer = None;
        if let Some(ref notify_tx) = self.session_notify_tx
            && let Err(error) = notify_tx.send(SessionNotification::MaxPrefixExceeded {
                session_id: self.session_identity.id,
                role: self.session_identity.role,
                peer_addr: self.peer_ip,
                count: violation.count,
                bound: violation.bound,
                family,
                received,
                path_limit,
            })
        {
            warn!(
                peer = %self.peer_label,
                %error,
                "failed to send lossless max-prefix latch notification"
            );
        }

        // RFC 8538 §5.1 recommends a Hard Reset for max-prefix shutdown when
        // Notification GR was negotiated; otherwise Cease/1 would retain the
        // offending routes as stale. The Hard Reset data encapsulates the
        // original Cease/1 and its RFC 4486 AFI/SAFI/bound payload (§3.1).
        let notif = if self
            .negotiated
            .as_ref()
            .is_some_and(|negotiated| negotiated.peer_notification_gr)
        {
            let mut hard_reset_data = Vec::with_capacity(data.len() + 2);
            hard_reset_data.push(NotificationCode::Cease.as_u8());
            hard_reset_data.push(cease_subcode::MAX_PREFIXES);
            hard_reset_data.extend_from_slice(&data);
            NotificationMessage::new(
                NotificationCode::Cease,
                cease_subcode::HARD_RESET,
                Bytes::from(hard_reset_data),
            )
        } else {
            NotificationMessage::new(NotificationCode::Cease, cease_subcode::MAX_PREFIXES, data)
        };
        self.drive_fsm(Event::UpdateValidationError(notif)).await;
        true
    }

    /// Act on excess NLRI. Only the first attempt per family in a session
    /// logs; an over-limit identity never enters accepted or rejected storage
    /// under `block` or `shutdown`.
    async fn enforce_path_receive_limits(&mut self, exceeded: Vec<ExceededPath>) -> bool {
        let (bound, max_prefix_action) = self.path_receive_limit();
        let mut first = None;
        for path in exceeded {
            let Some(index) = PATH_CAP_FAMILIES
                .iter()
                .position(|family| *family == path.family)
            else {
                debug_assert!(false, "Add-Path receive cap on an uncapped family");
                continue;
            };
            let action = path.action.as_str();
            self.log_path_receive_limit(index, &path.key, path.path_id, path.count, action);
            first.get_or_insert((path.count, path.family));
        }
        let Some((count, family)) = first else {
            return false;
        };
        if max_prefix_action != MaxPrefixAction::Shutdown {
            return false;
        }
        self.shutdown_for_prefix_violation(MaxPrefixViolation {
            count,
            bound: u32::from(bound),
            kind: ExceededBound::Paths(family),
        })
        .await
    }

    /// Count excess NLRI attempts, using bounded labels.
    fn record_path_receive_attempts<'a>(
        &self,
        exceeded: impl IntoIterator<Item = &'a ExceededPath>,
    ) {
        for path in exceeded {
            let (afi, safi) = path.family;
            self.metrics.record_add_path_receive_limit_attempt(
                &self.peer_label,
                rustbgpd_wire::family_label(afi, safi).unwrap_or("unknown"),
                path.action.as_str(),
            );
        }
    }

    /// Counting a kept path can take its prefix over the path limit.
    fn log_counted_excess(&mut self, prefix: Prefix, path_id: u32) {
        let (bound, action) = self.path_receive_limit();
        let count = self.counted_paths(prefix);
        let family = (prefix_afi(prefix), Safi::Unicast);
        if count > usize::from(bound)
            && let Some(index) = PATH_CAP_FAMILIES.iter().position(|&known| known == family)
        {
            let key = PathCapKey::Prefix(prefix);
            self.log_path_receive_limit(index, &key, path_id, count, action.as_str());
        }
    }

    /// Log a prefix over the path limit, once per family and session. A session
    /// without one is not searched for them (`path_limit_excess`).
    fn log_path_receive_limit(
        &mut self,
        index: usize,
        key: &PathCapKey,
        path_id: u32,
        count: usize,
        action: &str,
    ) {
        if std::mem::replace(&mut self.path_receive_limit_logged[index], true) {
            return;
        }
        let (bound, _) = self.path_receive_limit();
        let (afi, safi) = PATH_CAP_FAMILIES[index];
        warn!(
            peer = %self.peer_label,
            family = rustbgpd_wire::family_label(afi, safi).unwrap_or("unknown"),
            %key,
            path_id,
            count,
            bound,
            action,
            "Add-Path receive limit exceeded"
        );
    }

    fn receives_add_path_for_family(&self, family: (Afi, Safi)) -> bool {
        self.add_path_receive_families.contains(&family)
    }

    fn negotiated_families(&self) -> &[(Afi, Safi)] {
        self.negotiated
            .as_deref()
            .map_or(&[], |negotiated| negotiated.negotiated_families.as_slice())
    }

    fn receives_add_path_for_prefix(&self, prefix: Prefix) -> bool {
        self.receives_add_path_for_family(match prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
        })
    }

    #[cfg(test)]
    fn known_unicast_storage_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.known_plain_prefixes.len(),
            self.known_paths.len(),
            self.known_prefix_refcounts.len(),
            self.known_prefix_refcounts.values().sum(),
        )
    }

    /// Bump the per-family unique-prefix counter when a unique unicast
    /// prefix appears (plain insert, or Add-Path refcount 0 → 1).
    ///
    /// A prefix that still carries a rejected identity moves between the
    /// accepted count and `rejected_only_*` instead of changing the
    /// pre-policy received count.
    fn count_unique_unicast(&mut self, prefix: Prefix, delta_positive: bool) {
        let has_rejected = self.has_rejected_identity(prefix);
        let (counter, rejected_only) = match prefix {
            Prefix::V4(_) => (&mut self.known_unicast_v4, &mut self.rejected_only_v4),
            Prefix::V6(_) => (&mut self.known_unicast_v6, &mut self.rejected_only_v6),
        };
        if delta_positive {
            *counter += 1;
            if has_rejected {
                debug_assert!(*rejected_only > 0, "rejected-only counter underflow");
                *rejected_only = rejected_only.saturating_sub(1);
            }
        } else {
            debug_assert!(*counter > 0, "per-family unicast counter underflow");
            *counter = counter.saturating_sub(1);
            if has_rejected {
                *rejected_only += 1;
            }
        }
    }

    /// Unique IPv4-unicast prefixes the peer currently announces, accepted or
    /// rejected — the count bounded by `max_prefixes_received_ipv4`. Exact
    /// only while that bound is configured (rejected identities are not
    /// tracked otherwise, so the count then equals the accepted one).
    pub(super) fn received_unicast_v4(&self) -> usize {
        self.known_unicast_v4 + self.rejected_only_v4
    }

    /// IPv6-unicast sibling of [`Self::received_unicast_v4`].
    pub(super) fn received_unicast_v6(&self) -> usize {
        self.known_unicast_v6 + self.rejected_only_v6
    }

    /// Exact pre-policy Adj-RIB-In unicast route counts: accepted prefixes
    /// plus retained rejections other than treat-as-withdraw. `None` unless
    /// every route the peer still announces is in one of those two sets —
    /// retention enabled with no eviction and no `Block` withholding — and
    /// both count the same unit (one route per prefix, so no unicast Add-Path
    /// receive). An RFC 7313 boundary sweeps both sets together.
    pub(super) fn pre_policy_route_counts(&self) -> Option<crate::PrePolicyRouteCounts> {
        if !self.reject_retention_enabled
            || self.rejected_routes.evictions_since_reset() != 0
            || self.unicast_announcement_withheld
            || self.receives_add_path_for_family((Afi::Ipv4, Safi::Unicast))
            || self.receives_add_path_for_family((Afi::Ipv6, Safi::Unicast))
        {
            return None;
        }
        let (rejected_v4, rejected_v6) = self.rejected_routes.resident_reject_counts();
        let accepted = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        Some(crate::PrePolicyRouteCounts {
            ipv4_unicast: accepted(self.known_unicast_v4).saturating_add(rejected_v4),
            ipv6_unicast: accepted(self.known_unicast_v6).saturating_add(rejected_v6),
        })
    }

    fn tracks_received(&self, prefix: Prefix) -> bool {
        match prefix {
            Prefix::V4(_) => self.config.max_prefixes_received_ipv4.is_some(),
            Prefix::V6(_) => self.config.max_prefixes_received_ipv6.is_some(),
        }
    }

    fn has_accepted_identity(&self, prefix: Prefix) -> bool {
        if self.receives_add_path_for_prefix(prefix) {
            self.known_prefix_refcounts.contains_key(&prefix)
        } else {
            self.known_plain_prefixes.contains(&prefix)
        }
    }

    fn has_rejected_identity(&self, prefix: Prefix) -> bool {
        if self.receives_add_path_for_prefix(prefix) {
            self.rejected_prefix_refcounts.contains_key(&prefix)
        } else {
            self.rejected_plain_prefixes.contains(&prefix)
        }
    }

    /// Rejected sibling of [`Self::count_unique_unicast`]: a prefix whose
    /// first rejected identity appears (or last one leaves) changes the
    /// received count only while it has no accepted identity.
    fn count_rejected_only(&mut self, prefix: Prefix, delta_positive: bool) {
        if self.has_accepted_identity(prefix) {
            return;
        }
        let counter = match prefix {
            Prefix::V4(_) => &mut self.rejected_only_v4,
            Prefix::V6(_) => &mut self.rejected_only_v6,
        };
        if delta_positive {
            *counter += 1;
        } else {
            debug_assert!(*counter > 0, "rejected-only counter underflow");
            *counter = counter.saturating_sub(1);
        }
    }

    /// Record one unicast announcement this session rejected before or in
    /// import policy. Return false only when the received limit withheld it.
    /// Repeated rejects and families without a limit still update retention.
    fn remember_rejected_path(&mut self, prefix: Prefix, path_id: u32) -> bool {
        if !self.tracks_received(prefix) {
            return true;
        }
        if self.blocks_over_limit()
            && !self.has_accepted_identity(prefix)
            && !self.has_rejected_identity(prefix)
            && !self.received_slot_available(prefix, 0)
        {
            self.note_max_prefix_block(match prefix {
                Prefix::V4(_) => MaxPrefixScope::Ipv4Received,
                Prefix::V6(_) => MaxPrefixScope::Ipv6Received,
            });
            self.unicast_announcement_withheld = true;
            return false;
        }
        self.refresh_accounting_replay_rejected(prefix, path_id);
        self.count_rejected_path(prefix, path_id);
        true
    }

    fn count_rejected_path(&mut self, prefix: Prefix, path_id: u32) {
        if !self.receives_add_path_for_prefix(prefix) {
            if self.rejected_plain_prefixes.insert(prefix) {
                self.count_rejected_only(prefix, true);
            }
        } else if self.rejected_paths.insert((prefix, path_id)) {
            let refcount = self.rejected_prefix_refcounts.entry(prefix).or_insert(0);
            *refcount += 1;
            if *refcount == 1 {
                self.count_rejected_only(prefix, true);
            }
        }
    }

    /// Retire one rejected unicast identity: the peer withdrew it, this
    /// session now accepts it, or an ERR sweep found it stale. Mirrors
    /// [`Self::forget_known_path`].
    fn forget_rejected_path(&mut self, prefix: Prefix, path_id: u32) -> bool {
        if !self.receives_add_path_for_prefix(prefix) {
            let removed = self.rejected_plain_prefixes.remove(&prefix);
            if removed {
                self.count_rejected_only(prefix, false);
            }
            return removed;
        }
        if !self.rejected_paths.remove(&(prefix, path_id)) {
            return false;
        }
        if let Some(count) = self.rejected_prefix_refcounts.get_mut(&prefix) {
            if *count > 1 {
                *count -= 1;
            } else {
                self.rejected_prefix_refcounts.remove(&prefix);
                self.count_rejected_only(prefix, false);
            }
        } else {
            debug_assert!(
                false,
                "rejected_prefix_refcounts missing an entry for a prefix still in rejected_paths"
            );
        }
        true
    }

    /// Stop tracking one family's rejected identities after its
    /// `max_prefixes_received_*` bound was removed at runtime.
    fn drop_received_tracking(&mut self, afi: Afi) {
        let scope = match afi {
            Afi::Ipv4 => MaxPrefixScope::Ipv4Received,
            _ => MaxPrefixScope::Ipv6Received,
        };
        if self.max_prefix_metric_lease.active {
            self.metrics.remove_max_prefix_capacity(
                &self.peer_label,
                scope.family_label(),
                scope.stage(),
            );
        }
        let in_family = |prefix: &Prefix| match prefix {
            Prefix::V4(_) => afi == Afi::Ipv4,
            Prefix::V6(_) => afi == Afi::Ipv6,
        };
        self.rejected_plain_prefixes
            .retain(|prefix| !in_family(prefix));
        self.rejected_paths.retain(|(prefix, _)| !in_family(prefix));
        self.rejected_prefix_refcounts
            .retain(|prefix, _| !in_family(prefix));
        match afi {
            Afi::Ipv4 => self.rejected_only_v4 = 0,
            _ => self.rejected_only_v6 = 0,
        }
        // An open refresh has none to end either. A limit added before its end
        // starts from the kept routes.
        self.refresh_accounting_forget_rejected(afi);
    }

    fn remember_known_path(&mut self, prefix: Prefix, path_id: u32) -> bool {
        if !self.receives_add_path_for_prefix(prefix) {
            let inserted = self.known_plain_prefixes.insert(prefix);
            debug_assert!(
                !self.known_prefix_refcounts.contains_key(&prefix)
                    && !self
                        .known_paths
                        .iter()
                        .any(|(known_prefix, _)| *known_prefix == prefix),
                "plain unicast prefix leaked into Add-Path accounting"
            );
            if inserted {
                self.count_unique_unicast(prefix, true);
            }
            return inserted;
        }

        if !self.known_paths.insert((prefix, path_id)) {
            return false;
        }
        let refcount = self.known_prefix_refcounts.entry(prefix).or_insert(0);
        *refcount += 1;
        if *refcount == 1 {
            self.count_unique_unicast(prefix, true);
        }
        true
    }

    fn forget_known_path(&mut self, prefix: Prefix, path_id: u32) -> bool {
        if !self.receives_add_path_for_prefix(prefix) {
            return self.forget_known_plain(prefix);
        }

        self.forget_known_add_path(prefix, path_id)
    }

    /// Remove one plain (non-Add-Path) unicast prefix, keeping the
    /// per-family unique-prefix counters in sync. Every removal from
    /// `known_plain_prefixes` must go through here (ADR-0108).
    fn forget_known_plain(&mut self, prefix: Prefix) -> bool {
        let removed = self.known_plain_prefixes.remove(&prefix);
        if removed {
            self.count_unique_unicast(prefix, false);
        }
        removed
    }

    fn forget_known_add_path(&mut self, prefix: Prefix, path_id: u32) -> bool {
        if !self.known_paths.remove(&(prefix, path_id)) {
            return false;
        }
        // Invariant: every `(prefix, path_id)` in `known_paths` added a refcount
        // via `remember_known_path`, so once the remove above succeeds a matching
        // refcount entry must exist. The `else` is therefore unreachable; assert
        // it in debug builds so a future refactor that desyncs the two structures
        // (which would undercount unique prefixes and could weaken max-prefix
        // enforcement) is caught by the test suite instead of failing silently.
        if let Some(count) = self.known_prefix_refcounts.get_mut(&prefix) {
            if *count > 1 {
                *count -= 1;
            } else {
                self.known_prefix_refcounts.remove(&prefix);
                self.count_unique_unicast(prefix, false);
            }
        } else {
            debug_assert!(
                false,
                "known_prefix_refcounts missing an entry for a prefix still in known_paths — \
                 max-prefix accounting desync"
            );
        }
        true
    }

    fn clear_known_routes(&mut self) {
        // Release backing allocations when a session ends so idle/disconnected
        // sessions do not pin peak-route hash tables; only called on SessionDown.
        self.known_plain_prefixes = HashSet::new();
        self.known_paths = HashSet::new();
        self.known_prefix_refcounts = HashMap::new();
        self.known_unicast_v4 = 0;
        self.known_unicast_v6 = 0;
        self.rejected_plain_prefixes = HashSet::new();
        self.rejected_paths = HashSet::new();
        self.rejected_prefix_refcounts = HashMap::new();
        self.path_receive_limit_logged = [false; PATH_CAP_FAMILIES.len()];
        self.rejected_only_v4 = 0;
        self.rejected_only_v6 = 0;
        self.import_allowance = None;
        self.max_prefix_warned = [false; MaxPrefixScope::ALL.len()];
        self.max_prefix_blocking = [false; MaxPrefixScope::ALL.len()];
        self.unicast_announcement_withheld = false;
        self.known_flowspec = HashSet::new();
        self.known_evpn = HashSet::new();
        self.known_bgpls = [HashSet::new(), HashSet::new()];
        self.known_vpn = HashSet::new();
        self.known_labeled = HashSet::new();
        self.known_rtc = HashSet::new();
        self.vpn_counts.clear();
        self.labeled_counts.clear();
        self.flowspec_counts = [0; 2];
        self.inherited_stale_replay = false;
        self.received_eor_families = HashSet::new();
        self.clear_refresh_accounting();
    }

    fn link_local_next_hop_scope_from_config(config: &TransportConfig) -> Option<NextHopScope> {
        Some(NextHopScope {
            interface: Arc::from(config.peer_interface.as_deref()?),
            ifindex: config.peer_scope_id?,
        })
    }

    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "test constructor mirrors production dependency wiring for focused harnesses"
    )]
    pub(crate) fn new(
        config: TransportConfig,
        metrics: BgpMetrics,
        commands: mpsc::Receiver<PeerCommand>,
        rib_tx: mpsc::Sender<RibUpdate>,
        import_policy: Option<PolicyChain>,
        export_policy: Option<PolicyChain>,
        session_notify_tx: Option<SessionNotificationSender>,
        bmp_tx: Option<mpsc::Sender<BmpEvent>>,
        validation_rx: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
        advertise_graceful_shutdown: bool,
    ) -> Self {
        Self::new_with_identity_and_lifecycle(
            config,
            metrics,
            commands,
            rib_tx,
            import_policy,
            export_policy,
            session_notify_tx,
            None,
            None,
            bmp_tx,
            validation_rx,
            advertise_graceful_shutdown,
            SessionIdentity::default(),
        )
    }

    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "session constructor owns the transport dependency boundary explicitly"
    )]
    pub(crate) fn new_with_identity_and_lifecycle(
        config: TransportConfig,
        metrics: BgpMetrics,
        commands: mpsc::Receiver<PeerCommand>,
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
        let mut session = Self::new_at_tcp_ao_generation(
            config,
            metrics,
            commands,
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
        );
        // Unit tests read the plain route messages; the ingest-budget tests
        // install a budget themselves.
        session.ingest_budget = None;
        session
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "session constructor owns the transport dependency boundary explicitly"
    )]
    pub(crate) fn new_at_tcp_ao_generation(
        config: TransportConfig,
        metrics: BgpMetrics,
        commands: mpsc::Receiver<PeerCommand>,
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
    ) -> Self {
        Self::new_with_transport(
            config,
            metrics,
            commands,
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
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "inbound constructor carries the same dependency boundary plus accepted stream"
    )]
    pub(crate) fn new_inbound_with_identity_and_lifecycle(
        config: TransportConfig,
        metrics: BgpMetrics,
        commands: mpsc::Receiver<PeerCommand>,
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
    ) -> Self {
        Self::new_with_transport(
            config,
            metrics,
            commands,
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
            Some(AcceptedTransport {
                stream,
                tcp_ao_info,
                tcp_ao_selected_owner,
            }),
        )
    }

    /// The single body behind [`Self::new_at_tcp_ao_generation`] and
    /// [`Self::new_inbound_with_identity_and_lifecycle`]. Every initial
    /// field value is produced here; the active and passive adapters differ
    /// only in whether an [`AcceptedTransport`] is present, so the two
    /// session shapes cannot drift apart field by field.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "session constructor owns the transport dependency boundary explicitly"
    )]
    fn new_with_transport(
        mut config: TransportConfig,
        metrics: BgpMetrics,
        commands: mpsc::Receiver<PeerCommand>,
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
        accepted: Option<AcceptedTransport>,
    ) -> Self {
        let (stream, tcp_ao_info, tcp_ao_selected_owner) = match accepted {
            Some(accepted) => (
                Some(accepted.stream),
                accepted.tcp_ao_info,
                accepted.tcp_ao_selected_owner,
            ),
            None => (None, None, None),
        };
        let peer_ip = config.remote_addr.ip();
        // The neighbor's own value: scoped for a link-local neighbor, so a
        // neighbor sharing its address never shares its series.
        let peer_label = config.peer_label();
        initialize_route_safety_metric_series(&config, &metrics, &peer_label);
        let link_local_next_hop_scope = Self::link_local_next_hop_scope_from_config(&config);
        // Even a default ASPA context must carry a scoped neighbor's
        // interface, so the cache never hands out the unscoped id.
        let aspa_context_id = (
            rustbgpd_wire::AspaValidationContext::default(),
            rustbgpd_rib::route::AspaContextId::intern_scoped(
                rustbgpd_wire::AspaValidationContext::default(),
                config.peer_interface.as_deref(),
            ),
        );
        // Capability 77 is opt-in and needs a directly attached link-local peer.
        // Gate on the interface name rather than a resolved ifindex so a
        // startup-deferred peer keeps its opt-in once the interface appears.
        config.peer.link_local_next_hop &= config.link_local_interface().is_some();
        let fsm = Session::new(config.peer.clone());
        let explain_enabled = config.explain_enabled;
        let explain_cache_size = config.explain_cache_size;
        let reject_retention_enabled = config.reject_retention_enabled;
        let reject_retention_capacity = config.reject_retention_capacity;
        let tcp_ao_protected = config.tcp_ao.is_some() || tcp_ao_info.is_some();
        let tcp_ao_stream_was_accepted = tcp_ao_info.is_some();
        let tcp_ao_accept_only_session = tcp_ao_stream_was_accepted;
        let tcp_ao_key_metadata =
            tcp_ao_key_metadata(&config, tcp_ao_info.as_ref(), tcp_ao_selected_owner);
        let import_needs_as_path_string =
            Self::import_chain_needs_as_path_string(import_policy.as_ref());
        let local_revalidation = config.local_revalidation;
        let validation_retention = Self::retention_rule(
            config.retain_pre_policy,
            local_revalidation,
            import_policy.as_ref(),
        )
        .map(|rule| validation_retention::ValidationRetention::new(rule, true));
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_BUFFER);
        let max_prefix_metric_lease = MaxPrefixMetricLease::new(
            metrics.clone(),
            peer_label.clone(),
            session_identity.role == SessionRole::Primary,
        );
        let session_telemetry_metric_lease = SessionTelemetryMetricLease::new(
            metrics.clone(),
            peer_label.clone(),
            config.peer_interface.clone().unwrap_or_default(),
            config.neighbor_counters.clone(),
            session_identity.role == SessionRole::Primary,
        );
        let export_encoder = Arc::new(SessionExportEncoder::new(SessionExportProfile::initial(
            &config,
            stream
                .as_ref()
                .and_then(|stream| stream.local_addr().ok())
                .map(|addr| addr.ip()),
            advertise_graceful_shutdown,
        )));
        // Split an accepted stream and spawn its writer immediately: the
        // passive path is constructed inside `tokio::spawn` (see
        // `PeerHandle::spawn_inbound`), so `tokio::spawn` inside
        // `writer::spawn` works here. An actively dialed session has no
        // stream yet and attaches its halves after the connect completes.
        let (
            read_half,
            writer_bulk_tx,
            writer_completed,
            writer_bytes,
            writer_priority_tx,
            writer_refresh_pending,
            writer_keepalive_tx,
            writer_teardown_tx,
            writer_close_started,
            writer_quiet,
            writer_join,
        ) = match stream {
            Some(stream) => {
                let (read_half, write_half) = stream.into_split();
                let writer_handle = writer::spawn(
                    write_half,
                    OUTBOUND_BUFFER,
                    metrics.clone(),
                    peer_label.clone(),
                    send_hold_duration(&config),
                );
                writer_handle
                    .quiet
                    .store(config.quiet_connection, Ordering::Relaxed);
                (
                    Some(read_half),
                    Some(writer_handle.bulk_tx),
                    Some(writer_handle.completed),
                    Some(writer_handle.bytes),
                    Some(writer_handle.priority_tx),
                    Some(writer_handle.refresh_pending),
                    Some(writer_handle.keepalive_tx),
                    Some(writer_handle.teardown_tx),
                    Some(writer_handle.close_started),
                    Some(writer_handle.quiet),
                    Some(writer_handle.join),
                )
            }
            None => (
                None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        let connection_accepted = read_half.is_some();
        let inbound_gtsm_gate_pending =
            cfg!(target_os = "linux") && read_half.is_some() && config.ttl_security_hops.is_some();
        let connection = read_half
            .as_ref()
            .and_then(|read_half| ConnectionStamp::of(read_half, &config.link_state));
        let established = crate::handle::EstablishedPublisher::new(config.supersedes_session);
        Self {
            config,
            fsm,
            read_half,
            connection_accepted,
            writer_bulk_tx,
            writer_completed,
            writer_bytes,
            writer_priority_tx,
            writer_refresh_pending,
            writer_keepalive_tx,
            writer_teardown_tx,
            writer_close_started,
            writer_quiet,
            writer_join,
            writer_bulk_admitted: 0,
            pending_replay: None,
            pending_outbound: None,
            outbound_admission_timer: None,
            admission_progress: None,
            replay_eor_suppressed: false,
            read_buf: ReadBuffer::new(),
            timers: Timers::default(),
            metrics,
            commands,
            deferred_commands: VecDeque::new(),
            shared_encode_stops: shared_group::SharedEncodeStops::default(),
            #[cfg(test)]
            export_local_addr_override: None,
            #[cfg(test)]
            checkpoint_gate: None,
            #[cfg(test)]
            postcheck_gate: None,
            #[cfg(test)]
            next_step_gate: None,
            rib_tx,
            rib_backlog: VecDeque::new(),
            ingest_budget: Some(rustbgpd_rib::ingest_budget::IngestBudget::new()),
            ingest_gate_closed: false,
            rib_reserve: None,
            fleet_ingest: rustbgpd_rib::ingest_budget::FleetIngest::disabled(),
            fleet_acquire: None,
            rib_epoch: None,
            rollback_read: None,
            parked_hold_renewals: 0,
            gate_hold_admissions: 0,
            peer_label,
            peer_ip,
            link_local_next_hop_scope,
            negotiated: None,
            aspa_context_id,
            add_path_receive_families: Vec::new(),
            ipv6_unicast_withheld: false,
            observing_basic_refresh: false,
            inherited_stale_replay: false,
            received_eor_families: HashSet::new(),
            route_refresh_queued: HashMap::new(),
            stop_requested: false,
            reconnect_timer: None,
            notification_idle_failures: 0,
            outbound_only_failures: 0,
            batch_reconnect: fsm::Reconnect::Base,
            local_notification_teardown: false,
            peer_tcp_loss: false,
            collision_hold: if session_identity.role == SessionRole::InboundCandidate {
                fsm::CollisionHold::Armed
            } else {
                fsm::CollisionHold::Released
            },
            primary_state_reported: false,
            collision_verdict_timer: None,
            collision_candidate_lost: false,
            inbound_gtsm_gate_pending,
            gtsm_open_ack_gate: None,
            connect_task: None,
            writer_superseded: false,
            #[cfg(test)]
            writer_exit_observed: None,
            connect_failure_episode: ConnectFailureEpisode::default(),
            outbound_rx,
            outbound_tx,
            import_policy,
            import_needs_as_path_string,
            export_policy,
            export_encoder,
            advertise_graceful_shutdown,
            desired_graceful_shutdown: Arc::new(AtomicBool::new(advertise_graceful_shutdown)),
            owed_import_refresh: Arc::default(),
            session_notify_tx,
            session_lifecycle_tx,
            session_event_tx,
            session_identity,
            max_prefix_metric_lease,
            session_telemetry_metric_lease,
            bmp_tx,
            bmp_stream_diverged: false,
            bmp_repair_timer: None,
            bmp_peer_down_handoff: None,
            bmp_epoch: None,
            bmp_connection: 0,
            bmp_pre_commands: None,
            pending_bmp_context: None,
            validation_rx,
            local_open_pdu: None,
            remote_open_pdu: None,
            last_down_reason: None,
            slow_peer_backlog_since: None,
            slow_peer: false,
            slow_peer_isolation_sent: false,
            slow_peer_timer: None,
            known_plain_prefixes: HashSet::new(),
            known_paths: HashSet::new(),
            known_prefix_refcounts: HashMap::new(),
            known_unicast_v4: 0,
            known_unicast_v6: 0,
            rejected_plain_prefixes: HashSet::new(),
            rejected_paths: HashSet::new(),
            rejected_prefix_refcounts: HashMap::new(),
            path_receive_limit_logged: [false; PATH_CAP_FAMILIES.len()],
            rejected_only_v4: 0,
            rejected_only_v6: 0,
            max_prefix_warned: [false; MaxPrefixScope::ALL.len()],
            import_allowance: None,
            max_prefix_warning_crossings: Default::default(),
            max_prefix_blocking: [false; MaxPrefixScope::ALL.len()],
            unicast_announcement_withheld: false,
            known_flowspec: HashSet::new(),
            known_evpn: HashSet::new(),
            evpn_discard_warned: [false; 256],
            inbound_warning_updates: [0; inbound::InboundWarningClass::COUNT],
            marker_logs: HashMap::new(),
            known_bgpls: Default::default(),
            known_vpn: HashSet::new(),
            known_labeled: HashSet::new(),
            known_rtc: HashSet::new(),
            vpn_counts: family_limits::UniqueAfiCounts::default(),
            labeled_counts: family_limits::UniqueAfiCounts::default(),
            flowspec_counts: [0; 2],
            refresh_accounting: refresh_accounting::RefreshMaxPrefixAccounting::default(),
            frozen_clock: None,
            refresh_accounting_timer: None,
            flap_count: 0,
            established_at: None,
            last_error: String::new(),
            notification_ended_connection: false,
            last_error_unix_ms: 0,
            teardown_cause: None,
            pending_outbound_teardown_cause: None,
            #[cfg(test)]
            after_validation_read: None,
            #[cfg(test)]
            tcp_ao_apply_selection_override: None,
            tcp_ao_info,
            tcp_ao_key_metadata,
            tcp_ao_protected,
            tcp_ao_generation,
            tcp_ao_stream_was_accepted,
            tcp_ao_accept_only_session,
            tcp_ao_selected_owner,
            tcp_ao_pending_selection: None,
            tcp_ao_successor_baseline: None,
            tcp_ao_selection_observed: false,
            notification_teardown: false,
            received_hard_reset: false,
            sent_hard_reset: false,
            suppress_gr_retention: false,
            hard_reset_teardown: false,
            preserve_retained_on_bfd_withhold: false,
            connection,
            gr_retained_connection: crate::handle::RetainedConnectionState::default(),
            established,
            link_check_due: false,
            import_explain_enabled: explain_enabled,
            import_decision_cache: import_decision_cache::ImportDecisionCache::with_capacity(
                explain_cache_size,
            ),
            reject_retention_enabled,
            #[cfg(test)]
            rejected_route_prototype_builds: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            explain_overlap_builds: 0,
            rejected_routes: rejected_routes::RejectedRouteStore::with_capacity(
                reject_retention_capacity,
            ),
            import_policy_generation: 0,
            import_policy_counters: None,
            local_revalidation,
            validation_retention,
            retained_routes_published: None,
        }
    }

    /// Whether an import chain needs the per-UPDATE `AS_PATH` match
    /// string. See [`Self::install_import_policy`].
    ///
    /// The explain toggle is deliberately *not* a term here: the
    /// explain cache stores the typed `AS_PATH` and renders the string
    /// at query time, so enabling explain no longer forces the render
    /// for every inbound route on the session.
    fn import_chain_needs_as_path_string(import_policy: Option<&PolicyChain>) -> bool {
        import_policy.is_some_and(PolicyChain::requires_as_path_string)
    }

    /// Whether import decisions can change with the RPKI or ASPA snapshot.
    fn import_chain_needs_validation(import_policy: Option<&PolicyChain>) -> bool {
        import_policy.is_some_and(|chain| {
            chain.requires_rpki_validation() || chain.requires_aspa_validation()
        })
    }

    /// Install (or clear) the import chain, recomputing the cached
    /// `as_path_str` gate. The single mutation point for
    /// `import_policy` after construction — assigning the field
    /// directly would desynchronize the gate.
    pub(super) fn install_import_policy(&mut self, policy: Option<PolicyChain>) {
        self.import_needs_as_path_string = Self::import_chain_needs_as_path_string(policy.as_ref());
        self.apply_retention_rule(Self::retention_rule(
            self.config.retain_pre_policy,
            self.local_revalidation,
            policy.as_ref(),
        ));
        self.import_policy = policy;
        // Every actual install, including a clear or equal reinstall, advances
        // the local generation before publication and command acknowledgement.
        self.import_policy_generation = self.import_policy_generation.saturating_add(1);
        self.publish_import_policy_counters();
    }

    /// Pace this session's bulk route input by the daemon-wide bound.
    pub(crate) fn set_fleet_ingest(&mut self, fleet: rustbgpd_rib::ingest_budget::FleetIngest) {
        self.fleet_ingest = fleet;
    }

    pub(crate) fn set_import_policy_counters(
        &mut self,
        publication: watch::Sender<Option<Arc<crate::handle::InstalledImportPolicy>>>,
    ) {
        self.import_policy_counters = Some(publication);
        self.publish_import_policy_counters();
    }

    fn publish_import_policy_counters(&self) {
        if let Some(publication) = &self.import_policy_counters {
            publication.send_replace(Some(Arc::new(crate::handle::InstalledImportPolicy::new(
                self.session_identity,
                self.import_policy_generation,
                self.import_policy.as_ref(),
            ))));
        }
    }

    fn build_bmp_peer_info(&self) -> BmpPeerInfo {
        let is_as4 = self.negotiated.as_ref().is_some_and(|n| n.four_octet_as);
        let peer_bgp_id = self
            .negotiated
            .as_ref()
            .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id);
        BmpPeerInfo {
            peer_addr: self.peer_ip,
            neighbor: self.rib_peer().to_raw(),
            peer_asn: self
                .negotiated
                .as_ref()
                .map_or(self.config.peer.remote_asn, |n| n.peer_asn),
            peer_bgp_id,
            peer_type: BmpPeerType::Global,
            is_ipv6: self.peer_ip.is_ipv6(),
            is_post_policy: false,
            is_rib_out: false,
            is_as4,
            timestamp: SystemTime::now(),
        }
    }

    /// Build the BMP `PeerUp` event for this session (RFC 7854 §4.10).
    /// Used at `SessionEstablished` and by the forced peer-state reset
    /// after a dropped `RouteMonitoring` event.
    fn build_bmp_peer_up_event(&self) -> BmpEvent {
        let (local_addr, local_port, remote_port) =
            self.read_half
                .as_ref()
                .map_or((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, 0), |h| {
                    let local = h.local_addr().ok();
                    let remote = h.peer_addr().ok();
                    (
                        local.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip()),
                        local.map_or(0, |a| a.port()),
                        remote.map_or(0, |a| a.port()),
                    )
                });
        let epoch = if self.bmp_stream_diverged {
            Arc::new(rustbgpd_bmp::types::BmpPeerEpoch::after_loss())
        } else {
            Arc::default()
        };
        self.attach_bmp_pre_source(&epoch);
        BmpEvent::PeerUp {
            epoch,
            connection_id: self.bmp_connection,
            peer_info: self.build_bmp_peer_info(),
            local_open: self.local_open_pdu.clone().unwrap_or_default(),
            remote_open: self.remote_open_pdu.clone().unwrap_or_default(),
            local_addr,
            local_port,
            remote_port,
        }
    }

    /// Lossy BMP emission for the high-rate mirror events
    /// (`RouteMonitoring`, `StatsReport`): never blocks and never
    /// backpressures the session (ADR-0041/0097 posture). A full
    /// channel drops the event and bumps `bmp_source_drops_total` —
    /// a lost mirror on a published stream also requires a Down/Up
    /// reset. Before the first Up there is no stream to reset: collectors
    /// cannot detect those gaps. Retry before the next emission or on
    /// `bmp_repair_timer` if the session goes quiet.
    fn emit_bmp_event(&mut self, event: BmpEvent) {
        let Some(tx) = self.bmp_tx.clone() else {
            return;
        };
        if self.bmp_stream_diverged && !self.repair_bmp_stream(&tx) {
            // The channel is still saturated: this event cannot be
            // emitted ahead of the pending peer-state reset without
            // presenting the collector a diverged stream as healthy.
            self.metrics
                .record_bmp_source_drop(&self.peer_label, "channel_full");
            return;
        }
        // The wire send has already succeeded. Only the mirror waits for
        // admission, charged to the same bounded BMP source queue as usual.
        if matches!(&event, BmpEvent::RouteMonitoring { peer_info, .. } if peer_info.is_rib_out)
            && let Some(pending) = &mut self.pending_replay
            && (matches!(pending.scheduling, Some(replay::Scheduling::Rib(_)))
                || pending.terminal_written())
        {
            match tx.clone().try_reserve_owned() {
                Ok(permit) => {
                    pending.mirrors.push((permit, event));
                    if tx.capacity() <= tx.max_capacity() / 2 {
                        // Every neighbor shares this queue, and a burst that
                        // overflows it forces a reset of that neighbor's view.
                        // Leave them half. Stop scheduling and release every
                        // live UPDATE, including the last, in FIFO order.
                        self.finish_outbound_replay(replay::ReplayProgress::Scheduled(Err(
                            crate::PeerCommandError::ReplayUnavailable(
                                "BMP event queue is busy; retry".into(),
                            ),
                        )));
                    }
                    return;
                }
                Err(_) => self.cancel_outbound_replay(),
            }
            // A slot can open between the failed reservation and try_send.
            if matches!(&event, BmpEvent::RouteMonitoring { update_pdu, .. } if replay::ordinary_eor(update_pdu))
            {
                return;
            }
        }
        let is_route_monitoring = matches!(event, BmpEvent::RouteMonitoring { .. });
        if let Err(e) = tx.try_send(event) {
            let reason = match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => "channel_full",
                tokio::sync::mpsc::error::TrySendError::Closed(_) => "channel_closed",
            };
            self.metrics
                .record_bmp_source_drop(&self.peer_label, reason);
            debug!(peer = %self.peer_label, reason, "BMP event channel full or closed");
            if is_route_monitoring && matches!(e, tokio::sync::mpsc::error::TrySendError::Full(_)) {
                self.mark_bmp_stream_diverged();
            }
        }
    }

    /// A handed-off Down still owns the *old* epoch. Nothing from this
    /// session may pass it, including replay enrollment and periodic stats.
    fn bmp_peer_up_pending(&self) -> bool {
        self.bmp_stream_diverged
            && (self.bmp_epoch.is_none() || self.bmp_peer_down_handoff.is_some())
    }

    fn start_bmp_stream(&mut self) {
        let Some(tx) = self.bmp_tx.clone() else {
            return;
        };
        if !self.repair_bmp_stream(&tx) {
            if tx.is_closed() {
                self.metrics
                    .record_bmp_source_drop(&self.peer_label, "channel_closed");
            } else {
                self.mark_bmp_stream_diverged();
            }
        }
    }

    fn end_bmp_stream(&mut self, reason: PeerDownReason) {
        self.cancel_outbound_replay();
        self.clear_bmp_stream_repair();
        // A session that ended before its Up needs no Down. In particular
        // never overwrite a predecessor's hand-off with one of our own.
        if self.bmp_epoch.is_some()
            && self.bmp_peer_down_handoff.is_none()
            && let Some(tx) = self.bmp_tx.clone()
        {
            self.hand_off_peer_down(
                tx,
                BmpEvent::PeerDown {
                    peer_info: self.build_bmp_peer_info(),
                    reason,
                },
            );
        }
    }

    /// Queue a `PeerDown` without waiting: now when the channel has room,
    /// otherwise from a task that awaits room, so a slow or stalled BMP
    /// manager never delays the BGP close. RFC 7854 order holds: every
    /// event this session emitted earlier is already in the channel, it
    /// emits nothing more until its next `PeerUp`, which cannot overtake
    /// this task. The session task also waits for it before it ends
    /// ([`Self::run`]), so a successor started after joining this session
    /// cannot overtake it, and daemon shutdown delivers it before the BMP
    /// manager stops.
    fn hand_off_peer_down(&mut self, tx: mpsc::Sender<BmpEvent>, event: BmpEvent) {
        let epoch = self.bmp_epoch.take();
        let event = match tx.try_send(event) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.metrics
                    .record_bmp_source_drop(&self.peer_label, "channel_closed");
                debug!(peer = %self.peer_label, "BMP event channel closed");
                return;
            }
            Err(mpsc::error::TrySendError::Full(event)) => event,
        };
        debug!(
            peer = %self.peer_label,
            "BMP event channel full; Peer Down queued behind it without delaying the close"
        );
        self.bmp_epoch.clone_from(&epoch);
        let (metrics, peer) = (self.metrics.clone(), self.peer_label.clone());
        self.bmp_peer_down_handoff = Some(tokio::spawn(async move {
            let Ok(permit) = tx.reserve().await else {
                metrics.record_bmp_source_drop(&peer, "channel_closed");
                debug!(peer = %peer, "BMP event channel closed");
                return;
            };
            if let Some(epoch) = epoch {
                epoch.send_down(permit, event);
            } else {
                permit.send(event);
            }
        }));
    }

    /// Wait until a handed-off `PeerDown` is in the BMP channel. Cancel-safe:
    /// the handle stays with the session until the send completes, so a
    /// session dropped meanwhile abandons it (see the `Drop` impl).
    async fn settle_bmp_peer_down(&mut self) {
        if let Some(handoff) = self.bmp_peer_down_handoff.as_mut() {
            let _ = handoff.await;
            self.bmp_peer_down_handoff = None;
            self.bmp_epoch = None;
        }
    }

    /// A session dropped while its `PeerDown` still waits for BMP room (its
    /// task aborted, or the caller's shutdown budget ran out) abandons the
    /// send: delivered later, it could follow a successor's `PeerUp` and
    /// mark a live peer down. Counted as a full-channel drop.
    fn abandon_bmp_peer_down(&mut self) {
        // Abort cannot interrupt a poll already running on another worker.
        // The epoch decides whether that poll or the BMP manager sends the
        // Peer Down.
        let Some(handoff) = self.bmp_peer_down_handoff.take() else {
            return;
        };
        let epoch = self.bmp_epoch.take();
        if !handoff.is_finished() {
            handoff.abort();
            if let Some(epoch) = epoch
                && !epoch.abandon()
            {
                return;
            }
            self.metrics
                .record_bmp_source_drop(&self.peer_label, "channel_full");
            warn!(
                peer = %self.peer_label,
                "BMP Peer Down abandoned: the session ended while the BMP event channel stayed full"
            );
        }
    }

    /// A session dropped after a Peer Up the collectors saw, with no Peer
    /// Down after it (its task aborted or panicked before `SessionDown`
    /// queued one), queues one now behind every event it already emitted:
    /// the teardown reason it latched, else reason 2, local close without
    /// NOTIFICATION. It never waits for room: delivered
    /// later, it could follow a successor's Peer Up, so a full channel
    /// drops it, counted, as [`Self::abandon_bmp_peer_down`] does.
    fn close_bmp_epoch(&mut self) {
        self.pending_replay = None; // Release mirrors before a final Peer Down.
        let Some(tx) = self.bmp_tx.as_ref() else {
            return;
        };
        let Some(epoch) = self.bmp_epoch.take() else {
            return;
        };
        let event = BmpEvent::PeerDown {
            peer_info: self.build_bmp_peer_info(),
            reason: self
                .last_down_reason
                .take()
                .unwrap_or(PeerDownReason::LocalNoNotification(0)),
        };
        match tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.metrics
                    .record_bmp_source_drop(&self.peer_label, "channel_closed");
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                epoch.abandon();
                self.metrics
                    .record_bmp_source_drop(&self.peer_label, "channel_full");
                warn!(
                    peer = %self.peer_label,
                    "BMP Peer Down dropped: the session ended inside its epoch while the BMP event channel was full"
                );
            }
        }
    }

    /// Retry a deferred Peer Up or repair a dropped `RouteMonitoring`.
    fn mark_bmp_stream_diverged(&mut self) {
        self.cancel_outbound_replay();
        if !self.bmp_stream_diverged {
            self.bmp_stream_diverged = true;
            self.metrics.set_bmp_stream_diverged(&self.peer_label, true);
            if self.bmp_peer_up_pending() {
                warn!(peer = %self.peer_label, "BMP Peer Up pending; route mirrors will be skipped until it is queued");
            } else {
                warn!(peer = %self.peer_label, "BMP route mirror dropped; the incomplete live view will be reset");
            }
        }
        self.bmp_repair_timer = Some(Box::pin(tokio::time::sleep(BMP_STREAM_REPAIR_RETRY)));
    }

    /// Open an epoch without waiting. An existing epoch needs a synthetic
    /// Down first (RFC 7854); initial admission and retries after the Down
    /// was queued need only one slot. Reserve it before rebuilding the OPENs.
    fn repair_bmp_stream(&mut self, tx: &mpsc::Sender<BmpEvent>) -> bool {
        if let Some(handoff) = &self.bmp_peer_down_handoff {
            if !handoff.is_finished() {
                return false;
            }
            self.bmp_peer_down_handoff = None;
            self.bmp_epoch = None;
        }
        if self.bmp_epoch.is_some() {
            let down = BmpEvent::PeerDown {
                peer_info: self.build_bmp_peer_info(),
                reason: PeerDownReason::LocalNoNotification(0),
            };
            if tx.try_send(down).is_err() {
                return false;
            }
            self.bmp_epoch = None;
            info!(peer = %self.peer_label, "BMP Peer Down queued to reset the incomplete live view");
        }
        let Ok(permit) = tx.try_reserve() else {
            return false;
        };
        let up = self.build_bmp_peer_up_event();
        if let BmpEvent::PeerUp { ref epoch, .. } = up {
            self.bmp_epoch = Some(Arc::clone(epoch));
        }
        permit.send(up);
        if self.bmp_stream_diverged {
            self.clear_bmp_stream_repair();
            info!(peer = %self.peer_label, "BMP Peer Up queued after backpressure");
        }
        true
    }

    /// Run-loop timer entry for the deferred divergence repair: retry
    /// the forced peer-state reset, re-arming the timer while the BMP
    /// channel remains saturated.
    fn retry_bmp_stream_repair(&mut self) {
        if !self.bmp_stream_diverged {
            return;
        }
        let Some(tx) = self.bmp_tx.clone() else {
            return;
        };
        if tx.is_closed() {
            self.clear_bmp_stream_repair();
        } else if !self.repair_bmp_stream(&tx) {
            self.bmp_repair_timer = Some(Box::pin(tokio::time::sleep(BMP_STREAM_REPAIR_RETRY)));
        }
    }

    /// The writer accepted the frame. This does not imply a completed write.
    fn record_queued_notification(&self, msg: &Message, shutdown_reason: Option<String>) {
        let Message::Notification(notif) = msg else {
            unreachable!("constructed as notification");
        };
        self.emit_notification_event(SessionNotificationDirection::Sent, notif, shutdown_reason);
        self.config.neighbor_counters.record_notification_sent();
        self.metrics.record_notification_sent(
            &self.peer_label,
            &notif.code.as_u8().to_string(),
            &notif.subcode.to_string(),
        );
        self.metrics
            .record_message_sent(&self.peer_label, "notification");
    }

    pub(super) fn emit_notification_event(
        &self,
        direction: SessionNotificationDirection,
        notification: &NotificationMessage,
        shutdown_reason: Option<String>,
    ) {
        let Some(ref tx) = self.session_event_tx else {
            return;
        };

        let event = SessionNotificationEvent {
            session_id: self.session_identity.id,
            role: self.event_role(),
            peer_addr: self.peer_ip,
            peer_interface: self.config.peer_interface.clone(),
            vrf: self.config.vrf.clone(),
            direction,
            code: notification.code.as_u8(),
            subcode: notification.subcode,
            description: fsm::notification_description(notification),
            shutdown_reason,
            failure_cause: (direction == SessionNotificationDirection::Sent
                && notification.code == NotificationCode::Cease
                && (notification.subcode == cease_subcode::OUT_OF_RESOURCES
                    || (notification.subcode == cease_subcode::HARD_RESET
                        && notification.data.get(..2)
                            == Some(
                                &[
                                    NotificationCode::Cease.as_u8(),
                                    cease_subcode::OUT_OF_RESOURCES,
                                ][..],
                            ))))
            .then_some(self.pending_outbound_teardown_cause)
            .flatten(),
        };

        if let Err(e) = tx.try_send(event) {
            let reason = match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    self.metrics
                        .record_session_notification_source_channel_full();
                    "channel_full"
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    self.metrics
                        .record_session_notification_source_channel_closed();
                    "channel_closed"
                }
            };
            debug!(
                peer = %self.peer_label,
                reason,
                "session notification-event channel full or closed"
            );
        }
    }

    /// Handle the writer task's exit as observed by the run-loop
    /// `select!`. Clean exits (both senders dropped) are the tail end
    /// of a teardown already in progress; everything else is treated as
    /// a TCP disconnect. A send-hold expiry (RFC 9687 §4.3) additionally
    /// records the local no-NOTIFICATION cause before tearing down:
    ///
    /// - counter `bgp_send_hold_expirations_total{peer}`;
    /// - BMP Peer Down reason 2 (local close, no NOTIFICATION) with FSM
    ///   event code 29 (`SendHoldTimer_Expires`, RFC 9687 §4.2);
    /// - a session-lost reason carrying BGP error code 8 / subcode 0
    ///   ("Send Hold Timer Expired", RFC 9687 §5) — the §4.3 required
    ///   error log in event-history form. No NOTIFICATION is put on the
    ///   wire: the socket is not draining and §4.3 only permits one when
    ///   it cannot delay the teardown.
    ///
    /// The subsequent `TcpConnectionFails` drive performs exactly the
    /// §4.3 expiry actions: session down, TCP close, `ConnectRetryCounter`
    /// increment, transition to Idle.
    async fn handle_writer_exit(
        &mut self,
        join_result: Result<Result<(), writer::WriterExit>, tokio::task::JoinError>,
    ) {
        self.handle_writer_exit_inner(join_result, false).await;
    }

    /// Deliver a draining writer's exit after this task deliberately aborted it
    /// (for example during TCP-AO connection discard): do not log the
    /// cancellation as an unexpected writer failure, and always drive
    /// `TcpConnectionFails` even if the writer happened to finish cleanly just
    /// before the abort landed.
    async fn handle_writer_exit_after_abort(
        &mut self,
        join_result: Result<Result<(), writer::WriterExit>, tokio::task::JoinError>,
    ) {
        self.handle_writer_exit_inner(join_result, true).await;
    }

    fn record_deliberate_writer_abort(
        &mut self,
        pending_outbound_cause: Option<crate::handle::SessionFailureCause>,
    ) {
        if pending_outbound_cause.is_none() {
            self.record_transport_cause(
                "TCP-AO key mutation failed; connection discarded".to_owned(),
            );
        }
        self.session_telemetry_metric_lease
            .latch_down_reason(SessionDownReason::TransportError);
    }

    fn discard_ended_connection_writer_exit(
        &mut self,
        join_result: &Result<Result<(), writer::WriterExit>, tokio::task::JoinError>,
    ) {
        if matches!(join_result, Err(error) if error.is_panic()) {
            error!(
                peer = %self.peer_label,
                "an ended connection's writer task panicked"
            );
        } else {
            debug!(
                peer = %self.peer_label,
                "discarding an ended connection's writer exit"
            );
        }
        if !self.writer_superseded
            && !self.notification_ended_connection
            && let Ok(Err(writer::WriterExit::Io(error))) = join_result
        {
            let cause = crate::handle::SessionFailureCause::WriterIo(error.kind());
            self.set_last_error(cause.to_string());
        }
        // The expiry did happen; only its effect on the session is dropped.
        if matches!(
            join_result,
            Ok(Err(writer::WriterExit::SendHoldExpired { .. }))
        ) {
            self.metrics.record_send_hold_expiration(&self.peer_label);
        }
    }

    async fn handle_writer_exit_inner(
        &mut self,
        join_result: Result<Result<(), writer::WriterExit>, tokio::task::JoinError>,
        deliberate_abort: bool,
    ) {
        // In Connect or Active with no connection installed, an exiting
        // writer belongs to a connection that has already ended: a
        // replacement dial is in flight or has failed, or the reader already
        // recorded this connection's failure. It must not change the state,
        // the failure count or the retry timer. Its I/O error is kept as
        // `last_error` only if no dial has started since that connection (a
        // plain end of stream leaves the reader with no reason); after a dial
        // has started it says nothing about the current attempt.
        if self.read_half.is_none()
            && matches!(
                self.fsm.state(),
                SessionState::Connect | SessionState::Active
            )
        {
            self.discard_ended_connection_writer_exit(&join_result);
            return;
        }
        // A local Cease/8 cause owns the diagnostic until the writer exit
        // resulting from that teardown is observed. Taking the latch here
        // preserves the cause through this match while allowing a later,
        // independent connection failure to become visible.
        let pending_outbound_cause = self.pending_outbound_teardown_cause.take();
        match join_result {
            Ok(Ok(()) | Err(writer::WriterExit::CloseWriteExpired)) => {
                if matches!(join_result, Ok(Ok(()))) {
                    debug!(peer = %self.peer_label, "writer task exited cleanly");
                }
                if !deliberate_abort {
                    return;
                }
                self.record_deliberate_writer_abort(pending_outbound_cause);
            }
            Ok(Err(writer::WriterExit::SendHoldExpired { limit })) => {
                // The writer already logged the expiry at `warn`.
                self.metrics.record_send_hold_expiration(&self.peer_label);
                self.last_down_reason = Some(PeerDownReason::LocalNoNotification(
                    SEND_HOLD_TIMER_EXPIRES_FSM_EVENT,
                ));
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::LocalNoNotification);
                let expiry = format!(
                    "send hold timer expired after {}s (RFC 9687, 8/0)",
                    limit.as_secs()
                );
                if let Some(first) = pending_outbound_cause {
                    // Keep the Cease/8 root cause in last_error. The loss row
                    // also reports why the writer closed without delivery.
                    let cause = self.teardown_cause.get_or_insert_with(|| first.to_string());
                    cause.push_str("; ");
                    cause.push_str(&expiry);
                } else {
                    self.record_transport_cause(expiry);
                }
            }
            Ok(Err(writer::WriterExit::TornDown)) => {
                // Local hard teardown: the writer discarded the bulk backlog,
                // put the Cease/8 on the wire best-effort, and hard-closed.
                // Fall through so the FSM sees
                // `TcpConnectionFails` and the RIB gets its
                // PeerDown/deregistration from this run-loop path.
                debug!(peer = %self.peer_label, "writer task completed local hard teardown");
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::TransportError);
            }
            Ok(Err(writer::WriterExit::Io(e))) => {
                // A write failing after a local Cease/8 teardown was signaled
                // (its linger) is that teardown, not a peer loss.
                self.peer_tcp_loss = pending_outbound_cause.is_none();
                let cause = crate::handle::SessionFailureCause::WriterIo(e.kind());
                debug!(peer = %self.peer_label, cause = %cause, "writer task TCP error");
                if pending_outbound_cause.is_none() {
                    let cause = self.with_source_hint(cause.to_string());
                    self.record_transport_cause(cause);
                }
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::TransportError);
            }
            Err(e) if deliberate_abort && e.is_cancelled() => {
                debug!(
                    peer = %self.peer_label,
                    "aborted draining writer task during local connection discard"
                );
                self.record_deliberate_writer_abort(pending_outbound_cause);
            }
            Err(e) => {
                let cause = if e.is_cancelled() {
                    crate::handle::SessionFailureCause::WriterCancelled
                } else {
                    crate::handle::SessionFailureCause::WriterPanicked
                };
                warn!(peer = %self.peer_label, cause = %cause, "writer task ended unexpectedly");
                if pending_outbound_cause.is_none() {
                    self.record_transport_cause(cause.to_string());
                }
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::TransportError);
            }
        }
        self.handle_tcp_disconnect();
        self.drive_fsm(Event::TcpConnectionFails).await;
    }

    /// `cause`, with the source-address advice when the neighbor ended a
    /// connection this side opened and the session was never established.
    fn with_source_hint(&self, mut cause: String) -> String {
        if self.fsm.state() != SessionState::Established
            && self.flap_count == 0
            && let Some(connection) = self.connection
            && connection.remote == self.config.remote_addr
            && let Some(hint) = self.config.source_hint(connection.local.ip())
        {
            cause.push_str(&hint);
        }
        cause
    }

    async fn handle_tcp_read_result(&mut self, result: std::io::Result<usize>) {
        match result {
            Ok(0) => {
                self.peer_tcp_loss = true;
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::RemoteNoNotification);
                // A neighbor that refused this session with a NOTIFICATION, such
                // as Bad Peer AS, often just closes the next connections. The
                // NOTIFICATION still says why.
                let refusal_known = self.fsm.state() != SessionState::Established
                    && ["sent NOTIFICATION ", "received NOTIFICATION "]
                        .iter()
                        .any(|cause| self.last_error.starts_with(cause));
                if self.pending_outbound_teardown_cause.is_none()
                    && self.teardown_cause.is_none()
                    && !refusal_known
                {
                    let cause = self.with_source_hint(CLOSED_WITHOUT_NOTIFICATION.to_owned());
                    self.record_transport_cause(cause);
                }
                self.handle_tcp_disconnect();
                self.drive_fsm(Event::TcpConnectionFails).await;
            }
            Ok(_n) => self.process_read_buffer().await,
            Err(e) => {
                self.peer_tcp_loss = true;
                let cause = crate::handle::SessionFailureCause::ReaderIo(e.kind());
                debug!(peer = %self.peer_label, cause = %cause, "TCP read error");
                if self.pending_outbound_teardown_cause.is_none() {
                    let cause = self.with_source_hint(cause.to_string());
                    self.record_transport_cause(cause);
                }
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::TransportError);
                self.handle_tcp_disconnect();
                self.drive_fsm(Event::TcpConnectionFails).await;
            }
        }
    }

    pub(super) fn gtsm_read_gated(&self) -> bool {
        self.gtsm_open_ack_gate.is_some()
    }

    pub(super) fn clear_gtsm_open_ack_gate(&mut self) {
        self.inbound_gtsm_gate_pending = false;
        self.gtsm_open_ack_gate = None;
    }

    pub(super) fn arm_gtsm_open_ack_gate(&mut self, baseline_bytes_acked: u64, open_len: u64) {
        self.gtsm_open_ack_gate = Some(GtsmOpenAckGate::new(baseline_bytes_acked, open_len));
    }

    pub(super) fn prepare_inbound_gtsm_open_ack_baseline(&self) -> std::io::Result<u64> {
        let read_half = self.read_half.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "inbound GTSM session has no active socket",
            )
        })?;
        // Idempotent when `BgpListener` already installed GTSM on accept; also
        // enforces GTSM if the connection was accepted right before a reload
        // turned `ttl_security` on or was handed directly to `spawn_inbound`.
        if let Some(hops) = self.config.ttl_security_hops {
            let peer_addr = read_half.peer_addr()?;
            crate::socket_opts::set_gtsm(
                &socket2::SockRef::from(read_half.as_ref()),
                peer_addr,
                hops,
            )?;
        }
        let snapshot = crate::socket_opts::tcp_ack_snapshot(read_half.as_ref())?;
        Ok(snapshot.bytes_acked)
    }

    async fn poll_gtsm_open_ack_gate(&mut self) {
        let Some(gate) = self.gtsm_open_ack_gate.as_mut() else {
            return;
        };
        let Some(read_half) = self.read_half.as_ref() else {
            self.gtsm_open_ack_gate = None;
            return;
        };
        match crate::socket_opts::tcp_ack_snapshot(read_half.as_ref()) {
            Ok(snapshot)
                if snapshot
                    .bytes_acked
                    .saturating_sub(gate.baseline_bytes_acked)
                    >= gate.required_bytes =>
            {
                debug!(
                    peer = %self.peer_label,
                    bytes_acked = snapshot.bytes_acked,
                    baseline = gate.baseline_bytes_acked,
                    required = gate.required_bytes,
                    "outbound OPEN acknowledged under GTSM; opening inbound read arm"
                );
                self.gtsm_open_ack_gate = None;
            }
            Ok(snapshot) if !snapshot.awaiting_ack => {
                debug!(
                    peer = %self.peer_label,
                    bytes_acked = snapshot.bytes_acked,
                    baseline = gate.baseline_bytes_acked,
                    required = gate.required_bytes,
                    "inbound GTSM peer closed before acknowledging outbound OPEN; tearing down without reading pipelined input"
                );
                self.peer_tcp_loss = true;
                if self.pending_outbound_teardown_cause.is_none() {
                    self.record_transport_cause(
                        "inbound GTSM connection closed before OPEN was acknowledged".to_string(),
                    );
                }
                // Deliberately avoid `RemoteNoNotification`: we never read the
                // gated receive buffer, so the close may be a TCP RST or an
                // unread peer NOTIFICATION.
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::TransportError);
                self.handle_tcp_disconnect();
                self.drive_fsm(Event::TcpConnectionFails).await;
            }
            Ok(_) => {
                gate.advance_poll();
            }
            Err(error) => {
                warn!(
                    peer = %self.peer_label,
                    %error,
                    "failed to inspect TCP_INFO for inbound GTSM gate; closing connection"
                );
                self.peer_tcp_loss = true;
                self.session_telemetry_metric_lease
                    .latch_down_reason(SessionDownReason::TransportError);
                self.handle_tcp_disconnect();
                self.drive_fsm(Event::TcpConnectionFails).await;
            }
        }
    }

    pub(super) fn record_next_hop_ownership_blocked(
        &self,
        reason: rustbgpd_telemetry::reason_labels::NextHopOwnershipBlockReason,
        count: u64,
    ) {
        self.metrics
            .record_next_hop_ownership_blocked(&self.peer_label, reason, count);
    }

    pub(super) fn record_otc_routes_blocked(
        &mut self,
        reason: rustbgpd_telemetry::reason_labels::OtcBlockReason,
        count: u64,
    ) {
        self.config
            .neighbor_counters
            .record_otc_routes_blocked(count);
        self.metrics
            .record_otc_routes_blocked(&self.peer_label, reason, count);
    }

    /// Main event loop. Runs until Shutdown command or fatal error. The
    /// owning task drops the session next, which hands any outbound
    /// inventory to the paced release (see the `Drop` impl). A `PeerDown`
    /// handed off on a full BMP channel reaches the channel before this
    /// returns, under the caller's join budget.
    pub(crate) async fn run(&mut self) -> Result<(), TransportError> {
        let result = self.run_loop().await;
        self.settle_bmp_peer_down().await;
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the run loop keeps every select! arm and its state wiring in one place"
    )]
    async fn run_loop(&mut self) -> Result<(), TransportError> {
        let mut retention_ran = false;
        loop {
            self.run_due_link_check().await;
            self.settle_import_replay().await;
            // Owned output/replay work finished before returning here. The
            // oldest command now runs or refuses without hiding its successors.
            if let Some(command) = self.deferred_commands.pop_front() {
                if self.handle_command(command).await == ControlFlow::Break(()) {
                    self.join_closed_writer().await;
                    self.flush_rib_backlog().await;
                    return Ok(());
                }
                // This command may itself have retained the next command
                // during an owned wait. Run that command before its successors.
                continue;
            }
            // Gate the TCP read arm closed while the FSM is still in `Idle`.
            // An inbound session is constructed with `read_half` already set
            // (the peer connected to us), so without this guard the `read_tcp`
            // arm is live on the very first `select!` iteration and can win the
            // race against the queued `ManualStart` command. If a peer that
            // does simultaneous-open (e.g. BIRD) has already pushed its OPEN
            // into the socket, that OPEN would be consumed in `Idle` (ignored),
            // the bootstrap `ManualStart` would then drive us to `OpenSent`, and
            // the peer's following KEEPALIVE would hit the generic
            // "unexpected event" arm → `FsmError`, leaving the session stuck.
            // `ManualStart` drives the whole inbound bootstrap synchronously in
            // one `drive_fsm` call: Idle → Connect, and because
            // `InitiateTcpConnection` sees `read_half` already set it emits a
            // `TcpConnectionConfirmed` follow-up (instead of dialing out),
            // taking the FSM to `OpenSent` + `SendOpen`. So once the FSM has
            // left `Idle` our OPEN has been sent and the buffered peer OPEN is
            // processed in `OpenSent` — the handshake completes. Outbound
            // sessions have `read_half = None` until connect completes (and that
            // same arm immediately drives `TcpConnectionConfirmed`, so the FSM
            // is past `Idle` before the next read), so this never gates a live
            // outbound read.
            //
            // A candidate waiting for its collision verdict leaves the peer's
            // KEEPALIVE unread: processing it would reach Established.
            //
            // Held RIB-bound messages park input too (ADR-0078): the socket
            // stays unread so the kernel receive window paces the peer. So
            // does a spent ingest budget, until the RIB finishes enough of
            // the routes this session already sent.
            self.reopen_ingest_gate().await;
            let rib_parked = !self.rib_backlog.is_empty();
            let ingest_gated = self.ingest_gate_closed;
            let input_parked = rib_parked || ingest_gated;
            let bmp_context_armed = self.arm_bmp_context();
            let read_active = self.read_half.is_some()
                && self.fsm.state() != SessionState::Idle
                && !self.collision_verdict_pending()
                && !self.gtsm_read_gated()
                && !input_parked;

            let replay_waiting = self
                .pending_replay
                .as_ref()
                .is_some_and(|pending| pending.target.is_some());
            let receive_outbound = self.fsm.state() == SessionState::Established
                && !replay_waiting
                && self.pending_outbound.is_none();
            let (replaying, sweeping) = self.begin_retention_turn();
            let revalidating = replaying && !input_parked;
            // Whatever is ready runs between two units of retention work; with
            // nothing ready, the worker thread serves other tasks.
            let after_retention = std::mem::take(&mut retention_ran);
            // Destructure to split borrows for tokio::select!
            let Self {
                read_half,
                read_buf,
                timers,
                commands,
                reconnect_timer,
                collision_verdict_timer,
                gtsm_open_ack_gate,
                connect_task,
                outbound_rx,
                writer_join,
                bmp_repair_timer,
                refresh_accounting_timer,
                import_allowance,
                slow_peer_timer,
                pending_replay,
                writer_completed,
                pending_outbound,
                writer_bulk_tx,
                outbound_admission_timer,
                admission_progress,
                rib_reserve,
                rib_backlog,
                pending_bmp_context,
                rollback_read,
                fleet_acquire,
                ingest_budget,
                owed_import_refresh,
                ..
            } = self;

            tokio::select! {
                // One bounded chunk of queued local re-evaluation (RFC 9324),
                // or one page of the sweep after a route refresh.
                () = async {
                    if after_retention {
                        tokio::task::yield_now().await;
                    }
                }, if revalidating || sweeping => {
                    retention_ran = true;
                    self.advance_retention(revalidating).await;
                }

                // TCP read — only when connected and past the Idle bootstrap
                result = read_tcp(read_half, &mut read_buf.buf), if read_active => {
                    self.handle_tcp_read_result(result).await;
                }

                // Parked mutations refuse explicitly; reads and closes keep
                // running while RIB-bound messages retain their FIFO order.
                cmd = commands.recv() => {
                    let Some(cmd) = cmd else {
                        // All senders dropped — shut down. A close already
                        // under way (for example after a stop) still gets
                        // to write its NOTIFICATION: dropping the session
                        // aborts its writer.
                        if self.writer_priority_tx.is_none() {
                            self.join_closed_writer().await;
                        }
                        self.flush_rib_backlog().await;
                        return Ok(());
                    };
                    // A read can advance an existing ready cursor, not start
                    // another envelope: winning its election runs an entire
                    // shared encode before the ordinary dispatcher resumes.
                    if self.handle_ready_command(cmd).await == ControlFlow::Break(()) {
                        self.join_closed_writer().await;
                        self.flush_rib_backlog().await;
                        return Ok(());
                    }
                }

                every_family = owed_import_refresh.asked() => {
                    self.settle_owed_import_refresh(every_family);
                }

                // Deliver held RIB-bound messages as the channel frees, then
                // resume the peer input parked behind them.
                reserved = inbound::poll_rib_reserve(rib_reserve, rib_backlog.front_mut()), if rib_reserve.is_some() => {
                    self.advance_rib_backlog(reserved).await;
                }

                reserved = bmp_live::poll_bmp_context(pending_bmp_context), if bmp_context_armed => {
                    self.send_bmp_context(reserved);
                }

                request = crate::import_rollback::OrderedRead::requested(rollback_read),
                    if rollback_read.is_some() => {
                    self.enqueue_rollback_read(request);
                }

                // The fleet-wide ingest bound has room for the held head.
                acquired = inbound::poll_fleet_acquire(fleet_acquire), if fleet_acquire.is_some() => {
                    self.admit_fleet_head(acquired);
                    self.advance_rib_backlog(Err(())).await;
                }

                // The RIB returned ingest budget: the next turn reopens the
                // gate and resumes the input behind it.
                () = inbound::ingest_budget_resumed(ingest_budget.as_deref()), if ingest_gated => {}

                () = async {
                    match pending_outbound.as_ref() {
                        Some(pending) => pending.ready(writer_bulk_tx.as_ref()).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.advance_pending_outbound();
                    self.after_outbound_step().await;
                },

                () = poll_timer(outbound_admission_timer) => self.expire_outbound_admission(),

                progressed = async {
                    match admission_progress.as_mut() {
                        Some(progress) => progress.changed().await.is_ok(),
                        None => std::future::pending().await,
                    }
                }, if outbound_admission_timer.is_some() => self.note_write_progress(progressed),

                // Timer fires
                () = poll_timer(&mut timers.connect_retry) => {
                    timers.connect_retry = None;
                    self.drive_fsm(Event::ConnectRetryTimerExpires).await;
                }
                () = poll_timer(&mut timers.hold) => {
                    timers.hold = None;
                    self.handle_hold_timer_expiry().await;
                }
                // No keepalive arm: the KEEPALIVE cadence is owned by the
                // writer task (ADR-0078), so it keeps running even while
                // this loop is parked on a blocking RIB delivery. The
                // FSM's `StartTimer(Keepalive)` is routed to the writer in
                // `execute_actions`; `timers.keepalive` is never armed.

                // Deferred reconnect after unexpected Idle
                // A reconnect waits while RIB-bound messages are held: the
                // previous teardown must reach the RIB first, and a
                // reconnect cycle while parked would only queue more.
                () = poll_timer(reconnect_timer), if !rib_parked => {
                    self.reconnect_timer = None;
                    debug!(peer = %self.peer_label, "reconnect timer fired");
                    self.drive_fsm(Event::ManualStart).await;
                }

                () = poll_timer(collision_verdict_timer) => {
                    self.expire_collision_verdict_wait().await;
                }

                // Poll Linux TCP_INFO.tcpi_bytes_acked while an inbound GTSM
                // connection waits for its outbound OPEN to be acknowledged
                // through IP_MINTTL / IPV6_MINHOPCOUNT. Total wait is bounded
                // by the existing OpenSent Hold timer above.
                () = poll_gtsm_open_ack_gate_timer(gtsm_open_ack_gate) => {
                    self.poll_gtsm_open_ack_gate().await;
                }

                // Deferred BMP peer-state reset after a dropped
                // RouteMonitoring event (`bmp_stream_diverged`): retry
                // on a short timer so a session that goes quiet right
                // after the drop cannot leave collectors silently
                // diverged until its next update.
                () = poll_timer(bmp_repair_timer) => {
                    self.bmp_repair_timer = None;
                    self.retry_bmp_stream_repair();
                }

                // Basic refresh has no end marker. Enforce even when the
                // peer sends nothing after a joint policy/limit change.
                () = async {
                    if let Some(allowance) = import_allowance {
                        allowance.wait(input_parked).await;
                    }
                }, if import_allowance.as_ref().is_some_and(|a| !a.expired) => {
                    self.expire_import_allowance().await;
                }

                // RFC 7313 refresh-accounting timeout. The RIB owns its own
                // matching stale-route timer; this session-local arm keeps the
                // transport's max-prefix mirror exact even when the peer goes
                // quiet after omitting routes from a refresh replay. Like the
                // check before each buffered PDU, it waits while input is
                // parked, so a BoRR still held cannot be timed out by the
                // window it replaces.
                () = poll_timer(refresh_accounting_timer), if !rib_parked => {
                    self.refresh_accounting_timer = None;
                    let _ = self.expire_refresh_accounting_windows();
                }

                // Slow-peer detector re-check (LAN-470): armed only
                // while a backlog episode is in progress, so the flag
                // fires after the configured duration and clears after
                // a drain even when no new outbound envelopes arrive
                // to drive the enqueue-side evaluation.
                () = poll_timer(slow_peer_timer) => {
                    self.slow_peer_timer = None;
                    self.evaluate_slow_peer();
                }

                // In-flight outbound TCP connect completion
                result = io::poll_connect(connect_task), if connect_task.is_some() => {
                    self.connect_task = None;
                    match result {
                        Ok(Ok((stream, tcp_ao_info))) => {
                            self.handle_connect_success(stream, tcp_ao_info).await;
                        }
                        Ok(Err(e)) => self.handle_connect_error(&e).await,
                        Err(e) => {
                            self.record_connect_task_failure(&e);
                            self.drive_fsm(Event::TcpConnectionFails).await;
                        }
                    }
                }

                // Writer task exit — clean shutdown when both senders
                // dropped (close_tcp / handle_tcp_disconnect did their
                // job), or `Err(WriterExit)` when TCP write/flush failed
                // or the RFC 9687 send hold timer expired. Either way,
                // treat as TCP-disconnect from the session's
                // perspective. The arm clears `writer_join = None` to
                // prevent the second-poll panic.
                join_result = io::await_writer_join(writer_join), if writer_join.is_some() => {
                    self.writer_join = None;
                    #[cfg(test)]
                    let was_io = matches!(&join_result, Ok(Err(writer::WriterExit::Io(_))));
                    self.handle_writer_exit(join_result).await;
                    #[cfg(test)]
                    if let Some(observed) = &self.writer_exit_observed {
                        let _ = observed.send(was_io);
                    }
                }

                completed = replay::poll_completion(pending_replay, writer_completed), if pending_replay.is_some() => {
                    self.finish_outbound_replay(completed);
                }

                // Outbound route updates from RIB manager
                Some(update) = outbound_rx.recv(),
                    if receive_outbound => {
                    self.handle_outbound_route_update(update).await;
                    self.after_outbound_step().await;
                }
            }
        }
    }
}

impl PeerSession {
    /// One control-service opportunity at a completed bounded outbound step:
    /// check before the yield, yield once, and check again only when the
    /// first attempt found nothing. It stays local to this step, so no
    /// carried state can buy a second turn. The yield is here, after bounded
    /// work, not inside the select future: ready commands must not cancel it
    /// and starve a pending envelope under continuous polling. One bounded
    /// command answer may run inside owned output: that is scheduler service,
    /// not a guarantee for the caller's command deadline.
    async fn after_outbound_step(&mut self) {
        // Tests pause after the bounded step and before the FIFO is
        // consulted, so a ready command cannot be grabbed by the select.
        #[cfg(test)]
        if let Some(gate) = self.checkpoint_gate.take() {
            let _ = gate.arrived.send(());
            let _ = gate.resume.await;
        }
        let head = self.try_serve_control_head();
        tokio::task::yield_now().await;
        if head == shared_group::ControlHead::Empty {
            // The precheck found nothing; the same opportunity gets one more
            // bounded look after the yield, before another outbound step.
            #[cfg(test)]
            if let Some(gate) = self.postcheck_gate.take() {
                let _ = gate.arrived.send(());
                let _ = gate.resume.await;
            }
            let _ = self.try_serve_control_head();
        }
        // Tests pause here to prove the step's control answer landed before
        // the loop chooses another outbound step.
        #[cfg(test)]
        if let Some(gate) = self.next_step_gate.take() {
            let _ = gate.arrived.send(());
            let _ = gate.resume.await;
        }
    }

    /// One live command that won the select. The control head answers it, or
    /// the remaining dispatcher handles it. After a control answer, advance
    /// one ready step of the current cursor, if any.
    async fn handle_ready_command(&mut self, cmd: PeerCommand) -> ControlFlow<()> {
        match self.serve_control_head(cmd) {
            None => {
                if self.advance_ready_pending_outbound().await {
                    self.after_outbound_step().await;
                }
                ControlFlow::Continue(())
            }
            Some(cmd) => self.handle_remaining_command(cmd).await,
        }
    }

    /// Probe the cursor without awaiting capacity. New envelopes stay with
    /// the ordinary select so they still contend with subsequent commands.
    async fn advance_ready_pending_outbound(&mut self) -> bool {
        let pending_ready = {
            let Self {
                pending_outbound,
                writer_bulk_tx,
                ..
            } = self;
            match pending_outbound.as_ref() {
                Some(pending) => tokio::select! {
                    biased;
                    () = pending.ready(writer_bulk_tx.as_ref()) => true,
                    () = std::future::ready(()) => false,
                },
                None => false,
            }
        };
        if pending_ready {
            self.advance_pending_outbound();
        }
        pending_ready
    }
    async fn handle_connect_success(
        &mut self,
        stream: TcpStream,
        tcp_ao_info: Option<crate::TcpAoInfoSnapshot>,
    ) {
        // The actor owns a different TCP connection from here, even if it
        // never completes OPEN negotiation.
        self.established.rollback().replace(None);
        self.rollback_read = None;
        self.reset_connect_failure_episode();
        self.notification_ended_connection = false;
        info!(peer = %self.peer_label, "TCP connected");
        // Split the stream and spawn the writer task. Read half stays here for
        // the read_tcp arm; the write half lives inside the writer task,
        // reachable via the cached bulk_tx/priority_tx senders.
        let (rh, wh) = stream.into_split();
        let handle = writer::spawn(
            wh,
            OUTBOUND_BUFFER,
            self.metrics.clone(),
            self.peer_label.clone(),
            send_hold_duration(&self.config),
        );
        self.connection = ConnectionStamp::of(&rh, &self.config.link_state);
        self.read_half = Some(rh);
        self.connection_accepted = false;
        self.tcp_ao_info = tcp_ao_info;
        self.tcp_ao_key_metadata = tcp_ao_key_metadata(&self.config, None, None);
        self.tcp_ao_stream_was_accepted = false;
        self.tcp_ao_accept_only_session = false;
        self.tcp_ao_selected_owner = None;
        self.tcp_ao_successor_baseline = None;
        self.tcp_ao_selection_observed = false;
        self.cancel_outbound_replay();
        self.writer_bulk_admitted = 0;
        self.replay_eor_suppressed = false;
        self.writer_completed = Some(handle.completed);
        self.writer_bytes = Some(handle.bytes);
        self.writer_bulk_tx = Some(handle.bulk_tx);
        self.writer_priority_tx = Some(handle.priority_tx);
        self.writer_refresh_pending = Some(handle.refresh_pending);
        self.writer_keepalive_tx = Some(handle.keepalive_tx);
        self.writer_teardown_tx = Some(handle.teardown_tx);
        self.writer_close_started = Some(handle.close_started);
        self.writer_quiet = Some(handle.quiet);
        self.writer_join = Some(handle.join);
        self.writer_superseded = false;
        self.drive_fsm(Event::TcpConnectionConfirmed).await;
    }
}

#[cfg(test)]
impl PeerSession {
    /// Test-only: override the socket-local address captured into the export
    /// profile, so ordinary IPv4 fixtures can use a routable address.
    pub(super) fn test_set_export_local_addr(&mut self, addr: Option<IpAddr>) {
        self.export_local_addr_override = addr;
    }

    /// Test-only: install an already-connected `TcpStream` by splitting
    /// it into halves and spawning the writer task. Replaces direct
    /// `session.stream = Some(client)` assignments from the
    /// pre-writer-split test scaffolding.
    pub(super) fn test_install_stream(&mut self, stream: TcpStream) {
        let (rh, wh) = stream.into_split();
        let handle = writer::spawn(
            wh,
            OUTBOUND_BUFFER,
            self.metrics.clone(),
            self.peer_label.clone(),
            send_hold_duration(&self.config),
        );
        handle
            .quiet
            .store(self.config.quiet_connection, Ordering::Relaxed);
        self.connection = ConnectionStamp::of(&rh, &self.config.link_state);
        self.read_half = Some(rh);
        self.cancel_outbound_replay();
        self.writer_bulk_admitted = 0;
        self.replay_eor_suppressed = false;
        self.writer_completed = Some(handle.completed);
        self.writer_bytes = Some(handle.bytes);
        self.writer_bulk_tx = Some(handle.bulk_tx);
        self.writer_priority_tx = Some(handle.priority_tx);
        self.writer_refresh_pending = Some(handle.refresh_pending);
        self.writer_keepalive_tx = Some(handle.keepalive_tx);
        self.writer_teardown_tx = Some(handle.teardown_tx);
        self.writer_close_started = Some(handle.close_started);
        self.writer_quiet = Some(handle.quiet);
        self.writer_join = Some(handle.join);
        self.writer_superseded = false;
        self.notification_ended_connection = false;
    }
}

#[cfg(test)]
mod tests;
pub(super) type ConnectResult = std::io::Result<(TcpStream, Option<crate::TcpAoInfoSnapshot>)>;
pub(super) type ConnectTask = JoinHandle<ConnectResult>;
