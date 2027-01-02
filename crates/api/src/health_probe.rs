//! Shared control-plane health/readiness probes.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::peer_types::{PeerManagerCommand, PeerManagerReadinessQuery};
use rustbgpd_rib::{RibReadinessError, RibReadinessQuery, RibUpdate};

/// Total deadline for the core actor readiness probe.
pub const CORE_READINESS_DEADLINE: Duration = Duration::from_millis(200);

/// Process-wide daemon availability gate.
///
/// Two one-way transitions, both set from `main.rs` and observed by the
/// readiness surfaces, and one input that clears again:
///
/// - **not-ready**: a fatal availability fault (a runtime-config settlement
///   recovery fence, or coordinated shutdown started). `/readyz` reports 503
///   with the first recorded reason until the process restarts.
/// - **shutting-down**: coordinated shutdown has begun; admission paths
///   (inbound BGP connections, persisted config mutations) reject new
///   work instead of racing the teardown.
/// - **gRPC server down**: the gRPC server ended on its own and is being
///   restarted in place. `/readyz` reports 503 until the restarted server's
///   listeners are up, unless a core actor fails the probe first. It is not
///   a [`DaemonNotReady`] reason: `GetHealth`
///   cannot be asked while the server that answers it is down.
#[derive(Clone, Debug, Default)]
pub struct DaemonGate {
    inner: Arc<DaemonGateInner>,
}

#[derive(Debug, Default)]
struct DaemonGateInner {
    not_ready: OnceLock<DaemonNotReady>,
    shutting_down: AtomicBool,
    initial_roster_pending: AtomicBool,
    grpc_server_down: AtomicBool,
    fib_tables_error: Mutex<Option<String>>,
    prepared_restart: Mutex<PreparedRestart>,
    restart_marker_check: OnceLock<RestartMarkerCheckTx>,
}

/// Asks the daemon whether a stop could write its restart marker now.
pub type RestartMarkerCheckTx = mpsc::Sender<oneshot::Sender<Result<(), String>>>;

#[derive(Debug, Default)]
struct PreparedRestart {
    until: Option<Instant>,
    /// Raised by every request, cancel and stop, so that a request still
    /// waiting for its checks can't undo a later one.
    latest_request: u64,
}

impl DaemonGate {
    /// Create a gate in the ready, not-shutting-down state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm the startup roster boundary before gRPC listeners begin serving.
    pub fn arm_initial_roster(&self) {
        self.inner
            .initial_roster_pending
            .store(true, Ordering::Release);
    }

    /// Publish completion only after the configured-peer batch is acknowledged.
    pub fn complete_initial_roster(&self) {
        self.inner
            .initial_roster_pending
            .store(false, Ordering::Release);
    }

    /// Whether an unknown-peer read could still name a configured neighbor.
    #[must_use]
    pub fn initial_roster_pending(&self) -> bool {
        self.inner.initial_roster_pending.load(Ordering::Acquire)
    }

    /// Record why no configured kernel table can be written, or `None` while
    /// no table is configured. It does not affect readiness: BGP works without
    /// them.
    pub fn set_fib_tables_error(&self, error: Option<String>) {
        *self
            .inner
            .fib_tables_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = error;
    }

    /// Why no configured kernel table can be written.
    #[must_use]
    pub fn fib_tables_error(&self) -> Option<String> {
        self.inner
            .fib_tables_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Record a fatal availability fault. First reason wins; later calls
    /// are no-ops so the root cause stays visible.
    pub fn mark_not_ready(&self, reason: DaemonNotReady) {
        let _ = self.inner.not_ready.set(reason);
    }

    /// Enter coordinated shutdown: readiness goes red and admission
    /// paths stop accepting new work.
    ///
    /// Sequentially consistent on both sides: a runtime-config owner
    /// publishes itself and then loads this flag, while shutdown stores it
    /// and then loads the owner. A relaxed pair would let both loads miss.
    pub fn begin_shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        self.mark_not_ready(DaemonNotReady::ShuttingDown);
    }

    /// The not-ready reason, if any fault has been recorded.
    #[must_use]
    pub fn not_ready_reason(&self) -> Option<DaemonNotReady> {
        self.inner.not_ready.get().copied()
    }

    /// Whether coordinated shutdown has begun.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutting_down.load(Ordering::SeqCst)
    }

    /// Install the check that `PrepareRestart` needs. The first one stays.
    pub fn set_restart_marker_check(&self, check: RestartMarkerCheckTx) {
        let _ = self.inner.restart_marker_check.set(check);
    }

    pub(crate) fn restart_marker_check(&self) -> Option<&RestartMarkerCheckTx> {
        self.inner.restart_marker_check.get()
    }

    /// End the current preparation, and tell the numbered request that did.
    fn end_prepared_restart(&self) -> (bool, u64) {
        let mut prepared = self
            .inner
            .prepared_restart
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        prepared.latest_request += 1;
        let in_force = prepared
            .until
            .take()
            .is_some_and(|until| Instant::now() < until);
        (in_force, prepared.latest_request)
    }

    /// Begin a request to prepare a restart. It ends an earlier preparation:
    /// an operator whose second request is refused or fails expects an
    /// ordinary stop. The number is for [`Self::prepare_restart`].
    #[must_use]
    pub fn begin_prepare_restart(&self) -> u64 {
        self.end_prepared_restart().1
    }

    /// Whether no later request, cancel or stop has begun since this request.
    #[must_use]
    pub fn is_latest_prepare_request(&self, request: u64) -> bool {
        self.inner
            .prepared_restart
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .latest_request
            == request
    }

    /// Prepare the next SIGTERM or SIGINT within `window` as a planned
    /// restart. `false`, and nothing prepared, once a later request, a cancel
    /// or the shutdown has begun: a caller told `true` is one the stop has
    /// honored.
    #[must_use]
    pub fn prepare_restart(&self, request: u64, window: Duration) -> bool {
        let mut prepared = self
            .inner
            .prepared_restart
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.is_shutting_down() || prepared.latest_request != request {
            return false;
        }
        prepared.until = Some(Instant::now() + window);
        true
    }

    /// Whether the last preparation ran out: it was neither used nor ended.
    #[must_use]
    pub fn prepared_restart_expired(&self) -> bool {
        self.inner
            .prepared_restart
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .until
            .is_some_and(|until| until <= Instant::now())
    }

    /// End a preparation, by a cancel or by the stop it was made for;
    /// whether it was still in force.
    #[must_use]
    pub fn take_prepared_restart(&self) -> bool {
        self.end_prepared_restart().0
    }

    /// Record that the gRPC server ended on its own (`true`) or that its
    /// restarted listeners are up again (`false`).
    pub fn set_grpc_server_down(&self, down: bool) {
        self.inner.grpc_server_down.store(down, Ordering::Release);
    }

    /// Whether the gRPC server is down between an unexpected exit and its
    /// restart.
    #[must_use]
    pub fn grpc_server_down(&self) -> bool {
        self.inner.grpc_server_down.load(Ordering::Acquire)
    }
}

/// Why the [`DaemonGate`] holds readiness red.
///
/// This is the one mapping from a gate input to what the readiness surfaces
/// report: `/readyz` writes [`Self::message`] in its 503 body, and
/// `ControlService.GetHealth` returns `UNAVAILABLE` with [`Self::message`] as
/// the status message and [`Self::reason`] as its `google.rpc.ErrorInfo`
/// reason. A new gate input is a new variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonNotReady {
    /// Coordinated shutdown has begun.
    ShuttingDown,
    /// A runtime-config settlement missed its budget and armed the recovery
    /// fence; the daemon is stopping for supervised recovery.
    RecoveryFence,
}

impl DaemonNotReady {
    /// Every gate reason.
    pub const ALL: [Self; 2] = [Self::ShuttingDown, Self::RecoveryFence];

    /// The stable, machine-readable reason (`google.rpc.ErrorInfo.reason`
    /// on `GetHealth`). Contract; [`Self::message`] is not.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ShuttingDown => "DAEMON_SHUTTING_DOWN",
            Self::RecoveryFence => "RUNTIME_CONFIG_RECOVERY_FENCE",
        }
    }

    /// The status that `GetHealth` returns for this gate fault.
    #[must_use]
    pub fn status(self) -> tonic::Status {
        crate::injection_service::status_with_reason(
            tonic::Code::Unavailable,
            self.reason(),
            self.message().to_string(),
        )
    }

    /// The gate fault that a `GetHealth` status reports. `None` for every other
    /// status, such as a missed probe deadline, which a caller may retry.
    #[must_use]
    pub fn from_status(status: &tonic::Status) -> Option<Self> {
        if status.code() != tonic::Code::Unavailable {
            return None;
        }
        let reason = error_info_reason(status)?;
        Self::ALL
            .into_iter()
            .find(|gate| gate.reason() == reason.as_str())
    }

    /// The operator-facing explanation.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::ShuttingDown => "daemon is shutting down",
            Self::RecoveryFence => "runtime config settlement requires supervised recovery",
        }
    }
}

/// The `rustbgpd` `google.rpc.ErrorInfo` reason carried by `status`, if any.
///
/// Only details in the `rustbgpd` domain count; other domains and malformed
/// details are ignored.
#[must_use]
pub fn error_info_reason(status: &tonic::Status) -> Option<String> {
    use crate::injection_service::{ERROR_DOMAIN, ErrorInfo, RpcStatus};
    use prost::Message as _;
    RpcStatus::decode(status.details())
        .ok()?
        .details
        .iter()
        .filter(|any| any.type_url == "type.googleapis.com/google.rpc.ErrorInfo")
        .filter_map(|any| ErrorInfo::decode(any.value.as_slice()).ok())
        .find(|info| info.domain == ERROR_DOMAIN)
        .map(|info| info.reason)
}

impl fmt::Display for DaemonNotReady {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// Snapshot returned by a successful core actor probe.
#[derive(Debug)]
pub struct CoreHealthSnapshot {
    /// Configured peers whose session is Established.
    pub active_peers: usize,
    /// Current global Loc-RIB best-path count.
    pub total_routes: usize,
    /// Each plain VRF's best-path count, absent when its lane did not answer.
    pub vrf_routes: Vec<crate::proto::VrfRouteCount>,
}

/// A bounded readiness probe for the two core control-plane actors.
#[derive(Clone)]
pub struct CoreReadinessProbe {
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    peer_mgr_readiness_tx: Option<mpsc::Sender<PeerManagerReadinessQuery>>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    rib_readiness_tx: Option<mpsc::Sender<RibReadinessQuery>>,
    vrf_ribs: crate::rib_service::VrfRibs,
    gate: Option<DaemonGate>,
}

impl CoreReadinessProbe {
    /// Create a new core readiness probe.
    #[must_use]
    pub fn new(
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        rib_query_tx: mpsc::Sender<RibUpdate>,
    ) -> Self {
        Self {
            peer_mgr_tx,
            peer_mgr_readiness_tx: None,
            rib_query_tx,
            rib_readiness_tx: None,
            vrf_ribs: crate::rib_service::VrfRibs::default(),
            gate: None,
        }
    }

    /// Route the peer-manager half of the probe through its dedicated
    /// read-only lane. Production callers install this sender so readiness can
    /// be serviced between bounded policy-transaction steps; tests and small
    /// embedders may continue using the ordinary command lane.
    #[must_use]
    pub fn with_peer_manager_readiness(
        mut self,
        peer_mgr_readiness_tx: mpsc::Sender<PeerManagerReadinessQuery>,
    ) -> Self {
        self.peer_mgr_readiness_tx = Some(peer_mgr_readiness_tx);
        self
    }

    /// Route the RIB half of the probe through its dedicated type-narrow lane.
    /// Production callers install this sender so general RIB queries remain
    /// fenced behind an atomic policy transition.
    #[must_use]
    pub fn with_rib_readiness(mut self, rib_readiness_tx: mpsc::Sender<RibReadinessQuery>) -> Self {
        self.rib_readiness_tx = Some(rib_readiness_tx);
        self
    }

    /// Ask the RIBs of the VRFs too: [`Self::check`] fails while one of them
    /// is stalled. In [`Self::snapshot`] only that VRF's count is absent.
    #[must_use]
    pub fn with_vrf_ribs(mut self, vrf_ribs: crate::rib_service::VrfRibs) -> Self {
        self.vrf_ribs = vrf_ribs;
        self
    }

    /// Attach the process-wide [`DaemonGate`]: a recorded fault (settlement
    /// recovery fence, shutdown) makes the probe fail before touching the
    /// core actors.
    #[must_use]
    pub fn with_gate(mut self, gate: DaemonGate) -> Self {
        self.gate = Some(gate);
        self
    }

    fn check_gate(&self) -> Result<(), CoreReadinessError> {
        if let Some(reason) = self.gate.as_ref().and_then(DaemonGate::not_ready_reason) {
            return Err(CoreReadinessError::DaemonUnavailable(reason));
        }
        Ok(())
    }

    /// Probe `PeerManager` responsiveness and RIB readiness.
    ///
    /// Both actors are queried concurrently under one shared deadline, so a
    /// slow but healthy answer from one does not spend the other's budget.
    /// When both fail, the peer-manager error is reported.
    ///
    /// A daemon with zero configured peers or zero routes can still be ready.
    /// During checkpointed RIB work the dedicated lane reports the current
    /// owner's stall reason once its age reaches 30 seconds.
    ///
    /// # Errors
    ///
    /// Returns [`CoreReadinessError`] when either core actor is unavailable,
    /// drops its reply channel, or does not respond before the readiness
    /// deadline, or when the RIB reports that its active readiness owner has stalled.
    pub async fn check(&self) -> Result<(), CoreReadinessError> {
        self.check_gate()?;
        let deadline = Instant::now() + CORE_READINESS_DEADLINE;
        tokio::try_join!(
            biased;
            self.ping_peer_manager(deadline),
            self.query_rib(deadline),
            self.check_vrf_ribs(deadline)
        )?;
        self.check_gate()?;
        // The mutation path is down. Asked only after both actors answered:
        // the server can stay down for as long as its restart keeps failing,
        // and must not hide an actor that stopped answering meanwhile.
        // `snapshot` does not ask at all: it serves `GetHealth`, which only
        // a running gRPC server can answer.
        if self.gate.as_ref().is_some_and(DaemonGate::grpc_server_down) {
            return Err(CoreReadinessError::GrpcServerDown);
        }
        Ok(())
    }

    /// Return the same core actor snapshot used by `GetHealth`.
    ///
    /// As in [`Self::check`], the peer-manager count and the RIB count are
    /// queried concurrently under one shared deadline. The peer manager
    /// counts Established peers from the state each session publishes, so
    /// the answer does not wait on sessions draining a post-reload export
    /// burst.
    ///
    /// # Errors
    ///
    /// Returns [`CoreReadinessError`] when either core actor is unavailable,
    /// drops its reply channel, or does not respond before the readiness
    /// deadline, or when the RIB reports that its active readiness owner has stalled.
    pub async fn snapshot(&self) -> Result<CoreHealthSnapshot, CoreReadinessError> {
        self.check_gate()?;
        let deadline = Instant::now() + CORE_READINESS_DEADLINE;
        // Tokio can poll a queued reply before an expired timer after a
        // runtime stall. Check each success when observed, not after joining:
        // the other actor may have answered on time.
        let on_time = |count, timeout| {
            if Instant::now() > deadline {
                Err(timeout)
            } else {
                Ok(count)
            }
        };
        let (active_peers, total_routes, vrf_routes) = tokio::try_join!(
            biased;
            async {
                let peers = self.count_active_peers(deadline).await?;
                on_time(peers, CoreReadinessError::PeerManagerTimedOut)
            },
            async {
                let routes = self.query_rib(deadline).await?;
                on_time(routes, CoreReadinessError::RibTimedOut)
            },
            async { Ok(self.vrf_route_counts(deadline).await) }
        )?;
        self.check_gate()?;
        Ok(CoreHealthSnapshot {
            active_peers,
            total_routes,
            vrf_routes,
        })
    }

    /// Sample whether both core actors still answer, for the service-manager
    /// watchdog. This is a liveness question, not readiness:
    ///
    /// - a prompt stalled answer from the RIB proves its actor is running, so
    ///   it counts as live (see [`core_actor_answered`]);
    /// - both actors are always asked, so a stalled RIB answer cannot hide a
    ///   silent peer manager;
    /// - the [`DaemonGate`] is never consulted, so the watchdog keeps
    ///   following the actors through coordinated shutdown;
    /// - `deadline` is the caller's, on a seconds scale, not the 200 ms
    ///   readiness deadline.
    ///
    /// # Errors
    ///
    /// Returns the first no-answer failure (peer manager first): a closed
    /// lane, a dropped reply, or no answer before `deadline`.
    pub async fn check_liveness(&self, deadline: Duration) -> Result<(), CoreReadinessError> {
        let deadline = Instant::now() + deadline;
        let (peer_manager, rib) =
            tokio::join!(self.ping_peer_manager(deadline), self.query_rib(deadline));
        for half in [peer_manager, rib.map(drop)] {
            if !core_actor_answered(&half) {
                return half;
            }
        }
        Ok(())
    }

    /// Ask only the RIB whether it is stalled, for a metrics sampler.
    /// `Ok(true)` is a prompt stalled answer, `Ok(false)` a ready one. Like
    /// [`Self::check_liveness`] it ignores the [`DaemonGate`] and takes the
    /// caller's `deadline`.
    ///
    /// # Errors
    ///
    /// Returns the no-answer failure: a closed lane, a dropped reply, or no
    /// answer before `deadline`.
    pub async fn rib_stalled(&self, deadline: Duration) -> Result<bool, CoreReadinessError> {
        match self.query_rib(Instant::now() + deadline).await {
            Ok(_) => Ok(false),
            Err(
                CoreReadinessError::RibIngestStalled
                | CoreReadinessError::RibWorkStalled
                | CoreReadinessError::RibPolicyTransitionStalled
                | CoreReadinessError::RibSelectionReleaseStalled
                | CoreReadinessError::RibPeerTeardownStalled,
            ) => Ok(true),
            Err(
                error @ (CoreReadinessError::PeerManagerUnavailable
                | CoreReadinessError::PeerManagerTimedOut
                | CoreReadinessError::PeerManagerDroppedReply
                | CoreReadinessError::RibUnavailable
                | CoreReadinessError::RibTimedOut
                | CoreReadinessError::RibDroppedReply
                | CoreReadinessError::DaemonUnavailable(_)
                | CoreReadinessError::GrpcServerDown),
            ) => Err(error),
        }
    }

    async fn count_active_peers(&self, deadline: Instant) -> Result<usize, CoreReadinessError> {
        timeout_until(deadline, CoreReadinessError::PeerManagerTimedOut, async {
            let (reply_tx, reply_rx) = oneshot::channel();
            if let Some(readiness_tx) = &self.peer_mgr_readiness_tx {
                readiness_tx
                    .send(PeerManagerReadinessQuery::ActivePeers { reply: reply_tx })
                    .await
                    .map_err(|_| CoreReadinessError::PeerManagerUnavailable)?;
            } else {
                self.peer_mgr_tx
                    .send(PeerManagerCommand::ActivePeers { reply: reply_tx })
                    .await
                    .map_err(|_| CoreReadinessError::PeerManagerUnavailable)?;
            }
            reply_rx
                .await
                .map_err(|_| CoreReadinessError::PeerManagerDroppedReply)
        })
        .await
    }

    async fn ping_peer_manager(&self, deadline: Instant) -> Result<(), CoreReadinessError> {
        timeout_until(deadline, CoreReadinessError::PeerManagerTimedOut, async {
            let (reply_tx, reply_rx) = oneshot::channel();
            if let Some(readiness_tx) = &self.peer_mgr_readiness_tx {
                readiness_tx
                    .send(PeerManagerReadinessQuery::Ping { reply: reply_tx })
                    .await
                    .map_err(|_| CoreReadinessError::PeerManagerUnavailable)?;
            } else {
                self.peer_mgr_tx
                    .send(PeerManagerCommand::Ping { reply: reply_tx })
                    .await
                    .map_err(|_| CoreReadinessError::PeerManagerUnavailable)?;
            }
            reply_rx
                .await
                .map_err(|_| CoreReadinessError::PeerManagerDroppedReply)
        })
        .await
    }

    // A VRF failure affects /readyz, not GetHealth. Keep the other counts and
    // never spend a fresh deadline on each missing answer.
    async fn vrf_route_counts(&self, deadline: Instant) -> Vec<crate::proto::VrfRouteCount> {
        let lanes = self.vrf_ribs.readiness_lanes();
        futures::future::join_all(lanes.into_iter().map(|(name, lane)| async move {
            let count = tokio::time::timeout_at(deadline, ask_rib_readiness(&lane)).await;
            crate::proto::VrfRouteCount {
                name: name.to_string(),
                total_routes: match count {
                    Ok(Ok(n)) if Instant::now() <= deadline => u64::try_from(n).ok(),
                    _ => None,
                },
            }
        }))
        .await
    }

    async fn check_vrf_ribs(&self, deadline: Instant) -> Result<(), CoreReadinessError> {
        let lanes = self.vrf_ribs.readiness_lanes();
        if lanes.is_empty() {
            return Ok(());
        }
        let answers = lanes.iter().map(|(_, lane)| ask_rib_readiness(lane));
        timeout_until(deadline, CoreReadinessError::RibTimedOut, async {
            futures::future::try_join_all(answers).await.map(drop)
        })
        .await
    }

    async fn query_rib(&self, deadline: Instant) -> Result<usize, CoreReadinessError> {
        timeout_until(deadline, CoreReadinessError::RibTimedOut, async {
            if let Some(readiness_tx) = &self.rib_readiness_tx {
                ask_rib_readiness(readiness_tx).await
            } else {
                let (reply_tx, reply_rx) = oneshot::channel();
                self.rib_query_tx
                    .send(RibUpdate::QueryLocRibCount { reply: reply_tx })
                    .await
                    .map_err(|_| CoreReadinessError::RibUnavailable)?;
                reply_rx
                    .await
                    .map_err(|_| CoreReadinessError::RibDroppedReply)
            }
        })
        .await
    }
}

async fn ask_rib_readiness(
    readiness_tx: &mpsc::Sender<RibReadinessQuery>,
) -> Result<usize, CoreReadinessError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let permit = readiness_tx
        .reserve()
        .await
        .map_err(|_| CoreReadinessError::RibUnavailable)?;
    permit.send(RibReadinessQuery::LocRibCount {
        reply: reply_tx,
        enqueued: std::time::Instant::now(),
    });
    reply_rx
        .await
        .map_err(|_| CoreReadinessError::RibDroppedReply)?
        .map_err(|error| match error {
            RibReadinessError::IngestStalled => CoreReadinessError::RibIngestStalled,
            RibReadinessError::WorkStalled => CoreReadinessError::RibWorkStalled,
            RibReadinessError::PolicyTransitionStalled => {
                CoreReadinessError::RibPolicyTransitionStalled
            }
            RibReadinessError::SelectionReleaseStalled => {
                CoreReadinessError::RibSelectionReleaseStalled
            }
            RibReadinessError::PeerTeardownStalled => CoreReadinessError::RibPeerTeardownStalled,
        })
}

async fn timeout_until<T, Fut>(
    deadline: Instant,
    timeout_error: CoreReadinessError,
    future: Fut,
) -> Result<T, CoreReadinessError>
where
    Fut: std::future::Future<Output = Result<T, CoreReadinessError>>,
{
    let now = Instant::now();
    if deadline <= now {
        return Err(timeout_error);
    }
    tokio::time::timeout(deadline - now, future)
        .await
        .map_err(|_| timeout_error)?
}

/// The watchdog's liveness predicate over one core-actor probe result: `false`
/// only when the actor gave no answer. Every variant is classified here, so a
/// new one cannot compile without a liveness decision.
#[must_use]
pub const fn core_actor_answered<T>(result: &Result<T, CoreReadinessError>) -> bool {
    match result {
        Ok(_) => true,
        Err(error) => match error {
            // No answer: the lane is closed, the reply was dropped, or the
            // actor stayed silent past the deadline.
            CoreReadinessError::PeerManagerUnavailable
            | CoreReadinessError::PeerManagerTimedOut
            | CoreReadinessError::PeerManagerDroppedReply
            | CoreReadinessError::RibUnavailable
            | CoreReadinessError::RibTimedOut
            | CoreReadinessError::RibDroppedReply => false,
            // The RIB actor answered from inside a long unit of work. Not
            // ready, but running; aborting it would drop every session to
            // repeat the same work after restart.
            CoreReadinessError::RibIngestStalled
            | CoreReadinessError::RibWorkStalled
            | CoreReadinessError::RibPolicyTransitionStalled
            | CoreReadinessError::RibSelectionReleaseStalled
            | CoreReadinessError::RibPeerTeardownStalled
            // An availability fault says nothing about actor liveness.
            // Liveness never consults the gate; this
            // keeps a gated caller from aborting a settlement shutdown. A gRPC
            // server that is restarting is a management-plane state too.
            | CoreReadinessError::DaemonUnavailable(_)
            | CoreReadinessError::GrpcServerDown => true,
        },
    }
}

/// Core readiness failure reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreReadinessError {
    /// `PeerManager` command channel is closed.
    PeerManagerUnavailable,
    /// `PeerManager` did not answer before the readiness deadline.
    PeerManagerTimedOut,
    /// `PeerManager` dropped the reply channel.
    PeerManagerDroppedReply,
    /// RIB command channel is closed.
    RibUnavailable,
    /// RIB did not answer before the readiness deadline.
    RibTimedOut,
    /// RIB dropped the reply channel.
    RibDroppedReply,
    /// The RIB actor's ingest readiness owner reached 30 seconds.
    RibIngestStalled,
    /// Other RIB work has held the readiness fence for 30 seconds.
    RibWorkStalled,
    /// The RIB actor's policy-transition ownership fence exceeded 30 seconds.
    RibPolicyTransitionStalled,
    /// The RIB actor's selection-deferral release exceeded 30 seconds.
    RibSelectionReleaseStalled,
    /// The RIB actor's source-peer teardown exceeded 30 seconds.
    RibPeerTeardownStalled,
    /// The daemon recorded a fatal availability fault ([`DaemonGate`]): a
    /// runtime-config settlement recovery fence or coordinated shutdown in
    /// progress.
    DaemonUnavailable(DaemonNotReady),
    /// The gRPC server ended on its own and its restart is not up yet.
    GrpcServerDown,
}

impl fmt::Display for CoreReadinessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let deadline_ms = CORE_READINESS_DEADLINE.as_millis();
        match self {
            Self::PeerManagerUnavailable => f.write_str("peer manager unavailable"),
            Self::PeerManagerTimedOut => {
                write!(f, "peer manager probe timed out ({deadline_ms}ms deadline)")
            }
            Self::PeerManagerDroppedReply => f.write_str("peer manager dropped reply"),
            Self::RibUnavailable => f.write_str("RIB manager unavailable"),
            Self::RibTimedOut => {
                write!(f, "RIB manager probe timed out ({deadline_ms}ms deadline)")
            }
            Self::RibDroppedReply => f.write_str("RIB manager dropped reply"),
            Self::RibIngestStalled => f.write_str("RIB ingest stalled"),
            Self::RibWorkStalled => f.write_str("RIB work stalled"),
            Self::RibPolicyTransitionStalled => f.write_str("RIB export-policy transition stalled"),
            Self::RibSelectionReleaseStalled => f.write_str("RIB route selection stalled"),
            Self::RibPeerTeardownStalled => f.write_str("RIB peer teardown stalled"),
            Self::DaemonUnavailable(reason) => reason.fmt(f),
            Self::GrpcServerDown => f.write_str("gRPC server is restarting"),
        }
    }
}

impl std::error::Error for CoreReadinessError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_gate_fault_reads_back_as_one() {
        use crate::injection_service::status_with_reason;
        use tonic::{Code, Status};
        for gate in DaemonNotReady::ALL {
            assert_eq!(DaemonNotReady::from_status(&gate.status()), Some(gate));
            let other_code =
                status_with_reason(Code::FailedPrecondition, gate.reason(), String::new());
            assert_eq!(DaemonNotReady::from_status(&other_code), None);
        }
        for other in [
            status_with_reason(Code::Unavailable, "CONFIG_RETRY_LATER", String::new()),
            Status::unavailable("RIB readiness probe timed out"),
            Status::with_details(Code::Unavailable, "", vec![0xff; 8].into()),
        ] {
            assert_eq!(DaemonNotReady::from_status(&other), None, "{other:?}");
        }
    }

    #[test]
    fn a_prepared_restart_expires() {
        let gate = DaemonGate::new();
        assert!(!gate.prepared_restart_expired(), "never prepared");
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::ZERO));
        assert!(gate.prepared_restart_expired());
        assert!(!gate.take_prepared_restart());
        assert!(!gate.prepared_restart_expired(), "canceled");
        // Preparing again starts a new time.
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::from_mins(5)));
        assert!(!gate.prepared_restart_expired(), "in force");
        assert!(gate.take_prepared_restart());
    }

    fn probe_with_closed_peer_manager() -> CoreReadinessProbe {
        let (peer_tx, peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        drop(peer_rx);
        CoreReadinessProbe::new(peer_tx, rib_tx)
    }

    fn probe_with_closed_rib() -> (CoreReadinessProbe, mpsc::Receiver<PeerManagerCommand>) {
        let (peer_tx, peer_rx) = mpsc::channel(1);
        let (rib_tx, rib_rx) = mpsc::channel(1);
        drop(rib_rx);
        (CoreReadinessProbe::new(peer_tx, rib_tx), peer_rx)
    }

    async fn reply_to_peer_manager(
        peer_rx: &mut mpsc::Receiver<PeerManagerCommand>,
        active_peers: usize,
    ) {
        let command = peer_rx.recv().await.expect("peer manager command");
        let PeerManagerCommand::ActivePeers { reply } = command else {
            panic!("expected ActivePeers command");
        };
        reply
            .send(active_peers)
            .expect("peer reply receiver is alive");
    }

    async fn reply_to_peer_manager_ping(peer_rx: &mut mpsc::Receiver<PeerManagerCommand>) {
        let command = peer_rx.recv().await.expect("peer manager command");
        let PeerManagerCommand::Ping { reply } = command else {
            panic!("expected Ping command");
        };
        reply.send(()).expect("peer reply receiver is alive");
    }

    async fn reply_to_rib(rib_rx: &mut mpsc::Receiver<RibUpdate>, total_routes: usize) {
        let command = rib_rx.recv().await.expect("RIB command");
        let RibUpdate::QueryLocRibCount { reply } = command else {
            panic!("expected QueryLocRibCount command");
        };
        reply
            .send(total_routes)
            .expect("RIB reply receiver is alive");
    }

    async fn reply_to_core_probe(
        peer_rx: &mut mpsc::Receiver<PeerManagerCommand>,
        active_peers: usize,
        rib_rx: &mut mpsc::Receiver<RibUpdate>,
        total_routes: usize,
    ) {
        tokio::join!(
            reply_to_peer_manager(peer_rx, active_peers),
            reply_to_rib(rib_rx, total_routes)
        );
    }

    async fn reply_to_core_check(
        peer_rx: &mut mpsc::Receiver<PeerManagerCommand>,
        rib_rx: &mut mpsc::Receiver<RibUpdate>,
        total_routes: usize,
    ) {
        tokio::join!(
            reply_to_peer_manager_ping(peer_rx),
            reply_to_rib(rib_rx, total_routes)
        );
    }

    #[test]
    fn display_uses_stable_operator_text() {
        assert_eq!(
            CoreReadinessError::PeerManagerUnavailable.to_string(),
            "peer manager unavailable"
        );
        assert_eq!(
            CoreReadinessError::PeerManagerTimedOut.to_string(),
            "peer manager probe timed out (200ms deadline)"
        );
        assert_eq!(
            CoreReadinessError::PeerManagerDroppedReply.to_string(),
            "peer manager dropped reply"
        );
        assert_eq!(
            CoreReadinessError::RibUnavailable.to_string(),
            "RIB manager unavailable"
        );
        assert_eq!(
            CoreReadinessError::RibTimedOut.to_string(),
            "RIB manager probe timed out (200ms deadline)"
        );
        assert_eq!(
            CoreReadinessError::RibDroppedReply.to_string(),
            "RIB manager dropped reply"
        );
        assert_eq!(
            CoreReadinessError::RibIngestStalled.to_string(),
            "RIB ingest stalled"
        );
        assert_eq!(
            CoreReadinessError::RibWorkStalled.to_string(),
            "RIB work stalled"
        );
        assert_eq!(
            CoreReadinessError::RibPolicyTransitionStalled.to_string(),
            "RIB export-policy transition stalled"
        );
        assert_eq!(
            CoreReadinessError::RibSelectionReleaseStalled.to_string(),
            "RIB route selection stalled"
        );
        assert_eq!(
            CoreReadinessError::RibPeerTeardownStalled.to_string(),
            "RIB peer teardown stalled"
        );
        assert_eq!(
            CoreReadinessError::DaemonUnavailable(DaemonNotReady::ShuttingDown).to_string(),
            "daemon is shutting down"
        );
    }

    const LIVENESS_DEADLINE: Duration = Duration::from_secs(5);

    #[test]
    fn liveness_predicate_fails_only_when_an_actor_gave_no_answer() {
        use CoreReadinessError as E;
        assert!(core_actor_answered(&Ok(())));
        for answered in [
            E::RibIngestStalled,
            E::RibWorkStalled,
            E::RibPolicyTransitionStalled,
            E::RibSelectionReleaseStalled,
            E::RibPeerTeardownStalled,
            E::DaemonUnavailable(DaemonNotReady::ShuttingDown),
            E::DaemonUnavailable(DaemonNotReady::RecoveryFence),
        ] {
            assert!(
                core_actor_answered::<()>(&Err(answered)),
                "{answered:?} is an answer and must keep the watchdog ping"
            );
        }
        for silent in [
            E::PeerManagerUnavailable,
            E::PeerManagerTimedOut,
            E::PeerManagerDroppedReply,
            E::RibUnavailable,
            E::RibTimedOut,
            E::RibDroppedReply,
        ] {
            assert!(
                !core_actor_answered::<()>(&Err(silent)),
                "{silent:?} is no answer and must withhold the watchdog ping"
            );
        }
    }

    fn liveness_probe() -> (
        CoreReadinessProbe,
        mpsc::Receiver<PeerManagerReadinessQuery>,
        mpsc::Receiver<RibReadinessQuery>,
    ) {
        let (peer_tx, _) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(1);
        let (rib_query_tx, _) = mpsc::channel(1);
        let (rib_readiness_tx, rib_readiness_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_query_tx)
            .with_peer_manager_readiness(readiness_tx)
            .with_rib_readiness(rib_readiness_tx);
        (probe, readiness_rx, rib_readiness_rx)
    }

    async fn answer_ping(readiness_rx: &mut mpsc::Receiver<PeerManagerReadinessQuery>) {
        let PeerManagerReadinessQuery::Ping { reply } = readiness_rx.recv().await.unwrap() else {
            panic!("liveness must ping the peer manager");
        };
        reply.send(()).unwrap();
    }

    async fn answer_rib(
        rib_readiness_rx: &mut mpsc::Receiver<RibReadinessQuery>,
        answer: Result<usize, RibReadinessError>,
    ) {
        let RibReadinessQuery::LocRibCount { reply, .. } = rib_readiness_rx.recv().await.unwrap();
        reply.send(answer).unwrap();
    }

    /// The defect this pins: a RIB readiness owner older than 30 seconds
    /// answers every probe at once with a stalled error. Readiness fails;
    /// liveness must not.
    #[tokio::test]
    async fn liveness_holds_for_every_stalled_rib_answer_while_readiness_fails() {
        for stalled in [
            RibReadinessError::IngestStalled,
            RibReadinessError::WorkStalled,
            RibReadinessError::PolicyTransitionStalled,
            RibReadinessError::SelectionReleaseStalled,
            RibReadinessError::PeerTeardownStalled,
        ] {
            let (probe, mut readiness_rx, mut rib_readiness_rx) = liveness_probe();
            let (live, ()) = tokio::join!(probe.check_liveness(LIVENESS_DEADLINE), async {
                answer_ping(&mut readiness_rx).await;
                answer_rib(&mut rib_readiness_rx, Err(stalled)).await;
            });
            assert_eq!(live, Ok(()), "{stalled:?} proves the RIB actor is running");

            let (ready, ()) = tokio::join!(probe.check(), async {
                answer_ping(&mut readiness_rx).await;
                answer_rib(&mut rib_readiness_rx, Err(stalled)).await;
            });
            assert!(ready.is_err(), "{stalled:?} must still fail readiness");
        }
    }

    /// A stalled VRF makes the daemon unready; it says nothing about liveness
    /// or about the global table.
    #[tokio::test]
    async fn a_stalled_vrf_rib_fails_readiness_only() {
        let (probe, mut readiness_rx, mut rib_rx) = liveness_probe();
        let (blue_tx, mut blue_rx) = mpsc::channel(1);
        let (red_tx, mut red_rx) = mpsc::channel(1);
        let vrf_ribs = crate::rib_service::VrfRibs::default();
        let probe = probe.with_vrf_ribs(vrf_ribs.clone());
        // Both join after the probe was made, like a VRF opened by a reload.
        for (name, readiness) in [("blue", blue_tx), ("red", red_tx)] {
            let lanes = crate::rib_service::VrfRibLanes {
                fib: std::sync::Arc::default(),
                queries: mpsc::channel(1).0,
                summaries: mpsc::channel(1).0,
                readiness,
            };
            vrf_ribs.insert(name.into(), lanes);
        }
        for (red, expected) in [
            (Ok(0), Ok(())),
            (
                Err(RibReadinessError::WorkStalled),
                Err(CoreReadinessError::RibWorkStalled),
            ),
        ] {
            let (ready, ..) = tokio::join!(
                probe.check(),
                answer_ping(&mut readiness_rx),
                answer_rib(&mut rib_rx, Ok(0)),
                answer_rib(&mut blue_rx, Ok(0)),
                answer_rib(&mut red_rx, red)
            );
            assert_eq!(ready, expected);
        }
        let (live, ..) = tokio::join!(
            probe.check_liveness(LIVENESS_DEADLINE),
            answer_ping(&mut readiness_rx),
            answer_rib(&mut rib_rx, Ok(0))
        );
        assert_eq!(live, Ok(()));
        let (stalled, ()) = tokio::join!(
            probe.rib_stalled(LIVENESS_DEADLINE),
            answer_rib(&mut rib_rx, Ok(0))
        );
        assert_eq!(stalled, Ok(false));
    }

    #[tokio::test]
    async fn rib_stalled_reports_each_stalled_variant_and_ready() {
        for (answer, expected) in [
            (Ok(0), false),
            (Err(RibReadinessError::IngestStalled), true),
            (Err(RibReadinessError::WorkStalled), true),
            (Err(RibReadinessError::PolicyTransitionStalled), true),
            (Err(RibReadinessError::SelectionReleaseStalled), true),
            (Err(RibReadinessError::PeerTeardownStalled), true),
        ] {
            let (probe, _readiness_rx, mut rib_readiness_rx) = liveness_probe();
            let (stalled, ()) = tokio::join!(
                probe.rib_stalled(LIVENESS_DEADLINE),
                answer_rib(&mut rib_readiness_rx, answer)
            );
            assert_eq!(stalled, Ok(expected), "{answer:?}");
        }
        let (probe, _readiness_rx, rib_readiness_rx) = liveness_probe();
        drop(rib_readiness_rx);
        assert_eq!(
            probe.rib_stalled(LIVENESS_DEADLINE).await,
            Err(CoreReadinessError::RibUnavailable)
        );
    }

    /// Readiness returns the RIB's stalled error without waiting for the peer
    /// manager. Liveness must wait for both, or a stalled RIB answer would
    /// keep a silent peer manager pinged forever.
    #[tokio::test(start_paused = true)]
    async fn stalled_rib_answer_does_not_hide_a_silent_peer_manager() {
        let (probe, _readiness_rx, mut rib_readiness_rx) = liveness_probe();
        let started = Instant::now();
        let (live, ()) = tokio::join!(
            probe.check_liveness(LIVENESS_DEADLINE),
            answer_rib(
                &mut rib_readiness_rx,
                Err(RibReadinessError::PolicyTransitionStalled)
            )
        );
        assert_eq!(live, Err(CoreReadinessError::PeerManagerTimedOut));
        assert_eq!(started.elapsed(), LIVENESS_DEADLINE);
    }

    /// An answer slower than the 200 ms readiness deadline is still an
    /// answer; silence for the whole liveness deadline is not.
    #[tokio::test(start_paused = true)]
    async fn liveness_uses_its_own_deadline_not_the_readiness_deadline() {
        let (probe, mut readiness_rx, mut rib_readiness_rx) = liveness_probe();
        let (live, ()) = tokio::join!(probe.check_liveness(LIVENESS_DEADLINE), async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            answer_ping(&mut readiness_rx).await;
            answer_rib(&mut rib_readiness_rx, Ok(0)).await;
        });
        assert_eq!(live, Ok(()));

        let (live, ()) = tokio::join!(
            probe.check_liveness(LIVENESS_DEADLINE),
            answer_ping(&mut readiness_rx)
        );
        assert_eq!(live, Err(CoreReadinessError::RibTimedOut));
    }

    #[tokio::test]
    async fn liveness_fails_on_closed_lanes_and_dropped_replies() {
        let (probe, readiness_rx, mut rib_readiness_rx) = liveness_probe();
        drop(readiness_rx);
        let (live, ()) = tokio::join!(
            probe.check_liveness(LIVENESS_DEADLINE),
            answer_rib(&mut rib_readiness_rx, Ok(0))
        );
        assert_eq!(live, Err(CoreReadinessError::PeerManagerUnavailable));

        let (probe, mut readiness_rx, rib_readiness_rx) = liveness_probe();
        drop(rib_readiness_rx);
        let (live, ()) = tokio::join!(
            probe.check_liveness(LIVENESS_DEADLINE),
            answer_ping(&mut readiness_rx)
        );
        assert_eq!(live, Err(CoreReadinessError::RibUnavailable));

        let (probe, mut readiness_rx, mut rib_readiness_rx) = liveness_probe();
        let (live, ()) = tokio::join!(probe.check_liveness(LIVENESS_DEADLINE), async {
            answer_ping(&mut readiness_rx).await;
            let RibReadinessQuery::LocRibCount { reply, .. } =
                rib_readiness_rx.recv().await.unwrap();
            drop(reply);
        });
        assert_eq!(live, Err(CoreReadinessError::RibDroppedReply));
    }

    /// Shutdown trips the gate; the watchdog must keep following the actors
    /// until they go away, however the caller built its probe.
    #[tokio::test]
    async fn liveness_ignores_the_availability_gate() {
        let (probe, mut readiness_rx, mut rib_readiness_rx) = liveness_probe();
        let gate = DaemonGate::new();
        let probe = probe.with_gate(gate.clone());
        gate.begin_shutdown();
        let (live, ()) = tokio::join!(probe.check_liveness(LIVENESS_DEADLINE), async {
            answer_ping(&mut readiness_rx).await;
            answer_rib(&mut rib_readiness_rx, Ok(0)).await;
        });
        assert_eq!(live, Ok(()));
    }

    #[test]
    fn core_readiness_deadline_is_200ms() {
        assert_eq!(CORE_READINESS_DEADLINE, Duration::from_millis(200));
    }

    #[tokio::test]
    async fn snapshot_returns_core_actor_data_when_both_respond() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let snapshot = tokio::join!(
            probe.snapshot(),
            reply_to_core_probe(&mut peer_rx, 3, &mut rib_rx, 17)
        )
        .0
        .expect("probe should succeed");

        assert_eq!(snapshot.active_peers, 3);
        assert_eq!(snapshot.total_routes, 17);
    }

    /// ADR-0112: a peer running the reserved internal deny in both directions
    /// is a configuration state for `rbgp doctor` to fail, not a daemon that
    /// cannot serve traffic. Readiness stays green.
    ///
    /// Depooling a healthy route reflector because one peer lacks policy
    /// widens the blast radius of a local mistake to the whole node. Adding
    /// any RFC 8212 gate to this probe makes the test red.
    #[tokio::test]
    async fn readiness_does_not_inventory_peers_for_policy_gating() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let result = tokio::join!(
            probe.check(),
            reply_to_core_check(&mut peer_rx, &mut rib_rx, 0)
        )
        .0;

        assert!(
            result.is_ok(),
            "missing operator policy must not fail readiness: {result:?}"
        );
    }

    #[tokio::test]
    async fn snapshot_uses_dedicated_peer_manager_readiness_lane_when_installed() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (readiness_tx, mut readiness_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_tx).with_peer_manager_readiness(readiness_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            let PeerManagerReadinessQuery::ActivePeers { reply } =
                readiness_rx.recv().await.expect("readiness query")
            else {
                panic!("expected ActivePeers readiness query");
            };
            reply.send(0).unwrap();
            reply_to_rib(&mut rib_rx, 9).await;
        });

        assert_eq!(result.unwrap().total_routes, 9);
        assert!(
            peer_rx.try_recv().is_err(),
            "ordinary peer-manager command lane must remain untouched"
        );
    }

    /// After a reload commit both actors can be slow to answer while the
    /// export burst runs. Each half fits the 200 ms deadline; run in sequence
    /// they did not. The RIB query must be issued while the peer-manager reply
    /// is still withheld, and the probe must succeed once both answers arrive.
    #[tokio::test(start_paused = true)]
    async fn snapshot_queries_rib_while_peer_manager_reply_is_withheld() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (readiness_tx, mut readiness_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_tx).with_peer_manager_readiness(readiness_tx);
        let started = Instant::now();
        let health = tokio::spawn(async move { probe.snapshot().await });

        let PeerManagerReadinessQuery::ActivePeers { reply: peers_reply } = readiness_rx
            .recv()
            .await
            .expect("peer-manager readiness query")
        else {
            panic!("GetHealth must ask the peer manager for its active-peer count");
        };
        let rib_query = tokio::time::timeout(CORE_READINESS_DEADLINE, rib_rx.recv())
            .await
            .expect("the RIB query must not wait for the peer-manager reply")
            .expect("RIB query");
        let RibUpdate::QueryLocRibCount { reply: rib_reply } = rib_query else {
            panic!("expected QueryLocRibCount command");
        };

        // Both halves take 150 ms of the shared 200 ms deadline.
        tokio::time::advance(Duration::from_millis(150)).await;
        rib_reply.send(23).unwrap();
        peers_reply.send(0).unwrap();

        let snapshot = health
            .await
            .unwrap()
            .expect("two halves inside the deadline make a healthy snapshot");
        assert_eq!(snapshot.total_routes, 23);
        assert!(started.elapsed() < CORE_READINESS_DEADLINE);
    }

    /// `/readyz` composes the peer-manager ping and the RIB count the same
    /// way, so the same overlap holds for [`CoreReadinessProbe::check`].
    #[tokio::test(start_paused = true)]
    async fn check_queries_rib_while_peer_manager_ping_is_withheld() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (readiness_tx, mut readiness_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_tx).with_peer_manager_readiness(readiness_tx);
        let ready = tokio::spawn(async move { probe.check().await });

        let PeerManagerReadinessQuery::Ping { reply: ping_reply } = readiness_rx
            .recv()
            .await
            .expect("peer-manager readiness ping")
        else {
            panic!("readiness must ping the peer manager");
        };
        let rib_query = tokio::time::timeout(CORE_READINESS_DEADLINE, rib_rx.recv())
            .await
            .expect("the RIB query must not wait for the peer-manager ping")
            .expect("RIB query");
        let RibUpdate::QueryLocRibCount { reply: rib_reply } = rib_query else {
            panic!("expected QueryLocRibCount command");
        };
        tokio::time::advance(Duration::from_millis(150)).await;
        rib_reply.send(0).unwrap();
        ping_reply.send(()).unwrap();

        ready
            .await
            .unwrap()
            .expect("two halves inside the deadline keep readiness green");
    }

    /// When both halves fail, the peer-manager error still wins, as it did
    /// when the halves ran in sequence.
    #[tokio::test(start_paused = true)]
    async fn concurrent_halves_report_the_peer_manager_miss_first() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);
        assert_eq!(
            probe.snapshot().await.unwrap_err(),
            CoreReadinessError::PeerManagerTimedOut
        );
        assert_eq!(
            probe.check().await.unwrap_err(),
            CoreReadinessError::PeerManagerTimedOut
        );
    }

    #[tokio::test]
    async fn snapshot_uses_dedicated_rib_readiness_lane_when_installed() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_query_tx, mut rib_query_rx) = mpsc::channel(1);
        let (rib_readiness_tx, mut rib_readiness_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_query_tx).with_rib_readiness(rib_readiness_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            reply_to_peer_manager(&mut peer_rx, 0).await;
            let RibReadinessQuery::LocRibCount { reply, .. } =
                rib_readiness_rx.recv().await.expect("RIB readiness query");
            reply.send(Ok(11)).unwrap();
        });

        assert_eq!(result.unwrap().total_routes, 11);
        assert!(
            rib_query_rx.try_recv().is_err(),
            "ordinary RIB query lane must remain untouched"
        );
    }

    #[tokio::test]
    async fn readiness_timestamp_excludes_waiting_for_channel_admission() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_query_tx, _rib_query_rx) = mpsc::channel(1);
        let (readiness_tx, mut readiness_rx) = mpsc::channel(1);
        let (reply, _response) = oneshot::channel();
        readiness_tx
            .try_send(RibReadinessQuery::LocRibCount {
                reply,
                enqueued: std::time::Instant::now(),
            })
            .unwrap();
        let probe = CoreReadinessProbe::new(peer_tx, rib_query_tx).with_rib_readiness(readiness_tx);
        let query = probe.query_rib(Instant::now() + CORE_READINESS_DEADLINE);
        tokio::pin!(query);
        tokio::select! {
            biased;
            result = &mut query => panic!("full readiness lane must wait: {result:?}"),
            () = std::future::ready(()) => {},
        }

        let admission_after = std::time::Instant::now();
        readiness_rx.try_recv().unwrap();
        let (result, ()) = tokio::join!(query, async {
            let RibReadinessQuery::LocRibCount { reply, enqueued } =
                readiness_rx.recv().await.unwrap();
            assert!(enqueued >= admission_after);
            reply.send(Ok(11)).unwrap();
        });
        assert_eq!(result.unwrap(), 11);
    }

    #[tokio::test]
    async fn snapshot_maps_stalled_rib_transition_to_stable_readiness_error() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_query_tx, mut rib_query_rx) = mpsc::channel(1);
        let (rib_readiness_tx, mut rib_readiness_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_query_tx).with_rib_readiness(rib_readiness_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            reply_to_peer_manager(&mut peer_rx, 0).await;
            let RibReadinessQuery::LocRibCount { reply, .. } =
                rib_readiness_rx.recv().await.expect("RIB readiness query");
            reply
                .send(Err(RibReadinessError::PolicyTransitionStalled))
                .unwrap();
        });

        let error = result.expect_err("stalled transition must fail core readiness");
        assert_eq!(error, CoreReadinessError::RibPolicyTransitionStalled);
        assert_eq!(error.to_string(), "RIB export-policy transition stalled");
        assert!(
            rib_query_rx.try_recv().is_err(),
            "ordinary RIB query lane must remain untouched"
        );
    }

    #[tokio::test]
    async fn snapshot_maps_stalled_selection_release_to_its_own_readiness_error() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_query_tx, mut rib_query_rx) = mpsc::channel(1);
        let (rib_readiness_tx, mut rib_readiness_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_query_tx).with_rib_readiness(rib_readiness_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            reply_to_peer_manager(&mut peer_rx, 0).await;
            let RibReadinessQuery::LocRibCount { reply, .. } =
                rib_readiness_rx.recv().await.expect("RIB readiness query");
            reply
                .send(Err(RibReadinessError::SelectionReleaseStalled))
                .unwrap();
        });

        let error = result.expect_err("stalled selection release must fail core readiness");
        assert_eq!(error, CoreReadinessError::RibSelectionReleaseStalled);
        assert_eq!(error.to_string(), "RIB route selection stalled");
        assert!(
            rib_query_rx.try_recv().is_err(),
            "ordinary RIB query lane must remain untouched"
        );
    }

    #[tokio::test]
    async fn snapshot_maps_stalled_peer_teardown_to_its_own_readiness_error() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_query_tx, mut rib_query_rx) = mpsc::channel(1);
        let (rib_readiness_tx, mut rib_readiness_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_query_tx).with_rib_readiness(rib_readiness_tx);
        let (result, ()) = tokio::join!(probe.snapshot(), async {
            reply_to_peer_manager(&mut peer_rx, 0).await;
            let RibReadinessQuery::LocRibCount { reply, .. } =
                rib_readiness_rx.recv().await.unwrap();
            reply
                .send(Err(RibReadinessError::PeerTeardownStalled))
                .unwrap();
        });
        let error = result.expect_err("stalled source teardown must fail readiness");
        assert_eq!(error, CoreReadinessError::RibPeerTeardownStalled);
        assert_eq!(error.to_string(), "RIB peer teardown stalled");
        assert!(
            rib_query_rx.try_recv().is_err(),
            "ordinary RIB query lane remains untouched"
        );
    }

    #[tokio::test]
    async fn check_uses_ping_on_the_ordinary_peer_manager_lane() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let (result, ()) = tokio::join!(
            probe.check(),
            reply_to_core_check(&mut peer_rx, &mut rib_rx, 0)
        );

        result.expect("check should succeed");
    }

    #[tokio::test]
    async fn check_uses_ping_on_the_dedicated_peer_manager_lane() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (readiness_tx, mut readiness_rx) = mpsc::channel(1);
        let (rib_query_tx, mut rib_query_rx) = mpsc::channel(1);
        let (rib_readiness_tx, mut rib_readiness_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_query_tx)
            .with_peer_manager_readiness(readiness_tx)
            .with_rib_readiness(rib_readiness_tx);

        let (result, ()) = tokio::join!(probe.check(), async {
            let query = readiness_rx.recv().await.expect("readiness query");
            let PeerManagerReadinessQuery::Ping { reply } = query else {
                panic!("expected Ping readiness query");
            };
            reply.send(()).unwrap();
            let RibReadinessQuery::LocRibCount { reply, .. } =
                rib_readiness_rx.recv().await.expect("RIB readiness query");
            reply.send(Ok(0)).unwrap();
        });

        result.expect("check should succeed");
        assert!(
            peer_rx.try_recv().is_err(),
            "ordinary peer-manager command lane must remain untouched"
        );
        assert!(
            rib_query_rx.try_recv().is_err(),
            "ordinary RIB query lane must remain untouched"
        );
    }

    #[tokio::test]
    async fn snapshot_fails_when_peer_manager_sender_is_closed() {
        let err = probe_with_closed_peer_manager()
            .snapshot()
            .await
            .expect_err("closed peer manager channel should fail");

        assert_eq!(err, CoreReadinessError::PeerManagerUnavailable);
    }

    #[tokio::test]
    async fn snapshot_fails_when_rib_sender_is_closed() {
        let (probe, _peer_rx) = probe_with_closed_rib();

        // The halves run concurrently: a closed RIB fails the probe without
        // waiting for the peer-manager answer.
        let result = probe.snapshot().await;

        assert_eq!(
            result.expect_err("closed RIB channel should fail"),
            CoreReadinessError::RibUnavailable
        );
    }

    #[tokio::test]
    async fn snapshot_fails_when_peer_manager_drops_reply() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            let command = peer_rx.recv().await.expect("peer manager command");
            let PeerManagerCommand::ActivePeers { reply } = command else {
                panic!("expected ActivePeers command");
            };
            drop(reply);
        });

        assert_eq!(
            result.expect_err("dropped peer reply should fail"),
            CoreReadinessError::PeerManagerDroppedReply
        );
    }

    #[tokio::test]
    async fn snapshot_fails_when_rib_drops_reply() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            reply_to_peer_manager(&mut peer_rx, 0).await;
            let command = rib_rx.recv().await.expect("RIB command");
            let RibUpdate::QueryLocRibCount { reply } = command else {
                panic!("expected QueryLocRibCount command");
            };
            drop(reply);
        });

        assert_eq!(
            result.expect_err("dropped RIB reply should fail"),
            CoreReadinessError::RibDroppedReply
        );
    }

    #[tokio::test]
    async fn gated_probe_fails_without_touching_core_actors() {
        // A recorded availability fault must turn readiness red even
        // though both core actors would answer (nothing replies here and
        // the probe must not need them to).
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let gate = DaemonGate::new();
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone());

        gate.mark_not_ready(DaemonNotReady::RecoveryFence);

        let err = probe
            .check()
            .await
            .expect_err("tripped gate must fail readiness");
        assert_eq!(
            err,
            CoreReadinessError::DaemonUnavailable(DaemonNotReady::RecoveryFence)
        );
        assert_eq!(
            err.to_string(),
            "runtime config settlement requires supervised recovery"
        );
        assert!(
            !gate.is_shutting_down(),
            "a non-shutdown fault must not flip the shutdown admission gate"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn gate_closing_during_actor_queries_prevents_success() {
        for reason in DaemonNotReady::ALL {
            for snapshot in [false, true] {
                let (peer_tx, mut peers) = mpsc::channel(1);
                let (rib_tx, mut rib) = mpsc::channel(1);
                let gate = DaemonGate::new();
                let probe = CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone());
                let request = async {
                    if snapshot {
                        probe.snapshot().await.map(drop)
                    } else {
                        probe.check().await
                    }
                };
                let (result, ()) = tokio::join!(request, async {
                    if snapshot {
                        reply_to_peer_manager(&mut peers, 3).await;
                    } else {
                        reply_to_peer_manager_ping(&mut peers).await;
                    }
                    match reason {
                        DaemonNotReady::ShuttingDown => gate.begin_shutdown(),
                        DaemonNotReady::RecoveryFence => gate.mark_not_ready(reason),
                    }
                    reply_to_rib(&mut rib, 17).await;
                });
                assert_eq!(result, Err(CoreReadinessError::DaemonUnavailable(reason)));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_checks_each_queued_reply_against_the_shared_deadline() {
        for late_peer in [false, true] {
            for late in [false, true] {
                let (peer_tx, mut peers) = mpsc::channel(1);
                let (rib_tx, mut rib) = mpsc::channel(1);
                let probe = CoreReadinessProbe::new(peer_tx, rib_tx);
                let snapshot = probe.snapshot();
                tokio::pin!(snapshot);
                // Poll the first reply on time. Then stop polling the probe
                // until the second reply and (in the late case) timer are ready.
                tokio::select! {
                    biased;
                    result = &mut snapshot => panic!("missing second reply: {result:?}"),
                    () = async {
                        if late_peer {
                            reply_to_rib(&mut rib, 17).await;
                        } else {
                            reply_to_peer_manager(&mut peers, 3).await;
                        }
                        tokio::task::yield_now().await;
                    } => {}
                }
                let elapsed = if late { 201 } else { 199 };
                tokio::time::advance(Duration::from_millis(elapsed)).await;
                if late_peer {
                    reply_to_peer_manager(&mut peers, 3).await;
                } else {
                    reply_to_rib(&mut rib, 17).await;
                }
                let result = snapshot.await;
                if late {
                    let expected = if late_peer {
                        CoreReadinessError::PeerManagerTimedOut
                    } else {
                        CoreReadinessError::RibTimedOut
                    };
                    assert_eq!(result.unwrap_err(), expected);
                } else {
                    let counts = result.unwrap();
                    assert_eq!((counts.active_peers, counts.total_routes), (3, 17));
                }
            }
        }
    }

    #[tokio::test]
    async fn begin_shutdown_turns_readiness_red_and_stops_admission() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let gate = DaemonGate::new();
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone());

        assert!(!gate.is_shutting_down());
        gate.begin_shutdown();

        assert!(gate.is_shutting_down());
        assert_eq!(
            probe.check().await,
            Err(CoreReadinessError::DaemonUnavailable(
                DaemonNotReady::ShuttingDown
            ))
        );
    }

    /// A gRPC server that is down fails readiness only once both actors
    /// have answered, so it cannot hide an actor failure, and it clears
    /// again. It is not a `GetHealth` gate reason, and a latched gate reason
    /// outranks it.
    #[tokio::test]
    async fn grpc_server_down_fails_readiness_only_after_the_actors_answered() {
        let gate = DaemonGate::new();
        gate.set_grpc_server_down(true);
        assert!(gate.grpc_server_down());
        assert_eq!(gate.not_ready_reason(), None);
        assert_eq!(
            CoreReadinessError::GrpcServerDown.to_string(),
            "gRPC server is restarting"
        );
        assert!(core_actor_answered::<()>(&Err(
            CoreReadinessError::GrpcServerDown
        )));

        // An actor that does not answer is the reported failure.
        let (peer_tx, peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        drop(peer_rx);
        let dead_actor = CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone());
        assert_eq!(
            dead_actor.check().await,
            Err(CoreReadinessError::PeerManagerUnavailable)
        );

        // Both actors answer: the gRPC server is what holds readiness red.
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let (rib_tx, mut rib_rx) = mpsc::channel(4);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone());
        let actors = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(command) = peer_rx.recv() => match command {
                        PeerManagerCommand::Ping { reply } => {
                            let _ = reply.send(());
                        }
                        PeerManagerCommand::ActivePeers { reply } => {
                            let _ = reply.send(0);
                        }
                        _ => {}
                    },
                    Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv() => {
                        let _ = reply.send(0);
                    }
                    else => return,
                }
            }
        });
        assert_eq!(probe.check().await, Err(CoreReadinessError::GrpcServerDown));
        assert!(probe.snapshot().await.is_ok(), "GetHealth does not ask");

        gate.set_grpc_server_down(false);
        assert_eq!(probe.check().await, Ok(()));

        gate.set_grpc_server_down(true);
        gate.begin_shutdown();
        assert_eq!(
            probe.check().await,
            Err(CoreReadinessError::DaemonUnavailable(
                DaemonNotReady::ShuttingDown
            ))
        );
        actors.abort();
    }

    /// Gate reasons are distinct `UPPER_SNAKE` codes; `/readyz` shows the
    /// message.
    #[test]
    fn daemon_not_ready_reasons_are_distinct_codes() {
        let reasons: std::collections::BTreeSet<_> =
            DaemonNotReady::ALL.iter().map(|r| r.reason()).collect();
        assert_eq!(reasons.len(), DaemonNotReady::ALL.len());
        for reason in DaemonNotReady::ALL {
            assert!(
                reason
                    .reason()
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b == b'_'),
                "{reason:?}"
            );
            assert_eq!(
                CoreReadinessError::DaemonUnavailable(reason).to_string(),
                reason.message()
            );
        }
    }

    #[test]
    fn first_not_ready_reason_wins() {
        let gate = DaemonGate::new();
        gate.mark_not_ready(DaemonNotReady::RecoveryFence);
        gate.begin_shutdown();
        assert_eq!(
            gate.not_ready_reason(),
            Some(DaemonNotReady::RecoveryFence),
            "the root-cause fault must stay visible across later transitions"
        );
    }

    #[tokio::test]
    async fn ungated_probe_still_probes_core_actors() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(DaemonGate::new());

        let (result, ()) = tokio::join!(
            probe.check(),
            reply_to_core_check(&mut peer_rx, &mut rib_rx, 0)
        );

        result.expect("untripped gate must not affect readiness");
    }

    #[tokio::test]
    async fn snapshot_fails_when_peer_manager_times_out() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let err = probe
            .snapshot()
            .await
            .expect_err("unresponsive peer manager should time out");

        assert_eq!(err, CoreReadinessError::PeerManagerTimedOut);
    }

    #[tokio::test]
    async fn snapshot_fails_when_rib_times_out() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, rib_tx);

        let (result, ()) = tokio::join!(probe.snapshot(), async {
            reply_to_peer_manager(&mut peer_rx, 0).await;
        });

        assert_eq!(
            result.expect_err("unresponsive RIB should time out"),
            CoreReadinessError::RibTimedOut
        );
    }

    #[tokio::test]
    async fn snapshot_fails_when_dedicated_peer_manager_readiness_lane_is_closed() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(1);
        drop(readiness_rx);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let probe =
            CoreReadinessProbe::new(peer_tx, rib_tx).with_peer_manager_readiness(readiness_tx);

        assert_eq!(
            probe.snapshot().await.unwrap_err(),
            CoreReadinessError::PeerManagerUnavailable
        );
    }

    #[tokio::test]
    async fn zero_deadline_liveness_and_rib_stalled_report_timeouts() {
        let (probe, _readiness_rx, _rib_readiness_rx) = liveness_probe();
        assert_eq!(
            probe.check_liveness(Duration::ZERO).await,
            Err(CoreReadinessError::PeerManagerTimedOut)
        );
        assert_eq!(
            probe.rib_stalled(Duration::ZERO).await,
            Err(CoreReadinessError::RibTimedOut)
        );
    }
}
