use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use crate::actor_read::{peer_manager_read, rib_manager_read};
use crate::audit::set_request_target;
use crate::authz::AuthTier;
use crate::health_probe::{CoreReadinessError, CoreReadinessProbe, DaemonGate};
use crate::neighbor_observation::RIB_SNAPSHOT_TIMEOUT;
use crate::peer_types::{PeerInfo, PeerManagerCommand, PeerManagerReadinessQuery};
use crate::proto;
use crate::server::read_only_rejection;
use rustbgpd_rib::{RibReadinessQuery, RibUpdate};
use rustbgpd_telemetry::BgpMetrics;

/// MRT trigger channel type.
pub type MrtTriggerTx = mpsc::Sender<oneshot::Sender<Result<PathBuf, String>>>;

/// Server-side bound for an on-demand `TriggerMrtDump` RPC across both
/// queueing into the MRT manager and awaiting dump completion. On expiry,
/// dropping the oneshot receiver signals `MrtManager` to cancel an unfinished
/// queued or in-flight dump (an already-published file stays committed).
pub const MRT_DUMP_TIMEOUT: Duration = Duration::from_mins(30);

/// How long a prepared restart waits for its SIGTERM or SIGINT.
const PREPARED_RESTART_WINDOW: Duration = Duration::from_mins(5);

/// How long a preparation waits for the disk, as the stop does.
const RESTART_MARKER_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Daemon lifecycle and observability service.
///
/// `GetHealth` returns uptime, peer count, and route count.
/// `GetMetrics` returns Prometheus text exposition.
/// `Shutdown` triggers coordinated daemon shutdown via a watch channel.
/// `PrepareRestart` prepares the next signal stop as a planned restart.
pub struct ControlService {
    max_tier: AuthTier,
    start_time: tokio::time::Instant,
    metrics: BgpMetrics,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    peer_mgr_readiness_tx: Option<mpsc::Sender<PeerManagerReadinessQuery>>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    rib_readiness_tx: Option<mpsc::Sender<RibReadinessQuery>>,
    vrf_ribs: crate::rib_service::VrfRibs,
    gate: Option<DaemonGate>,
    shutdown_tx: watch::Sender<bool>,
    mrt_trigger_tx: Option<MrtTriggerTx>,
    incarnation: u64,
}

impl ControlService {
    /// Create a new `ControlService`.
    ///
    /// `shutdown_tx` is set to `true` by the first `Shutdown` RPC call to
    /// trigger coordinated daemon exit.
    pub fn new(
        max_tier: AuthTier,
        start_time: tokio::time::Instant,
        metrics: BgpMetrics,
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        rib_query_tx: mpsc::Sender<RibUpdate>,
        shutdown_tx: watch::Sender<bool>,
        mrt_trigger_tx: Option<MrtTriggerTx>,
    ) -> Self {
        Self {
            max_tier,
            start_time,
            metrics,
            peer_mgr_tx,
            peer_mgr_readiness_tx: None,
            rib_query_tx,
            rib_readiness_tx: None,
            vrf_ribs: crate::rib_service::VrfRibs::default(),
            gate: None,
            shutdown_tx,
            mrt_trigger_tx,
            incarnation: 0,
        }
    }

    /// Answer `CheckLiveness` with this process's incarnation, the value the
    /// injection lease table drew at start (`InjectionLeases::incarnation`).
    /// Without it the field stays zero, as from a server that predates it.
    #[must_use]
    pub fn with_incarnation(mut self, incarnation: u64) -> Self {
        self.incarnation = incarnation;
        self
    }

    /// Route health snapshots through the peer manager's read-only readiness
    /// lane while retaining the ordinary sender as the health fallback.
    #[must_use]
    pub fn with_peer_manager_readiness(
        mut self,
        peer_mgr_readiness_tx: mpsc::Sender<PeerManagerReadinessQuery>,
    ) -> Self {
        self.peer_mgr_readiness_tx = Some(peer_mgr_readiness_tx);
        self
    }

    /// Route health snapshots through the RIB actor's dedicated type-narrow
    /// readiness lane.
    #[must_use]
    pub fn with_rib_readiness(mut self, rib_readiness_tx: mpsc::Sender<RibReadinessQuery>) -> Self {
        self.rib_readiness_tx = Some(rib_readiness_tx);
        self
    }

    /// Include per-VRF route counts in health snapshots.
    #[must_use]
    pub fn with_vrf_ribs(mut self, vrf_ribs: crate::rib_service::VrfRibs) -> Self {
        self.vrf_ribs = vrf_ribs;
        self
    }

    /// Consult the process-wide [`DaemonGate`] on `GetHealth`, as `/readyz`
    /// does: while the gate holds readiness red (coordinated shutdown, the
    /// settlement recovery fence), `GetHealth` fails without probing the
    /// core actors.
    #[must_use]
    pub fn with_gate(mut self, gate: DaemonGate) -> Self {
        self.gate = Some(gate);
        self
    }
}

/// `GetHealth` status for a failed core snapshot. A missed probe deadline is
/// `UNAVAILABLE`. The miss may be transient (an actor busy, for example while
/// a reload settles) or persistent (a wedged actor), so a caller may retry
/// once and should treat a repeated miss as a failure. A closed actor
/// channel, a dropped reply, or a stalled export-policy transition or
/// selection release stays `INTERNAL`.
///
/// A daemon-gate fault is `UNAVAILABLE` with a `google.rpc.ErrorInfo` detail
/// (domain `rustbgpd`) whose reason is [`DaemonNotReady::reason`]; it lasts
/// until the process exits, so a retry does not help.
///
/// [`DaemonNotReady::reason`]: crate::health_probe::DaemonNotReady::reason
fn health_probe_status(error: CoreReadinessError) -> Status {
    match error {
        CoreReadinessError::DaemonUnavailable(gate) => gate.status(),
        CoreReadinessError::PeerManagerTimedOut | CoreReadinessError::RibTimedOut => {
            Status::unavailable(error.to_string())
        }
        _ => Status::internal(error.to_string()),
    }
}

fn prepared_restart_neighbor(peer: &PeerInfo) -> proto::PreparedRestartNeighbor {
    let close = peer.negotiated_session.as_ref().map_or(
        rustbgpd_transport::PreparedRestartClose {
            reason: if peer.stale {
                "the session did not answer"
            } else {
                "not established"
            },
            ..Default::default()
        },
        |session| session.prepared_restart,
    );
    proto::PreparedRestartNeighbor {
        address: peer.address.to_string(),
        interface: peer.interface.clone().unwrap_or_default(),
        without_notification: close.without_notification,
        keeps_routes_seconds: close.keeps_routes_for.as_secs(),
        reason: close.reason.to_owned(),
        is_dynamic: Some(peer.is_dynamic),
        kernel_routes: Some(close.kernel_routes),
        vrf: peer.vrf.as_deref().map(Into::into),
    }
}

/// Without its restart marker a prepared stop sends every neighbor a Cease.
async fn check_restart_marker(gate: &DaemonGate) -> Result<(), Status> {
    let unavailable = || Status::unavailable("this server cannot prepare a restart");
    let check = gate.restart_marker_check().ok_or_else(unavailable)?;
    let (reply, answer) = oneshot::channel();
    tokio::time::timeout(RESTART_MARKER_CHECK_TIMEOUT, async {
        check.send(reply).await.map_err(|_| unavailable())?;
        answer.await.map_err(|_| unavailable())
    })
    .await
    .unwrap_or_else(|_| {
        Ok(Err(
            "took too long to write: check the disk of the state directory".to_owned(),
        ))
    })?
    .map_err(|error| {
        Status::failed_precondition(format!(
            "the restart marker {error}; a restart now would lose routes, so no restart is prepared"
        ))
    })
}

impl ControlService {
    /// The checks of `PrepareRestart`: what a prepared stop does with each
    /// neighbor, or why no restart can be prepared now.
    async fn check_prepare_restart(
        &self,
        gate: &DaemonGate,
    ) -> Result<Vec<proto::PreparedRestartNeighbor>, Status> {
        let recovery = tokio::time::timeout(
            RIB_SNAPSHOT_TIMEOUT,
            rib_manager_read(&self.rib_query_tx, |reply| {
                RibUpdate::QueryRestartRecovery { reply }
            }),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("RIB read timed out; no restart is prepared"))??;
        if let Some(waiting) = recovery {
            return Err(Status::failed_precondition(format!(
                "the last start is not finished: {waiting}; a restart now would lose routes, so no restart is prepared"
            )));
        }
        check_restart_marker(gate).await?;
        let mut peers = peer_manager_read(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::ListPeers { reply }
        })
        .await?;
        peers.sort_by(|a, b| {
            (a.address, &a.interface, &a.vrf).cmp(&(b.address, &b.interface, &b.vrf))
        });
        Ok(peers.iter().map(prepared_restart_neighbor).collect())
    }
}

#[tonic::async_trait]
impl proto::control_service_server::ControlService for ControlService {
    async fn check_liveness(
        &self,
        _request: Request<proto::CheckLivenessRequest>,
    ) -> Result<Response<proto::CheckLivenessResponse>, Status> {
        Ok(Response::new(proto::CheckLivenessResponse {
            incarnation: self.incarnation,
        }))
    }

    async fn get_health(
        &self,
        _request: Request<proto::HealthRequest>,
    ) -> Result<Response<proto::HealthResponse>, Status> {
        let uptime = self.start_time.elapsed().as_secs();

        let mut probe =
            CoreReadinessProbe::new(self.peer_mgr_tx.clone(), self.rib_query_tx.clone())
                .with_vrf_ribs(self.vrf_ribs.clone());
        if let Some(readiness_tx) = &self.peer_mgr_readiness_tx {
            probe = probe.with_peer_manager_readiness(readiness_tx.clone());
        }
        if let Some(readiness_tx) = &self.rib_readiness_tx {
            probe = probe.with_rib_readiness(readiness_tx.clone());
        }
        if let Some(gate) = &self.gate {
            probe = probe.with_gate(gate.clone());
        }
        let snapshot = probe.snapshot().await.map_err(health_probe_status)?;

        Ok(Response::new(proto::HealthResponse {
            healthy: true,
            uptime_seconds: uptime,
            active_peers: u32::try_from(snapshot.active_peers).unwrap_or(u32::MAX),
            total_routes: u32::try_from(snapshot.total_routes).unwrap_or(u32::MAX),
            vrf_routes: snapshot.vrf_routes,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            fib_tables_error: self
                .gate
                .as_ref()
                .and_then(DaemonGate::fib_tables_error)
                .unwrap_or_default(),
        }))
    }

    async fn get_metrics(
        &self,
        _request: Request<proto::MetricsRequest>,
    ) -> Result<Response<proto::MetricsResponse>, Status> {
        let text = crate::metrics_render::render_text(&self.metrics)
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::TimedOut => Status::deadline_exceeded(e.to_string()),
                _ => Status::internal(format!("metrics encoding error: {e}")),
            })?;

        Ok(Response::new(proto::MetricsResponse {
            prometheus_text: text,
        }))
    }

    async fn prepare_restart(
        &self,
        request: Request<proto::PrepareRestartRequest>,
    ) -> Result<Response<proto::PrepareRestartResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        set_request_target(&request, &[("cancel", &request.get_ref().cancel)]);
        let gate = self
            .gate
            .as_ref()
            .ok_or_else(|| Status::unavailable("this server cannot prepare a restart"))?;
        if request.into_inner().cancel {
            if gate.take_prepared_restart() {
                info!("prepared restart canceled; the next stop sends every neighbor a Cease");
            }
            return Ok(Response::new(proto::PrepareRestartResponse::default()));
        }
        let request = gate.begin_prepare_restart();
        let neighbors = self.check_prepare_restart(gate).await;
        // A request that failed its checks must not speak for a later one.
        let current = if neighbors.is_ok() {
            gate.prepare_restart(request, PREPARED_RESTART_WINDOW)
        } else {
            gate.is_latest_prepare_request(request)
        };
        if !current {
            return Err(if gate.is_shutting_down() {
                Status::failed_precondition("the daemon is shutting down")
            } else {
                Status::aborted("a later prepare-restart or cancel replaced this request")
            });
        }
        let neighbors = neighbors?;
        warn!(
            valid_seconds = PREPARED_RESTART_WINDOW.as_secs(),
            without_notification = neighbors.iter().filter(|n| n.without_notification).count(),
            "restart prepared: the next SIGTERM or SIGINT closes these neighbors without a NOTIFICATION"
        );
        Ok(Response::new(proto::PrepareRestartResponse {
            valid_seconds: u32::try_from(PREPARED_RESTART_WINDOW.as_secs()).unwrap_or(u32::MAX),
            neighbors,
        }))
    }

    async fn shutdown(
        &self,
        request: Request<proto::ShutdownRequest>,
    ) -> Result<Response<proto::ShutdownResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        // The reason is free text: the audit record says only that one was given.
        let reason_present = !request.get_ref().reason.is_empty();
        set_request_target(&request, &[("reason_present", &reason_present)]);
        let reason = request.into_inner().reason;
        info!(reason = %reason, "shutdown requested via gRPC");

        let _ = self.shutdown_tx.send(true);

        Ok(Response::new(proto::ShutdownResponse {}))
    }

    async fn trigger_mrt_dump(
        &self,
        request: Request<proto::TriggerMrtDumpRequest>,
    ) -> Result<Response<proto::TriggerMrtDumpResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        set_request_target(&request, &[("request", &"empty")]);
        let trigger_tx = self
            .mrt_trigger_tx
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("MRT export is not configured"))?;

        let (reply_tx, reply_rx) = oneshot::channel();
        let result = tokio::time::timeout(MRT_DUMP_TIMEOUT, async {
            trigger_tx
                .send(reply_tx)
                .await
                .map_err(|_| Status::unavailable("MRT manager unavailable"))?;
            reply_rx
                .await
                .map_err(|_| Status::internal("MRT manager dropped reply"))
        })
        .await
        .map_err(|_| Status::deadline_exceeded("MRT dump timed out"))??;

        match result {
            Ok(path) => Ok(Response::new(proto::TriggerMrtDumpResponse {
                file_path: path.to_string_lossy().to_string(),
            })),
            Err(e) => Err(Status::internal(format!("MRT dump failed: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::control_service_server::ControlService as _;

    fn make_service() -> ControlService {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let metrics = BgpMetrics::new();
        ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            metrics,
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        )
    }

    #[tokio::test]
    async fn liveness_succeeds_with_closed_actor_channels() {
        let svc = make_service().with_incarnation(0x0123_4567_89ab_cdef);
        let response = svc
            .check_liveness(Request::new(proto::CheckLivenessRequest {}))
            .await
            .unwrap()
            .into_inner();
        // The incarnation and nothing else.
        assert_eq!(
            response,
            proto::CheckLivenessResponse {
                incarnation: 0x0123_4567_89ab_cdef
            }
        );
        assert!(
            svc.get_health(Request::new(proto::HealthRequest {}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn get_metrics_succeeds() {
        let svc = make_service();
        let resp = svc
            .get_metrics(Request::new(proto::MetricsRequest {}))
            .await
            .unwrap()
            .into_inner();
        // Response is valid UTF-8 prometheus text (may be empty if no samples)
        assert!(resp.prometheus_text.is_ascii());
    }

    #[tokio::test(start_paused = true)]
    async fn get_metrics_behind_held_render_returns_deadline_exceeded() {
        let svc = make_service();
        let held = svc.metrics.render_slot().acquire().await.unwrap();
        let status = svc
            .get_metrics(Request::new(proto::MetricsRequest {}))
            .await
            .unwrap_err();
        drop(held);
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded, "{status}");
    }

    #[tokio::test]
    async fn shutdown_signals_watch_without_peer_manager_command() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        peer_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let metrics = BgpMetrics::new();
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            metrics,
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );

        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            svc.shutdown(Request::new(proto::ShutdownRequest {
                reason: "test".into(),
            })),
        )
        .await
        .expect("Shutdown RPC blocked on a full PeerManager channel");
        assert!(resp.is_ok());
        assert!(
            shutdown_rx
                .has_changed()
                .expect("shutdown watch sender remains open")
        );
        assert!(*shutdown_rx.borrow_and_update());
        assert!(matches!(
            peer_rx.recv().await,
            Some(PeerManagerCommand::Shutdown)
        ));
        tokio::task::yield_now().await;
        assert!(matches!(
            peer_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn shutdown_body_is_synchronous_and_watch_only() {
        let source = include_str!("control_service.rs");
        let body = source
            .split_once("    async fn shutdown(")
            .unwrap()
            .1
            .split_once("    async fn trigger_mrt_dump(")
            .unwrap()
            .0;
        let signal = body.find("self.shutdown_tx.send(true)").unwrap();
        let response = body.find("Ok(Response::new").unwrap();
        assert!(signal < response);
        assert!(!body.contains("tokio::spawn"));
        assert!(!body.contains("PeerManagerCommand::Shutdown"));
    }

    /// A gate whose restart-marker checks all get `answer`; `None` never answers.
    fn gate_with_marker_check(answer: Option<Result<(), String>>) -> DaemonGate {
        let gate = DaemonGate::new();
        let (check, mut checks) = mpsc::channel::<oneshot::Sender<_>>(1);
        gate.set_restart_marker_check(check);
        tokio::spawn(async move {
            while let Some(reply) = checks.recv().await {
                match &answer {
                    Some(answer) => reply.send(answer.clone()).unwrap(),
                    None => std::future::pending().await,
                }
            }
        });
        gate
    }

    /// Call `PrepareRestart` with actors that answer `recovery` and `peers`.
    async fn prepare_restart(
        gate: &DaemonGate,
        max_tier: AuthTier,
        cancel: bool,
        recovery: Option<&str>,
        peers: Vec<PeerInfo>,
    ) -> Result<proto::PrepareRestartResponse, Status> {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let svc = ControlService::new(
            max_tier,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        )
        .with_gate(gate.clone());
        let recovery = recovery.map(str::to_owned);
        let actors = async move {
            if let Some(RibUpdate::QueryRestartRecovery { reply }) = rib_rx.recv().await {
                reply.send(recovery).unwrap();
            }
            if let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await {
                assert!(reply.send(peers).is_ok());
            }
            std::future::pending::<()>().await;
        };
        let request = Request::new(proto::PrepareRestartRequest { cancel });
        tokio::select! {
            response = svc.prepare_restart(request) => response.map(Response::into_inner),
            () = actors => unreachable!(),
        }
    }

    #[tokio::test]
    async fn prepare_restart_reports_each_neighbor_and_prepares_one_stop() {
        let mut keeps = crate::test_support::peer_info("192.0.2.1".parse().unwrap());
        let mut session = crate::test_support::negotiated_session("192.0.2.254", None);
        session.prepared_restart = rustbgpd_transport::PreparedRestartClose {
            without_notification: true,
            keeps_routes_for: Duration::from_mins(2),
            reason: "graceful restart",
            kernel_routes: true,
        };
        keeps.negotiated_session = Some(session);
        keeps.is_dynamic = true;
        let mut down = crate::test_support::peer_info("fe80::2".parse().unwrap());
        down.interface = Some("eth1".to_owned());
        down.negotiated_session = None;
        let mut stale = crate::test_support::peer_info("192.0.2.3".parse().unwrap());
        stale.negotiated_session = None;
        stale.stale = true;
        stale.vrf = Some("blue".into());

        let gate = gate_with_marker_check(Some(Ok(())));
        let peers = vec![keeps, down, stale];
        let response = prepare_restart(&gate, AuthTier::OperatorOnly, false, None, peers)
            .await
            .unwrap();
        assert_eq!(response.valid_seconds, 300);
        let in_blue = |n: &proto::PreparedRestartNeighbor| n.vrf() == "blue";
        assert_eq!(response.neighbors.iter().filter(|n| in_blue(n)).count(), 1);
        assert!(response.neighbors[0].vrf.is_none());
        let rows: Vec<_> = response
            .neighbors
            .iter()
            .map(|n| {
                (
                    n.address.as_str(),
                    n.interface.as_str(),
                    n.without_notification,
                    n.keeps_routes_seconds,
                    n.reason.as_str(),
                    n.is_dynamic,
                    n.kernel_routes,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (
                    "192.0.2.1",
                    "",
                    true,
                    120,
                    "graceful restart",
                    Some(true),
                    Some(true)
                ),
                (
                    "192.0.2.3",
                    "",
                    false,
                    0,
                    "the session did not answer",
                    Some(false),
                    Some(false)
                ),
                (
                    "fe80::2",
                    "eth1",
                    false,
                    0,
                    "not established",
                    Some(false),
                    Some(false)
                ),
            ]
        );
        assert!(gate.take_prepared_restart());
        assert!(!gate.take_prepared_restart(), "one stop only");
    }

    #[tokio::test]
    async fn prepare_restart_that_is_refused_or_canceled_prepares_nothing() {
        let operator = AuthTier::OperatorOnly;
        let gate = gate_with_marker_check(Some(Ok(())));
        let waiting = Some("still waiting");
        // A refused request ends the earlier preparation too.
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), PREPARED_RESTART_WINDOW));
        let status = prepare_restart(&gate, operator, false, waiting, Vec::new())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains("still waiting"), "{status}");
        assert!(
            status.message().contains("no restart is prepared"),
            "{status}"
        );
        assert!(!gate.take_prepared_restart());

        // A caller without the right to prepare can't end one either.
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), PREPARED_RESTART_WINDOW));
        let status = prepare_restart(&gate, AuthTier::SensitiveRead, false, None, Vec::new())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert!(gate.take_prepared_restart());

        assert!(gate.prepare_restart(gate.begin_prepare_restart(), PREPARED_RESTART_WINDOW));
        let response = prepare_restart(&gate, operator, true, waiting, Vec::new())
            .await
            .unwrap();
        assert_eq!(response, proto::PrepareRestartResponse::default());
        assert!(!gate.take_prepared_restart());

        gate.begin_shutdown();
        let status = prepare_restart(&gate, operator, false, None, Vec::new())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(!gate.take_prepared_restart());
    }

    /// A request still waiting for the RIB must not undo a later cancel or a
    /// later request, and must not say that no restart is prepared when a
    /// later one prepared it.
    #[tokio::test]
    async fn a_slow_prepare_restart_does_not_undo_a_later_request() {
        let waiting = Some("still waiting");
        // The later request (cancel, RIB answer, whether it prepares), and the
        // RIB answer to the slow one.
        for (cancel, later_answer, prepares, slow_answer) in [
            (true, None, false, None),
            (false, waiting, false, None),
            (false, None, true, None),
            (false, None, true, waiting),
        ] {
            let case = format!("{cancel} {later_answer:?} {slow_answer:?}");
            let gate = gate_with_marker_check(Some(Ok(())));
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let (shutdown_tx, _shutdown_rx) = watch::channel(false);
            let svc = ControlService::new(
                AuthTier::OperatorOnly,
                tokio::time::Instant::now(),
                BgpMetrics::new(),
                peer_tx,
                rib_tx,
                shutdown_tx,
                None,
            )
            .with_gate(gate.clone());
            let slow =
                svc.prepare_restart(Request::new(proto::PrepareRestartRequest { cancel: false }));
            let later = async {
                let Some(RibUpdate::QueryRestartRecovery { reply }) = rib_rx.recv().await else {
                    panic!("the slow request asks the RIB");
                };
                let operator = AuthTier::OperatorOnly;
                let later = prepare_restart(&gate, operator, cancel, later_answer, Vec::new());
                assert_eq!(later.await.is_ok(), cancel || prepares, "{case}");
                reply.send(slow_answer.map(str::to_owned)).unwrap();
                if slow_answer.is_some() {
                    return;
                }
                let Some(PeerManagerCommand::ListPeers { reply }) = peer_rx.recv().await else {
                    panic!("the slow request asks for the neighbors");
                };
                assert!(reply.send(Vec::new()).is_ok());
            };
            let (slow, ()) = tokio::join!(slow, later);
            assert_eq!(slow.unwrap_err().code(), tonic::Code::Aborted, "{case}");
            assert_eq!(gate.take_prepared_restart(), prepares, "{case}");
        }
    }

    /// A stop that can't write its marker sends every neighbor a Cease, so
    /// nothing is prepared, also not by an earlier call. A cancel needs no disk.
    #[tokio::test(start_paused = true)]
    async fn prepare_restart_needs_a_writable_restart_marker() {
        let operator = AuthTier::OperatorOnly;
        let full = "gr-restart.toml cannot be written: No space left on device".to_owned();
        for (answer, text) in [
            (Some(Err(full.clone())), full.as_str()),
            (None, "took too long"),
        ] {
            let gate = gate_with_marker_check(answer);
            // The second call waits behind the first check that never ends.
            for _ in 0..2 {
                assert!(
                    gate.prepare_restart(gate.begin_prepare_restart(), Duration::from_hours(1))
                );
                let began = tokio::time::Instant::now();
                let status = prepare_restart(&gate, operator, false, None, Vec::new())
                    .await
                    .unwrap_err();
                assert_eq!(status.code(), tonic::Code::FailedPrecondition);
                assert!(status.message().contains(text), "{status}");
                assert!(
                    status.message().contains("no restart is prepared"),
                    "{status}"
                );
                assert!(began.elapsed() <= RESTART_MARKER_CHECK_TIMEOUT + Duration::from_secs(1));
                assert!(!gate.take_prepared_restart());
            }
            assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::from_hours(1)));
            prepare_restart(&gate, operator, true, None, Vec::new())
                .await
                .unwrap();
            assert!(!gate.take_prepared_restart());
        }
    }

    /// The RIB takes the question and never answers.
    #[tokio::test(start_paused = true)]
    async fn prepare_restart_that_times_out_ends_the_earlier_preparation() {
        let gate = DaemonGate::new();
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), PREPARED_RESTART_WINDOW));
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        )
        .with_gate(gate.clone());
        let status = svc
            .prepare_restart(Request::new(proto::PrepareRestartRequest { cancel: false }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
        assert!(!gate.take_prepared_restart());
    }

    #[tokio::test]
    async fn shutdown_rejected_on_read_only_listener() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let metrics = BgpMetrics::new();
        let svc = ControlService::new(
            AuthTier::SensitiveRead,
            tokio::time::Instant::now(),
            metrics,
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );

        let err = svc
            .shutdown(Request::new(proto::ShutdownRequest {
                reason: "test".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn trigger_mrt_dump_rejected_on_read_only_listener() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let metrics = BgpMetrics::new();
        let svc = ControlService::new(
            AuthTier::SensitiveRead,
            tokio::time::Instant::now(),
            metrics,
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );

        let err = svc
            .trigger_mrt_dump(Request::new(proto::TriggerMrtDumpRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    /// Load-bearing: a closed MRT trigger channel means the dump was never
    /// requested, which the documented status contract reports as
    /// `UNAVAILABLE`; only a reply lost after acceptance stays `INTERNAL`.
    #[tokio::test]
    async fn trigger_mrt_dump_send_failure_is_unavailable() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (mrt_tx, mrt_rx) = mpsc::channel(1);
        drop(mrt_rx);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            Some(mrt_tx),
        );

        let err = svc
            .trigger_mrt_dump(Request::new(proto::TriggerMrtDumpRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(err.message(), "MRT manager unavailable");
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_mrt_dump_times_out_when_manager_stalls_reply() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (mrt_tx, mut mrt_rx) = mpsc::channel(1);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            Some(mrt_tx),
        );

        let manager = tokio::spawn(async move {
            let mut reply_tx = mrt_rx.recv().await.expect("dump trigger received");
            reply_tx.closed().await;
            assert!(reply_tx.is_closed());
        });

        let start = tokio::time::Instant::now();
        let err = svc
            .trigger_mrt_dump(Request::new(proto::TriggerMrtDumpRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::DeadlineExceeded);
        assert_eq!(err.message(), "MRT dump timed out");
        assert_eq!(start.elapsed(), MRT_DUMP_TIMEOUT);
        manager.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn trigger_mrt_dump_times_out_when_trigger_queue_is_full() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (mrt_tx, _mrt_rx) = mpsc::channel(1);
        let (blocker_tx, _blocker_rx) = oneshot::channel();
        mrt_tx.try_send(blocker_tx).unwrap();
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            Some(mrt_tx),
        );

        let start = tokio::time::Instant::now();
        let err = svc
            .trigger_mrt_dump(Request::new(proto::TriggerMrtDumpRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::DeadlineExceeded);
        assert_eq!(err.message(), "MRT dump timed out");
        assert_eq!(start.elapsed(), MRT_DUMP_TIMEOUT);
    }

    /// Paused clock: the readiness deadline advances only when the runtime is
    /// idle, so ready responders always answer first, however the host
    /// schedules this thread.
    #[tokio::test(start_paused = true)]
    async fn get_health_reports_the_peer_manager_active_peer_count() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let metrics = BgpMetrics::new();
        let gate = DaemonGate::new();
        gate.set_fib_tables_error(Some("no CAP_NET_ADMIN".to_string()));
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            metrics,
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        )
        .with_gate(gate);
        let ribs = crate::rib_service::VrfRibs::default();
        let svc = svc.with_vrf_ribs(ribs.clone());
        // Include zero, nonzero and one unanswered VRF. A late join must be
        // visible, and its failed probe must not fail the global snapshot.
        let mut wedged = None;
        for (name, count) in [("red", Some(7)), ("blue", Some(0)), ("green", None)] {
            let (readiness, mut requests) = mpsc::channel(1);
            ribs.insert(
                name.into(),
                crate::rib_service::VrfRibLanes {
                    readiness,
                    queries: mpsc::channel(1).0,
                    summaries: mpsc::channel(1).0,
                    fib: std::sync::Arc::default(),
                },
            );
            if let Some(count) = count {
                tokio::spawn(async move {
                    let RibReadinessQuery::LocRibCount { reply, .. } =
                        requests.recv().await.unwrap();
                    reply.send(Ok(count)).unwrap();
                });
            } else {
                wedged = Some(requests);
            }
        }

        // The peer manager counts Established sessions itself; GetHealth
        // reports that count and never lists peers.
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                let PeerManagerCommand::ActivePeers { reply } = command else {
                    panic!("GetHealth must ask only for the active-peer count");
                };
                reply.send(1).unwrap();
            }
        });

        tokio::spawn(async move {
            while let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await {
                reply.send(42).unwrap();
            }
        });

        let resp = svc
            .get_health(Request::new(proto::HealthRequest {}))
            .await
            .unwrap()
            .into_inner();

        // A kernel table that cannot work is named and is no BGP fault.
        assert!(resp.healthy);
        assert_eq!(resp.fib_tables_error, "no CAP_NET_ADMIN");
        assert_eq!(resp.active_peers, 1, "active_peers from the peer manager");
        assert_eq!(resp.total_routes, 42, "total_routes from Loc-RIB");
        assert_eq!(
            resp.vrf_routes
                .iter()
                .map(|v| (v.name.as_str(), v.total_routes))
                .collect::<Vec<_>>(),
            [("blue", Some(0)), ("green", None), ("red", Some(7))]
        );
        assert_eq!(wedged.unwrap().len(), 1);

        // A parked RIB can still be alive. Its row must vanish, not become
        // an unavailable count or a stale zero on this same service.
        for name in ["red", "green", "blue"] {
            ribs.remove(name);
        }
        let global = svc
            .get_health(Request::new(proto::HealthRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(global.vrf_routes, Vec::<proto::VrfRouteCount>::new());
        assert_eq!(global.total_routes, 42);
    }

    #[tokio::test(start_paused = true)]
    async fn get_health_times_out_when_peer_manager_is_wedged() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let metrics = BgpMetrics::new();
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            metrics,
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );

        let err = tokio::time::timeout(
            crate::health_probe::CORE_READINESS_DEADLINE + std::time::Duration::from_secs(1),
            svc.get_health(Request::new(proto::HealthRequest {})),
        )
        .await
        .expect("GetHealth should return after the readiness deadline")
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(
            err.message(),
            "peer manager probe timed out (200ms deadline)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn get_health_rib_deadline_miss_is_unavailable() {
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );
        tokio::spawn(async move {
            if let Some(PeerManagerCommand::ActivePeers { reply }) = peer_rx.recv().await {
                let _ = reply.send(0);
            }
        });

        let err = svc
            .get_health(Request::new(proto::HealthRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(
            err.message(),
            "RIB manager probe timed out (200ms deadline)"
        );
    }

    #[tokio::test]
    async fn get_health_dead_or_dropping_actor_stays_internal() {
        // Closed peer-manager channel: the actor is gone, not busy.
        let (peer_tx, peer_rx) = mpsc::channel(16);
        drop(peer_rx);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );
        let err = svc
            .get_health(Request::new(proto::HealthRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(err.message(), "peer manager unavailable");

        // Dropped RIB reply after a successful peer-manager count.
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            None,
        );
        tokio::spawn(async move {
            if let Some(PeerManagerCommand::ActivePeers { reply }) = peer_rx.recv().await {
                let _ = reply.send(0);
            }
        });
        tokio::spawn(async move {
            if let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await {
                drop(reply);
            }
        });
        let err = svc
            .get_health(Request::new(proto::HealthRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(err.message(), "RIB manager dropped reply");
    }

    /// The `google.rpc.ErrorInfo` reason of a `GetHealth` status, decoded as
    /// a client reads the `grpc-status-details-bin` trailer.
    fn error_info_reason(status: &Status) -> Option<String> {
        use prost::Message as _;
        let details = crate::injection_service::RpcStatus::decode(status.details()).ok()?;
        let [any] = details.details.as_slice() else {
            return None;
        };
        assert_eq!(any.type_url, "type.googleapis.com/google.rpc.ErrorInfo");
        let info = crate::injection_service::ErrorInfo::decode(any.value.as_slice()).ok()?;
        assert_eq!(info.domain, "rustbgpd");
        Some(info.reason)
    }

    /// `GetHealth` follows the daemon gate as `/readyz` does: shutdown and
    /// the recovery fence (which also begins shutdown, keeping its own
    /// reason) are `UNAVAILABLE` with the gate's reason, without asking the
    /// core actors. Closed actor channels make an ungated answer `INTERNAL`.
    #[tokio::test]
    async fn get_health_reports_each_daemon_gate_fault() {
        use crate::health_probe::DaemonNotReady;
        let shutdown = DaemonGate::new();
        shutdown.begin_shutdown();
        let fence = DaemonGate::new();
        fence.mark_not_ready(DaemonNotReady::RecoveryFence);
        fence.begin_shutdown();
        for (gate, expected, expected_reason) in [
            (
                shutdown,
                DaemonNotReady::ShuttingDown,
                "DAEMON_SHUTTING_DOWN",
            ),
            (
                fence,
                DaemonNotReady::RecoveryFence,
                "RUNTIME_CONFIG_RECOVERY_FENCE",
            ),
        ] {
            let svc = make_service().with_gate(gate);
            let err = svc
                .get_health(Request::new(proto::HealthRequest {}))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::Unavailable, "{err:?}");
            assert_eq!(err.message(), expected.message());
            assert_eq!(error_info_reason(&err).as_deref(), Some(expected_reason));
        }

        // An untripped gate leaves the core probe in charge.
        let err = make_service()
            .with_gate(DaemonGate::new())
            .get_health(Request::new(proto::HealthRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(err.message(), "peer manager unavailable");
        assert_eq!(error_info_reason(&err), None);
    }

    /// Liveness never consults the gate.
    #[tokio::test]
    async fn liveness_ignores_the_daemon_gate() {
        let gate = DaemonGate::new();
        gate.begin_shutdown();
        let svc = make_service().with_gate(gate).with_incarnation(7);
        let response = svc
            .check_liveness(Request::new(proto::CheckLivenessRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.incarnation, 7);
    }

    #[tokio::test]
    async fn prepare_restart_without_gate_is_unavailable() {
        let svc = make_service();
        let err = svc
            .prepare_restart(Request::new(proto::PrepareRestartRequest { cancel: false }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(err.message(), "this server cannot prepare a restart");
    }

    #[tokio::test]
    async fn trigger_mrt_dump_without_manager_is_failed_precondition() {
        let svc = make_service();
        let err = svc
            .trigger_mrt_dump(Request::new(proto::TriggerMrtDumpRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert_eq!(err.message(), "MRT export is not configured");
    }

    #[tokio::test]
    async fn trigger_mrt_dump_reports_a_dropped_reply_as_internal() {
        let (peer_tx, _peer_rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (mrt_tx, mut mrt_rx) = mpsc::channel(1);
        let svc = ControlService::new(
            AuthTier::OperatorOnly,
            tokio::time::Instant::now(),
            BgpMetrics::new(),
            peer_tx,
            rib_tx,
            shutdown_tx,
            Some(mrt_tx),
        );
        tokio::spawn(async move {
            let Some(reply) = mrt_rx.recv().await else {
                panic!("expected MRT trigger");
            };
            drop(reply);
        });
        let err = svc
            .trigger_mrt_dump(Request::new(proto::TriggerMrtDumpRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(err.message(), "MRT manager dropped reply");
    }

    /// Both production route builders hand the daemon gate to
    /// `ControlService`; a builder without it would report healthy during
    /// shutdown again.
    #[test]
    fn every_production_control_service_carries_the_daemon_gate() {
        let server = include_str!("server.rs");
        let production = &server[..server.find("#[cfg(test)]\nmod tests {").unwrap()];
        let builders: Vec<&str> = production
            .split("ControlService::new(")
            .skip(1)
            .map(|rest| &rest[..rest.find("interceptor.clone()").unwrap()])
            .collect();
        assert_eq!(builders.len(), 2);
        for builder in builders {
            assert!(
                builder.contains(".with_gate(daemon_gate.clone())"),
                "{builder}"
            );
        }
    }
}
