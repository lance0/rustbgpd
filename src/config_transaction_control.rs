//! Binary-owned config transaction apply hook.
//!
//! `ConfigService` lives in the API crate, but committing a transaction needs
//! binary-only state: the FIB reconciler command channel, config persistence,
//! peer-manager validation, and the runtime-config lock shared with SIGHUP.

mod generation;
mod live_policy_impact;

use generation::commit_generation_locked;
use live_policy_impact::commit_live_policy_impact_locked;
#[cfg(test)]
use live_policy_impact::{resolve_live_policy_targets, rollback_live_policy_and_snapshot};

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{Mutex, Semaphore, mpsc, oneshot, watch};

use rustbgpd_api::health_probe::DaemonGate;
use rustbgpd_api::neighbor_observation::PEER_MANAGER_READ_TIMEOUT;
use rustbgpd_api::owner_publication::{
    OWNER_PUBLICATION_TIMEOUT, dispatch_configured_owner_publication,
};
use rustbgpd_api::peer_types::ConfigPersistCommitOutcome;
#[cfg(test)]
use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_api::peer_types::{
    ConfigEvent, ConfigEventPermit, DynamicPeerBounceOutcome, DynamicRangeTarget,
    OwnedHotUpdatePeerOutcome, PeerKey, PeerLifecycleError, PeerManagerCommand,
    PeerManagerNeighborConfig, PeerReconfigureError, RuntimeConfigTransactionPlanError,
    RuntimeConfigTransactionStatus,
};
use rustbgpd_api::peer_types::{
    ConfiguredOwnerPublicationOperation, ConfiguredOwnerPublicationReceipt,
};
use rustbgpd_api::proto;
use rustbgpd_api::runtime_config_settlement::{
    OwnedRuntimeConfigOperation, OwnedRuntimeConfigRequestContext, RuntimeConfigOperationKind,
    RuntimeConfigSettlementPhase, RuntimeConfigSettlementWatchdog,
};
use rustbgpd_api::runtime_config_settlement::{
    RuntimeConfigFenceReason, before_pre_effect_deadline,
};
use rustbgpd_api::server::{
    CONFIG_PERSIST_RESERVE_TIMEOUT, ConfigErrorReason, ConfigHistoryListFn, ConfigMutationGateFn,
    ConfigRollbackFn, ConfigRollbackPreviewFn, ConfigTransactionAbortFn,
    ConfigTransactionApplyContext, ConfigTransactionApplyError, ConfigTransactionApplyFn,
    ConfigTransactionConfirmFn, ConfigTransactionStatusFn, GnmiSetCommitAction, GnmiSetError,
    GnmiSetFn, GnmiSetOutcome, RuntimeConfigCoordinatorClosed, RuntimeConfigCoordinatorPermit,
};
use rustbgpd_api::{MAX_CONFIRM_ID_CHARS, MAX_CONFIRM_TIMEOUT_SECONDS};
use rustbgpd_telemetry::BgpMetrics;
use tracing::{error, info, warn};

use crate::config::{
    AcceptedConfigSnapshot, Config, EffectiveNeighborImpactKind, EvpnActors, Neighbor,
    TRANSACTION_CONFIG_FILE_SECTION, TRANSACTION_DYNAMIC_SECTION, TRANSACTION_FIB_SECTION,
    TRANSACTION_INTERFACE_ONLY_SECTION, TRANSACTION_NEIGHBOR_ADD_SECTION,
    TRANSACTION_NEIGHBOR_DELETE_SECTION, TRANSACTION_NEIGHBOR_MODIFY_SECTION,
    TRANSACTION_PEER_GROUP_CATALOG_SECTION, TRANSACTION_POLICY_DEFINITIONS_SECTION,
    TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION, TRANSACTION_POLICY_LIVE_IMPACT_SECTION,
    TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION, TRANSACTION_SESSION_RESHAPE_SECTION,
    TRANSACTION_SRV6_SECTIONS, describe_neighbor_changes, diff_config_running, diff_config_with,
    diff_neighbors, normalized_discard_path_attributes, transaction_keeps_session,
};
use crate::fib_table_control::{
    FibTableControlDeps, FibTransactionReplaceOutcome, read_current_tables,
    replace_tables_for_transaction, runtime_unavailable_error,
};
use crate::gnmi_set_bridge;
use crate::peer_manager::{
    InternalCommand, PlannedTransactionConfig, TransactionConfigRollbackToken,
    TransactionConfigScope, dynamic_group_changed, reset_sessions_without_route_refresh,
};
use crate::reload::transaction_config_snapshot_accepted;
use rustbgpd_transport::ImportPolicyInstall;

const CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT: Duration = Duration::from_mins(10);
/// How long the confirm-window auto-revert may queue for the coordinator past
/// its deadline before it is reported overdue, and the reminder cadence after
/// that. It is the request-driven acquire bound: the point at which every
/// other caller would have given up with "coordinator busy". Every watched
/// owner is fenced by the 30-minute settlement budget, so an operator sees the
/// first warning and two reminders before the watchdog resolves such a hold.
const AUTO_REVERT_OVERDUE_INTERVAL: Duration = CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT;
const DEFAULT_CONFIRM_TIMEOUT_SECONDS: u32 = 600;

/// Tells an operator that the accepted BMP configuration is live while the
/// collector switch continues in the background. Confirmation records keep this
/// text after the switch ends, so it speaks of the moment it was written.
const BMP_SWITCH_PENDING_NOTE: &str =
    "BMP collector switch had not finished at this point; see bmp_switch_pending.";

#[derive(Clone)]
pub struct ConfigTransactionController {
    deps: Arc<FibTableControlDeps>,
    metrics: BgpMetrics,
    state: Arc<Mutex<ConfirmedState>>,
    accepted_rx: Option<watch::Receiver<Arc<AcceptedConfigSnapshot>>>,
    /// EVPN actors the daemon started with, for diff classification.
    evpn_actors: Option<EvpnActors>,
    peer_mgr_internal_tx: Option<mpsc::Sender<InternalCommand>>,
    confirm_v3_launch: Option<crate::confirm_journal::v3::LaunchIdentity>,
    state_directory: Option<Arc<crate::PinnedRuntimeStateDirectory>>,
    v3_residue_cleanup_active: Arc<AtomicBool>,
    /// Admits one check by [`Self::revertible_document`] at a time.
    document_check: Arc<Semaphore>,
    /// A transaction took the edits out of the config file that the last
    /// reload found waiting for a restart. The planner refuses a document
    /// that has one, except a first route-reflector client whose cluster ID is
    /// derived: the reader of the last reload keeps that entry.
    pub(crate) waiting_edits_removed: Arc<AtomicBool>,
    settlement: Option<(RuntimeConfigSettlementWatchdog, DaemonGate)>,
    #[cfg(test)]
    v3_residue_cleanup_spawn_fail: Arc<AtomicBool>,
    /// The most recently spawned residue cleanup thread, so tests can join it
    /// instead of polling for the singleton release.
    #[cfg(test)]
    v3_residue_cleanup_thread: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>>,
}

#[derive(Default)]
struct ConfirmedState {
    applying_confirm_id: Option<String>,
    pending: Option<PendingConfirmedTransaction>,
    timer: Option<tokio::task::JoinHandle<()>>,
    last: Option<ConfirmedTransactionRecord>,
    /// LAN-277: confirm id of a confirmed apply that failed in an
    /// ambiguous-completion window (see [`ApplyFailure`]). The revert journal
    /// is retained — it is the only proven path back — and every further
    /// config mutation is fenced off: the daemon cannot prove what the failed
    /// transaction left on disk, and a later-accepted mutation would be
    /// silently clobbered by the retained journal's boot revert. Only a
    /// restart resolves this state (boot revert consumes the journal, or the
    /// operator removes it by hand).
    ambiguous_failure_confirm_id: Option<String>,
}

#[derive(Clone)]
struct PendingConfirmedTransaction {
    confirm_id: String,
    limit_trial: Option<ConfiguredOwnerPublicationReceipt>,
    timeout_seconds: u32,
    deadline: tokio::time::Instant,
    deadline_unix_seconds: u64,
    committed_sections: Vec<String>,
    runtime_snapshot_token: String,
    /// Failed undo and the reason mutations are fenced, if recovery is required.
    rollback_failed: Option<(
        proto::ConfigTransactionConfirmationStatus,
        Option<RuntimeConfigFenceReason>,
    )>,
    /// Overdue warnings issued while the timed-out auto-revert queues for the
    /// runtime-config coordinator (non-zero = overdue). In-memory only: it is
    /// cleared once the revert owns the coordinator or the deadline is reset,
    /// and leaves with the pending entry on confirm/abort/replacement.
    auto_revert_overdue_warnings: u32,
    /// The config that ran before the transaction, restored live by abort
    /// and timeout.
    prior_snapshot: Arc<AcceptedConfigSnapshot>,
    /// The accepted config file before the transaction, written back by
    /// abort, timeout and boot revert if it still validates. It differs from
    /// `prior_snapshot` when a reload accepted an edit that waits for a
    /// restart.
    prior_document: Arc<AcceptedConfigSnapshot>,
    /// Disk-backed v3 authority. The raw object owns the prior bytes; live
    /// rollback reuses the snapshots above and retains no duplicate full
    /// String.
    v3_files: Option<Arc<crate::confirm_journal::v3::PendingFiles>>,
}

#[derive(Clone, Debug)]
struct ConfirmedTransactionRecord {
    confirm_id: String,
    status: proto::ConfigTransactionConfirmationStatus,
    timeout_seconds: u32,
    deadline_unix_seconds: u64,
    committed_sections: Vec<String>,
    runtime_snapshot_token: String,
    human_text: String,
}

/// Identity of the confirm-window timer that fired: the transaction and the
/// monotonic deadline it was armed with. A rollback-duration reset re-arms the
/// timer with a new deadline, so a wait carrying the old one cannot mark the
/// re-armed transaction overdue, and a stale waiter cannot revert it.
#[derive(Clone, Debug)]
struct AutoRevertWait {
    confirm_id: String,
    deadline: tokio::time::Instant,
}

/// What a revert does with the accepted config file.
struct RevertCheck {
    /// Why the accepted file is not restored, and the edits that are lost.
    dropped: Option<(String, String)>,
    /// Why the next start refuses the file that is restored.
    invalid: Option<String>,
}

/// Validate both configs with the files that they name. An edit is dropped
/// only if that helps: not if the running config fails for the same reason.
fn check_revertible(accepted: &Config, running: &Config, evpn_actors: EvpnActors) -> RevertCheck {
    let error = |config: &Config| config.validate().err().map(|error| error.to_string());
    let accepted_error = error(accepted);
    let running_error = accepted_error.as_ref().and_then(|_| error(running));
    if accepted_error == running_error {
        return RevertCheck {
            dropped: None,
            invalid: accepted_error,
        };
    }
    let changes = crate::config::classify_config_transaction_v1(&diff_config_running(
        running,
        accepted,
        evpn_actors,
        |_, _| false,
    ));
    RevertCheck {
        dropped: accepted_error.map(|error| (error, changes.into_sections().join(", "))),
        invalid: running_error,
    }
}

#[derive(Clone, Debug)]
struct ConfirmedApplyMode {
    confirm_id: String,
    timeout_seconds: u32,
}

trait OwnedOperationError: From<RuntimeConfigCoordinatorClosed> + Send + 'static {
    fn coordinator_busy(message: &'static str) -> Self;
    fn unavailable(message: &'static str) -> Self;
    fn task_lost(message: &'static str) -> Self;
    fn fence_reason(&self) -> Option<RuntimeConfigFenceReason>;
}

impl OwnedOperationError for ConfigTransactionApplyError {
    fn coordinator_busy(message: &'static str) -> Self {
        Self::DeadlineExceeded(message.to_string())
    }

    fn unavailable(message: &'static str) -> Self {
        Self::Unavailable(message.to_string())
    }

    fn task_lost(message: &'static str) -> Self {
        Self::Internal(message.to_string())
    }

    fn fence_reason(&self) -> Option<RuntimeConfigFenceReason> {
        match self {
            Self::RecoveryRequired { reason, .. } => Some(*reason),
            _ => None,
        }
    }
}

enum OwnedGnmiSetError {
    Clean(GnmiSetError),
    Fenced {
        message: String,
        reason: RuntimeConfigFenceReason,
    },
}

impl From<RuntimeConfigCoordinatorClosed> for OwnedGnmiSetError {
    fn from(error: RuntimeConfigCoordinatorClosed) -> Self {
        Self::Clean(error.into())
    }
}

impl OwnedOperationError for OwnedGnmiSetError {
    // gNMI Set has no deadline status in its error vocabulary; a coordinator
    // deadline maps to UNAVAILABLE, as `apply_error_to_gnmi_set_error` does.
    fn coordinator_busy(message: &'static str) -> Self {
        Self::Clean(GnmiSetError::Unavailable(message.to_string()))
    }

    fn unavailable(message: &'static str) -> Self {
        Self::Clean(GnmiSetError::Unavailable(message.to_string()))
    }

    fn task_lost(message: &'static str) -> Self {
        Self::Clean(GnmiSetError::Internal(message.to_string()))
    }

    fn fence_reason(&self) -> Option<RuntimeConfigFenceReason> {
        match self {
            Self::Fenced { reason, .. } => Some(*reason),
            Self::Clean(_) => None,
        }
    }
}

impl From<GnmiSetError> for OwnedGnmiSetError {
    fn from(error: GnmiSetError) -> Self {
        Self::Clean(error)
    }
}

#[derive(Clone, Default)]
struct RuntimeConfigMutationProgress {
    operation: Option<OwnedRuntimeConfigOperation>,
    principal: Option<Arc<str>>,
    /// The confirmation timer runs this undo. It fires once and has no caller,
    /// so nobody tries again.
    timer_undo: bool,
}

impl RuntimeConfigMutationProgress {
    #[cfg(test)]
    fn owned(operation: &OwnedRuntimeConfigOperation) -> Self {
        Self {
            operation: Some(operation.clone()),
            ..Self::default()
        }
    }

    fn begin_mutation(&self) {
        if let Some(operation) = &self.operation {
            operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
        }
    }

    fn begin_settling(&self) {
        if let Some(operation) = &self.operation {
            operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
        }
    }

    fn pre_effect_deadline(&self) -> Option<tokio::time::Instant> {
        self.operation
            .as_ref()
            .map(OwnedRuntimeConfigOperation::pre_effect_deadline)
    }
}

impl ConfigTransactionController {
    async fn execute_owned_operation<T, E, F, Fut>(
        self,
        kind: RuntimeConfigOperationKind,
        auto_revert: Option<AutoRevertWait>,
        context: OwnedRuntimeConfigRequestContext,
        shutdown_message: &'static str,
        task_lost_message: &'static str,
        body: F,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: OwnedOperationError,
        F: FnOnce(Self, RuntimeConfigMutationProgress) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, E>> + Send + 'static,
    {
        let watched = self.settlement.is_some();
        let join = tokio::spawn(async move {
            let acquire = self.deps.lock.acquire();
            let coordinator_permit = if kind == RuntimeConfigOperationKind::AutoRevert {
                // The confirm-window revert has no caller to hand a deadline to
                // and its one-shot timer is not re-armed: giving up here would
                // leave the candidate live and still reported as pending. It
                // keeps waiting for the owner, which is itself bounded, and
                // reports the wait once it is overdue.
                self.acquire_for_auto_revert(acquire, auto_revert).await?
            } else {
                tokio::time::timeout(CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT, acquire)
                    .await
                    .map_err(|_| {
                        E::coordinator_busy(
                            "config operation timed out waiting for the runtime config \
                             coordinator; coordinator ownership was not acquired and the \
                             operation did not begin",
                        )
                    })??
            };
            let mut progress = RuntimeConfigMutationProgress {
                operation: None,
                principal: context.principal().cloned(),
                timer_undo: false,
            };
            let Some((watchdog, daemon_gate)) = self.settlement.clone() else {
                return body(self, progress).await;
            };
            let (operation, executor_guard) = watchdog.register_owned(
                kind,
                self.deps.lock.clone(),
                coordinator_permit,
                daemon_gate,
                None,
                None,
                context.response_attached(),
            );
            if self
                .settlement
                .as_ref()
                .is_some_and(|(_, gate)| gate.is_shutting_down())
            {
                if !operation.try_settle() {
                    std::future::pending::<()>().await;
                }
                drop(executor_guard);
                return Err(E::unavailable(shutdown_message));
            }
            progress.operation = Some(operation.clone());
            let result = body(self, progress).await;
            if let Err(error) = &result
                && let Some(reason) = error.fence_reason()
            {
                let _ = operation.fence_recovery(reason);
                std::future::pending::<()>().await;
            }
            if !operation.try_settle() {
                std::future::pending::<()>().await;
            }
            drop(executor_guard);
            result
        });
        match join.await {
            Ok(result) => result,
            Err(_) if watched => std::future::pending().await,
            Err(_) => Err(E::task_lost(task_lost_message)),
        }
    }

    /// Wait for the coordinator on behalf of the confirm-window auto-revert.
    /// The single acquire future is retained for the whole wait so the revert
    /// never gives up its queue position; once the wait runs past
    /// [`AUTO_REVERT_OVERDUE_INTERVAL`] after the deadline, the transaction is
    /// marked overdue and a warning repeats at that cadence until the
    /// coordinator frees. Nothing is journaled while waiting.
    async fn acquire_for_auto_revert<F>(
        &self,
        acquire: F,
        wait: Option<AutoRevertWait>,
    ) -> Result<RuntimeConfigCoordinatorPermit, RuntimeConfigCoordinatorClosed>
    where
        F: std::future::Future<
                Output = Result<RuntimeConfigCoordinatorPermit, RuntimeConfigCoordinatorClosed>,
            >,
    {
        let Some(wait) = wait else {
            return acquire.await;
        };
        let mut acquire = std::pin::pin!(acquire);
        let mut reminders = tokio::time::interval_at(
            wait.deadline + AUTO_REVERT_OVERDUE_INTERVAL,
            AUTO_REVERT_OVERDUE_INTERVAL,
        );
        reminders.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                permit = &mut acquire => {
                    self.clear_auto_revert_overdue(&wait).await;
                    return permit;
                }
                _ = reminders.tick() => {
                    if let Some(due_unix_seconds) = self.mark_auto_revert_overdue(&wait).await {
                        warn!(
                            confirm_id = %wait.confirm_id,
                            due_unix_seconds,
                            overdue_secs = wait.deadline.elapsed().as_secs(),
                            "confirmed config transaction auto-revert is overdue: waiting for the runtime-config coordinator"
                        );
                    }
                }
            }
        }
    }

    /// Record an overdue auto-revert wait on the pending transaction the timer
    /// was armed for; returns its due time, or `None` when that transaction
    /// is no longer the pending one (resolved, replaced, or re-armed).
    async fn mark_auto_revert_overdue(&self, wait: &AutoRevertWait) -> Option<u64> {
        let mut state = self.state.lock().await;
        let pending = state.pending.as_mut().filter(|pending| {
            pending.confirm_id == wait.confirm_id && pending.deadline == wait.deadline
        })?;
        pending.auto_revert_overdue_warnings =
            pending.auto_revert_overdue_warnings.saturating_add(1);
        Some(pending.deadline_unix_seconds)
    }

    async fn clear_auto_revert_overdue(&self, wait: &AutoRevertWait) {
        let mut state = self.state.lock().await;
        if let Some(pending) = state.pending.as_mut().filter(|pending| {
            pending.confirm_id == wait.confirm_id && pending.deadline == wait.deadline
        }) {
            pending.auto_revert_overdue_warnings = 0;
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn new(deps: FibTableControlDeps, metrics: BgpMetrics) -> Self {
        Self {
            deps: Arc::new(deps),
            metrics,
            state: Arc::new(Mutex::new(ConfirmedState::default())),
            accepted_rx: None,
            evpn_actors: None,
            peer_mgr_internal_tx: None,
            confirm_v3_launch: None,
            state_directory: None,
            v3_residue_cleanup_active: Arc::new(AtomicBool::new(false)),
            document_check: Arc::new(Semaphore::new(1)),
            waiting_edits_removed: Arc::default(),
            settlement: None,
            v3_residue_cleanup_spawn_fail: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            v3_residue_cleanup_thread: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[must_use]
    pub(crate) fn new_accepted(
        deps: FibTableControlDeps,
        metrics: BgpMetrics,
        accepted_rx: watch::Receiver<Arc<AcceptedConfigSnapshot>>,
    ) -> Self {
        Self {
            deps: Arc::new(deps),
            metrics,
            state: Arc::new(Mutex::new(ConfirmedState::default())),
            accepted_rx: Some(accepted_rx),
            evpn_actors: None,
            peer_mgr_internal_tx: None,
            confirm_v3_launch: None,
            state_directory: None,
            v3_residue_cleanup_active: Arc::new(AtomicBool::new(false)),
            document_check: Arc::new(Semaphore::new(1)),
            waiting_edits_removed: Arc::default(),
            settlement: None,
            #[cfg(test)]
            v3_residue_cleanup_spawn_fail: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            v3_residue_cleanup_thread: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[must_use]
    pub(crate) fn with_runtime_config_settlement(
        mut self,
        watchdog: RuntimeConfigSettlementWatchdog,
        daemon_gate: DaemonGate,
    ) -> Self {
        self.settlement = Some((watchdog, daemon_gate));
        self
    }

    #[must_use]
    pub(crate) fn with_preloaded_planner(mut self, tx: mpsc::Sender<InternalCommand>) -> Self {
        self.peer_mgr_internal_tx = Some(tx);
        self
    }

    /// Bind the EVPN actors the daemon started with for diff classification.
    #[must_use]
    pub(crate) fn with_evpn_actors(mut self, actors: EvpnActors) -> Self {
        self.evpn_actors = Some(actors);
        self
    }

    fn evpn_actors_for(&self, config: &Config) -> EvpnActors {
        self.evpn_actors.unwrap_or_else(|| EvpnActors::of(config))
    }

    #[must_use]
    pub(crate) fn with_state_directory(
        mut self,
        directory: Arc<crate::PinnedRuntimeStateDirectory>,
    ) -> Self {
        self.state_directory = Some(directory);
        self
    }

    #[must_use]
    pub(crate) fn with_confirm_v3_launch(
        mut self,
        launch: crate::confirm_journal::v3::LaunchIdentity,
    ) -> Self {
        self.confirm_v3_launch = Some(launch);
        self
    }

    async fn plan_preloaded_snapshot(
        &self,
        snapshot: Arc<AcceptedConfigSnapshot>,
        expected_runtime_snapshot_token: Option<String>,
        read_coordinator: Option<rustbgpd_api::server::RuntimeConfigCoordinator>,
        restore: bool,
    ) -> Result<PlannedTransactionConfig, ConfigTransactionApplyError> {
        let (barrier_tx, barrier_rx) = oneshot::channel();
        self.deps
            .peer_mgr_tx
            .send(PeerManagerCommand::RuntimeConfigSnapshot { reply: barrier_tx })
            .await
            .map_err(|_| {
                ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
            })?;
        barrier_rx
            .await
            .map_err(|_| {
                ConfigTransactionApplyError::Unavailable(
                    "peer manager dropped runtime snapshot barrier".to_string(),
                )
            })?
            .map_err(ConfigTransactionApplyError::Unavailable)?;
        let tx = self.peer_mgr_internal_tx.as_ref().ok_or_else(|| {
            ConfigTransactionApplyError::Unavailable(
                "preloaded config transaction planner is unavailable".to_string(),
            )
        })?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(InternalCommand::PlanAcceptedTransactionConfig {
            snapshot,
            expected_runtime_snapshot_token,
            read_coordinator,
            restore,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
        reply_rx
            .await
            .map_err(|_| {
                ConfigTransactionApplyError::Unavailable(
                    "peer manager dropped preloaded plan reply".to_string(),
                )
            })?
            .map_err(plan_error_to_status)
    }

    async fn prepare_rollback_payload(
        &self,
        payload: crate::config_history::RollbackPayload,
        config_path: &std::path::Path,
        config_target: Option<rustbgpd_policy::datasets::SourceFileTarget>,
        expected_runtime_snapshot_token: String,
        read_coordinator: Option<rustbgpd_api::server::RuntimeConfigCoordinator>,
    ) -> Result<(String, PlannedTransactionConfig), ConfigTransactionApplyError> {
        match payload {
            crate::config_history::RollbackPayload::V2 {
                normalized_toml,
                manifest,
                source_sha256,
            } => {
                let external = || {
                    ConfigTransactionApplyError::FailedPrecondition(
                        "cannot restore retained external-source snapshot: a declared external source is missing, unreadable, or changed"
                            .to_string(),
                    )
                };
                let refused = |reason: &str| {
                    ConfigTransactionApplyError::FailedPrecondition(format!(
                        "cannot restore retained config snapshot: {reason}; nothing was changed"
                    ))
                };
                let snapshot = AcceptedConfigSnapshot::load_retained_for_rollback(
                    &normalized_toml,
                    config_path,
                    config_target,
                    manifest.toml_sha256,
                    source_sha256,
                )
                .map_err(|error| match error {
                    crate::config::RetainedConfigLoadError::ExternalSource(_) => external(),
                    crate::config::RetainedConfigLoadError::InvalidConfig(reason) => {
                        refused(&reason)
                    }
                })?;
                crate::config_history::verify_retained_snapshot(
                    &snapshot,
                    &normalized_toml,
                    &manifest,
                    source_sha256,
                )
                .map_err(|_| {
                    // The same files with other TOML bytes: the form of a
                    // recorded config can change between releases.
                    if crate::config_history::verify_retained_sources(&snapshot, &manifest).is_ok()
                    {
                        refused("this release would record this entry differently")
                    } else {
                        external()
                    }
                })?;
                let plan = self
                    .plan_preloaded_snapshot(
                        snapshot.clone(),
                        Some(expected_runtime_snapshot_token),
                        read_coordinator,
                        false,
                    )
                    .await?;
                Ok((normalized_toml, plan))
            }
        }
    }

    async fn apply_prepared_rollback(
        &self,
        request: proto::ApplyConfigTransactionRequest,
        preloaded: Option<PlannedTransactionConfig>,
        progress: &RuntimeConfigMutationProgress,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let confirmed = parse_confirmed_apply_mode(&request)?;
        if let Some(confirmed) = confirmed {
            self.begin_confirmed_apply(&confirmed.confirm_id).await?;
            let result = self
                .apply_confirmed_locked(request, None, confirmed.clone(), preloaded, progress, true)
                .await;
            if !matches!(
                result,
                Ok(proto::ConfigTransactionApplyResponse {
                    confirmation: Some(_),
                    ..
                })
            ) {
                self.clear_applying_confirm_id(&confirmed.confirm_id).await;
            }
            result
        } else if let Some(preloaded) = preloaded {
            self.reject_if_pending("ConfigService.RollbackConfigTransaction")
                .await?;
            let peer_mgr_internal_tx = self.peer_mgr_internal_tx.as_ref().ok_or_else(|| {
                ConfigTransactionApplyError::Unavailable(
                    "typed config transaction staging is unavailable".to_string(),
                )
            })?;
            // A history rollback is a forward edit: it stays qualified.
            apply_config_transaction_locked_with_preloaded(
                &self.deps,
                request,
                None,
                Some(preloaded),
                Some(peer_mgr_internal_tx),
                progress,
                true,
                ImportPolicyInstall::Change,
            )
            .await
            .map(|(response, _)| response)
            .map_err(ApplyFailure::into_apply_error)
        } else {
            self.apply_locked(request, None, None, progress, true).await
        }
    }

    async fn accepted_runtime_snapshot(&self) -> Result<Config, String> {
        let Some(accepted_rx) = &self.accepted_rx else {
            #[cfg(test)]
            return crate::reload::runtime_config_snapshot(&self.deps.peer_mgr_tx).await;
            #[cfg(not(test))]
            return Err("accepted-config authority unavailable".to_string());
        };
        let accepted = accepted_rx.borrow().clone();
        transaction_config_snapshot_accepted(&self.deps.peer_mgr_tx, &accepted)
            .await
            .map(|(document, _)| document)
    }

    /// The accepted config file, and the running config under the same source
    /// provenance. A reload keeps an edit that waits for a restart in the
    /// first only.
    async fn accepted_prior_snapshot(
        &self,
    ) -> Result<(Arc<AcceptedConfigSnapshot>, Arc<AcceptedConfigSnapshot>), String> {
        if let Some(accepted_rx) = &self.accepted_rx {
            // Bind provenance before awaiting the peer-manager snapshot.  A
            // concurrent SIGHUP may advance the watch channel while that reply
            // is in flight; re-borrowing afterwards could otherwise relabel an
            // older runtime config with a newer external-source manifest.
            let accepted = accepted_rx.borrow().clone();
            let (mut runtime, rpol) =
                transaction_config_snapshot_accepted(&self.deps.peer_mgr_tx, &accepted).await?;
            // The undo restores the policies that run now, also if their files
            // change meanwhile. Its plan puts the live dataset handles back.
            runtime.policy.rpol = rpol;
            runtime
                .policy
                .dataset_bindings
                .clone_from(&accepted.policy.dataset_bindings);
            let runtime = accepted.derive_config(runtime)?;
            return Ok((accepted, runtime));
        }
        #[cfg(test)]
        {
            let runtime = AcceptedConfigSnapshot::from_config_for_test(
                self.accepted_runtime_snapshot().await?,
            );
            Ok((Arc::clone(&runtime), runtime))
        }
        #[cfg(not(test))]
        Err("accepted-config authority unavailable".to_string())
    }

    #[must_use]
    pub fn apply_fn(&self) -> ConfigTransactionApplyFn {
        let controller = self.clone();
        Arc::new(move |request, context| {
            let controller = controller.clone();
            Box::pin(async move { controller.apply_with_context(request, context).await })
        })
    }

    #[must_use]
    pub fn gnmi_set_fn(&self) -> GnmiSetFn {
        let controller = self.clone();
        Arc::new(move |transaction, context| {
            let controller = controller.clone();
            Box::pin(async move {
                controller
                    .apply_gnmi_set_with_context(transaction, context)
                    .await
            })
        })
    }

    #[must_use]
    pub fn confirm_fn(&self) -> ConfigTransactionConfirmFn {
        let controller = self.clone();
        Arc::new(move |request, context| {
            let controller = controller.clone();
            Box::pin(async move { controller.confirm_with_context(request, context).await })
        })
    }

    #[must_use]
    pub fn abort_fn(&self) -> ConfigTransactionAbortFn {
        let controller = self.clone();
        Arc::new(move |request, context| {
            let controller = controller.clone();
            Box::pin(async move { controller.abort_with_context(request, context).await })
        })
    }

    #[must_use]
    pub fn status_fn(&self) -> ConfigTransactionStatusFn {
        let controller = self.clone();
        Arc::new(move |_request| {
            let controller = controller.clone();
            Box::pin(async move { controller.status().await })
        })
    }

    #[must_use]
    pub fn history_fn(&self) -> ConfigHistoryListFn {
        let controller = self.clone();
        Arc::new(move |_request| {
            let controller = controller.clone();
            Box::pin(async move { controller.history() })
        })
    }

    #[must_use]
    pub fn rollback_preview_fn(&self) -> ConfigRollbackPreviewFn {
        let controller = self.clone();
        Arc::new(move |request| {
            let controller = controller.clone();
            Box::pin(async move { controller.preview_rollback(request.index).await })
        })
    }

    #[must_use]
    pub fn rollback_fn(&self) -> ConfigRollbackFn {
        let controller = self.clone();
        Arc::new(move |request, context| {
            let controller = controller.clone();
            Box::pin(async move { controller.rollback_with_context(request, context).await })
        })
    }

    #[must_use]
    pub fn mutation_gate_fn(&self) -> ConfigMutationGateFn {
        let controller = self.clone();
        Arc::new(move |operation| {
            let controller = controller.clone();
            Box::pin(async move { controller.reject_if_pending(operation).await })
        })
    }

    pub async fn reject_if_pending(
        &self,
        operation: &'static str,
    ) -> Result<(), ConfigTransactionApplyError> {
        let state = self.state.lock().await;
        if let Some(confirm_id) = &state.ambiguous_failure_confirm_id {
            return Err(ambiguous_failure_fence_error(operation, confirm_id));
        }
        if let Some(pending) = &state.pending {
            return Err(ConfigErrorReason::Pending.refusal(format!(
                "{operation} is blocked while confirmed config transaction {:?} is awaiting confirmation",
                pending.confirm_id
            )));
        }
        if let Some(confirm_id) = &state.applying_confirm_id {
            return Err(ConfigErrorReason::Pending.refusal(format!(
                "{operation} is blocked while confirmed config transaction {confirm_id:?} is applying"
            )));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn apply(
        self,
        request: proto::ApplyConfigTransactionRequest,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let (context, _attachment) = ConfigTransactionApplyContext::unary();
        self.apply_with_context(request, context).await
    }

    async fn apply_with_context(
        self,
        request: proto::ApplyConfigTransactionRequest,
        mut context: ConfigTransactionApplyContext,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        validate_apply_request(&request)?;
        let confirmed = parse_confirmed_apply_mode(&request)?;
        let watched = self.settlement.is_some();
        let join = tokio::spawn(async move {
            let coordinator_permit = tokio::time::timeout(
                CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT,
                self.deps.lock.acquire(),
            )
            .await
            .map_err(|_| {
                ConfigTransactionApplyError::DeadlineExceeded(
                    "config transaction timed out waiting for the runtime config coordinator; \
                     coordinator ownership was not acquired and apply did not begin"
                        .to_string(),
                )
            })??;
            let mut progress = RuntimeConfigMutationProgress {
                operation: None,
                principal: context.request_context().principal().cloned(),
                timer_undo: false,
            };
            let Some((watchdog, daemon_gate)) = self.settlement.clone() else {
                let result = self
                    .apply_locked(request, None, confirmed, &progress, true)
                    .await;
                drop(context);
                return result;
            };
            let response_attached = context.request_context().response_attached();
            let stream = context.take_stream_ownership();
            let (stream_permit, stream_admission) = stream
                .map_or((None, None), |(permit, admission)| {
                    (Some(permit), Some(admission))
                });
            let (operation, executor_guard) = watchdog.register_owned(
                RuntimeConfigOperationKind::Apply,
                self.deps.lock.clone(),
                coordinator_permit,
                daemon_gate,
                stream_permit,
                stream_admission,
                response_attached,
            );
            drop(context);
            if self
                .settlement
                .as_ref()
                .is_some_and(|(_, gate)| gate.is_shutting_down())
            {
                if !operation.try_settle() {
                    std::future::pending::<()>().await;
                }
                drop(executor_guard);
                return Err(ConfigTransactionApplyError::Unavailable(
                    "config transaction rejected: daemon is shutting down".to_string(),
                ));
            }
            progress.operation = Some(operation.clone());
            let result = self
                .apply_locked(request, None, confirmed, &progress, true)
                .await;
            if let Ok(response) = &result
                && response.status == i32::from(proto::ConfigTransactionPlanStatus::Committable)
            {
                self.waiting_edits_removed.store(true, Ordering::Release);
            }
            if let Err(ConfigTransactionApplyError::RecoveryRequired { reason, .. }) = &result {
                let _ = operation.fence_recovery(*reason);
                std::future::pending::<()>().await;
            }
            if !operation.try_settle() {
                std::future::pending::<()>().await;
            }
            drop(executor_guard);
            result
        });

        match join.await {
            Ok(result) => result,
            Err(_) if watched => std::future::pending().await,
            Err(_) => Err(ConfigTransactionApplyError::Internal(
                "config transaction apply task did not complete".to_string(),
            )),
        }
    }

    #[cfg(test)]
    async fn apply_gnmi_set(
        self,
        transaction: rustbgpd_api::server::GnmiSetTransaction,
    ) -> Result<GnmiSetOutcome, GnmiSetError> {
        let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
        self.apply_gnmi_set_with_context(transaction, context).await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "gNMI Set keeps its closed commit-action dispatch inside one owned settlement executor"
    )]
    async fn apply_gnmi_set_with_context(
        self,
        transaction: rustbgpd_api::server::GnmiSetTransaction,
        context: OwnedRuntimeConfigRequestContext,
    ) -> Result<GnmiSetOutcome, GnmiSetError> {
        let result = self
            .execute_owned_operation(
                RuntimeConfigOperationKind::GnmiSet,
                None,
                context,
                "gNMI Set rejected: daemon is shutting down",
                "gNMI Set transaction task did not complete",
                move |controller, progress| async move {
                    let self_ = controller;
                    match transaction.commit_action.clone() {
                        Some(GnmiSetCommitAction::Confirm { confirm_id }) => {
                            let confirm_id = validate_confirm_id(&confirm_id)
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            self_
                                .confirm_locked(confirm_id, &progress)
                                .await
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            return Ok(GnmiSetOutcome::default());
                        }
                        Some(GnmiSetCommitAction::Cancel { confirm_id }) => {
                            let confirm_id = validate_confirm_id(&confirm_id)
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            self_
                                .abort_locked(confirm_id, &progress)
                                .await
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            return Ok(GnmiSetOutcome::default());
                        }
                        Some(GnmiSetCommitAction::SetRollbackDuration {
                            confirm_id,
                            confirm_timeout_seconds,
                        }) => {
                            let confirm_id = validate_confirm_id(&confirm_id)
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            let confirm_timeout_seconds =
                                validate_confirm_timeout_seconds(confirm_timeout_seconds)
                                    .map_err(apply_error_to_owned_gnmi_set_error)?;
                            self_
                                .reset_rollback_duration_locked(
                                    confirm_id,
                                    confirm_timeout_seconds,
                                    &progress,
                                )
                                .await
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            return Ok(GnmiSetOutcome::default());
                        }
                        Some(GnmiSetCommitAction::Commit { .. }) => {
                            self_
                                .reject_if_pending("gnmi.gNMI/Set")
                                .await
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                            // A confirmed gNMI candidate is derived from the live
                            // config. The ordinary planner must still fence external
                            // declarations after constructing the full snapshot:
                            // gNMI applies below run without external-input
                            // verification, so gNMI full-snapshot candidates stay
                            // presence-fenced (#1370) even when the sources are
                            // unchanged on disk (ADR-0130 scope).
                        }
                        None => {
                            self_
                                .reject_if_pending("gnmi.gNMI/Set")
                                .await
                                .map_err(apply_error_to_owned_gnmi_set_error)?;
                        }
                    }
                    let current = before_pre_effect_deadline(
                        progress.pre_effect_deadline(),
                        self_.accepted_runtime_snapshot(),
                    )
                    .await
                    .ok_or_else(|| {
                        OwnedGnmiSetError::Clean(GnmiSetError::Unavailable(
                            "peer manager did not answer gNMI config snapshot in time; nothing was applied"
                                .to_string(),
                        ))
                    })?
                    .map_err(|error| {
                        OwnedGnmiSetError::Clean(GnmiSetError::Unavailable(error))
                    })?;
                    let mut candidate =
                        gnmi_set_bridge::apply_transaction_to_config(current, &transaction)
                            .map_err(OwnedGnmiSetError::Clean)?;
                    // The file gets the same change on top of its accepted
                    // text, so an edit that waits for a restart stays in it.
                    // A failed reload can leave other policy sources in that
                    // text than the running config has; a Set stays refused
                    // until a reload settles them.
                    let accepted = self_.accepted_rx.as_ref().map(|rx| rx.borrow().clone());
                    let accepted_change = accepted
                        .map(|accepted| {
                            accepted
                                .require_same_external_roster(&candidate)
                                .map_err(GnmiSetError::FailedPrecondition)?;
                            let mut document = gnmi_set_bridge::apply_transaction_to_config(
                                accepted.config(),
                                &transaction,
                            )
                            .map_err(|error| match error {
                                GnmiSetError::Internal(_) => error,
                                error => GnmiSetError::FailedPrecondition(format!(
                                    "this Set conflicts with the accepted config file, which \
                                     differs from the running config: {error}; nothing was \
                                     changed. `rbgp config last-reload` lists the settings that \
                                     are not running yet"
                                )),
                            })?;
                            let text =
                                crate::config::persisted_config_document_bounded(&mut document)
                                    .map_err(|error| {
                                        GnmiSetError::Internal(format!(
                                            "failed to serialize gNMI Set config document: {error}"
                                        ))
                                    })?;
                            Ok((accepted, document, text))
                        })
                        .transpose()
                        .map_err(OwnedGnmiSetError::Clean)?;
                    let document = accepted_change.as_ref().map(|(_, _, text)| text.clone());
                    let candidate_toml = crate::config::raw_config_document_bounded(&mut candidate)
                        .map_err(|error| {
                            GnmiSetError::Internal(format!(
                                "failed to serialize gNMI Set candidate config: {error}"
                            ))
                        })?;
                    let (confirm_id, confirm_timeout_seconds) = match transaction.commit_action {
                        Some(GnmiSetCommitAction::Commit {
                            confirm_id,
                            confirm_timeout_seconds,
                        }) => (confirm_id, confirm_timeout_seconds),
                        Some(
                            GnmiSetCommitAction::Confirm { .. }
                            | GnmiSetCommitAction::Cancel { .. }
                            | GnmiSetCommitAction::SetRollbackDuration { .. },
                        ) => unreachable!(
                            "commit-control actions handled before candidate generation"
                        ),
                        None => (String::new(), 0),
                    };
                    let request = proto::ApplyConfigTransactionRequest {
                        candidate_toml,
                        expected_runtime_snapshot_token: String::new(),
                        client_request_id: "gnmi-set".to_string(),
                        comment: String::new(),
                        confirm_id,
                        confirm_timeout_seconds,
                    };
                    let confirmed = parse_confirmed_apply_mode(&request)
                        .map_err(apply_error_to_owned_gnmi_set_error)?;
                    let response = if confirmed.is_some() {
                        self_
                            .apply_locked(request, document, confirmed, &progress, false)
                            .await
                            .map_err(apply_error_to_owned_gnmi_set_error)?
                    } else {
                        // The coordinator lock serializes this internal gNMI Set path,
                        // and the candidate was just built from the live runtime
                        // snapshot. Let the shared apply executor do the single
                        // authoritative plan.
                        let peer_mgr_internal_tx =
                            self_.peer_mgr_internal_tx.as_ref().ok_or_else(|| {
                                OwnedGnmiSetError::Clean(GnmiSetError::Unavailable(
                                    "typed config transaction staging is unavailable".to_string(),
                                ))
                            })?;
                        apply_config_transaction_locked(
                            &self_.deps,
                            request,
                            document,
                            Some(peer_mgr_internal_tx),
                            &progress,
                            false,
                        )
                        .await
                        .map_err(|failure| match failure.fence_reason {
                            Some(reason) => OwnedGnmiSetError::Fenced {
                                message: failure.error.to_string(),
                                reason,
                            },
                            None => OwnedGnmiSetError::Clean(apply_error_to_gnmi_set_error(
                                failure.error,
                            )),
                        })?
                    };
                    // The executor writes nothing when the running config
                    // stays as it is. Success would then be wrong if the
                    // accepted file still differs from what the Set asked for.
                    if response.status == i32::from(proto::ConfigTransactionPlanStatus::Noop)
                        && let Some((accepted, document, _)) = accepted_change
                        && !crate::config::classify_config_transaction_v1(
                            &diff_config_running(
                                accepted.config_ref(),
                                &document,
                                self_.evpn_actors_for(accepted.config_ref()),
                                |_, _| false,
                            ),
                        )
                        .is_noop()
                    {
                        return Err(OwnedGnmiSetError::Clean(GnmiSetError::FailedPrecondition(
                            "this Set affects only settings in the config file that are not \
                             running yet; nothing was changed. Edit the file and reload \
                             (SIGHUP), or restart the daemon first and retry. `rbgp config \
                             last-reload` lists these settings"
                                .to_string(),
                        )));
                    }
                    gnmi_set_outcome_from_apply_response(response).map_err(OwnedGnmiSetError::Clean)
                },
            )
            .await;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(OwnedGnmiSetError::Clean(error)) => Err(error),
            Err(OwnedGnmiSetError::Fenced { message, .. }) => {
                let _ = message;
                std::future::pending().await
            }
        }
    }

    /// Add the BMP pending-switch notice to an accepted apply or rollback
    /// response, once, while the live switch gauge is held. The configuration is
    /// already accepted; the notice names background convergence, not a failure.
    fn append_bmp_switch_pending(&self, response: &mut proto::ConfigTransactionApplyResponse) {
        if !self.metrics.bmp_switch_pending()
            || response.status != i32::from(proto::ConfigTransactionPlanStatus::Committable)
            || response.human_text.contains(BMP_SWITCH_PENDING_NOTE)
        {
            return;
        }
        if !response.human_text.is_empty() && !response.human_text.ends_with('\n') {
            response.human_text.push('\n');
        }
        response.human_text.push_str(BMP_SWITCH_PENDING_NOTE);
        response.human_text.push('\n');
    }

    /// Inline variant for one-line rollback outcome records and status text.
    fn append_bmp_switch_pending_inline(&self, text: &mut String) {
        if !self.metrics.bmp_switch_pending() || text.contains(BMP_SWITCH_PENDING_NOTE) {
            return;
        }
        if !text.is_empty() && !text.ends_with('\n') {
            text.push(' ');
        }
        text.push_str(BMP_SWITCH_PENDING_NOTE);
    }

    async fn apply_locked(
        &self,
        request: proto::ApplyConfigTransactionRequest,
        document: Option<String>,
        confirmed: Option<ConfirmedApplyMode>,
        progress: &RuntimeConfigMutationProgress,
        verify_external_inputs: bool,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        if let Some(confirmed) = confirmed {
            self.begin_confirmed_apply(&confirmed.confirm_id).await?;
            let result = self
                .apply_confirmed_locked(
                    request,
                    document,
                    confirmed.clone(),
                    None,
                    progress,
                    verify_external_inputs,
                )
                .await;
            if !matches!(
                result,
                Ok(proto::ConfigTransactionApplyResponse {
                    confirmation: Some(_),
                    ..
                })
            ) {
                self.clear_applying_confirm_id(&confirmed.confirm_id).await;
            }
            result
        } else {
            self.reject_if_pending("ConfigService.ApplyConfigTransaction")
                .await?;
            let mut response = apply_config_transaction_locked(
                &self.deps,
                request,
                document,
                self.peer_mgr_internal_tx.as_ref(),
                progress,
                verify_external_inputs,
            )
            .await
            .map_err(ApplyFailure::into_apply_error)?;
            self.append_bmp_switch_pending(&mut response);
            Ok(response)
        }
    }

    /// Refuse a confirmed transaction if a policy or dataset file is missing,
    /// invalid, or differs from the accepted one. A start in the confirm window
    /// restores `prior` only with the accepted files, even if the candidate no
    /// longer uses them. This runs before the journal is published, so that a
    /// stop during the refusal does not leave the journal to such a start. Like
    /// [`Self::revertible_document`], it admits one check at a time.
    async fn refuse_changed_sources(
        &self,
        prior: &Arc<AcceptedConfigSnapshot>,
        progress: &RuntimeConfigMutationProgress,
    ) -> Result<(), ConfigTransactionApplyError> {
        if !AcceptedConfigSnapshot::config_declares_external_sources(prior.config_ref()) {
            return Ok(());
        }
        let (config_path, target) = self.rollback_config_source()?;
        let permit = Arc::clone(&self.document_check)
            .try_acquire_owned()
            .map_err(|_| {
                ConfigTransactionApplyError::Unavailable(
                    "an earlier check of the config files has not finished; nothing was applied"
                        .to_string(),
                )
            })?;
        let prior = Arc::clone(prior);
        let check = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let loaded = AcceptedConfigSnapshot::load_retained_for_api(
                prior.normalized_toml(),
                &config_path,
                target,
            )?;
            let accepted = crate::config_history::stored_manifest(&prior);
            crate::config_history::verify_retained_sources(&loaded, &accepted)
        });
        before_pre_effect_deadline(progress.pre_effect_deadline(), check)
            .await
            .and_then(Result::ok)
            .ok_or_else(|| {
                ConfigTransactionApplyError::Unavailable(
                    "the check of the policy and dataset files did not finish; nothing was applied"
                        .to_string(),
                )
            })?
            .map_err(|error| {
                ConfigTransactionApplyError::FailedPrecondition(format!(
                    "refusing confirmed apply: a restart could not undo this transaction ({error}); put back the accepted policy and dataset files, or reload with SIGHUP first"
                ))
            })
    }

    /// The config file that a revert writes: the accepted one, or the running
    /// config if only the accepted one fails validation. An edit that waits for
    /// a restart can name a file that has disappeared since, and the edit is
    /// then dropped. The revert itself reads none of these files. A warning
    /// says if the written file still names one that stops the next start.
    ///
    /// The check reads files, so it runs off the async workers, for at most ten
    /// seconds and half of the time left before effects. If the file system
    /// does not answer, the check keeps its thread, so only one is admitted.
    async fn revertible_document(
        &self,
        accepted: &Arc<AcceptedConfigSnapshot>,
        running: &Arc<AcceptedConfigSnapshot>,
        confirm_id: &str,
        progress: &RuntimeConfigMutationProgress,
    ) -> Arc<AcceptedConfigSnapshot> {
        let unchanged = accepted.normalized_toml() == running.normalized_toml();
        let limit = Duration::from_secs(10);
        let limit = progress.pre_effect_deadline().map_or(limit, |deadline| {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            limit.min(left / 2)
        });
        let checked = match Arc::clone(&self.document_check).try_acquire_owned() {
            Err(_) => Err("an earlier check of the config files has not finished".to_string()),
            Ok(permit) => {
                let (accepted, running) = (Arc::clone(accepted), Arc::clone(running));
                let evpn_actors = self.evpn_actors_for(accepted.config_ref());
                let check = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    check_revertible(accepted.config_ref(), running.config_ref(), evpn_actors)
                });
                match tokio::time::timeout(limit, check).await {
                    Ok(checked) => checked.map_err(|error| error.to_string()),
                    Err(_) => {
                        Err("the check of the config files did not finish in time".to_string())
                    }
                }
            }
        };
        let RevertCheck { dropped, invalid } = checked.unwrap_or_else(|error| RevertCheck {
            dropped: (!unchanged).then(|| (error.clone(), "unknown".to_string())),
            invalid: Some(error),
        });
        if let Some(error) = invalid {
            warn!(
                confirm_id,
                error,
                "a revert of this transaction restores a config that could not be validated now; the daemon refuses to start with this config file while a file that it names is missing or invalid"
            );
        }
        let Some((error, edits)) = dropped else {
            return Arc::clone(accepted);
        };
        warn!(
            confirm_id,
            error,
            dropped_edits = edits,
            "the accepted config file no longer validates, or its check did not finish; if this transaction is reverted, the revert writes the running config and drops these edits from the file"
        );
        Arc::clone(running)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "confirmed apply keeps one auditable publication-to-pending-state sequence"
    )]
    async fn apply_confirmed_locked(
        &self,
        request: proto::ApplyConfigTransactionRequest,
        document: Option<String>,
        confirmed: ConfirmedApplyMode,
        preloaded: Option<PlannedTransactionConfig>,
        progress: &RuntimeConfigMutationProgress,
        verify_external_inputs: bool,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let (prior_document, prior_snapshot) = before_pre_effect_deadline(
            progress.pre_effect_deadline(),
            self.accepted_prior_snapshot(),
        )
            .await
            .ok_or_else(|| {
                ConfigTransactionApplyError::Unavailable(
                    "peer manager did not answer confirmed config snapshot in time; nothing was applied"
                        .to_string(),
                )
            })?
            .map_err(ConfigTransactionApplyError::Unavailable)?;
        // Without a waiting edit there is nothing to drop, and the candidate's
        // load reports a missing file.
        let prior_document = if prior_document.normalized_toml() == prior_snapshot.normalized_toml()
        {
            prior_document
        } else {
            self.revertible_document(
                &prior_document,
                &prior_snapshot,
                &confirmed.confirm_id,
                progress,
            )
            .await
        };
        if let Some(launch) = &self.confirm_v3_launch {
            let prior_bytes = prior_document.normalized_toml().len();
            if !launch.accepts_normalized_prior_length(prior_bytes) {
                return Err(ConfigErrorReason::InvalidRequest.refusal(format!(
                    "refusing confirmed apply: current accepted normalized config is {prior_bytes} bytes, exceeding the v3 commit-confirm prior limit of {} bytes; apply the candidate without confirmation or reduce the canonical config size",
                    launch.normalized_prior_limit_bytes()
                )));
            }
        }
        let rollback_config = prior_snapshot.config();

        // ADR-0113: a confirmed transaction may TIGHTEN an outbound prefix
        // maximum, because its automatic undo only loosens and a loosening is
        // always valid. A raise or removal is refused here — its undo is a
        // lowering that the capacity it just opened may already have
        // invalidated, and an undo that cannot apply is not an undo. Nothing
        // has committed yet, and the same edit is available as an ordinary
        // committed transaction.
        if confirmed_apply_loosens_outbound_limits(&rollback_config, &request.candidate_toml) {
            return Err(ConfigErrorReason::InvalidRequest.refusal(
                "confirmed transactions may only tighten max_prefixes_out_ipv4_unicast / \
                 max_prefixes_out_ipv6_unicast: raising or removing one leaves an automatic undo \
                 that could become an invalid lowering. Apply the loosening change as an \
                 ordinary committed transaction instead"
                    .to_string(),
            ));
        }

        self.refuse_changed_sources(&prior_document, progress)
            .await?;

        let timeout = Duration::from_secs(u64::from(confirmed.timeout_seconds));
        let authority_deadline_unix_seconds = SystemTime::now()
            .checked_add(timeout)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |duration| duration.as_secs());

        // Durable commit-confirm (ADR-0076 Decision 6): journal the revert
        // state BEFORE the candidate commits, so a crash at any later point
        // inside the confirm window is repaired by the boot-time revert. If
        // the journal cannot be written, refuse the confirmed apply up front
        // (nothing has committed yet) rather than run an unprotected window.
        let v3_files = if let Some(launch) = &self.confirm_v3_launch {
            let pending_dir = self
                .deps
                .confirm_journal_path
                .as_ref()
                .and_then(|path| path.parent())
                .ok_or_else(|| {
                    ConfigTransactionApplyError::Internal(
                        "refusing confirmed apply: v3 pending storage is unavailable".to_string(),
                    )
                })?;
            progress.begin_settling();
            match launch.publish(
                pending_dir,
                &confirmed.confirm_id,
                authority_deadline_unix_seconds,
                &prior_document,
            ) {
                Ok(files) => Some(Arc::new(files)),
                Err(error) => {
                    if error.authority_retained() {
                        self.state.lock().await.ambiguous_failure_confirm_id =
                            Some(confirmed.confirm_id.clone());
                    }
                    let message = format!(
                        "refusing confirmed apply: v3 pending authority publication failed: {error}; {}",
                        if error.authority_retained() {
                            "locator authority may be durable and config mutations are blocked until restart"
                        } else {
                            "the candidate and runtime remain untouched"
                        }
                    );
                    return Err(if error.authority_retained() {
                        ConfigTransactionApplyError::RecoveryRequired {
                            reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                            message,
                        }
                    } else {
                        // ADR-0127: a publication failure before the locator
                        // rename retains no authority and precedes every
                        // runtime mutation — a determinate clean no-effect
                        // refusal, not an internal invariant breach. (A
                        // NotPublished persistence failure follows the
                        // runtime change; its compensation marks it.)
                        ConfigTransactionApplyError::FailedPrecondition(message)
                    });
                }
            }
        } else {
            #[cfg(not(test))]
            return Err(ConfigTransactionApplyError::Unavailable(
                "v3 commit-confirm authority is unavailable".to_string(),
            ));
            #[cfg(test)]
            None
        };

        let (mut response, sessions) = match apply_config_transaction_locked_with_preloaded(
            &self.deps,
            request,
            document,
            preloaded,
            self.peer_mgr_internal_tx.as_ref(),
            progress,
            verify_external_inputs,
            ImportPolicyInstall::Change,
        )
        .await
        {
            Ok(committed) => committed,
            Err(failure) => {
                if let Some(reason) = failure.fence_reason {
                    // LAN-277: the apply failed somewhere the daemon cannot
                    // prove the candidate left no trace (lost persistence
                    // acknowledgement, failed post-persist finalization, or
                    // failed compound rollback). Retain the pre-transaction
                    // journal — it is the only proven path back — and fence
                    // off every further config mutation so a later-accepted
                    // config cannot be clobbered by the retained journal's
                    // boot revert.
                    let mut state = self.state.lock().await;
                    state.ambiguous_failure_confirm_id = Some(confirmed.confirm_id.clone());
                    drop(state);
                    error!(
                        confirm_id = %confirmed.confirm_id,
                        error = %failure.error,
                        "confirmed config transaction failed with an ambiguous outcome; retaining the revert journal and blocking config mutations until restart"
                    );
                    return Err(ConfigTransactionApplyError::RecoveryRequired {
                        reason,
                        message: format!(
                            "{}; the transaction outcome is ambiguous; the commit-confirm revert journal is retained and config mutations are blocked; restart rustbgpd to boot-revert to the pre-transaction config",
                            failure.error
                        ),
                    });
                }
                // Provably nothing committed — a stale journal would only
                // trigger a harmless same-content boot revert, but clean it
                // up anyway.
                progress.begin_settling();
                self.cleanup_uncommitted_authority(
                    &confirmed.confirm_id,
                    v3_files.as_deref(),
                    "confirmed apply failed",
                )
                .await?;
                return Err(failure.error);
            }
        };
        if response.status != proto::ConfigTransactionPlanStatus::Committable as i32 {
            progress.begin_settling();
            self.cleanup_uncommitted_authority(
                &confirmed.confirm_id,
                v3_files.as_deref(),
                "confirmed apply did not commit",
            )
            .await?;
            return Ok(response);
        }

        // The durable authority must predate mutation, but its timestamp is
        // informational: boot recovery is unconditional. Start the live and
        // public confirmation window only after the candidate has committed.
        let deadline = tokio::time::Instant::now() + timeout;
        let deadline_unix_seconds = SystemTime::now()
            .checked_add(timeout)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |duration| duration.as_secs());
        let pending = PendingConfirmedTransaction {
            confirm_id: confirmed.confirm_id.clone(),
            limit_trial: sessions.limit_trial,
            timeout_seconds: confirmed.timeout_seconds,
            deadline,
            deadline_unix_seconds,
            committed_sections: response.committed_sections.clone(),
            runtime_snapshot_token: response.runtime_snapshot_token.clone(),
            rollback_failed: None,
            auto_revert_overdue_warnings: 0,
            prior_snapshot,
            prior_document,
            v3_files,
        };
        let confirmation = pending_confirmation_proto(
            &pending,
            "Confirmed config transaction is pending confirmation.",
        );
        progress.begin_settling();
        self.install_pending_confirmed_transaction(pending).await;
        self.spawn_confirm_timeout(confirmed.confirm_id).await;
        response.confirmation = Some(confirmation);
        response.human_text.push_str(
            "Confirmed transaction pending; call ConfirmConfigTransaction before the timeout or it will be rolled back.\n",
        );
        self.append_bmp_switch_pending(&mut response);
        Ok(response)
    }

    #[cfg(test)]
    pub(crate) async fn confirm(
        self,
        request: proto::ConfirmConfigTransactionRequest,
    ) -> Result<proto::ConfirmConfigTransactionResponse, ConfigTransactionApplyError> {
        let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
        self.confirm_with_context(request, context).await
    }

    async fn confirm_with_context(
        self,
        request: proto::ConfirmConfigTransactionRequest,
        context: OwnedRuntimeConfigRequestContext,
    ) -> Result<proto::ConfirmConfigTransactionResponse, ConfigTransactionApplyError> {
        let confirm_id = validate_confirm_id(&request.confirm_id)?;
        self.execute_owned_operation(
            RuntimeConfigOperationKind::Confirm,
            None,
            context,
            "config transaction confirm rejected: daemon is shutting down",
            "config transaction confirm task did not complete",
            move |controller, progress| async move {
                controller.confirm_locked(confirm_id, &progress).await
            },
        )
        .await
    }

    async fn confirm_locked(
        &self,
        confirm_id: String,
        progress: &RuntimeConfigMutationProgress,
    ) -> Result<proto::ConfirmConfigTransactionResponse, ConfigTransactionApplyError> {
        // Validate the handle against the pending transaction before touching
        // the journal, then delete the journal BEFORE clearing the pending
        // state: if deletion fails the confirm must fail while the fence and
        // timer stay armed — a leftover journal would boot-revert a config
        // the operator explicitly confirmed.
        let matched = self.matching_pending(&confirm_id).await?;
        progress.begin_settling();
        let residue_cleanup = if let Some(files) = &matched.v3_files {
            files.remove_locator_authority().map_err(|error| {
                ConfigTransactionApplyError::RecoveryRequired {
                    reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                    message: format!(
                        "confirm not recorded: durable v3 locator removal failed ({:?}); the transaction is still pending and will roll back on timeout",
                        error.kind()
                    ),
                }
            })?;
            self.claim_v3(files, "confirmed transaction")
        } else {
            None
        };
        let pending = self.take_matching_pending(&confirm_id).await?;
        if let Some(trial) = pending.limit_trial {
            finish_transaction_limits(
                self.peer_mgr_internal_tx
                    .as_ref()
                    .expect("typed transaction"),
                trial,
                false,
            )
            .await?;
        }
        let mut human_text = "Confirmed config transaction committed permanently.".to_string();
        if self.metrics.bmp_switch_pending() {
            human_text.push(' ');
            human_text.push_str(BMP_SWITCH_PENDING_NOTE);
        }
        let record = ConfirmedTransactionRecord {
            confirm_id: pending.confirm_id,
            status: proto::ConfigTransactionConfirmationStatus::Confirmed,
            timeout_seconds: pending.timeout_seconds,
            deadline_unix_seconds: pending.deadline_unix_seconds,
            committed_sections: pending.committed_sections,
            runtime_snapshot_token: pending.runtime_snapshot_token,
            human_text: human_text.clone(),
        };
        let confirmation = record_confirmation_proto(&record);
        self.set_last_record(record).await;
        self.hand_off_v3(residue_cleanup, "confirmed transaction");
        self.metrics
            .record_config_transaction_lifecycle("confirm", "success");
        Ok(proto::ConfirmConfigTransactionResponse {
            confirmation: Some(confirmation),
            human_text: format!("{human_text}\n"),
        })
    }

    #[cfg(test)]
    pub(crate) async fn abort(
        self,
        request: proto::AbortConfigTransactionRequest,
    ) -> Result<proto::AbortConfigTransactionResponse, ConfigTransactionApplyError> {
        let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
        self.abort_with_context(request, context).await
    }

    async fn abort_with_context(
        self,
        request: proto::AbortConfigTransactionRequest,
        context: OwnedRuntimeConfigRequestContext,
    ) -> Result<proto::AbortConfigTransactionResponse, ConfigTransactionApplyError> {
        let confirm_id = validate_confirm_id(&request.confirm_id)?;
        self.execute_owned_operation(
            RuntimeConfigOperationKind::Abort,
            None,
            context,
            "config transaction abort rejected: daemon is shutting down",
            "config transaction abort task did not complete",
            move |controller, progress| async move {
                controller.abort_locked(confirm_id, &progress).await
            },
        )
        .await
    }

    async fn abort_locked(
        &self,
        confirm_id: String,
        progress: &RuntimeConfigMutationProgress,
    ) -> Result<proto::AbortConfigTransactionResponse, ConfigTransactionApplyError> {
        let pending = self.matching_pending(&confirm_id).await?;
        progress.begin_settling();
        match self.rollback_pending_locked(&pending, progress).await {
            Ok((response, sessions)) => {
                let mut outcome = rollback_outcome(
                    "Aborted confirmed config transaction and restored the previous runtime config",
                    &sessions,
                );
                self.append_bmp_switch_pending_inline(&mut outcome);
                let outcome = self
                    .remove_pending_after_rollback(
                        &confirm_id,
                        proto::ConfigTransactionConfirmationStatus::Aborted,
                        response.runtime_snapshot_token.clone(),
                        outcome,
                        true,
                    )
                    .await?;
                self.metrics
                    .record_config_transaction_lifecycle("abort", "success");
                Ok(proto::AbortConfigTransactionResponse {
                    confirmation: self.last_confirmation().await,
                    runtime_snapshot_token: response.runtime_snapshot_token,
                    human_text: format!("{outcome}\n"),
                })
            }
            Err(error) => {
                // LAN-277: a failed rollback is NOT a terminal outcome — the
                // unconfirmed candidate is still running and the journal still
                // holds the only proven way back. Keep the transaction
                // pending: the mutation fence stays closed, the confirm timer
                // stays armed (the timeout auto-revert retries the rollback),
                // and the operator can retry abort, confirm to accept the
                // candidate, or restart to boot-revert from the journal.
                self.mark_pending_rollback_failed(
                    &confirm_id,
                    proto::ConfigTransactionConfirmationStatus::AbortFailed,
                    error.fence_reason(),
                )
                .await;
                self.metrics
                    .record_config_transaction_lifecycle("abort", "failure");
                Err(confirm_abort_rollback_error(&confirm_id, &error))
            }
        }
    }

    async fn reset_rollback_duration_locked(
        &self,
        confirm_id: String,
        timeout_seconds: u32,
        progress: &RuntimeConfigMutationProgress,
    ) -> Result<(), ConfigTransactionApplyError> {
        // The revert journal is NOT rewritten here: its deadline field is
        // informational only — boot revert fires on any unconfirmed journal
        // regardless of remaining time (see `confirm_journal` module docs).
        let timeout = Duration::from_secs(u64::from(timeout_seconds));
        let deadline = tokio::time::Instant::now() + timeout;
        let deadline_unix_seconds = SystemTime::now()
            .checked_add(timeout)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |duration| duration.as_secs());
        {
            let mut state = self.state.lock().await;
            let Some(pending) = state.pending.as_mut() else {
                return Err(ConfigTransactionApplyError::FailedPrecondition(
                    "no confirmed config transaction is pending".to_string(),
                ));
            };
            if pending.confirm_id != confirm_id {
                return Err(ConfigTransactionApplyError::FailedPrecondition(format!(
                    "confirmed config transaction id mismatch: pending {:?}",
                    pending.confirm_id
                )));
            }
            progress.begin_settling();
            pending.timeout_seconds = timeout_seconds;
            pending.deadline = deadline;
            pending.deadline_unix_seconds = deadline_unix_seconds;
            pending.auto_revert_overdue_warnings = 0;
            // The reset re-arms the automatic retry, so status reports the
            // armed deadline rather than a failed rollback awaiting manual
            // action; a failing retry sets the flag again. The journal's
            // persisted `rollback_failed` bit stays: it only feeds the boot
            // revert banner, where the earlier failure is still true.
            pending.rollback_failed = None;
        }
        self.spawn_confirm_timeout(confirm_id).await;
        Ok(())
    }

    async fn status(
        &self,
    ) -> Result<proto::ConfigTransactionStatusResponse, ConfigTransactionApplyError> {
        let state = self.state.lock().await;
        if let Some(pending) = &state.pending {
            if let Some((status, fence)) = pending.rollback_failed {
                let failed = if status == proto::ConfigTransactionConfirmationStatus::AbortFailed {
                    "Abort rollback failed"
                } else {
                    "Automatic rollback failed"
                };
                let human_text = if fence.is_some() {
                    format!(
                        "{failed}; recovery is required. Config mutations are fenced. Retrying abort or confirming will not help. Check the journal locator and the recovery result after restart."
                    )
                } else {
                    format!(
                        "{failed}; the transaction is still pending: retry abort, confirm, or restart to boot-revert from the retained journal."
                    )
                };
                let mut confirmation = pending_confirmation_proto(pending, &human_text);
                confirmation.status = status.into();
                return Ok(proto::ConfigTransactionStatusResponse {
                    confirmation: Some(confirmation),
                    human_text: format!("{human_text}\n"),
                });
            }
            if pending.auto_revert_overdue_warnings > 0 {
                // Derived from the timer's own deadline; the transaction is
                // still pending and the rollback has not been attempted.
                let human_text = format!(
                    "Confirmed config transaction timed out at unix {}; its automatic rollback \
                     is waiting for the runtime-config coordinator and runs as soon as the \
                     current owner finishes, with no action required. A confirm or abort \
                     issued now waits behind it for the same owner and may time out as \
                     coordinator busy.",
                    pending.deadline_unix_seconds
                );
                return Ok(proto::ConfigTransactionStatusResponse {
                    confirmation: Some(pending_confirmation_proto(pending, &human_text)),
                    human_text: format!("{human_text}\n"),
                });
            }
            return Ok(proto::ConfigTransactionStatusResponse {
                confirmation: Some(pending_confirmation_proto(
                    pending,
                    "Confirmed config transaction is awaiting confirmation.",
                )),
                human_text: "Confirmed config transaction is awaiting confirmation.\n".to_string(),
            });
        }
        if let Some(confirm_id) = &state.ambiguous_failure_confirm_id {
            let human_text = format!(
                "Confirmed config transaction {confirm_id:?} failed with an ambiguous outcome; \
                 config mutations are blocked and the revert journal is retained. Restart \
                 rustbgpd to boot-revert to the pre-transaction config."
            );
            return Ok(proto::ConfigTransactionStatusResponse {
                confirmation: Some(proto::ConfigTransactionConfirmation {
                    status: proto::ConfigTransactionConfirmationStatus::None.into(),
                    confirm_id: confirm_id.clone(),
                    timeout_seconds: 0,
                    deadline_unix_seconds: 0,
                    committed_sections: Vec::new(),
                    runtime_snapshot_token: String::new(),
                    human_text: human_text.clone(),
                }),
                human_text: format!("{human_text}\n"),
            });
        }
        if let Some(confirm_id) = &state.applying_confirm_id {
            return Ok(proto::ConfigTransactionStatusResponse {
                confirmation: Some(proto::ConfigTransactionConfirmation {
                    status: proto::ConfigTransactionConfirmationStatus::Pending.into(),
                    confirm_id: confirm_id.clone(),
                    timeout_seconds: 0,
                    deadline_unix_seconds: 0,
                    committed_sections: Vec::new(),
                    runtime_snapshot_token: String::new(),
                    human_text: "Confirmed config transaction is applying.".to_string(),
                }),
                human_text: "Confirmed config transaction is applying.\n".to_string(),
            });
        }
        if let Some(record) = &state.last {
            return Ok(proto::ConfigTransactionStatusResponse {
                confirmation: Some(record_confirmation_proto(record)),
                human_text: format!("{}\n", record.human_text),
            });
        }
        Ok(proto::ConfigTransactionStatusResponse {
            confirmation: Some(proto::ConfigTransactionConfirmation {
                status: proto::ConfigTransactionConfirmationStatus::None.into(),
                confirm_id: String::new(),
                timeout_seconds: 0,
                deadline_unix_seconds: 0,
                committed_sections: Vec::new(),
                runtime_snapshot_token: String::new(),
                human_text: "No confirmed config transaction is pending.".to_string(),
            }),
            human_text: "No confirmed config transaction is pending.\n".to_string(),
        })
    }

    fn history(&self) -> Result<proto::ListConfigHistoryResponse, ConfigTransactionApplyError> {
        let dir = self.history_dir()?;
        let entries = crate::config_history::list_mixed_at(
            dir,
            self.state_directory
                .as_ref()
                .map(|directory| &directory.file),
        )
        .map_err(|error| {
            warn!(
                error_kind = ?error.kind(),
                "failed to list config history"
            );
            ConfigTransactionApplyError::Internal(
                "config history storage is unavailable or unsafe; inspect daemon logs".to_string(),
            )
        })?;
        let mut proto_entries = Vec::with_capacity(entries.len());
        for entry in &entries {
            // The pinned v2 scan derives each redacted summary from the
            // same decoded object as its status and digests.
            let provenance_status = match entry.status {
                crate::config_history::HistoryStatus::Recorded => {
                    proto::ConfigHistoryProvenanceStatus::Recorded
                }
                crate::config_history::HistoryStatus::MetadataOnly => {
                    proto::ConfigHistoryProvenanceStatus::MetadataOnly
                }
                crate::config_history::HistoryStatus::Unreadable => {
                    proto::ConfigHistoryProvenanceStatus::Unreadable
                }
            };
            proto_entries.push(proto::ConfigHistoryEntry {
                index: u32::try_from(entry.index).unwrap_or(u32::MAX),
                timestamp_unix_seconds: entry.timestamp_unix_seconds,
                sha256: entry.sha256.clone().unwrap_or_default(),
                summary: entry.summary.clone(),
                source_sha256: entry.source_sha256.clone().unwrap_or_default(),
                provenance_status: provenance_status.into(),
                normalized_toml_bytes: entry.normalized_toml_bytes.unwrap_or_default(),
                metadata_only_reason: entry.metadata_only_reason.clone().unwrap_or_default(),
                principal: entry.principal.clone(),
            });
        }
        let human_text = if proto_entries.is_empty() {
            "No config snapshots recorded yet.\n".to_string()
        } else {
            format!(
                "{} config history row(s) retained; index 0 is newest and cannot be a rollback target. \
                 Use `rbgp config rollback N` only for recorded rows with N >= 1.\n",
                proto_entries.len()
            )
        };
        Ok(proto::ListConfigHistoryResponse {
            entries: proto_entries,
            human_text,
        })
    }

    /// Junos-style `rollback N`: resolve history entry N and push it through
    /// the SAME apply path as `ApplyConfigTransaction` — `apply_locked` does
    /// the plan/impact classification, commit, receipts, and (when a confirm
    /// handle is given) the whole confirmed-commit lifecycle. There is
    /// deliberately no second apply route here.
    #[cfg(test)]
    async fn rollback(
        self,
        request: proto::RollbackConfigTransactionRequest,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
        self.rollback_with_context(request, context).await
    }

    async fn rollback_with_context(
        self,
        request: proto::RollbackConfigTransactionRequest,
        context: OwnedRuntimeConfigRequestContext,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        if request.index == 0 {
            return Err(ConfigTransactionApplyError::InvalidArgument(
                "rollback index must be >= 1: index 0 is the newest config-history row".to_string(),
            ));
        }
        if request.confirm_id.is_empty() && request.confirm_timeout_seconds > 0 {
            return Err(ConfigTransactionApplyError::InvalidArgument(
                "confirm_id is required when confirm_timeout_seconds is set".to_string(),
            ));
        }
        self.execute_owned_operation(
            RuntimeConfigOperationKind::Rollback,
            None,
            context,
            "config rollback rejected: daemon is shutting down",
            "config rollback task did not complete",
            move |controller, progress| async move {
                let self_ = controller;
                // Refuse while another confirmed transaction owns the fence
                // before reading history or loading its external sources: the
                // pending refusal is the actionable error, not a source error.
                self_
                    .reject_if_pending("ConfigService.RollbackConfigTransaction")
                    .await?;
                // Resolve the entry under the coordinator lock so a concurrent
                // commit cannot shift indexes between resolution and apply.
                let index = request.index;
                let (entry, payload) = self_.rollback_payload(index)?;
                if !request.confirm_id.is_empty() {
                    validate_confirm_id(&request.confirm_id)?;
                    if request.confirm_timeout_seconds > 0 {
                        validate_confirm_timeout_seconds(request.confirm_timeout_seconds)?;
                    }
                }
                let (config_path, config_target) = self_.rollback_config_source()?;
                let (candidate_toml, preloaded) = before_pre_effect_deadline(
                    progress.pre_effect_deadline(),
                    self_.prepare_rollback_payload(
                        payload,
                        &config_path,
                        config_target,
                        request.expected_runtime_snapshot_token.clone(),
                        None,
                    ),
                )
                .await
                .ok_or_else(|| {
                    ConfigTransactionApplyError::Unavailable(
                        "peer manager did not prepare config history rollback in time; nothing was applied"
                            .to_string(),
                    )
                })??;
                let client_request_id = if request.client_request_id.is_empty() {
                    format!("config-rollback:{index}")
                } else {
                    request.client_request_id
                };
                let apply_request = proto::ApplyConfigTransactionRequest {
                    candidate_toml,
                    expected_runtime_snapshot_token: request.expected_runtime_snapshot_token,
                    client_request_id,
                    comment: request.comment,
                    confirm_id: request.confirm_id,
                    confirm_timeout_seconds: request.confirm_timeout_seconds,
                };
                let mut response = self_
                    .apply_prepared_rollback(apply_request, Some(preloaded), &progress)
                    .await?;
                // Name the restored entry only when something actually committed;
                // a noop ("already running that config") or rejected plan keeps
                // the executor's own receipt text.
                if response.status == proto::ConfigTransactionPlanStatus::Committable as i32 {
                    self_.waiting_edits_removed.store(true, Ordering::Release);
                    let _ = writeln!(
                        response.human_text,
                        "Rolled back to applied config {index} (recorded {}, sha256 {}).",
                        entry.timestamp_unix_seconds,
                        entry.sha256.as_deref().unwrap_or("unavailable")
                    );
                }
                self_.append_bmp_switch_pending(&mut response);
                Ok(response)
            },
        )
        .await
    }

    fn rollback_payload(
        &self,
        index: u32,
    ) -> Result<
        (
            crate::config_history::MixedHistoryEntry,
            crate::config_history::RollbackPayload,
        ),
        ConfigTransactionApplyError,
    > {
        let dir = self.history_dir()?;
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let entries = crate::config_history::list_mixed_at(
            dir,
            self.state_directory
                .as_ref()
                .map(|directory| &directory.file),
        )
        .map_err(|_| {
            ConfigTransactionApplyError::FailedPrecondition(
                "cannot roll back: config history storage is unavailable or unsafe".to_string(),
            )
        })?;
        let Some(entry) = entries.get(index) else {
            let noun = if entries.len() == 1 {
                "entry"
            } else {
                "entries"
            };
            return Err(ConfigErrorReason::InvalidRequest.refusal(format!(
                "cannot roll back: config history has {} retained {noun}; index {index} is out of range",
                entries.len(),
            )));
        };
        if entry.status == crate::config_history::HistoryStatus::Unreadable {
            return Err(ConfigErrorReason::InvalidRequest
                .refusal("cannot roll back an unreadable config history entry".to_string()));
        }
        if entry.status == crate::config_history::HistoryStatus::MetadataOnly {
            return Err(ConfigErrorReason::InvalidRequest.refusal(
                    "cannot roll back: selected config-history row is metadata-only because its normalized TOML exceeded the history payload limit".to_string(),
                ));
        }
        let payload = crate::config_history::read_mixed_rollback_at(
            dir,
            self.state_directory
                .as_ref()
                .map(|directory| &directory.file),
            entry,
        )
        .map_err(|_| {
            ConfigTransactionApplyError::FailedPrecondition(
                "cannot roll back: config history entry became unavailable or unsafe".to_string(),
            )
        })?;
        Ok((entry.clone(), payload))
    }

    fn rollback_config_source(
        &self,
    ) -> Result<
        (
            std::path::PathBuf,
            Option<rustbgpd_policy::datasets::SourceFileTarget>,
        ),
        ConfigTransactionApplyError,
    > {
        let accepted = self.accepted_rx.as_ref().ok_or_else(|| {
            ConfigTransactionApplyError::Unavailable(
                "accepted-config authority unavailable".to_string(),
            )
        })?;
        // The lexical path and its retained target belong to one accepted
        // generation; neither may be re-resolved after an actor await.
        let accepted = accepted.borrow().clone();
        let config_path = accepted.config_ref().file_path.clone().ok_or_else(|| {
            ConfigTransactionApplyError::FailedPrecondition(
                "cannot restore external provenance without a daemon config path".to_string(),
            )
        })?;
        Ok((
            config_path,
            accepted.config_ref().source_file_target.clone(),
        ))
    }

    async fn preview_rollback(
        &self,
        index: u32,
    ) -> Result<rustbgpd_api::peer_types::RuntimeConfigTransactionPlan, ConfigTransactionApplyError>
    {
        if index == 0 {
            return Err(ConfigTransactionApplyError::InvalidArgument(
                "rollback preview index must be >= 1".into(),
            ));
        }
        let (payload, (config_path, config_target)) = {
            let _permit = tokio::time::timeout(
                CONFIG_TRANSACTION_COORDINATOR_ACQUIRE_TIMEOUT,
                self.deps.lock.acquire(),
            )
            .await
            .map_err(|_| {
                ConfigTransactionApplyError::DeadlineExceeded(
                    "rollback preview timed out waiting for the runtime config coordinator".into(),
                )
            })??;
            // Pin the numeric index to an owned, size-bounded retained payload.
            // Release mutation admission before source loading or actor waits;
            // planning then has the same as-of semantics as ordinary Plan.
            let (_, payload) = self.rollback_payload(index)?;
            (payload, self.rollback_config_source()?)
        };
        let (_, prepared) = self
            .prepare_rollback_payload(
                payload,
                &config_path,
                config_target,
                String::new(),
                Some(self.deps.lock.clone()),
            )
            .await?;
        Ok(prepared.plan)
    }

    fn history_dir(&self) -> Result<&std::path::Path, ConfigTransactionApplyError> {
        self.deps.config_history_dir.as_deref().ok_or_else(|| {
            ConfigTransactionApplyError::FailedPrecondition(
                "config history is unavailable: this daemon is running without an \
                 config-history directory"
                    .to_string(),
            )
        })
    }

    async fn begin_confirmed_apply(
        &self,
        confirm_id: &str,
    ) -> Result<(), ConfigTransactionApplyError> {
        let mut state = self.state.lock().await;
        if let Some(failed) = &state.ambiguous_failure_confirm_id {
            return Err(ambiguous_failure_fence_error(
                "ConfigService.ApplyConfigTransaction",
                failed,
            ));
        }
        if let Some(pending) = &state.pending {
            return Err(ConfigErrorReason::Pending.refusal(format!(
                "confirmed config transaction {:?} is already awaiting confirmation",
                pending.confirm_id
            )));
        }
        if let Some(active) = &state.applying_confirm_id {
            return Err(ConfigErrorReason::Pending.refusal(format!(
                "confirmed config transaction {active:?} is already applying"
            )));
        }
        state.applying_confirm_id = Some(confirm_id.to_string());
        Ok(())
    }

    async fn clear_applying_confirm_id(&self, confirm_id: &str) {
        let mut state = self.state.lock().await;
        if state.applying_confirm_id.as_deref() == Some(confirm_id) {
            state.applying_confirm_id = None;
        }
    }

    async fn install_pending_confirmed_transaction(&self, pending: PendingConfirmedTransaction) {
        let mut state = self.state.lock().await;
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
        if let Some(existing) = &state.pending {
            error!(
                existing_confirm_id = %existing.confirm_id,
                new_confirm_id = %pending.confirm_id,
                "replacing unexpected pending confirmed config transaction state"
            );
        }
        debug_assert!(
            state.pending.is_none(),
            "begin_confirmed_apply must prevent overlapping confirmed transactions"
        );
        state.applying_confirm_id = None;
        state.last = None;
        state.pending = Some(pending);
    }

    async fn spawn_confirm_timeout(&self, confirm_id: String) {
        let controller = self.clone();
        let task_confirm_id = confirm_id.clone();
        let handle = tokio::spawn(async move {
            let deadline = {
                let state = controller.state.lock().await;
                state
                    .pending
                    .as_ref()
                    .filter(|pending| pending.confirm_id == task_confirm_id)
                    .map(|pending| pending.deadline)
            };
            let Some(deadline) = deadline else {
                return;
            };
            tokio::time::sleep_until(deadline).await;
            let wait = AutoRevertWait {
                confirm_id: task_confirm_id.clone(),
                deadline,
            };
            if let Err(error) = controller.auto_revert(wait).await {
                error!(
                    confirm_id = %task_confirm_id,
                    error = %error,
                    "confirmed config transaction auto-revert failed"
                );
            }
        });
        let mut state = self.state.lock().await;
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.confirm_id == confirm_id)
        {
            if let Some(previous) = state.timer.replace(handle) {
                previous.abort();
            }
        } else {
            handle.abort();
        }
    }

    async fn auto_revert(self, wait: AutoRevertWait) -> Result<(), ConfigTransactionApplyError> {
        let confirm_id = wait.confirm_id.clone();
        self.execute_owned_operation(
            RuntimeConfigOperationKind::AutoRevert,
            Some(wait.clone()),
            OwnedRuntimeConfigRequestContext::detached(),
            "config transaction auto-revert rejected: daemon is shutting down",
            "config transaction auto-revert task did not complete",
            move |controller, mut progress| async move {
                // Bound to the armed deadline: a waiter left over from before a
                // rollback-duration reset owns nothing and steps aside for the
                // re-armed timer's own waiter.
                let Some(pending) = controller.pending_for_timeout(&wait).await else {
                    return Ok(());
                };
                if tokio::time::Instant::now() < pending.deadline {
                    return Ok(());
                }
                // No caller: never attribute a timeout to the original committer.
                progress.principal = Some(Arc::from(""));
                progress.timer_undo = true;
                progress.begin_settling();
                match controller
                    .rollback_pending_locked(&pending, &progress)
                    .await
                {
                    Ok((response, sessions)) => {
                        let mut outcome = rollback_outcome(
                            "Confirmed config transaction timed out and was automatically rolled back",
                            &sessions,
                        );
                        controller.append_bmp_switch_pending_inline(&mut outcome);
                        controller
                            .remove_pending_after_rollback(
                                &confirm_id,
                                proto::ConfigTransactionConfirmationStatus::AutoReverted,
                                response.runtime_snapshot_token,
                                outcome,
                                false,
                            )
                            .await?;
                        controller
                            .metrics
                            .record_config_transaction_lifecycle("auto_revert", "success");
                        info!(confirm_id, "confirmed config transaction auto-reverted");
                        Ok(())
                    }
                    Err(error) => {
                        // LAN-277: keep the transaction pending on a failed
                        // auto-revert (fence closed, journal retained). The
                        // one-shot timer has already fired and is NOT re-armed —
                        // retrying in a loop against a persistently failing
                        // rollback would spin; the operator resolves it by
                        // retrying abort, confirming, resetting the rollback
                        // duration (which re-arms the timer), or restarting.
                        controller
                            .mark_pending_rollback_failed(
                                &confirm_id,
                                proto::ConfigTransactionConfirmationStatus::AutoRevertFailed,
                                error.fence_reason(),
                            )
                            .await;
                        controller
                            .metrics
                            .record_config_transaction_lifecycle("auto_revert", "failure");
                        Err(error)
                    }
                }
            },
        )
        .await
    }

    async fn matching_pending(
        &self,
        confirm_id: &str,
    ) -> Result<PendingConfirmedTransaction, ConfigTransactionApplyError> {
        let state = self.state.lock().await;
        let Some(pending) = &state.pending else {
            return Err(ConfigErrorReason::NoPending
                .refusal("no confirmed config transaction is pending".to_string()));
        };
        if pending.confirm_id != confirm_id {
            // Not a request to correct: after a lost reply the named
            // transaction can have ended and another one can have begun. A
            // client must not take over the ID that is pending now.
            return Err(ConfigErrorReason::Pending.refusal(format!(
                "confirmed config transaction id mismatch: pending {:?}",
                pending.confirm_id
            )));
        }
        Ok(pending.clone())
    }

    async fn pending_for_timeout(
        &self,
        wait: &AutoRevertWait,
    ) -> Option<PendingConfirmedTransaction> {
        let state = self.state.lock().await;
        state
            .pending
            .as_ref()
            .filter(|pending| {
                pending.confirm_id == wait.confirm_id && pending.deadline == wait.deadline
            })
            .cloned()
    }

    async fn take_matching_pending(
        &self,
        confirm_id: &str,
    ) -> Result<PendingConfirmedTransaction, ConfigTransactionApplyError> {
        let mut state = self.state.lock().await;
        let Some(pending) = state.pending.take() else {
            return Err(ConfigErrorReason::NoPending
                .refusal("no confirmed config transaction is pending".to_string()));
        };
        if pending.confirm_id != confirm_id {
            let pending_id = pending.confirm_id.clone();
            state.pending = Some(pending);
            return Err(ConfigErrorReason::Pending.refusal(format!(
                "confirmed config transaction id mismatch: pending {pending_id:?}"
            )));
        }
        if let Some(timer) = state.timer.take() {
            timer.abort();
        }
        Ok(pending)
    }

    /// Roll a pending confirmed transaction back to its prior snapshot.
    /// Returns the response and what became of the sessions it could not
    /// restore in place.
    async fn rollback_pending_locked(
        &self,
        pending: &PendingConfirmedTransaction,
        progress: &RuntimeConfigMutationProgress,
    ) -> Result<(proto::ConfigTransactionApplyResponse, SessionReport), ConfigTransactionApplyError>
    {
        // No expected runtime snapshot token: that token is a caller's
        // Plan→Apply change detector and hashes the live update-group
        // membership alongside the config, so any session going up or down
        // inside the confirm window moves it. This rollback is not a caller
        // with a stale view. It restores the snapshot this transaction
        // recorded, under the runtime-config coordinator, while the pending
        // fence refuses every other config writer — nothing the token could
        // detect here is a reason to keep the unconfirmed candidate running.
        let request = proto::ApplyConfigTransactionRequest {
            candidate_toml: pending.prior_snapshot.normalized_toml().to_string(),
            expected_runtime_snapshot_token: String::new(),
            client_request_id: format!("confirmed-rollback:{}", pending.confirm_id),
            comment: "confirmed transaction rollback".to_string(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        };
        let prior = &pending.prior_snapshot;
        let accepted = &pending.prior_document;
        let peer_mgr_internal_tx = self.peer_mgr_internal_tx.as_ref().ok_or_else(|| {
            ConfigTransactionApplyError::Unavailable(
                "typed config transaction staging is unavailable".to_string(),
            )
        })?;
        let document = self
            .revertible_document(accepted, prior, &pending.confirm_id, progress)
            .await;
        let plan = self
            .plan_preloaded_snapshot(Arc::clone(prior), None, None, true)
            .await?;
        // The journal holds only the accepted document. If the daemon stops
        // after the write below, the next start must know this other one.
        if !Arc::ptr_eq(&document, accepted)
            && let Some(files) = &pending.v3_files
            && let Err(error) = files.record_undo_document(document.normalized_toml())
        {
            warn!(
                error_kind = ?error.kind(),
                "failed to record the undo's config in the v3 commit-confirm metadata; if the daemon stops during this undo, it can refuse the next start"
            );
        }
        // The rollback restores the chains the candidate replaced; it is
        // not a forward edit, so it is not refused for a peer that lost
        // Route Refresh inside the confirm window, and it is never unwound
        // back to the candidate.
        let (response, sessions) = apply_config_transaction_locked_with_preloaded(
            &self.deps,
            request,
            Some(document.normalized_toml().to_string()),
            Some(plan),
            Some(peer_mgr_internal_tx),
            progress,
            true,
            ImportPolicyInstall::Restore,
        )
        .await
        .map_err(ApplyFailure::into_apply_error)?;
        if !sessions.reset_sessions.is_empty() {
            warn!(
                confirm_id = %pending.confirm_id,
                reset_sessions = %sessions
                    .reset_sessions
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                "confirmed config transaction rollback reset sessions that did not negotiate Route Refresh"
            );
        }
        // A rollback whose re-apply plan did not commit leaves the
        // aborted/expired candidate running — that is a rollback failure,
        // not a success, and the caller must record AbortFailed /
        // AutoRevertFailed. Noop is genuine success (the runtime already
        // matches the rollback snapshot).
        match proto::ConfigTransactionPlanStatus::try_from(response.status) {
            Ok(
                proto::ConfigTransactionPlanStatus::Noop
                | proto::ConfigTransactionPlanStatus::Committable,
            ) => {
                // The edits that waited before the transaction wait again.
                let removed = document.normalized_toml() == prior.normalized_toml();
                self.waiting_edits_removed.store(removed, Ordering::Release);
                Ok((response, sessions))
            }
            Ok(proto::ConfigTransactionPlanStatus::Rejected) => {
                Err(ConfigTransactionApplyError::FailedPrecondition(format!(
                    "confirmed-transaction rollback was rejected; the unconfirmed candidate is still running: {}",
                    response.human_text.trim()
                )))
            }
            Ok(proto::ConfigTransactionPlanStatus::Unspecified) | Err(_) => {
                Err(ConfigTransactionApplyError::Internal(format!(
                    "confirmed-transaction rollback returned unexpected plan status {}",
                    response.status
                )))
            }
        }
    }

    async fn cleanup_uncommitted_authority(
        &self,
        confirm_id: &str,
        files: Option<&crate::confirm_journal::v3::PendingFiles>,
        context: &'static str,
    ) -> Result<(), ConfigTransactionApplyError> {
        let Some(files) = files else {
            return Ok(());
        };
        match files.remove_locator_authority() {
            Ok(()) => {
                let cleanup = self.claim_v3(files, context);
                let mut state = self.state.lock().await;
                if state.applying_confirm_id.as_deref() == Some(confirm_id) {
                    state.applying_confirm_id = None;
                }
                drop(state);
                self.hand_off_v3(cleanup, context);
                Ok(())
            }
            Err(error) => {
                let mut state = self.state.lock().await;
                state.ambiguous_failure_confirm_id = Some(confirm_id.to_string());
                Err(ConfigTransactionApplyError::RecoveryRequired {
                    reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                    message: format!(
                        "confirm outcome is ambiguous because durable v3 locator removal could not be proven ({:?}); config mutation admission is being fenced and the daemon will exit for supervised recovery",
                        error.kind()
                    ),
                })
            }
        }
    }

    /// Consume the pending transaction after a SUCCESSFUL abort/auto-revert
    /// rollback. The rollback re-persisted the pre-transaction config, so the
    /// journal is consumed. A FAILED rollback never reaches here — it keeps
    /// the transaction pending with the journal retained (see
    /// `mark_pending_rollback_failed`).
    async fn remove_pending_after_rollback(
        &self,
        confirm_id: &str,
        status: proto::ConfigTransactionConfirmationStatus,
        runtime_snapshot_token: String,
        mut human_text: String,
        abort_timer: bool,
    ) -> Result<String, ConfigTransactionApplyError> {
        let matched = self.matching_pending(confirm_id).await?;
        let residue_cleanup = if let Some(files) = &matched.v3_files {
            if let Err(error) = files.remove_locator_authority() {
                // The restore succeeded. Record the fence for status without
                // rewriting the journal after its locator may have gone.
                let reason = RuntimeConfigFenceReason::PublicationAmbiguous;
                let failed = if abort_timer {
                    proto::ConfigTransactionConfirmationStatus::AbortFailed
                } else {
                    proto::ConfigTransactionConfirmationStatus::AutoRevertFailed
                };
                let mut state = self.state.lock().await;
                if let Some(pending) = state.pending.as_mut()
                    && pending.confirm_id == confirm_id
                {
                    pending.rollback_failed = Some((failed, Some(reason)));
                }
                return Err(ConfigTransactionApplyError::RecoveryRequired {
                    reason,
                    message: format!(
                        "rollback restored the prior config but remains nonterminal because durable v3 locator removal failed ({:?})",
                        error.kind()
                    ),
                });
            }
            self.claim_v3(files, "confirmed rollback")
        } else {
            None
        };
        // The prior runtime, file, owner roster and journal all agree now.
        // A refused or ambiguous restore must never issue a restart.
        if let Some(trial) = matched.limit_trial {
            human_text.push_str(
                &finish_transaction_limits(
                    self.peer_mgr_internal_tx
                        .as_ref()
                        .expect("typed transaction"),
                    trial,
                    true,
                )
                .await?,
            );
        }
        let mut state = self.state.lock().await;
        let Some(pending) = state.pending.take() else {
            return Ok(human_text);
        };
        if pending.confirm_id != confirm_id {
            state.pending = Some(pending);
            return Ok(human_text);
        }
        let timer = state.timer.take();
        if abort_timer && let Some(timer) = timer {
            timer.abort();
        }
        state.last = Some(ConfirmedTransactionRecord {
            confirm_id: pending.confirm_id,
            status,
            timeout_seconds: pending.timeout_seconds,
            deadline_unix_seconds: pending.deadline_unix_seconds,
            committed_sections: pending.committed_sections,
            runtime_snapshot_token,
            human_text: human_text.clone(),
        });
        drop(state);
        self.hand_off_v3(residue_cleanup, "confirmed rollback");
        Ok(human_text)
    }

    fn claim_v3(
        &self,
        files: &crate::confirm_journal::v3::PendingFiles,
        context: &'static str,
    ) -> Option<V3Handoff> {
        let active = Arc::clone(&self.v3_residue_cleanup_active);
        if active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            warn!(context, "v3 terminal residue cleanup is already active");
            return None;
        }
        let reservation = V3Reservation(active);
        let (cleanup, failed) = files.claim_terminal_residue();
        failed.then(|| warn!(context, "v3 terminal residue claim was incomplete"));
        cleanup.map(|cleanup| (cleanup, reservation))
    }

    fn hand_off_v3(&self, handoff: Option<V3Handoff>, context: &'static str) {
        let Some((cleanup, reservation)) = handoff else {
            return;
        };
        debug_assert!(self.v3_residue_cleanup_active.load(Ordering::Acquire));
        #[cfg(test)]
        if self
            .v3_residue_cleanup_spawn_fail
            .swap(false, Ordering::AcqRel)
        {
            warn!(context, "v3 residue cleanup could not start");
            return;
        }
        match std::thread::Builder::new()
            .name("rustbgpd-v3-cleanup".to_string())
            .spawn(move || {
                let _reservation = reservation;
                if cleanup.cleanup() {
                    warn!(context, "v3 residue cleanup failed");
                }
            }) {
            Ok(handle) => {
                #[cfg(test)]
                {
                    *self
                        .v3_residue_cleanup_thread
                        .lock()
                        .expect("cleanup thread handle slot must not be poisoned") = Some(handle);
                }
                #[cfg(not(test))]
                drop(handle);
            }
            Err(error) => warn!(
                context,
                error_kind = ?error.kind(),
                "v3 locator is durably absent, but residue cleanup could not start"
            ),
        }
    }

    /// LAN-277: record a FAILED abort/auto-revert rollback on the still-pending
    /// transaction. The pending entry (and with it the mutation fence and the
    /// on-disk revert journal) is deliberately NOT consumed — the daemon could
    /// not restore the pre-transaction state, so the transaction has not
    /// reached a terminal outcome.
    async fn mark_pending_rollback_failed(
        &self,
        confirm_id: &str,
        status: proto::ConfigTransactionConfirmationStatus,
        fence: Option<RuntimeConfigFenceReason>,
    ) {
        let mut state = self.state.lock().await;
        if let Some(pending) = state.pending.as_mut()
            && pending.confirm_id == confirm_id
        {
            pending.rollback_failed = Some((status, fence));
            // Persist the failure into the retained on-disk journal so a
            // later boot's revert diagnostics can say "a rollback already
            // failed; the pre-restart state was uncertain" instead of the
            // generic never-confirmed message. Best-effort: the journal
            // (with the proven rollback snapshot) is already on disk, and
            // failing to annotate it must not mask the rollback failure.
            if let Some(files) = &pending.v3_files
                && let Err(error) = files.record_rollback_failed()
            {
                warn!(
                    error_kind = ?error.kind(),
                    "failed to record rollback failure in the v3 commit-confirm metadata"
                );
            }
        }
    }

    async fn set_last_record(&self, record: ConfirmedTransactionRecord) {
        let mut state = self.state.lock().await;
        state.last = Some(record);
    }

    async fn last_confirmation(&self) -> Option<proto::ConfigTransactionConfirmation> {
        self.state
            .lock()
            .await
            .last
            .as_ref()
            .map(record_confirmation_proto)
    }
}

type V3Handoff = (
    crate::confirm_journal::v3::TerminalResidueCleanup,
    V3Reservation,
);

struct V3Reservation(Arc<AtomicBool>);

impl Drop for V3Reservation {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Internal apply-pipeline failure carrying an exact recovery classification.
///
/// `fence_reason == None` means the daemon can prove nothing of the candidate
/// survives: the config file was never replaced and every live mutation was
/// rolled back, so the pre-transaction revert journal is redundant and may be
/// removed. A reason marks a window that must retain ownership:
///
/// - **(a) post-persist finalization failure** — the candidate is already
///   durable on disk when a later step (`commit_config_snapshot_stage`) fails;
/// - **(b) persistence-acknowledgement loss** — the persister's reply channel
///   dropped, so the config file may or may not now hold the candidate;
/// - **(c) compound rollback failure** — the rollback of live/staged state
///   itself failed, leaving the runtime part-candidate.
///
/// Public API surfaces strip this to the inner error; only the confirmed-apply
/// path inspects the flag (journal retention + mutation fence).
#[derive(Debug)]
struct ApplyFailure {
    error: ConfigTransactionApplyError,
    fence_reason: Option<RuntimeConfigFenceReason>,
    /// Only an acknowledged full snapshot restore has a trial to settle.
    /// In particular a refusal to stage must not depend on another send.
    restored_snapshot: bool,
}

impl ApplyFailure {
    fn fenced(error: ConfigTransactionApplyError, fence_reason: RuntimeConfigFenceReason) -> Self {
        Self {
            error,
            fence_reason: Some(fence_reason),
            restored_snapshot: false,
        }
    }

    /// Mark a clean failure as following runtime effects that were all
    /// compensated: the caller still reports its code, plus the shared
    /// fully-compensated marker. A fenced failure is unchanged.
    fn fully_compensated(self) -> Self {
        if self.fence_reason.is_some() {
            return self;
        }
        Self {
            error: self.error.fully_compensated(),
            ..self
        }
    }

    fn snapshot_restored(mut self, visible_effects: bool) -> Self {
        self.restored_snapshot = true;
        if visible_effects {
            self.fully_compensated()
        } else {
            self
        }
    }

    fn into_apply_error(self) -> ConfigTransactionApplyError {
        match self.fence_reason {
            Some(reason) => ConfigTransactionApplyError::RecoveryRequired {
                reason,
                message: self.error.to_string(),
            },
            None => self.error,
        }
    }
}

impl From<ConfigTransactionApplyError> for ApplyFailure {
    fn from(error: ConfigTransactionApplyError) -> Self {
        let fence_reason = match &error {
            ConfigTransactionApplyError::RecoveryRequired { reason, .. } => Some(*reason),
            _ => None,
        };
        Self {
            error,
            fence_reason,
            restored_snapshot: false,
        }
    }
}

/// The LAN-277 mutation-fence rejection for the wedged (ambiguous confirmed
/// apply failure) state.
fn ambiguous_failure_fence_error(operation: &str, confirm_id: &str) -> ConfigTransactionApplyError {
    ConfigErrorReason::OutcomeUnknown.refusal(format!(
        "{operation} is blocked: confirmed config transaction {confirm_id:?} failed with an \
         ambiguous outcome and its revert journal is retained; restart rustbgpd to boot-revert \
         to the pre-transaction config before further config mutations"
    ))
}

fn validate_apply_request(
    request: &proto::ApplyConfigTransactionRequest,
) -> Result<(), ConfigTransactionApplyError> {
    rustbgpd_api::server::validate_config_transaction_apply_metadata(request)
}

fn parse_confirmed_apply_mode(
    request: &proto::ApplyConfigTransactionRequest,
) -> Result<Option<ConfirmedApplyMode>, ConfigTransactionApplyError> {
    if request.confirm_id.is_empty() {
        return Ok(None);
    }
    let confirm_id = validate_confirm_id(&request.confirm_id)?;
    let timeout_seconds = if request.confirm_timeout_seconds == 0 {
        DEFAULT_CONFIRM_TIMEOUT_SECONDS
    } else {
        request.confirm_timeout_seconds
    };
    let timeout_seconds = validate_confirm_timeout_seconds(timeout_seconds)?;
    Ok(Some(ConfirmedApplyMode {
        confirm_id,
        timeout_seconds,
    }))
}

fn validate_confirm_timeout_seconds(
    timeout_seconds: u32,
) -> Result<u32, ConfigTransactionApplyError> {
    if timeout_seconds == 0 {
        return Err(ConfigTransactionApplyError::InvalidArgument(
            "confirm_timeout_seconds must be positive".to_string(),
        ));
    }
    if timeout_seconds > MAX_CONFIRM_TIMEOUT_SECONDS {
        return Err(ConfigTransactionApplyError::InvalidArgument(format!(
            "confirm_timeout_seconds must be <= {MAX_CONFIRM_TIMEOUT_SECONDS}"
        )));
    }
    Ok(timeout_seconds)
}

fn validate_confirm_id(confirm_id: &str) -> Result<String, ConfigTransactionApplyError> {
    if confirm_id.trim().is_empty() {
        return Err(ConfigTransactionApplyError::InvalidArgument(
            "confirm_id is required".to_string(),
        ));
    }
    if confirm_id.chars().count() > MAX_CONFIRM_ID_CHARS {
        return Err(ConfigTransactionApplyError::InvalidArgument(format!(
            "confirm_id must be at most {MAX_CONFIRM_ID_CHARS} characters"
        )));
    }
    if confirm_id.chars().any(char::is_control) {
        return Err(ConfigTransactionApplyError::InvalidArgument(
            "confirm_id must not contain control characters".to_string(),
        ));
    }
    Ok(confirm_id.to_string())
}

fn pending_confirmation_proto(
    pending: &PendingConfirmedTransaction,
    human_text: &str,
) -> proto::ConfigTransactionConfirmation {
    proto::ConfigTransactionConfirmation {
        status: proto::ConfigTransactionConfirmationStatus::Pending.into(),
        confirm_id: pending.confirm_id.clone(),
        timeout_seconds: pending.timeout_seconds,
        deadline_unix_seconds: pending.deadline_unix_seconds,
        committed_sections: pending.committed_sections.clone(),
        runtime_snapshot_token: pending.runtime_snapshot_token.clone(),
        human_text: human_text.to_string(),
    }
}

fn record_confirmation_proto(
    record: &ConfirmedTransactionRecord,
) -> proto::ConfigTransactionConfirmation {
    proto::ConfigTransactionConfirmation {
        status: record.status.into(),
        confirm_id: record.confirm_id.clone(),
        timeout_seconds: record.timeout_seconds,
        deadline_unix_seconds: record.deadline_unix_seconds,
        committed_sections: record.committed_sections.clone(),
        runtime_snapshot_token: record.runtime_snapshot_token.clone(),
        human_text: record.human_text.clone(),
    }
}

#[cfg(test)]
async fn apply_config_transaction(
    deps: Arc<FibTableControlDeps>,
    request: proto::ApplyConfigTransactionRequest,
) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
    validate_apply_request(&request)?;

    let join = tokio::spawn(async move {
        let _guard = deps.lock.acquire().await?;
        apply_config_transaction_locked(
            &deps,
            request,
            None,
            None,
            &RuntimeConfigMutationProgress::default(),
            true,
        )
        .await
        .map_err(ApplyFailure::into_apply_error)
    });

    join.await.map_err(|_| {
        ConfigTransactionApplyError::Internal(
            "config transaction apply task did not complete".to_string(),
        )
    })?
}

#[cfg(test)]
async fn apply_config_transaction_with_internal(
    deps: Arc<FibTableControlDeps>,
    request: proto::ApplyConfigTransactionRequest,
    peer_mgr_internal_tx: mpsc::Sender<InternalCommand>,
) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
    validate_apply_request(&request)?;
    let join = tokio::spawn(async move {
        let _guard = deps.lock.acquire().await?;
        apply_config_transaction_locked(
            &deps,
            request,
            None,
            Some(&peer_mgr_internal_tx),
            &RuntimeConfigMutationProgress::default(),
            true,
        )
        .await
        .map_err(ApplyFailure::into_apply_error)
    });
    join.await.map_err(|_| {
        ConfigTransactionApplyError::Internal(
            "config transaction apply task did not complete".to_string(),
        )
    })?
}

/// A forward edit: it stays qualified, and resets no session when it
/// succeeds.
async fn apply_config_transaction_locked(
    deps: &FibTableControlDeps,
    request: proto::ApplyConfigTransactionRequest,
    document: Option<String>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    progress: &RuntimeConfigMutationProgress,
    verify_external_inputs: bool,
) -> Result<proto::ConfigTransactionApplyResponse, ApplyFailure> {
    apply_config_transaction_locked_with_preloaded(
        deps,
        request,
        document,
        None,
        peer_mgr_internal_tx,
        progress,
        verify_external_inputs,
        ImportPolicyInstall::Change,
    )
    .await
    .map(|(response, _)| response)
}

/// Apply a config transaction. `install` is `Restore` only for the rollback
/// of a pending commit-confirmed transaction; it reaches the live-policy
/// family, which restores the prior chains instead of applying a forward
/// edit. `document` is the config file to write when it differs from the
/// candidate to run: an edit that waits for a restart is in the file only.
/// Returns the response and the sessions a restore reset.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "planning, typed-candidate verification, and family dispatch share one transaction boundary"
)]
async fn apply_config_transaction_locked_with_preloaded(
    deps: &FibTableControlDeps,
    request: proto::ApplyConfigTransactionRequest,
    document: Option<String>,
    preloaded: Option<PlannedTransactionConfig>,
    peer_mgr_internal_tx: Option<&mpsc::Sender<InternalCommand>>,
    progress: &RuntimeConfigMutationProgress,
    verify_external_inputs: bool,
    install: ImportPolicyInstall,
) -> Result<(proto::ConfigTransactionApplyResponse, SessionReport), ApplyFailure> {
    let (plan, candidate, typed_plan) = if let Some(planned) = preloaded {
        (planned.plan, planned.candidate, true)
    } else {
        // The config-transaction path loads the candidate with external-source
        // capture so the typed plan below can verify identity against the
        // accepted snapshot (ADR-0130); the gNMI Set bridge loads plain and
        // stays behind the presence fence. Apply is operator-only, so the
        // candidate may name new source paths; reading them stays off the
        // async workers, and errors quote no file text.
        let candidate_toml = request.candidate_toml.clone();
        let candidate = tokio::task::spawn_blocking(move || {
            Config::load_rpc_candidate(
                &candidate_toml,
                "candidate runtime config transaction",
                verify_external_inputs,
                None,
            )
        })
        .await
        .map_err(|error| {
            ConfigTransactionApplyError::Unavailable(format!(
                "config candidate load failed: {error}; nothing was applied"
            ))
        })?
        .map_err(|error| match error {
            crate::config::CandidateLoadError::Invalid(message)
            | crate::config::CandidateLoadError::ConfigReplaced(message) => {
                ConfigTransactionApplyError::InvalidArgument(message)
            }
            crate::config::CandidateLoadError::Unavailable(message) => {
                ConfigTransactionApplyError::Unavailable(message)
            }
        })?;
        let plan = before_pre_effect_deadline(
            progress.pre_effect_deadline(),
            plan_candidate(
                &deps.peer_mgr_tx,
                request.candidate_toml.clone(),
                request.expected_runtime_snapshot_token.clone(),
                verify_external_inputs,
            ),
        )
        .await
        .ok_or_else(|| {
            ConfigTransactionApplyError::Unavailable(
                "peer manager did not answer initial config transaction plan in time; nothing was applied"
                    .to_string(),
            )
        })??;
        (plan, Box::new(candidate), false)
    };

    match plan.status {
        RuntimeConfigTransactionStatus::Noop => {
            return Ok((
                proto::ConfigTransactionApplyResponse {
                    status: proto::ConfigTransactionPlanStatus::Noop.into(),
                    runtime_snapshot_token: plan.runtime_snapshot_token,
                    committed_sections: Vec::new(),
                    human_text: "No changes.\n".to_string(),
                    confirmation: None,
                    update_group_impact: Some(rustbgpd_api::update_group_impact_to_proto(
                        plan.update_group_impact,
                    )),
                },
                SessionReport::default(),
            ));
        }
        RuntimeConfigTransactionStatus::Rejected => {
            let mut response = rejected_response(plan.runtime_snapshot_token);
            if crate::config::neighbor_catalog_sections(
                &plan.supported_sections,
                TRANSACTION_NEIGHBOR_ADD_SECTION,
            ) || (typed_plan
                && crate::config::neighbor_catalog_sections(
                    &plan.supported_sections,
                    TRANSACTION_NEIGHBOR_DELETE_SECTION,
                ))
            {
                // Explain an existing owner on add and the two-step inverse on rollback.
                response.human_text = plan.human_text;
            }
            return Ok((response, SessionReport::default()));
        }
        RuntimeConfigTransactionStatus::Committable => {}
    }

    let peer_mgr_internal_tx = peer_mgr_internal_tx.ok_or_else(|| {
        ConfigTransactionApplyError::Unavailable(
            "typed config transaction staging is unavailable".to_string(),
        )
    })?;

    let committed_candidate_toml = plan
        .committed_candidate
        .clone()
        .ok_or_else(|| {
            ConfigTransactionApplyError::Internal(
                "committable config transaction plan omitted its candidate".to_string(),
            )
        })?
        .into_inner();
    let (plan, candidate) = if typed_plan {
        (plan, *candidate)
    } else {
        let typed = before_pre_effect_deadline(
            progress.pre_effect_deadline(),
            plan_loaded_candidate(
                peer_mgr_internal_tx,
                candidate,
                request.expected_runtime_snapshot_token.clone(),
            ),
        )
        .await
        .ok_or_else(|| {
            ConfigTransactionApplyError::Unavailable(
                "peer manager did not answer initial typed config transaction plan in time; nothing was applied"
                    .to_string(),
            )
        })??;
        let typed_candidate = typed
            .plan
            .committed_candidate
            .as_ref()
            .map(rustbgpd_api::peer_types::RuntimeConfigTransactionCandidate::as_str);
        if typed_candidate != Some(committed_candidate_toml.as_str()) {
            return Err(ConfigErrorReason::Replan.refusal(
                "typed transaction candidate changed while it was being planned; retry against a fresh runtime snapshot"
                    .to_string(),
            )
            .into());
        }
        // A binding learned between the two plans can turn the same text into a
        // combined change, so the later plan picks the executor.
        (typed.plan, *typed.candidate)
    };
    let family = if plan.generation {
        Some(ApplyFamily::Generation)
    } else {
        apply_family(&plan.supported_sections)
    };
    let Some(family) = family else {
        return Ok((
            rejected_response(plan.runtime_snapshot_token),
            SessionReport::default(),
        ));
    };
    let config_tx = deps.config_tx.clone().ok_or_else(|| {
        ConfigTransactionApplyError::FailedPrecondition(
            "config transactions are unavailable: this daemon is running without config \
             persistence"
                .to_string(),
        )
    })?;
    // An automatic rollback is never held up: its VRFs ran before.
    #[cfg(target_os = "linux")]
    if install == ImportPolicyInstall::Change
        && (plan.supported_sections.iter()).any(|s| s == crate::config::TRANSACTION_VRF_SECTION)
        && let Some(accepted) = deps.accepted_rx.as_ref().map(|rx| rx.borrow().clone())
        && let Some(Some(error)) = before_pre_effect_deadline(
            progress.pre_effect_deadline(),
            crate::vrf_runtime::wrong_device_table(accepted.config_ref(), &candidate),
        )
        .await
    {
        return Err(ConfigTransactionApplyError::FailedPrecondition(format!(
            "{error}; nothing was applied"
        ))
        .into());
    }
    // Post-commit token comes from the plan (computed under the peer-manager's
    // key); the apply path can't recompute a key-consistent token itself.
    let post_commit_runtime_snapshot_token = plan.post_commit_runtime_snapshot_token;
    let update_group_impact = rustbgpd_api::update_group_impact_to_proto(plan.update_group_impact);
    let moves_policies = matches!(
        family,
        ApplyFamily::LivePolicyImpact | ApplyFamily::Generation
    );
    let authoritative_candidate = moves_policies.then(|| Box::new(candidate.clone()));
    progress.begin_mutation();
    let publication = dispatch_configured_owner_publication(
        &deps.peer_mgr_tx,
        OWNER_PUBLICATION_TIMEOUT,
        progress.pre_effect_deadline(),
        ConfiguredOwnerPublicationOperation::Begin,
    )
    .await
    .begin_result()
    .map_err(|(error, fence_reason)| ApplyFailure {
        error: ConfigTransactionApplyError::Internal(error.to_string()),
        fence_reason,
        restored_snapshot: false,
    })?;
    let committed = commit_apply_family(
        deps,
        peer_mgr_internal_tx,
        &config_tx,
        family,
        document.unwrap_or(committed_candidate_toml),
        candidate,
        plan.supported_sections,
        post_commit_runtime_snapshot_token,
        update_group_impact,
        install,
        progress,
    )
    .await;
    let trial = (install == ImportPolicyInstall::Change && family != ApplyFamily::FibTables)
        .then_some(publication);
    let (mut response, mut sessions) = match committed {
        Ok(committed) => committed,
        Err(mut error) => {
            if error.fence_reason.is_none() {
                dispatch_configured_owner_publication(
                    &deps.peer_mgr_tx,
                    OWNER_PUBLICATION_TIMEOUT,
                    None,
                    ConfiguredOwnerPublicationOperation::Discard(publication),
                )
                .await
                .settlement_result()
                .map_err(|(error, reason)| {
                    ApplyFailure::fenced(
                        ConfigTransactionApplyError::Internal(error.to_string()),
                        reason,
                    )
                })?;
                if error.restored_snapshot
                    && let Some(trial) = trial
                {
                    let report =
                        finish_transaction_limits(peer_mgr_internal_tx, trial, true).await?;
                    append_limit_report(&mut error.error, &report);
                }
            }
            return Err(error);
        }
    };
    if moves_policies {
        // The candidate is already durable and live here: a re-plan failure
        // must not read as a clean no-effect error, which would drop a
        // confirmed apply's revert authority (ADR-0127: finalization of a
        // durably published candidate failed).
        let authoritative = plan_loaded_candidate(
            peer_mgr_internal_tx,
            authoritative_candidate.expect("live policy candidate retained"),
            String::new(),
        )
        .await
        .map_err(|error| {
            ApplyFailure::fenced(
                ConfigTransactionApplyError::Internal(format!(
                    "persisted configuration was committed but its post-commit runtime snapshot could not be planned: {error}"
                )),
                RuntimeConfigFenceReason::KnownDivergence,
            )
        })?;
        response.runtime_snapshot_token = authoritative.plan.runtime_snapshot_token;
    }
    dispatch_configured_owner_publication(
        &deps.peer_mgr_tx,
        OWNER_PUBLICATION_TIMEOUT,
        None,
        if response.status == i32::from(proto::ConfigTransactionPlanStatus::Committable) {
            ConfiguredOwnerPublicationOperation::Publish(publication)
        } else {
            ConfiguredOwnerPublicationOperation::Discard(publication)
        },
    )
    .await
    .settlement_result()
    .map_err(|(error, reason)| {
        ApplyFailure::fenced(
            ConfigTransactionApplyError::Internal(error.to_string()),
            reason,
        )
    })?;
    if let Some(trial) = trial {
        if request.confirm_id.is_empty() {
            finish_transaction_limits(peer_mgr_internal_tx, trial, false).await?;
        } else {
            sessions.limit_trial = Some(trial);
        }
    }
    Ok((response, sessions))
}

async fn finish_transaction_limits(
    manager: &mpsc::Sender<InternalCommand>,
    trial: ConfiguredOwnerPublicationReceipt,
    restore: bool,
) -> Result<String, ConfigTransactionApplyError> {
    let (reply, result) = oneshot::channel();
    manager
        .send(InternalCommand::FinishTransactionLimits {
            trial,
            restore,
            reply,
        })
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::KnownDivergence,
            message: "peer manager unavailable while settling transaction prefix limits".into(),
        })?;
    result
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager did not acknowledge transaction prefix-limit settlement".into(),
        })
}

fn append_limit_report(error: &mut ConfigTransactionApplyError, report: &str) {
    use ConfigTransactionApplyError as Error;
    match error {
        Error::FullyCompensated(inner) => append_limit_report(inner, report),
        Error::InvalidArgument(text)
        | Error::NotFound(text)
        | Error::FailedPrecondition(text)
        | Error::Refused(_, text)
        | Error::Unavailable(text)
        | Error::DeadlineExceeded(text)
        | Error::Internal(text)
        | Error::RecoveryRequired { message: text, .. } => text.push_str(report),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the transaction executor carries candidate, receipt, and commit-token state"
)]
async fn commit_apply_family(
    deps: &FibTableControlDeps,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    family: ApplyFamily,
    candidate_toml: String,
    candidate: Config,
    supported_sections: Vec<String>,
    post_commit_runtime_snapshot_token: String,
    update_group_impact: proto::UpdateGroupImpactPlan,
    install: ImportPolicyInstall,
    progress: &RuntimeConfigMutationProgress,
) -> Result<(proto::ConfigTransactionApplyResponse, SessionReport), ApplyFailure> {
    // ADR-0113 deliberately INVERTS ADR-0076's apply-live-before-persist
    // order for outbound prefix maxima. Applying a raise or removal first
    // would admit routes above the old maximum, and a later persistence
    // failure could not roll that back: the undo is a lowering whose
    // precondition (usage at or below the maximum) the newly admitted routes
    // may already have invalidated. So the candidate is preflighted into an
    // inactive prepared transaction here, the family commit below persists,
    // and activation follows the acknowledgement.
    let prepared = prepare_outbound_prefix_limit_transaction(deps, &candidate).await?;
    // A generation's sessions run the candidate before the file does. Until
    // then the tighter of both maxima holds, as in a reload.
    let staged = family == ApplyFamily::Generation;
    if staged && let (Some(rib_tx), Some(txn)) = (deps.rib_tx.as_ref(), prepared) {
        match crate::reload::stage_outbound_prefix_limits(rib_tx, txn).await {
            Ok(()) => {}
            Err(Some(error)) => {
                let _ = crate::reload::finish_outbound_prefix_limits(rib_tx, txn, false).await;
                return Err(ConfigTransactionApplyError::FailedPrecondition(error).into());
            }
            Err(None) => {
                return Err(ApplyFailure::fenced(
                    ConfigTransactionApplyError::Internal(
                        "RIB manager dropped the outbound prefix-limit stage".to_string(),
                    ),
                    RuntimeConfigFenceReason::AcknowledgementLost,
                ));
            }
        }
    }
    // Boxed: the family commit owns the whole candidate `Config` across its
    // awaits, and inlining it here would widen every enclosing transaction
    // future by that snapshot.
    let committed = Box::pin(commit_apply_family_inner(
        deps,
        peer_mgr_internal_tx,
        config_tx,
        family,
        candidate_toml,
        candidate,
        supported_sections,
        post_commit_runtime_snapshot_token,
        update_group_impact,
        install,
        progress,
    ))
    .await;
    finish_outbound_prefix_limit_transaction(deps, prepared, staged, &committed).await?;
    committed
}

/// Whether a confirmed transaction's candidate would raise or remove an
/// outbound prefix maximum (ADR-0113). Kept out of the async body so the
/// parsed candidate never sits in the transaction future.
fn confirmed_apply_loosens_outbound_limits(rollback: &Config, candidate_toml: &str) -> bool {
    toml::from_str::<Config>(candidate_toml).is_ok_and(|mut candidate| {
        candidate.canonicalize_neighbor_addresses();
        crate::config::outbound_prefix_limits_loosen(rollback, &candidate)
    })
}

/// Preflight the candidate's outbound prefix maxima and hold them inactive.
///
/// `Ok(None)` when the RIB channel is absent (unit-test deps) or nothing is
/// prepared; the returned identity is what activation and discard address.
async fn prepare_outbound_prefix_limit_transaction(
    deps: &FibTableControlDeps,
    candidate: &Config,
) -> Result<Option<u64>, ApplyFailure> {
    let Some(rib_tx) = deps.rib_tx.as_ref() else {
        return Ok(None);
    };
    let txn = crate::reload::next_outbound_prefix_limit_txn();
    crate::reload::prepare_outbound_prefix_limits(rib_tx, txn, candidate)
        .await
        .map_err(|error| {
            ApplyFailure::from(ConfigTransactionApplyError::FailedPrecondition(error))
        })?;
    Ok(Some(txn))
}

/// Activate a prepared outbound prefix-limit transaction after the candidate
/// is durable, or discard it when the commit failed.
///
/// A post-persist activation failure is an ambiguous outcome, not a clean
/// no-commit failure: the candidate is on disk, so the confirm journal and
/// the config-mutation fence must be retained and the existing restart
/// boot-repair path takes over. There is deliberately no best-effort live
/// rollback whose lowering precondition may no longer hold.
async fn finish_outbound_prefix_limit_transaction(
    deps: &FibTableControlDeps,
    prepared: Option<u64>,
    staged: bool,
    committed: &Result<(proto::ConfigTransactionApplyResponse, SessionReport), ApplyFailure>,
) -> Result<(), ApplyFailure> {
    let (Some(rib_tx), Some(txn)) = (deps.rib_tx.as_ref(), prepared) else {
        return Ok(());
    };
    // Sessions can still run the candidate. Keep the tighter maxima until the
    // daemon stops.
    if staged && (committed.as_ref().err()).is_some_and(|e| e.fence_reason.is_some()) {
        return Ok(());
    }
    let activate = committed.as_ref().is_ok_and(|(response, _)| {
        response.status == i32::from(proto::ConfigTransactionPlanStatus::Committable)
    });
    let outcome = crate::reload::finish_outbound_prefix_limits(rib_tx, txn, activate).await;
    match outcome {
        Err(error) if activate => Err(ApplyFailure::fenced(
            ConfigTransactionApplyError::Internal(format!(
                "persisted configuration was committed but its outbound prefix maxima could not be activated: {error}"
            )),
            RuntimeConfigFenceReason::KnownDivergence,
        )),
        // The tighter maxima may still hold.
        Err(error) if staged => Err(ApplyFailure::fenced(
            ConfigTransactionApplyError::Internal(format!(
                "the transaction was undone but its outbound prefix maxima were not: {error}"
            )),
            RuntimeConfigFenceReason::KnownDivergence,
        )),
        // A discard cannot fail meaningfully: nothing was applied.
        Ok(()) | Err(_) => Ok(()),
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "family dispatch mirrors commit_apply_family's parameters verbatim"
)]
async fn commit_apply_family_inner(
    deps: &FibTableControlDeps,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    family: ApplyFamily,
    candidate_toml: String,
    candidate: Config,
    supported_sections: Vec<String>,
    post_commit_runtime_snapshot_token: String,
    update_group_impact: proto::UpdateGroupImpactPlan,
    install: ImportPolicyInstall,
    progress: &RuntimeConfigMutationProgress,
) -> Result<(proto::ConfigTransactionApplyResponse, SessionReport), ApplyFailure> {
    // Every full snapshot can move a gate, even if no live import chain
    // changes. Carry the direction of the confirmed revert through staging.
    let scope = full_snapshot_scope(install);
    let mut sessions = SessionReport::default();
    let response = match family {
        ApplyFamily::FibTables => {
            commit_fib_transaction(
                deps,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                candidate,
                post_commit_runtime_snapshot_token,
                update_group_impact,
                progress,
            )
            .await
        }
        ApplyFamily::DynamicNeighbors => {
            commit_dynamic_neighbors_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                scope,
                progress,
            )
            .await?;
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                format!(
                    "Committed [[dynamic_neighbors]] transaction.\n{} range(s) active.\n",
                    candidate.dynamic_neighbors.len()
                ),
                Some(update_group_impact),
            ))
        }
        ApplyFamily::Srv6 => {
            let (dynamic_bounce, traffic_loss) = commit_candidate_snapshot_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                scope,
                progress,
            )
            .await?;
            sessions.dynamic_bounce = dynamic_bounce;
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                srv6_apply_summary(candidate.vrfs.len(), candidate.srv6_locators.len())
                    + &traffic_loss,
                Some(update_group_impact),
            ))
        }
        ApplyFamily::CatalogSnapshot => {
            let (dynamic_bounce, _) = commit_candidate_snapshot_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                scope,
                progress,
            )
            .await?;
            let networks = [crate::config::TRANSACTION_NETWORKS_SECTION.to_string()];
            sessions.dynamic_bounce = dynamic_bounce;
            let summary = crate::config::config_file_note(&supported_sections).or_else(|| {
                if supported_sections == networks {
                    let count: usize = (candidate.networks.iter())
                        .map(|entry| entry.prefixes.len())
                        .sum();
                    return Some(format!(
                        "Committed [[networks]] transaction. {count} prefix(es) configured.\n"
                    ));
                }
                supported_sections
                    .iter()
                    .any(|s| s == crate::config::TRANSACTION_BFD_PROFILES_SECTION)
                    .then(|| {
                        format!(
                            "Committed [[bfd_profiles]] transaction. {} profile(s) configured.\n",
                            candidate.bfd_profiles.len()
                        )
                    })
            });
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                summary.unwrap_or_else(|| format!(
                    "Committed catalog-only runtime config transaction.\n{} policy definition(s), {} neighbor set(s), {} peer group(s) active.\n",
                    candidate.policy.definitions.len(),
                    candidate.policy.neighbor_sets.len(),
                    candidate.peer_groups.len(),
                )),
                Some(update_group_impact),
            ))
        }
        ApplyFamily::LivePolicyImpact => {
            let (refreshed, reconfigured, reset, left) = commit_live_policy_impact_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                install,
                progress,
            )
            .await?;
            sessions.reset_sessions = reset;
            sessions.dynamic_bounce = left;
            let mut message = format!(
                "Committed live policy-impact runtime config transaction.\n{refreshed} live session(s) re-evaluated under the new resolved policy.\n"
            );
            if reconfigured > 0 {
                let _ = writeln!(message, "{reconfigured} neighbor(s) reconfigured.");
            }
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                message,
                Some(update_group_impact),
            ))
        }
        ApplyFamily::PeerSessionReshape => {
            let commit = commit_peer_session_reshape_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                scope,
                progress,
            )
            .await?;
            let message = peer_session_reshape_commit_message(&commit);
            sessions.dynamic_bounce = commit.dynamic_bounce;
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                message,
                Some(update_group_impact),
            ))
        }
        ApplyFamily::Generation => {
            let (message, report) = Box::pin(commit_generation_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                scope,
                progress,
            ))
            .await?;
            sessions = report;
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                message,
                Some(update_group_impact),
            ))
        }
        ApplyFamily::StaticNeighbors => {
            sessions.rebuilt = commit_static_neighbors_locked(
                &deps.peer_mgr_tx,
                peer_mgr_internal_tx,
                config_tx,
                candidate_toml,
                &candidate,
                &supported_sections,
                scope,
                progress,
            )
            .await?;
            Ok(committable_response(
                post_commit_runtime_snapshot_token,
                supported_sections,
                "Committed [[neighbors]] add/delete/modify transaction.\n".to_string(),
                Some(update_group_impact),
            ))
        }
    };
    response.map(|mut response| {
        let note = crate::config::next_session_note(&response.committed_sections);
        response.human_text.push_str(&note);
        for sentence in not_reset(&sessions.dynamic_bounce) {
            let _ = writeln!(response.human_text, "{sentence}");
        }
        (response, sessions)
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "FIB commit carries the typed settlement progress with its existing closed transaction inputs"
)]
async fn commit_fib_transaction(
    deps: &FibTableControlDeps,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: Config,
    post_commit_runtime_snapshot_token: String,
    update_group_impact: proto::UpdateGroupImpactPlan,
    progress: &RuntimeConfigMutationProgress,
) -> Result<proto::ConfigTransactionApplyResponse, ApplyFailure> {
    let fib_cmd_tx = deps.fib_cmd_tx.clone().ok_or_else(|| {
        fib_error_to_apply_error(runtime_unavailable_error(!deps.startup_tables.is_empty()))
    })?;
    let permit = reserve_persist_permit(config_tx, progress).await?;
    // The read precedes every runtime effect, so it ends by the owner's
    // pre-effect deadline and settles clean rather than exhausting a short
    // budget on its own ten-minute bound.
    let read = read_current_tables(
        &fib_cmd_tx,
        rustbgpd_api::rib_service::FibTableControlError::Internal,
    );
    let previous_tables = before_pre_effect_deadline(progress.pre_effect_deadline(), read)
        .await
        .ok_or_else(|| {
            ConfigTransactionApplyError::Unavailable(
                "FIB reconciler did not answer GetTables in time".to_string(),
            )
        })?
        .map_err(fib_error_to_apply_error)?;
    let staged_tables = candidate.global_fib_tables();
    progress.begin_mutation();
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let rollback = stage_preloaded_config_snapshot(
        peer_mgr_internal_tx,
        Box::new(candidate.clone()),
        TransactionConfigScope::FibTablesOnly,
    )
    .await?;
    match replace_tables_for_transaction(&fib_cmd_tx, staged_tables.clone()).await {
        FibTransactionReplaceOutcome::Applied => {}
        FibTransactionReplaceOutcome::NotAccepted(error)
        | FibTransactionReplaceOutcome::RejectedNoEffect(error) => {
            progress.begin_settling();
            return Err(restore_preloaded_snapshot_after_error(
                peer_mgr_internal_tx,
                rollback,
                fib_error_to_apply_error(error).into(),
            )
            .await);
        }
        FibTransactionReplaceOutcome::KnownDivergence(error) => {
            return Err(ApplyFailure::fenced(
                fib_error_to_apply_error(error),
                RuntimeConfigFenceReason::KnownDivergence,
            ));
        }
        FibTransactionReplaceOutcome::AcknowledgementLost(error) => {
            return Err(ApplyFailure::fenced(
                fib_error_to_apply_error(error),
                RuntimeConfigFenceReason::AcknowledgementLost,
            ));
        }
    }
    progress.begin_settling();
    if let Err(failure) = staged.commit().await {
        if failure.fence_reason.is_some() {
            return Err(failure);
        }
        return Err(rollback_fib_transaction_after_error(
            &fib_cmd_tx,
            peer_mgr_internal_tx,
            previous_tables,
            rollback,
            failure,
        )
        .await);
    }
    commit_config_snapshot_stage(&deps.peer_mgr_tx).await?;
    Ok(committable_response(
        post_commit_runtime_snapshot_token,
        vec![TRANSACTION_FIB_SECTION.to_string()],
        format!(
            "Committed [[fib_tables]] transaction.\n{} table(s) active.\n",
            staged_tables.len()
        ),
        Some(update_group_impact),
    ))
}

fn full_snapshot_scope(install: ImportPolicyInstall) -> TransactionConfigScope {
    match install {
        ImportPolicyInstall::Change => TransactionConfigScope::Full,
        ImportPolicyInstall::Restore => TransactionConfigScope::FullRestore,
    }
}

async fn stage_preloaded_config_snapshot(
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    candidate: Box<Config>,
    scope: TransactionConfigScope,
) -> Result<TransactionConfigRollbackToken, ApplyFailure> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate,
            scope,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| {
            ApplyFailure::fenced(
                ConfigTransactionApplyError::Internal(
                    "peer manager accepted config transaction snapshot stage but dropped its reply"
                        .to_string(),
                ),
                RuntimeConfigFenceReason::AcknowledgementLost,
            )
        })?
        .map_err(ApplyFailure::from)
}

async fn restore_preloaded_config_snapshot(
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    rollback: TransactionConfigRollbackToken,
) -> Result<(), ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_internal_tx
        .send(InternalCommand::RestoreTransactionConfig {
            rollback,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable(
                "peer manager is unavailable during config transaction rollback".to_string(),
            )
        })?;
    match reply_rx.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(message)) => Err(ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::KnownDivergence,
            message: format!("config snapshot rollback failed: {message}"),
        }),
        Err(_) => Err(ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted config snapshot rollback but dropped its reply"
                .to_string(),
        }),
    }
}

async fn restore_preloaded_snapshot_after_error(
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    rollback: TransactionConfigRollbackToken,
    original: ApplyFailure,
) -> ApplyFailure {
    if original.fence_reason.is_some() {
        return original;
    }
    let gates_moved = rollback.gates_moved();
    match restore_preloaded_config_snapshot(peer_mgr_internal_tx, rollback).await {
        Ok(()) if gates_moved => original.fully_compensated(),
        Ok(()) => original,
        Err(rollback) => ApplyFailure::fenced(
            ConfigTransactionApplyError::Internal(format!(
                "{}; config snapshot rollback failed: {rollback}",
                original.error
            )),
            recovery_reason(&rollback),
        ),
    }
}

async fn rollback_fib_transaction_after_error(
    fib_cmd_tx: &mpsc::Sender<crate::fib_runtime::FibRuntimeCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    previous_tables: Vec<crate::config::FibTableConfig>,
    rollback: TransactionConfigRollbackToken,
    original: ApplyFailure,
) -> ApplyFailure {
    if original.fence_reason.is_some() {
        return original;
    }
    match replace_tables_for_transaction(fib_cmd_tx, previous_tables).await {
        FibTransactionReplaceOutcome::Applied => {
            match restore_preloaded_config_snapshot(peer_mgr_internal_tx, rollback).await {
                // The candidate tables reached the kernel and were replaced
                // back: exact, but not without effect.
                Ok(()) => original.fully_compensated(),
                Err(rollback) => ApplyFailure::fenced(
                    ConfigTransactionApplyError::Internal(format!(
                        "{}; config snapshot rollback failed: {rollback}",
                        original.error
                    )),
                    recovery_reason(&rollback),
                ),
            }
        }
        FibTransactionReplaceOutcome::AcknowledgementLost(error) => ApplyFailure::fenced(
            fib_error_to_apply_error(error),
            RuntimeConfigFenceReason::AcknowledgementLost,
        ),
        FibTransactionReplaceOutcome::NotAccepted(error)
        | FibTransactionReplaceOutcome::RejectedNoEffect(error)
        | FibTransactionReplaceOutcome::KnownDivergence(error) => ApplyFailure::fenced(
            fib_error_to_apply_error(error),
            RuntimeConfigFenceReason::KnownDivergence,
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplyFamily {
    FibTables,
    DynamicNeighbors,
    CatalogSnapshot,
    LivePolicyImpact,
    PeerSessionReshape,
    StaticNeighbors,
    Srv6,
    /// A mix of neighbors, peer groups, policy and own prefixes, which the
    /// peer manager applies as one generation.
    Generation,
}

fn apply_family(sections: &[String]) -> Option<ApplyFamily> {
    // Every full-snapshot executor also applies the riding sections, and
    // writes the config file.
    let (riders, others): (Vec<_>, Vec<_>) = (sections.iter().cloned()).partition(|s| {
        crate::config::rides_in_candidate_snapshot(s)
            || s.starts_with(TRANSACTION_CONFIG_FILE_SECTION)
    });
    if crate::config::neighbor_catalog_sections(sections, TRANSACTION_NEIGHBOR_ADD_SECTION)
        || crate::config::neighbor_catalog_sections(sections, TRANSACTION_NEIGHBOR_DELETE_SECTION)
    {
        return Some(ApplyFamily::StaticNeighbors);
    }
    match others.as_slice() {
        [] if !riders.is_empty() => Some(ApplyFamily::CatalogSnapshot),
        [section] if section == crate::config::TRANSACTION_BFD_PROFILES_SECTION => {
            Some(ApplyFamily::CatalogSnapshot)
        }
        [section] if section == TRANSACTION_FIB_SECTION => Some(ApplyFamily::FibTables),
        [section] if section == TRANSACTION_DYNAMIC_SECTION => Some(ApplyFamily::DynamicNeighbors),
        sections
            if !sections.is_empty()
                && sections
                    .iter()
                    .all(|s| TRANSACTION_SRV6_SECTIONS.contains(&s.as_str())) =>
        {
            Some(ApplyFamily::Srv6)
        }
        // A live-impact transaction carries the `[policy] live impact` marker
        // alongside the catalog record section(s) it stems from. It supersedes
        // the catalog executor: catalog-only stages a snapshot, but a live
        // impact must also re-apply resolved chains to the affected sessions.
        sections
            if sections
                .iter()
                .any(|s| s == TRANSACTION_POLICY_LIVE_IMPACT_SECTION)
                && sections.iter().all(|s| {
                    s == TRANSACTION_POLICY_LIVE_IMPACT_SECTION
                        || s == TRANSACTION_SESSION_RESHAPE_SECTION
                        || s == TRANSACTION_INTERFACE_ONLY_SECTION
                        || s == TRANSACTION_PEER_GROUP_CATALOG_SECTION
                        || s == TRANSACTION_POLICY_DEFINITIONS_SECTION
                        || s == TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION
                        || s == TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION
                }) =>
        {
            Some(ApplyFamily::LivePolicyImpact)
        }
        // Direct edits only. The reshape section says that some of them reset
        // a session.
        sections
            if sections
                .iter()
                .any(|s| s != TRANSACTION_SESSION_RESHAPE_SECTION)
                && sections.iter().all(|s| {
                    s == TRANSACTION_NEIGHBOR_ADD_SECTION
                        || s == TRANSACTION_NEIGHBOR_DELETE_SECTION
                        || s == TRANSACTION_NEIGHBOR_MODIFY_SECTION
                        || s == TRANSACTION_SESSION_RESHAPE_SECTION
                }) =>
        {
            Some(ApplyFamily::StaticNeighbors)
        }
        sections
            if sections
                .iter()
                .any(|s| s == TRANSACTION_SESSION_RESHAPE_SECTION)
                && sections.iter().all(|s| {
                    s == TRANSACTION_SESSION_RESHAPE_SECTION
                        || s == TRANSACTION_INTERFACE_ONLY_SECTION
                        || s == TRANSACTION_PEER_GROUP_CATALOG_SECTION
                        || s == TRANSACTION_POLICY_DEFINITIONS_SECTION
                        || s == TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION
                        || s == TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION
                        || s == TRANSACTION_NEIGHBOR_MODIFY_SECTION
                }) =>
        {
            Some(ApplyFamily::PeerSessionReshape)
        }
        sections
            if !sections.is_empty()
                && sections.iter().all(|s| {
                    s == TRANSACTION_PEER_GROUP_CATALOG_SECTION
                        || s == TRANSACTION_INTERFACE_ONLY_SECTION
                        || s == TRANSACTION_POLICY_DEFINITIONS_SECTION
                        || s == TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION
                        || s == TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION
                }) =>
        {
            Some(ApplyFamily::CatalogSnapshot)
        }
        _ => None,
    }
}

async fn plan_loaded_candidate(
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    candidate: Box<Config>,
    expected_runtime_snapshot_token: String,
) -> Result<PlannedTransactionConfig, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_internal_tx
        .send(InternalCommand::PlanTransactionConfig {
            candidate,
            expected_runtime_snapshot_token: Some(expected_runtime_snapshot_token),
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable(
                "peer manager dropped typed config transaction plan reply".to_string(),
            )
        })?
        .map_err(plan_error_to_status)
}

async fn plan_candidate(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    candidate_toml: String,
    expected_runtime_snapshot_token: String,
    verify_external_inputs: bool,
) -> Result<rustbgpd_api::peer_types::RuntimeConfigTransactionPlan, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::PlanConfigTransaction {
            candidate_toml,
            expected_runtime_snapshot_token: Some(expected_runtime_snapshot_token),
            verify_external_inputs,
            // Apply (and the gNMI Set bridge) are operator-only RPCs.
            operator_sources: true,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable(
                "peer manager dropped config transaction plan reply".to_string(),
            )
        })?
        .map_err(plan_error_to_status)
}

async fn commit_candidate_snapshot_locked(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: &Config,
    scope: TransactionConfigScope,
    progress: &RuntimeConfigMutationProgress,
) -> Result<(DynamicPeerBounceOutcome, String), ApplyFailure> {
    let permit = reserve_persist_permit(config_tx, progress).await?;
    progress.begin_mutation();
    #[cfg(debug_assertions)]
    rustbgpd_api::runtime_config_settlement::settlement_test_control::hold(
        rustbgpd_api::runtime_config_settlement::settlement_test_control::Checkpoint::TransactionAfterBeginMutation,
    )
    .await;
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let rollback =
        stage_preloaded_config_snapshot(peer_mgr_internal_tx, Box::new(candidate.clone()), scope)
            .await?;
    let groups = changed_dynamic_groups(rollback.previous(), candidate);
    let traffic_loss =
        crate::config::srv6_traffic_loss_lines_for_configs(rollback.previous(), candidate)
            .join("\n");
    progress.begin_settling();
    if let Err(failure) = staged.commit().await {
        if failure.fence_reason.is_some() {
            return Err(failure);
        }
        return Err(rollback_snapshot_after_error(peer_mgr_internal_tx, rollback, failure).await);
    }
    // LAN-277 window (a): the candidate is durable on disk from here on — a
    // finalization failure must not be reported as a clean no-commit failure.
    commit_config_snapshot_stage(peer_mgr_tx).await?;
    Ok((
        send_bounce_dynamic_range_peers(peer_mgr_tx, Vec::new(), Vec::new(), groups).await,
        traffic_loss,
    ))
}

/// `[[dynamic_neighbors]]` commits replace the range set through the staged
/// config snapshot without going through the peer manager's per-range
/// add/delete surface, so the listener fences in `add_dynamic_range` /
/// `delete_dynamic_range` never run for them. Refuse here instead when the
/// transaction would change the startup/SIGHUP-pinned listener MD5/GTSM
/// range inventory (remove or add a protected range, or reassign one across
/// a protection boundary).
async fn commit_dynamic_neighbors_locked(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: &Config,
    scope: TransactionConfigScope,
    progress: &RuntimeConfigMutationProgress,
) -> Result<(), ApplyFailure> {
    let permit = reserve_persist_permit(config_tx, progress).await?;
    progress.begin_mutation();
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let rollback =
        stage_preloaded_config_snapshot(peer_mgr_internal_tx, Box::new(candidate.clone()), scope)
            .await?;
    if dynamic_range_listener_auth_inventory(rollback.previous())
        != dynamic_range_listener_auth_inventory(candidate)
    {
        let error = peer_lifecycle_error_to_apply_error(PeerLifecycleError::RestartRequired(
            "[[dynamic_neighbors]] transaction changes a range protected by md5_password or \
             ttl_security; inbound listener enforcement is updated only by startup or SIGHUP \
             reload — apply this change through the config file and SIGHUP"
                .to_string(),
        ));
        progress.begin_settling();
        return Err(
            rollback_snapshot_after_error(peer_mgr_internal_tx, rollback, error.into()).await,
        );
    }
    progress.begin_settling();
    if let Err(failure) = staged.commit().await {
        if failure.fence_reason.is_some() {
            return Err(failure);
        }
        return Err(rollback_snapshot_after_error(peer_mgr_internal_tx, rollback, failure).await);
    }
    // LAN-277 window (a): the candidate is durable on disk from here on — a
    // finalization failure must not be reported as a clean no-commit failure.
    commit_config_snapshot_stage(peer_mgr_tx).await?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one linear add/change/remove apply pass carries the snapshot scope and threads the same rollback pair"
)]
async fn commit_static_neighbors_locked(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: &Config,
    committed_sections: &[String],
    scope: TransactionConfigScope,
    progress: &RuntimeConfigMutationProgress,
) -> Result<Vec<PeerKey>, ApplyFailure> {
    let permit = reserve_persist_permit(config_tx, progress).await?;
    progress.begin_mutation();
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let operation = if scope == TransactionConfigScope::FullRestore {
        TRANSACTION_NEIGHBOR_DELETE_SECTION
    } else {
        TRANSACTION_NEIGHBOR_ADD_SECTION
    };
    let catalog = crate::config::neighbor_catalog_sections(committed_sections, operation);
    let scope = if catalog && scope == TransactionConfigScope::Full {
        TransactionConfigScope::NewNeighborCatalog
    } else {
        scope
    };
    let rollback =
        stage_preloaded_config_snapshot(peer_mgr_internal_tx, Box::new(candidate.clone()), scope)
            .await?;
    let neighbor_diff = diff_neighbors(&rollback.previous().neighbors, &candidate.neighbors);
    if !catalog
        && committed_sections.iter().any(|s| {
            s != TRANSACTION_NEIGHBOR_ADD_SECTION
                && s != TRANSACTION_NEIGHBOR_DELETE_SECTION
                && s != TRANSACTION_NEIGHBOR_MODIFY_SECTION
                && s != TRANSACTION_SESSION_RESHAPE_SECTION
                && !crate::config::rides_in_candidate_snapshot(s)
        })
    {
        let error = ConfigTransactionApplyError::Internal(
            "static-neighbor transaction executor received a non-static-neighbor diff".to_string(),
        );
        progress.begin_settling();
        return Err(
            rollback_snapshot_after_error(peer_mgr_internal_tx, rollback, error.into()).await,
        );
    }

    let mut applied = Vec::new();
    let added = match resolve_static_neighbors(candidate, &neighbor_diff.added, scope) {
        Ok(added) => added,
        Err(error) => {
            progress.begin_settling();
            return Err(rollback_snapshot_after_error(
                peer_mgr_internal_tx,
                rollback,
                error.into(),
            )
            .await);
        }
    };
    let resolved = split_in_place_edits(rollback.previous(), candidate, neighbor_diff.changed)
        .and_then(|(in_place, rebuilt)| {
            Ok((
                in_place,
                resolve_static_neighbors(candidate, &rebuilt, scope)?,
            ))
        });
    let (in_place, changed) = match resolved {
        Ok(resolved) => resolved,
        Err(error) => {
            progress.begin_settling();
            return Err(rollback_static_and_snapshot(
                peer_mgr_tx,
                peer_mgr_internal_tx,
                applied,
                rollback,
                error.into(),
            )
            .await);
        }
    };
    // First: a session can refuse an edit in place, and undoing it resets nothing.
    let undo = scope == TransactionConfigScope::FullRestore;
    let mut rebuilt_peers = Vec::new();
    for [config, prior] in in_place {
        let new_routes = config.local_ipv6_nexthop != prior.local_ipv6_nexthop
            || config.remove_private_as != prior.remove_private_as;
        match hot_update_static_peer(peer_mgr_tx, config, undo).await {
            Ok(rebuilt) => {
                if rebuilt {
                    rebuilt_peers.push(prior.key());
                }
                applied.push(AppliedStaticOp::HotUpdated {
                    prior: Box::new(prior),
                    peer_sees: new_routes || rebuilt,
                });
            }
            Err(error) => {
                progress.begin_settling();
                return Err(rollback_static_and_snapshot(
                    peer_mgr_tx,
                    peer_mgr_internal_tx,
                    applied,
                    rollback,
                    error.into(),
                )
                .await);
            }
        }
    }
    for config in added {
        if let Some(error) = runtime_added_neighbor_inbound_auth_error(&config) {
            progress.begin_settling();
            return Err(rollback_static_and_snapshot(
                peer_mgr_tx,
                peer_mgr_internal_tx,
                applied,
                rollback,
                error.into(),
            )
            .await);
        }
        if let Err(error) = add_static_peer(peer_mgr_tx, config.clone()).await {
            progress.begin_settling();
            return Err(rollback_static_and_snapshot(
                peer_mgr_tx,
                peer_mgr_internal_tx,
                applied,
                rollback,
                error.into(),
            )
            .await);
        }
        applied.push(AppliedStaticOp::Added(config.key()));
    }
    for config in changed {
        match reconfigure_static_peer(peer_mgr_tx, config, false).await {
            Ok(previous) => applied.push(AppliedStaticOp::Modified(Box::new(previous))),
            Err(error) => {
                progress.begin_settling();
                return Err(rollback_static_and_snapshot(
                    peer_mgr_tx,
                    peer_mgr_internal_tx,
                    applied,
                    rollback,
                    error.into(),
                )
                .await);
            }
        }
    }
    for peer in neighbor_diff.removed {
        match delete_static_peer(peer_mgr_tx, peer.clone()).await {
            Ok(removed) => applied.push(AppliedStaticOp::Deleted(Box::new(removed))),
            Err(error) => {
                progress.begin_settling();
                return Err(rollback_static_and_snapshot(
                    peer_mgr_tx,
                    peer_mgr_internal_tx,
                    applied,
                    rollback,
                    error.into(),
                )
                .await);
            }
        }
    }

    progress.begin_settling();
    if let Err(failure) = staged.commit().await {
        if failure.fence_reason.is_some() {
            return Err(failure);
        }
        return Err(rollback_static_and_snapshot(
            peer_mgr_tx,
            peer_mgr_internal_tx,
            applied,
            rollback,
            failure,
        )
        .await);
    }
    // LAN-277 window (a): candidate durable on disk from here on.
    commit_config_snapshot_stage(peer_mgr_tx).await?;
    Ok(rebuilt_peers)
}

/// What a committed transaction did to live sessions beyond applying the
/// config in place. A confirmed rollback puts it in its outcome.
#[derive(Default)]
struct SessionReport {
    /// Forward publication kept until confirm or a successful revert.
    limit_trial: Option<ConfiguredOwnerPublicationReceipt>,
    /// Reset because the session refused the in-place undo.
    rebuilt: Vec<PeerKey>,
    /// Reset because the peer did not negotiate Route Refresh.
    reset_sessions: Vec<PeerKey>,
    dynamic_bounce: DynamicPeerBounceOutcome,
}

/// Outcome of a committed peer-group/session reshape transaction.
struct PeerSessionReshapeCommit {
    /// Static members reconfigured in place with captured priors, and
    /// interface-only neighbors that the peer manager rebinds.
    reconfigured: usize,
    /// Live dynamic sessions gracefully reset after persist (plus any
    /// per-peer signaling failures, reported rather than swallowed).
    dynamic_bounce: DynamicPeerBounceOutcome,
}

/// Human text for a committed peer-group/session reshape: reconfigured
/// neighbors, with a session or without, and dynamic reset count. [`not_reset`] adds the sessions that keep
/// their running config, for every family.
fn peer_session_reshape_commit_message(commit: &PeerSessionReshapeCommit) -> String {
    let mut message = format!(
        "Committed peer-group/session reshape runtime config transaction.\n{} neighbor(s) reconfigured.\n",
        commit.reconfigured
    );
    if commit.dynamic_bounce.signaled > 0 {
        let _ = writeln!(
            message,
            "{} live dynamic session(s) signaled to reset; they re-accept under the committed config on reconnect.",
            commit.dynamic_bounce.signaled
        );
    }
    message
}

/// One sentence for each kind of dynamic session that a transaction is not
/// known to have settled. One that could not be signaled may already run the
/// config in force, if an earlier reset did not reach it either.
fn not_reset(bounce: &DynamicPeerBounceOutcome) -> Vec<String> {
    let mut sentences = Vec::new();
    if !bounce.failures.is_empty() {
        sentences.push(format!(
            "The reset of {} dynamic session(s)/range(s) could not be confirmed, so they may still run their old config until they reconnect: {}",
            bounce.failures.len(),
            bounce.failure_list()
        ));
    }
    if !bounce.kept.is_empty() {
        sentences.push(format!(
            "{} live dynamic session(s) left running: {}. No configured range would accept them into their peer group again, so each keeps the old settings named here until its session ends. You can end a session, but it can come back into its peer group only if a configured range accepts it.",
            bounce.kept.len(),
            bounce.kept_names()
        ));
    }
    if !bounce.not_withdrawn.is_empty() {
        sentences.push(format!(
            "The withdrawal of the routes of {} dynamic session(s) that ended before their reset could not be confirmed; the next config commit tries it again: {}",
            bounce.not_withdrawn.len(),
            bounce.not_withdrawn_list()
        ));
    }
    if bounce.unchecked {
        sentences.push(
            "The daemon could not check whether live dynamic sessions that no configured range accepts any more keep their old settings."
                .to_string(),
        );
    }
    sentences
}

/// Commit a peer-group/session reshape transaction: durably stage the
/// candidate on disk, stage the candidate snapshot, reconfigure the affected
/// concrete static peers (capturing prior configs), publish the staged
/// candidate, and roll back live peers + snapshot on a publication failure.
/// After a successful publish, gracefully reset the live dynamic sessions the
/// affected ranges cover — they re-accept under the committed (already staged)
/// config on reconnect. The dynamic reset is deliberately post-persist and
/// best-effort: a failed transaction never flaps a dynamic peer, and a
/// per-peer signaling failure degrades to the documented
/// keep-running-config-until-reconnect semantics instead of failing the
/// already-durable transaction.
async fn commit_peer_session_reshape_locked(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    config_tx: &mpsc::Sender<ConfigEvent>,
    candidate_toml: String,
    candidate: &Config,
    scope: TransactionConfigScope,
    progress: &RuntimeConfigMutationProgress,
) -> Result<PeerSessionReshapeCommit, ApplyFailure> {
    let permit = reserve_persist_permit(config_tx, progress).await?;
    progress.begin_mutation();
    let staged = stage_candidate_config(permit, candidate_toml, progress).await?;
    let rollback =
        stage_preloaded_config_snapshot(peer_mgr_internal_tx, Box::new(candidate.clone()), scope)
            .await?;

    let targets = match resolve_peer_session_reshape_targets(rollback.previous(), candidate, scope)
    {
        Ok(targets) => targets,
        Err(error) => {
            progress.begin_settling();
            return Err(rollback_snapshot_after_error(
                peer_mgr_internal_tx,
                rollback,
                error.into(),
            )
            .await);
        }
    };
    if let Some(error) = dynamic_bounce_listener_auth_error(
        rollback.previous(),
        candidate,
        &targets.dynamic_bounce_ranges,
    ) {
        progress.begin_settling();
        return Err(
            rollback_snapshot_after_error(peer_mgr_internal_tx, rollback, error.into()).await,
        );
    }
    let reconfigured = targets.static_targets.len()
        + crate::config::interface_only_rebinds(rollback.previous(), candidate).len();
    let groups = changed_dynamic_groups(rollback.previous(), candidate);

    let priors = match send_apply_peer_reshape_snapshot(peer_mgr_tx, targets.static_targets).await {
        Ok(priors) => priors,
        Err(error) => {
            // The peer-manager command self-heals its live mutations on a
            // mid-fanout failure, so only the staged snapshot needs rollback.
            progress.begin_settling();
            return Err(rollback_snapshot_after_error(
                peer_mgr_internal_tx,
                rollback,
                error.into(),
            )
            .await);
        }
    };

    progress.begin_settling();
    if let Err(failure) = staged.commit().await {
        if failure.fence_reason.is_some() {
            return Err(failure);
        }
        return Err(rollback_peer_reshape_and_snapshot(
            peer_mgr_tx,
            peer_mgr_internal_tx,
            priors,
            rollback,
            failure,
        )
        .await);
    }
    // LAN-277 window (a): candidate durable on disk from here on.
    commit_config_snapshot_stage(peer_mgr_tx).await?;

    let dynamic_bounce = send_bounce_dynamic_range_peers(
        peer_mgr_tx,
        targets.dynamic_bounce_ranges,
        targets.dynamic_purge_ranges,
        groups,
    )
    .await;
    Ok(PeerSessionReshapeCommit {
        reconfigured,
        dynamic_bounce,
    })
}

/// The peer groups whose dynamic members' settings or policies the transaction
/// changes. Compares the two configs, so a member that is already behind does
/// not make an unrelated edit concern its group. Includes added groups: a group
/// can be deleted and come back while a member of it is up.
pub(crate) fn changed_dynamic_groups(previous: &Config, candidate: &Config) -> Vec<String> {
    let groups = previous.peer_groups.keys();
    let added = candidate.peer_groups.keys();
    groups
        .chain(added.filter(|name| !previous.peer_groups.contains_key(*name)))
        .filter(|name| dynamic_group_changed(previous, candidate, name))
        .cloned()
        .collect()
}

/// Send `BounceDynamicRangePeers` after a successful persist. Best-effort by
/// contract: the transaction is already durable, so a command-channel failure
/// is folded into the outcome's failure list (the affected sessions keep
/// their running config until they reconnect) instead of failing the commit.
/// Without ranges it only asks which members of `groups` are left running, and
/// a manager that does not answer in time does not hold the caller.
pub(crate) async fn send_bounce_dynamic_range_peers(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    ranges: Vec<DynamicRangeTarget>,
    purge_ranges: Vec<DynamicRangeTarget>,
    groups: Vec<String>,
) -> DynamicPeerBounceOutcome {
    if ranges.is_empty() && groups.is_empty() {
        return DynamicPeerBounceOutcome::default();
    }
    let unchecked = !groups.is_empty();
    let (reply, answer) = oneshot::channel();
    let command = PeerManagerCommand::BounceDynamicRangePeers {
        ranges: ranges.clone(),
        purge_ranges,
        groups,
        reply,
    };
    let exchange = async {
        peer_mgr_tx.send(command).await.ok()?;
        answer.await.ok()
    };
    let outcome = if ranges.is_empty() {
        (tokio::time::timeout(PEER_MANAGER_READ_TIMEOUT, exchange).await).unwrap_or(None)
    } else {
        exchange.await
    };
    outcome.unwrap_or_else(|| DynamicPeerBounceOutcome {
        failures: ranges
            .iter()
            .map(|range| {
                format!(
                    "{}/{} ({}): peer manager unavailable",
                    range.addr, range.prefix_len, range.peer_group
                )
            })
            .collect(),
        unchecked,
        ..Default::default()
    })
}

/// Resolved commit set for a peer-group/session reshape transaction: static
/// members reconfigured in place (rollback-capable) plus the dynamic ranges
/// whose live sessions are gracefully reset after persist.
#[derive(Default)]
struct PeerSessionReshapeTargets {
    static_targets: Vec<PeerManagerNeighborConfig>,
    dynamic_bounce_ranges: Vec<DynamicRangeTarget>,
    dynamic_purge_ranges: Vec<DynamicRangeTarget>,
}

fn resolve_peer_session_reshape_targets(
    previous: &Config,
    candidate: &Config,
    scope: TransactionConfigScope,
) -> Result<PeerSessionReshapeTargets, ConfigTransactionApplyError> {
    let diff = diff_config_with(
        previous,
        candidate,
        crate::reload::tcp_ao_live_rotation_candidate,
    );
    let neighbor_diff = diff_neighbors(&previous.neighbors, &candidate.neighbors);
    if !neighbor_diff.added.is_empty() || !neighbor_diff.removed.is_empty() {
        return Err(ConfigTransactionApplyError::Internal(
            "peer-session reshape executor received add/delete neighbor changes".to_string(),
        ));
    }
    // Mirrors `session_reshape_transaction`: a `[[dynamic_neighbors]]` record
    // edit (range add/remove, peer-group reassignment) is the dynamic-neighbor
    // executor's family — a dynamic impact reaching this executor must be a
    // pure peer-group field reshape over unchanged range records.
    if previous.dynamic_neighbors != candidate.dynamic_neighbors {
        return Err(ConfigTransactionApplyError::Internal(
            "peer-session reshape executor received [[dynamic_neighbors]] record changes"
                .to_string(),
        ));
    }

    let config_only: std::collections::HashSet<_> = (diff.neighbors.changed.iter())
        .filter(|change| change.config_only())
        .map(crate::config::NeighborChangeSummary::key)
        .collect();
    if neighbor_diff.changed.iter().any(|neighbor| {
        !config_only.contains(&crate::config::neighbor_key(neighbor))
            && !diff
                .effective_neighbor_impact
                .iter()
                .any(|impact| impact.names(neighbor))
    }) {
        return Err(ConfigTransactionApplyError::Internal(
            "peer-session reshape executor received non-reshape neighbor changes".to_string(),
        ));
    }

    let mut targets = PeerSessionReshapeTargets::default();
    for impact in &diff.effective_neighbor_impact {
        if impact.kind != EffectiveNeighborImpactKind::SessionReshape {
            return Err(ConfigTransactionApplyError::Internal(format!(
                "peer-session reshape executor received unsupported impact for {}",
                impact.address
            )));
        }
        if impact.is_dynamic_range {
            let (target, purge_routes) = dynamic_bounce_target(previous, candidate, impact)?;
            targets.dynamic_bounce_ranges.push(target.clone());
            if purge_routes {
                targets.dynamic_purge_ranges.push(target);
            }
            continue;
        }
        // `(address, interface)` names one record; the loader refuses a
        // duplicate.
        let Some(neighbor) = candidate
            .neighbors
            .iter()
            .find(|neighbor| impact.names(neighbor))
        else {
            return Err(ConfigTransactionApplyError::Internal(format!(
                "peer-session reshape impact references neighbor {} absent from the candidate",
                impact.label()
            )));
        };
        let resolved = candidate
            .resolve_transaction_neighbor(neighbor, scope == TransactionConfigScope::FullRestore)
            .map_err(|error| ConfigTransactionApplyError::InvalidArgument(error.to_string()))?;
        targets
            .static_targets
            .push(crate::reload::build_peer_mgr_config(&resolved));
    }
    Ok(targets)
}

/// The range of a session reshape whose live members are reset, and whether
/// their routes go as well.
fn dynamic_bounce_target(
    previous: &Config,
    candidate: &Config,
    impact: &crate::config::EffectiveNeighborImpact,
) -> Result<(DynamicRangeTarget, bool), ConfigTransactionApplyError> {
    let Some((addr, prefix_len)) = crate::config::effective_prefix_str(&impact.address) else {
        return Err(ConfigTransactionApplyError::Internal(format!(
            "peer-session reshape impact references invalid dynamic range {}",
            impact.address
        )));
    };
    let Some(range) = candidate.dynamic_neighbors.iter().find(|range| {
        crate::config::effective_prefix_str(&range.prefix) == Some((addr, prefix_len))
    }) else {
        return Err(ConfigTransactionApplyError::Internal(format!(
            "peer-session reshape impact references dynamic range {} absent from the candidate",
            impact.address
        )));
    };
    let purge_routes = {
        let [before, after] = [previous, candidate].map(|config| {
            config.peer_groups.get(&range.peer_group).and_then(|group| {
                normalized_discard_path_attributes(group.discard_path_attributes.as_ref())
            })
        });
        before != after
    };
    let target = DynamicRangeTarget {
        addr,
        prefix_len,
        peer_group: range.peer_group.clone(),
    };
    Ok((target, purge_routes))
}

async fn send_apply_peer_reshape_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    targets: Vec<PeerManagerNeighborConfig>,
) -> Result<Vec<PeerManagerNeighborConfig>, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::ApplyPeerReshapeSnapshot {
            targets,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted peer reshape but dropped its reply".to_string(),
        })?
        .map_err(peer_reconfigure_error_to_apply_error)
}

async fn rollback_peer_reshape_and_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    priors: Vec<PeerManagerNeighborConfig>,
    rollback: TransactionConfigRollbackToken,
    original: ApplyFailure,
) -> ApplyFailure {
    if original.fence_reason.is_some() {
        return original;
    }
    let sessions_replaced = !priors.is_empty();
    let live_rollback = send_apply_peer_reshape_snapshot(peer_mgr_tx, priors)
        .await
        .map(|_| ());
    let gates_moved = rollback.gates_moved();
    let snapshot_rollback = restore_preloaded_config_snapshot(
        peer_mgr_internal_tx,
        rollback.after_live_restore(live_rollback.is_ok()),
    )
    .await;
    match (live_rollback, snapshot_rollback) {
        // Each replaced session was reset twice; its peer saw both.
        (Ok(()), Ok(())) => original.snapshot_restored(sessions_replaced || gates_moved),
        (live_result, snapshot_result) => combine_rollback_errors(
            &original.error,
            "peer reshape rollback",
            live_result.err(),
            snapshot_result.err(),
        ),
    }
}

/// The listener's dynamic-range inbound-auth inventory derived from a
/// config: effective prefix → (MD5 password, GTSM) for every range whose
/// peer group carries either. The listener installs these at startup/SIGHUP
/// only, so runtime commits must leave this set unchanged.
type DynamicRangeListenerAuth = (
    (std::net::IpAddr, u8),
    Option<String>,
    Option<std::num::NonZeroU8>,
);

fn dynamic_range_listener_auth_inventory(
    config: &Config,
) -> std::collections::BTreeSet<DynamicRangeListenerAuth> {
    config
        .dynamic_neighbors
        .iter()
        .filter_map(|range| {
            let key = crate::config::effective_prefix_str(&range.prefix)?;
            let group = config.peer_groups.get(&range.peer_group)?;
            let gtsm_hops = (group.ttl_security == Some(true))
                .then(|| group.ttl_security_hops.unwrap_or(std::num::NonZeroU8::MIN));
            (group.md5_password.is_some() || gtsm_hops.is_some())
                .then(|| (key, group.md5_password.clone(), gtsm_hops))
        })
        .collect()
}

/// A peer-group field reshape reaches the listener fence in
/// `apply_peer_reshape_snapshot` only through its *static* members, so a group
/// whose members are all `[[dynamic_neighbors]]` ranges resolves zero static
/// targets and skips it entirely — the post-persist bounce would then reset
/// live sessions into a listener still pinned to the old MD5/GTSM inventory.
/// Compare the previous and candidate inventories over the bounced ranges and
/// refuse instead. Scoped to those ranges so an untouched protected range
/// elsewhere in the config cannot fence an unrelated reshape.
fn dynamic_bounce_listener_auth_error(
    previous: &Config,
    candidate: &Config,
    ranges: &[DynamicRangeTarget],
) -> Option<ConfigTransactionApplyError> {
    if ranges.is_empty() {
        return None;
    }
    let scope: std::collections::BTreeSet<_> = ranges
        .iter()
        .map(|range| (range.addr, range.prefix_len))
        .collect();
    let scoped = |config: &Config| {
        dynamic_range_listener_auth_inventory(config)
            .into_iter()
            .filter(|(key, _, _)| scope.contains(key))
            .collect::<std::collections::BTreeSet<_>>()
    };
    (scoped(previous) != scoped(candidate)).then(|| {
        peer_lifecycle_error_to_apply_error(PeerLifecycleError::RestartRequired(
            "peer-group reshape changes md5_password or ttl_security for a \
             [[dynamic_neighbors]] range; inbound listener enforcement is updated only by \
             startup or SIGHUP reload — apply this change through the config file and SIGHUP"
                .to_string(),
        ))
    })
}

/// A neighbor added at runtime cannot get its inbound MD5 key or GTSM
/// selector onto the BGP listener (startup/SIGHUP-pinned); admitting it
/// would leave its inbound half silently unauthenticated.
fn runtime_added_neighbor_inbound_auth_error(
    config: &PeerManagerNeighborConfig,
) -> Option<ConfigTransactionApplyError> {
    (config.md5_password.is_some() || config.ttl_security_hops.is_some()).then(|| {
        peer_lifecycle_error_to_apply_error(PeerLifecycleError::RestartRequired(format!(
            "added neighbor {} resolves md5_password or ttl_security; inbound listener \
             enforcement is updated only by startup or SIGHUP reload — add this \
             neighbor, with any datasets it uses, through the config file and SIGHUP, \
             which applies the join as one reload generation",
            config.address
        )))
    })
}

fn resolve_static_neighbors(
    candidate: &Config,
    neighbors: &[Neighbor],
    scope: TransactionConfigScope,
) -> Result<Vec<PeerManagerNeighborConfig>, ConfigTransactionApplyError> {
    // The candidate has already passed `Config::validate()` at plan/apply load
    // time, which catches every config-correctness error across the full
    // neighbor set (undefined peer groups, malformed families, policy chains).
    // Resolve only the touched static neighbors here instead of rebuilding every
    // candidate peer. The resolver can still surface a per-neighbor error
    // (e.g. an IPv6 link-local interface-index lookup), which we map to
    // `InvalidArgument`.
    neighbors
        .iter()
        .map(|neighbor| {
            let resolved = candidate
                .resolve_transaction_neighbor(
                    neighbor,
                    scope == TransactionConfigScope::FullRestore,
                )
                .map_err(|error| ConfigTransactionApplyError::InvalidArgument(error.to_string()))?;
            Ok(crate::reload::build_peer_mgr_config(&resolved))
        })
        .collect()
}

/// Split off the changed neighbors that keep their session, each as its new
/// config and the one that undoes it. The others need a rebuild.
fn split_in_place_edits(
    previous: &Config,
    candidate: &Config,
    changed: Vec<Neighbor>,
) -> Result<(Vec<[PeerManagerNeighborConfig; 2]>, Vec<Neighbor>), ConfigTransactionApplyError> {
    // An in-place edit uses no interface, so a missing one is no obstacle.
    let resolve = |config: &Config, neighbor: &Neighbor| {
        config
            .resolve_transaction_neighbor(neighbor, true)
            .map(|resolved| crate::reload::build_peer_mgr_config(&resolved))
            .map_err(|error| ConfigTransactionApplyError::InvalidArgument(error.to_string()))
    };
    let (mut in_place, mut rebuilt) = (Vec::new(), Vec::new());
    if changed.is_empty() {
        return Ok((in_place, rebuilt));
    }
    let mut comparison = crate::config::NeighborComparison::default();
    let by_key: std::collections::HashMap<_, _> = previous
        .neighbors
        .iter()
        .map(|n| (crate::config::neighbor_key(n), n))
        .collect();
    for next in changed {
        let prior = by_key[&crate::config::neighbor_key(&next)];
        if comparison.unchanged(previous, prior, candidate, &next) {
            continue;
        }
        if transaction_keeps_session(&describe_neighbor_changes(prior, &next)) {
            in_place.push([resolve(candidate, &next)?, resolve(previous, prior)?]);
        } else {
            rebuilt.push(next);
        }
    }
    Ok((in_place, rebuilt))
}

async fn commit_config_snapshot_stage(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
) -> Result<(), ApplyFailure> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::CommitConfigSnapshotStage { reply: reply_tx })
        .await
        .map_err(|_| {
            ApplyFailure::fenced(
                ConfigTransactionApplyError::Unavailable(
                    "peer manager rejected config snapshot finalization before delivery"
                        .to_string(),
                ),
                RuntimeConfigFenceReason::KnownDivergence,
            )
        })?;
    reply_rx
        .await
        .map_err(|_| {
            ApplyFailure::fenced(
                ConfigTransactionApplyError::Unavailable(
                    "peer manager accepted config snapshot finalization but dropped its reply"
                        .to_string(),
                ),
                RuntimeConfigFenceReason::AcknowledgementLost,
            )
        })?
        .map_err(|code| {
            // The candidate is already durable. A missed purge is not a
            // compensated edit and must not be reported as a clean commit.
            ApplyFailure::fenced(
                ConfigTransactionApplyError::Internal(format!(
                    "persisted policy has unconfirmed retained-route withdrawals: {}",
                    code.as_str()
                )),
                RuntimeConfigFenceReason::KnownDivergence,
            )
        })
}

async fn rollback_snapshot_after_error(
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    rollback: TransactionConfigRollbackToken,
    original: ApplyFailure,
) -> ApplyFailure {
    if original.fence_reason.is_some() {
        return original;
    }
    let gates_moved = rollback.gates_moved();
    match restore_preloaded_config_snapshot(peer_mgr_internal_tx, rollback).await {
        Ok(()) => original.snapshot_restored(gates_moved),
        Err(rollback_error) => {
            combine_rollback_errors(&original.error, "rollback", None, Some(rollback_error))
        }
    }
}

/// Reserve a persistence slot. The reservation runs inside the owner and
/// precedes every runtime effect, so it also ends by the owner's pre-effect
/// deadline. Reservation is cancel-safe: a timed-out one sent nothing.
async fn reserve_persist_permit(
    config_tx: &mpsc::Sender<ConfigEvent>,
    progress: &RuntimeConfigMutationProgress,
) -> Result<mpsc::OwnedPermit<ConfigEvent>, ConfigTransactionApplyError> {
    let deadline = tokio::time::Instant::now() + CONFIG_PERSIST_RESERVE_TIMEOUT;
    let deadline = progress
        .pre_effect_deadline()
        .map_or(deadline, |cap| cap.min(deadline));
    tokio::time::timeout_at(deadline, config_tx.clone().reserve_owned())
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable(
                "config persistence queue busy — refusing mutation to avoid drift".to_string(),
            )
        })?
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("config persistence unavailable".to_string())
        })
}

/// A transaction candidate durably staged next to the config file but not
/// yet published.
///
/// Staging is the first thing a family executor does after reserving its
/// persistence slot, so an ordinary disk failure — an unwritable directory, a
/// read-only mount, a full filesystem, or a candidate the bridge cannot derive
/// from the accepted snapshot — is reported while every session, catalog, and
/// policy is still untouched. Dropping the value without calling
/// [`Self::commit`] discards the stage: the bridge sees its commit channel
/// close and tells the persister to remove the staged write. Every early
/// return in an executor therefore discards by construction, and no stage
/// outlives the transaction that owns it.
struct StagedCandidateConfig {
    commit: oneshot::Sender<oneshot::Sender<ConfigPersistCommitOutcome>>,
}

/// Durably stage `candidate_toml` through the config bridge and wait for the
/// staging acknowledgement. Every failure here is a clean, unfenced refusal:
/// nothing was published and nothing has been mutated.
/// Durably stage the candidate before any runtime effect. The acknowledgement
/// is bounded by the owner's pre-effect deadline; on expiry the dropped
/// commit channel makes the config bridge discard the stage.
async fn stage_candidate_config(
    permit: mpsc::OwnedPermit<ConfigEvent>,
    candidate_toml: String,
    progress: &RuntimeConfigMutationProgress,
) -> Result<StagedCandidateConfig, ApplyFailure> {
    let (staged_rx, commit_tx) =
        ConfigEventPermit::new(permit, progress.principal.clone()).stage(|ack| {
            ConfigEvent::ConfigTransactionCommitted {
                candidate_toml,
                ack: Some(ack),
            }
        });
    let Some(staged) = before_pre_effect_deadline(progress.pre_effect_deadline(), staged_rx).await
    else {
        return Err(ConfigTransactionApplyError::Unavailable(
            "config persistence did not stage the transaction candidate in time; nothing was \
             applied"
                .to_string(),
        )
        .into());
    };
    match staged {
        Ok(Ok(())) => Ok(StagedCandidateConfig { commit: commit_tx }),
        // The persister could not stage the write, or the bridge could not
        // derive the candidate from the accepted snapshot. Either way the
        // config file provably still holds the accepted config.
        Ok(Err(error)) => {
            Err(ConfigTransactionApplyError::FailedPrecondition(error.to_string()).into())
        }
        // The bridge went away without answering. Publication needs a commit
        // the bridge can no longer relay, so the config file is untouched and
        // no runtime mutation has started — unlike the same loss after
        // commit, which fences.
        Err(_) => Err(ConfigTransactionApplyError::Unavailable(
            "config bridge dropped transaction staging acknowledgement".to_string(),
        )
        .into()),
    }
}

impl StagedCandidateConfig {
    /// Publish the staged candidate. The runtime change has already been
    /// applied, so each outcome is classified by the exact protocol phase the
    /// persister reported, never reconstructed from error text: a pre-rename
    /// failure is determinate and the caller compensates it; an ambiguous
    /// publication or a lost acknowledgement fences.
    async fn commit(self) -> Result<(), ApplyFailure> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.commit.send(reply_tx).is_err() {
            // The bridge is gone before it could relay the commit, so the
            // staged write can never land: disk provably still holds the
            // previous config and the caller compensates its runtime change.
            return Err(ConfigTransactionApplyError::Internal(
                "config bridge rejected staged transaction commit before delivery".to_string(),
            )
            .into());
        }
        match reply_rx.await {
            Ok(ConfigPersistCommitOutcome::PublishedDurable) => Ok(()),
            // The persister reported failure: the atomic rename did not
            // replace the config file, so disk provably still holds the
            // previous config.
            Ok(ConfigPersistCommitOutcome::NotPublished(error)) => {
                Err(ConfigTransactionApplyError::FailedPrecondition(error).into())
            }
            Ok(ConfigPersistCommitOutcome::PublicationAmbiguous(error)) => {
                Err(ApplyFailure::fenced(
                    ConfigTransactionApplyError::Internal(format!(
                        "config candidate is visible but publication durability is unproved: {error}"
                    )),
                    RuntimeConfigFenceReason::PublicationAmbiguous,
                ))
            }
            // Ambiguous-persistence window (b): the acknowledgement was lost.
            // The persister may or may not have published the candidate — the
            // on-disk outcome is unknowable from here.
            Err(_) => Err(ApplyFailure::fenced(
                ConfigTransactionApplyError::Internal(
                    "config bridge dropped transaction persistence acknowledgement".to_string(),
                ),
                RuntimeConfigFenceReason::AcknowledgementLost,
            )),
        }
    }
}

async fn add_static_peer(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    config: PeerManagerNeighborConfig,
) -> Result<(), ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::AddPeer {
            config,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted static-neighbor add but dropped its reply".to_string(),
        })?
        .map_err(peer_reconfigure_error_to_apply_error)
}

async fn delete_static_peer(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer: PeerKey,
) -> Result<PeerManagerNeighborConfig, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::DeletePeer {
            peer,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted static-neighbor delete but dropped its reply"
                .to_string(),
        })?
        .map_err(peer_lifecycle_error_to_apply_error)
}

async fn reconfigure_static_peer(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    config: PeerManagerNeighborConfig,
    undo: bool,
) -> Result<PeerManagerNeighborConfig, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::ReconfigurePeer {
            config,
            undo,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted static-neighbor reconfigure but dropped its reply"
                .to_string(),
        })?
        .map_err(peer_reconfigure_error_to_apply_error)
}

/// Apply an edit in place, as SIGHUP does. A session whose routes wait for
/// room in the RIB can refuse it. An undo must not fail for that, so it then
/// rebuilds the neighbor and returns `true`.
async fn hot_update_static_peer(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    config: PeerManagerNeighborConfig,
    undo: bool,
) -> Result<bool, ConfigTransactionApplyError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::HotUpdatePeer {
            config: config.clone(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            ConfigTransactionApplyError::Unavailable("peer manager is unavailable".to_string())
        })?;
    let outcome = reply_rx
        .await
        .map_err(|_| ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            message: "peer manager accepted static-neighbor update but dropped its reply"
                .to_string(),
        })?;
    match outcome {
        OwnedHotUpdatePeerOutcome::Success { .. } => Ok(false),
        OwnedHotUpdatePeerOutcome::RejectedNoEffect(error) if undo => {
            warn!(%error, "in-place undo refused; rebuilding the neighbor");
            return reconfigure_static_peer(peer_mgr_tx, config, true)
                .await
                .map(|_| true);
        }
        OwnedHotUpdatePeerOutcome::RejectedNoEffect(error) => {
            Err(PeerReconfigureError::NoEffect(error))
        }
        OwnedHotUpdatePeerOutcome::KnownDivergence(error) => {
            Err(PeerReconfigureError::CompensationAmbiguous(error))
        }
    }
    .map_err(peer_reconfigure_error_to_apply_error)
}

enum AppliedStaticOp {
    Added(PeerKey),
    HotUpdated {
        prior: Box<PeerManagerNeighborConfig>,
        /// The edit changed routes that the peer has received, or reset it.
        peer_sees: bool,
    },
    Deleted(Box<PeerManagerNeighborConfig>),
    Modified(Box<PeerManagerNeighborConfig>),
}

/// Returns whether a peer saw a change or its undo. An add, delete or modify
/// started, stopped (with a Cease) or replaced a session.
async fn rollback_static_ops(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    applied: Vec<AppliedStaticOp>,
) -> Result<bool, ConfigTransactionApplyError> {
    let mut peers_touched = false;
    for op in applied.into_iter().rev() {
        peers_touched |= !matches!(
            op,
            AppliedStaticOp::HotUpdated {
                peer_sees: false,
                ..
            }
        );
        match op {
            AppliedStaticOp::Added(peer) => {
                delete_static_peer(peer_mgr_tx, peer)
                    .await
                    .map_err(|error| {
                        ConfigTransactionApplyError::Internal(format!(
                            "static-neighbor rollback delete failed: {error:?}"
                        ))
                    })?;
            }
            AppliedStaticOp::Deleted(config) => {
                add_static_peer(peer_mgr_tx, *config)
                    .await
                    .map_err(|error| {
                        ConfigTransactionApplyError::Internal(format!(
                            "static-neighbor rollback add failed: {error:?}"
                        ))
                    })?;
            }
            AppliedStaticOp::HotUpdated { prior, .. } => {
                peers_touched |= hot_update_static_peer(peer_mgr_tx, *prior, true)
                    .await
                    .map_err(|error| {
                        ConfigTransactionApplyError::Internal(format!(
                            "static-neighbor rollback update failed: {error}"
                        ))
                    })?;
            }
            AppliedStaticOp::Modified(config) => {
                reconfigure_static_peer(peer_mgr_tx, *config, false)
                    .await
                    .map_err(|error| {
                        ConfigTransactionApplyError::Internal(format!(
                            "static-neighbor rollback reconfigure failed: {error}"
                        ))
                    })?;
            }
        }
    }
    Ok(peers_touched)
}

async fn rollback_static_and_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer_mgr_internal_tx: &mpsc::Sender<InternalCommand>,
    applied: Vec<AppliedStaticOp>,
    rollback: TransactionConfigRollbackToken,
    original: ApplyFailure,
) -> ApplyFailure {
    if original.fence_reason.is_some() {
        return original;
    }
    let static_rollback = rollback_static_ops(peer_mgr_tx, applied).await;
    let gates_moved = rollback.gates_moved();
    let snapshot_rollback = restore_preloaded_config_snapshot(
        peer_mgr_internal_tx,
        rollback.after_live_restore(static_rollback.is_ok()),
    )
    .await;
    match (static_rollback, snapshot_rollback) {
        (Ok(peers_touched), Ok(())) => original.snapshot_restored(peers_touched || gates_moved),
        (static_result, snapshot_result) => combine_rollback_errors(
            &original.error,
            "static rollback",
            static_result.err(),
            snapshot_result.err(),
        ),
    }
}

/// LAN-277 window (c): only reached when a rollback component failed, so the
/// runtime is left part-candidate — always an ambiguous completion.
fn combine_rollback_errors(
    original: &ConfigTransactionApplyError,
    first_label: &str,
    first_rollback: Option<ConfigTransactionApplyError>,
    snapshot_rollback: Option<ConfigTransactionApplyError>,
) -> ApplyFailure {
    error!(
        %original,
        ?first_rollback,
        ?snapshot_rollback,
        "config transaction rollback failed"
    );
    let reason = first_rollback
        .as_ref()
        .or(snapshot_rollback.as_ref())
        .map_or(RuntimeConfigFenceReason::KnownDivergence, recovery_reason);
    let mut message = format!("{original}; rollback failed");
    if let Some(error) = first_rollback {
        let _ = write!(message, "; {first_label}: {error}");
    }
    if let Some(error) = snapshot_rollback {
        let _ = write!(message, "; snapshot rollback: {error}");
    }
    ApplyFailure::fenced(ConfigTransactionApplyError::Internal(message), reason)
}

fn recovery_reason(error: &ConfigTransactionApplyError) -> RuntimeConfigFenceReason {
    match error {
        ConfigTransactionApplyError::RecoveryRequired { reason, .. } => *reason,
        _ => RuntimeConfigFenceReason::KnownDivergence,
    }
}

fn committable_response(
    runtime_snapshot_token: String,
    committed_sections: Vec<String>,
    human_text: String,
    update_group_impact: Option<proto::UpdateGroupImpactPlan>,
) -> proto::ConfigTransactionApplyResponse {
    proto::ConfigTransactionApplyResponse {
        status: proto::ConfigTransactionPlanStatus::Committable.into(),
        runtime_snapshot_token,
        committed_sections,
        human_text,
        confirmation: None,
        update_group_impact,
    }
}

fn plan_error_to_status(error: RuntimeConfigTransactionPlanError) -> ConfigTransactionApplyError {
    match error {
        RuntimeConfigTransactionPlanError::StaleSnapshot { .. } => {
            ConfigErrorReason::Replan.refusal(error.message())
        }
        RuntimeConfigTransactionPlanError::InvalidCandidate(message) => {
            ConfigTransactionApplyError::InvalidArgument(message)
        }
        RuntimeConfigTransactionPlanError::Unavailable(message) => {
            ConfigTransactionApplyError::Unavailable(message)
        }
        RuntimeConfigTransactionPlanError::Internal(message) => {
            ConfigTransactionApplyError::Internal(message)
        }
    }
}

fn apply_error_to_gnmi_set_error(error: ConfigTransactionApplyError) -> GnmiSetError {
    match error {
        ConfigTransactionApplyError::InvalidArgument(message) => {
            GnmiSetError::InvalidArgument(message)
        }
        ConfigTransactionApplyError::NotFound(message) => GnmiSetError::NotFound(message),
        ConfigTransactionApplyError::Refused(_, message)
        | ConfigTransactionApplyError::FailedPrecondition(message) => {
            GnmiSetError::FailedPrecondition(message)
        }
        ConfigTransactionApplyError::Unavailable(message) => GnmiSetError::Unavailable(message),
        // gNMI Set owns the coordinator before it calls the locked apply helpers, so Apply's
        // pre-ownership deadline is unreachable here. Keep the exhaustive mapping inside the
        // existing gNMI vocabulary unless gNMI coordinator acquisition gains its own deadline.
        ConfigTransactionApplyError::DeadlineExceeded(message) => {
            GnmiSetError::Unavailable(message)
        }
        ConfigTransactionApplyError::Internal(message) => GnmiSetError::Internal(message),
        ConfigTransactionApplyError::RecoveryRequired { message, .. } => {
            GnmiSetError::Internal(message)
        }
        ConfigTransactionApplyError::FullyCompensated(error) => {
            GnmiSetError::FullyCompensated(Box::new(apply_error_to_gnmi_set_error(*error)))
        }
    }
}

fn apply_error_to_owned_gnmi_set_error(error: ConfigTransactionApplyError) -> OwnedGnmiSetError {
    match error {
        ConfigTransactionApplyError::RecoveryRequired { reason, message } => {
            OwnedGnmiSetError::Fenced { message, reason }
        }
        error => OwnedGnmiSetError::Clean(apply_error_to_gnmi_set_error(error)),
    }
}

fn gnmi_set_outcome_from_apply_response(
    response: proto::ConfigTransactionApplyResponse,
) -> Result<GnmiSetOutcome, GnmiSetError> {
    match proto::ConfigTransactionPlanStatus::try_from(response.status) {
        Ok(
            proto::ConfigTransactionPlanStatus::Noop
            | proto::ConfigTransactionPlanStatus::Committable,
        ) => Ok(GnmiSetOutcome::default()),
        Ok(proto::ConfigTransactionPlanStatus::Rejected) => {
            let message = if response.human_text.is_empty() {
                "gNMI Set transaction was rejected".to_string()
            } else {
                response.human_text
            };
            Err(GnmiSetError::FailedPrecondition(message))
        }
        Ok(proto::ConfigTransactionPlanStatus::Unspecified) | Err(_) => {
            Err(GnmiSetError::Internal(format!(
                "gNMI Set transaction returned unexpected status {}",
                response.status
            )))
        }
    }
}

fn peer_lifecycle_error_to_apply_error(error: PeerLifecycleError) -> ConfigTransactionApplyError {
    match error {
        PeerLifecycleError::AlreadyExists(peer) => {
            ConfigTransactionApplyError::FailedPrecondition(format!("peer {peer} already exists"))
        }
        PeerLifecycleError::NotFound(peer) => {
            ConfigTransactionApplyError::FailedPrecondition(format!("peer {peer} not found"))
        }
        PeerLifecycleError::Invalid(message) => {
            ConfigTransactionApplyError::InvalidArgument(message)
        }
        PeerLifecycleError::RestartRequired(message)
        | PeerLifecycleError::Precondition(message) => {
            ConfigTransactionApplyError::FailedPrecondition(message)
        }
        PeerLifecycleError::Unavailable(message) => {
            ConfigTransactionApplyError::Unavailable(message)
        }
        error @ (PeerLifecycleError::InterfaceOnlyExists(_)
        | PeerLifecycleError::InterfaceOnlyNotFound(_)) => {
            ConfigTransactionApplyError::FailedPrecondition(error.to_string())
        }
        PeerLifecycleError::Internal(message) | PeerLifecycleError::DeadlineExceeded(message) => {
            ConfigTransactionApplyError::Internal(message)
        }
    }
}

/// A forward reconfigure or reshape that restored every session it replaced,
/// or an add that ended a dynamic peer, is a compensated failure; one whose
/// restore failed fences, since a live session's final state is unknown.
fn peer_reconfigure_error_to_apply_error(
    error: PeerReconfigureError,
) -> ConfigTransactionApplyError {
    match error {
        PeerReconfigureError::NoEffect(error) => peer_lifecycle_error_to_apply_error(error),
        PeerReconfigureError::FullyCompensated(error) => {
            peer_lifecycle_error_to_apply_error(error).fully_compensated()
        }
        PeerReconfigureError::CompensationAmbiguous(error) => {
            ConfigTransactionApplyError::RecoveryRequired {
                reason: RuntimeConfigFenceReason::KnownDivergence,
                message: error.to_string(),
            }
        }
    }
}

/// The outcome of a completed commit-confirm rollback, naming the sessions
/// it reset. A reset session is part of a successful rollback: the prior
/// config is live, and the peer resends its routes under it.
fn rollback_outcome(summary: &str, sessions: &SessionReport) -> String {
    let mut outcome = if sessions.reset_sessions.is_empty() {
        format!("{summary}.")
    } else {
        format!(
            "{summary}; {}.",
            reset_sessions_without_route_refresh(&sessions.reset_sessions)
        )
    };
    if !sessions.rebuilt.is_empty() {
        let peers = sessions
            .rebuilt
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(
            outcome,
            " Reset sessions after a refused in-place undo: {peers}."
        );
    }
    for sentence in not_reset(&sessions.dynamic_bounce) {
        let _ = write!(outcome, " {sentence}");
    }
    outcome
}

fn confirm_abort_rollback_error(
    confirm_id: &str,
    error: &ConfigTransactionApplyError,
) -> ConfigTransactionApplyError {
    let message = format!(
        "failed to abort confirmed config transaction {confirm_id:?}: rollback failed: {error}"
    );
    match error {
        // Abort carries no candidate input — the rollback re-applies the
        // captured pre-commit snapshot — so an `InvalidArgument` from that
        // re-apply means the captured snapshot itself failed validation (data
        // corruption / internal invariant violation), not a malformed abort
        // request. Surface it as `Internal` rather than implying client fault.
        ConfigTransactionApplyError::InvalidArgument(_) => {
            ConfigTransactionApplyError::Internal(message)
        }
        ConfigTransactionApplyError::NotFound(_) => ConfigTransactionApplyError::NotFound(message),
        ConfigTransactionApplyError::Refused(_, _)
        | ConfigTransactionApplyError::FailedPrecondition(_) => {
            ConfigTransactionApplyError::FailedPrecondition(message)
        }
        ConfigTransactionApplyError::Unavailable(_) => {
            ConfigTransactionApplyError::Unavailable(message)
        }
        ConfigTransactionApplyError::DeadlineExceeded(_) => {
            ConfigTransactionApplyError::DeadlineExceeded(message)
        }
        ConfigTransactionApplyError::Internal(_) => ConfigTransactionApplyError::Internal(message),
        ConfigTransactionApplyError::RecoveryRequired { reason, .. } => {
            ConfigTransactionApplyError::RecoveryRequired {
                reason: *reason,
                message,
            }
        }
        ConfigTransactionApplyError::FullyCompensated(inner) => {
            confirm_abort_rollback_error(confirm_id, inner).fully_compensated()
        }
    }
}

fn srv6_apply_summary(vrfs: usize, locators: usize) -> String {
    format!(
        "Committed VRF and SRv6 runtime config transaction.\n{vrfs} VRF(s), {locators} locator(s) configured. `rbgp vrf` shows if each VRF is ready.\n"
    )
}

fn rejected_response(runtime_snapshot_token: String) -> proto::ConfigTransactionApplyResponse {
    proto::ConfigTransactionApplyResponse {
        status: proto::ConfigTransactionPlanStatus::Rejected.into(),
        runtime_snapshot_token,
        committed_sections: Vec::new(),
        human_text: "Config transaction is not committable by the current apply executor.\nRun PlanConfigTransaction for section classification.\n".to_string(),
        confirmation: None,
        update_group_impact: None,
    }
}

fn fib_error_to_apply_error(
    error: rustbgpd_api::rib_service::FibTableControlError,
) -> ConfigTransactionApplyError {
    match error {
        rustbgpd_api::rib_service::FibTableControlError::InvalidArgument(message)
        | rustbgpd_api::rib_service::FibTableControlError::NotFound(message) => {
            ConfigTransactionApplyError::InvalidArgument(message)
        }
        rustbgpd_api::rib_service::FibTableControlError::FailedPrecondition(message) => {
            ConfigTransactionApplyError::FailedPrecondition(message)
        }
        rustbgpd_api::rib_service::FibTableControlError::Unavailable(message) => {
            ConfigTransactionApplyError::Unavailable(message)
        }
        rustbgpd_api::rib_service::FibTableControlError::Internal(message) => {
            ConfigTransactionApplyError::Internal(message)
        }
        rustbgpd_api::rib_service::FibTableControlError::FullyCompensated(error) => {
            fib_error_to_apply_error(*error).fully_compensated()
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::{
    apply_live_policy_test_transaction, apply_live_policy_test_transaction_failing_publish,
    with_save,
};
