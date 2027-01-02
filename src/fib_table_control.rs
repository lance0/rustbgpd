//! Runtime `[[fib_tables]]` CRUD control (gRPC `RibService.SetFibTable` /
//! `DeleteFibTable` / `ListFibTables`).
//!
//! This is the binary-owned hook behind `RibService`'s `FibTableControlFn`.
//! It lives here, not in the API crate, because it needs the binary config
//! types, the FIB reconciler command channel (`FibRuntimeCommand`), the
//! peer-manager validator, and the config-persistence channel — none of which
//! the API crate can see across the crate boundary.
//!
//! Safety properties (see ADR-0061):
//! - **Atomic read-modify-write.** A single coordinator `Mutex`, shared with
//!   the SIGHUP reload path, is held across read (`GetTables`) → validate →
//!   apply (typed `OwnedReplaceTables`) → persist. Concurrent CRUD calls and SIGHUP FIB
//!   reloads can't interleave and clobber each other.
//! - **Validate before dispatch.** The candidate set is validated against the
//!   live config (peer-group references, reserved/duplicate ids, families, ECMP
//!   caps) by the peer manager before it ever reaches the reconciler.
//! - **Stage persistence before runtime mutation.** The exact candidate is
//!   durably staged without publication, then peer-manager and FIB actors apply
//!   it. Only a proved apply commits the stage; rejected effects restore the
//!   peer-manager snapshot, while any uncertain handoff fences the daemon.
//! - **Durable after dispatch.** The mutation runs in a detached task whose
//!   join handle the request future awaits; a canceled gRPC call cannot split a
//!   successful apply from its persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

use crate::config::{Config, FibTableConfig, keep_fib_tables};
use crate::fib_runtime::{FibRuntimeCommand, OwnedFibReplaceOutcome};
use rustbgpd_api::health_probe::DaemonGate;
use rustbgpd_api::peer_types::ConfigPersistCommitOutcome;
use rustbgpd_api::peer_types::{
    CatalogMutationError, ConfigEvent, ConfigEventPermit, ConfigPersistError, FibTableSnapshot,
    PeerManagerCommand,
};
use rustbgpd_api::proto;
use rustbgpd_api::rib_service::{
    FibTableControlError, FibTableControlFn, FibTableControlFuture, FibTableControlRequest,
};
use rustbgpd_api::runtime_config_settlement::{
    OwnedRuntimeConfigOperation, OwnedRuntimeConfigOutcome, OwnedRuntimeConfigRequestContext,
    RuntimeConfigOperationKind, RuntimeConfigSettlementPhase, RuntimeConfigSettlementWatchdog,
};
use rustbgpd_api::runtime_config_settlement::{
    RuntimeConfigFenceReason, before_pre_effect_deadline,
};
use rustbgpd_api::server::{
    CONFIG_PERSIST_RESERVE_TIMEOUT, ConfigMutationGateFn, ConfigTransactionApplyError,
    RuntimeConfigCoordinator, RuntimeConfigCoordinatorClosed,
};

const OWNED_FIB_ACTOR_TIMEOUT: Duration = Duration::from_mins(10);
const COORDINATOR_CLOSED: &str = "runtime config coordinator is closed";
const STAGE_TIMED_OUT: &str =
    "config persistence did not stage the FIB-table candidate in time; nothing was applied";
const FIB_CHANNEL_CLOSED: &str = "FIB reconciler command channel closed";

/// Dependencies for the FIB-table control hook, wired from `main.rs`.
pub struct FibTableControlDeps {
    /// Committed forwarding roles sampled by existing sessions at OPEN emission.
    pub local_forwarding_state: Option<Arc<crate::forwarding_state::ForwardingState>>,
    /// FIB reconciler command channel. `None` when the reconciler did not spawn
    /// (no `[[fib_tables]]` at startup, or non-Linux / netlink setup failure).
    pub fib_cmd_tx: Option<mpsc::Sender<FibRuntimeCommand>>,
    /// Peer-manager channel — the live-config validation authority.
    pub peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    /// RIB-manager channel, the owner of ADR-0113 outbound prefix-limit
    /// admission. `None` disables the prepared limit transaction (unit tests
    /// and non-transaction consumers of these deps).
    pub rib_tx: Option<mpsc::Sender<rustbgpd_rib::RibUpdate>>,
    /// Config-persistence channel. `None` when the control surface is wired
    /// without a persistence sink (unit tests, embedders). The daemon always
    /// loads its config from a file, so it always supplies one.
    pub config_tx: Option<mpsc::Sender<ConfigEvent>>,
    /// Coordinator lock shared with the SIGHUP reload FIB step.
    pub lock: RuntimeConfigCoordinator,
    /// Optional confirmed config transaction gate. While a confirmed
    /// transaction is applying or pending confirmation, targeted FIB-table CRUD
    /// must fail closed so it cannot be overwritten by timeout rollback.
    pub config_mutation_gate: Option<ConfigMutationGateFn>,
    /// The `[[fib_tables]]` set present at startup. When the reconciler is not
    /// running, `List` falls back to this so a non-Linux / netlink-failure
    /// daemon still shows its configured tables, and an empty set distinguishes
    /// "restart required to enable FIB" from "runtime unavailable". The set is
    /// static while the reconciler is absent (mutations are rejected and SIGHUP
    /// can't hot-apply), so it stays accurate.
    pub startup_tables: Vec<FibTableConfig>,
    /// Commit-confirm revert journal path (ADR-0076 Decision 6 durability):
    /// `<runtime_state_dir>/commit-confirm-journal.json`. Only the config
    /// transaction controller uses it; `None` disables journaling (unit tests
    /// and non-transaction consumers of these deps).
    pub confirm_journal_path: Option<std::path::PathBuf>,
    /// Applied-config history directory
    /// (`<runtime_state_dir>/config-history/`, see `config_history`). Only
    /// the config transaction controller reads it (history listing and
    /// rollback resolution); the config persister owns the writes. `None`
    /// disables history/rollback (unit tests and non-transaction consumers).
    pub config_history_dir: Option<std::path::PathBuf>,
    /// Authoritative committed config snapshot watch. When present, `List` reads
    /// the committed `[[fib_tables]]` from this source rather than from the
    /// reconciler actor, so an uncommitted in-flight candidate (or a failed
    /// mutation's temporary actor state) is never visible to operator reads.
    pub accepted_rx: Option<watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>>,
}

struct OwnedFibControlError(FibTableControlError);

impl From<RuntimeConfigCoordinatorClosed> for OwnedFibControlError {
    fn from(_: RuntimeConfigCoordinatorClosed) -> Self {
        Self(FibTableControlError::Unavailable(COORDINATOR_CLOSED.into()))
    }
}

impl From<FibTableControlError> for OwnedFibControlError {
    fn from(error: FibTableControlError) -> Self {
        Self(error)
    }
}

/// Build the daemon's fail-stop-owned FIB-table CRUD hook.
#[must_use]
pub fn make_owned_fib_table_control_fn(
    deps: FibTableControlDeps,
    watchdog: RuntimeConfigSettlementWatchdog,
    daemon_gate: DaemonGate,
) -> FibTableControlFn {
    let deps = Arc::new(deps);
    let settlement = (watchdog, daemon_gate);
    Arc::new(move |request| {
        let deps = deps.clone();
        let settlement = settlement.clone();
        Box::pin(async move { handle(deps, settlement, request).await }) as FibTableControlFuture
    })
}

async fn handle(
    deps: Arc<FibTableControlDeps>,
    settlement: (RuntimeConfigSettlementWatchdog, DaemonGate),
    request: FibTableControlRequest,
) -> Result<proto::ListFibTablesResponse, FibTableControlError> {
    let mut response = match request {
        FibTableControlRequest::List => {
            if deps.lock.is_closed() {
                return Err(FibTableControlError::Unavailable(COORDINATOR_CLOSED.into()));
            }
            // Reads never enqueue on the reconciler's command queue: it is shared
            // with mutations, so queued reads could delay a mutation's dispatch.
            // `is_closed` is only a channel-closure check. An open channel does not
            // prove the actor is responsive or that a later mutation will apply.
            let runtime_available = match &deps.fib_cmd_tx {
                None => false,
                Some(tx) if tx.is_closed() => {
                    return Err(FibTableControlError::Unavailable(
                        FIB_CHANNEL_CLOSED.to_string(),
                    ));
                }
                Some(_) => true,
            };
            // The authoritative committed configuration is the source of truth for
            // configured tables: this ensures reads during apply-before-persist,
            // failed persistence, or transaction rollback expose only the coherent
            // committed set, never an uncommitted candidate. Clone only the table
            // vector out of the borrow: an outstanding watch borrow holds a read
            // lock that blocks the sender, so copying the whole configuration here
            // would delay config publication for the length of the copy.
            let tables = match &deps.accepted_rx {
                Some(rx) => rx.borrow().config_ref().global_fib_tables(),
                None => deps.startup_tables.clone(),
            };
            Ok(proto::ListFibTablesResponse {
                tables: tables.iter().map(config_to_proto).collect(),
                runtime_available,
                lookups: Vec::new(),
            })
        }
        FibTableControlRequest::Set { table, principal } => {
            let mutation = Mutation::Upsert(proto_to_config(table)?);
            mutate(deps, settlement, mutation, principal).await
        }
        FibTableControlRequest::Delete { name, principal } => {
            mutate(deps, settlement, Mutation::Delete(name), principal).await
        }
    }?;
    response.lookups = table_lookups(&response.tables).await;
    Ok(response)
}

async fn table_lookups(tables: &[proto::FibTableConfig]) -> Vec<proto::FibTableLookup> {
    let ids: Vec<u32> = tables.iter().map(|table| table.table_id).collect();
    crate::fib_lookup_rules::read(&ids)
        .await
        .into_iter()
        .zip(ids)
        .map(|((ipv4, ipv6), table_id)| proto::FibTableLookup {
            table_id,
            ipv4: ipv4.into(),
            ipv6: ipv6.into(),
        })
        .collect()
}

enum Mutation {
    Upsert(FibTableConfig),
    Delete(String),
}

impl Mutation {
    const fn operation_label(&self) -> &'static str {
        match self {
            Self::Upsert(_) => "RibService.SetFibTable",
            Self::Delete(_) => "RibService.DeleteFibTable",
        }
    }

    const fn kind(&self) -> RuntimeConfigOperationKind {
        match self {
            Self::Upsert(_) => RuntimeConfigOperationKind::FibSet,
            Self::Delete(_) => RuntimeConfigOperationKind::FibDelete,
        }
    }
}

async fn mutate(
    deps: Arc<FibTableControlDeps>,
    settlement: (RuntimeConfigSettlementWatchdog, DaemonGate),
    mutation: Mutation,
    principal: Option<Arc<str>>,
) -> Result<proto::ListFibTablesResponse, FibTableControlError> {
    // A mutation needs a running reconciler and a persistence sink. Resolve
    // both up front so a missing one fails before we spawn the durable task.
    let fib_cmd_tx = deps
        .fib_cmd_tx
        .clone()
        .ok_or_else(|| runtime_unavailable_error(!deps.startup_tables.is_empty()))?;
    let config_tx = deps.config_tx.clone().ok_or_else(|| {
        FibTableControlError::FailedPrecondition(
            "FIB-table CRUD is unavailable: this daemon is running without config persistence"
                .to_string(),
        )
    })?;
    // Reserve before ownership. A full or closed persistence queue therefore
    // cannot strand the coordinator or create an owned mutation with no way to
    // stage its durable candidate.
    let persist_permit = reserve_persist_permit(&config_tx).await?;
    let persist_permit = ConfigEventPermit::new(persist_permit, principal);
    let kind = mutation.kind();
    let operation_name = mutation.operation_label();
    let peer_mgr_tx = deps.peer_mgr_tx.clone();
    let accepted_rx = deps.accepted_rx.clone();
    let config_mutation_gate = deps.config_mutation_gate.clone();
    let local_forwarding_state = deps.local_forwarding_state.clone();
    let body = move |owned: Option<OwnedRuntimeConfigOperation>| async move {
        owned_fib_mutation_body(
            owned,
            config_mutation_gate,
            operation_name,
            fib_cmd_tx,
            peer_mgr_tx,
            mutation,
            accepted_rx,
            persist_permit,
            local_forwarding_state,
        )
        .await
    };
    let (context, attachment) = OwnedRuntimeConfigRequestContext::unary();
    let (watchdog, daemon_gate) = settlement;
    let result: Result<_, OwnedFibControlError> = watchdog
        .execute_owned(
            kind,
            deps.lock.clone(),
            daemon_gate,
            context.response_attached(),
            move |operation| body(Some(operation)),
        )
        .await;
    drop(attachment);
    result.map_err(|error| error.0)
}

struct StagedFibPersistence {
    commit: oneshot::Sender<oneshot::Sender<ConfigPersistCommitOutcome>>,
}

enum StagedFibCommitOutcome {
    Settled(ConfigPersistCommitOutcome),
    NotDelivered,
    AcknowledgementLost,
}

impl StagedFibPersistence {
    async fn commit(self) -> StagedFibCommitOutcome {
        let (reply, acknowledgement) = oneshot::channel();
        // The caller is applying its runtime change. A dropped commit channel
        // means that apply failed, or the caller is gone: either way the staged
        // write must not land.
        if self.commit.send(reply).is_err() {
            return StagedFibCommitOutcome::NotDelivered;
        }
        match acknowledgement.await {
            Ok(outcome) => StagedFibCommitOutcome::Settled(outcome),
            Err(_) => StagedFibCommitOutcome::AcknowledgementLost,
        }
    }
}

enum AcceptedDispatch<T, E> {
    NotAccepted(E),
    Replied(T),
    AcceptedReplyLost(E),
}

/// Durably stage the candidate. The acknowledgement precedes every runtime
/// effect, so it is bounded by the owner's pre-effect deadline; on expiry the
/// dropped commit channel makes the config bridge discard the stage.
async fn stage_fib_persistence(
    permit: ConfigEventPermit,
    snapshots: Vec<FibTableSnapshot>,
    pre_effect_deadline: Option<tokio::time::Instant>,
) -> Result<StagedFibPersistence, FibTableControlError> {
    let (staged_rx, commit_tx) = permit.stage(|ack| ConfigEvent::FibTablesReplaced {
        tables: snapshots,
        ack: Some(ack),
    });
    match before_pre_effect_deadline(pre_effect_deadline, staged_rx).await {
        Some(Ok(Ok(()))) => Ok(StagedFibPersistence { commit: commit_tx }),
        Some(Ok(Err(error))) => Err(config_persist_error(error)),
        Some(Err(_)) => Err(FibTableControlError::Internal(
            "config bridge dropped FIB-table staging acknowledgement".to_string(),
        )),
        None => Err(FibTableControlError::Unavailable(
            STAGE_TIMED_OUT.to_string(),
        )),
    }
}

fn config_persist_error(error: ConfigPersistError) -> FibTableControlError {
    match error {
        ConfigPersistError::Rejected(error) => match error {
            CatalogMutationError::NotFound(message) => FibTableControlError::NotFound(message),
            CatalogMutationError::Invalid(message) => {
                FibTableControlError::InvalidArgument(message)
            }
            CatalogMutationError::StillReferenced { .. }
            | CatalogMutationError::FailedPrecondition(_)
            | CatalogMutationError::RestartRequired(_) => {
                FibTableControlError::FailedPrecondition(error.to_string())
            }
            CatalogMutationError::Unavailable(message) => {
                FibTableControlError::Unavailable(message)
            }
            CatalogMutationError::Internal(message) => FibTableControlError::Internal(message),
        },
        ConfigPersistError::Write(message) => FibTableControlError::FailedPrecondition(message),
    }
}

/// Stage the candidate in the peer manager. Only the send half is capped at
/// the pre-effect deadline: an unaccepted command has no effect, while an
/// accepted one may, so its reply keeps the actor bound alone.
async fn stage_pm_candidate(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    snapshots: Vec<FibTableSnapshot>,
    pre_effect_deadline: Option<tokio::time::Instant>,
) -> AcceptedDispatch<Result<(), String>, FibTableControlError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let send_deadline = tokio::time::Instant::now() + OWNED_FIB_ACTOR_TIMEOUT;
    let send_deadline = pre_effect_deadline.map_or(send_deadline, |cap| cap.min(send_deadline));
    match tokio::time::timeout_at(
        send_deadline,
        peer_mgr_tx.send(PeerManagerCommand::StageFibTables {
            tables: snapshots,
            reply: reply_tx,
        }),
    )
    .await
    {
        Err(_) => AcceptedDispatch::NotAccepted(FibTableControlError::Unavailable(
            "peer manager FIB staging queue timed out before accepting command".to_string(),
        )),
        Ok(Err(_)) => AcceptedDispatch::NotAccepted(FibTableControlError::Unavailable(
            "peer manager unavailable before accepting FIB staging command".to_string(),
        )),
        Ok(Ok(())) => match tokio::time::timeout(OWNED_FIB_ACTOR_TIMEOUT, reply_rx).await {
            Ok(Ok(result)) => AcceptedDispatch::Replied(result),
            Err(_) => AcceptedDispatch::AcceptedReplyLost(FibTableControlError::Internal(
                "peer manager accepted FIB staging but reply timed out".to_string(),
            )),
            Ok(Err(_)) => AcceptedDispatch::AcceptedReplyLost(FibTableControlError::Internal(
                "peer manager accepted FIB staging but dropped its reply".to_string(),
            )),
        },
    }
}

async fn dispatch_owned_replace(
    fib_cmd_tx: &mpsc::Sender<FibRuntimeCommand>,
    tables: Vec<FibTableConfig>,
) -> AcceptedDispatch<OwnedFibReplaceOutcome, FibTableControlError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    match tokio::time::timeout(
        OWNED_FIB_ACTOR_TIMEOUT,
        fib_cmd_tx.send(FibRuntimeCommand::OwnedReplaceTables {
            tables,
            reply: reply_tx,
        }),
    )
    .await
    {
        Err(_) => AcceptedDispatch::NotAccepted(FibTableControlError::Unavailable(
            "FIB reconciler queue timed out before accepting owned replacement".to_string(),
        )),
        Ok(Err(_)) => AcceptedDispatch::NotAccepted(FibTableControlError::Unavailable(
            "FIB reconciler unavailable before accepting owned replacement".to_string(),
        )),
        Ok(Ok(())) => match tokio::time::timeout(OWNED_FIB_ACTOR_TIMEOUT, reply_rx).await {
            Ok(Ok(outcome)) => AcceptedDispatch::Replied(outcome),
            Err(_) => AcceptedDispatch::AcceptedReplyLost(FibTableControlError::Internal(
                "FIB reconciler accepted owned replacement but reply timed out".to_string(),
            )),
            Ok(Err(_)) => AcceptedDispatch::AcceptedReplyLost(FibTableControlError::Internal(
                "FIB reconciler accepted owned replacement but dropped its reply".to_string(),
            )),
        },
    }
}

/// Typed reconciler settlement used by the config-transaction executor.
pub(crate) enum FibTransactionReplaceOutcome {
    /// The command was definitely rejected before the actor accepted it.
    NotAccepted(FibTableControlError),
    /// The actor proved the requested replacement is active.
    Applied,
    /// The actor rejected the replacement and proved it produced no effect.
    RejectedNoEffect(FibTableControlError),
    /// The actor reported a failed internal compensation.
    KnownDivergence(FibTableControlError),
    /// The actor accepted the replacement but its reply was lost.
    AcknowledgementLost(FibTableControlError),
}

/// Replace the runtime table set without collapsing accepted-reply loss into
/// the same error as a definitely rejected handoff.
pub(crate) async fn replace_tables_for_transaction(
    fib_cmd_tx: &mpsc::Sender<FibRuntimeCommand>,
    tables: Vec<FibTableConfig>,
) -> FibTransactionReplaceOutcome {
    match dispatch_owned_replace(fib_cmd_tx, tables).await {
        AcceptedDispatch::NotAccepted(error) => FibTransactionReplaceOutcome::NotAccepted(error),
        AcceptedDispatch::AcceptedReplyLost(error) => {
            FibTransactionReplaceOutcome::AcknowledgementLost(error)
        }
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::Applied) => {
            FibTransactionReplaceOutcome::Applied
        }
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::RejectedNoEffect(error)) => {
            FibTransactionReplaceOutcome::RejectedNoEffect(
                FibTableControlError::FailedPrecondition(error),
            )
        }
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::CompensationAmbiguous(error)) => {
            FibTransactionReplaceOutcome::KnownDivergence(FibTableControlError::Internal(error))
        }
    }
}

enum CompensationOutcome {
    Complete,
    KnownFailure(FibTableControlError),
    AcknowledgementLost(FibTableControlError),
}

async fn restore_pm_snapshot(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    snapshots: Vec<FibTableSnapshot>,
) -> CompensationOutcome {
    let (reply_tx, reply_rx) = oneshot::channel();
    match tokio::time::timeout(
        OWNED_FIB_ACTOR_TIMEOUT,
        peer_mgr_tx.send(PeerManagerCommand::SetFibTablesSnapshot {
            tables: snapshots,
            reply: reply_tx,
        }),
    )
    .await
    {
        Err(_) => CompensationOutcome::KnownFailure(FibTableControlError::Internal(
            "peer manager rollback queue timed out before accepting command".to_string(),
        )),
        Ok(Err(_)) => CompensationOutcome::KnownFailure(FibTableControlError::Internal(
            "peer manager unavailable during FIB snapshot rollback".to_string(),
        )),
        Ok(Ok(())) => match tokio::time::timeout(OWNED_FIB_ACTOR_TIMEOUT, reply_rx).await {
            Ok(Ok(())) => CompensationOutcome::Complete,
            Err(_) => CompensationOutcome::AcknowledgementLost(FibTableControlError::Internal(
                "peer manager accepted FIB snapshot rollback but reply timed out".to_string(),
            )),
            Ok(Err(_)) => CompensationOutcome::AcknowledgementLost(FibTableControlError::Internal(
                "peer manager accepted FIB snapshot rollback but dropped its reply".to_string(),
            )),
        },
    }
}

fn fenced_fib(
    error: FibTableControlError,
    reason: RuntimeConfigFenceReason,
) -> OwnedRuntimeConfigOutcome<proto::ListFibTablesResponse, OwnedFibControlError> {
    OwnedRuntimeConfigOutcome::Fenced {
        error: error.into(),
        reason,
    }
}

fn settle_pm_compensation(
    outcome: CompensationOutcome,
    original: FibTableControlError,
) -> OwnedRuntimeConfigOutcome<proto::ListFibTablesResponse, OwnedFibControlError> {
    match outcome {
        CompensationOutcome::Complete => {
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(original.into()))
        }
        CompensationOutcome::KnownFailure(error) => {
            fenced_fib(error, RuntimeConfigFenceReason::KnownDivergence)
        }
        CompensationOutcome::AcknowledgementLost(error) => {
            fenced_fib(error, RuntimeConfigFenceReason::AcknowledgementLost)
        }
    }
}

fn response(candidate: &[FibTableConfig]) -> proto::ListFibTablesResponse {
    proto::ListFibTablesResponse {
        tables: candidate.iter().map(config_to_proto).collect(),
        runtime_available: true,
        lookups: Vec::new(),
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "linear typed settlement matrix keeps every authority transition and its explicit dependencies visible"
)]
async fn owned_fib_mutation_body(
    owned: Option<OwnedRuntimeConfigOperation>,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    operation_name: &'static str,
    fib_cmd_tx: mpsc::Sender<FibRuntimeCommand>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    mutation: Mutation,
    accepted_rx: Option<watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>>,
    persist_permit: ConfigEventPermit,
    local_forwarding_state: Option<Arc<crate::forwarding_state::ForwardingState>>,
) -> OwnedRuntimeConfigOutcome<proto::ListFibTablesResponse, OwnedFibControlError> {
    if let Some(gate) = config_mutation_gate
        && let Err(error) = gate(operation_name).await
    {
        let message = error.to_string();
        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(match error {
            ConfigTransactionApplyError::Unavailable(_) => {
                FibTableControlError::Unavailable(message)
            }
            _ => FibTableControlError::FailedPrecondition(message),
        }
        .into()));
    }
    // Every wait before the peer manager accepts the candidate precedes
    // any runtime effect, so each ends by this deadline and settles clean.
    let pre_effect_deadline = owned
        .as_ref()
        .map(OwnedRuntimeConfigOperation::pre_effect_deadline);
    let read = read_current_tables(&fib_cmd_tx, FibTableControlError::Internal);
    let previous = match before_pre_effect_deadline(pre_effect_deadline, read).await {
        Some(Ok(tables)) => tables,
        Some(Err(error)) => return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error.into())),
        None => {
            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                FibTableControlError::Unavailable(
                    "FIB reconciler did not answer GetTables in time".to_string(),
                )
                .into(),
            ));
        }
    };
    if let Some(rx) = &accepted_rx {
        let accepted = rx.borrow();
        if let Some(message) = accepted_fib_tables_mismatch(accepted.config_ref(), &previous) {
            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                FibTableControlError::FailedPrecondition(message).into(),
            ));
        }
    }
    let candidate = match apply_mutation(previous.clone(), mutation) {
        Ok(candidate) => candidate,
        Err(error) => return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error.into())),
    };
    let previous_snapshots = previous.iter().map(config_to_snapshot).collect::<Vec<_>>();
    let snapshots = candidate.iter().map(config_to_snapshot).collect::<Vec<_>>();

    if let Some(operation) = &owned {
        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
    }
    let staged =
        match stage_fib_persistence(persist_permit, snapshots.clone(), pre_effect_deadline).await {
            Ok(staged) => staged,
            Err(error) => return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error.into())),
        };
    match stage_pm_candidate(&peer_mgr_tx, snapshots, pre_effect_deadline).await {
        AcceptedDispatch::NotAccepted(error) => {
            drop(staged);
            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error.into()));
        }
        AcceptedDispatch::Replied(Err(error)) => {
            drop(staged);
            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                FibTableControlError::InvalidArgument(error).into(),
            ));
        }
        AcceptedDispatch::AcceptedReplyLost(error) => {
            return fenced_fib(error, RuntimeConfigFenceReason::AcknowledgementLost);
        }
        AcceptedDispatch::Replied(Ok(())) => {}
    }

    let replacement = dispatch_owned_replace(&fib_cmd_tx, candidate.clone()).await;
    match replacement {
        AcceptedDispatch::AcceptedReplyLost(error) => {
            return fenced_fib(error, RuntimeConfigFenceReason::AcknowledgementLost);
        }
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::CompensationAmbiguous(error)) => {
            return fenced_fib(
                FibTableControlError::Internal(error),
                RuntimeConfigFenceReason::KnownDivergence,
            );
        }
        AcceptedDispatch::NotAccepted(error) => {
            if let Some(operation) = &owned {
                operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
            }
            drop(staged);
            return settle_pm_compensation(
                restore_pm_snapshot(&peer_mgr_tx, previous_snapshots).await,
                error,
            );
        }
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::RejectedNoEffect(error)) => {
            if let Some(operation) = &owned {
                operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
            }
            drop(staged);
            return settle_pm_compensation(
                restore_pm_snapshot(&peer_mgr_tx, previous_snapshots).await,
                FibTableControlError::FailedPrecondition(error),
            );
        }
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::Applied) => {}
    }

    if let Some(operation) = &owned {
        operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
    }
    match staged.commit().await {
        StagedFibCommitOutcome::Settled(ConfigPersistCommitOutcome::PublishedDurable) => {
            if let Some(state) = &local_forwarding_state {
                state.publish_fib(&candidate);
            }
            OwnedRuntimeConfigOutcome::PublishedDurable(response(&candidate))
        }
        StagedFibCommitOutcome::Settled(ConfigPersistCommitOutcome::PublicationAmbiguous(
            error,
        )) => fenced_fib(
            FibTableControlError::Internal(format!(
                "FIB candidate is visible but publication durability is unproved: {error}"
            )),
            RuntimeConfigFenceReason::PublicationAmbiguous,
        ),
        StagedFibCommitOutcome::AcknowledgementLost => fenced_fib(
            FibTableControlError::Internal(
                "config bridge dropped staged FIB commit acknowledgement".to_string(),
            ),
            RuntimeConfigFenceReason::AcknowledgementLost,
        ),
        StagedFibCommitOutcome::NotDelivered => {
            compensate_fib_not_published(
                &fib_cmd_tx,
                &peer_mgr_tx,
                previous,
                previous_snapshots,
                FibTableControlError::Internal(
                    "config bridge rejected staged FIB commit before delivery".to_string(),
                ),
            )
            .await
        }
        StagedFibCommitOutcome::Settled(ConfigPersistCommitOutcome::NotPublished(error)) => {
            compensate_fib_not_published(
                &fib_cmd_tx,
                &peer_mgr_tx,
                previous,
                previous_snapshots,
                FibTableControlError::FailedPrecondition(format!(
                    "FIB candidate was not published: {error}"
                )),
            )
            .await
        }
    }
}

async fn compensate_fib_not_published(
    fib_cmd_tx: &mpsc::Sender<FibRuntimeCommand>,
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    previous: Vec<FibTableConfig>,
    previous_snapshots: Vec<FibTableSnapshot>,
    original: FibTableControlError,
) -> OwnedRuntimeConfigOutcome<proto::ListFibTablesResponse, OwnedFibControlError> {
    match dispatch_owned_replace(fib_cmd_tx, previous).await {
        AcceptedDispatch::Replied(OwnedFibReplaceOutcome::Applied) => {}
        AcceptedDispatch::AcceptedReplyLost(error) => {
            return fenced_fib(error, RuntimeConfigFenceReason::AcknowledgementLost);
        }
        AcceptedDispatch::NotAccepted(error) => {
            return fenced_fib(error, RuntimeConfigFenceReason::KnownDivergence);
        }
        AcceptedDispatch::Replied(
            OwnedFibReplaceOutcome::RejectedNoEffect(error)
            | OwnedFibReplaceOutcome::CompensationAmbiguous(error),
        ) => {
            return fenced_fib(
                FibTableControlError::Internal(format!("FIB rollback failed: {error}")),
                RuntimeConfigFenceReason::KnownDivergence,
            );
        }
    }
    settle_pm_compensation(
        restore_pm_snapshot(peer_mgr_tx, previous_snapshots).await,
        // The kernel held the candidate's routes for a moment.
        FibTableControlError::FullyCompensated(Box::new(original)),
    )
}

/// Read the reconciler's current table set for a mutation's read-modify-write.
/// `List` never calls this: it serves the committed snapshot without using
/// the command queue.
pub(crate) async fn read_current_tables(
    tx: &mpsc::Sender<FibRuntimeCommand>,
    actor_error: fn(String) -> FibTableControlError,
) -> Result<Vec<FibTableConfig>, FibTableControlError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    // A mutation caller holds the runtime-config coordinator across this read,
    // so a stalled reconciler must not park it forever. One deadline spans the
    // send and the reply: a read has no accepted-but-unanswered effect to classify.
    tokio::time::timeout(OWNED_FIB_ACTOR_TIMEOUT, async {
        tx.send(FibRuntimeCommand::GetTables { reply: reply_tx })
            .await
            .map_err(|_| actor_error(FIB_CHANNEL_CLOSED.to_string()))?;
        reply_rx
            .await
            .map_err(|_| actor_error("FIB reconciler dropped the GetTables reply".to_string()))
    })
    .await
    .map_err(|_| actor_error("FIB reconciler did not answer GetTables in time".to_string()))?
}

fn accepted_fib_tables_mismatch(accepted: &Config, running: &[FibTableConfig]) -> Option<String> {
    // A reload applies nothing when the file only writes out the default
    // `maximum_paths`, or leaves it out again.
    let mut accepted = accepted.global_fib_tables();
    keep_fib_tables(&mut accepted, running);
    if accepted == running {
        return None;
    }
    // Compare parsed tables matched by name, so row order alone is not a
    // difference. The path limits per class remain significant because the
    // planner and durable signatures treat them so.
    let accepted_by_name: BTreeMap<&str, &FibTableConfig> = accepted
        .iter()
        .map(|table| (table.name.as_str(), table))
        .collect();
    let running_by_name: BTreeMap<&str, &FibTableConfig> = running
        .iter()
        .map(|table| (table.name.as_str(), table))
        .collect();
    let names: BTreeSet<&str> = accepted_by_name
        .keys()
        .chain(running_by_name.keys())
        .copied()
        .collect();
    let mut differences = Vec::new();
    for name in names {
        match (accepted_by_name.get(name), running_by_name.get(name)) {
            (Some(accepted_table), Some(running_table)) if accepted_table != running_table => {
                differences.push(format!("{name} (differs)"));
            }
            (Some(_), None) => differences.push(format!("{name} (accepted file only)")),
            (None, Some(_)) => differences.push(format!("{name} (running only)")),
            _ => {}
        }
    }
    if differences.is_empty() {
        return None;
    }
    let details = differences.join(", ");
    Some(format!(
        "the accepted config file's [[fib_tables]] differ from the running FIB reconciler: \
         {details}; nothing was changed. Retry SIGHUP to apply the accepted [[fib_tables]] \
         edit, or restart rustbgpd if the reload cannot apply it."
    ))
}

fn apply_mutation(
    mut current: Vec<FibTableConfig>,
    mutation: Mutation,
) -> Result<Vec<FibTableConfig>, FibTableControlError> {
    match mutation {
        Mutation::Upsert(table) => {
            if let Some(existing) = current.iter_mut().find(|t| t.name == table.name) {
                *existing = table;
            } else {
                current.push(table);
            }
            Ok(current)
        }
        Mutation::Delete(name) => {
            let before = current.len();
            current.retain(|t| t.name != name);
            if current.len() == before {
                return Err(FibTableControlError::NotFound(format!(
                    "no FIB table named '{name}'"
                )));
            }
            Ok(current)
        }
    }
}

async fn reserve_persist_permit(
    config_tx: &mpsc::Sender<ConfigEvent>,
) -> Result<mpsc::OwnedPermit<ConfigEvent>, FibTableControlError> {
    tokio::time::timeout(
        CONFIG_PERSIST_RESERVE_TIMEOUT,
        config_tx.clone().reserve_owned(),
    )
    .await
    .map_err(|_| {
        FibTableControlError::Unavailable(
            "config persistence queue busy — refusing mutation to avoid drift".to_string(),
        )
    })?
    .map_err(|_| FibTableControlError::Unavailable("config persistence unavailable".to_string()))
}

pub(crate) fn runtime_unavailable_error(startup_had_tables: bool) -> FibTableControlError {
    if startup_had_tables {
        FibTableControlError::FailedPrecondition(
            "the FIB reconciler is unavailable (it did not spawn at startup — non-Linux platform \
             or netlink setup failure); restart rustbgpd to apply [[fib_tables]] edits"
                .to_string(),
        )
    } else {
        FibTableControlError::FailedPrecondition(
            "no [[fib_tables]] were present at startup, so the FIB reconciler is not running; add \
             a table to the config and restart rustbgpd to start it"
                .to_string(),
        )
    }
}

fn proto_to_config(table: proto::FibTableConfig) -> Result<FibTableConfig, FibTableControlError> {
    // An empty `families` repeated field is indistinguishable from "omitted"
    // (proto3 has no presence on repeated), so mirror the TOML default of both
    // unicast families rather than letting validation reject an empty set.
    let families = if table.families.is_empty() {
        crate::config::default_fib_families()
    } else {
        table.families
    };
    let protocol = table
        .protocol
        .map(|value| crate::config::fib_protocol(value, &table.name))
        .transpose()
        .map_err(FibTableControlError::InvalidArgument)?
        .unwrap_or(crate::config::DEFAULT_FIB_PROTOCOL);
    let resolve_via_table = table
        .resolve_via_table
        .map(|value| crate::config::fib_resolve_via_table(value, &table.name))
        .transpose()
        .map_err(FibTableControlError::InvalidArgument)?;
    let preferred_sources = (table.preferred_sources.iter())
        .map(|addr| {
            addr.parse().map_err(|_| {
                FibTableControlError::InvalidArgument(format!(
                    "preferred_sources: {addr:?} is not an IP address"
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(FibTableConfig {
        name: table.name,
        table_id: table.table_id,
        vrf: None,
        metric: table.metric,
        families,
        protocol,
        resolve_via_table,
        allowed_peer_groups: table.allowed_peer_groups,
        allowed_neighbors: table.allowed_neighbors,
        max_routes: table.max_routes,
        maximum_paths: table.maximum_paths,
        maximum_paths_ebgp: table.maximum_paths_ebgp,
        maximum_paths_ibgp: table.maximum_paths_ibgp,
        policy: table.policy,
        allow_default_route: table.allow_default_route,
        preferred_sources,
    })
}

fn config_to_proto(table: &FibTableConfig) -> proto::FibTableConfig {
    proto::FibTableConfig {
        name: table.name.clone(),
        table_id: table.table_id,
        metric: table.metric,
        protocol: Some(u32::from(table.protocol)),
        resolve_via_table: table.resolve_via_table,
        families: table.families.clone(),
        allowed_peer_groups: table.allowed_peer_groups.clone(),
        allowed_neighbors: table.allowed_neighbors.clone(),
        max_routes: table.max_routes,
        maximum_paths: table.maximum_paths,
        maximum_paths_ebgp: table.maximum_paths_ebgp,
        maximum_paths_ibgp: table.maximum_paths_ibgp,
        policy: table.policy.clone(),
        allow_default_route: table.allow_default_route,
        preferred_sources: table
            .preferred_sources
            .iter()
            .map(ToString::to_string)
            .collect(),
    }
}

fn config_to_snapshot(table: &FibTableConfig) -> FibTableSnapshot {
    FibTableSnapshot {
        name: table.name.clone(),
        table_id: table.table_id,
        metric: table.metric,
        protocol: table.protocol,
        resolve_via_table: table.resolve_via_table,
        families: table.families.clone(),
        allowed_peer_groups: table.allowed_peer_groups.clone(),
        allowed_neighbors: table.allowed_neighbors.clone(),
        max_routes: table.max_routes,
        maximum_paths: table.maximum_paths,
        maximum_paths_ebgp: table.maximum_paths_ebgp,
        maximum_paths_ibgp: table.maximum_paths_ibgp,
        policy: table.policy.clone(),
        allow_default_route: table.allow_default_route,
        preferred_sources: table.preferred_sources.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_api::authz::AuthTier;
    use rustbgpd_api::peer_types::{ConfigPersistAck, PeerManagerCommand};
    use rustbgpd_api::proto::rib_service_server::RibService as _;
    use rustbgpd_api::rib_service::RibService;
    use tokio::sync::Mutex;
    use tonic::{Code, Request, Status};

    use crate::config::{AcceptedConfigSnapshot, Config};
    use crate::test_support::basic_fib_table as table;

    #[derive(Clone, Copy)]
    enum ReadFailure {
        SendClosed,
        ReplyDropped,
    }

    #[derive(Clone, Copy)]
    enum MutationRpc {
        Set,
        Delete,
    }

    impl MutationRpc {
        async fn call(self, service: &RibService) -> Result<(), Status> {
            match self {
                Self::Set => service
                    .set_fib_table(Request::new(proto::SetFibTableRequest {
                        table: Some(config_to_proto(&table("core", 1001))),
                    }))
                    .await
                    .map(|_| ()),
                Self::Delete => service
                    .delete_fib_table(Request::new(proto::DeleteFibTableRequest {
                        name: "edge".to_string(),
                    }))
                    .await
                    .map(|_| ()),
            }
        }
    }

    fn failing_fib_actor(
        first_reply: Option<Vec<FibTableConfig>>,
        failure: ReadFailure,
    ) -> mpsc::Sender<FibRuntimeCommand> {
        let (tx, mut rx) = mpsc::channel(2);
        if first_reply.is_none() && matches!(failure, ReadFailure::SendClosed) {
            drop(rx);
            return tx;
        }
        tokio::spawn(async move {
            if let Some(tables) = first_reply {
                let Some(FibRuntimeCommand::GetTables { reply }) = rx.recv().await else {
                    panic!("expected initial GetTables")
                };
                reply.send(tables).expect("caller awaits initial roster");
            }
            match failure {
                ReadFailure::SendClosed => drop(rx),
                ReadFailure::ReplyDropped => {
                    let Some(FibRuntimeCommand::GetTables { reply }) = rx.recv().await else {
                        panic!("expected failing GetTables")
                    };
                    drop(reply);
                }
            }
        });
        tx
    }

    fn rpc_service(
        fib_cmd_tx: Option<mpsc::Sender<FibRuntimeCommand>>,
        startup_tables: Vec<FibTableConfig>,
    ) -> RibService {
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(1);
        tokio::spawn(async move {
            if let Some(command) = peer_mgr_rx.recv().await {
                let PeerManagerCommand::StageFibTables { reply, .. } = command else {
                    panic!("actor-read test reached an unexpected peer-manager command")
                };
                let _ = reply.send(Err(
                    "unexpected peer-manager staging in FIB actor-read test".to_string(),
                ));
            }
        });
        let (config_tx, mut config_rx) = mpsc::channel(1);
        tokio::spawn(async move {
            assert!(
                config_rx.recv().await.is_none(),
                "actor-read test unexpectedly reached persistence"
            );
        });
        rpc_service_with_channels(fib_cmd_tx, startup_tables, peer_mgr_tx, config_tx)
    }

    fn rpc_service_with_channels(
        fib_cmd_tx: Option<mpsc::Sender<FibRuntimeCommand>>,
        startup_tables: Vec<FibTableConfig>,
        peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
        config_tx: mpsc::Sender<ConfigEvent>,
    ) -> RibService {
        let control = make_owned_fib_table_control_fn(
            FibTableControlDeps {
                local_forwarding_state: None,
                fib_cmd_tx,
                peer_mgr_tx,
                rib_tx: None,
                config_tx: Some(config_tx),
                lock: RuntimeConfigCoordinator::new(),
                config_mutation_gate: None,
                startup_tables,
                confirm_journal_path: None,
                config_history_dir: None,
                accepted_rx: None,
            },
            RuntimeConfigSettlementWatchdog::new(),
            DaemonGate::new(),
        );
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        RibService::with_status_snapshots(
            rib_tx,
            Arc::new(Vec::new),
            rustbgpd_api::rib_service::FibRouteSnapshotReader::default(),
        )
        .with_fib_table_control(AuthTier::OperatorOnly, Some(control))
    }

    #[tokio::test]
    async fn set_fib_table_rejects_zero_metric_before_persistence_or_runtime_change() {
        let mut config = Config::load_toml_with_diagnostics(
            "[global]\nasn = 65001\nrouter_id = '10.0.0.1'\nlisten_port = 179\n\
             [global.telemetry]\nprometheus_addr = '127.0.0.1:9179'\nlog_format = 'json'\n",
            "initial",
        )
        .unwrap();
        let original = table("edge", 1000);
        config.fib_tables.push(original.clone());
        let (config_tx, config_rx) = mpsc::channel(1);
        let (_replace_tx, replace_rx) = mpsc::unbounded_channel();
        let (mutation_tx, mut mutation_rx) = mpsc::channel(1);
        let bridge = crate::reload::run_config_bridge(config_rx, replace_rx, mutation_tx, config);
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (fib_tx, mut fib_rx) = mpsc::channel(1);
        let service =
            rpc_service_with_channels(Some(fib_tx), vec![original.clone()], peer_tx, config_tx);
        let mut candidate = config_to_proto(&original);
        candidate.metric = 0;
        let request = service.set_fib_table(Request::new(proto::SetFibTableRequest {
            table: Some(candidate),
        }));
        let fib = async {
            let Some(FibRuntimeCommand::GetTables { reply }) = fib_rx.recv().await else {
                panic!("expected initial GetTables")
            };
            reply.send(vec![original]).unwrap();
            fib_rx.recv().await
        };
        let error = tokio::select! {
            result = request => result.unwrap_err(),
            () = bridge => panic!("config bridge exited"),
            _ = fib => panic!("invalid metric reached FIB replacement"),
            _ = mutation_rx.recv() => panic!("invalid metric reached the persister"),
            _ = peer_rx.recv() => panic!("invalid metric reached the peer manager"),
        };
        assert_eq!(error.code(), Code::InvalidArgument);
        assert!(
            error.message().contains("metric 0") && error.message().contains("unset"),
            "{error}"
        );
        assert!(mutation_rx.try_recv().is_err());
        assert!(peer_rx.try_recv().is_err());
        assert!(fib_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn closed_coordinator_rejects_fib_before_actor_or_persistence() {
        let (fib_tx, mut fib_rx) = mpsc::channel(1);
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let coordinator = RuntimeConfigCoordinator::new();
        coordinator.close();
        let deps = Arc::new(FibTableControlDeps {
            local_forwarding_state: None,
            fib_cmd_tx: Some(fib_tx),
            peer_mgr_tx: peer_tx,
            rib_tx: None,
            config_tx: Some(config_tx),
            lock: coordinator,
            config_mutation_gate: None,
            startup_tables: vec![table("edge", 1000)],
            confirm_journal_path: None,
            config_history_dir: None,
            accepted_rx: None,
        });

        let settlement = || (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new());
        let list_error = handle(deps.clone(), settlement(), FibTableControlRequest::List)
            .await
            .unwrap_err();
        assert!(matches!(list_error, FibTableControlError::Unavailable(_)));
        let set_error = mutate(
            deps.clone(),
            settlement(),
            Mutation::Upsert(table("core", 1001)),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(set_error, FibTableControlError::Unavailable(_)));
        assert!(matches!(
            fib_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            peer_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            config_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    /// The gate's refusal keeps its class: a pending transaction is a state to
    /// clear, a daemon that is stopping is a retry.
    #[tokio::test]
    async fn mutation_gate_refusals_keep_their_class() {
        for stopping in [false, true] {
            let (fib_tx, mut fib_rx) = mpsc::channel(1);
            let (peer_tx, mut peer_rx) = mpsc::channel(1);
            let (config_tx, _config_rx) = mpsc::channel(1);
            let deps = Arc::new(FibTableControlDeps {
                local_forwarding_state: None,
                fib_cmd_tx: Some(fib_tx),
                peer_mgr_tx: peer_tx,
                rib_tx: None,
                config_tx: Some(config_tx),
                lock: RuntimeConfigCoordinator::new(),
                config_mutation_gate: Some(Arc::new(move |_| {
                    let refusal = if stopping {
                        ConfigTransactionApplyError::Unavailable("refused".into())
                    } else {
                        ConfigTransactionApplyError::FailedPrecondition("refused".into())
                    };
                    Box::pin(async { Err(refusal) })
                })),
                startup_tables: vec![table("edge", 1000)],
                confirm_journal_path: None,
                config_history_dir: None,
                accepted_rx: None,
            });
            let error = mutate(
                deps,
                (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new()),
                Mutation::Upsert(table("core", 1001)),
                None,
            )
            .await
            .unwrap_err();
            let expected = if stopping {
                FibTableControlError::Unavailable("refused".into())
            } else {
                FibTableControlError::FailedPrecondition("refused".into())
            };
            assert_eq!(error, expected);
            assert!(fib_rx.try_recv().is_err());
            assert!(peer_rx.try_recv().is_err());
        }
    }

    fn assert_actor_read_error(status: &Status, code: Code, failure: ReadFailure) {
        let expected = match failure {
            ReadFailure::SendClosed => "FIB reconciler command channel closed",
            ReadFailure::ReplyDropped => "FIB reconciler dropped the GetTables reply",
        };
        assert_eq!(status.message(), expected);
        assert_eq!(status.code(), code);
    }

    #[tokio::test]
    async fn list_fib_tables_closed_actor_channel_is_unavailable() {
        let status = rpc_service(
            Some(failing_fib_actor(None, ReadFailure::SendClosed)),
            vec![table("edge", 1000)],
        )
        .list_fib_tables(Request::new(proto::ListFibTablesRequest {}))
        .await
        .unwrap_err();
        assert_actor_read_error(&status, Code::Unavailable, ReadFailure::SendClosed);
    }

    /// `List` must not use the reconciler's command queue it shares with
    /// mutations: reads beyond the queue depth, against an actor that never
    /// drains it, must enqueue nothing and leave room for a mutation.
    #[tokio::test(start_paused = true)]
    async fn list_does_not_occupy_the_fib_command_queue() {
        const QUEUE_DEPTH: usize = 8; // the reconciler's production depth
        let (fib_tx, mut fib_rx) = mpsc::channel(QUEUE_DEPTH);
        let (peer_mgr_tx, _peer_mgr_rx) = mpsc::channel(1);
        let deps = Arc::new(FibTableControlDeps {
            local_forwarding_state: None,
            fib_cmd_tx: Some(fib_tx.clone()),
            peer_mgr_tx,
            rib_tx: None,
            config_tx: None,
            lock: RuntimeConfigCoordinator::new(),
            config_mutation_gate: None,
            startup_tables: vec![table("edge", 1000)],
            confirm_journal_path: None,
            config_history_dir: None,
            accepted_rx: None,
        });
        let list = || {
            handle(
                deps.clone(),
                (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new()),
                FibTableControlRequest::List,
            )
        };
        let started = tokio::time::Instant::now();
        let mut reads = tokio::task::JoinSet::new();
        for _ in 0..=QUEUE_DEPTH {
            reads.spawn(list());
        }
        let responses = tokio::time::timeout(Duration::from_secs(1), reads.join_all())
            .await
            .expect("List must not wait on the FIB command queue");
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(responses.len(), QUEUE_DEPTH + 1);
        for response in responses {
            let response = response.expect("an open actor channel serves List");
            assert!(response.runtime_available);
            assert_eq!(response.tables, [config_to_proto(&table("edge", 1000))]);
        }
        assert_eq!(fib_tx.capacity(), QUEUE_DEPTH, "List enqueued a command");

        // A mutation command can still be enqueued behind those reads.
        let (reply, _reply_rx) = oneshot::channel();
        fib_tx
            .try_send(FibRuntimeCommand::OwnedReplaceTables {
                tables: Vec::new(),
                reply,
            })
            .expect("reads must leave the queue free for a mutation");

        // Even with the queue full, List still answers from the snapshot.
        while fib_tx.capacity() > 0 {
            let (reply, _) = oneshot::channel();
            fib_tx
                .try_send(FibRuntimeCommand::GetTables { reply })
                .unwrap();
        }
        let response = tokio::time::timeout(Duration::from_secs(1), list())
            .await
            .expect("a full FIB command queue must not delay List")
            .unwrap();
        assert!(response.runtime_available);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(matches!(
            fib_rx.recv().await,
            Some(FibRuntimeCommand::OwnedReplaceTables { .. })
        ));
    }

    #[tokio::test]
    async fn list_returns_committed_tables_not_in_flight_mutation_candidate() {
        let original = table("edge", 1000);
        let candidate = table("core", 1001);

        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast"]
"#;
        let initial_config = Config::load_toml_with_diagnostics(initial_toml, "initial").unwrap();
        let initial_snapshot = AcceptedConfigSnapshot::from_config_for_test(initial_config);
        let (accepted_tx, accepted_rx) = watch::channel(initial_snapshot);

        let (fib_tx, mut fib_rx) = mpsc::channel(8);
        let in_flight = candidate.clone();
        tokio::spawn(async move {
            while let Some(cmd) = fib_rx.recv().await {
                match cmd {
                    FibRuntimeCommand::GetTables { reply } => {
                        // Actor has the in-flight candidate in its local state
                        let _ = reply.send(vec![in_flight.clone()]);
                    }
                    FibRuntimeCommand::OwnedReplaceTables { reply, .. } => {
                        let _ = reply.send(OwnedFibReplaceOutcome::Applied);
                    }
                }
            }
        });

        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let deps = Arc::new(FibTableControlDeps {
            local_forwarding_state: None,
            fib_cmd_tx: Some(fib_tx),
            peer_mgr_tx: peer_tx,
            rib_tx: None,
            config_tx: None,
            lock: RuntimeConfigCoordinator::new(),
            config_mutation_gate: None,
            startup_tables: vec![original.clone()],
            confirm_journal_path: None,
            config_history_dir: None,
            accepted_rx: Some(accepted_rx),
        });

        // Even though the actor would report `candidate` (simulating an in-flight
        // uncommitted mutation before persistence settles), ListFibTables must expose
        // only the committed configuration (`original`).
        let resp = handle(
            deps.clone(),
            (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new()),
            FibTableControlRequest::List,
        )
        .await
        .expect("List should succeed");

        assert!(resp.runtime_available);
        assert_eq!(resp.tables, vec![config_to_proto(&original)]);

        // Now simulate a successful commit: the accepted watch advances to the new snapshot.
        let committed_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast"]

[[fib_tables]]
name = "core"
table_id = 1001
metric = 200
families = ["ipv4_unicast"]
"#;
        let committed_config =
            Config::load_toml_with_diagnostics(committed_toml, "committed").unwrap();
        let committed_snapshot = AcceptedConfigSnapshot::from_config_for_test(committed_config);
        accepted_tx.send_replace(committed_snapshot);

        // Subsequent List call now sees the newly committed table set.
        let resp2 = handle(
            deps,
            (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new()),
            FibTableControlRequest::List,
        )
        .await
        .expect("List should succeed");

        assert!(resp2.runtime_available);
        assert_eq!(
            resp2.tables,
            vec![config_to_proto(&original), config_to_proto(&candidate)]
        );
    }

    #[tokio::test]
    async fn fib_table_mutation_initial_reads_remain_internal() {
        for rpc in [MutationRpc::Set, MutationRpc::Delete] {
            for failure in [ReadFailure::SendClosed, ReadFailure::ReplyDropped] {
                let status = rpc
                    .call(&rpc_service(Some(failing_fib_actor(None, failure)), vec![]))
                    .await
                    .unwrap_err();
                assert_actor_read_error(&status, Code::Internal, failure);
            }
        }
    }

    #[tokio::test]
    async fn list_fib_tables_preserves_hook_internal_error() {
        let control: FibTableControlFn = Arc::new(|_| {
            Box::pin(async {
                Err(FibTableControlError::Internal(
                    "sentinel hook failure".to_string(),
                ))
            })
        });
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let status = RibService::with_status_snapshots(
            rib_tx,
            Arc::new(Vec::new),
            rustbgpd_api::rib_service::FibRouteSnapshotReader::default(),
        )
        .with_fib_table_control(AuthTier::OperatorOnly, Some(control))
        .list_fib_tables(Request::new(proto::ListFibTablesRequest {}))
        .await
        .unwrap_err();
        assert_eq!(status.code(), Code::Internal);
        assert_eq!(status.message(), "sentinel hook failure");
    }

    #[tokio::test]
    async fn list_fib_tables_without_actor_returns_startup_snapshot() {
        let response = rpc_service(None, vec![table("edge", 1000)])
            .list_fib_tables(Request::new(proto::ListFibTablesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(!response.runtime_available);
        assert_eq!(response.tables, [config_to_proto(&table("edge", 1000))]);
    }

    #[tokio::test]
    async fn persistence_stage_write_failure_precedes_runtime_and_snapshot() {
        let original = table("edge", 1000);
        let original_snapshot = config_to_snapshot(&original);

        let fib_state = Arc::new(Mutex::new(vec![original.clone()]));
        let fib_state_for_task = fib_state.clone();
        let (fib_tx, mut fib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(cmd) = fib_rx.recv().await {
                match cmd {
                    FibRuntimeCommand::GetTables { reply } => {
                        let _ = reply.send(fib_state_for_task.lock().await.clone());
                    }
                    FibRuntimeCommand::OwnedReplaceTables { tables, reply } => {
                        *fib_state_for_task.lock().await = tables;
                        let _ = reply.send(OwnedFibReplaceOutcome::Applied);
                    }
                }
            }
        });

        let peer_snapshot = Arc::new(Mutex::new(vec![original_snapshot.clone()]));
        let peer_snapshot_for_task = peer_snapshot.clone();
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(cmd) = peer_rx.recv().await {
                match cmd {
                    PeerManagerCommand::StageFibTables { tables, reply } => {
                        *peer_snapshot_for_task.lock().await = tables;
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::SetFibTablesSnapshot { tables, reply } => {
                        *peer_snapshot_for_task.lock().await = tables;
                        let _ = reply.send(());
                    }
                    _ => panic!("unexpected peer-manager command in FIB control test"),
                }
            }
        });

        let (config_tx, mut config_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            if let Some(ConfigEvent::FibTablesReplaced { ack: Some(ack), .. }) =
                config_rx.recv().await
            {
                let ConfigPersistAck::Staged { principal, .. } = &ack else {
                    panic!("expected staged FIB persistence")
                };
                assert_eq!(principal.as_deref(), Some("ops"));
                ack.fail_write("desired config validation failed");
            }
        });

        let deps = Arc::new(FibTableControlDeps {
            local_forwarding_state: None,
            fib_cmd_tx: Some(fib_tx),
            peer_mgr_tx: peer_tx,
            rib_tx: None,
            config_tx: Some(config_tx),
            lock: RuntimeConfigCoordinator::new(),
            config_mutation_gate: None,
            startup_tables: vec![original.clone()],
            confirm_journal_path: None,
            config_history_dir: None,
            accepted_rx: None,
        });
        let err = mutate(
            deps,
            (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new()),
            Mutation::Upsert(table("core", 1001)),
            Some(Arc::from("ops")),
        )
        .await
        .expect_err("persistence rejection must fail the mutation");
        assert!(
            matches!(err, FibTableControlError::FailedPrecondition(ref message) if message == "desired config validation failed"),
            "{err:?}"
        );
        assert_eq!(*fib_state.lock().await, vec![original]);
        assert_eq!(*peer_snapshot.lock().await, vec![original_snapshot]);
    }

    #[tokio::test(start_paused = true)]
    async fn persistence_reserve_closed_and_timeout_are_clean_preownership_failures() {
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        assert!(matches!(
            reserve_persist_permit(&closed_tx).await,
            Err(FibTableControlError::Unavailable(ref message))
                if message == "config persistence unavailable"
        ));

        let (busy_tx, _busy_rx) = mpsc::channel(1);
        let _held = busy_tx.clone().reserve_owned().await.unwrap();
        let waiter = tokio::spawn(async move { reserve_persist_permit(&busy_tx).await });
        tokio::time::advance(CONFIG_PERSIST_RESERVE_TIMEOUT).await;
        assert!(matches!(
            waiter.await.unwrap(),
            Err(FibTableControlError::Unavailable(ref message)) if message.contains("queue busy")
        ));
    }

    #[tokio::test]
    async fn persistence_stage_rejection_and_ack_loss_are_typed_clean_failures() {
        assert!(matches!(
            config_persist_error(ConfigPersistError::Rejected(
                CatalogMutationError::failed_precondition("runtime state blocks persistence")
            )),
            FibTableControlError::FailedPrecondition(_)
        ));
        for drop_ack in [false, true] {
            let (tx, mut rx) = mpsc::channel(1);
            let permit = tx.clone().reserve_owned().await.unwrap();
            let permit = ConfigEventPermit::new(permit, None);
            tokio::spawn(async move {
                let ConfigEvent::FibTablesReplaced { ack: Some(ack), .. } =
                    rx.recv().await.unwrap()
                else {
                    panic!("expected staged FIB event")
                };
                if drop_ack {
                    drop(ack);
                } else {
                    let ConfigPersistAck::Staged { staged, .. } = ack else {
                        panic!("expected staged FIB acknowledgement")
                    };
                    let _ = staged.send(Err(ConfigPersistError::Rejected(
                        CatalogMutationError::invalid("invalid staged FIB candidate"),
                    )));
                }
            });
            let Err(error) = stage_fib_persistence(permit, Vec::new(), None).await else {
                panic!("stage failure must not return a commit handle");
            };
            assert!(matches!(error, FibTableControlError::InvalidArgument(_)) || drop_ack);
            if drop_ack {
                assert!(matches!(error, FibTableControlError::Internal(_)));
            }
        }
    }

    #[tokio::test]
    async fn peer_manager_stage_distinguishes_send_nack_and_accepted_reply_loss() {
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        assert!(matches!(
            stage_pm_candidate(&closed_tx, Vec::new(), None).await,
            AcceptedDispatch::NotAccepted(_)
        ));

        for drop_reply in [false, true] {
            let (tx, mut rx) = mpsc::channel(1);
            tokio::spawn(async move {
                let PeerManagerCommand::StageFibTables { reply, .. } = rx.recv().await.unwrap()
                else {
                    panic!("expected StageFibTables")
                };
                if drop_reply {
                    drop(reply);
                } else {
                    let _ = reply.send(Err("candidate rejected".to_string()));
                }
            });
            let outcome = stage_pm_candidate(&tx, Vec::new(), None).await;
            if drop_reply {
                assert!(matches!(outcome, AcceptedDispatch::AcceptedReplyLost(_)));
            } else {
                assert!(matches!(outcome, AcceptedDispatch::Replied(Err(_))));
            }
        }
    }

    #[derive(Clone, Copy)]
    enum CommitBehavior {
        Applied,
        Rejected,
        PublicationAmbiguous,
        AckLost,
        HandoffLost,
    }

    #[derive(Clone)]
    enum FibBehavior {
        Reply(OwnedFibReplaceOutcome),
        ReplyLost,
    }

    type PersistOutcome = ConfigPersistCommitOutcome;

    #[expect(
        clippy::too_many_lines,
        reason = "one owned mutation fixture coordinates FIB, peer-manager, persistence, and role publication assertions"
    )]
    async fn run_owned_body(
        fib_behavior: FibBehavior,
        commit_behavior: CommitBehavior,
        rollback_ack: bool,
    ) -> (
        OwnedRuntimeConfigOutcome<proto::ListFibTablesResponse, OwnedFibControlError>,
        usize,
    ) {
        use rustbgpd_transport::LocalForwardingState;
        use rustbgpd_wire::{Afi, Safi};
        let mut original = table("edge", 1000);
        original.families = vec!["ipv4_unicast".into()];
        let mut candidate = table("core", 1001);
        candidate.families = vec!["ipv6_unicast".into()];
        let mut config: Config = toml::from_str(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"",
        ).unwrap();
        config.fib_tables = vec![original.clone()];
        let forwarding = Arc::new(crate::forwarding_state::ForwardingState::new(&config));
        let before_commit = forwarding.clone();
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let permit = ConfigEventPermit::new(permit, None);
        tokio::spawn(async move {
            let ConfigEvent::FibTablesReplaced { ack: Some(ack), .. } =
                config_rx.recv().await.unwrap()
            else {
                panic!("expected staged FIB event")
            };
            let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
                panic!("expected staged FIB persistence")
            };
            staged.send(Ok(())).unwrap();
            if matches!(commit_behavior, CommitBehavior::HandoffLost) {
                drop(commit);
                return;
            }
            let Ok(reply) = commit.await else { return };
            assert_eq!(
                before_commit.kernel_families(),
                vec![(Afi::Ipv4, Safi::Unicast)],
                "runtime and peer staging cannot publish candidate role before persistence"
            );
            match commit_behavior {
                CommitBehavior::Applied => reply.send(PersistOutcome::PublishedDurable).unwrap(),
                CommitBehavior::Rejected => reply
                    .send(PersistOutcome::NotPublished("commit rejected".to_string()))
                    .unwrap(),
                CommitBehavior::PublicationAmbiguous => reply
                    .send(PersistOutcome::PublicationAmbiguous(
                        "directory sync failed".to_string(),
                    ))
                    .unwrap(),
                CommitBehavior::AckLost => drop(reply),
                CommitBehavior::HandoffLost => unreachable!(),
            }
        });
        let rollback_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rollback_count_actor = rollback_count.clone();
        let (peer_tx, mut peer_rx) = mpsc::channel(2);
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::StageFibTables { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::SetFibTablesSnapshot { reply, .. } => {
                        rollback_count_actor.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if rollback_ack {
                            let _ = reply.send(());
                        }
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });
        let (fib_tx, mut fib_rx) = mpsc::channel(2);
        let expect_runtime_rollback = matches!(
            (&fib_behavior, commit_behavior),
            (
                FibBehavior::Reply(OwnedFibReplaceOutcome::Applied),
                CommitBehavior::Rejected | CommitBehavior::HandoffLost
            )
        );
        tokio::spawn(async move {
            let FibRuntimeCommand::GetTables { reply } = fib_rx.recv().await.unwrap() else {
                panic!("expected GetTables")
            };
            reply.send(vec![original]).unwrap();
            let FibRuntimeCommand::OwnedReplaceTables { reply, .. } = fib_rx.recv().await.unwrap()
            else {
                panic!("expected OwnedReplaceTables")
            };
            match fib_behavior {
                FibBehavior::Reply(outcome) => {
                    let _ = reply.send(outcome);
                }
                FibBehavior::ReplyLost => drop(reply),
            }
            if expect_runtime_rollback {
                let FibRuntimeCommand::OwnedReplaceTables { reply, .. } =
                    fib_rx.recv().await.unwrap()
                else {
                    panic!("expected owned FIB rollback")
                };
                let _ = reply.send(OwnedFibReplaceOutcome::Applied);
            }
        });

        let outcome = owned_fib_mutation_body(
            None,
            None,
            "test FIB Set",
            fib_tx,
            peer_tx,
            Mutation::Upsert(candidate),
            None,
            permit,
            Some(forwarding.clone()),
        )
        .await;
        let expected = if matches!(outcome, OwnedRuntimeConfigOutcome::PublishedDurable(_)) {
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
        } else {
            vec![(Afi::Ipv4, Safi::Unicast)]
        };
        assert_eq!(
            forwarding.kernel_families(),
            expected,
            "only acknowledged durable commit publishes the new role"
        );
        let count = rollback_count.load(std::sync::atomic::Ordering::SeqCst);
        (outcome, count)
    }

    #[tokio::test]
    async fn owned_fib_commit_success_is_clean_and_all_uncertainty_is_ambiguous() {
        let (outcome, rollback) = run_owned_body(
            FibBehavior::Reply(OwnedFibReplaceOutcome::Applied),
            CommitBehavior::Applied,
            true,
        )
        .await;
        assert!(matches!(
            outcome,
            OwnedRuntimeConfigOutcome::PublishedDurable(_)
        ));
        assert_eq!(rollback, 0);

        for behavior in [CommitBehavior::Rejected, CommitBehavior::HandoffLost] {
            let (outcome, rollback) = run_owned_body(
                FibBehavior::Reply(OwnedFibReplaceOutcome::Applied),
                behavior,
                true,
            )
            .await;
            assert!(matches!(
                outcome,
                OwnedRuntimeConfigOutcome::CleanNoEffect(Err(OwnedFibControlError(
                    FibTableControlError::FullyCompensated(_)
                )))
            ));
            assert_eq!(rollback, 1);
        }

        let (ack_lost, rollback) = run_owned_body(
            FibBehavior::Reply(OwnedFibReplaceOutcome::Applied),
            CommitBehavior::AckLost,
            true,
        )
        .await;
        assert!(matches!(
            ack_lost,
            OwnedRuntimeConfigOutcome::Fenced {
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                ..
            }
        ));
        assert_eq!(rollback, 0);

        let (publication_ambiguous, rollback) = run_owned_body(
            FibBehavior::Reply(OwnedFibReplaceOutcome::Applied),
            CommitBehavior::PublicationAmbiguous,
            true,
        )
        .await;
        assert!(matches!(
            publication_ambiguous,
            OwnedRuntimeConfigOutcome::Fenced {
                reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                ..
            }
        ));
        assert_eq!(rollback, 0);
    }

    #[tokio::test]
    async fn typed_fib_outcomes_control_compensation_without_string_parsing() {
        let (clean, rollback) = run_owned_body(
            FibBehavior::Reply(OwnedFibReplaceOutcome::RejectedNoEffect(
                "rejected".to_string(),
            )),
            CommitBehavior::Applied,
            true,
        )
        .await;
        assert!(matches!(
            clean,
            OwnedRuntimeConfigOutcome::CleanNoEffect(Err(OwnedFibControlError(
                FibTableControlError::FailedPrecondition(_)
            )))
        ));
        assert_eq!(rollback, 1);

        for behavior in [
            FibBehavior::Reply(OwnedFibReplaceOutcome::CompensationAmbiguous(
                "self-revert uncertain".to_string(),
            )),
            FibBehavior::ReplyLost,
        ] {
            let (ambiguous, rollback) =
                run_owned_body(behavior, CommitBehavior::Applied, true).await;
            assert!(matches!(
                ambiguous,
                OwnedRuntimeConfigOutcome::Fenced { .. }
            ));
            assert_eq!(rollback, 0, "accepted ambiguity must never compensate");
        }

        let (rollback_lost, rollback) = run_owned_body(
            FibBehavior::Reply(OwnedFibReplaceOutcome::RejectedNoEffect(
                "rejected".to_string(),
            )),
            CommitBehavior::Applied,
            false,
        )
        .await;
        assert!(matches!(
            rollback_lost,
            OwnedRuntimeConfigOutcome::Fenced {
                reason: RuntimeConfigFenceReason::AcknowledgementLost,
                ..
            }
        ));
        assert_eq!(rollback, 1);
    }

    type OwnedFibResult = Result<proto::ListFibTablesResponse, OwnedFibControlError>;

    /// Run a FIB Set through the shared executor under a real settlement
    /// owner, and hand that owner back so a test can read its deadline.
    async fn spawn_owned_fib_set(
        fib_tx: mpsc::Sender<FibRuntimeCommand>,
        peer_tx: mpsc::Sender<PeerManagerCommand>,
        permit: ConfigEventPermit,
    ) -> (
        tokio::task::JoinHandle<OwnedFibResult>,
        OwnedRuntimeConfigOperation,
    ) {
        let watchdog = RuntimeConfigSettlementWatchdog::new();
        let (operation_tx, operation_rx) = oneshot::channel();
        let (context, attachment) = OwnedRuntimeConfigRequestContext::unary();
        let join = tokio::spawn(async move {
            let _attachment = attachment;
            watchdog
                .execute_owned(
                    RuntimeConfigOperationKind::FibSet,
                    RuntimeConfigCoordinator::new(),
                    DaemonGate::new(),
                    context.response_attached(),
                    move |operation| {
                        let _ = operation_tx.send(operation.clone());
                        owned_fib_mutation_body(
                            Some(operation),
                            None,
                            "test FIB Set",
                            fib_tx,
                            peer_tx,
                            Mutation::Upsert(table("core", 1001)),
                            None,
                            permit,
                            None,
                        )
                    },
                )
                .await
        });
        (join, operation_rx.await.expect("owner registered"))
    }

    /// Await the owner at exactly `deadline`: unfinished 1 ms earlier, and
    /// finished at `deadline` without any further time passing.
    async fn settle_exactly_at(
        join: tokio::task::JoinHandle<OwnedFibResult>,
        deadline: tokio::time::Instant,
    ) -> OwnedFibResult {
        tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
        assert!(!join.is_finished(), "owner ended before its deadline");
        tokio::time::sleep_until(deadline).await;
        let at_deadline = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(1), join)
            .await
            .expect("a stalled pre-effect wait must end at the pre-effect deadline")
            .expect("owner task completes");
        assert_eq!(tokio::time::Instant::now(), at_deadline);
        result
    }

    fn assert_clean_unavailable(result: OwnedFibResult, expected: &str) {
        match result {
            Err(OwnedFibControlError(FibTableControlError::Unavailable(message))) => {
                assert_eq!(message, expected);
            }
            Err(OwnedFibControlError(other)) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("a stalled pre-effect wait must not succeed"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_fib_stage_acknowledgement_ends_clean_at_the_pre_effect_deadline() {
        let (fib_tx, mut fib_rx) = mpsc::channel(2);
        let (peer_tx, mut peer_rx) = mpsc::channel(2);
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let permit = ConfigEventPermit::new(permit, None);
        let (join, operation) = spawn_owned_fib_set(fib_tx, peer_tx, permit).await;
        let Some(FibRuntimeCommand::GetTables { reply }) = fib_rx.recv().await else {
            panic!("expected GetTables")
        };
        reply.send(vec![table("edge", 1000)]).unwrap();
        // Handshake: the persister received the stage and never answers it.
        let Some(ConfigEvent::FibTablesReplaced {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("expected staged FIB event")
        };

        let result = settle_exactly_at(join, operation.pre_effect_deadline()).await;
        assert_clean_unavailable(result, STAGE_TIMED_OUT);
        assert_eq!(
            operation.terminal(),
            rustbgpd_api::runtime_config_settlement::RuntimeConfigSettlementTerminal::Settled
        );
        // The dropped commit channel makes the config bridge discard the
        // stage once the persister answers.
        assert!(commit.await.is_err(), "commit channel must be dropped");
        assert!(staged.send(Ok(())).is_err());
        assert!(peer_rx.try_recv().is_err(), "no peer-manager effect");
        assert!(fib_rx.try_recv().is_err(), "no FIB effect");
    }

    #[tokio::test(start_paused = true)]
    async fn fib_pre_effect_waits_share_one_deadline() {
        let (fib_tx, mut fib_rx) = mpsc::channel(2);
        // A full peer-manager queue: the candidate's send can only block.
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (filler_reply, _filler_rx) = oneshot::channel();
        peer_tx
            .try_send(PeerManagerCommand::SetFibTablesSnapshot {
                tables: Vec::new(),
                reply: filler_reply,
            })
            .unwrap();
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let permit = ConfigEventPermit::new(permit, None);
        let (join, operation) = spawn_owned_fib_set(fib_tx, peer_tx, permit).await;

        // Each wait stays inside its own bound, but the read, the stage and
        // the send's own ten minutes together overrun the budget.
        let Some(FibRuntimeCommand::GetTables { reply }) = fib_rx.recv().await else {
            panic!("expected GetTables")
        };
        tokio::time::sleep(Duration::from_mins(9)).await;
        reply.send(vec![table("edge", 1000)]).unwrap();
        let Some(ConfigEvent::FibTablesReplaced {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("expected staged FIB event")
        };
        tokio::time::sleep(Duration::from_mins(15)).await;
        staged.send(Ok(())).unwrap();

        let result = settle_exactly_at(join, operation.pre_effect_deadline()).await;
        assert_clean_unavailable(
            result,
            "peer manager FIB staging queue timed out before accepting command",
        );
        assert!(commit.await.is_err(), "commit channel must be dropped");
        // Only the filler ever reached the peer manager.
        assert!(matches!(
            peer_rx.recv().await,
            Some(PeerManagerCommand::SetFibTablesSnapshot { .. })
        ));
        assert!(peer_rx.try_recv().is_err(), "StageFibTables was delivered");
        assert!(fib_rx.try_recv().is_err(), "no FIB effect");
    }

    #[test]
    fn fib_set_delete_settlement_inventory_is_closed() {
        fn production(source: &'static str) -> &'static str {
            source
                .split_once("\n#[cfg(test)]\nmod tests")
                .map_or(source, |parts| parts.0)
        }
        let fib = production(include_str!("fib_table_control.rs"));
        let settlement = production(include_str!(
            "../crates/api/src/runtime_config_settlement.rs"
        ));
        let main = production(include_str!("main.rs"));
        assert_eq!(fib.matches("RuntimeConfigOperationKind::FibSet").count(), 1);
        assert_eq!(
            fib.matches("RuntimeConfigOperationKind::FibDelete").count(),
            1
        );
        assert_eq!(settlement.matches("    FibSet,").count(), 1);
        assert_eq!(settlement.matches("    FibDelete,").count(), 1);
        assert_eq!(fib.matches(".execute_owned(").count(), 1);
        assert_eq!(
            fib.matches("FibRuntimeCommand::OwnedReplaceTables").count(),
            1
        );
        assert_eq!(main.matches("make_owned_fib_table_control_fn(").count(), 1);

        let reserve = fib
            .find("reserve_persist_permit(&config_tx).await?")
            .unwrap();
        let execute = fib.find(".execute_owned(").unwrap();
        assert!(
            reserve < execute,
            "persistence capacity must precede ownership"
        );
        let body = fib
            .split_once("async fn owned_fib_mutation_body")
            .unwrap()
            .1
            .split_once("async fn compensate_fib_not_published")
            .unwrap()
            .0;
        for forbidden in [".code()", ".message()", "to_string().contains"] {
            assert!(
                !body.contains(forbidden),
                "typed settlement bypass: {forbidden}"
            );
        }
        let disk = body.find("stage_fib_persistence(").unwrap();
        let pm = body.find("stage_pm_candidate(").unwrap();
        let actor = body.find("dispatch_owned_replace(").unwrap();
        let commit = body.find("staged.commit().await").unwrap();
        assert!(disk < pm && pm < actor && actor < commit);
    }

    #[test]
    fn upsert_adds_a_new_table() {
        let out = apply_mutation(
            vec![table("edge", 1000)],
            Mutation::Upsert(table("core", 1001)),
        )
        .unwrap();
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|t| t.name == "core" && t.table_id == 1001));
    }

    #[test]
    fn upsert_replaces_in_place_by_name() {
        // A table_id/metric change for an existing name is a full replacement,
        // not a second entry — the reconciler treats it as a table-key move.
        let mut replacement = table("edge", 2000);
        replacement.metric = 250;
        let out = apply_mutation(vec![table("edge", 1000)], Mutation::Upsert(replacement)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].table_id, 2000);
        assert_eq!(out[0].metric, 250);
    }

    #[test]
    fn delete_removes_by_name() {
        let out = apply_mutation(
            vec![table("edge", 1000), table("core", 1001)],
            Mutation::Delete("edge".to_string()),
        )
        .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "core");
    }

    #[test]
    fn delete_missing_name_is_not_found() {
        let err = apply_mutation(
            vec![table("edge", 1000)],
            Mutation::Delete("nope".to_string()),
        )
        .unwrap_err();
        assert!(matches!(err, FibTableControlError::NotFound(_)));
    }

    #[test]
    fn accepted_fib_tables_mismatch_ignores_order_only() {
        let accepted: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200

[[fib_tables]]
name = "core"
table_id = 101
metric = 200
families = ["ipv4_unicast"]
maximum_paths_ebgp = 1
"#,
        )
        .unwrap();
        let running: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "core"
table_id = 101
metric = 200
families = ["ipv4_unicast"]
maximum_paths_ebgp = 1

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
"#,
        )
        .unwrap();
        assert_eq!(
            accepted_fib_tables_mismatch(&accepted, &running.fib_tables),
            None,
            "row order alone must not refuse"
        );
        assert_eq!(
            accepted_fib_tables_mismatch(&running, &running.fib_tables),
            None,
            "an accepted config matching the reconciler must not refuse"
        );
        let mut default_written = running.fib_tables.clone();
        default_written[1].maximum_paths = Some(1);
        assert_eq!(
            accepted_fib_tables_mismatch(&accepted, &default_written),
            None,
            "a default that only one side writes out must not refuse"
        );
        default_written[1].maximum_paths = Some(2);
        assert!(accepted_fib_tables_mismatch(&accepted, &default_written).is_some());
        let mut without_override = running.fib_tables.clone();
        without_override[0].maximum_paths_ebgp = None;
        let message = accepted_fib_tables_mismatch(&accepted, &without_override).unwrap();
        assert!(message.contains("core (differs)"), "{message}");
        assert!(!message.contains("edge ("), "{message}");
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one fixture exercises accepted-versus-running tables through persistence, peer-manager and FIB stubs"
    )]
    #[tokio::test]
    async fn fib_table_mutation_takes_another_spelling_of_accepted_fib_tables() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            crate::test_support::tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
maximum_paths = 1

[[fib_tables]]
name = "core"
table_id = 101
metric = 200
families = ["ipv4_unicast"]
"#,
            ),
        )
        .unwrap();
        let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
        let (_accepted_tx, accepted_rx) = watch::channel(accepted);
        let running: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "core"
table_id = 101
metric = 200
families = ["ipv4_unicast"]
maximum_paths = 1

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
"#,
        )
        .unwrap();
        let running_tables = running.fib_tables.clone();
        let mut expected_candidate = running_tables.clone();
        expected_candidate.push(table("new", 1003));

        let (fib_tx, mut fib_rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let FibRuntimeCommand::GetTables { reply } = fib_rx.recv().await.unwrap() else {
                panic!("expected GetTables")
            };
            reply.send(running_tables).unwrap();
            let FibRuntimeCommand::OwnedReplaceTables { tables, reply } =
                fib_rx.recv().await.unwrap()
            else {
                panic!("expected OwnedReplaceTables")
            };
            assert_eq!(tables, expected_candidate);
            let _ = reply.send(OwnedFibReplaceOutcome::Applied);
        });
        let (peer_tx, mut peer_rx) = mpsc::channel(2);
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::StageFibTables { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::SetFibTablesSnapshot { reply, .. } => {
                        let _ = reply.send(());
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = config_tx.reserve_owned().await.unwrap();
        let permit = ConfigEventPermit::new(permit, None);
        tokio::spawn(async move {
            let ConfigEvent::FibTablesReplaced { ack: Some(ack), .. } =
                config_rx.recv().await.unwrap()
            else {
                panic!("expected staged FIB event")
            };
            let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
                panic!("expected staged FIB persistence")
            };
            staged.send(Ok(())).unwrap();
            let reply = commit.await.unwrap();
            reply
                .send(ConfigPersistCommitOutcome::PublishedDurable)
                .unwrap();
        });

        let outcome = owned_fib_mutation_body(
            None,
            None,
            "test FIB Set",
            fib_tx,
            peer_tx,
            Mutation::Upsert(table("new", 1003)),
            Some(accepted_rx),
            permit,
            None,
        )
        .await;
        assert!(
            matches!(outcome, OwnedRuntimeConfigOutcome::PublishedDurable(_)),
            "another order and a default that one side writes out must not refuse"
        );
    }

    #[tokio::test]
    async fn fib_table_mutation_without_reconciler_fails_before_mismatch_check() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            crate::test_support::tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge2"
table_id = 101
metric = 200
"#,
            ),
        )
        .unwrap();
        let accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
        let (_accepted_tx, accepted_rx) = watch::channel(accepted);
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let deps = Arc::new(FibTableControlDeps {
            local_forwarding_state: None,
            fib_cmd_tx: None,
            peer_mgr_tx: peer_tx,
            rib_tx: None,
            config_tx: Some(config_tx),
            lock: RuntimeConfigCoordinator::new(),
            config_mutation_gate: None,
            startup_tables: vec![table("edge", 100)],
            confirm_journal_path: None,
            config_history_dir: None,
            accepted_rx: Some(accepted_rx),
        });
        let error = mutate(
            deps,
            (RuntimeConfigSettlementWatchdog::new(), DaemonGate::new()),
            Mutation::Upsert(table("core", 1001)),
            None,
        )
        .await
        .expect_err("a stopped FIB reconciler cannot accept CRUD");
        assert!(
            matches!(&error, FibTableControlError::FailedPrecondition(message)
                if message.contains("FIB reconciler is unavailable")
                    && message.contains("restart rustbgpd")),
            "{error:?}"
        );
        assert!(
            !error.to_string().contains("accepted config file"),
            "the reconciler-off error must not be the pending-edit mismatch refusal: {error}"
        );
        assert!(peer_rx.try_recv().is_err());
        assert!(config_rx.try_recv().is_err());
    }

    #[test]
    fn proto_empty_families_defaults_to_both_unicast() {
        // proto3 repeated has no presence, so an empty `families` is "omitted"
        // and must default like TOML rather than be rejected by validation.
        let cfg = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            families: vec![],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(cfg.families, vec!["ipv4_unicast", "ipv6_unicast"]);
    }

    #[test]
    fn proto_explicit_families_are_preserved() {
        let cfg = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            families: vec!["ipv6_unicast".to_string()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(cfg.families, vec!["ipv6_unicast"]);
    }

    #[test]
    fn proto_protocol_defaults_round_trips_and_rejects_out_of_range() {
        let default = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(default.protocol, crate::config::DEFAULT_FIB_PROTOCOL);
        assert_eq!(
            config_to_proto(&default).protocol,
            Some(u32::from(crate::config::DEFAULT_FIB_PROTOCOL))
        );
        let explicit = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            protocol: Some(201),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(explicit.protocol, 201);
        assert_eq!(config_to_proto(&explicit).protocol, Some(201));
        assert_eq!(config_to_snapshot(&explicit).protocol, 201);
        for value in [0, 1, 4, 197, 256, 300, u32::MAX] {
            let error = proto_to_config(proto::FibTableConfig {
                name: "edge".to_string(),
                table_id: 1000,
                metric: 200,
                protocol: Some(value),
                ..Default::default()
            })
            .expect_err("invalid protocol must not truncate");
            let message = error.to_string();
            assert!(
                matches!(error, FibTableControlError::InvalidArgument(_))
                    && message.contains("5..=255"),
                "{value}: {error}"
            );
            if value == 197 {
                assert!(message.contains("SRv6 edge"), "{message}");
            }
        }
    }

    #[test]
    fn proto_policy_round_trips_through_proto_and_snapshot() {
        let absent = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(absent.policy, None);
        assert_eq!(config_to_proto(&absent).policy, None);
        assert_eq!(config_to_snapshot(&absent).policy, None);

        let explicit = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            policy: Some("kernel-only".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(explicit.policy.as_deref(), Some("kernel-only"));
        assert_eq!(
            config_to_proto(&explicit).policy.as_deref(),
            Some("kernel-only")
        );
        assert_eq!(
            config_to_snapshot(&explicit).policy.as_deref(),
            Some("kernel-only")
        );
    }

    #[test]
    fn proto_resolve_via_table_round_trips_and_rejects_zero_or_local() {
        let default = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(default.resolve_via_table, None);
        assert_eq!(config_to_proto(&default).resolve_via_table, None);
        assert_eq!(config_to_snapshot(&default).resolve_via_table, None);
        for value in [1, 254, 256, 1000, u32::MAX] {
            let table = proto_to_config(proto::FibTableConfig {
                name: "edge".to_string(),
                table_id: 1000,
                metric: 200,
                resolve_via_table: Some(value),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(table.resolve_via_table, Some(value));
            assert_eq!(config_to_proto(&table).resolve_via_table, Some(value));
            assert_eq!(config_to_snapshot(&table).resolve_via_table, Some(value));
        }
        // A lookup table may equal the destination table.
        let same_table = proto_to_config(proto::FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            resolve_via_table: Some(1000),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(same_table.resolve_via_table, Some(1000));
        assert_eq!(same_table.table_id, 1000);
        for value in [0, 255] {
            let error = proto_to_config(proto::FibTableConfig {
                name: "edge".to_string(),
                table_id: 1000,
                metric: 200,
                resolve_via_table: Some(value),
                ..Default::default()
            })
            .expect_err("invalid resolve_via_table must be rejected");
            let message = error.to_string();
            assert!(
                matches!(error, FibTableControlError::InvalidArgument(_))
                    && message.contains("resolve_via_table"),
                "{value}: {error}"
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end fixture covers the rejected reload edit, both CRUD refusals, and a SIGHUP retry"
    )]
    #[tokio::test]
    async fn rejected_reload_fib_edit_survives_a_later_fib_table_set() {
        use rustbgpd_api::gnmi_dialout::{DialoutManager, GnmiService};
        use rustbgpd_api::owner_publication::{
            OWNER_PUBLICATION_TIMEOUT, dispatch_configured_owner_publication,
        };
        use rustbgpd_api::peer_types::{
            ConfiguredOwnerPublicationOperation, ConfiguredOwnerPublicationReceipt, SequentialHonor,
        };
        use rustbgpd_api::runtime_config_settlement::{
            OwnedRuntimeConfigOutcome, RuntimeConfigOperationKind,
        };
        use rustbgpd_telemetry::BgpMetrics;

        use crate::config_persister::{ConfigMutation, ConfigPersister};
        use crate::peer_manager::InternalCommand;
        use crate::reload::{
            SighupCompletion, SighupReloadOutcome, SighupReloadPlan, SighupReloadTrace,
            finalize_sighup_authority, reload_config_with_tcp_ao_recorded,
            run_config_bridge_accepted,
        };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
families = ["ipv4_unicast"]
"#;
        let updated_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = true

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge2"
table_id = 101
metric = 200
families = ["ipv4_unicast"]
"#;
        std::fs::write(
            &config_path,
            crate::test_support::tier_authorized_uds_test_config(initial_toml),
        )
        .unwrap();
        let initial: Config = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let old_table = initial.fib_tables[0].clone();
        let new_table = table("edge2", 101);
        let initial_accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(16);
        let (mutation_tx, mutation_rx) = mpsc::channel::<ConfigMutation>(16);
        let (bridge_replace_tx, bridge_replace_rx) = mpsc::channel(2);
        let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&initial_accepted));
        let persister = ConfigPersister::new_accepted(
            mutation_rx,
            config_path.clone(),
            Arc::clone(&initial_accepted),
            None,
        );
        let persister_coordinator = RuntimeConfigCoordinator::new();
        let _persister_task =
            tokio::spawn(persister.run(persister_coordinator.try_acquire().unwrap()));
        let _bridge_task = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            bridge_replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        std::fs::write(
            &config_path,
            crate::test_support::tier_authorized_uds_test_config(updated_toml),
        )
        .unwrap();
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &initial_accepted,
                &initial.policy.dataset_bindings,
            )
            .unwrap(),
        );
        assert_eq!(desired.config_ref().fib_tables, vec![new_table.clone()]);

        let (peer_tx, mut peer_rx) = mpsc::channel::<PeerManagerCommand>(16);
        let _peer_task = tokio::spawn(async move {
            let mut publication = None;
            let mut next_receipt = 0u64;
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::Blackhole(true),
                        reply,
                        ..
                    } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        match operation {
                            ConfiguredOwnerPublicationOperation::Begin => {
                                assert!(publication.is_none());
                                next_receipt += 1;
                                let receipt = ConfiguredOwnerPublicationReceipt(next_receipt);
                                publication = Some(receipt);
                                let _ = reply.send(Ok(receipt));
                            }
                            ConfiguredOwnerPublicationOperation::Publish(receipt)
                            | ConfiguredOwnerPublicationOperation::Discard(receipt) => {
                                assert_eq!(publication.take(), Some(receipt));
                                let _ = reply.send(Ok(receipt));
                            }
                        }
                    }
                    PeerManagerCommand::StageFibTables { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::SetFibTablesSnapshot { reply, .. } => {
                        let _ = reply.send(());
                    }
                    _ => panic!("unexpected peer-manager command during FIB edit test"),
                }
            }
        });
        let (internal_tx, mut internal_rx) = mpsc::channel::<InternalCommand>(4);
        let _internal_task = tokio::spawn(async move {
            let mut expected = vec![table("edge", 100)];
            while let Some(command) = internal_rx.recv().await {
                let InternalCommand::ReplaceConfigSnapshot {
                    config,
                    ack: Some(ack),
                    ..
                } = command
                else {
                    panic!("expected runtime snapshot adoption");
                };
                if config.fib_tables == vec![table("edge2", 101)] {
                    expected = vec![table("edge2", 101)];
                }
                assert_eq!(config.fib_tables, expected);
                let _ = ack.send(Ok(()));
            }
        });

        let (fib_tx, mut fib_rx) = mpsc::channel::<FibRuntimeCommand>(8);
        let _fib_task = tokio::spawn(async move {
            let mut running = vec![table("edge", 100)];
            let mut reload_attempts = 0usize;
            while let Some(command) = fib_rx.recv().await {
                match command {
                    FibRuntimeCommand::OwnedReplaceTables { tables, reply } => {
                        if reload_attempts == 0 {
                            assert_eq!(tables, vec![table("edge2", 101)]);
                            reload_attempts += 1;
                            let _ = reply.send(OwnedFibReplaceOutcome::RejectedNoEffect(
                                "simulated FIB reconcile failure".to_string(),
                            ));
                        } else {
                            running = tables;
                            let _ = reply.send(OwnedFibReplaceOutcome::Applied);
                        }
                    }
                    FibRuntimeCommand::GetTables { reply } => {
                        let _ = reply.send(running.clone());
                    }
                }
            }
        });

        let publication = dispatch_configured_owner_publication(
            &peer_tx,
            OWNER_PUBLICATION_TIMEOUT,
            None,
            ConfiguredOwnerPublicationOperation::Begin,
        )
        .await
        .begin_result()
        .unwrap();
        let trace = Arc::new(std::sync::Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial.clone(),
                desired: Arc::clone(&desired),
                honor_redrive: crate::reload::HonorRedrive::default(),
            },
            None,
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_tx,
            Some(&internal_tx),
            None,
            Some(&fib_tx),
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        let authority = match outcome {
            SighupReloadOutcome::Acknowledged(authority) => authority,
            other => panic!("expected known-partial acknowledgement, got {other:?}"),
        };
        assert!(matches!(
            authority.completion,
            SighupCompletion::KnownPartial { .. }
        ));
        assert_eq!(authority.runtime.fib_tables, vec![old_table.clone()]);
        assert_eq!(
            authority.desired.config_ref().fib_tables,
            vec![new_table.clone()]
        );

        let dialout = Arc::new(tokio::sync::Mutex::new(DialoutManager::new(
            GnmiService::new(
                65001,
                "10.0.0.1".to_string(),
                AuthTier::OperatorOnly,
                peer_tx.clone(),
            ),
            BgpMetrics::new(),
        )));
        let runtime_config_lock = RuntimeConfigCoordinator::new();
        let watchdog = RuntimeConfigSettlementWatchdog::new();
        let (operation, guard) = watchdog.register_owned(
            RuntimeConfigOperationKind::Sighup,
            runtime_config_lock.clone(),
            runtime_config_lock.acquire().await.unwrap(),
            DaemonGate::new(),
            None,
            None,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let finalized = finalize_sighup_authority(
            &operation,
            &peer_tx,
            publication,
            authority,
            &internal_tx,
            &bridge_replace_tx,
            &dialout,
            None,
        )
        .await;
        let runtime_after_partial = match finalized {
            OwnedRuntimeConfigOutcome::AcknowledgedAuthority(authority) => authority.runtime,
            _ => panic!("expected acknowledged authority after the partial reload"),
        };
        assert!(operation.try_settle());
        drop(guard);
        assert_eq!(
            accepted_rx.borrow().config_ref().fib_tables,
            vec![new_table.clone()],
            "the partial reload must adopt the edited file before the later mutation"
        );

        let control = make_owned_fib_table_control_fn(
            FibTableControlDeps {
                local_forwarding_state: None,
                fib_cmd_tx: Some(fib_tx.clone()),
                peer_mgr_tx: peer_tx.clone(),
                rib_tx: None,
                config_tx: Some(event_tx.clone()),
                lock: runtime_config_lock.clone(),
                config_mutation_gate: None,
                startup_tables: vec![old_table.clone()],
                confirm_journal_path: None,
                config_history_dir: None,
                accepted_rx: Some(accepted_rx.clone()),
            },
            RuntimeConfigSettlementWatchdog::new(),
            DaemonGate::new(),
        );
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(
            rib_tx,
            Arc::new(Vec::new),
            rustbgpd_api::rib_service::FibRouteSnapshotReader::default(),
        )
        .with_fib_table_control(AuthTier::OperatorOnly, Some(control));

        for rpc in [MutationRpc::Set, MutationRpc::Delete] {
            let result = rpc.call(&service).await;
            let status =
                result.expect_err("FIB CRUD must refuse while the accepted edit is pending");
            assert_eq!(status.code(), Code::FailedPrecondition, "{status:?}");
            let message = status.message();
            assert!(
                message.contains("edge (running only)")
                    && message.contains("edge2 (accepted file only)"),
                "refusal must name the differing tables: {message}"
            );
            assert!(
                message.contains("SIGHUP") && message.contains("restart rustbgpd"),
                "refusal must give actionable advice: {message}"
            );
        }
        let written = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let written_names: Vec<&str> = written.fib_tables.iter().map(|t| t.name.as_str()).collect();
        let accepted_names: Vec<String> = accepted_rx
            .borrow()
            .config_ref()
            .fib_tables
            .iter()
            .map(|t| t.name.clone())
            .collect();
        assert_eq!(written_names, vec!["edge2"], "{accepted_names:?}");

        // The advice works: another SIGHUP retries the FIB step even though the
        // file already is the accepted snapshot, and applies the edit.
        let second_publication = dispatch_configured_owner_publication(
            &peer_tx,
            OWNER_PUBLICATION_TIMEOUT,
            None,
            ConfiguredOwnerPublicationOperation::Begin,
        )
        .await
        .begin_result()
        .unwrap();
        let prior_accepted = accepted_rx.borrow().clone();
        let desired2 = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &prior_accepted,
                &runtime_after_partial.policy.dataset_bindings,
            )
            .unwrap(),
        );
        assert_eq!(desired2.config_ref().fib_tables, vec![new_table.clone()]);
        let (operation2, guard2) = watchdog.register_owned(
            RuntimeConfigOperationKind::Sighup,
            runtime_config_lock.clone(),
            runtime_config_lock.acquire().await.unwrap(),
            DaemonGate::new(),
            None,
            None,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let trace2 = Arc::new(std::sync::Mutex::new(SighupReloadTrace::default()));
        let outcome2 = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: runtime_after_partial,
                desired: desired2,
                honor_redrive: crate::reload::HonorRedrive::default(),
            },
            None,
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_tx,
            Some(&internal_tx),
            None,
            Some(&fib_tx),
            None,
            None,
            None,
            Some(Arc::clone(&trace2)),
        )
        .await;
        let authority2 = match outcome2 {
            SighupReloadOutcome::Acknowledged(authority) => authority,
            other => panic!("expected acknowledged SIGHUP retry, got {other:?}"),
        };
        assert!(matches!(authority2.completion, SighupCompletion::Complete));
        assert_eq!(authority2.runtime.fib_tables, vec![new_table.clone()]);
        let finalized2 = finalize_sighup_authority(
            &operation2,
            &peer_tx,
            second_publication,
            authority2,
            &internal_tx,
            &bridge_replace_tx,
            &dialout,
            None,
        )
        .await;
        assert!(matches!(
            finalized2,
            OwnedRuntimeConfigOutcome::AcknowledgedAuthority(_)
        ));
        assert!(operation2.try_settle());
        drop(guard2);
        assert_eq!(
            accepted_rx.borrow().config_ref().fib_tables,
            vec![new_table.clone()]
        );

        // A Set after the retry works and keeps both the reload edit and its
        // own change; a second Set right behind it also succeeds with nothing
        // waiting.
        for extra in [table("core", 1002), table("core2", 1003)] {
            let set = service
                .set_fib_table(Request::new(proto::SetFibTableRequest {
                    table: Some(config_to_proto(&extra)),
                }))
                .await
                .map(|_| ());
            assert!(set.is_ok(), "Set {} failed: {set:?}", extra.name);
            let written = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
            let written_names: Vec<&str> =
                written.fib_tables.iter().map(|t| t.name.as_str()).collect();
            assert!(written_names.contains(&"edge2"), "{written_names:?}");
            assert!(
                written_names.contains(&extra.name.as_str()),
                "{written_names:?}"
            );
            let accepted_names: Vec<String> = accepted_rx
                .borrow()
                .config_ref()
                .fib_tables
                .iter()
                .map(|t| t.name.clone())
                .collect();
            assert!(accepted_names.iter().any(|name| name == "edge2"));
            assert!(accepted_names.iter().any(|name| name == &extra.name));
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end fixture proves an explicit multipath override survives a rejected reload until refused"
    )]
    #[tokio::test]
    async fn rejected_explicit_multipath_override_is_not_dropped_by_a_later_set() {
        use rustbgpd_api::gnmi_dialout::{DialoutManager, GnmiService};
        use rustbgpd_api::owner_publication::{
            OWNER_PUBLICATION_TIMEOUT, dispatch_configured_owner_publication,
        };
        use rustbgpd_api::peer_types::{
            ConfiguredOwnerPublicationOperation, ConfiguredOwnerPublicationReceipt, SequentialHonor,
        };
        use rustbgpd_api::runtime_config_settlement::{
            OwnedRuntimeConfigOutcome, RuntimeConfigOperationKind,
        };
        use rustbgpd_telemetry::BgpMetrics;

        use crate::config_persister::{ConfigMutation, ConfigPersister};
        use crate::peer_manager::InternalCommand;
        use crate::reload::{
            SighupCompletion, SighupReloadOutcome, SighupReloadPlan, SighupReloadTrace,
            finalize_sighup_authority, reload_config_with_tcp_ao_recorded,
            run_config_bridge_accepted,
        };

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let initial_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
families = ["ipv4_unicast"]
"#;
        let updated_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = true

[global.telemetry]
log_format = "json"

[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
families = ["ipv4_unicast"]
maximum_paths_ebgp = 1
"#;
        std::fs::write(
            &config_path,
            crate::test_support::tier_authorized_uds_test_config(initial_toml),
        )
        .unwrap();
        let initial: Config = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        let old_table = initial.fib_tables[0].clone();
        let mut overridden = old_table.clone();
        overridden.maximum_paths_ebgp = Some(1);
        let initial_accepted = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());

        let (event_tx, event_rx) = mpsc::channel::<ConfigEvent>(16);
        let (mutation_tx, mutation_rx) = mpsc::channel::<ConfigMutation>(16);
        let (bridge_replace_tx, bridge_replace_rx) = mpsc::channel(2);
        let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&initial_accepted));
        let persister = ConfigPersister::new_accepted(
            mutation_rx,
            config_path.clone(),
            Arc::clone(&initial_accepted),
            None,
        );
        let persister_coordinator = RuntimeConfigCoordinator::new();
        let _persister_task =
            tokio::spawn(persister.run(persister_coordinator.try_acquire().unwrap()));
        let _bridge_task = tokio::spawn(run_config_bridge_accepted(
            event_rx,
            bridge_replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        std::fs::write(
            &config_path,
            crate::test_support::tier_authorized_uds_test_config(updated_toml),
        )
        .unwrap();
        let desired = Arc::new(
            AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &initial_accepted,
                &initial.policy.dataset_bindings,
            )
            .unwrap(),
        );
        assert_eq!(desired.config_ref().fib_tables, vec![overridden.clone()]);

        let (peer_tx, mut peer_rx) = mpsc::channel::<PeerManagerCommand>(16);
        let _peer_task = tokio::spawn(async move {
            let mut publication = None;
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::SequentialHonor {
                        setting: SequentialHonor::Blackhole(true),
                        reply,
                        ..
                    } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::ConfiguredOwnerPublication { operation, reply } => {
                        match operation {
                            ConfiguredOwnerPublicationOperation::Begin => {
                                assert!(publication.is_none());
                                let receipt = ConfiguredOwnerPublicationReceipt(1);
                                publication = Some(receipt);
                                let _ = reply.send(Ok(receipt));
                            }
                            ConfiguredOwnerPublicationOperation::Publish(receipt)
                            | ConfiguredOwnerPublicationOperation::Discard(receipt) => {
                                assert_eq!(publication.take(), Some(receipt));
                                let _ = reply.send(Ok(receipt));
                            }
                        }
                    }
                    PeerManagerCommand::StageFibTables { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerManagerCommand::SetFibTablesSnapshot { reply, .. } => {
                        let _ = reply.send(());
                    }
                    _ => panic!("unexpected peer-manager command during override test"),
                }
            }
        });
        let (internal_tx, mut internal_rx) = mpsc::channel::<InternalCommand>(4);
        let _internal_task = tokio::spawn(async move {
            while let Some(command) = internal_rx.recv().await {
                let InternalCommand::ReplaceConfigSnapshot {
                    config,
                    ack: Some(ack),
                    ..
                } = command
                else {
                    panic!("expected runtime snapshot adoption");
                };
                assert_eq!(config.fib_tables, vec![table("edge", 100)]);
                let _ = ack.send(Ok(()));
            }
        });

        let (fib_tx, mut fib_rx) = mpsc::channel::<FibRuntimeCommand>(8);
        let _fib_task = tokio::spawn(async move {
            let mut expected_override = table("edge", 100);
            expected_override.maximum_paths_ebgp = Some(1);
            while let Some(command) = fib_rx.recv().await {
                match command {
                    FibRuntimeCommand::OwnedReplaceTables { tables, reply } => {
                        assert_eq!(tables.as_slice(), std::slice::from_ref(&expected_override));
                        let _ = reply.send(OwnedFibReplaceOutcome::RejectedNoEffect(
                            "simulated FIB reconcile failure".to_string(),
                        ));
                    }
                    FibRuntimeCommand::GetTables { reply } => {
                        let _ = reply.send(vec![table("edge", 100)]);
                    }
                }
            }
        });

        let publication = dispatch_configured_owner_publication(
            &peer_tx,
            OWNER_PUBLICATION_TIMEOUT,
            None,
            ConfiguredOwnerPublicationOperation::Begin,
        )
        .await
        .begin_result()
        .unwrap();
        let trace = Arc::new(std::sync::Mutex::new(SighupReloadTrace::default()));
        let outcome = reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: initial.clone(),
                desired: Arc::clone(&desired),
                honor_redrive: crate::reload::HonorRedrive::default(),
            },
            None,
            initial.global.telemetry.grpc_uds.as_ref(),
            &peer_tx,
            Some(&internal_tx),
            None,
            Some(&fib_tx),
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        let authority = match outcome {
            SighupReloadOutcome::Acknowledged(authority) => authority,
            other => panic!("expected known-partial acknowledgement, got {other:?}"),
        };
        assert!(matches!(
            authority.completion,
            SighupCompletion::KnownPartial { .. }
        ));
        assert_eq!(authority.runtime.fib_tables, vec![old_table.clone()]);

        let dialout = Arc::new(tokio::sync::Mutex::new(DialoutManager::new(
            GnmiService::new(
                65001,
                "10.0.0.1".to_string(),
                AuthTier::OperatorOnly,
                peer_tx.clone(),
            ),
            BgpMetrics::new(),
        )));
        let runtime_config_lock = RuntimeConfigCoordinator::new();
        let watchdog = RuntimeConfigSettlementWatchdog::new();
        let (operation, guard) = watchdog.register_owned(
            RuntimeConfigOperationKind::Sighup,
            runtime_config_lock.clone(),
            runtime_config_lock.acquire().await.unwrap(),
            DaemonGate::new(),
            None,
            None,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let finalized = finalize_sighup_authority(
            &operation,
            &peer_tx,
            publication,
            authority,
            &internal_tx,
            &bridge_replace_tx,
            &dialout,
            None,
        )
        .await;
        assert!(matches!(
            finalized,
            OwnedRuntimeConfigOutcome::AcknowledgedAuthority(_)
        ));
        assert!(operation.try_settle());
        drop(guard);
        assert_eq!(
            accepted_rx.borrow().config_ref().fib_tables,
            vec![overridden.clone()]
        );

        let control = make_owned_fib_table_control_fn(
            FibTableControlDeps {
                local_forwarding_state: None,
                fib_cmd_tx: Some(fib_tx.clone()),
                peer_mgr_tx: peer_tx.clone(),
                rib_tx: None,
                config_tx: Some(event_tx.clone()),
                lock: runtime_config_lock,
                config_mutation_gate: None,
                startup_tables: vec![old_table.clone()],
                confirm_journal_path: None,
                config_history_dir: None,
                accepted_rx: Some(accepted_rx.clone()),
            },
            RuntimeConfigSettlementWatchdog::new(),
            DaemonGate::new(),
        );
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(
            rib_tx,
            Arc::new(Vec::new),
            rustbgpd_api::rib_service::FibRouteSnapshotReader::default(),
        )
        .with_fib_table_control(AuthTier::OperatorOnly, Some(control));
        let result = service
            .set_fib_table(Request::new(proto::SetFibTableRequest {
                table: Some(config_to_proto(&table("core", 1002))),
            }))
            .await
            .map(|_| ());
        let status = result.expect_err("Set must refuse while the override is not running");
        assert_eq!(status.code(), Code::FailedPrecondition, "{status:?}");
        assert!(status.message().contains("edge (differs)"), "{status}");
        let written = Config::load_with_diagnostics(config_path.to_str().unwrap()).unwrap();
        assert_eq!(written.fib_tables, vec![overridden]);
        let written_text = std::fs::read_to_string(&config_path).unwrap();
        assert!(written_text.contains("maximum_paths_ebgp = 1"));
        assert!(!written_text.contains("name = \"core\""));
    }
}
