//! gRPC config diagnostics service.

pub(crate) mod stream;

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tonic::{Request, Response, Status};

use crate::audit::{
    abort_config_transaction_summary, apply_config_transaction_summary,
    confirm_config_transaction_summary, diff_runtime_config_summary,
    get_config_transaction_status_summary, get_effective_config_summary,
    get_last_sighup_reload_summary, list_config_history_summary, plan_config_transaction_summary,
    preview_config_rollback_summary, rollback_config_transaction_summary, set_request_summary,
};
use crate::authz::{AuthTier, ResolvedPrincipal};
use crate::peer_types::{
    PeerManagerCommand, RuntimeConfigDiff, RuntimeConfigDiffError, RuntimeConfigTransactionPlan,
    RuntimeConfigTransactionPlanError, RuntimeConfigTransactionStatus,
};
use crate::proto;
use crate::runtime_config_settlement::OwnedRuntimeConfigRequestContext;
use crate::server::{
    ConfigErrorReason, ConfigHistoryListFn, ConfigRollbackFn, ConfigRollbackPreviewFn,
    ConfigTransactionAbortFn, ConfigTransactionApplyContext, ConfigTransactionApplyError,
    ConfigTransactionApplyFn, ConfigTransactionConfirmFn, ConfigTransactionStatusFn,
    LastSighupReloadFn, read_only_rejection,
};

pub(super) const CONFIG_OPERATION_TIMEOUT: Duration = Duration::from_mins(30);

/// Deadline for the RIB's outbound-convergence answer to
/// `GetLastSighupReload`, the class of the neighbor service's RIB snapshot
/// read. A RIB still busy past it reports the reload as `applied`.
const RELOAD_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(2);

/// Longest `confirm_id` (in characters) the daemon accepts on a
/// confirmed config transaction.
pub const MAX_CONFIRM_ID_CHARS: usize = 128;
/// Longest `confirm_timeout_seconds` the daemon accepts on a confirmed
/// config transaction.
pub const MAX_CONFIRM_TIMEOUT_SECONDS: u32 = 86_400;

async fn request_peer_manager<T>(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    command: impl FnOnce(oneshot::Sender<T>) -> PeerManagerCommand,
    dropped_reply_message: &'static str,
) -> Result<T, Status> {
    tokio::time::timeout(CONFIG_OPERATION_TIMEOUT, async {
        let (reply_tx, reply_rx) = oneshot::channel();
        peer_mgr_tx
            .send(command(reply_tx))
            .await
            .map_err(|_| Status::unavailable("peer manager is unavailable"))?;
        reply_rx
            .await
            .map_err(|_| Status::unavailable(dropped_reply_message))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("config operation exceeded deadline"))?
}

pub struct ConfigService {
    max_tier: AuthTier,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    transaction_apply: Option<ConfigTransactionApplyFn>,
    transaction_confirm: Option<ConfigTransactionConfirmFn>,
    transaction_abort: Option<ConfigTransactionAbortFn>,
    transaction_status: Option<ConfigTransactionStatusFn>,
    last_sighup_reload: Option<LastSighupReloadFn>,
    rib_query_tx: Option<mpsc::Sender<rustbgpd_rib::RibUpdate>>,
    history_list: Option<ConfigHistoryListFn>,
    rollback: Option<ConfigRollbackFn>,
    rollback_preview: Option<ConfigRollbackPreviewFn>,
    stream_plan: Option<std::sync::Arc<stream::StreamPlanState>>,
    stream_plan_provider: Option<crate::server::StreamPlanProvider>,
    stream_plan_authenticated_transport: bool,
}

impl ConfigService {
    #[must_use]
    pub fn new(max_tier: AuthTier, peer_mgr_tx: mpsc::Sender<PeerManagerCommand>) -> Self {
        Self {
            max_tier,
            peer_mgr_tx,
            transaction_apply: None,
            transaction_confirm: None,
            transaction_abort: None,
            transaction_status: None,
            last_sighup_reload: None,
            rib_query_tx: None,
            history_list: None,
            rollback: None,
            rollback_preview: None,
            stream_plan: None,
            stream_plan_provider: None,
            stream_plan_authenticated_transport: false,
        }
    }

    pub(crate) fn with_transaction_hooks(
        mut self,
        transaction_apply: Option<ConfigTransactionApplyFn>,
        transaction_confirm: Option<ConfigTransactionConfirmFn>,
        transaction_abort: Option<ConfigTransactionAbortFn>,
        transaction_status: Option<ConfigTransactionStatusFn>,
        history_list: Option<ConfigHistoryListFn>,
        rollback: Option<ConfigRollbackFn>,
    ) -> Self {
        self.transaction_apply = transaction_apply;
        self.transaction_confirm = transaction_confirm;
        self.transaction_abort = transaction_abort;
        self.transaction_status = transaction_status;
        self.history_list = history_list;
        self.rollback = rollback;
        self
    }

    pub(crate) fn with_rollback_preview(
        mut self,
        preview: Option<ConfigRollbackPreviewFn>,
    ) -> Self {
        self.rollback_preview = preview;
        self
    }

    #[must_use]
    pub fn with_last_sighup_reload(mut self, read: Option<LastSighupReloadFn>) -> Self {
        self.last_sighup_reload = read;
        self
    }

    /// RIB query channel for the live outbound convergence of the latest
    /// completed SIGHUP reload.
    #[must_use]
    pub fn with_rib_query(mut self, rib_query_tx: mpsc::Sender<rustbgpd_rib::RibUpdate>) -> Self {
        self.rib_query_tx = Some(rib_query_tx);
        self
    }

    /// `applied` until the RIB answers within the deadline, then
    /// `converging` while any peer has a RIB outbound resync pending, else
    /// `converged`. Neither confirms that peers received the view.
    async fn reload_convergence(&self) -> proto::SighupReloadConvergence {
        let answer = match &self.rib_query_tx {
            Some(tx) => tokio::time::timeout(
                RELOAD_CONVERGENCE_TIMEOUT,
                crate::actor_read::rib_manager_read(tx, |reply| {
                    rustbgpd_rib::RibUpdate::QueryOutboundConvergence { reply }
                }),
            )
            .await
            .ok()
            .and_then(Result::ok),
            None => None,
        };
        match answer {
            None => proto::SighupReloadConvergence {
                state: "applied".to_string(),
                ..Default::default()
            },
            Some(answer) if answer.pending_peers == 0 => proto::SighupReloadConvergence {
                state: "converged".to_string(),
                ..Default::default()
            },
            Some(answer) => proto::SighupReloadConvergence {
                state: "converging".to_string(),
                pending_peers: u64::try_from(answer.pending_peers).unwrap_or(u64::MAX),
                oldest_pending_seconds: answer.oldest_pending_secs,
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn with_stream_plan(
        mut self,
        stream_plan: Option<std::sync::Arc<stream::StreamPlanState>>,
        authenticated_transport: bool,
    ) -> Self {
        self.stream_plan = stream_plan;
        self.stream_plan_authenticated_transport = authenticated_transport;
        self
    }

    pub(crate) fn with_stream_plan_provider(
        mut self,
        provider: crate::server::StreamPlanProvider,
        authenticated_transport: bool,
    ) -> Self {
        self.stream_plan_provider = Some(provider);
        self.stream_plan_authenticated_transport = authenticated_transport;
        self
    }

    /// The streamed-plan state, or why its storage cannot be used.
    fn resolved_stream_plan(&self) -> Result<std::sync::Arc<stream::StreamPlanState>, String> {
        if let Some(state) = &self.stream_plan {
            return Ok(std::sync::Arc::clone(state));
        }
        self.stream_plan_provider
            .as_ref()
            .ok_or_else(|| "not configured for this listener".to_string())?
            .state()
    }
}

fn diff_to_proto(diff: RuntimeConfigDiff) -> proto::DiffRuntimeConfigResponse {
    proto::DiffRuntimeConfigResponse {
        has_actionable_changes: diff.has_actionable_changes,
        has_reload_applied_changes: diff.has_reload_applied_changes,
        has_restart_required_changes: diff.has_restart_required_changes,
        has_informational_changes: diff.has_informational_changes,
        has_any_changes: diff.has_any_changes,
        human_text: diff.human_text,
        diff_json: diff.diff_json,
    }
}

fn plan_status_to_proto(
    status: RuntimeConfigTransactionStatus,
) -> proto::ConfigTransactionPlanStatus {
    match status {
        RuntimeConfigTransactionStatus::Noop => proto::ConfigTransactionPlanStatus::Noop,
        RuntimeConfigTransactionStatus::Committable => {
            proto::ConfigTransactionPlanStatus::Committable
        }
        RuntimeConfigTransactionStatus::Rejected => proto::ConfigTransactionPlanStatus::Rejected,
    }
}

fn transaction_plan_to_proto(
    plan: RuntimeConfigTransactionPlan,
) -> proto::ConfigTransactionPlanResponse {
    proto::ConfigTransactionPlanResponse {
        status: plan_status_to_proto(plan.status).into(),
        runtime_snapshot_token: plan.runtime_snapshot_token,
        diff: Some(diff_to_proto(plan.diff)),
        supported_sections: plan.supported_sections,
        unsupported_sections: plan.unsupported_sections,
        restart_required_sections: plan.restart_required_sections,
        human_text: plan.human_text,
        update_group_impact: Some(update_group_impact_to_proto(plan.update_group_impact)),
    }
}

#[must_use]
pub fn update_group_impact_to_proto(
    plan: rustbgpd_rib::UpdateGroupImpactPlan,
) -> proto::UpdateGroupImpactPlan {
    let rollup = plan.rollup;
    proto::UpdateGroupImpactPlan {
        schema_version: plan.schema_version,
        entries: plan
            .entries
            .into_iter()
            .map(|row| proto::UpdateGroupFamilyImpact {
                peer: row.peer.to_string(),
                afi: u32::from(row.afi),
                safi: u32::from(row.safi),
                current: row.current.label(),
                candidate: row.candidate.label(),
                transition: row.transition,
                reason: row.reason,
                provenance: row.provenance,
                local_resync: row.local_resync,
                remote_route_refresh: row.remote_route_refresh,
            })
            .collect(),
        rollup: Some(proto::UpdateGroupImpactRollup {
            affected_peers: rollup.affected_peers,
            affected_families: rollup.affected_families,
            no_op: rollup.no_op,
            regroup: rollup.regroup,
            shared_migration: rollup.shared_migration,
            private_resync: rollup.private_resync,
            indeterminate: rollup.indeterminate,
            projected_shared_groups: rollup.projected_shared_groups,
            projected_private_views: rollup.projected_private_views,
            local_resyncs: rollup.local_resyncs,
            remote_route_refreshes: rollup.remote_route_refreshes,
        }),
        capacity_class: plan.capacity_class,
        capacity_basis: plan.capacity_basis,
    }
}

/// Give a config transaction status the reason its code stands for, unless the
/// failing check already named one.
pub(crate) fn transaction_status(status: Status) -> Status {
    use tonic::Code;
    if !status.details().is_empty() {
        return status;
    }
    match status.code() {
        // `OutOfRange` is a stream frame over the transport's message limit.
        Code::InvalidArgument | Code::NotFound | Code::OutOfRange => {
            ConfigErrorReason::InvalidRequest
        }
        Code::Unavailable | Code::DeadlineExceeded | Code::ResourceExhausted => {
            ConfigErrorReason::RetryLater
        }
        Code::FailedPrecondition | Code::Internal => ConfigErrorReason::OperatorRequired,
        Code::Aborted => ConfigErrorReason::OutcomeUnknown,
        Code::PermissionDenied | Code::Unauthenticated => ConfigErrorReason::AccessDenied,
        _ => return status,
    }
    .status(status)
}

/// Map a peer-manager plan error to a gRPC status. A runtime snapshot-token
/// mismatch is a stale-plan optimistic-concurrency failure
/// (`FAILED_PRECONDITION`) — consistent with the apply path — not a malformed
/// request. Candidate validation errors map to `INVALID_ARGUMENT`; internal
/// plan failures map to `INTERNAL`.
fn plan_error_to_status(error: RuntimeConfigTransactionPlanError) -> Status {
    match error {
        RuntimeConfigTransactionPlanError::StaleSnapshot { .. } => {
            ConfigErrorReason::Replan.status(Status::failed_precondition(error.message()))
        }
        RuntimeConfigTransactionPlanError::InvalidCandidate(message) => {
            Status::invalid_argument(message)
        }
        RuntimeConfigTransactionPlanError::Unavailable(message) => Status::unavailable(message),
        RuntimeConfigTransactionPlanError::Internal(message) => Status::internal(message),
    }
}

fn diff_error_to_status(error: RuntimeConfigDiffError) -> Status {
    match error {
        RuntimeConfigDiffError::InvalidCandidate(message) => Status::invalid_argument(message),
        RuntimeConfigDiffError::Internal(message) => Status::internal(message),
        RuntimeConfigDiffError::Unavailable(message) => Status::unavailable(message),
    }
}

#[tonic::async_trait]
impl proto::config_service_server::ConfigService for ConfigService {
    async fn diff_runtime_config(
        &self,
        request: Request<proto::DiffRuntimeConfigRequest>,
    ) -> Result<Response<proto::DiffRuntimeConfigResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        set_request_summary(
            &request,
            diff_runtime_config_summary(&request.get_ref().candidate_toml),
        );
        let operator_sources = crate::authz::CallerTier::is_operator(request.extensions());
        let candidate_toml = request.into_inner().candidate_toml;
        match request_peer_manager(
            &self.peer_mgr_tx,
            |reply| PeerManagerCommand::DiffRuntimeConfig {
                candidate_toml,
                operator_sources,
                reply,
            },
            "peer manager dropped config diff reply",
        )
        .await?
        {
            Ok(diff) => Ok(Response::new(diff_to_proto(diff))),
            Err(error) => Err(diff_error_to_status(error)),
        }
    }

    async fn plan_config_transaction(
        &self,
        request: Request<proto::PlanConfigTransactionRequest>,
    ) -> Result<Response<proto::ConfigTransactionPlanResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        set_request_summary(
            &request,
            plan_config_transaction_summary(
                &request.get_ref().candidate_toml,
                &request.get_ref().expected_runtime_snapshot_token,
            ),
        );
        let operator_sources = crate::authz::CallerTier::is_operator(request.extensions());
        let request = request.into_inner();
        let expected_runtime_snapshot_token = (!request.expected_runtime_snapshot_token.is_empty())
            .then_some(request.expected_runtime_snapshot_token);
        match request_peer_manager(
            &self.peer_mgr_tx,
            |reply| PeerManagerCommand::PlanConfigTransaction {
                candidate_toml: request.candidate_toml,
                expected_runtime_snapshot_token,
                verify_external_inputs: true,
                operator_sources,
                reply,
            },
            "peer manager dropped config transaction plan reply",
        )
        .await
        .map_err(transaction_status)?
        {
            Ok(plan) => Ok(Response::new(transaction_plan_to_proto(plan))),
            Err(error) => Err(transaction_status(plan_error_to_status(error))),
        }
    }

    async fn stream_plan_config_transaction(
        &self,
        request: Request<tonic::Streaming<proto::StreamPlanConfigTransactionRequest>>,
    ) -> Result<Response<proto::StreamPlanConfigTransactionResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        stream::stream_plan_config_transaction(
            self.resolved_stream_plan(),
            self.stream_plan_authenticated_transport,
            self.peer_mgr_tx.clone(),
            request,
        )
        .await
        .map_err(transaction_status)
    }

    async fn stream_apply_config_transaction(
        &self,
        request: Request<tonic::Streaming<proto::StreamApplyConfigTransactionRequest>>,
    ) -> Result<Response<proto::ConfigTransactionApplyResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        stream::apply::stream_apply_config_transaction(
            self.resolved_stream_plan(),
            self.stream_plan_authenticated_transport,
            self.transaction_apply.clone(),
            request,
        )
        .await
        .map_err(transaction_status)
    }

    async fn apply_config_transaction(
        &self,
        request: Request<proto::ApplyConfigTransactionRequest>,
    ) -> Result<Response<proto::ConfigTransactionApplyResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        set_request_summary(
            &request,
            apply_config_transaction_summary(
                &request.get_ref().candidate_toml,
                &request.get_ref().expected_runtime_snapshot_token,
                &request.get_ref().client_request_id,
                &request.get_ref().comment,
                &request.get_ref().confirm_id,
                request.get_ref().confirm_timeout_seconds,
            ),
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let request = request.into_inner();
        let Some(transaction_apply) = &self.transaction_apply else {
            return Err(transaction_status(Status::failed_precondition(
                "ConfigService.ApplyConfigTransaction executor is unavailable",
            )));
        };
        let (context, _attachment) = ConfigTransactionApplyContext::unary_with_principal(principal);
        transaction_apply(request, context)
            .await
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::into_status)
    }

    async fn confirm_config_transaction(
        &self,
        request: Request<proto::ConfirmConfigTransactionRequest>,
    ) -> Result<Response<proto::ConfirmConfigTransactionResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        set_request_summary(
            &request,
            confirm_config_transaction_summary(&request.get_ref().confirm_id),
        );
        let request = request.into_inner();
        let Some(transaction_confirm) = &self.transaction_confirm else {
            return Err(transaction_status(Status::failed_precondition(
                "ConfigService.ConfirmConfigTransaction executor is unavailable",
            )));
        };
        let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
        transaction_confirm(request, context)
            .await
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::into_status)
    }

    async fn abort_config_transaction(
        &self,
        request: Request<proto::AbortConfigTransactionRequest>,
    ) -> Result<Response<proto::AbortConfigTransactionResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        set_request_summary(
            &request,
            abort_config_transaction_summary(&request.get_ref().confirm_id),
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let request = request.into_inner();
        let Some(transaction_abort) = &self.transaction_abort else {
            return Err(transaction_status(Status::failed_precondition(
                "ConfigService.AbortConfigTransaction executor is unavailable",
            )));
        };
        let (context, _attachment) =
            OwnedRuntimeConfigRequestContext::unary_with_principal(principal);
        transaction_abort(request, context)
            .await
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::into_status)
    }

    async fn get_config_transaction_status(
        &self,
        request: Request<proto::GetConfigTransactionStatusRequest>,
    ) -> Result<Response<proto::ConfigTransactionStatusResponse>, Status> {
        set_request_summary(&request, get_config_transaction_status_summary());
        let request = request.into_inner();
        let Some(transaction_status) = &self.transaction_status else {
            return Err(Status::failed_precondition(
                "ConfigService.GetConfigTransactionStatus executor is unavailable",
            ));
        };
        transaction_status(request)
            .await
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::plain_status)
    }

    async fn get_last_sighup_reload(
        &self,
        request: Request<proto::GetLastSighupReloadRequest>,
    ) -> Result<Response<proto::GetLastSighupReloadResponse>, Status> {
        set_request_summary(&request, get_last_sighup_reload_summary());
        let Some(read) = &self.last_sighup_reload else {
            return Err(Status::failed_precondition(
                "ConfigService.GetLastSighupReload executor is unavailable",
            ));
        };
        let mut response = read();
        if response
            .record
            .as_ref()
            .is_some_and(|record| record.outcome == "complete")
        {
            response.convergence = Some(self.reload_convergence().await);
        }
        Ok(Response::new(response))
    }

    async fn list_config_history(
        &self,
        request: Request<proto::ListConfigHistoryRequest>,
    ) -> Result<Response<proto::ListConfigHistoryResponse>, Status> {
        set_request_summary(&request, list_config_history_summary());
        let request = request.into_inner();
        let Some(history_list) = &self.history_list else {
            return Err(Status::failed_precondition(
                "ConfigService.ListConfigHistory executor is unavailable",
            ));
        };
        history_list(request)
            .await
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::plain_status)
    }

    async fn preview_config_rollback(
        &self,
        request: Request<proto::PreviewConfigRollbackRequest>,
    ) -> Result<Response<proto::ConfigTransactionPlanResponse>, Status> {
        set_request_summary(
            &request,
            preview_config_rollback_summary(request.get_ref().index),
        );
        let request = request.into_inner();
        if request.index == 0 {
            return Err(transaction_status(Status::invalid_argument(
                "rollback preview index must be >= 1",
            )));
        }
        let preview = self
            .rollback_preview
            .as_ref()
            .ok_or_else(|| {
                Status::failed_precondition(
                    "ConfigService.PreviewConfigRollback executor is unavailable",
                )
            })
            .map_err(transaction_status)?;
        // Request-scoped read: timeout/cancellation abandons only diagnostic
        // work. It never enters the owned mutation or confirmation executor.
        tokio::time::timeout(CONFIG_OPERATION_TIMEOUT, preview(request))
            .await
            .map_err(|_| Status::deadline_exceeded("config rollback preview exceeded deadline"))
            .map_err(transaction_status)?
            .map(transaction_plan_to_proto)
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::into_status)
    }

    async fn rollback_config_transaction(
        &self,
        request: Request<proto::RollbackConfigTransactionRequest>,
    ) -> Result<Response<proto::ConfigTransactionApplyResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(transaction_status(status));
        }
        set_request_summary(
            &request,
            rollback_config_transaction_summary(
                request.get_ref().index,
                &request.get_ref().expected_runtime_snapshot_token,
                &request.get_ref().client_request_id,
                &request.get_ref().comment,
                &request.get_ref().confirm_id,
                request.get_ref().confirm_timeout_seconds,
            ),
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let request = request.into_inner();
        let Some(rollback) = &self.rollback else {
            return Err(transaction_status(Status::failed_precondition(
                "ConfigService.RollbackConfigTransaction executor is unavailable",
            )));
        };
        let (context, _attachment) =
            OwnedRuntimeConfigRequestContext::unary_with_principal(principal);
        rollback(request, context)
            .await
            .map(Response::new)
            .map_err(ConfigTransactionApplyError::into_status)
    }

    async fn get_effective_config(
        &self,
        request: Request<proto::GetEffectiveConfigRequest>,
    ) -> Result<Response<proto::GetEffectiveConfigResponse>, Status> {
        set_request_summary(&request, get_effective_config_summary());
        match request_peer_manager(
            &self.peer_mgr_tx,
            |reply| PeerManagerCommand::EffectiveRuntimeConfig { reply },
            "peer manager dropped effective config reply",
        )
        .await?
        {
            Ok(toml) => Ok(Response::new(proto::GetEffectiveConfigResponse { toml })),
            Err(error) => Err(Status::internal(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::time::Duration;

    use crate::audit::GrpcAuditHandle;
    use proto::config_service_server::ConfigService as _;

    #[derive(Clone)]
    struct DetachedHookProbe {
        started: mpsc::UnboundedSender<Arc<AtomicBool>>,
        release: Arc<tokio::sync::Semaphore>,
        continued: mpsc::UnboundedSender<()>,
    }

    impl DetachedHookProbe {
        fn hook<T: Default + Send + 'static>(
            &self,
            context: &OwnedRuntimeConfigRequestContext,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, ConfigTransactionApplyError>> + Send>,
        > {
            let attached = context.response_attached();
            let started = self.started.clone();
            let release = Arc::clone(&self.release);
            let continued = self.continued.clone();
            Box::pin(async move {
                tokio::spawn(async move {
                    assert!(attached.load(Ordering::Acquire));
                    started.send(Arc::clone(&attached)).unwrap();
                    release.acquire().await.unwrap().forget();
                    continued.send(()).unwrap();
                    Ok(T::default())
                })
                .await
                .unwrap()
            })
        }
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacyConfigHistoryEntry {
        #[prost(uint32, tag = "1")]
        index: u32,
        #[prost(uint64, tag = "2")]
        timestamp_unix_seconds: u64,
        #[prost(string, tag = "3")]
        sha256: String,
        #[prost(string, tag = "4")]
        summary: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct FrozenCurrentConfigHistoryEntry {
        #[prost(uint32, tag = "1")]
        index: u32,
        #[prost(uint64, tag = "2")]
        timestamp_unix_seconds: u64,
        #[prost(string, tag = "3")]
        sha256: String,
        #[prost(string, tag = "4")]
        summary: String,
        #[prost(string, tag = "5")]
        source_sha256: String,
        #[prost(enumeration = "proto::ConfigHistoryProvenanceStatus", tag = "6")]
        provenance_status: i32,
    }

    /// A completed reload reports `converging` with the RIB's pending peers
    /// and oldest age, `converged` once none remain, and `applied` while the
    /// RIB has not answered within the deadline. Other outcomes carry no
    /// convergence and send no RIB query.
    #[tokio::test(start_paused = true)]
    async fn last_sighup_reload_reports_live_outbound_convergence() {
        async fn status(
            outcome: &str,
            answer: Option<rustbgpd_rib::OutboundConvergence>,
        ) -> (Option<proto::SighupReloadConvergence>, bool) {
            let (peer_tx, _peer_rx) = mpsc::channel(1);
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let record = proto::SighupReloadRecord {
                outcome: outcome.to_string(),
                ..Default::default()
            };
            let svc = ConfigService::new(AuthTier::SensitiveRead, peer_tx)
                .with_last_sighup_reload(Some(Arc::new(move || {
                    proto::GetLastSighupReloadResponse {
                        record: Some(record.clone()),
                        convergence: None,
                    }
                })))
                .with_rib_query(rib_tx);
            let rib = tokio::spawn(async move {
                let Some(rustbgpd_rib::RibUpdate::QueryOutboundConvergence { reply }) =
                    rib_rx.recv().await
                else {
                    return false;
                };
                match answer {
                    Some(answer) => reply.send(answer).unwrap(),
                    // A RIB still busy: hold the reply past the deadline.
                    None => tokio::time::sleep(RELOAD_CONVERGENCE_TIMEOUT * 2).await,
                }
                true
            });
            let response = svc
                .get_last_sighup_reload(Request::new(proto::GetLastSighupReloadRequest {}))
                .await
                .unwrap()
                .into_inner();
            drop(svc);
            (response.convergence, rib.await.unwrap())
        }
        let converging = status(
            "complete",
            Some(rustbgpd_rib::OutboundConvergence {
                pending_peers: 2,
                oldest_pending_secs: 9,
            }),
        )
        .await;
        assert_eq!(
            converging,
            (
                Some(proto::SighupReloadConvergence {
                    state: "converging".to_string(),
                    pending_peers: 2,
                    oldest_pending_seconds: 9,
                }),
                true
            )
        );
        let converged = status(
            "complete",
            Some(rustbgpd_rib::OutboundConvergence::default()),
        )
        .await;
        assert_eq!(converged.0.unwrap().state, "converged");
        let started = tokio::time::Instant::now();
        let applied = status("complete", None).await;
        assert_eq!(applied.0.unwrap().state, "applied");
        assert!(started.elapsed() >= RELOAD_CONVERGENCE_TIMEOUT);
        for outcome in ["known_partial", "rejected_no_effect", "task_failed"] {
            assert_eq!(status(outcome, None).await, (None, false));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_config_actor_requests_are_bounded() {
        enum RequestKind {
            Diff,
            Plan,
            Effective,
        }

        for request_kind in [RequestKind::Diff, RequestKind::Plan, RequestKind::Effective] {
            let (tx, mut rx) = mpsc::channel(1);
            let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
            let request = tokio::spawn(async move {
                match request_kind {
                    RequestKind::Diff => svc
                        .diff_runtime_config(Request::new(proto::DiffRuntimeConfigRequest {
                            candidate_toml: "candidate".to_string(),
                        }))
                        .await
                        .map(|_| ()),
                    RequestKind::Plan => svc
                        .plan_config_transaction(Request::new(
                            proto::PlanConfigTransactionRequest {
                                candidate_toml: "candidate".to_string(),
                                expected_runtime_snapshot_token: String::new(),
                            },
                        ))
                        .await
                        .map(|_| ()),
                    RequestKind::Effective => svc
                        .get_effective_config(Request::new(proto::GetEffectiveConfigRequest {}))
                        .await
                        .map(|_| ()),
                }
            });

            let stalled_command = rx.recv().await.expect("request was not admitted");
            tokio::time::advance(Duration::from_mins(30) - Duration::from_secs(1)).await;
            assert!(!request.is_finished());
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(request.is_finished());

            let error = request.await.unwrap().unwrap_err();
            assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
            assert_eq!(error.message(), "config operation exceeded deadline");
            drop(stalled_command);
        }
    }

    #[test]
    fn config_history_wire_additions_are_backward_compatible() {
        // Red proof: moving any old field changes the legacy/current decode;
        // removing additive defaults changes the old-wire assertions below.
        let legacy = LegacyConfigHistoryEntry {
            index: 7,
            timestamp_unix_seconds: 1_787_000_000,
            sha256: "ab".repeat(32),
            summary: "asn 65001".to_string(),
        };
        let old_wire = legacy.encode_to_vec();
        let decoded = proto::ConfigHistoryEntry::decode(old_wire.as_slice()).unwrap();
        assert_eq!(decoded.index, 7);
        assert_eq!(decoded.timestamp_unix_seconds, 1_787_000_000);
        assert_eq!(decoded.sha256, "ab".repeat(32));
        assert_eq!(decoded.summary, "asn 65001");
        assert_eq!(decoded.source_sha256.len(), 0);
        assert_eq!(
            decoded.provenance_status,
            proto::ConfigHistoryProvenanceStatus::Unspecified as i32
        );
        // A row written before the principal field existed loads as unknown.
        assert_eq!(decoded.principal, None);

        let current = proto::ConfigHistoryEntry {
            index: 8,
            timestamp_unix_seconds: 1_787_000_001,
            sha256: "cd".repeat(32),
            summary: "asn 65002".to_string(),
            source_sha256: "ef".repeat(32),
            normalized_toml_bytes: 0,
            metadata_only_reason: String::new(),
            provenance_status: proto::ConfigHistoryProvenanceStatus::Recorded.into(),
            principal: Some("ops.example".to_string()),
        };
        let decoded_current =
            proto::ConfigHistoryEntry::decode(current.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_current.principal.as_deref(), Some("ops.example"));
        // Boot and automatic rollback have no caller. An owner-only socket
        // RPC, in contrast, has the named principal `local-operator`.
        let local = proto::ConfigHistoryEntry {
            principal: Some(String::new()),
            ..Default::default()
        };
        let decoded_local =
            proto::ConfigHistoryEntry::decode(local.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_local.principal.as_deref(), Some(""));
        let decoded_by_legacy =
            LegacyConfigHistoryEntry::decode(current.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_by_legacy.index, 8);
        assert_eq!(decoded_by_legacy.timestamp_unix_seconds, 1_787_000_001);
        assert_eq!(decoded_by_legacy.sha256, "cd".repeat(32));
        assert_eq!(decoded_by_legacy.summary, "asn 65002");

        // Red proof: changing source_sha256 from tag 5 or provenance_status
        // from tag 6 leaves the corresponding frozen field at its default.
        let frozen =
            FrozenCurrentConfigHistoryEntry::decode(current.encode_to_vec().as_slice()).unwrap();
        assert_eq!(frozen.source_sha256, "ef".repeat(32));
        assert_eq!(
            frozen.provenance_status,
            proto::ConfigHistoryProvenanceStatus::Recorded as i32
        );
    }

    #[test]
    fn metadata_history_wire_additions_preserve_old_fields_and_unknown_status() {
        use prost::Message as _;
        let entry = proto::ConfigHistoryEntry {
            index: 1,
            sha256: "ab".repeat(32),
            source_sha256: "cd".repeat(32),
            provenance_status: proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32,
            normalized_toml_bytes: 10 * 1024 * 1024 + 1,
            metadata_only_reason: "normalized_toml_exceeds_v2_payload_limit".into(),
            ..Default::default()
        };
        assert_eq!(entry.provenance_status, 4);
        let bytes = entry.encode_to_vec();
        assert_eq!(
            proto::ConfigHistoryEntry::decode(bytes.as_slice()).unwrap(),
            entry
        );
        let frozen = FrozenCurrentConfigHistoryEntry::decode(bytes.as_slice()).unwrap();
        assert_eq!(frozen.index, 1);
        assert_eq!(frozen.sha256, entry.sha256);
        assert_eq!(frozen.source_sha256, entry.source_sha256);
        assert_eq!(frozen.provenance_status, 4);
        // Exact wire tags of the additive fields; the frozen v2 message above
        // deliberately stays unchanged and ignores them.
        assert!(
            bytes
                .windows(5)
                .any(|window| window == [0x38, 0x81, 0x80, 0x80, 0x05])
        );
        assert!(bytes.windows(2).any(|window| window == [0x42, 0x28]));
    }

    #[test]
    fn config_history_provenance_discriminants_are_stable() {
        // Red proof: renumbering any enum value changes its literal assertion.
        assert_eq!(proto::ConfigHistoryProvenanceStatus::Unspecified as i32, 0);
        assert_eq!(proto::ConfigHistoryProvenanceStatus::Recorded as i32, 1);
        // 2 is reserved: the retired LEGACY_TOML_ONLY value never decodes.
        assert!(proto::ConfigHistoryProvenanceStatus::try_from(2).is_err());
        assert_eq!(proto::ConfigHistoryProvenanceStatus::Unreadable as i32, 3);
        assert_eq!(proto::ConfigHistoryProvenanceStatus::MetadataOnly as i32, 4);
        // Red proof: reverting any raw proto symbol to an unprefixed spelling
        // changes the generated as_str_name value and fails this assertion.
        assert_eq!(
            [
                proto::ConfigHistoryProvenanceStatus::Unspecified.as_str_name(),
                proto::ConfigHistoryProvenanceStatus::Recorded.as_str_name(),
                proto::ConfigHistoryProvenanceStatus::Unreadable.as_str_name(),
                proto::ConfigHistoryProvenanceStatus::MetadataOnly.as_str_name(),
            ],
            [
                "CONFIG_HISTORY_PROVENANCE_STATUS_UNSPECIFIED",
                "CONFIG_HISTORY_PROVENANCE_STATUS_RECORDED",
                "CONFIG_HISTORY_PROVENANCE_STATUS_UNREADABLE",
                "CONFIG_HISTORY_PROVENANCE_STATUS_METADATA_ONLY",
            ]
        );
    }

    /// Only a caller whose effective tier is `operator_only` may name new
    /// external source paths; a lower or missing tier stays confined.
    #[tokio::test]
    async fn diff_and_plan_mark_operator_callers_for_source_paths() {
        use crate::authz::{AuthTier, CallerTier};

        for (tier, operator) in [
            (None, false),
            (Some(AuthTier::SensitiveRead), false),
            (Some(AuthTier::Mutating), false),
            (Some(AuthTier::OperatorOnly), true),
        ] {
            let (tx, mut rx) = mpsc::channel(2);
            let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
            let server = tokio::spawn(async move {
                let Some(PeerManagerCommand::DiffRuntimeConfig {
                    operator_sources,
                    reply,
                    ..
                }) = rx.recv().await
                else {
                    panic!("expected DiffRuntimeConfig command");
                };
                let _ = reply.send(Err(RuntimeConfigDiffError::InvalidCandidate(
                    "refused".to_string(),
                )));
                let Some(PeerManagerCommand::PlanConfigTransaction {
                    operator_sources: plan_operator_sources,
                    reply,
                    ..
                }) = rx.recv().await
                else {
                    panic!("expected PlanConfigTransaction command");
                };
                let _ = reply.send(Err(RuntimeConfigTransactionPlanError::InvalidCandidate(
                    "refused".to_string(),
                )));
                (operator_sources, plan_operator_sources)
            });
            let mut diff = Request::new(proto::DiffRuntimeConfigRequest::default());
            let mut plan = Request::new(proto::PlanConfigTransactionRequest::default());
            if let Some(tier) = tier {
                diff.extensions_mut().insert(CallerTier(tier));
                plan.extensions_mut().insert(CallerTier(tier));
            }
            assert!(svc.diff_runtime_config(diff).await.is_err());
            assert!(svc.plan_config_transaction(plan).await.is_err());
            assert_eq!(server.await.unwrap(), (operator, operator), "{tier:?}");
        }
    }

    #[tokio::test]
    async fn diff_runtime_config_forwards_candidate_to_peer_manager() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        let server = tokio::spawn(async move {
            let Some(PeerManagerCommand::DiffRuntimeConfig {
                candidate_toml,
                operator_sources: false,
                reply,
            }) = rx.recv().await
            else {
                panic!("expected DiffRuntimeConfig command");
            };
            assert_eq!(
                candidate_toml,
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n"
            );
            let _ = reply.send(Ok(RuntimeConfigDiff {
                has_actionable_changes: true,
                has_reload_applied_changes: false,
                has_restart_required_changes: true,
                has_informational_changes: false,
                has_any_changes: true,
                human_text: "Restart-required changes:\n".to_string(),
                diff_json: "{\"has_any_changes\":true}".to_string(),
            }));
        });

        let resp = svc
            .diff_runtime_config(Request::new(proto::DiffRuntimeConfigRequest {
                candidate_toml: "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        server.await.unwrap();
        assert!(resp.has_actionable_changes);
        assert!(resp.has_restart_required_changes);
        assert_eq!(resp.human_text, "Restart-required changes:\n");
        assert_eq!(resp.diff_json, "{\"has_any_changes\":true}");
    }

    #[tokio::test]
    async fn get_effective_config_returns_peer_manager_toml() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        let server = tokio::spawn(async move {
            let Some(PeerManagerCommand::EffectiveRuntimeConfig { reply }) = rx.recv().await else {
                panic!("expected EffectiveRuntimeConfig command");
            };
            let _ = reply.send(Ok(
                "[global]\nasn = 65001\nhold_time = 90\nrouter_id = \"10.0.0.1\"\n".to_string(),
            ));
        });

        let resp = svc
            .get_effective_config(Request::new(proto::GetEffectiveConfigRequest {}))
            .await
            .unwrap()
            .into_inner();

        server.await.unwrap();
        assert_eq!(
            resp.toml,
            "[global]\nasn = 65001\nhold_time = 90\nrouter_id = \"10.0.0.1\"\n"
        );
    }

    #[tokio::test]
    async fn get_effective_config_maps_serialization_failure_to_internal() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::EffectiveRuntimeConfig { reply }) = rx.recv().await else {
                panic!("expected EffectiveRuntimeConfig command");
            };
            let _ = reply.send(Err("failed to serialize effective config".to_string()));
        });

        let err = svc
            .get_effective_config(Request::new(proto::GetEffectiveConfigRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Internal);
    }

    fn sample_runtime_diff() -> RuntimeConfigDiff {
        RuntimeConfigDiff {
            has_actionable_changes: true,
            has_reload_applied_changes: true,
            has_restart_required_changes: false,
            has_informational_changes: false,
            has_any_changes: true,
            human_text: "Reload-applied changes:\n".to_string(),
            diff_json: "{\"has_any_changes\":true}".to_string(),
        }
    }

    #[test]
    fn plan_response_uses_the_canonical_impact_projection() {
        let impact = rustbgpd_rib::UpdateGroupImpactPlan {
            schema_version: 1,
            capacity_class: "fully_shared".to_string(),
            capacity_basis: "fixture".to_string(),
            ..rustbgpd_rib::UpdateGroupImpactPlan::default()
        };
        let expected = update_group_impact_to_proto(impact.clone());
        let plan = RuntimeConfigTransactionPlan {
            status: RuntimeConfigTransactionStatus::Committable,
            runtime_snapshot_token: "before".to_string(),
            post_commit_runtime_snapshot_token: "after".to_string(),
            committed_candidate: Some(crate::peer_types::RuntimeConfigTransactionCandidate::new(
                "tcp_ao_key = \"transaction-secret\"".to_string(),
            )),
            diff: sample_runtime_diff(),
            generation: false,
            supported_sections: vec!["[policy]".to_string()],
            unsupported_sections: vec![],
            restart_required_sections: vec![],
            human_text: String::new(),
            update_group_impact: impact,
        };
        let debug = format!("{plan:?}");
        assert!(!debug.contains("transaction-secret") && debug.contains("<redacted>"));
        let response = transaction_plan_to_proto(plan);
        assert_eq!(response.update_group_impact, Some(expected));
    }

    #[tokio::test]
    async fn plan_config_transaction_forwards_candidate_and_token() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        let server = tokio::spawn(async move {
            let Some(PeerManagerCommand::PlanConfigTransaction {
                candidate_toml,
                expected_runtime_snapshot_token,
                verify_external_inputs: true,
                operator_sources: false,
                reply,
            }) = rx.recv().await
            else {
                panic!("expected PlanConfigTransaction command");
            };
            assert_eq!(candidate_toml, "candidate");
            assert_eq!(
                expected_runtime_snapshot_token.as_deref(),
                Some("kv1:abc:9")
            );
            let _ = reply.send(Ok(RuntimeConfigTransactionPlan {
                status: RuntimeConfigTransactionStatus::Committable,
                runtime_snapshot_token: "kv1:abc:9".to_string(),
                post_commit_runtime_snapshot_token: "kv1:def:10".to_string(),
                committed_candidate: None,
                diff: sample_runtime_diff(),
                generation: false,
                supported_sections: vec!["[[fib_tables]]".to_string()],
                unsupported_sections: Vec::new(),
                restart_required_sections: Vec::new(),
                human_text: "Config transaction is committable by v1.\n".to_string(),
                update_group_impact: rustbgpd_rib::UpdateGroupImpactPlan::default(),
            }));
        });

        let resp = svc
            .plan_config_transaction(Request::new(proto::PlanConfigTransactionRequest {
                candidate_toml: "candidate".to_string(),
                expected_runtime_snapshot_token: "kv1:abc:9".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();

        server.await.unwrap();
        assert_eq!(
            resp.status,
            proto::ConfigTransactionPlanStatus::Committable as i32
        );
        assert_eq!(resp.runtime_snapshot_token, "kv1:abc:9");
        assert_eq!(resp.supported_sections, vec!["[[fib_tables]]"]);
        assert!(resp.diff.unwrap().has_actionable_changes);
    }

    #[tokio::test]
    async fn plan_config_transaction_maps_token_mismatch_to_failed_precondition() {
        // A stale expected token is an optimistic-concurrency failure, not a
        // malformed request — same mapping as the apply path.
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::PlanConfigTransaction { reply, .. }) = rx.recv().await
            else {
                panic!("expected PlanConfigTransaction command");
            };
            let _ = reply.send(Err(RuntimeConfigTransactionPlanError::StaleSnapshot {
                expected: "stale".to_string(),
                current: "kv1:abc:9".to_string(),
            }));
        });

        let err = svc
            .plan_config_transaction(Request::new(proto::PlanConfigTransactionRequest {
                candidate_toml: "candidate".to_string(),
                expected_runtime_snapshot_token: "stale".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("runtime config snapshot changed"));
        assert!(err.message().ends_with("; plan again"));
    }

    #[tokio::test]
    async fn plan_config_transaction_maps_validation_error_to_invalid_argument() {
        // A candidate validation error (not a token race) stays InvalidArgument.
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::PlanConfigTransaction { reply, .. }) = rx.recv().await
            else {
                panic!("expected PlanConfigTransaction command");
            };
            let _ = reply.send(Err(RuntimeConfigTransactionPlanError::InvalidCandidate(
                "invalid candidate: unknown field `bogus`".to_string(),
            )));
        });

        let err = svc
            .plan_config_transaction(Request::new(proto::PlanConfigTransactionRequest {
                candidate_toml: "candidate".to_string(),
                expected_runtime_snapshot_token: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn plan_config_transaction_audit_summary_redacts_candidate_toml() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::PlanConfigTransaction { reply, .. }) = rx.recv().await
            else {
                panic!("expected PlanConfigTransaction command");
            };
            let _ = reply.send(Ok(RuntimeConfigTransactionPlan {
                status: RuntimeConfigTransactionStatus::Noop,
                runtime_snapshot_token: "kv1:abc:9".to_string(),
                post_commit_runtime_snapshot_token: "kv1:abc:9".to_string(),
                committed_candidate: None,
                diff: RuntimeConfigDiff {
                    has_actionable_changes: false,
                    has_reload_applied_changes: false,
                    has_restart_required_changes: false,
                    has_informational_changes: false,
                    has_any_changes: false,
                    human_text: String::new(),
                    diff_json: "{}".to_string(),
                },
                generation: false,
                supported_sections: Vec::new(),
                unsupported_sections: Vec::new(),
                restart_required_sections: Vec::new(),
                human_text: "No changes.\n".to_string(),
                update_group_impact: rustbgpd_rib::UpdateGroupImpactPlan::default(),
            }));
        });

        let audit_handle = GrpcAuditHandle::default();
        let mut request = Request::new(proto::PlanConfigTransactionRequest {
            candidate_toml: "[global]\nmd5_password = \"secret\"\n".to_string(),
            expected_runtime_snapshot_token: "kv1:abc:9".to_string(),
        });
        request.extensions_mut().insert(audit_handle.clone());

        svc.plan_config_transaction(request).await.unwrap();

        let summary = audit_handle.summary().expect("audit summary missing");
        assert!(summary.as_str().contains("candidate_toml=<redacted>"));
        assert!(
            summary
                .as_str()
                .contains("expected_runtime_snapshot_token_present=true")
        );
        assert!(!summary.as_str().contains("secret"));
    }

    #[tokio::test]
    async fn apply_config_transaction_without_hook_fails_closed_but_audited() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        let audit_handle = GrpcAuditHandle::default();
        let mut request = Request::new(proto::ApplyConfigTransactionRequest {
            candidate_toml: "[global]\nmd5_password = \"secret\"\n".to_string(),
            expected_runtime_snapshot_token: "kv1:abc:9".to_string(),
            client_request_id: "deploy-42".to_string(),
            comment: "contains sensitive context".to_string(),
            confirm_id: String::new(),
            confirm_timeout_seconds: 0,
        });
        request.extensions_mut().insert(audit_handle.clone());

        let err = svc.apply_config_transaction(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let summary = audit_handle.summary().expect("audit summary missing");
        assert!(summary.as_str().contains("candidate_toml=<redacted>"));
        assert!(summary.as_str().contains("client_request_id=deploy-42"));
        assert!(summary.as_str().contains("comment_present=true"));
        assert!(!summary.as_str().contains("secret"));
        assert!(!summary.as_str().contains("sensitive context"));
    }

    #[tokio::test]
    async fn apply_config_transaction_forwards_to_hook() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx).with_transaction_hooks(
            Some(Arc::new(|request, _context| {
                Box::pin(async move {
                    assert_eq!(request.candidate_toml, "candidate");
                    assert_eq!(request.expected_runtime_snapshot_token, "kv1:abc:9");
                    assert_eq!(request.client_request_id, "deploy-42");
                    assert_eq!(request.comment, "change note");
                    assert_eq!(request.confirm_id.len(), 0);
                    assert_eq!(request.confirm_timeout_seconds, 0);
                    Ok(proto::ConfigTransactionApplyResponse {
                        status: proto::ConfigTransactionPlanStatus::Committable.into(),
                        runtime_snapshot_token: "kv1:def:10".to_string(),
                        committed_sections: vec!["[[fib_tables]]".to_string()],
                        human_text: "Committed [[fib_tables]] transaction.\n".to_string(),
                        confirmation: None,
                        update_group_impact: None,
                    })
                })
            })),
            None,
            None,
            None,
            None,
            None,
        );

        let resp = svc
            .apply_config_transaction(Request::new(proto::ApplyConfigTransactionRequest {
                candidate_toml: "candidate".to_string(),
                expected_runtime_snapshot_token: "kv1:abc:9".to_string(),
                client_request_id: "deploy-42".to_string(),
                comment: "change note".to_string(),
                confirm_id: String::new(),
                confirm_timeout_seconds: 0,
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            resp.status,
            proto::ConfigTransactionPlanStatus::Committable as i32
        );
        assert_eq!(resp.runtime_snapshot_token, "kv1:def:10");
        assert_eq!(resp.committed_sections, vec!["[[fib_tables]]"]);
    }

    #[tokio::test]
    async fn confirmed_transaction_control_hooks_forward_requests() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx).with_transaction_hooks(
            None,
            Some(Arc::new(|request, context| {
                Box::pin(async move {
                    assert!(
                        context
                            .response_attached()
                            .load(std::sync::atomic::Ordering::Acquire)
                    );
                    assert_eq!(request.confirm_id, "deploy-42");
                    Ok(proto::ConfirmConfigTransactionResponse {
                        confirmation: Some(proto::ConfigTransactionConfirmation {
                            status: proto::ConfigTransactionConfirmationStatus::Confirmed.into(),
                            confirm_id: request.confirm_id,
                            timeout_seconds: 60,
                            deadline_unix_seconds: 123,
                            committed_sections: vec!["[[neighbors]] modify".to_string()],
                            runtime_snapshot_token: "kv1:def:10".to_string(),
                            human_text: "confirmed".to_string(),
                        }),
                        human_text: "confirmed\n".to_string(),
                    })
                })
            })),
            Some(Arc::new(|request, context| {
                Box::pin(async move {
                    assert!(
                        context
                            .response_attached()
                            .load(std::sync::atomic::Ordering::Acquire)
                    );
                    assert_eq!(request.confirm_id, "deploy-42");
                    Ok(proto::AbortConfigTransactionResponse {
                        confirmation: Some(proto::ConfigTransactionConfirmation {
                            status: proto::ConfigTransactionConfirmationStatus::Aborted.into(),
                            confirm_id: request.confirm_id,
                            timeout_seconds: 60,
                            deadline_unix_seconds: 123,
                            committed_sections: vec!["[[neighbors]] modify".to_string()],
                            runtime_snapshot_token: "kv1:rollback:11".to_string(),
                            human_text: "aborted".to_string(),
                        }),
                        runtime_snapshot_token: "kv1:rollback:11".to_string(),
                        human_text: "aborted\n".to_string(),
                    })
                })
            })),
            Some(Arc::new(|_request| {
                Box::pin(async move {
                    Ok(proto::ConfigTransactionStatusResponse {
                        confirmation: Some(proto::ConfigTransactionConfirmation {
                            status: proto::ConfigTransactionConfirmationStatus::Pending.into(),
                            confirm_id: "deploy-42".to_string(),
                            timeout_seconds: 60,
                            deadline_unix_seconds: 123,
                            committed_sections: vec!["[[neighbors]] modify".to_string()],
                            runtime_snapshot_token: "kv1:def:10".to_string(),
                            human_text: "pending".to_string(),
                        }),
                        human_text: "pending\n".to_string(),
                    })
                })
            })),
            None,
            None,
        );

        let confirmed = svc
            .confirm_config_transaction(Request::new(proto::ConfirmConfigTransactionRequest {
                confirm_id: "deploy-42".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            confirmed.confirmation.unwrap().status,
            proto::ConfigTransactionConfirmationStatus::Confirmed as i32
        );

        let aborted = svc
            .abort_config_transaction(Request::new(proto::AbortConfigTransactionRequest {
                confirm_id: "deploy-42".to_string(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(aborted.runtime_snapshot_token, "kv1:rollback:11");

        let status = svc
            .get_config_transaction_status(Request::new(
                proto::GetConfigTransactionStatusRequest {},
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            status.confirmation.unwrap().status,
            proto::ConfigTransactionConfirmationStatus::Pending as i32
        );
    }

    #[tokio::test]
    async fn unary_control_cancellation_detaches_but_does_not_cancel_daemon_hooks() {
        let (started, mut started_rx) = mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (continued, mut continued_rx) = mpsc::unbounded_channel();
        let probe = DetachedHookProbe {
            started,
            release: Arc::clone(&release),
            continued,
        };
        let (tx, _rx) = mpsc::channel(1);
        let svc = Arc::new(
            ConfigService::new(AuthTier::OperatorOnly, tx).with_transaction_hooks(
                None,
                Some(Arc::new({
                    let probe = probe.clone();
                    move |_, context| {
                        probe.hook::<proto::ConfirmConfigTransactionResponse>(&context)
                    }
                })),
                Some(Arc::new({
                    let probe = probe.clone();
                    move |_, context| probe.hook::<proto::AbortConfigTransactionResponse>(&context)
                })),
                None,
                None,
                Some(Arc::new(move |_, context| {
                    probe.hook::<proto::ConfigTransactionApplyResponse>(&context)
                })),
            ),
        );

        macro_rules! assert_detached {
            ($method:ident, $request:expr) => {{
                let svc = Arc::clone(&svc);
                let rpc =
                    tokio::spawn(
                        async move { svc.$method(Request::new($request)).await.map(|_| ()) },
                    );
                let attached = started_rx.recv().await.unwrap();
                assert!(attached.load(Ordering::Acquire));
                rpc.abort();
                assert!(rpc.await.unwrap_err().is_cancelled());
                assert!(!attached.load(Ordering::Acquire));
                release.add_permits(1);
                continued_rx.recv().await.unwrap();
            }};
        }
        let confirm = proto::ConfirmConfigTransactionRequest::default();
        let abort = proto::AbortConfigTransactionRequest::default();
        let rollback = proto::RollbackConfigTransactionRequest::default();
        assert_detached!(confirm_config_transaction, confirm);
        assert_detached!(abort_config_transaction, abort);
        assert_detached!(rollback_config_transaction, rollback);
    }

    #[tokio::test]
    async fn confirmed_transaction_control_hooks_fail_closed_without_executor() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);

        let err = svc
            .confirm_config_transaction(Request::new(proto::ConfirmConfigTransactionRequest {
                confirm_id: "deploy-42".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        let err = svc
            .abort_config_transaction(Request::new(proto::AbortConfigTransactionRequest {
                confirm_id: "deploy-42".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        let err = svc
            .get_config_transaction_status(Request::new(
                proto::GetConfigTransactionStatusRequest {},
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn rollback_preview_is_read_only_and_uses_redacted_plan_response() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::SensitiveRead, tx).with_rollback_preview(Some(
            Arc::new(|request| {
                Box::pin(async move {
                    assert_eq!(request.index, 2);
                    Ok(RuntimeConfigTransactionPlan {
                        status: RuntimeConfigTransactionStatus::Committable,
                        runtime_snapshot_token: "as-of-token".into(),
                        post_commit_runtime_snapshot_token: "future-token".into(),
                        committed_candidate: Some(
                            crate::peer_types::RuntimeConfigTransactionCandidate::new(
                                "tcp_ao_key = \"retained-secret\"".into(),
                            ),
                        ),
                        diff: sample_runtime_diff(),
                        generation: false,
                        supported_sections: vec!["[policy]".into()],
                        unsupported_sections: Vec::new(),
                        restart_required_sections: Vec::new(),
                        human_text: "Config transaction is committable.".into(),
                        update_group_impact: rustbgpd_rib::UpdateGroupImpactPlan::default(),
                    })
                })
            }),
        ));
        let response = svc
            .preview_config_rollback(Request::new(proto::PreviewConfigRollbackRequest {
                index: 2,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            response.status,
            proto::ConfigTransactionPlanStatus::Committable as i32
        );
        assert_eq!(response.runtime_snapshot_token, "as-of-token");
        assert_eq!(response.supported_sections, vec!["[policy]"]);
        assert!(!format!("{response:?}").contains("retained-secret"));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(
            svc.preview_config_rollback(Request::new(proto::PreviewConfigRollbackRequest {
                index: 0
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn rollback_preview_fails_closed_without_hook_or_on_unavailable_history() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        assert_eq!(
            svc.preview_config_rollback(Request::new(proto::PreviewConfigRollbackRequest {
                index: 1
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::FailedPrecondition
        );
        let svc = svc.with_rollback_preview(Some(Arc::new(|_| {
            Box::pin(async {
                Err(ConfigTransactionApplyError::FailedPrecondition(
                    "metadata-only history row".into(),
                ))
            })
        })));
        let error = svc
            .preview_config_rollback(Request::new(proto::PreviewConfigRollbackRequest {
                index: 1,
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(error.message(), "metadata-only history row");
    }

    #[tokio::test(start_paused = true)]
    async fn rollback_preview_timeout_and_cancellation_drop_read_future() {
        for cancel in [false, true] {
            let (tx, _rx) = mpsc::channel(1);
            let (started_tx, mut started_rx) = mpsc::channel(1);
            let svc = ConfigService::new(AuthTier::OperatorOnly, tx).with_rollback_preview(Some(
                Arc::new(move |_| {
                    let started = started_tx.clone();
                    Box::pin(async move {
                        let (reply, receiver) = tokio::sync::oneshot::channel::<()>();
                        started.send(reply).await.unwrap();
                        receiver.await.unwrap();
                        unreachable!("stalled read must be dropped")
                    })
                }),
            ));
            let task = tokio::spawn(async move {
                svc.preview_config_rollback(Request::new(proto::PreviewConfigRollbackRequest {
                    index: 1,
                }))
                .await
            });
            let mut reply = started_rx.recv().await.unwrap();
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                tokio::time::advance(
                    CONFIG_OPERATION_TIMEOUT
                        .checked_sub(Duration::from_secs(1))
                        .unwrap(),
                )
                .await;
                assert!(!task.is_finished());
                tokio::time::advance(Duration::from_secs(1)).await;
                let error = task.await.unwrap().unwrap_err();
                assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
            }
            reply.closed().await;
        }
    }

    #[tokio::test]
    async fn history_and_rollback_hooks_forward_requests() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx).with_transaction_hooks(
            None,
            None,
            None,
            None,
            Some(Arc::new(|_request| {
                Box::pin(async move {
                    Ok(proto::ListConfigHistoryResponse {
                        entries: vec![proto::ConfigHistoryEntry {
                            index: 0,
                            timestamp_unix_seconds: 1_787_000_000,
                            sha256: "ab".repeat(32),
                            summary: "asn 65001, 2 neighbor(s)".to_string(),
                            source_sha256: String::new(),
                            normalized_toml_bytes: 0,
                            metadata_only_reason: String::new(),
                            provenance_status: proto::ConfigHistoryProvenanceStatus::Recorded
                                .into(),
                            principal: Some("ops.example".to_string()),
                        }],
                        human_text: "1 applied config(s) retained.\n".to_string(),
                    })
                })
            })),
            Some(Arc::new(
                |request: proto::RollbackConfigTransactionRequest, context| {
                    Box::pin(async move {
                        assert!(
                            context
                                .response_attached()
                                .load(std::sync::atomic::Ordering::Acquire)
                        );
                        assert!(context.principal().is_none());
                        assert_eq!(request.index, 2);
                        assert_eq!(request.confirm_id, "rollback-1");
                        Ok(proto::ConfigTransactionApplyResponse {
                            status: proto::ConfigTransactionPlanStatus::Committable.into(),
                            runtime_snapshot_token: "kv1:rolledback:3".to_string(),
                            committed_sections: vec!["[[neighbors]] modify".to_string()],
                            human_text: "Rolled back to applied config 2.\n".to_string(),
                            confirmation: None,
                            update_group_impact: None,
                        })
                    })
                },
            )),
        );

        let history = svc
            .list_config_history(Request::new(proto::ListConfigHistoryRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(history.entries.len(), 1);
        assert_eq!(history.entries[0].sha256, "ab".repeat(32));

        let rolled_back = svc
            .rollback_config_transaction(Request::new(proto::RollbackConfigTransactionRequest {
                index: 2,
                expected_runtime_snapshot_token: String::new(),
                client_request_id: String::new(),
                comment: String::new(),
                confirm_id: "rollback-1".to_string(),
                confirm_timeout_seconds: 60,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(rolled_back.runtime_snapshot_token, "kv1:rolledback:3");
    }

    #[tokio::test]
    async fn config_mutation_hooks_receive_the_authorizing_principal() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx).with_transaction_hooks(
            Some(Arc::new(|_, context| {
                Box::pin(async move {
                    assert_eq!(
                        context.request_context().principal().map(AsRef::as_ref),
                        Some("ops.example")
                    );
                    Ok(proto::ConfigTransactionApplyResponse::default())
                })
            })),
            None,
            Some(Arc::new(|_, context| {
                Box::pin(async move {
                    assert_eq!(context.principal().map(AsRef::as_ref), Some("ops.example"));
                    Ok(proto::AbortConfigTransactionResponse::default())
                })
            })),
            None,
            None,
            Some(Arc::new(|_, context| {
                Box::pin(async move {
                    assert_eq!(context.principal().map(AsRef::as_ref), Some("ops.example"));
                    Ok(proto::ConfigTransactionApplyResponse::default())
                })
            })),
        );

        let mut apply = Request::new(proto::ApplyConfigTransactionRequest {
            client_request_id: "deploy-1".to_string(),
            ..Default::default()
        });
        apply
            .extensions_mut()
            .insert(ResolvedPrincipal::new("ops.example"));
        svc.apply_config_transaction(apply).await.unwrap();

        let mut abort = Request::new(proto::AbortConfigTransactionRequest {
            confirm_id: "deploy-1".to_string(),
        });
        abort
            .extensions_mut()
            .insert(ResolvedPrincipal::new("ops.example"));
        svc.abort_config_transaction(abort).await.unwrap();

        let mut rollback = Request::new(proto::RollbackConfigTransactionRequest {
            index: 1,
            ..Default::default()
        });
        rollback
            .extensions_mut()
            .insert(ResolvedPrincipal::new("ops.example"));
        svc.rollback_config_transaction(rollback).await.unwrap();
    }

    #[tokio::test]
    async fn history_and_rollback_fail_closed_without_executor() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);

        let err = svc
            .list_config_history(Request::new(proto::ListConfigHistoryRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        let err = svc
            .rollback_config_transaction(Request::new(proto::RollbackConfigTransactionRequest {
                index: 1,
                expected_runtime_snapshot_token: String::new(),
                client_request_id: String::new(),
                comment: String::new(),
                confirm_id: String::new(),
                confirm_timeout_seconds: 0,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    type CountingHook<Request, Context, Reply> = Arc<
        dyn Fn(
                Request,
                Context,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<Reply, ConfigTransactionApplyError>>
                        + Send,
                >,
            > + Send
            + Sync,
    >;

    fn counting_hook<Request, Context, Reply: Default + Send + 'static>(
        calls: &Arc<AtomicUsize>,
    ) -> CountingHook<Request, Context, Reply> {
        let calls = Arc::clone(calls);
        Arc::new(move |_request, _context| {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Reply::default()) })
        })
    }

    /// Diff and plan compare candidate TOML with live secrets, so a read-only
    /// service refuses them in the handler, behind the tower layer, before
    /// the peer manager sees a command.
    #[tokio::test(start_paused = true)]
    async fn read_only_service_rejects_config_diff_and_plan() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::SensitiveRead, tx);
        let results = [
            svc.diff_runtime_config(Request::new(proto::DiffRuntimeConfigRequest::default()))
                .await
                .map(drop),
            svc.plan_config_transaction(Request::new(
                proto::PlanConfigTransactionRequest::default(),
            ))
            .await
            .map(drop),
        ];
        for result in results {
            assert_eq!(result.unwrap_err().code(), tonic::Code::PermissionDenied);
        }
        assert!(
            rx.try_recv().is_err(),
            "no command reaches the peer manager"
        );
    }

    /// The handler refuses every transaction mutation on a read-only service
    /// without the tower layer, and never reaches an executor; reads stay open.
    #[tokio::test]
    async fn read_only_service_rejects_transaction_mutations_before_executors() {
        let (tx, _rx) = mpsc::channel(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let svc = ConfigService::new(AuthTier::SensitiveRead, tx).with_transaction_hooks(
            Some(counting_hook(&calls)),
            Some(counting_hook(&calls)),
            Some(counting_hook(&calls)),
            None,
            Some(Arc::new(|_request| {
                Box::pin(async { Ok(proto::ListConfigHistoryResponse::default()) })
            })),
            Some(counting_hook(&calls)),
        );

        let results = [
            svc.apply_config_transaction(Request::new(
                proto::ApplyConfigTransactionRequest::default(),
            ))
            .await
            .map(drop),
            svc.confirm_config_transaction(Request::new(
                proto::ConfirmConfigTransactionRequest::default(),
            ))
            .await
            .map(drop),
            svc.abort_config_transaction(Request::new(
                proto::AbortConfigTransactionRequest::default(),
            ))
            .await
            .map(drop),
            svc.rollback_config_transaction(Request::new(
                proto::RollbackConfigTransactionRequest::default(),
            ))
            .await
            .map(drop),
        ];
        for result in results {
            let error = result.unwrap_err();
            assert_eq!(
                (error.code(), error.message()),
                (
                    tonic::Code::PermissionDenied,
                    "listener is read-only; mutating RPCs are not permitted"
                )
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        svc.list_config_history(Request::new(proto::ListConfigHistoryRequest {}))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rollback_audit_summary_hides_comment_body() {
        let (tx, _rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        let audit_handle = GrpcAuditHandle::default();
        let mut request = Request::new(proto::RollbackConfigTransactionRequest {
            index: 3,
            expected_runtime_snapshot_token: "kv1:abc:9".to_string(),
            client_request_id: "deploy-42".to_string(),
            comment: "secret maintenance note".to_string(),
            confirm_id: "rollback-1".to_string(),
            confirm_timeout_seconds: 120,
        });
        request.extensions_mut().insert(audit_handle.clone());

        let _ = svc.rollback_config_transaction(request).await;

        let summary = audit_handle.summary().expect("audit summary missing");
        assert!(summary.as_str().contains("index=3"));
        assert!(
            summary
                .as_str()
                .contains("expected_runtime_snapshot_token_present=true")
        );
        assert!(summary.as_str().contains("client_request_id=deploy-42"));
        assert!(summary.as_str().contains("comment_present=true"));
        assert!(summary.as_str().contains("confirm_id=rollback-1"));
        assert!(!summary.as_str().contains("secret"));
    }

    #[tokio::test]
    async fn diff_runtime_config_audit_summary_redacts_candidate_toml() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::DiffRuntimeConfig { reply, .. }) = rx.recv().await else {
                panic!("expected DiffRuntimeConfig command");
            };
            let _ = reply.send(Ok(RuntimeConfigDiff {
                has_actionable_changes: false,
                has_reload_applied_changes: false,
                has_restart_required_changes: false,
                has_informational_changes: false,
                has_any_changes: false,
                human_text: String::new(),
                diff_json: "{}".to_string(),
            }));
        });

        let audit_handle = GrpcAuditHandle::default();
        let mut request = Request::new(proto::DiffRuntimeConfigRequest {
            candidate_toml: "[global]\nmd5_password = \"secret\"\n".to_string(),
        });
        request.extensions_mut().insert(audit_handle.clone());

        svc.diff_runtime_config(request).await.unwrap();

        let summary = audit_handle.summary().expect("audit summary missing");
        assert!(summary.as_str().contains("candidate_toml=<redacted>"));
        assert!(summary.as_str().contains("candidate_toml_bytes="));
        assert!(!summary.as_str().contains("secret"));
    }

    #[tokio::test]
    async fn diff_runtime_config_audit_summary_redacts_tcp_ao_key() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::DiffRuntimeConfig { reply, .. }) = rx.recv().await else {
                panic!("expected DiffRuntimeConfig command");
            };
            let _ = reply.send(Ok(RuntimeConfigDiff {
                has_actionable_changes: false,
                has_reload_applied_changes: false,
                has_restart_required_changes: false,
                has_informational_changes: false,
                has_any_changes: false,
                human_text: String::new(),
                diff_json: "{}".to_string(),
            }));
        });

        let audit_handle = GrpcAuditHandle::default();
        let mut request = Request::new(proto::DiffRuntimeConfigRequest {
            candidate_toml: r#"
[[neighbors]]
address = "192.0.2.1"
tcp_ao = { key = "ao-secret", algorithm = "hmac-sha-1-96" }
"#
            .to_string(),
        });
        request.extensions_mut().insert(audit_handle.clone());

        svc.diff_runtime_config(request).await.unwrap();

        let summary = audit_handle.summary().expect("audit summary missing");
        assert!(summary.as_str().contains("candidate_toml=<redacted>"));
        assert!(!summary.as_str().contains("ao-secret"));
        assert!(!summary.as_str().contains("hmac-sha"));
    }

    #[tokio::test]
    async fn diff_runtime_config_maps_peer_manager_error_to_invalid_argument() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::DiffRuntimeConfig { reply, .. }) = rx.recv().await else {
                panic!("expected DiffRuntimeConfig command");
            };
            let _ = reply.send(Err(RuntimeConfigDiffError::InvalidCandidate(
                "error: invalid candidate".to_string(),
            )));
        });

        let err = svc
            .diff_runtime_config(Request::new(proto::DiffRuntimeConfigRequest {
                candidate_toml: "not toml".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("invalid candidate"));
    }

    #[tokio::test]
    async fn diff_runtime_config_maps_internal_render_error_to_internal() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::DiffRuntimeConfig { reply, .. }) = rx.recv().await else {
                panic!("expected DiffRuntimeConfig command");
            };
            let _ = reply.send(Err(RuntimeConfigDiffError::Internal(
                "failed to serialize config diff".to_string(),
            )));
        });

        let err = svc
            .diff_runtime_config(Request::new(proto::DiffRuntimeConfigRequest {
                candidate_toml: "[global]".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(err.message().contains("failed to serialize config diff"));
    }

    #[tokio::test]
    async fn config_actor_unavailable_and_dropped_reply_map_to_unavailable() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        let error = svc
            .diff_runtime_config(Request::new(proto::DiffRuntimeConfigRequest {
                candidate_toml: "candidate".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager is unavailable");

        let (tx, mut rx) = mpsc::channel(1);
        let svc = ConfigService::new(AuthTier::OperatorOnly, tx);
        tokio::spawn(async move {
            let Some(PeerManagerCommand::EffectiveRuntimeConfig { reply }) = rx.recv().await else {
                panic!("expected EffectiveRuntimeConfig command");
            };
            drop(reply);
        });
        let error = svc
            .get_effective_config(Request::new(proto::GetEffectiveConfigRequest {}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(
            error.message(),
            "peer manager dropped effective config reply"
        );
    }

    #[test]
    fn transaction_status_preserves_named_details_and_passes_other_codes_through() {
        let passthrough = transaction_status(Status::new(tonic::Code::Cancelled, "cancelled"));
        assert_eq!(passthrough.code(), tonic::Code::Cancelled);
        assert_eq!(passthrough.message(), "cancelled");
        assert_eq!(passthrough.details(), b"");

        let named = Status::with_details(
            tonic::Code::InvalidArgument,
            "already named".to_string(),
            bytes::Bytes::from_static(b"detail"),
        );
        let preserved = transaction_status(named);
        assert_eq!(preserved.code(), tonic::Code::InvalidArgument);
        assert_eq!(preserved.message(), "already named");
        assert_eq!(preserved.details(), b"detail");
    }

    #[test]
    fn plan_and_diff_actor_failures_keep_their_status_code() {
        for (status, code, message) in [
            (
                plan_error_to_status(RuntimeConfigTransactionPlanError::Unavailable(
                    "peer manager unavailable".into(),
                )),
                tonic::Code::Unavailable,
                "peer manager unavailable",
            ),
            (
                plan_error_to_status(RuntimeConfigTransactionPlanError::Internal(
                    "plan worker stopped".into(),
                )),
                tonic::Code::Internal,
                "plan worker stopped",
            ),
            (
                diff_error_to_status(RuntimeConfigDiffError::Unavailable(
                    "peer manager unavailable".into(),
                )),
                tonic::Code::Unavailable,
                "peer manager unavailable",
            ),
        ] {
            assert_eq!(status.code(), code);
            assert_eq!(status.message(), message);
        }
    }
}
