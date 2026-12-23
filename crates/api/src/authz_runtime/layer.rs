use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use rustbgpd_telemetry::BgpMetrics;
use tonic::Status;
use tonic::body::Body;
use tonic::codegen::http;
use tower::{Layer, Service};

use crate::audit::GrpcAuditHandle;
use crate::health_probe::DaemonGate;

use super::context::GrpcAuthAuditContext;
use super::decision::{
    GrpcAuthAuditLookup, audit_lookup_for_path, audit_result_for_response,
    needs_configured_neighbors, record_audit_decision, records_config_principal,
};

/// Tower layer that records ADR-0064 runtime decisions and enforces
/// the listener's method-tier ceiling. With a startup gate it also refuses
/// changes that need the configured neighbors until those are registered.
#[derive(Clone)]
pub struct GrpcAuthzLayer {
    context: GrpcAuthAuditContext,
    metrics: BgpMetrics,
    startup_gate: Option<DaemonGate>,
}

impl GrpcAuthzLayer {
    /// Create a new authorization/audit layer for one listener.
    #[must_use]
    pub fn new(context: GrpcAuthAuditContext, metrics: BgpMetrics) -> Self {
        Self {
            context,
            metrics,
            startup_gate: None,
        }
    }

    /// Refuse, with `UNAVAILABLE`, every change that needs the configured
    /// neighbors while `gate` says they are not registered yet. Such a change
    /// would be saved without reaching them: registration installs settings
    /// resolved when the daemon started.
    #[must_use]
    pub(crate) fn with_startup_gate(mut self, gate: DaemonGate) -> Self {
        self.startup_gate = Some(gate);
        self
    }
}

impl<S> Layer<S> for GrpcAuthzLayer {
    type Service = GrpcAuthzService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GrpcAuthzService {
            inner,
            context: self.context.clone(),
            metrics: self.metrics.clone(),
            startup_gate: self.startup_gate.clone(),
        }
    }
}

/// Audit and listener-cap service wrapper.
#[derive(Clone)]
pub struct GrpcAuthzService<S> {
    inner: S,
    context: GrpcAuthAuditContext,
    metrics: BgpMetrics,
    startup_gate: Option<DaemonGate>,
}

impl<S> GrpcAuthzService<S> {
    /// The audited answer to a change that arrived before the configured
    /// neighbors were registered, or `None` when the call may proceed.
    fn startup_refusal(
        &self,
        path: &str,
        lookup: &GrpcAuthAuditLookup,
        principal: &str,
    ) -> Option<http::Response<Body>> {
        let pending = self
            .startup_gate
            .as_ref()
            .is_some_and(DaemonGate::initial_roster_pending);
        if !pending || !lookup.method.is_some_and(needs_configured_neighbors) {
            return None;
        }
        let response = Status::unavailable(
            "the configured neighbors are not registered yet; nothing was changed, retry",
        )
        .into_http::<Body>();
        record_audit_decision(
            path,
            lookup,
            &self.context,
            principal,
            &self.metrics,
            audit_result_for_response(&response),
            None,
        );
        Some(response)
    }
}

/// One decision per admitted call, even if the transport drops the response
/// future before its first poll. This describes the RPC, not mutation settlement.
struct CallAudit {
    path: String,
    lookup: GrpcAuthAuditLookup,
    context: GrpcAuthAuditContext,
    principal: String,
    metrics: BgpMetrics,
    handle: GrpcAuditHandle,
    result: &'static str,
}

impl Drop for CallAudit {
    fn drop(&mut self) {
        record_audit_decision(
            &self.path,
            &self.lookup,
            &self.context,
            &self.principal,
            &self.metrics,
            self.result,
            self.handle.summary().as_ref(),
        );
    }
}

impl<S, B> Service<http::Request<B>> for GrpcAuthzService<S>
where
    S: Service<http::Request<B>, Response = http::Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        self.context.pin_credentials(req.extensions_mut());
        let path = req.uri().path().to_string();
        let lookup = audit_lookup_for_path(&path);
        let decision = lookup.decision;
        let principal = self.context.principal_for_extensions(req.extensions());
        // This layer wraps tonic's per-service interceptor. Authenticate here
        // before disclosing tier details or forwarding resolved role context;
        // the inner interceptor remains the handler-boundary guard.
        if let Some(status) = self
            .context
            .bearer_auth_error(req.headers(), req.extensions())
        {
            record_audit_decision(
                &path,
                &lookup,
                &self.context,
                principal.as_ref(),
                &self.metrics,
                "authn_failed",
                None,
            );
            let response = status.into_http::<Body>();
            return Box::pin(async move { Ok(response) });
        }
        if decision.tier > self.context.max_tier {
            record_audit_decision(
                &path,
                &lookup,
                &self.context,
                principal.as_ref(),
                &self.metrics,
                "listener_tier_denied",
                None,
            );
            let max_tier = self.context.max_tier.as_str();
            let tier = decision.tier.as_str();
            let response = Status::permission_denied(format!(
                "listener max_tier {max_tier} does not permit {tier} RPC {path}; \
                 this cap is an intentional per-listener ceiling — raise max_tier \
                 on this listener in the daemon config and restart the daemon, \
                 or use a listener without the cap"
            ))
            .into_http::<Body>();
            return Box::pin(async move { Ok(response) });
        }
        if let Some(denial) = self.context.role_denial(principal.as_ref(), decision.tier) {
            record_audit_decision(
                &path,
                &lookup,
                &self.context,
                principal.as_ref(),
                &self.metrics,
                denial.result_label(),
                None,
            );
            let response = denial
                .status(principal.as_ref(), decision.tier, &path)
                .into_http::<Body>();
            return Box::pin(async move { Ok(response) });
        }
        if let Some(response) = self.startup_refusal(&path, &lookup, principal.as_ref()) {
            return Box::pin(async move { Ok(response) });
        }
        let role = self
            .context
            .resolve_role(principal.as_ref())
            .expect("a request without a resolved role was denied above");
        if records_config_principal(&path) {
            req.extensions_mut()
                .insert(crate::authz::ResolvedPrincipal::new(principal.as_ref()));
        }
        let audit_handle = GrpcAuditHandle::default();
        req.extensions_mut().insert(role);
        req.extensions_mut().insert(crate::authz::CallerTier(
            role.max_tier().min(self.context.max_tier),
        ));
        req.extensions_mut().insert(audit_handle.clone());
        let mut audit = CallAudit {
            path,
            lookup,
            context: self.context.clone(),
            principal: principal.into_owned(),
            metrics: self.metrics.clone(),
            handle: audit_handle,
            result: "handler_cancelled",
        };
        let fut = self.inner.call(req);
        Box::pin(async move {
            let response = fut.await;
            audit.result = match &response {
                Ok(response) => audit_result_for_response(response),
                Err(_) => "handler_service_error",
            };
            drop(audit);
            response
        })
    }
}

impl<S> fmt::Debug for GrpcAuthzService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcAuthzService").finish_non_exhaustive()
    }
}
