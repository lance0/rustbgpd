use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use hyper::body::{Body as HttpBody, Frame, SizeHint};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_telemetry::metrics::GrpcRequestGuard;
use tonic::Status;
use tonic::body::Body;
use tonic::codegen::http;
use tower::{Layer, Service};

use crate::audit::GrpcAuditHandle;
use crate::authz::AuthTier;
use crate::health_probe::DaemonGate;

use super::context::GrpcAuthAuditContext;
use super::decision::{
    GrpcAuthAuditLookup, audit_lookup_for_path, audit_result_for_response,
    needs_configured_neighbors, record_audit_decision,
};

const MAX_ERROR_MESSAGE_BYTES: usize = 1_536;
pub(crate) const ERROR_MESSAGE_CUT: &str = " ... [truncated] ... ";

/// Shorten a message over 1.5 KiB, for every error the API returns. The message
/// travels in the response headers, percent-escaped and often a second time in
/// the base64 detail: up to 4.3 bytes for each of its own. Clients that find
/// the headers too large report a broken connection without the code and the
/// text. Many accept 16 KiB, but gRPC for C++ and Python refuses some replies
/// from 8 KiB on. The middle goes: a config diagnostic starts with the line and
/// column, quotes the line, and ends with the cause.
pub(crate) fn cut_error_message(message: String) -> String {
    const TAIL: usize = 512;
    const HEAD: usize = MAX_ERROR_MESSAGE_BYTES - TAIL - ERROR_MESSAGE_CUT.len();
    if message.len() <= MAX_ERROR_MESSAGE_BYTES {
        return message;
    }
    let head = message.floor_char_boundary(HEAD);
    let tail = message.ceil_char_boundary(message.len() - TAIL);
    [&message[..head], ERROR_MESSAGE_CUT, &message[tail..]].concat()
}

/// Apply [`cut_error_message`] to the status in these headers or trailers.
/// Never log the full text: it can quote a config line that holds a password.
fn cut_error_header(headers: &mut http::HeaderMap) {
    // Escaping only adds bytes.
    let long = |value: &http::HeaderValue| value.len() > MAX_ERROR_MESSAGE_BYTES;
    if !headers.get(Status::GRPC_MESSAGE).is_some_and(long) {
        return;
    }
    if let Some(status) = Status::from_header_map(headers) {
        // Without details and metadata this writes only the code and message.
        let message = cut_error_message(status.message().to_owned());
        let _ = Status::new(status.code(), message).add_header(headers);
    }
}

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
    ) -> Option<http::Response<GrpcResponseBody>> {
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
        .into_http::<GrpcResponseBody>();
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
    started: Instant,
    result: &'static str,
}

impl CallAudit {
    fn method(&self) -> &'static str {
        self.lookup.method.map_or("unknown", |method| method.path)
    }
}

impl Drop for CallAudit {
    fn drop(&mut self) {
        // Even a unary response can carry its final status in trailers.
        // Classify only what was known when the response future ended.
        let result = match self.result {
            "handler_ok" => "response",
            "handler_cancelled" => "cancelled",
            _ => "error",
        };
        self.metrics
            .observe_grpc_request_duration(self.method(), result, self.started.elapsed());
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

/// Keep the call counted while tonic serves the body, not just until it
/// returns headers. Tonic boxes the outer body, so this wrapper stays inline.
#[derive(Debug, Default)]
pub struct GrpcResponseBody {
    inner: Body,
    in_flight: Option<GrpcRequestGuard>,
}

impl HttpBody for GrpcResponseBody {
    type Data = bytes::Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(Ok(frame)) = &mut frame
            && let Some(trailers) = frame.trailers_mut()
        {
            cut_error_header(trailers);
        }
        // Trailers, EOF and errors end the body even if the caller retains
        // it. Otherwise normal drop covers disconnects and cancellation.
        if !matches!(&frame, Some(Ok(frame)) if frame.is_data()) || self.inner.is_end_stream() {
            self.in_flight = None;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<S, B> Service<http::Request<B>> for GrpcAuthzService<S>
where
    S: Service<http::Request<B>, Response = http::Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = http::Response<GrpcResponseBody>;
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
            let response = status.into_http::<GrpcResponseBody>();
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
            .into_http::<GrpcResponseBody>();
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
                .into_http::<GrpcResponseBody>();
            return Box::pin(async move { Ok(response) });
        }
        if let Some(response) = self.startup_refusal(&path, &lookup, principal.as_ref()) {
            return Box::pin(async move { Ok(response) });
        }
        let role = self
            .context
            .resolve_role(principal.as_ref())
            .expect("a request without a resolved role was denied above");
        if decision.tier >= AuthTier::Mutating {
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
            started: Instant::now(),
            result: "handler_cancelled",
        };
        let in_flight = self.metrics.grpc_request_guard(audit.method());
        let fut = self.inner.call(req);
        Box::pin(async move {
            let response = fut.await;
            audit.result = match &response {
                Ok(response) => audit_result_for_response(response),
                Err(_) => "handler_service_error",
            };
            drop(audit);
            let mut response = response?;
            cut_error_header(response.headers_mut());
            Ok(response.map(|inner| GrpcResponseBody {
                in_flight: (!inner.is_end_stream()).then_some(in_flight),
                inner,
            }))
        })
    }
}

impl<S> fmt::Debug for GrpcAuthzService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcAuthzService").finish_non_exhaustive()
    }
}
