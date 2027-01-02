//! gRPC server startup and wiring.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as FuturesStreamExt;
use futures::{Future, Stream};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::{TcpListenerStream, UnixListenerStream};
use tonic::service::Interceptor;
use tonic::transport::Server;
use tonic::{Request, Status};
use tracing::{error, info, warn};

use crate::accept_backoff::AcceptBackoff;
use crate::actor_read::KnownPeerQueries;
use crate::authz::{AuthTier, LOCAL_OPERATOR_PRINCIPAL, PrincipalRole, uds_mode_is_owner_only};
use crate::authz_runtime::{GrpcAuthAuditContext, GrpcAuthnKind, GrpcAuthzLayer};
use crate::bfd_service::BfdService;
use crate::bmp_service::{BmpCollectorSnapshotFn, BmpService};
use crate::config_service::{ConfigService, MAX_CONFIRM_ID_CHARS, MAX_CONFIRM_TIMEOUT_SECONDS};
use crate::connect_info::RustbgpdTcpStream;
use crate::control_service::{ControlService, MrtTriggerTx};
use crate::credentials::CredentialStore;
use crate::credentials::PinnedCredentialGeneration;
pub use crate::event_service::{BridgeEvents, WatchEventSlots};
use crate::event_service::{DataplaneEventBroadcaster, EventService, dataplane_event_broadcaster};
use crate::evpn_service::{
    BumEnforcementSnapshotFn, DuplicateMacClearFn, EthernetSegmentDrainReasonsFn,
    EvpnRuntimeApplyFn, EvpnRuntimeModelFn, EvpnService, InstanceStatusSnapshotFn,
    ManagedNetdevStatusSnapshotFn, OriginatedLocalMacCountFn, SameEsiBiasSnapshotFn,
};
use crate::global_service::GlobalService;
use crate::gnmi::g_nmi_server::GNmiServer;
use crate::gnmi_service::GnmiService;
use crate::health_probe::DaemonGate;
use crate::injection_service::InjectionService;
use crate::neighbor_service::NeighborService;
use crate::peer_group_service::PeerGroupService;
use crate::peer_types::{
    CatalogMutationError, ConfigEvent, ConfigPersistAck, EnqueuedOperatorQuery,
    OwnedCatalogMutation, OwnedCatalogMutationOutcome, PeerManagerCommand,
    PeerManagerReadinessQuery,
};
use crate::policy_service::PolicyService;
use crate::proto::bfd_service_server::BfdServiceServer;
use crate::proto::bmp_service_server::BmpServiceServer;
use crate::proto::config_service_server::ConfigServiceServer;
use crate::proto::control_service_server::ControlServiceServer;
use crate::proto::event_service_server::EventServiceServer;
use crate::proto::evpn_service_server::EvpnServiceServer;
use crate::proto::global_service_server::GlobalServiceServer;
use crate::proto::injection_service_server::InjectionServiceServer;
use crate::proto::neighbor_service_server::NeighborServiceServer;
use crate::proto::peer_group_service_server::PeerGroupServiceServer;
use crate::proto::policy_service_server::PolicyServiceServer;
use crate::proto::rib_service_server::RibServiceServer;
use crate::proto::rpki_service_server::RpkiServiceServer;
use crate::proto::vrf_service_server::VrfServiceServer;
use crate::rib_service::RibService;
use crate::rpki_service::{RpkiService, ValidationSnapshotFn};
use crate::runtime_config_settlement::{
    OwnedRuntimeConfigRequestContext, OwnedRuntimeConfigResponseAttachment,
    RuntimeConfigFenceReason, RuntimeConfigSettlementWatchdog,
};
use crate::vrf_service::{VrfService, VrfStateProvider};
use rustbgpd_rib::{RibReadinessQuery, RibSummaryQuery, RibUpdate};
use rustbgpd_telemetry::reason_labels::GrpcTlsHandshakeFailureReason;
use rustbgpd_telemetry::{BgpMetrics, LogThrottles};

const MAX_CONCURRENT_GRPC_TLS_HANDSHAKES: usize = 64;
const GRPC_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const GRPC_PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
const GRPC_LISTENER_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// HTTP/2 PING cadence on a TCP connection that sends no request data.
/// Without it, a client that vanishes without closing its connection keeps
/// its `WatchEvents` and gNMI `Subscribe` slots until the kernel gives up on
/// the socket, which never happens on an idle one.
const GRPC_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Time to wait for the PONG before ending every RPC on the connection.
const GRPC_TCP_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// Test-only fault injection for daemon supervision tests; never set this in
/// production. A positive integer `N` shuts down each gRPC TCP listening
/// socket right after it accepts its `N`th connection, so the next accept takes
/// the unusable-socket exit while earlier connections stay open. Other values
/// are ignored with a warning.
const TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER_ENV: &str =
    "RUSTBGPD_TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER";

fn resolve_test_grpc_tcp_listener_unusable_after() -> Option<usize> {
    match std::env::var(TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER_ENV) {
        Err(std::env::VarError::NotPresent) => None,
        Ok(value) if value.parse::<usize>().is_ok_and(|n| n > 0) => value.parse().ok(),
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            warn!(
                "ignoring invalid {TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER_ENV}; expected a positive integer"
            );
            None
        }
    }
}

const FULLY_COMPENSATED_STATUS_PREFIX: &str =
    "runtime effects were fully compensated; retry may repeat transient runtime changes:";
const RUNTIME_CONFIG_OUTCOME_METADATA: &str = "rustbgpd-runtime-config-outcome";

/// The stable log spelling of a negotiated key-exchange group, from the
/// crypto provider's group back through the protocol enum's IANA names.
/// A group outside the implemented set logs `unknown`.
fn key_exchange_group_name(
    group: &dyn tokio_rustls::rustls::crypto::SupportedKxGroup,
) -> &'static str {
    group.name().as_str().unwrap_or("unknown")
}

fn log_tls_client_expiry(
    stream: &tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    warning_seconds: u32,
) {
    let (tcp, session) = stream.get_ref();
    let certificate_not_after_seconds = session
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .and_then(crate::credentials::certificate_not_after);
    info!(
        event = "grpc_tls_client_certificate",
        client = tcp.peer_addr().ok().map(tracing::field::display),
        certificate_not_after_seconds,
        // Log fields are a compatibility surface: the negotiated group is
        // recorded as one fixed string (X25519MLKEM768, secp384r1, the
        // IANA name for any other group), never a Debug form.
        key_exchange_group = session
            .negotiated_key_exchange_group()
            .map(key_exchange_group_name),
        "accepted gRPC mTLS client certificate"
    );
    if certificate_not_after_seconds.is_some_and(|not_after| {
        crate::credentials::tls_expiry_warning_due(
            not_after,
            x509_parser::time::ASN1Time::now().timestamp(),
            warning_seconds,
        )
    }) {
        warn!(
            event = "grpc_tls_client_certificate_expiry",
            client = tcp.peer_addr().ok().map(tracing::field::display),
            certificate_not_after_seconds,
            tls_expiry_warning_seconds = warning_seconds,
            "observed gRPC client leaf notAfter is within the configured warning window"
        );
    }
}

/// Mark a runtime-config error whose forward effects were fully compensated.
///
/// The original status code, details, metadata, and message remain available
/// to clients. The added trailer distinguishes this retry-sensitive outcome
/// from a rejection that produced no runtime effect.
pub(crate) fn fully_compensated_status(status: &Status) -> Status {
    let code = status.code();
    let message = if status.message().is_empty() {
        FULLY_COMPENSATED_STATUS_PREFIX.to_string()
    } else {
        format!("{FULLY_COMPENSATED_STATUS_PREFIX} {}", status.message())
    };
    let details = bytes::Bytes::copy_from_slice(status.details());
    let mut metadata = status.metadata().clone();
    metadata.insert(
        RUNTIME_CONFIG_OUTCOME_METADATA,
        tonic::metadata::MetadataValue::from_static("fully-compensated"),
    );
    Status::with_details_and_metadata(code, message, details, metadata)
}

/// Closeable, one-permit serializer for persisted runtime-config mutations.
#[derive(Debug)]
struct RuntimeConfigCoordinatorInner {
    semaphore: Arc<Semaphore>,
    drained: Notify,
}

#[derive(Clone, Debug)]
pub struct RuntimeConfigCoordinator(Arc<RuntimeConfigCoordinatorInner>);

impl RuntimeConfigCoordinator {
    /// Create an open coordinator.
    #[must_use]
    #[allow(
        clippy::new_without_default,
        reason = "Default is intentionally absent so coordinator creation stays explicit"
    )]
    pub fn new() -> Self {
        Self(Arc::new(RuntimeConfigCoordinatorInner {
            semaphore: Arc::new(Semaphore::new(1)),
            drained: Notify::new(),
        }))
    }

    /// Wait for exclusive ownership.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeConfigCoordinatorClosed`] after closure.
    pub async fn acquire(
        &self,
    ) -> Result<RuntimeConfigCoordinatorPermit, RuntimeConfigCoordinatorClosed> {
        self.0
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map(|permit| RuntimeConfigCoordinatorPermit {
                permit: Some(permit),
                coordinator: self.clone(),
            })
            .map_err(|_| RuntimeConfigCoordinatorClosed)
    }

    /// Acquire ownership immediately, or return `None` when busy or closed.
    /// Read-only actor handlers use this to reject unsettled config baselines
    /// without waiting for an owner that may need the same actor to finish.
    #[must_use]
    pub fn try_acquire(&self) -> Option<RuntimeConfigCoordinatorPermit> {
        self.0
            .semaphore
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|permit| RuntimeConfigCoordinatorPermit {
                permit: Some(permit),
                coordinator: self.clone(),
            })
    }

    /// Permanently reject queued and future acquisitions.
    pub fn close(&self) {
        self.0.semaphore.close();
    }

    /// Whether the coordinator has been permanently closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.0.semaphore.is_closed()
    }

    /// Wait until the physical owner has released the permit.
    pub async fn wait_until_drained(&self) {
        loop {
            let notified = self.0.drained.notified();
            if self.0.semaphore.available_permits() == 1 {
                return;
            }
            notified.await;
        }
    }
}

/// Error returned when the runtime-config coordinator is closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeConfigCoordinatorClosed;

impl std::fmt::Display for RuntimeConfigCoordinatorClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("runtime config coordinator is closed")
    }
}

impl std::error::Error for RuntimeConfigCoordinatorClosed {}

impl From<RuntimeConfigCoordinatorClosed> for Status {
    fn from(error: RuntimeConfigCoordinatorClosed) -> Self {
        Self::unavailable(error.to_string())
    }
}

/// Opaque exclusive runtime-config ownership, released on drop.
#[must_use = "dropping the runtime-config permit immediately releases ownership"]
#[derive(Debug)]
pub struct RuntimeConfigCoordinatorPermit {
    permit: Option<OwnedSemaphorePermit>,
    coordinator: RuntimeConfigCoordinator,
}

impl Drop for RuntimeConfigCoordinatorPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.coordinator.0.drained.notify_waiters();
    }
}

fn bounded_handshakes<S, F, T, E>(incoming: S) -> impl Stream<Item = Result<T, E>>
where
    S: Stream<Item = F>,
    F: Future<Output = Option<Result<T, E>>>,
{
    FuturesStreamExt::filter_map(
        FuturesStreamExt::buffer_unordered(incoming, MAX_CONCURRENT_GRPC_TLS_HANDSHAKES),
        std::future::ready,
    )
}

fn tls_handshake_failure_reason(error: &std::io::Error) -> GrpcTlsHandshakeFailureReason {
    use GrpcTlsHandshakeFailureReason as Reason;
    use tokio_rustls::rustls::{CertificateError, Error};

    match error
        .get_ref()
        .and_then(|error| error.downcast_ref::<Error>())
    {
        Some(Error::NoCertificatesPresented) => Reason::MissingCertificate,
        Some(Error::InvalidCertificate(error)) => match error {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                Reason::CertificateExpired
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                Reason::CertificateNotYetValid
            }
            CertificateError::UnknownIssuer => Reason::UnknownIssuer,
            _ => Reason::InvalidCertificate,
        },
        Some(_) => Reason::TlsError,
        None => Reason::IoError,
    }
}

/// Turn one accepted socket into a gRPC transport, after the TLS handshake if
/// the listener has one.
async fn admit_tcp(
    stream: tokio::net::TcpStream,
    accepted_at: tokio::time::Instant,
    tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    metrics: &BgpMetrics,
    failure_logs: &LogThrottles,
    warning_seconds: u32,
) -> Option<RustbgpdTcpStream> {
    // tonic applies its `tcp_nodelay` setting only to sockets it accepts
    // itself. Otherwise the last small write of a response waits for the
    // client's delayed ACK, about 40 ms.
    if let Err(error) = stream.set_nodelay(true) {
        warn!(%error, "failed to set TCP_NODELAY on an accepted gRPC connection");
    }
    let (stream, start) = match tls {
        Some(tls) => {
            let stream = accept_tls(stream, tls, metrics, failure_logs, warning_seconds).await?;
            (stream, tokio::time::Instant::now())
        }
        None => (RustbgpdTcpStream::new(stream), accepted_at),
    };
    Some(stream.with_preface_deadline(start + GRPC_PREFACE_TIMEOUT))
}

async fn accept_tls(
    stream: tokio::net::TcpStream,
    tls: Arc<tokio_rustls::rustls::ServerConfig>,
    metrics: &BgpMetrics,
    failure_logs: &LogThrottles,
    warning_seconds: u32,
) -> Option<RustbgpdTcpStream> {
    match tokio::time::timeout(
        GRPC_TLS_HANDSHAKE_TIMEOUT,
        TlsAcceptor::from(tls).accept(stream),
    )
    .await
    {
        Ok(Ok(stream)) => {
            log_tls_client_expiry(&stream, warning_seconds);
            Some(RustbgpdTcpStream::from_tls(stream))
        }
        Ok(Err(error)) => {
            let reason = tls_handshake_failure_reason(&error);
            metrics.record_grpc_tls_handshake_failure(reason);
            if let Some(suppressed) = failure_logs.should_log(reason.as_str()) {
                warn!(%error, reason = reason.as_str(), suppressed, "rejected gRPC mTLS handshake");
            }
            None
        }
        Err(_) => {
            let reason = GrpcTlsHandshakeFailureReason::Timeout;
            metrics.record_grpc_tls_handshake_failure(reason);
            if let Some(suppressed) = failure_logs.should_log(reason.as_str()) {
                warn!(
                    timeout_seconds = GRPC_TLS_HANDSHAKE_TIMEOUT.as_secs(),
                    reason = reason.as_str(),
                    suppressed,
                    "timed out gRPC mTLS handshake"
                );
            }
            None
        }
    }
}

/// Client action for a config transaction, independent of the diagnostic text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigErrorReason {
    Replan,
    InvalidRequest,
    Pending,
    NoPending,
    RetryLater,
    OperatorRequired,
    OutcomeUnknown,
    AccessDenied,
}

impl ConfigErrorReason {
    /// Refuse a transaction precondition without changing its public status code.
    #[must_use]
    pub fn refusal(self, message: String) -> ConfigTransactionApplyError {
        ConfigTransactionApplyError::Refused(self, message)
    }

    pub(crate) fn status(self, mut status: Status) -> Status {
        let reason = match self {
            Self::Replan => "CONFIG_REPLAN_REQUIRED",
            Self::InvalidRequest => "CONFIG_INVALID_REQUEST",
            Self::Pending => "CONFIG_TRANSACTION_PENDING",
            Self::NoPending => "CONFIG_NO_PENDING_TRANSACTION",
            Self::RetryLater => "CONFIG_RETRY_LATER",
            Self::OperatorRequired => "CONFIG_OPERATOR_REQUIRED",
            Self::OutcomeUnknown => "CONFIG_OUTCOME_UNKNOWN",
            Self::AccessDenied => "CONFIG_ACCESS_DENIED",
        };
        let mut detailed = crate::injection_service::status_with_reason(
            status.code(),
            reason,
            status.message().to_owned(),
        );
        std::mem::swap(detailed.metadata_mut(), status.metadata_mut());
        detailed
    }
}

/// Error returned by the daemon-owned config transaction apply hook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigTransactionApplyError {
    /// Candidate or request validation failed.
    InvalidArgument(String),
    /// The targeted resource no longer exists.
    NotFound(String),
    /// A runtime precondition that requires operator attention.
    FailedPrecondition(String),
    /// A precondition for which a client has a more specific response.
    Refused(ConfigErrorReason, String),
    /// Required runtime actor or persistence channel is unavailable.
    Unavailable(String),
    /// The request could not acquire the runtime config coordinator in time.
    DeadlineExceeded(String),
    /// Internal actor/rollback failure.
    Internal(String),
    /// The daemon cannot prove whether the candidate took effect.
    /// The owned mutation requires supervised recovery and must not return
    /// while the settlement watchdog retains ownership.
    RecoveryRequired {
        reason: RuntimeConfigFenceReason,
        message: String,
    },
    /// The wrapped error followed runtime effects a peer could observe, such
    /// as a session reset or a replaced FIB table, and every one was
    /// compensated. The status keeps the wrapped code and carries the shared
    /// fully-compensated marker.
    FullyCompensated(Box<ConfigTransactionApplyError>),
}

impl ConfigTransactionApplyError {
    /// Mark this error as following fully compensated runtime effects. A
    /// fenced error stays fenced, and marking twice wraps once.
    #[must_use]
    pub fn fully_compensated(self) -> Self {
        match self {
            Self::FullyCompensated(_) | Self::RecoveryRequired { .. } => self,
            error => Self::FullyCompensated(Box::new(error)),
        }
    }

    /// The gRPC status `ConfigService` returns for this error.
    #[must_use]
    pub fn into_status(self) -> Status {
        // Encode the final diagnostic, including the compensation prefix and trailer.
        let cause = match &self {
            Self::FullyCompensated(inner) => inner.as_ref(),
            cause => cause,
        };
        if let Self::Refused(reason, _) = cause {
            return (*reason).status(self.plain_status());
        }
        crate::config_service::transaction_status(self.plain_status())
    }

    pub(crate) fn plain_status(self) -> Status {
        match self {
            Self::InvalidArgument(message) => Status::invalid_argument(message),
            Self::NotFound(message) => Status::not_found(message),
            Self::Refused(_, message) | Self::FailedPrecondition(message) => {
                Status::failed_precondition(message)
            }
            Self::Unavailable(message) => Status::unavailable(message),
            Self::DeadlineExceeded(message) => Status::deadline_exceeded(message),
            Self::Internal(message) => Status::internal(message),
            Self::RecoveryRequired { message, .. } => Status::aborted(message),
            Self::FullyCompensated(error) => fully_compensated_status(&error.plain_status()),
        }
    }
}

impl std::fmt::Display for ConfigTransactionApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message)
            | Self::NotFound(message)
            | Self::Refused(_, message)
            | Self::FailedPrecondition(message)
            | Self::Unavailable(message)
            | Self::DeadlineExceeded(message)
            | Self::Internal(message)
            | Self::RecoveryRequired { message, .. } => f.write_str(message),
            Self::FullyCompensated(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ConfigTransactionApplyError {}

impl From<RuntimeConfigCoordinatorClosed> for ConfigTransactionApplyError {
    fn from(error: RuntimeConfigCoordinatorClosed) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// Validate the request metadata shared by unary and streamed config apply.
///
/// Streamed apply calls this before consuming its single-use plan token, so a
/// caller can correct malformed metadata without losing a valid candidate
/// binding.
///
/// # Errors
///
/// Returns the same validation error used by unary apply when the runtime
/// token or confirmed-commit metadata is invalid.
pub fn validate_config_transaction_apply_metadata(
    request: &crate::proto::ApplyConfigTransactionRequest,
) -> Result<(), ConfigTransactionApplyError> {
    if request.expected_runtime_snapshot_token.is_empty() {
        return Err(ConfigTransactionApplyError::InvalidArgument(
            "expected_runtime_snapshot_token is required for ApplyConfigTransaction".to_string(),
        ));
    }
    if request.confirm_id.is_empty() && request.confirm_timeout_seconds > 0 {
        return Err(ConfigTransactionApplyError::InvalidArgument(
            "confirm_id is required when confirm_timeout_seconds is set".to_string(),
        ));
    }
    if !request.confirm_id.is_empty() {
        if request.confirm_id.trim().is_empty() {
            return Err(ConfigTransactionApplyError::InvalidArgument(
                "confirm_id is required".to_string(),
            ));
        }
        if request.confirm_id.chars().count() > MAX_CONFIRM_ID_CHARS {
            return Err(ConfigTransactionApplyError::InvalidArgument(format!(
                "confirm_id must be at most {MAX_CONFIRM_ID_CHARS} characters"
            )));
        }
        if request.confirm_id.chars().any(char::is_control) {
            return Err(ConfigTransactionApplyError::InvalidArgument(
                "confirm_id must not contain control characters".to_string(),
            ));
        }
        if request.confirm_timeout_seconds > MAX_CONFIRM_TIMEOUT_SECONDS {
            return Err(ConfigTransactionApplyError::InvalidArgument(format!(
                "confirm_timeout_seconds must be <= {MAX_CONFIRM_TIMEOUT_SECONDS}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn catalog_mutation_error_to_status(error: &CatalogMutationError) -> Status {
    match error {
        CatalogMutationError::NotFound(_) => Status::not_found(error.to_string()),
        CatalogMutationError::StillReferenced { .. }
        | CatalogMutationError::FailedPrecondition(_)
        | CatalogMutationError::RestartRequired(_) => {
            Status::failed_precondition(error.to_string())
        }
        CatalogMutationError::Invalid(_) => Status::invalid_argument(error.to_string()),
        CatalogMutationError::Unavailable(_) => Status::unavailable(error.to_string()),
        CatalogMutationError::Internal(_) => Status::internal(error.to_string()),
    }
}

/// Error returned by the daemon-owned gNMI Set bridge hook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GnmiSetError {
    /// The Set request is malformed or carries an invalid value.
    InvalidArgument(String),
    /// The targeted resource no longer exists.
    NotFound(String),
    /// The path or operation is valid gNMI/OpenConfig but outside rustbgpd's
    /// supported Set surface.
    Unimplemented(String),
    /// A runtime precondition, such as a pending confirmed transaction, failed.
    FailedPrecondition(String),
    /// Required runtime actor or persistence channel is unavailable.
    Unavailable(String),
    /// Internal actor/rollback failure.
    Internal(String),
    /// The wrapped error followed fully compensated runtime effects; see
    /// [`ConfigTransactionApplyError::FullyCompensated`].
    FullyCompensated(Box<GnmiSetError>),
}

impl GnmiSetError {
    pub(crate) fn into_status(self) -> Status {
        match self {
            Self::InvalidArgument(message) => Status::invalid_argument(message),
            Self::NotFound(message) => Status::not_found(message),
            Self::Unimplemented(message) => Status::unimplemented(message),
            Self::FailedPrecondition(message) => Status::failed_precondition(message),
            Self::Unavailable(message) => Status::unavailable(message),
            Self::Internal(message) => Status::internal(message),
            Self::FullyCompensated(error) => fully_compensated_status(&error.into_status()),
        }
    }
}

impl std::fmt::Display for GnmiSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message)
            | Self::NotFound(message)
            | Self::Unimplemented(message)
            | Self::FailedPrecondition(message)
            | Self::Unavailable(message)
            | Self::Internal(message) => f.write_str(message),
            Self::FullyCompensated(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for GnmiSetError {}

impl From<RuntimeConfigCoordinatorClosed> for GnmiSetError {
    fn from(error: RuntimeConfigCoordinatorClosed) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// One normalized gNMI Set operation in the wire-mandated application order.
#[derive(Clone, PartialEq)]
pub enum GnmiSetOperation {
    /// Delete the subtree at this path.
    Delete(crate::gnmi::Path),
    /// Replace the path/value carried in this update.
    Replace(crate::gnmi::Update),
    /// Merge/update the path/value carried in this update.
    Update(crate::gnmi::Update),
}

/// Parsed gNMI commit-confirmed extension action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GnmiSetCommitAction {
    /// Start a confirmed commit with the supplied ID and optional timeout.
    Commit {
        confirm_id: String,
        confirm_timeout_seconds: u32,
    },
    /// Confirm a pending confirmed commit.
    Confirm { confirm_id: String },
    /// Cancel and roll back a pending confirmed commit.
    Cancel { confirm_id: String },
    /// Reset the rollback timer for a pending confirmed commit.
    SetRollbackDuration {
        confirm_id: String,
        confirm_timeout_seconds: u32,
    },
}

/// A normalized gNMI Set request passed to the daemon-owned transaction bridge.
#[derive(Clone, PartialEq)]
pub struct GnmiSetTransaction {
    /// Common prefix from the original request.
    pub prefix: Option<crate::gnmi::Path>,
    /// Operations after prefix expansion and gNMI operation ordering.
    pub operations: Vec<GnmiSetOperation>,
    /// Optional parsed commit-confirmed extension action.
    pub commit_action: Option<GnmiSetCommitAction>,
}

/// Successful gNMI Set bridge result.
#[derive(Clone, Default, PartialEq)]
pub struct GnmiSetOutcome {
    /// Response extensions to attach to `SetResponse`.
    pub extensions: Vec<crate::gnmi_ext::Extension>,
}

/// Future returned by the daemon-owned gNMI Set bridge hook.
pub type GnmiSetFuture =
    Pin<Box<dyn std::future::Future<Output = Result<GnmiSetOutcome, GnmiSetError>> + Send>>;

/// Daemon-owned hook for `gnmi.gNMI/Set`.
///
/// The binary crate owns this because `OpenConfig` Set must translate into
/// complete candidate TOML and then use the ADR-0076 transaction controller.
pub type GnmiSetFn = Arc<
    dyn Fn(GnmiSetTransaction, OwnedRuntimeConfigRequestContext) -> GnmiSetFuture
        + Send
        + Sync
        + 'static,
>;

/// Future returned by the daemon-owned config transaction apply hook.
pub type ConfigTransactionApplyFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::proto::ConfigTransactionApplyResponse,
                    ConfigTransactionApplyError,
                >,
            > + Send,
    >,
>;

/// Daemon-owned hook for `ConfigService.ApplyConfigTransaction`.
///
/// The binary crate owns this because config transactions need runtime actor
/// senders, config persistence, and the shared SIGHUP/runtime-CRUD lock.
pub type ConfigTransactionApplyFn = Arc<
    dyn Fn(
            crate::proto::ApplyConfigTransactionRequest,
            ConfigTransactionApplyContext,
        ) -> ConfigTransactionApplyFuture
        + Send
        + Sync
        + 'static,
>;

/// Transport state transferred to the daemon-owned Apply executor.
pub struct ConfigTransactionApplyContext {
    request: OwnedRuntimeConfigRequestContext,
    stream: Option<StreamApplyOwnership>,
}

impl ConfigTransactionApplyContext {
    #[must_use]
    pub fn unary() -> (Self, OwnedRuntimeConfigResponseAttachment) {
        Self::unary_with_principal(None)
    }

    /// Create a unary apply context carrying the authorizing principal the
    /// authorization layer resolved for this call.
    #[must_use]
    pub fn unary_with_principal(
        principal: Option<Arc<str>>,
    ) -> (Self, OwnedRuntimeConfigResponseAttachment) {
        let (request, attachment) =
            OwnedRuntimeConfigRequestContext::unary_with_principal(principal);
        (
            Self {
                request,
                stream: None,
            },
            attachment,
        )
    }

    #[must_use]
    pub(crate) fn streamed(
        permit: OwnedSemaphorePermit,
        admission: Arc<Semaphore>,
        principal: Option<Arc<str>>,
    ) -> (Self, OwnedRuntimeConfigResponseAttachment) {
        let (request, attachment) =
            OwnedRuntimeConfigRequestContext::unary_with_principal(principal);
        (
            Self {
                request,
                stream: Some(StreamApplyOwnership { permit, admission }),
            },
            attachment,
        )
    }

    #[must_use]
    pub fn request_context(&self) -> &OwnedRuntimeConfigRequestContext {
        &self.request
    }

    #[must_use]
    pub fn take_stream_ownership(&mut self) -> Option<(OwnedSemaphorePermit, Arc<Semaphore>)> {
        self.stream
            .take()
            .map(|stream| (stream.permit, stream.admission))
    }
}

struct StreamApplyOwnership {
    permit: OwnedSemaphorePermit,
    admission: Arc<Semaphore>,
}

/// Future returned by the daemon-owned config transaction confirm hook.
pub type ConfigTransactionConfirmFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::proto::ConfirmConfigTransactionResponse,
                    ConfigTransactionApplyError,
                >,
            > + Send,
    >,
>;

/// Daemon-owned hook for `ConfigService.ConfirmConfigTransaction`.
pub type ConfigTransactionConfirmFn = Arc<
    dyn Fn(
            crate::proto::ConfirmConfigTransactionRequest,
            OwnedRuntimeConfigRequestContext,
        ) -> ConfigTransactionConfirmFuture
        + Send
        + Sync
        + 'static,
>;

/// Future returned by the daemon-owned config transaction abort hook.
pub type ConfigTransactionAbortFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::proto::AbortConfigTransactionResponse,
                    ConfigTransactionApplyError,
                >,
            > + Send,
    >,
>;

/// Daemon-owned hook for `ConfigService.AbortConfigTransaction`.
pub type ConfigTransactionAbortFn = Arc<
    dyn Fn(
            crate::proto::AbortConfigTransactionRequest,
            OwnedRuntimeConfigRequestContext,
        ) -> ConfigTransactionAbortFuture
        + Send
        + Sync
        + 'static,
>;

/// Future returned by the daemon-owned config transaction status hook.
pub type ConfigTransactionStatusFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::proto::ConfigTransactionStatusResponse,
                    ConfigTransactionApplyError,
                >,
            > + Send,
    >,
>;

/// Daemon-owned hook for `ConfigService.GetConfigTransactionStatus`.
pub type ConfigTransactionStatusFn = Arc<
    dyn Fn(crate::proto::GetConfigTransactionStatusRequest) -> ConfigTransactionStatusFuture
        + Send
        + Sync
        + 'static,
>;

/// Daemon-owned snapshot of the most recent process-local SIGHUP result.
pub type LastSighupReloadFn =
    Arc<dyn Fn() -> crate::proto::GetLastSighupReloadResponse + Send + Sync + 'static>;

/// Future returned by the daemon-owned config history list hook.
pub type ConfigHistoryListFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::proto::ListConfigHistoryResponse,
                    ConfigTransactionApplyError,
                >,
            > + Send,
    >,
>;

/// Daemon-owned hook for `ConfigService.ListConfigHistory`.
///
/// The binary crate owns this because the applied-config history lives under
/// its `runtime_state_dir`.
pub type ConfigHistoryListFn = Arc<
    dyn Fn(crate::proto::ListConfigHistoryRequest) -> ConfigHistoryListFuture
        + Send
        + Sync
        + 'static,
>;

/// Read-only daemon-owned rollback preview, projected to a redacted wire plan.
pub type ConfigRollbackPreviewFn = Arc<
    dyn Fn(
            crate::proto::PreviewConfigRollbackRequest,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            crate::peer_types::RuntimeConfigTransactionPlan,
                            ConfigTransactionApplyError,
                        >,
                    > + Send,
            >,
        > + Send
        + Sync
        + 'static,
>;

/// Future returned by the daemon-owned config rollback hook.
pub type ConfigRollbackFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::proto::ConfigTransactionApplyResponse,
                    ConfigTransactionApplyError,
                >,
            > + Send,
    >,
>;

/// Daemon-owned hook for `ConfigService.RollbackConfigTransaction`.
///
/// The binary crate owns this because rollback resolves the retained history
/// entry and routes it through the same transaction executor as
/// `ApplyConfigTransaction`.
pub type ConfigRollbackFn = Arc<
    dyn Fn(
            crate::proto::RollbackConfigTransactionRequest,
            OwnedRuntimeConfigRequestContext,
        ) -> ConfigRollbackFuture
        + Send
        + Sync
        + 'static,
>;

/// Future returned by a daemon-owned runtime config mutation gate.
pub type ConfigMutationGateFuture =
    Pin<Box<dyn std::future::Future<Output = Result<(), ConfigTransactionApplyError>> + Send>>;

/// Hook used by persisted runtime-config mutators to fail closed while a
/// confirmed config transaction is applying or awaiting confirmation.
pub type ConfigMutationGateFn =
    Arc<dyn Fn(&'static str) -> ConfigMutationGateFuture + Send + Sync + 'static>;

/// Check an optional runtime-config mutation gate and map its failure to gRPC.
///
/// # Errors
///
/// Returns the gate's refusal of `operation` with the code and `CONFIG_*`
/// reason `ConfigService` uses for it, for example `FAILED_PRECONDITION` with
/// `CONFIG_TRANSACTION_PENDING` while a confirmed transaction is pending.
pub async fn check_config_mutation_gate(
    gate: &Option<ConfigMutationGateFn>,
    operation: &'static str,
) -> Result<(), Status> {
    if let Some(gate) = gate {
        gate(operation)
            .await
            .map_err(ConfigTransactionApplyError::into_status)?;
    }
    Ok(())
}

/// A durable config write that is written and fsynced but not yet published.
///
/// Holding one means the persistence failure modes an operator actually hits
/// — an unwritable config directory, a read-only mount, a full filesystem —
/// have already been ruled out. Committing it is a rename; dropping it
/// discards the write with no trace.
#[must_use = "a staged config write must be committed or explicitly dropped"]
pub(crate) struct StagedConfigWrite {
    commit_tx: tokio::sync::oneshot::Sender<
        tokio::sync::oneshot::Sender<crate::peer_types::ConfigPersistCommitOutcome>,
    >,
}

impl StagedConfigWrite {
    /// Publish a staged write with a typed post-runtime result.
    pub(crate) async fn commit_typed(self) -> Result<(), RuntimeConfigCommitError> {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        self.commit_tx
            .send(ack_tx)
            .map_err(|_| RuntimeConfigCommitError::HandoffLost)?;
        ack_rx
            .await
            .map_err(|_| RuntimeConfigCommitError::AcknowledgementLost)
            .and_then(|outcome| match outcome {
                crate::peer_types::ConfigPersistCommitOutcome::PublishedDurable => Ok(()),
                crate::peer_types::ConfigPersistCommitOutcome::NotPublished(error) => {
                    Err(RuntimeConfigCommitError::NotPublished(error))
                }
                crate::peer_types::ConfigPersistCommitOutcome::PublicationAmbiguous(error) => {
                    Err(RuntimeConfigCommitError::PublicationAmbiguous(error))
                }
            })
    }
}

/// Typed failure before any runtime mutation has been dispatched.
pub(crate) enum RuntimeConfigStageError {
    AcknowledgementLost,
    /// The stage acknowledgement did not arrive by the owner's pre-effect
    /// deadline. The dropped commit channel makes the config bridge discard
    /// the stage whenever the persister does answer.
    TimedOut,
    Rejected(crate::peer_types::CatalogMutationError),
    Write(String),
}

impl RuntimeConfigStageError {
    pub(crate) fn into_status(self) -> Status {
        match self {
            Self::AcknowledgementLost => {
                Status::internal("config bridge dropped persistence acknowledgement")
            }
            Self::TimedOut => Status::unavailable(STAGE_TIMED_OUT),
            Self::Rejected(error) => catalog_mutation_error_to_status(&error),
            Self::Write(message) => {
                Status::failed_precondition(format!("config persistence failed: {message}"))
            }
        }
    }
}

/// Typed failure after runtime mutation and publication began.
pub(crate) enum RuntimeConfigCommitError {
    HandoffLost,
    AcknowledgementLost,
    NotPublished(String),
    PublicationAmbiguous(String),
}

impl RuntimeConfigCommitError {
    pub(crate) fn into_status(self) -> Status {
        match self {
            Self::HandoffLost => {
                Status::internal("config bridge rejected the staged config commit before delivery")
            }
            Self::AcknowledgementLost => Status::internal(COMMIT_LOST),
            Self::NotPublished(error) => Status::internal(format!(
                "config persistence commit failed after the runtime change was applied \
                 (runtime and persisted config have drifted — SIGHUP or restart to \
                 reconcile): {error}"
            )),
            Self::PublicationAmbiguous(error) => Status::internal(format!(
                "config candidate is visible but its crash durability is unproved: {error}"
            )),
        }
    }

    pub(crate) fn fence_reason(&self) -> RuntimeConfigFenceReason {
        match self {
            Self::HandoffLost | Self::NotPublished(_) => RuntimeConfigFenceReason::KnownDivergence,
            Self::PublicationAmbiguous(_) => RuntimeConfigFenceReason::PublicationAmbiguous,
            Self::AcknowledgementLost => RuntimeConfigFenceReason::AcknowledgementLost,
        }
    }
}

const COMMIT_LOST: &str = "config bridge dropped the staged config write after the runtime change \
                           was applied (runtime and persisted config have drifted — SIGHUP or \
                           restart to reconcile)";

const STAGE_TIMED_OUT: &str = "config persistence did not stage the candidate in time; nothing \
                               was applied";

/// Reserve the on-disk write for a runtime-config event *before* the caller
/// mutates anything.
///
/// Shared by every persisted runtime CRUD path (neighbors, dynamic ranges,
/// policy/peer-group catalogs). The config bridge folds the event onto the
/// config snapshot, serializes it, and durably stages the result next to the
/// config file; this returns once that succeeded. Nothing is observable on
/// disk or on the wire yet.
///
/// That ordering is the contract: `FAILED_PRECONDITION` from a mutating RPC
/// means the request did nothing. Applying first and compensating afterwards
/// cannot honour it — re-adding a deleted neighbor produces a *new* session
/// with a new identity, a zeroed uptime, zeroed counters, and a fresh metric
/// series, and the teardown never even appears in the operator's flap count.
///
/// The caller holds the shared runtime-config lock across the whole
/// stage/apply/commit window, so a SIGHUP reload cannot read a stale TOML in
/// the middle of it.
///
/// The stage acknowledgement precedes every runtime effect, so it is bounded
/// by the owner's `pre_effect_deadline` (unbounded without an owner). A
/// stalled persister then ends the mutation as a clean no-effect instead of
/// consuming the settlement budget.
///
/// # Errors
///
/// Returns a typed staging error when the candidate cannot be written or its
/// acknowledgement misses the deadline. The caller has not mutated anything
/// at that point, and must not.
pub(crate) async fn stage_runtime_config_event_typed(
    permit: crate::peer_types::ConfigEventPermit,
    pre_effect_deadline: Option<tokio::time::Instant>,
    build_event: impl FnOnce(crate::peer_types::ConfigPersistAck) -> crate::peer_types::ConfigEvent,
) -> Result<StagedConfigWrite, RuntimeConfigStageError> {
    let (staged_rx, commit_tx) = permit.stage(build_event);
    crate::runtime_config_settlement::before_pre_effect_deadline(pre_effect_deadline, staged_rx)
        .await
        .ok_or(RuntimeConfigStageError::TimedOut)?
        .map_err(|_| RuntimeConfigStageError::AcknowledgementLost)?
        .map_err(|error| match error {
            crate::peer_types::ConfigPersistError::Rejected(error) => {
                RuntimeConfigStageError::Rejected(error)
            }
            crate::peer_types::ConfigPersistError::Write(message) => {
                RuntimeConfigStageError::Write(message)
            }
        })?;
    Ok(StagedConfigWrite { commit_tx })
}

/// Server-side deadline for every peer-manager mutation request.
///
/// Reads share a 2 s bound (`actor_read::PEER_MANAGER_READ_TIMEOUT`)
/// because they are O(peers) state lookups; mutations are a different
/// duration class. A single catalog mutation can legitimately rebuild the
/// resolved-policy snapshot for every live peer, and the published
/// large-fleet receipt (`docs/perf/irr-reload-realistic-mix-2026-08.md`:
/// 640 clients, per-client-best, F = 0.5) stamps that class of actor
/// occupancy at ~70 s plus a 133–145 s commit fan-out — roughly 215 s
/// daemon-side for one legitimate pass. 600 s keeps ~3x headroom over
/// that worst receipt while still converting a wedged actor into
/// `DEADLINE_EXCEEDED`.
const PEER_MANAGER_MUTATION_TIMEOUT: Duration = Duration::from_mins(10);

/// Send a peer-manager command built around a oneshot reply channel and
/// await the reply, bounded by [`PEER_MANAGER_MUTATION_TIMEOUT`].
///
/// # Errors
///
/// Returns `DEADLINE_EXCEEDED` when the deadline expires. The command may
/// still be applied by the actor afterwards — like any RPC deadline, the
/// outcome is unknown — but the error propagates out of the shielded body,
/// so the runtime-config lock guard drops instead of being held forever.
///
/// Returns `UNAVAILABLE` when the peer-manager command channel is closed,
/// so the command was never accepted and nothing was applied.
///
/// Returns `INTERNAL` when the peer manager accepted the command but
/// dropped its reply. The command may already have been applied.
pub(crate) async fn peer_manager_request<R>(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    build_command: impl FnOnce(oneshot::Sender<R>) -> PeerManagerCommand,
) -> Result<R, Status> {
    tokio::time::timeout(PEER_MANAGER_MUTATION_TIMEOUT, async {
        let (reply_tx, reply_rx) = oneshot::channel();
        peer_mgr_tx
            .send(build_command(reply_tx))
            .await
            .map_err(|_| Status::unavailable("peer manager unavailable"))?;
        reply_rx
            .await
            .map_err(|_| Status::internal("peer manager dropped reply"))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("peer manager mutation timed out"))?
}

pub(crate) enum OwnedCatalogDispatch {
    NotAccepted(Status),
    Replied(OwnedCatalogMutationOutcome),
    AcceptedReplyLost(Status),
}

/// Dispatch one settlement-owned catalog mutation with transport acceptance
/// kept distinct from loss of the actor's typed reply.
///
/// Only the send half is capped at the owner's pre-effect deadline: an
/// unaccepted command has no effect, while an accepted one may, so its reply
/// keeps `timeout` alone.
pub(crate) async fn dispatch_owned_catalog_mutation(
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    timeout: Duration,
    pre_effect_deadline: Option<tokio::time::Instant>,
    mutation: OwnedCatalogMutation,
) -> OwnedCatalogDispatch {
    let (reply_tx, reply_rx) = oneshot::channel();
    let command = PeerManagerCommand::OwnedCatalogMutation {
        mutation,
        reply: reply_tx,
    };
    let send_deadline = tokio::time::Instant::now() + timeout;
    let send_deadline = pre_effect_deadline.map_or(send_deadline, |cap| cap.min(send_deadline));
    match tokio::time::timeout_at(send_deadline, peer_mgr_tx.send(command)).await {
        Err(_) => OwnedCatalogDispatch::NotAccepted(Status::unavailable(
            "peer manager mutation queue timed out before accepting command",
        )),
        Ok(Err(_)) => OwnedCatalogDispatch::NotAccepted(Status::unavailable(
            "peer manager unavailable before accepting command",
        )),
        Ok(Ok(())) => {
            #[cfg(debug_assertions)]
            crate::runtime_config_settlement::settlement_test_control::hold(
                crate::runtime_config_settlement::settlement_test_control::Checkpoint::CatalogActorCommandAccepted,
            )
            .await;
            match tokio::time::timeout(timeout, reply_rx).await {
                Err(_) => OwnedCatalogDispatch::AcceptedReplyLost(Status::deadline_exceeded(
                    "peer manager accepted owned catalog mutation but reply timed out",
                )),
                Ok(Err(_)) => OwnedCatalogDispatch::AcceptedReplyLost(Status::internal(
                    "peer manager accepted owned catalog mutation but dropped its reply",
                )),
                Ok(Ok(outcome)) => OwnedCatalogDispatch::Replied(outcome),
            }
        }
    }
}

/// Attach a two-phase persistence acknowledgement to any owned catalog event.
pub(crate) fn with_catalog_persist_ack(
    mut event: ConfigEvent,
    ack: ConfigPersistAck,
) -> ConfigEvent {
    // Fill the slot in place so every other field, such as a neighbor's
    // interface scope, carries over unchanged.
    match &mut event {
        ConfigEvent::SetPolicy { ack: slot, .. }
        | ConfigEvent::DeletePolicy { ack: slot, .. }
        | ConfigEvent::SetNeighborSet { ack: slot, .. }
        | ConfigEvent::DeleteNeighborSet { ack: slot, .. }
        | ConfigEvent::SetGlobalImportChain { ack: slot, .. }
        | ConfigEvent::SetGlobalExportChain { ack: slot, .. }
        | ConfigEvent::ClearGlobalImportChain { ack: slot }
        | ConfigEvent::ClearGlobalExportChain { ack: slot }
        | ConfigEvent::SetNeighborImportChain { ack: slot, .. }
        | ConfigEvent::SetNeighborExportChain { ack: slot, .. }
        | ConfigEvent::ClearNeighborImportChain { ack: slot, .. }
        | ConfigEvent::ClearNeighborExportChain { ack: slot, .. }
        | ConfigEvent::SetPeerGroup { ack: slot, .. }
        | ConfigEvent::DeletePeerGroup { ack: slot, .. }
        | ConfigEvent::SetNeighborPeerGroup { ack: slot, .. }
        | ConfigEvent::ClearNeighborPeerGroup { ack: slot, .. } => *slot = Some(ack),
        _ => unreachable!("owned catalog mutation produced a non-catalog event"),
    }
    event
}

/// Configuration for the gRPC server beyond basic connectivity.
#[derive(Clone)]
pub struct ServeConfig {
    /// Local autonomous system number.
    pub asn: u32,
    /// Local BGP router ID (dotted-quad string).
    pub router_id: String,
    /// BGP listen port (typically 179).
    pub listen_port: u32,
    /// BGP socket addresses actually bound at startup.
    pub bound_listeners: Vec<SocketAddr>,
    /// Shared metrics registry for Prometheus exposition.
    pub metrics: BgpMetrics,
    /// Daemon start time for uptime calculation.
    pub start_time: tokio::time::Instant,
    /// Dedicated read-only peer-manager lane used only by core readiness.
    pub peer_mgr_readiness_tx: mpsc::Sender<PeerManagerReadinessQuery>,
    /// Operator queries admitted before session policy application.
    pub peer_mgr_operator_tx: mpsc::Sender<EnqueuedOperatorQuery>,
    /// The peer manager's published import roster (`GetPolicyStats`).
    pub import_roster: crate::import_roster::ImportRosterReader,
    /// The RIB manager's published export roster (`GetPolicyStats`).
    pub export_roster: rustbgpd_rib::export_roster::ExportRosterReader,
    /// The RIB manager's ADR-0141 injection lease table.
    pub injection_leases: Arc<rustbgpd_rib::injection_lease::InjectionLeases>,
    /// Dedicated type-narrow RIB lane used only by core readiness.
    pub rib_readiness_tx: mpsc::Sender<RibReadinessQuery>,
    /// Bounded RIB summary lane served during synchronous policy replacement.
    pub rib_summary_tx: mpsc::Sender<RibSummaryQuery>,
    /// The RIBs of the running VRFs.
    pub vrf_ribs: crate::rib_service::VrfRibs,
    /// Narrow synchronous reader for the latest authoritative validation snapshot.
    /// The closure clones its table Arcs and releases its watch borrow before
    /// returning. An absent table means no authoritative data for that table.
    pub validation_snapshot: ValidationSnapshotFn,
    /// Bounded actor-owned RTR cache inventory query lane.
    pub rpki_cache_queries: Option<crate::rpki_service::CacheQueries>,
    /// Shared snapshot reader for configured BMP collectors and their state.
    pub bmp_collector_snapshot: BmpCollectorSnapshotFn,
    /// Optional MRT dump trigger channel (None if MRT not configured).
    pub mrt_trigger_tx: Option<MrtTriggerTx>,
    /// Live count provider for locally-originated Type 2 MAC routes
    /// accepted by the RIB, keyed by VNI.
    pub evpn_originated_local_mac_count: OriginatedLocalMacCountFn,
    /// Live snapshot reader for the most recent
    /// `DataplaneReport.instance_status` rows and the instance
    /// definitions they were produced for. Returns an empty snapshot
    /// before the reconcile actor's first pass or when the dataplane
    /// actor is absent.
    pub evpn_instance_status_snapshot: InstanceStatusSnapshotFn,
    pub evpn_unscoped_apply_failure_snapshot: crate::evpn_service::UnscopedApplyFailureSnapshotFn,
    /// Live snapshot reader for the most recent ADR-0091
    /// managed-netdev status rows.
    pub evpn_managed_netdev_status_snapshot: ManagedNetdevStatusSnapshotFn,
    /// Live snapshot reader for the most recent
    /// `DataplaneReport.ip_vrf_status` rows. Returns an empty Vec
    /// when no IP-VRFs are configured or before the reconcile
    /// actor's first pass.
    pub evpn_ip_vrf_status_snapshot: crate::evpn_service::IpVrfStatusSnapshotFn,
    /// Live count provider for locally-originated Type 5 routes per
    /// IP-VRF (Gate 9 slice 6b). Returns 0 when the originator is
    /// not running (RR-only deployments without `[[evpn_ip_vrfs]]`).
    pub evpn_originated_ip_vrf_route_count: crate::evpn_service::OriginatedIpVrfRouteCountFn,
    /// Live count provider for installed remote Type 5 routes per
    /// IP-VRF (Gate 9 slice 6c). Returns 0 when no `[[evpn_ip_vrfs]]`
    /// are configured.
    pub evpn_installed_ip_vrf_route_count: crate::evpn_service::InstalledIpVrfRouteCountFn,
    /// Live snapshot reader for current remote Type 5 projection-drop
    /// counts by bounded `(vrf, reason)` labels.
    pub evpn_remote_ip_prefix_drop_counts: crate::evpn_service::RemoteIpPrefixDropCountSnapshotFn,
    /// Live snapshot reader for current remote L2 projection-drop counts
    /// by bounded `(vni, reason)` labels.
    pub evpn_l2_remote_route_drop_counts: crate::evpn_service::L2RemoteRouteDropCountSnapshotFn,
    /// Live snapshot reader for ADR-0059 FDB nexthop-group owned
    /// state. Returns an empty summary when the dataplane actor is
    /// not running.
    pub evpn_fdb_nexthop_snapshot: crate::evpn_service::FdbNexthopSnapshotFn,
    /// Live snapshot reader for current EVPN BUM/AC-gate enforcement
    /// intent. Returns an empty table when the segment actor has not
    /// published yet or is absent.
    pub evpn_bum_enforcement_snapshot: BumEnforcementSnapshotFn,
    /// Live snapshot reader for ADR-0085 same-ESI local-bias
    /// eligibility.
    pub evpn_same_esi_bias_snapshot: SameEsiBiasSnapshotFn,
    /// Live read of composed Ethernet Segment drain reasons.
    pub evpn_es_drain_reasons: EthernetSegmentDrainReasonsFn,
    /// Live read of per-segment advertised DF state and pending recovery.
    pub evpn_es_df_status: crate::evpn_service::EthernetSegmentDfStatusFn,
    /// Live model reader for the committed ADR-0063 EVPN runtime
    /// generation. Generation 1 is the startup snapshot; later
    /// coordinator slices publish newer committed models here.
    pub evpn_runtime_model: EvpnRuntimeModelFn,
    /// Optional EVPN runtime apply hook. Present only on the daemon
    /// path that owns the ADR-0063 coordinator.
    pub evpn_runtime_apply: Option<EvpnRuntimeApplyFn>,
    /// Optional duplicate-MAC quarantine manual-clear hook. Present
    /// only when the EVPN originator actor is running.
    pub evpn_duplicate_mac_clear: Option<DuplicateMacClearFn>,
    /// Atomic actor-published set of active duplicate-MAC quarantines.
    pub evpn_duplicate_mac_quarantine_snapshot:
        crate::evpn_service::DuplicateMacQuarantineSnapshotFn,
    /// Optional ADR-0084 Ethernet Segment drain hook. Present only
    /// when the EVPN segment actor is running.
    pub evpn_es_drain: Option<crate::evpn_service::EthernetSegmentDrainFn>,
    /// Live snapshot reader for RFC 7999 BLACKHOLE kernel discard
    /// install state. Returns an empty list when the discard actor is
    /// disabled or has not observed any BLACKHOLE best routes.
    pub blackhole_discard_snapshot: crate::rib_service::BlackholeDiscardSnapshotFn,
    /// Live snapshot reader for ADR-0061 general unicast FIB route
    /// install state. Returns an empty list when no `[[fib_tables]]`
    /// are configured or before the actor's first reconcile pass.
    pub fib_route_snapshot: crate::rib_service::FibRouteSnapshotReader,
    /// Daemon hook for runtime `[[fib_tables]]` CRUD (gRPC `SetFibTable` /
    /// `DeleteFibTable` / `ListFibTables`). `None` disables the mutating RPCs
    /// (they return `FAILED_PRECONDITION`). Wired in `main.rs` where the
    /// FIB actor sender, validator, and config persistence are visible.
    pub fib_table_control: Option<crate::rib_service::FibTableControlFn>,
    /// Whether `[global.next_hop_tracking]` is enabled at startup. When true,
    /// received and best route rows report the stored next-hop reachability
    /// bit; advertised rows omit it.
    pub next_hop_tracking_enabled: bool,
    /// Read lane for the configured next-hop owner.
    pub next_hops: Option<crate::rib_service::NextHopReader>,
    /// Daemon hook for gNMI Set. `None` keeps gNMI Set closed with
    /// `UNIMPLEMENTED`.
    pub gnmi_set: Option<GnmiSetFn>,
    /// Daemon hook for config transaction apply. `None` fails closed with
    /// `FAILED_PRECONDITION`.
    pub config_transaction_apply: Option<ConfigTransactionApplyFn>,
    /// Daemon hook for confirmed config transaction confirmation.
    pub config_transaction_confirm: Option<ConfigTransactionConfirmFn>,
    /// Daemon hook for confirmed config transaction abort/rollback.
    pub config_transaction_abort: Option<ConfigTransactionAbortFn>,
    /// Daemon hook for confirmed config transaction status.
    pub config_transaction_status: Option<ConfigTransactionStatusFn>,
    pub last_sighup_reload: Option<LastSighupReloadFn>,
    /// Daemon hook for listing the applied-config history. `None` fails
    /// closed with `FAILED_PRECONDITION`.
    pub config_history_list: Option<ConfigHistoryListFn>,
    /// Daemon hook for rolling back to a retained applied config through the
    /// transaction executor. `None` fails closed with `FAILED_PRECONDITION`.
    pub config_rollback: Option<ConfigRollbackFn>,
    /// Daemon hook for read-only retained rollback plans.
    pub config_rollback_preview: Option<ConfigRollbackPreviewFn>,
    /// Descriptor-pinned runtime-state authority used only for temporary
    /// streamed config-plan ingress. `None` keeps that RPC fail-closed.
    pub stream_plan_runtime_state_directory: Option<StreamPlanStorage>,
    /// The streamed config-plan state every run of the server shares. Pass
    /// `StreamPlanSlot::default()`.
    pub stream_plan: StreamPlanSlot,
    /// Process-wide `WatchEvents` admission, shared even across restarts.
    pub watch_slots: WatchEventSlots,
    /// Daemon hook used to reject persisted runtime-config mutations while a
    /// confirmed transaction is pending.
    pub config_mutation_gate: Option<ConfigMutationGateFn>,
    /// Shared serialization lock for persisted runtime config mutations and
    /// SIGHUP reload. The daemon wires this to dynamic-neighbor CRUD and
    /// FIB-table CRUD so accepted runtime mutations cannot be clobbered by a
    /// reload that read stale TOML before the persistence acknowledgement.
    pub runtime_config_lock: RuntimeConfigCoordinator,
    /// Process-wide fail-stop owner roster used by settlement-owned runtime
    /// mutations.
    pub runtime_config_settlement: RuntimeConfigSettlementWatchdog,
    /// The same process availability gate retained by every registered owner.
    pub daemon_gate: DaemonGate,
    /// Live ADR-0061 per-route FIB dataplane event source. This is
    /// separate from the aggregate dataplane poller so route events
    /// are not delayed by snapshot polling.
    pub dataplane_route_events: Option<BridgeEvents>,
    /// Live snapshot reader for ADR-0067 single-hop and multihop BFD session state.
    /// Returns an empty list when no BFD sessions are configured or off Linux.
    pub bfd_session_snapshot: crate::bfd_service::BfdSessionSnapshotFn,
    /// Live ADR-0067 BFD session-event source (state transitions) for the
    /// unified `WatchEvents` stream. `None` disables the BFD event stream.
    pub bfd_events: Option<BridgeEvents>,
    /// Read-only `VrfService.ListVrfs` status provider for configured
    /// `[[vrfs]]`. Returns an empty list when no VRFs are configured.
    pub vrf_status: VrfStateProvider,
}

/// Resolved gRPC listener configuration.
#[derive(Clone, Debug)]
pub struct ListenerConfig {
    pub endpoint: ListenerEndpoint,
    /// ADR-0064 listener method-tier ceiling. A ceiling below `Mutating`
    /// also makes every mutating handler refuse the call itself.
    pub max_tier: AuthTier,
    /// Global ADR-0064 principal-to-role map; role ceilings are
    /// enforced unconditionally.
    pub roles: Arc<BTreeMap<String, PrincipalRole>>,
    pub credential_store: CredentialStore,
    pub credential_index: usize,
    /// Restart-pinned opt-in TLS expiry warning window; zero disables warnings.
    pub tls_expiry_warning_seconds: u32,
    /// Optional stable principal label for audit records. Bearer-token
    /// and UDS listeners may use it to avoid placeholder identities in
    /// `grpc_authz` logs; mTLS listeners derive their audit principal
    /// from the peer certificate instead.
    pub principal: Option<String>,
}

impl ListenerConfig {
    #[must_use]
    pub fn auth_enabled(&self) -> bool {
        self.credential_store
            .load()
            .listener(self.credential_index)
            .bearer
            .is_some()
    }

    #[must_use]
    pub fn tls_enabled(&self) -> bool {
        self.credential_store
            .load()
            .listener(self.credential_index)
            .tls
            .is_some()
    }

    /// Whether mutual TLS client-certificate authentication is enabled on this
    /// listener. Today gRPC TLS always requires `tls_client_ca_file`, so TLS
    /// and mTLS coincide.
    #[must_use]
    pub fn mtls_enabled(&self) -> bool {
        self.tls_enabled()
    }

    #[must_use]
    pub fn credential_store(&self) -> CredentialStore {
        self.credential_store.clone()
    }
}

/// Listener transport.
#[derive(Clone, Debug)]
pub enum ListenerEndpoint {
    Tcp(SocketAddr),
    Uds { path: PathBuf, mode: u32 },
}

fn tcp_audit_context(
    addr: SocketAddr,
    max_tier: AuthTier,
    roles: Arc<BTreeMap<String, PrincipalRole>>,
    bearer_enabled: bool,
    tls_enabled: bool,
    configured_principal: Option<&str>,
) -> GrpcAuthAuditContext {
    // `bearer_enabled` reflects the resolved credential generation —
    // static token *or* the dynamic credential store. TCP listeners are
    // always fed by the dynamic store (`.with_dynamic_bearer` below), so
    // the audit label must key off this flag, not a static token.
    let (authn, principal) = if tls_enabled {
        (GrpcAuthnKind::Mtls, "mtls-unresolved".to_string())
    } else if bearer_enabled {
        (
            GrpcAuthnKind::BearerToken,
            configured_principal.unwrap_or("bearer-token").to_string(),
        )
    } else {
        (GrpcAuthnKind::None, "unauthenticated".to_string())
    };
    let context = GrpcAuthAuditContext::new(format!("tcp://{addr}"), max_tier, authn, principal)
        .with_roles(roles);
    if tls_enabled {
        context.with_mtls_peer_principal()
    } else {
        context
    }
}

fn uds_audit_context(
    path: &Path,
    mode: u32,
    max_tier: AuthTier,
    roles: Arc<BTreeMap<String, PrincipalRole>>,
    bearer_enabled: bool,
    configured_principal: Option<&str>,
) -> GrpcAuthAuditContext {
    let (authn, principal, implicit_operator) = if let Some(principal) = configured_principal {
        (
            if bearer_enabled {
                GrpcAuthnKind::BearerToken
            } else {
                GrpcAuthnKind::Uds
            },
            principal.to_string(),
            false,
        )
    } else if uds_mode_is_owner_only(mode) {
        // ADR-0064 amendment: the owner-only socket mode is the
        // authentication, so clients are authorized as the implicit
        // `local-operator` operator identity without a roles entry.
        (
            if bearer_enabled {
                GrpcAuthnKind::BearerToken
            } else {
                GrpcAuthnKind::UdsOwner
            },
            LOCAL_OPERATOR_PRINCIPAL.to_string(),
            true,
        )
    } else if bearer_enabled {
        (
            GrpcAuthnKind::BearerToken,
            "bearer-token".to_string(),
            false,
        )
    } else {
        (GrpcAuthnKind::Uds, format!("uds:{}", path.display()), false)
    };
    let context = GrpcAuthAuditContext::new(
        format!("unix://{}", path.display()),
        max_tier,
        authn,
        principal,
    )
    .with_roles(roles);
    if implicit_operator {
        context.with_implicit_local_operator()
    } else {
        context
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AuthInterceptor {
    credential_store: Option<CredentialStore>,
    credential_index: usize,
    static_bearer: Option<crate::authz_runtime::BearerAuthSecret>,
    #[cfg(test)]
    audit_observer: Option<Arc<std::sync::Mutex<Option<crate::audit::GrpcAuditHandle>>>>,
}

impl AuthInterceptor {
    fn new(credential_store: CredentialStore, credential_index: usize) -> Self {
        Self {
            credential_store: Some(credential_store),
            credential_index,
            static_bearer: None,
            #[cfg(test)]
            audit_observer: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_token(token: Option<&str>) -> Self {
        Self {
            credential_store: None,
            credential_index: 0,
            static_bearer: token.map(crate::authz_runtime::BearerAuthSecret::from_token),
            audit_observer: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_audit_observer(
        mut self,
        observer: Arc<std::sync::Mutex<Option<crate::audit::GrpcAuditHandle>>>,
    ) -> Self {
        self.audit_observer = Some(observer);
        self
    }
}

/// Wire `GetLastSighupReload`: the recorded receipt and the RIB query its
/// live convergence needs. Without the query every complete reload would
/// read `applied`, so both listener kinds register through this one place.
fn with_sighup_reload_status(
    service: ConfigService,
    last_sighup_reload: Option<LastSighupReloadFn>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
) -> ConfigService {
    service
        .with_last_sighup_reload(last_sighup_reload)
        .with_rib_query(rib_query_tx)
}

/// LAN-1681 handler-level belt behind the tier layer: a listener whose
/// ceiling is below `Mutating` refuses every mutating handler itself.
pub(crate) fn read_only_rejection(max_tier: AuthTier) -> Option<Status> {
    if max_tier.is_read_only_ceiling() {
        Some(Status::permission_denied(
            "listener is read-only; mutating RPCs are not permitted",
        ))
    } else {
        None
    }
}

/// How long a runtime config mutation waits for a config-persistence permit
/// before refusing the mutation. Shared by every persisting mutation path so
/// they refuse a busy persistence queue at the same deadline.
pub const CONFIG_PERSIST_RESERVE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) async fn reserve_config_event_slot(
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    principal: Option<Arc<str>>,
) -> Result<Option<crate::peer_types::ConfigEventPermit>, Status> {
    let Some(tx) = config_tx else {
        return Ok(None);
    };

    let permit = tokio::time::timeout(CONFIG_PERSIST_RESERVE_TIMEOUT, tx.reserve_owned())
        .await
        .map_err(|_| {
            Status::unavailable("config persistence queue busy — refusing mutation to avoid drift")
        })?
        .map_err(|_| Status::unavailable("config persistence unavailable"))?;

    Ok(Some(crate::peer_types::ConfigEventPermit::new(
        permit, principal,
    )))
}

impl Interceptor for AuthInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(store) = &self.credential_store {
            let pinned = request
                .extensions()
                .get::<PinnedCredentialGeneration>()
                .cloned();
            let generation = pinned.is_none().then(|| store.load());
            let bearer_auth = pinned
                .as_ref()
                .and_then(PinnedCredentialGeneration::bearer)
                .or_else(|| {
                    generation.as_ref().and_then(|generation| {
                        generation.listener(self.credential_index).bearer.as_ref()
                    })
                });
            if let Some(bearer_auth) = bearer_auth {
                bearer_auth.authenticate_metadata(request.metadata())?;
            }
        } else if let Some(bearer_auth) = &self.static_bearer {
            bearer_auth.authenticate_metadata(request.metadata())?;
        }
        #[cfg(test)]
        if let (Some(observer), Some(handle)) = (
            self.audit_observer.as_ref(),
            request.extensions().get::<crate::audit::GrpcAuditHandle>(),
        ) {
            *observer.lock().expect("audit observer mutex poisoned") = Some(handle.clone());
        }
        Ok(request)
    }
}

const fn tcp_stream_plan_authenticated(tls_enabled: bool, bearer_enabled: bool) -> bool {
    tls_enabled || bearer_enabled
}

const fn uds_stream_plan_authenticated(bearer_enabled: bool, mode: u32) -> bool {
    bearer_enabled || uds_mode_is_owner_only(mode)
}

/// Descriptor-pinned runtime-state authority and display path for temporary
/// streamed config-plan ingress.
#[derive(Clone)]
pub struct StreamPlanStorage {
    pub directory: Arc<std::fs::File>,
    pub display_path: std::path::PathBuf,
}

/// Per-listener access to the process-wide streamed config-plan state. A
/// request resolves the state so failed runtime-state preparation is retried
/// after the directory is repaired.
#[derive(Clone)]
pub struct StreamPlanProvider {
    slot: StreamPlanSlot,
    storage: Option<StreamPlanStorage>,
}

impl StreamPlanProvider {
    pub(crate) fn state(
        &self,
    ) -> Result<Arc<crate::config_service::stream::StreamPlanState>, String> {
        self.slot.get_or_prepare(self.storage.as_ref())
    }
}

/// The streamed config-plan state of one daemon: its issued plan tokens and
/// its one-at-a-time plan admission. Every clone shares one slot, prepared by
/// the first [`serve`] run that needs it, so a gRPC server restarted in place
/// keeps honoring tokens issued before the restart and never admits a second
/// plan beside one still running on an older connection. A failed preparation
/// is retried by a later request once the runtime-state directory is repaired.
#[derive(Clone, Default)]
pub struct StreamPlanSlot(
    Arc<std::sync::Mutex<Option<Arc<crate::config_service::stream::StreamPlanState>>>>,
);

impl StreamPlanSlot {
    fn get_or_prepare(
        &self,
        runtime_state_directory: Option<&StreamPlanStorage>,
    ) -> Result<Arc<crate::config_service::stream::StreamPlanState>, String> {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = slot.as_ref() {
            return Ok(Arc::clone(state));
        }
        let state = prepare_stream_plan_state(runtime_state_directory)?;
        *slot = Some(Arc::clone(&state));
        Ok(state)
    }
}

/// The error names the folder and the cause, for the log and for the client.
fn prepare_stream_plan_state(
    runtime_state_directory: Option<&StreamPlanStorage>,
) -> Result<Arc<crate::config_service::stream::StreamPlanState>, String> {
    let directory = runtime_state_directory
        .ok_or_else(|| "the daemon has no usable runtime-state directory".to_string())?;
    crate::config_service::stream::StreamPlanState::prepare(
        directory.directory.as_ref(),
        &directory.display_path,
    )
    .inspect_err(|error| warn!(%error, "streamed config-plan storage unavailable"))
}

/// Start all configured gRPC listeners. Runs until the shutdown signal fires
/// or a listener exits unexpectedly.
///
/// # Panics
///
/// Panics if the dataplane event broadcaster mutex is poisoned —
/// a `Mutex` is poisoned when a thread panics while holding the
/// guard, not on `.await`. The dataplane code paths that lock
/// this mutex do trivial assignments and don't call any code
/// that could panic mid-guard, so poisoning is not expected in
/// practice; expressing the failure as a panic rather than a
/// fallback matches the broader daemon convention for "should
/// be unreachable" lock acquisitions on startup paths.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "startup wiring and listener readiness aggregation for gRPC server"
)]
pub async fn serve(
    listeners: Vec<ListenerConfig>,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    config: ServeConfig,
    shutdown_rx: oneshot::Receiver<()>,
    rpc_shutdown_tx: watch::Sender<bool>,
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    startup_tx: oneshot::Sender<Result<(), String>>,
) {
    let (listener_shutdown_tx, listener_shutdown_rx) = watch::channel(false);
    let mut listener_tasks = JoinSet::new();
    let mut listener_startup = Vec::with_capacity(listeners.len());
    let dataplane_events = dataplane_event_broadcaster();
    let stream_plan = StreamPlanProvider {
        slot: config.stream_plan.clone(),
        storage: config.stream_plan_runtime_state_directory.clone(),
    };
    // Now rather than at the first plan, so that an unusable directory is
    // logged at startup.
    let _ = stream_plan.state();

    for listener in listeners {
        let (listener_startup_tx, listener_startup_rx) = oneshot::channel();
        listener_startup.push(listener_startup_rx);
        let rib_tx = rib_tx.clone();
        let rib_query_tx = rib_query_tx.clone();
        let peer_mgr_tx = peer_mgr_tx.clone();
        let config = config.clone();
        let dataplane_events = dataplane_events.clone();
        let rpc_shutdown_tx = rpc_shutdown_tx.clone();
        let config_tx = config_tx.clone();
        let shutdown_rx = listener_shutdown_rx.clone();
        let stream_plan = stream_plan.clone();
        listener_tasks.spawn(async move {
            Box::pin(run_listener(
                listener,
                rib_tx,
                rib_query_tx,
                peer_mgr_tx,
                config,
                dataplane_events,
                shutdown_rx,
                rpc_shutdown_tx,
                config_tx,
                stream_plan,
                listener_startup_tx,
            ))
            .await
        });
    }

    let mut startup_result = Ok(());
    for listener_startup_rx in listener_startup {
        match listener_startup_rx.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                startup_result = Err(error);
            }
            Err(error) => {
                startup_result = Err(format!(
                    "gRPC listener exited before reporting startup status: {error}"
                ));
            }
        }
    }
    let startup_failed = startup_result.is_err();
    let _ = startup_tx.send(startup_result);

    if startup_failed {
        let _ = listener_shutdown_tx.send(true);
    } else {
        tokio::select! {
            () = async {
                let _ = shutdown_rx.await;
            } => {
                let _ = listener_shutdown_tx.send(true);
            }
            result = listener_tasks.join_next() => {
                match result {
                    Some(Ok(Err(err))) => error!(error = %err, "gRPC listener exited unexpectedly"),
                    Some(Err(err)) => error!(error = %err, "gRPC listener task panicked"),
                    Some(Ok(Ok(()))) | None => error!("gRPC listener exited unexpectedly"),
                }
                let _ = listener_shutdown_tx.send(true);
            }
        }
    }

    // Tonic waits for active streaming RPCs during graceful shutdown. Give
    // every listener one shared grace deadline, then cancel the stragglers.
    let listener_shutdown_deadline = tokio::time::Instant::now() + GRPC_LISTENER_SHUTDOWN_GRACE;
    let graceful_drain = async {
        while let Some(result) = listener_tasks.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => error!(error = %err, "gRPC listener exit during shutdown"),
                Err(err) => error!(error = %err, "gRPC listener task panicked during shutdown"),
            }
        }
    };
    if tokio::time::timeout_at(listener_shutdown_deadline, graceful_drain)
        .await
        .is_err()
    {
        warn!(
            remaining_listeners = listener_tasks.len(),
            grace_ms = GRPC_LISTENER_SHUTDOWN_GRACE.as_millis(),
            "gRPC listener shutdown grace expired; aborting remaining listeners"
        );
        listener_tasks.abort_all();
        while let Some(result) = listener_tasks.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => error!(error = %err, "gRPC listener exit after shutdown abort"),
                Err(err) if err.is_cancelled() => {}
                Err(err) => {
                    error!(error = %err, "gRPC listener task panicked during shutdown abort");
                }
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "startup wiring for one listener"
)]
async fn run_listener(
    listener: ListenerConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    config: ServeConfig,
    dataplane_events: DataplaneEventBroadcaster,
    shutdown_rx: watch::Receiver<bool>,
    rpc_shutdown_tx: watch::Sender<bool>,
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    stream_plan: StreamPlanProvider,
    startup_tx: oneshot::Sender<Result<(), String>>,
) -> Result<(), String> {
    let asn = config.asn;
    let router_id = config.router_id;
    let metrics = config.metrics;
    let global = GlobalService::new(asn, router_id.clone(), config.listen_port, metrics.clone())
        .with_bound_listeners(&config.bound_listeners);
    let start_time = config.start_time;
    let peer_mgr_readiness_tx = config.peer_mgr_readiness_tx;
    let peer_mgr_operator_tx = config.peer_mgr_operator_tx;
    let import_roster = config.import_roster;
    let export_roster = config.export_roster;
    let injection_leases = config.injection_leases;
    let rib_readiness_tx = config.rib_readiness_tx;
    let vrf_ribs = config.vrf_ribs;
    let rib_summary_tx = config.rib_summary_tx;
    let validation_snapshot = config.validation_snapshot;
    let rpki_cache_queries = config.rpki_cache_queries;
    let bmp_collector_snapshot = config.bmp_collector_snapshot;
    let mrt_trigger_tx = config.mrt_trigger_tx;
    let evpn_originated_local_mac_count = config.evpn_originated_local_mac_count;
    let evpn_instance_status_snapshot = config.evpn_instance_status_snapshot;
    let evpn_unscoped_apply_failure_snapshot = config.evpn_unscoped_apply_failure_snapshot;
    let evpn_managed_netdev_status_snapshot = config.evpn_managed_netdev_status_snapshot;
    let evpn_ip_vrf_status_snapshot = config.evpn_ip_vrf_status_snapshot;
    let evpn_originated_ip_vrf_route_count = config.evpn_originated_ip_vrf_route_count;
    let evpn_installed_ip_vrf_route_count = config.evpn_installed_ip_vrf_route_count;
    let evpn_remote_ip_prefix_drop_counts = config.evpn_remote_ip_prefix_drop_counts;
    let evpn_l2_remote_route_drop_counts = config.evpn_l2_remote_route_drop_counts;
    let evpn_fdb_nexthop_snapshot = config.evpn_fdb_nexthop_snapshot;
    let evpn_bum_enforcement_snapshot = config.evpn_bum_enforcement_snapshot;
    let evpn_same_esi_bias_snapshot = config.evpn_same_esi_bias_snapshot;
    let evpn_es_drain_reasons = config.evpn_es_drain_reasons;
    let evpn_es_df_status = config.evpn_es_df_status;
    let evpn_runtime_model = config.evpn_runtime_model;
    let evpn_runtime_apply = config.evpn_runtime_apply;
    let evpn_duplicate_mac_clear = config.evpn_duplicate_mac_clear;
    let evpn_duplicate_mac_quarantine_snapshot = config.evpn_duplicate_mac_quarantine_snapshot;
    let evpn_es_drain = config.evpn_es_drain;
    let blackhole_discard_snapshot = config.blackhole_discard_snapshot;
    let fib_route_snapshot = config.fib_route_snapshot;
    let fib_table_control = config.fib_table_control;
    let next_hop_tracking_enabled = config.next_hop_tracking_enabled;
    let gnmi_set = config.gnmi_set;
    let config_transaction_apply = config.config_transaction_apply;
    let config_transaction_confirm = config.config_transaction_confirm;
    let config_transaction_abort = config.config_transaction_abort;
    let config_transaction_status = config.config_transaction_status;
    let last_sighup_reload = config.last_sighup_reload;
    let config_history_list = config.config_history_list;
    let config_rollback = config.config_rollback;
    let config_rollback_preview = config.config_rollback_preview;
    let config_mutation_gate = config.config_mutation_gate;
    let runtime_config_lock = config.runtime_config_lock;
    let runtime_config_settlement = config.runtime_config_settlement;
    let daemon_gate = config.daemon_gate;
    let dataplane_route_events = config.dataplane_route_events;
    let bfd_session_snapshot = config.bfd_session_snapshot;
    let bfd_events = config.bfd_events;
    let vrf_status = config.vrf_status;
    let ListenerConfig {
        endpoint,
        max_tier,
        roles,
        credential_store,
        credential_index,
        tls_expiry_warning_seconds,
        principal,
    } = listener;

    match endpoint {
        ListenerEndpoint::Tcp(addr) => {
            Box::pin(run_tcp_listener(
                addr,
                max_tier,
                roles,
                credential_store,
                credential_index,
                tls_expiry_warning_seconds,
                principal,
                rib_tx,
                rib_query_tx,
                rib_readiness_tx,
                rib_summary_tx,
                vrf_ribs,
                validation_snapshot.clone(),
                rpki_cache_queries.clone(),
                bmp_collector_snapshot.clone(),
                peer_mgr_tx,
                peer_mgr_readiness_tx,
                peer_mgr_operator_tx,
                import_roster.clone(),
                export_roster.clone(),
                Arc::clone(&injection_leases),
                asn,
                router_id,
                global,
                metrics,
                start_time,
                mrt_trigger_tx,
                evpn_originated_local_mac_count,
                evpn_instance_status_snapshot,
                evpn_unscoped_apply_failure_snapshot,
                evpn_managed_netdev_status_snapshot,
                evpn_ip_vrf_status_snapshot,
                evpn_originated_ip_vrf_route_count,
                evpn_installed_ip_vrf_route_count,
                evpn_remote_ip_prefix_drop_counts,
                evpn_l2_remote_route_drop_counts,
                evpn_fdb_nexthop_snapshot,
                evpn_bum_enforcement_snapshot,
                evpn_same_esi_bias_snapshot,
                evpn_es_drain_reasons,
                evpn_es_df_status,
                evpn_runtime_model,
                evpn_runtime_apply,
                evpn_duplicate_mac_clear,
                evpn_duplicate_mac_quarantine_snapshot,
                evpn_es_drain.clone(),
                blackhole_discard_snapshot,
                fib_route_snapshot,
                fib_table_control,
                next_hop_tracking_enabled,
                config.next_hops,
                gnmi_set,
                config_transaction_apply,
                config_transaction_confirm,
                config_transaction_abort,
                config_transaction_status,
                last_sighup_reload,
                config_history_list,
                config_rollback,
                config_rollback_preview,
                config_mutation_gate,
                runtime_config_lock,
                runtime_config_settlement,
                daemon_gate,
                dataplane_route_events,
                bfd_session_snapshot,
                bfd_events,
                vrf_status,
                config.watch_slots,
                dataplane_events,
                shutdown_rx,
                rpc_shutdown_tx,
                config_tx,
                stream_plan,
                startup_tx,
            ))
            .await
        }
        ListenerEndpoint::Uds { path, mode } => {
            Box::pin(run_uds_listener(
                path,
                mode,
                max_tier,
                roles,
                credential_store,
                credential_index,
                principal,
                rib_tx,
                rib_query_tx,
                rib_readiness_tx,
                rib_summary_tx,
                vrf_ribs,
                validation_snapshot,
                rpki_cache_queries,
                bmp_collector_snapshot,
                peer_mgr_tx,
                peer_mgr_readiness_tx,
                peer_mgr_operator_tx,
                import_roster.clone(),
                export_roster.clone(),
                Arc::clone(&injection_leases),
                asn,
                router_id,
                global,
                metrics,
                start_time,
                mrt_trigger_tx,
                evpn_originated_local_mac_count,
                evpn_instance_status_snapshot,
                evpn_unscoped_apply_failure_snapshot,
                evpn_managed_netdev_status_snapshot,
                evpn_ip_vrf_status_snapshot,
                evpn_originated_ip_vrf_route_count,
                evpn_installed_ip_vrf_route_count,
                evpn_remote_ip_prefix_drop_counts,
                evpn_l2_remote_route_drop_counts,
                evpn_fdb_nexthop_snapshot,
                evpn_bum_enforcement_snapshot,
                evpn_same_esi_bias_snapshot,
                evpn_es_drain_reasons,
                evpn_es_df_status,
                evpn_runtime_model,
                evpn_runtime_apply,
                evpn_duplicate_mac_clear,
                evpn_duplicate_mac_quarantine_snapshot,
                evpn_es_drain,
                blackhole_discard_snapshot,
                fib_route_snapshot,
                fib_table_control,
                next_hop_tracking_enabled,
                config.next_hops,
                gnmi_set,
                config_transaction_apply,
                config_transaction_confirm,
                config_transaction_abort,
                config_transaction_status,
                last_sighup_reload,
                config_history_list,
                config_rollback,
                config_rollback_preview,
                config_mutation_gate,
                runtime_config_lock,
                runtime_config_settlement,
                daemon_gate,
                dataplane_route_events,
                bfd_session_snapshot,
                bfd_events,
                vrf_status,
                config.watch_slots,
                dataplane_events,
                shutdown_rx,
                rpc_shutdown_tx,
                config_tx,
                stream_plan,
                startup_tx,
            ))
            .await
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "startup wiring for one listener"
)]
async fn run_tcp_listener(
    addr: SocketAddr,
    max_tier: AuthTier,
    roles: Arc<BTreeMap<String, PrincipalRole>>,
    credential_store: CredentialStore,
    credential_index: usize,
    tls_expiry_warning_seconds: u32,
    principal: Option<String>,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    rib_readiness_tx: mpsc::Sender<RibReadinessQuery>,
    rib_summary_tx: mpsc::Sender<RibSummaryQuery>,
    vrf_ribs: crate::rib_service::VrfRibs,
    validation_snapshot: ValidationSnapshotFn,
    rpki_cache_queries: Option<crate::rpki_service::CacheQueries>,
    bmp_collector_snapshot: BmpCollectorSnapshotFn,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    peer_mgr_readiness_tx: mpsc::Sender<PeerManagerReadinessQuery>,
    peer_mgr_operator_tx: mpsc::Sender<EnqueuedOperatorQuery>,
    import_roster: crate::import_roster::ImportRosterReader,
    export_roster: rustbgpd_rib::export_roster::ExportRosterReader,
    injection_leases: Arc<rustbgpd_rib::injection_lease::InjectionLeases>,
    asn: u32,
    router_id: String,
    global: GlobalService,
    metrics: BgpMetrics,
    start_time: tokio::time::Instant,
    mrt_trigger_tx: Option<MrtTriggerTx>,
    evpn_originated_local_mac_count: OriginatedLocalMacCountFn,
    evpn_instance_status_snapshot: InstanceStatusSnapshotFn,
    evpn_unscoped_apply_failure_snapshot: crate::evpn_service::UnscopedApplyFailureSnapshotFn,
    evpn_managed_netdev_status_snapshot: ManagedNetdevStatusSnapshotFn,
    evpn_ip_vrf_status_snapshot: crate::evpn_service::IpVrfStatusSnapshotFn,
    evpn_originated_ip_vrf_route_count: crate::evpn_service::OriginatedIpVrfRouteCountFn,
    evpn_installed_ip_vrf_route_count: crate::evpn_service::InstalledIpVrfRouteCountFn,
    evpn_remote_ip_prefix_drop_counts: crate::evpn_service::RemoteIpPrefixDropCountSnapshotFn,
    evpn_l2_remote_route_drop_counts: crate::evpn_service::L2RemoteRouteDropCountSnapshotFn,
    evpn_fdb_nexthop_snapshot: crate::evpn_service::FdbNexthopSnapshotFn,
    evpn_bum_enforcement_snapshot: BumEnforcementSnapshotFn,
    evpn_same_esi_bias_snapshot: SameEsiBiasSnapshotFn,
    evpn_es_drain_reasons: EthernetSegmentDrainReasonsFn,
    evpn_es_df_status: crate::evpn_service::EthernetSegmentDfStatusFn,
    evpn_runtime_model: EvpnRuntimeModelFn,
    evpn_runtime_apply: Option<EvpnRuntimeApplyFn>,
    evpn_duplicate_mac_clear: Option<DuplicateMacClearFn>,
    evpn_duplicate_mac_quarantine_snapshot: crate::evpn_service::DuplicateMacQuarantineSnapshotFn,
    evpn_es_drain: Option<crate::evpn_service::EthernetSegmentDrainFn>,
    blackhole_discard_snapshot: crate::rib_service::BlackholeDiscardSnapshotFn,
    fib_route_snapshot: crate::rib_service::FibRouteSnapshotReader,
    fib_table_control: Option<crate::rib_service::FibTableControlFn>,
    next_hop_tracking_enabled: bool,
    next_hops: Option<crate::rib_service::NextHopReader>,
    gnmi_set: Option<GnmiSetFn>,
    config_transaction_apply: Option<ConfigTransactionApplyFn>,
    config_transaction_confirm: Option<ConfigTransactionConfirmFn>,
    config_transaction_abort: Option<ConfigTransactionAbortFn>,
    config_transaction_status: Option<ConfigTransactionStatusFn>,
    last_sighup_reload: Option<LastSighupReloadFn>,
    config_history_list: Option<ConfigHistoryListFn>,
    config_rollback: Option<ConfigRollbackFn>,
    config_rollback_preview: Option<ConfigRollbackPreviewFn>,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    runtime_config_lock: RuntimeConfigCoordinator,
    runtime_config_settlement: RuntimeConfigSettlementWatchdog,
    daemon_gate: DaemonGate,
    dataplane_route_events: Option<BridgeEvents>,
    bfd_session_snapshot: crate::bfd_service::BfdSessionSnapshotFn,
    bfd_events: Option<BridgeEvents>,
    vrf_status: VrfStateProvider,
    watch_slots: WatchEventSlots,
    dataplane_events: DataplaneEventBroadcaster,
    shutdown_rx: watch::Receiver<bool>,
    rpc_shutdown_tx: watch::Sender<bool>,
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    stream_plan: StreamPlanProvider,
    startup_tx: oneshot::Sender<Result<(), String>>,
) -> Result<(), String> {
    let initial_generation = credential_store.load();
    let credentials = initial_generation.listener(credential_index);
    let tls_enabled = credentials.tls.is_some();
    let auth_enabled = credentials.bearer.is_some();
    let stream_authenticated_transport = tcp_stream_plan_authenticated(tls_enabled, auth_enabled);
    let tcp_listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(error) => {
            let error = format!("failed to bind gRPC TCP listener {addr}: {error}");
            let _ = startup_tx.send(Err(error.clone()));
            return Err(error);
        }
    };
    let _ = startup_tx.send(Ok(()));
    let bound_addr = tcp_listener.local_addr().unwrap_or(addr);
    info!(
        %bound_addr,
        requested_addr = %addr,
        max_tier = max_tier.as_str(),
        auth_enabled,
        tls_enabled,
        "starting gRPC TCP listener"
    );
    let audit_context = tcp_audit_context(
        bound_addr,
        max_tier,
        roles,
        auth_enabled,
        tls_enabled,
        principal.as_deref(),
    );
    let audit_context =
        audit_context.with_dynamic_bearer(credential_store.clone(), credential_index);
    let interceptor = AuthInterceptor::new(credential_store.clone(), credential_index);
    let builder = grpc_tcp_server();
    let mut builder = builder.layer(
        GrpcAuthzLayer::new(audit_context, metrics.clone()).with_startup_gate(daemon_gate.clone()),
    );
    let handshake_metrics = metrics.clone();
    let handshake_failure_logs = Arc::new(LogThrottles::default());
    let unusable_after = resolve_test_grpc_tcp_listener_unusable_after();
    let listener_fd = std::os::fd::AsRawFd::as_raw_fd(&tcp_listener);
    let mut accepted_count = 0_usize;
    let (accept_ended_tx, accept_ended_rx) = oneshot::channel();
    let accepted = AcceptBackoff::new(
        FuturesStreamExt::inspect(TcpListenerStream::new(tcp_listener), move |accepted| {
            if accepted.is_ok() {
                accepted_count += 1;
                if Some(accepted_count) == unusable_after {
                    // The stream owns the listener, so the fd is still open.
                    let result =
                        nix::sys::socket::shutdown(listener_fd, nix::sys::socket::Shutdown::Read);
                    warn!(?result, "injected gRPC TCP listener shutdown");
                }
            }
        }),
        format!("gRPC TCP {bound_addr}"),
    );
    let accepted = report_accept_end(accepted, accept_ended_tx);
    let incoming = FuturesStreamExt::map(accepted, move |accepted| {
        // Capture accept time before bounded_handshakes buffers this future.
        let accepted_at = tokio::time::Instant::now();
        let generation = credential_store.load();
        let metrics = handshake_metrics.clone();
        let failure_logs = Arc::clone(&handshake_failure_logs);
        async move {
            let stream = match accepted {
                Ok(stream) => stream,
                Err(error) => return Some(Err(error)),
            };
            let tls = generation.listener(credential_index).tls.clone();
            admit_tcp(
                stream,
                accepted_at,
                tls,
                &metrics,
                &failure_logs,
                tls_expiry_warning_seconds,
            )
            .await
            .map(Ok)
        }
    });
    let incoming = bounded_handshakes(incoming);
    let known_peers = KnownPeerQueries {
        peer_manager: peer_mgr_tx.clone(),
        operator_lane: Some(peer_mgr_operator_tx.clone()),
        rib: rib_query_tx.clone(),
        daemon_gate: daemon_gate.clone(),
        roster: Some(import_roster.clone()),
    };
    let mut routes = tonic::service::Routes::builder();
    routes.add_service(RibServiceServer::with_interceptor(
        RibService::with_status_snapshots(
            rib_query_tx.clone(),
            blackhole_discard_snapshot.clone(),
            fib_route_snapshot.clone(),
        )
        .with_fib_table_control(max_tier, fib_table_control.clone())
        .with_next_hop_tracking_enabled(next_hop_tracking_enabled, next_hops)
        .with_known_peer_queries(known_peers.clone())
        .with_vrf_ribs(vrf_ribs.clone())
        .with_injection_leases(Arc::clone(&injection_leases)),
        interceptor.clone(),
    ));
    routes.add_service(EventServiceServer::with_interceptor(
        EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx.clone(),
            peer_mgr_tx.clone(),
            blackhole_discard_snapshot.clone(),
            fib_route_snapshot.clone(),
            dataplane_events,
            dataplane_route_events,
            bfd_events,
            watch_slots,
            metrics.clone(),
        )
        .with_shutdown(shutdown_rx.clone())
        .with_peer_roster(import_roster.clone())
        .with_initial_roster_gate(daemon_gate.clone())
        .with_operator_queries(peer_mgr_operator_tx.clone()),
        interceptor.clone(),
    ));
    routes.add_service(BfdServiceServer::with_interceptor(
        BfdService::with_snapshot(bfd_session_snapshot).with_known_peer_queries(known_peers),
        interceptor.clone(),
    ));
    routes.add_service(BmpServiceServer::with_interceptor(
        BmpService::new(bmp_collector_snapshot),
        interceptor.clone(),
    ));
    routes.add_service(RpkiServiceServer::with_interceptor(
        RpkiService::new(validation_snapshot).with_cache_queries(rpki_cache_queries),
        interceptor.clone(),
    ));
    routes.add_service(InjectionServiceServer::with_interceptor(
        InjectionService::new(rib_tx, max_tier, Arc::clone(&injection_leases))
            .with_export_queries(rib_query_tx.clone())
            .with_peer_roster(import_roster.clone()),
        interceptor.clone(),
    ));
    routes.add_service(NeighborServiceServer::with_interceptor(
        NeighborService::with_runtime_config_coordinator(
            asn,
            max_tier,
            peer_mgr_tx.clone(),
            rib_query_tx.clone(),
            config_tx.clone(),
            runtime_config_lock.clone(),
            config_mutation_gate.clone(),
        )
        .with_operator_queries(peer_mgr_operator_tx.clone())
        .with_rib_summary_queries(rib_summary_tx.clone())
        .with_vrf_ribs(vrf_ribs.clone())
        .with_runtime_config_settlement(runtime_config_settlement.clone(), daemon_gate.clone())
        .with_peer_roster(import_roster.clone()),
        interceptor.clone(),
    ));
    routes.add_service(PeerGroupServiceServer::with_interceptor(
        PeerGroupService::with_runtime_config_coordinator(
            max_tier,
            peer_mgr_tx.clone(),
            config_tx.clone(),
            config_mutation_gate.clone(),
            runtime_config_lock.clone(),
        )
        .with_runtime_config_settlement(runtime_config_settlement.clone(), daemon_gate.clone())
        .with_peer_roster(import_roster.clone()),
        interceptor.clone(),
    ));
    routes.add_service(PolicyServiceServer::with_interceptor(
        PolicyService::with_runtime_config_coordinator(
            max_tier,
            peer_mgr_tx.clone(),
            config_tx.clone(),
            config_mutation_gate.clone(),
            runtime_config_lock,
        )
        .with_runtime_config_settlement(runtime_config_settlement, daemon_gate.clone())
        .with_operator_queries(peer_mgr_operator_tx.clone())
        .with_rib_query(rib_query_tx.clone())
        .with_import_roster(import_roster.clone())
        .with_export_roster(export_roster.clone())
        .with_local_asn(asn),
        interceptor.clone(),
    ));
    routes.add_service(GlobalServiceServer::with_interceptor(
        global,
        interceptor.clone(),
    ));
    routes.add_service(ConfigServiceServer::with_interceptor(
        with_sighup_reload_status(
            ConfigService::new(max_tier, peer_mgr_tx.clone()),
            last_sighup_reload.clone(),
            rib_query_tx.clone(),
        )
        .with_transaction_hooks(
            config_transaction_apply.clone(),
            config_transaction_confirm.clone(),
            config_transaction_abort.clone(),
            config_transaction_status.clone(),
            config_history_list.clone(),
            config_rollback.clone(),
        )
        .with_rollback_preview(config_rollback_preview.clone())
        .with_stream_plan_provider(stream_plan, stream_authenticated_transport),
        interceptor.clone(),
    ));
    routes.add_service(EvpnServiceServer::with_interceptor(
        EvpnService::with_full_surface_runtime_and_duplicate_mac_control(
            evpn_originated_local_mac_count,
            evpn_ip_vrf_status_snapshot,
            evpn_originated_ip_vrf_route_count,
            evpn_installed_ip_vrf_route_count,
            evpn_fdb_nexthop_snapshot,
            evpn_runtime_model,
            evpn_runtime_apply,
            max_tier,
            evpn_duplicate_mac_clear,
        )
        .with_instance_status_snapshot(evpn_instance_status_snapshot)
        .with_unscoped_apply_failure_snapshot(evpn_unscoped_apply_failure_snapshot)
        .with_managed_netdev_status_snapshot(evpn_managed_netdev_status_snapshot)
        .with_remote_ip_prefix_drop_counts(evpn_remote_ip_prefix_drop_counts)
        .with_l2_remote_route_drop_counts(evpn_l2_remote_route_drop_counts)
        .with_duplicate_mac_quarantine_snapshot(evpn_duplicate_mac_quarantine_snapshot)
        .with_ethernet_segment_state(
            evpn_bum_enforcement_snapshot,
            evpn_same_esi_bias_snapshot,
            evpn_es_drain_reasons,
        )
        .with_ethernet_segment_df_status(evpn_es_df_status)
        .with_ethernet_segment_drain(evpn_es_drain),
        interceptor.clone(),
    ));
    routes.add_service(VrfServiceServer::with_interceptor(
        VrfService::new(vrf_status),
        interceptor.clone(),
    ));
    routes.add_service(ControlServiceServer::with_interceptor(
        ControlService::new(
            max_tier,
            start_time,
            metrics.clone(),
            peer_mgr_tx.clone(),
            rib_query_tx,
            rpc_shutdown_tx,
            mrt_trigger_tx,
        )
        .with_peer_manager_readiness(peer_mgr_readiness_tx)
        .with_rib_readiness(rib_readiness_tx)
        .with_vrf_ribs(vrf_ribs)
        .with_gate(daemon_gate.clone())
        .with_incarnation(injection_leases.incarnation()),
        interceptor.clone(),
    ));
    if tls_enabled {
        routes.add_service(GNmiServer::with_interceptor(
            GnmiService::new_with_operator_queries(
                asn,
                router_id.clone(),
                max_tier,
                peer_mgr_tx.clone(),
                Some(peer_mgr_operator_tx.clone()),
            )
            .with_shutdown(shutdown_rx.clone())
            .with_initial_roster_gate(daemon_gate.clone())
            .with_set_handler(gnmi_set.clone()),
            interceptor.clone(),
        ));
    }
    let serve = Box::pin(
        builder
            .add_routes(routes.routes())
            .serve_with_incoming_shutdown(incoming, await_shutdown(shutdown_rx)),
    );
    match serve_with_bounded_accept_end_drain(serve, accept_ended_rx).await {
        Some(result) => result.map_err(|e| format!("TCP listener {bound_addr} failed: {e}")),
        None => Err(accept_end_drain_expired(&format!(
            "TCP listener {bound_addr}"
        ))),
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "startup wiring for one listener"
)]
async fn run_uds_listener(
    path: PathBuf,
    mode: u32,
    max_tier: AuthTier,
    roles: Arc<BTreeMap<String, PrincipalRole>>,
    credential_store: CredentialStore,
    credential_index: usize,
    principal: Option<String>,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    rib_readiness_tx: mpsc::Sender<RibReadinessQuery>,
    rib_summary_tx: mpsc::Sender<RibSummaryQuery>,
    vrf_ribs: crate::rib_service::VrfRibs,
    validation_snapshot: ValidationSnapshotFn,
    rpki_cache_queries: Option<crate::rpki_service::CacheQueries>,
    bmp_collector_snapshot: BmpCollectorSnapshotFn,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    peer_mgr_readiness_tx: mpsc::Sender<PeerManagerReadinessQuery>,
    peer_mgr_operator_tx: mpsc::Sender<EnqueuedOperatorQuery>,
    import_roster: crate::import_roster::ImportRosterReader,
    export_roster: rustbgpd_rib::export_roster::ExportRosterReader,
    injection_leases: Arc<rustbgpd_rib::injection_lease::InjectionLeases>,
    asn: u32,
    router_id: String,
    global: GlobalService,
    metrics: BgpMetrics,
    start_time: tokio::time::Instant,
    mrt_trigger_tx: Option<MrtTriggerTx>,
    evpn_originated_local_mac_count: OriginatedLocalMacCountFn,
    evpn_instance_status_snapshot: InstanceStatusSnapshotFn,
    evpn_unscoped_apply_failure_snapshot: crate::evpn_service::UnscopedApplyFailureSnapshotFn,
    evpn_managed_netdev_status_snapshot: ManagedNetdevStatusSnapshotFn,
    evpn_ip_vrf_status_snapshot: crate::evpn_service::IpVrfStatusSnapshotFn,
    evpn_originated_ip_vrf_route_count: crate::evpn_service::OriginatedIpVrfRouteCountFn,
    evpn_installed_ip_vrf_route_count: crate::evpn_service::InstalledIpVrfRouteCountFn,
    evpn_remote_ip_prefix_drop_counts: crate::evpn_service::RemoteIpPrefixDropCountSnapshotFn,
    evpn_l2_remote_route_drop_counts: crate::evpn_service::L2RemoteRouteDropCountSnapshotFn,
    evpn_fdb_nexthop_snapshot: crate::evpn_service::FdbNexthopSnapshotFn,
    evpn_bum_enforcement_snapshot: BumEnforcementSnapshotFn,
    evpn_same_esi_bias_snapshot: SameEsiBiasSnapshotFn,
    evpn_es_drain_reasons: EthernetSegmentDrainReasonsFn,
    evpn_es_df_status: crate::evpn_service::EthernetSegmentDfStatusFn,
    evpn_runtime_model: EvpnRuntimeModelFn,
    evpn_runtime_apply: Option<EvpnRuntimeApplyFn>,
    evpn_duplicate_mac_clear: Option<DuplicateMacClearFn>,
    evpn_duplicate_mac_quarantine_snapshot: crate::evpn_service::DuplicateMacQuarantineSnapshotFn,
    evpn_es_drain: Option<crate::evpn_service::EthernetSegmentDrainFn>,
    blackhole_discard_snapshot: crate::rib_service::BlackholeDiscardSnapshotFn,
    fib_route_snapshot: crate::rib_service::FibRouteSnapshotReader,
    fib_table_control: Option<crate::rib_service::FibTableControlFn>,
    next_hop_tracking_enabled: bool,
    next_hops: Option<crate::rib_service::NextHopReader>,
    gnmi_set: Option<GnmiSetFn>,
    config_transaction_apply: Option<ConfigTransactionApplyFn>,
    config_transaction_confirm: Option<ConfigTransactionConfirmFn>,
    config_transaction_abort: Option<ConfigTransactionAbortFn>,
    config_transaction_status: Option<ConfigTransactionStatusFn>,
    last_sighup_reload: Option<LastSighupReloadFn>,
    config_history_list: Option<ConfigHistoryListFn>,
    config_rollback: Option<ConfigRollbackFn>,
    config_rollback_preview: Option<ConfigRollbackPreviewFn>,
    config_mutation_gate: Option<ConfigMutationGateFn>,
    runtime_config_lock: RuntimeConfigCoordinator,
    runtime_config_settlement: RuntimeConfigSettlementWatchdog,
    daemon_gate: DaemonGate,
    dataplane_route_events: Option<BridgeEvents>,
    bfd_session_snapshot: crate::bfd_service::BfdSessionSnapshotFn,
    bfd_events: Option<BridgeEvents>,
    vrf_status: VrfStateProvider,
    watch_slots: WatchEventSlots,
    dataplane_events: DataplaneEventBroadcaster,
    shutdown_rx: watch::Receiver<bool>,
    rpc_shutdown_tx: watch::Sender<bool>,
    config_tx: Option<mpsc::Sender<ConfigEvent>>,
    stream_plan: StreamPlanProvider,
    startup_tx: oneshot::Sender<Result<(), String>>,
) -> Result<(), String> {
    let (uds_listener, _socket_cleanup) = match bind_uds_listener(&path, mode) {
        Ok(listener) => listener,
        Err(error) => {
            let _ = startup_tx.send(Err(error.clone()));
            return Err(error);
        }
    };
    let _ = startup_tx.send(Ok(()));
    let auth_enabled = credential_store
        .load()
        .listener(credential_index)
        .bearer
        .is_some();
    let stream_authenticated_transport = uds_stream_plan_authenticated(auth_enabled, mode);
    let audit_context = uds_audit_context(
        &path,
        mode,
        max_tier,
        roles,
        auth_enabled,
        principal.as_deref(),
    );
    info!(
        path = %path.display(),
        max_tier = max_tier.as_str(),
        auth_enabled,
        "starting gRPC UDS listener"
    );
    let audit_context =
        audit_context.with_dynamic_bearer(credential_store.clone(), credential_index);
    let interceptor = AuthInterceptor::new(credential_store, credential_index);
    let known_peers = KnownPeerQueries {
        peer_manager: peer_mgr_tx.clone(),
        operator_lane: Some(peer_mgr_operator_tx.clone()),
        rib: rib_query_tx.clone(),
        daemon_gate: daemon_gate.clone(),
        roster: Some(import_roster.clone()),
    };
    let mut routes = tonic::service::Routes::builder();
    routes.add_service(RibServiceServer::with_interceptor(
        RibService::with_status_snapshots(
            rib_query_tx.clone(),
            blackhole_discard_snapshot.clone(),
            fib_route_snapshot.clone(),
        )
        .with_fib_table_control(max_tier, fib_table_control.clone())
        .with_next_hop_tracking_enabled(next_hop_tracking_enabled, next_hops)
        .with_known_peer_queries(known_peers.clone())
        .with_vrf_ribs(vrf_ribs.clone())
        .with_injection_leases(Arc::clone(&injection_leases)),
        interceptor.clone(),
    ));
    routes.add_service(EventServiceServer::with_interceptor(
        EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx.clone(),
            peer_mgr_tx.clone(),
            blackhole_discard_snapshot.clone(),
            fib_route_snapshot.clone(),
            dataplane_events,
            dataplane_route_events,
            bfd_events,
            watch_slots,
            metrics.clone(),
        )
        .with_shutdown(shutdown_rx.clone())
        .with_peer_roster(import_roster.clone())
        .with_initial_roster_gate(daemon_gate.clone())
        .with_operator_queries(peer_mgr_operator_tx.clone()),
        interceptor.clone(),
    ));
    routes.add_service(BfdServiceServer::with_interceptor(
        BfdService::with_snapshot(bfd_session_snapshot).with_known_peer_queries(known_peers),
        interceptor.clone(),
    ));
    routes.add_service(BmpServiceServer::with_interceptor(
        BmpService::new(bmp_collector_snapshot),
        interceptor.clone(),
    ));
    routes.add_service(RpkiServiceServer::with_interceptor(
        RpkiService::new(validation_snapshot).with_cache_queries(rpki_cache_queries),
        interceptor.clone(),
    ));
    routes.add_service(InjectionServiceServer::with_interceptor(
        InjectionService::new(rib_tx, max_tier, Arc::clone(&injection_leases))
            .with_export_queries(rib_query_tx.clone())
            .with_peer_roster(import_roster.clone()),
        interceptor.clone(),
    ));
    routes.add_service(NeighborServiceServer::with_interceptor(
        NeighborService::with_runtime_config_coordinator(
            asn,
            max_tier,
            peer_mgr_tx.clone(),
            rib_query_tx.clone(),
            config_tx.clone(),
            runtime_config_lock.clone(),
            config_mutation_gate.clone(),
        )
        .with_operator_queries(peer_mgr_operator_tx.clone())
        .with_rib_summary_queries(rib_summary_tx.clone())
        .with_vrf_ribs(vrf_ribs.clone())
        .with_runtime_config_settlement(runtime_config_settlement.clone(), daemon_gate.clone())
        .with_peer_roster(import_roster.clone()),
        interceptor.clone(),
    ));
    routes.add_service(PeerGroupServiceServer::with_interceptor(
        PeerGroupService::with_runtime_config_coordinator(
            max_tier,
            peer_mgr_tx.clone(),
            config_tx.clone(),
            config_mutation_gate.clone(),
            runtime_config_lock.clone(),
        )
        .with_runtime_config_settlement(runtime_config_settlement.clone(), daemon_gate.clone())
        .with_peer_roster(import_roster.clone()),
        interceptor.clone(),
    ));
    routes.add_service(PolicyServiceServer::with_interceptor(
        PolicyService::with_runtime_config_coordinator(
            max_tier,
            peer_mgr_tx.clone(),
            config_tx.clone(),
            config_mutation_gate.clone(),
            runtime_config_lock,
        )
        .with_runtime_config_settlement(runtime_config_settlement, daemon_gate.clone())
        .with_operator_queries(peer_mgr_operator_tx.clone())
        .with_rib_query(rib_query_tx.clone())
        .with_import_roster(import_roster.clone())
        .with_export_roster(export_roster.clone())
        .with_local_asn(asn),
        interceptor.clone(),
    ));
    routes.add_service(GlobalServiceServer::with_interceptor(
        global,
        interceptor.clone(),
    ));
    routes.add_service(ConfigServiceServer::with_interceptor(
        with_sighup_reload_status(
            ConfigService::new(max_tier, peer_mgr_tx.clone()),
            last_sighup_reload.clone(),
            rib_query_tx.clone(),
        )
        .with_transaction_hooks(
            config_transaction_apply.clone(),
            config_transaction_confirm.clone(),
            config_transaction_abort.clone(),
            config_transaction_status.clone(),
            config_history_list.clone(),
            config_rollback.clone(),
        )
        .with_rollback_preview(config_rollback_preview.clone())
        .with_stream_plan_provider(stream_plan, stream_authenticated_transport),
        interceptor.clone(),
    ));
    routes.add_service(EvpnServiceServer::with_interceptor(
        EvpnService::with_full_surface_runtime_and_duplicate_mac_control(
            evpn_originated_local_mac_count,
            evpn_ip_vrf_status_snapshot,
            evpn_originated_ip_vrf_route_count,
            evpn_installed_ip_vrf_route_count,
            evpn_fdb_nexthop_snapshot,
            evpn_runtime_model,
            evpn_runtime_apply,
            max_tier,
            evpn_duplicate_mac_clear,
        )
        .with_instance_status_snapshot(evpn_instance_status_snapshot)
        .with_unscoped_apply_failure_snapshot(evpn_unscoped_apply_failure_snapshot)
        .with_managed_netdev_status_snapshot(evpn_managed_netdev_status_snapshot)
        .with_remote_ip_prefix_drop_counts(evpn_remote_ip_prefix_drop_counts)
        .with_l2_remote_route_drop_counts(evpn_l2_remote_route_drop_counts)
        .with_duplicate_mac_quarantine_snapshot(evpn_duplicate_mac_quarantine_snapshot)
        .with_ethernet_segment_state(
            evpn_bum_enforcement_snapshot,
            evpn_same_esi_bias_snapshot,
            evpn_es_drain_reasons,
        )
        .with_ethernet_segment_df_status(evpn_es_df_status)
        .with_ethernet_segment_drain(evpn_es_drain),
        interceptor.clone(),
    ));
    routes.add_service(VrfServiceServer::with_interceptor(
        VrfService::new(vrf_status),
        interceptor.clone(),
    ));
    routes.add_service(ControlServiceServer::with_interceptor(
        ControlService::new(
            max_tier,
            start_time,
            metrics.clone(),
            peer_mgr_tx.clone(),
            rib_query_tx,
            rpc_shutdown_tx,
            mrt_trigger_tx,
        )
        .with_peer_manager_readiness(peer_mgr_readiness_tx)
        .with_rib_readiness(rib_readiness_tx)
        .with_vrf_ribs(vrf_ribs)
        .with_gate(daemon_gate.clone())
        .with_incarnation(injection_leases.incarnation()),
        interceptor.clone(),
    ));
    routes.add_service(GNmiServer::with_interceptor(
        GnmiService::new_with_operator_queries(
            asn,
            router_id,
            max_tier,
            peer_mgr_tx.clone(),
            Some(peer_mgr_operator_tx),
        )
        .with_shutdown(shutdown_rx.clone())
        .with_initial_roster_gate(daemon_gate.clone())
        .with_set_handler(gnmi_set),
        interceptor,
    ));

    let (accept_ended_tx, accept_ended_rx) = oneshot::channel();
    let serve = grpc_server()
        .layer(
            GrpcAuthzLayer::new(audit_context, metrics.clone())
                .with_startup_gate(daemon_gate.clone()),
        )
        .add_routes(routes.routes())
        .serve_with_incoming_shutdown(
            report_accept_end(
                AcceptBackoff::new(
                    UnixListenerStream::new(uds_listener),
                    format!("gRPC UDS {}", path.display()),
                ),
                accept_ended_tx,
            ),
            await_shutdown(shutdown_rx),
        );
    match serve_with_bounded_accept_end_drain(serve, accept_ended_rx).await {
        Some(result) => result.map_err(|e| format!("UDS listener {} failed: {e}", path.display())),
        None => Err(accept_end_drain_expired(&format!(
            "UDS listener {}",
            path.display()
        ))),
    }
}

fn bind_uds_listener(path: &Path, mode: u32) -> Result<(UnixListener, UdsSocketCleanup), String> {
    bind_uds_listener_inner(path, mode)
        .map_err(|error| format!("gRPC UDS listener {}: {error}", path.display()))
}

#[cfg(not(target_os = "linux"))]
fn bind_uds_listener_inner(
    _path: &Path,
    _mode: u32,
) -> Result<(UnixListener, UdsSocketCleanup), String> {
    Err("secure filesystem socket creation requires Linux".to_string())
}

#[cfg(target_os = "linux")]
fn bind_uds_listener_inner(
    path: &Path,
    mode: u32,
) -> Result<(UnixListener, UdsSocketCleanup), String> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::socket::{Backlog, UnixAddr, listen};
    use nix::sys::stat::Mode;
    use std::os::fd::AsRawFd;

    if mode > 0o777 {
        return Err("socket mode exceeds 0o777".to_string());
    }
    // Validate both sockaddr lengths before inspecting or removing an existing
    // endpoint. Binding through procfs keeps every operation beneath this fd.
    let directory = prepare_uds_parent(path)?;
    let name = path.file_name().ok_or("socket path has no filename")?;
    let anchored_path =
        PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
    let address = UnixAddr::new(&anchored_path).map_err(|error| {
        format!("socket filename is too long for a descriptor-relative bind: {error}")
    })?;
    // A bound socket refuses connections until listen(). Serialize that gap
    // with stale probing by other daemon starts in this directory.
    let _lock = lock_uds_directory(&directory)?;
    remove_stale_uds_socket(&directory, name, &address)?;
    let socket = bind_uds_socket(&address, mode)?;

    let inode = File::from(
        openat(
            &directory,
            name,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("failed to pin bound socket: {error}"))?,
    );
    let metadata = inode
        .metadata()
        .map_err(|error| format!("failed to stat bound socket: {error}"))?;
    if !metadata.file_type().is_socket() {
        return Err("bound socket path was replaced by a non-socket".to_string());
    }
    let cleanup = UdsSocketCleanup {
        directory,
        inode,
        name: name.to_os_string(),
        path: path.to_path_buf(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    // umask may only narrow the mode supplied before bind. Restore the exact
    // configured mode through the pinned inode, so a replacement is untouched.
    // O_PATH + procfs also works on the glibc 2.31 baseline, whose fchmodat
    // rejects AT_SYMLINK_NOFOLLOW.
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", cleanup.inode.as_raw_fd()),
        std::fs::Permissions::from_mode(mode),
    )
    .map_err(|error| format!("failed to set bound socket permissions: {error}"))?;
    // Match the Linux backlog used by the standard library and Tokio.
    listen(
        &socket,
        Backlog::new(-1).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("failed to listen on socket: {error}"))?;
    let listener = UnixListener::from_std(std::os::unix::net::UnixListener::from(socket))
        .map_err(|error| format!("failed to register socket: {error}"))?;
    Ok((listener, cleanup))
}

#[cfg(target_os = "linux")]
fn uds_parent_path(path: &Path) -> Result<&Path, String> {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    nix::sys::socket::UnixAddr::new(path)
        .map_err(|error| format!("invalid socket path: {error}"))?;
    let last = path
        .as_os_str()
        .as_bytes()
        .rsplit(|byte| *byte == b'/')
        .next();
    if !path.is_absolute() || matches!(last, None | Some(b"" | b"." | b"..")) {
        return Err("socket path must be absolute and end with a filename".to_string());
    }
    let parent = path.parent().ok_or("socket path has no parent")?;
    if parent
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err("socket path must not contain '..' components".to_string());
    }
    Ok(parent)
}

#[cfg(target_os = "linux")]
fn prepare_uds_parent(path: &Path) -> Result<File, String> {
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::{Mode, mkdirat};
    use nix::unistd::geteuid;
    use std::path::Component;

    let parent = uds_parent_path(path)?;
    let flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
    let mut directory = File::from(
        open(Path::new("/"), flags, Mode::empty())
            .map_err(|error| format!("failed to open root directory: {error}"))?,
    );
    let owner = geteuid().as_raw();
    let mut traversed = PathBuf::from("/");
    for component in parent.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        validate_uds_directory(
            &uds_metadata(&directory, &traversed)?,
            &traversed,
            owner,
            false,
        )?;
        traversed.push(name);
        let fd = match openat(&directory, name, flags, Mode::empty()) {
            Err(Errno::ENOENT) => {
                match mkdirat(&directory, name, Mode::from_bits_truncate(0o700)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(error) => {
                        return Err(format!(
                            "failed to create parent {}: {error}",
                            traversed.display()
                        ));
                    }
                }
                openat(&directory, name, flags, Mode::empty())
            }
            result => result,
        }
        .map_err(|error| {
            format!(
                "failed to open parent {} without symlinks: {error}",
                traversed.display()
            )
        })?;
        directory = File::from(fd);
    }
    validate_uds_directory(&uds_metadata(&directory, parent)?, parent, owner, true)?;
    // O_PATH traverses execute-only ancestors without requiring read access.
    // The final directory needs a readable descriptor for flock.
    openat(
        &directory,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|error| format!("failed to open socket parent for locking: {error}"))
}

#[cfg(target_os = "linux")]
fn uds_metadata(directory: &File, path: &Path) -> Result<std::fs::Metadata, String> {
    directory
        .metadata()
        .map_err(|error| format!("failed to stat parent {}: {error}", path.display()))
}

/// Inspect the existing part of the socket path without creating or locking it.
/// An ownership mismatch or inaccessible path can mean a different service
/// account. Return a note in that case, even for a strict configuration check.
///
/// # Errors
/// Returns the startup diagnostic for an invalid path or unsafe local directory.
#[cfg(target_os = "linux")]
pub fn check_uds_parent(path: &Path) -> Result<Option<String>, String> {
    check_uds_parent_for_uid(path, nix::unistd::geteuid().as_raw())
}

#[cfg(target_os = "linux")]
fn check_uds_parent_for_uid(path: &Path, owner: u32) -> Result<Option<String>, String> {
    let parent = uds_parent_path(path)?;
    let mut note = None;
    let mut current = PathBuf::new();
    for component in parent.components() {
        current.push(component);
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Ok(Some(format!(
                    "cannot inspect {}: {error}",
                    current.display()
                )));
            }
        };
        let immediate = current == parent;
        if let Err(error) = validate_uds_directory(&metadata, &current, owner, immediate) {
            if !uds_directory_mode_safe(&metadata, immediate) {
                return Err(error);
            }
            // Only the owner is wrong: this user is not the daemon's user.
            note.get_or_insert_with(|| {
                format!(
                    "not checked: {} belongs to uid {}, not to this user (uid {owner})",
                    current.display(),
                    metadata.uid()
                )
            });
        }
    }
    Ok(note)
}

#[cfg(target_os = "linux")]
fn uds_directory_mode_safe(metadata: &std::fs::Metadata, socket_parent: bool) -> bool {
    metadata.is_dir()
        && (metadata.mode() & 0o022 == 0 || (!socket_parent && metadata.mode() & 0o1000 != 0))
}

#[cfg(target_os = "linux")]
fn uds_owner_trusted(uid: u32, owner: u32, socket_parent: bool) -> bool {
    uid == owner || (!socket_parent && uid == 0)
}

#[cfg(target_os = "linux")]
fn validate_uds_directory(
    metadata: &std::fs::Metadata,
    path: &Path,
    owner: u32,
    socket_parent: bool,
) -> Result<(), String> {
    // Every child is checked on the next iteration (or as the final parent).
    // Sticky ancestors therefore only contain a root/daemon-owned path entry;
    // another uid cannot rename that subtree, even through a writable /tmp.
    let trusted_owner = uds_owner_trusted(metadata.uid(), owner, socket_parent);
    if !trusted_owner || !uds_directory_mode_safe(metadata, socket_parent) {
        return Err(format!(
            "unsafe {} {}: directory must be {}owned and {}; uid={}, mode={:o}; {}",
            if socket_parent {
                "socket parent"
            } else {
                "ancestor"
            },
            path.display(),
            if socket_parent {
                "effective-UID "
            } else {
                "root/effective-UID "
            },
            if socket_parent {
                "not group/world-writable"
            } else {
                "not group/world-writable unless sticky"
            },
            metadata.uid(),
            metadata.mode() & 0o7777,
            if trusted_owner && metadata.is_dir() && metadata.mode() & 0o1000 == 0 {
                "for a private directory, run chmod go-w on it"
            } else {
                "choose a private directory owned by the daemon user (mkdir -m 700)"
            },
        ));
    }
    Ok(())
}

fn lock_uds_directory(directory: &File) -> Result<nix::fcntl::Flock<File>, String> {
    use nix::fcntl::{Flock, FlockArg};

    let file = directory
        .try_clone()
        .map_err(|error| format!("failed to duplicate socket parent descriptor: {error}"))?;
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| {
        format!("cannot lock socket parent; another listener may be starting or stopping: {error}")
    })
}

/// The errors that mean the directory cannot take a new socket or give up an
/// old one. `bind_uds_listener` names the path.
fn uds_directory_unwritable(error: nix::errno::Errno) -> Option<String> {
    use nix::errno::Errno;

    matches!(
        error,
        Errno::EROFS | Errno::EACCES | Errno::EPERM | Errno::ENOSPC | Errno::EDQUOT
    )
    .then(|| {
        format!(
            "the directory of the socket (by default `runtime_state_dir`) is not writable: {}",
            std::io::Error::from_raw_os_error(error as i32)
        )
    })
}

#[cfg(target_os = "linux")]
fn bind_uds_socket(
    address: &nix::sys::socket::UnixAddr,
    mode: u32,
) -> Result<std::os::fd::OwnedFd, String> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, bind, socket};
    use nix::sys::stat::{Mode, fchmod};
    use std::os::fd::AsRawFd;

    let socket = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
    .map_err(|error| format!("failed to create socket: {error}"))?;
    // Linux derives the filesystem inode's initial mode from this socket
    // inode and umask. Set it before the pathname can accept any connection.
    fchmod(&socket, Mode::from_bits_truncate(mode))
        .map_err(|error| format!("failed to set socket mode before bind: {error}"))?;
    bind(socket.as_raw_fd(), address).map_err(|error| {
        uds_directory_unwritable(error).unwrap_or_else(|| {
            format!(
                "failed to bind socket (descriptor-relative binding requires /proc/self/fd): {error}"
            )
        })
    })?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn remove_stale_uds_socket(
    directory: &File,
    name: &OsStr,
    address: &nix::sys::socket::UnixAddr,
) -> Result<(), String> {
    use nix::errno::Errno;
    use nix::fcntl::AtFlags;
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, connect, socket};
    use nix::sys::stat::fstatat;
    use std::os::fd::AsRawFd;

    let metadata = match fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(metadata) => metadata,
        Err(Errno::ENOENT) => return Ok(()),
        Err(error) => return Err(format!("failed to stat existing socket path: {error}")),
    };
    if metadata.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err("refusing to replace non-socket file".to_string());
    }
    let probe = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
    .map_err(|error| format!("failed to create socket liveness probe: {error}"))?;
    match connect(probe.as_raw_fd(), address) {
        Err(Errno::ECONNREFUSED) => {}
        Ok(()) => return Err("existing socket is live; refusing to replace it".to_string()),
        Err(error) => {
            return Err(format!(
                "cannot prove existing socket is stale; retaining it: {error}"
            ));
        }
    }
    let current = fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW)
        .map_err(|error| format!("failed to recheck stale socket: {error}"))?;
    if current.st_dev != metadata.st_dev || current.st_ino != metadata.st_ino {
        return Err("socket path changed during liveness probe; retaining replacement".to_string());
    }
    cleanup_uds_socket(directory, name)
}

fn cleanup_uds_socket(directory: &File, name: &OsStr) -> Result<(), String> {
    use nix::errno::Errno;
    use nix::unistd::{UnlinkatFlags, unlinkat};

    match unlinkat(directory, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => Ok(()),
        Err(error) => Err(uds_directory_unwritable(error)
            .unwrap_or_else(|| format!("failed to remove socket: {error}"))),
    }
}

/// Removes a bound UDS path whether its listener completes or is cancelled.
struct UdsSocketCleanup {
    directory: File,
    // Keep the filesystem inode allocated until identity-checked cleanup;
    // dropping the listener must not allow its inode number to be reused.
    inode: File,
    name: OsString,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for UdsSocketCleanup {
    fn drop(&mut self) {
        use nix::errno::Errno;
        use nix::fcntl::AtFlags;
        use nix::sys::stat::fstatat;

        let _lock = match lock_uds_directory(&self.directory) {
            Ok(lock) => lock,
            Err(error) => {
                warn!(path = %self.path.display(), %error, "retaining gRPC UDS socket during concurrent startup or cleanup");
                return;
            }
        };
        let metadata = match fstatat(
            &self.directory,
            self.name.as_os_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(metadata) => metadata,
            Err(Errno::ENOENT) => return,
            Err(err) => {
                warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed to stat gRPC UDS socket during cleanup; retaining path"
                );
                return;
            }
        };
        if metadata.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            warn!(
                path = %self.path.display(),
                expected_dev = self.dev,
                expected_ino = self.ino,
                current_dev = metadata.st_dev,
                current_ino = metadata.st_ino,
                "gRPC UDS path is no longer a socket; retaining replacement"
            );
            return;
        }
        if metadata.st_dev != self.dev || metadata.st_ino != self.ino {
            warn!(
                path = %self.path.display(),
                expected_dev = self.dev,
                expected_ino = self.ino,
                current_dev = metadata.st_dev,
                current_ino = metadata.st_ino,
                "gRPC UDS socket identity changed; retaining replacement"
            );
            return;
        }
        if let Err(err) = cleanup_uds_socket(&self.directory, &self.name) {
            warn!(
                path = %self.path.display(),
                error = %err,
                "failed to remove gRPC UDS socket"
            );
        }
    }
}

/// Reports the end of a listener's accept stream on `ended`, then ends too.
fn report_accept_end<S: Stream>(
    incoming: S,
    ended: oneshot::Sender<()>,
) -> impl Stream<Item = S::Item> {
    let end = futures::stream::once(async move {
        let _ = ended.send(());
    });
    FuturesStreamExt::chain(
        incoming,
        FuturesStreamExt::filter_map(end, |()| std::future::ready(None)),
    )
}

/// Tonic drains open connections with no deadline once its accept stream
/// ends: `serve_internal` waits on `signal_tx.closed()` in tonic 0.14. An open
/// watch stream, or an idle connection, would then hold a listener whose
/// socket is unusable, and with it the gRPC server's restart, until the client
/// disconnects. Give that drain the coordinated-shutdown grace, then drop the
/// serve future. Returns `None` when the grace expired.
///
/// The grace starts when the accept stream's end is observed, not when the
/// socket fails. A TLS listener polls accepts only while a handshake slot is
/// free (`bounded_handshakes`), and the fatal error surfaces only from
/// `accept(2)`. With all `MAX_CONCURRENT_GRPC_TLS_HANDSHAKES` slots held by
/// stalled clients, the end is observed when the oldest handshake finishes or
/// hits `GRPC_TLS_HANDSHAKE_TIMEOUT`: at most 10 s after the failure. So a
/// listener exits at most 1 s after the failure (plain TCP, UDS, or TLS with a
/// free slot), or 11 s for a saturated TLS listener. `serve` then gives the
/// other listeners its own 1 s grace. Observing the end sooner would mean
/// accepting past the handshake cap or probing the socket out of band.
async fn serve_with_bounded_accept_end_drain<F: Future>(
    serve: F,
    accept_ended: oneshot::Receiver<()>,
) -> Option<F::Output> {
    tokio::select! {
        result = serve => Some(result),
        () = async {
            if accept_ended.await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(GRPC_LISTENER_SHUTDOWN_GRACE).await;
        } => None,
    }
}

fn accept_end_drain_expired(listener: &str) -> String {
    format!(
        "{listener} stopped accepting and its open connections did not close within {} ms",
        GRPC_LISTENER_SHUTDOWN_GRACE.as_millis()
    )
}

/// Shared by all RPCs on the connection; no reserved unary capacity.
pub(crate) fn grpc_server() -> Server {
    Server::builder().max_concurrent_streams(128)
}

/// [`grpc_server`] plus HTTP/2 keepalive, for TCP listeners only. The kernel
/// closes a Unix socket when its client dies, and a PING there would cut off
/// a client that is only suspended.
pub(crate) fn grpc_tcp_server() -> Server {
    grpc_server()
        .http2_keepalive_interval(Some(GRPC_TCP_KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(GRPC_TCP_KEEPALIVE_TIMEOUT))
}

pub(crate) async fn await_shutdown(mut shutdown_rx: watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, Write};

    use super::*;
    use crate::credentials::CredentialSource;
    use crate::peer_types::SessionLifecycleEventType;
    use crate::proto::GetGlobalRequest;
    use crate::proto::event_service_client::EventServiceClient;
    use crate::proto::global_service_client::GlobalServiceClient;
    use crate::proto::{EventCategory, WatchEventsRequest};
    use crate::test_support::{session_event, spawn_fake_peer_manager, spawn_fake_rib};

    #[tokio::test]
    async fn grpc_advertises_the_per_connection_stream_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (rib, _) = spawn_fake_rib();
        let (peers, _, _) = spawn_fake_peer_manager();
        let (mut client, server) = tokio::io::duplex(4096);
        tokio::spawn(
            grpc_server()
                .add_service(EventServiceServer::new(EventService::new(rib, peers)))
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server))),
        );
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        // RFC 9113 §6.5: the server preface starts with SETTINGS. Each
        // parameter is a two-byte identifier and a four-byte value.
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(header[3], 4);
        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
        let mut settings = vec![0; len as usize];
        client.read_exact(&mut settings).await.unwrap();
        assert!(settings.as_chunks::<6>().0.contains(&[0, 3, 0, 0, 0, 128]));
    }

    /// The persisted copy of a neighbor mutation keeps the selector's
    /// interface, so it folds into that neighbor's record when several
    /// neighbors share one link-local address.
    #[test]
    fn catalog_persist_ack_keeps_the_neighbor_interface() {
        let address: std::net::IpAddr = "fe80::1".parse().unwrap();
        let interface = Some("eth1".to_string());
        let events = [
            ConfigEvent::SetNeighborImportChain {
                address,
                interface: interface.clone(),
                policy_names: Vec::new(),
                ack: None,
            },
            ConfigEvent::SetNeighborExportChain {
                address,
                interface: interface.clone(),
                policy_names: Vec::new(),
                ack: None,
            },
            ConfigEvent::ClearNeighborImportChain {
                address,
                interface: interface.clone(),
                ack: None,
            },
            ConfigEvent::ClearNeighborExportChain {
                address,
                interface: interface.clone(),
                ack: None,
            },
            ConfigEvent::SetNeighborPeerGroup {
                address,
                interface: interface.clone(),
                peer_group: "edge".to_string(),
                ack: None,
            },
            ConfigEvent::ClearNeighborPeerGroup {
                address,
                interface: interface.clone(),
                ack: None,
            },
        ];
        for event in events {
            let ack = ConfigPersistAck::immediate(tokio::sync::oneshot::channel().0);
            match with_catalog_persist_ack(event, ack) {
                ConfigEvent::SetNeighborImportChain {
                    interface: got,
                    ack,
                    ..
                }
                | ConfigEvent::SetNeighborExportChain {
                    interface: got,
                    ack,
                    ..
                }
                | ConfigEvent::ClearNeighborImportChain {
                    interface: got,
                    ack,
                    ..
                }
                | ConfigEvent::ClearNeighborExportChain {
                    interface: got,
                    ack,
                    ..
                }
                | ConfigEvent::SetNeighborPeerGroup {
                    interface: got,
                    ack,
                    ..
                }
                | ConfigEvent::ClearNeighborPeerGroup {
                    interface: got,
                    ack,
                    ..
                } => {
                    assert_eq!(got, interface);
                    assert!(ack.is_some());
                }
                _ => panic!("neighbor event changed variant"),
            }
        }
    }

    /// Serializes this binary's only fork, the umask re-exec below, against
    /// tests whose assertions need a dropped descriptor to be closed. Until
    /// it execs, a forked child holds a copy of every open descriptor, even a
    /// `CLOEXEC` one: a dropped listener still accepts the liveness probe,
    /// and a released directory `flock` stays held. The forking test holds
    /// the write guard until its child has exited.
    #[cfg(target_os = "linux")]
    static FORK_DESCRIPTOR_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

    #[cfg(target_os = "linux")]
    fn uds_test_directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_rejects_unsafe_parent_directories_and_symlinks() {
        use std::os::unix::fs::symlink;

        for mode in [0o770, 0o777, 0o1777] {
            let temp = uds_test_directory();
            let path = temp.path().join("grpc.sock");
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let error = bind_uds_listener(&path, 0o600).err().unwrap();
            assert!(
                error.contains("gRPC UDS listener") && error.contains("unsafe socket parent"),
                "{error}"
            );
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert!(!path.exists());
        }

        let temp = uds_test_directory();
        let file = temp.path().join("file");
        std::fs::write(&file, b"not a directory").unwrap();
        assert!(bind_uds_listener(&file.join("grpc.sock"), 0o600).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"not a directory");

        let real = temp.path().join("real");
        std::fs::create_dir_all(real.join("child")).unwrap();
        let alias = temp.path().join("alias");
        symlink(&real, &alias).unwrap();
        for path in [alias.join("grpc.sock"), alias.join("child/grpc.sock")] {
            let error = bind_uds_listener(&path, 0o600).err().unwrap();
            assert!(error.contains("without symlinks"), "{error}");
        }
        assert!(!real.join("grpc.sock").exists());
        assert!(!real.join("child/grpc.sock").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_requires_protected_ancestors_and_creates_private_parents() {
        let temp = uds_test_directory();
        let ancestor = temp.path().join("shared");
        std::fs::create_dir(&ancestor).unwrap();
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = ancestor.join("private/new/grpc.sock");
        let error = bind_uds_listener(&path, 0o600).err().unwrap();
        assert!(error.contains("unsafe ancestor"), "{error}");
        assert!(error.contains("chmod go-w"), "{error}");
        assert!(!ancestor.join("private").exists());

        // Sticky shared ancestors are safe when the next component is owned
        // by root/the daemon, as with a private directory beneath /tmp.
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let (listener, cleanup) = bind_uds_listener(&path, 0o600).unwrap();
        for directory in [ancestor.join("private"), ancestor.join("private/new")] {
            let metadata = std::fs::metadata(directory).unwrap();
            assert_eq!(metadata.uid(), nix::unistd::geteuid().as_raw());
            assert_eq!(metadata.mode() & 0o077, 0);
        }
        drop(listener);
        drop(cleanup);
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_preserves_deliberate_group_directory_access() {
        let temp = uds_test_directory();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o2750)).unwrap();
        let path = temp.path().join("grpc.sock");
        let (listener, cleanup) = bind_uds_listener(&path, 0o660).unwrap();
        let parent = std::fs::metadata(temp.path()).unwrap();
        let socket = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(parent.mode() & 0o7777, 0o2750);
        assert_eq!(socket.mode() & 0o777, 0o660);
        assert_eq!(socket.gid(), parent.gid());
        drop(listener);
        drop(cleanup);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_rejects_a_socket_directly_in_shared_tmp() {
        // Historical examples used /tmp/name.sock. Sticky /tmp protects an
        // owned child directory, but is not an acceptable immediate parent.
        let path = Path::new("/tmp/rustbgpd-uds-boundary.sock");
        let error = prepare_uds_parent(path).unwrap_err();
        assert!(error.contains("unsafe socket parent /tmp"), "{error}");
        let error = check_uds_parent_for_uid(path, 1).unwrap_err();
        assert!(error.contains("unsafe socket parent /tmp"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_check_continues_after_an_ownership_note() {
        let temp = uds_test_directory();
        let uid = temp.path().metadata().unwrap().uid();
        if uid == 0 {
            // Root-owned ancestors are trusted for every daemon UID.
            return;
        }
        let other = uid.wrapping_add(1);
        let child = temp.path().join("shared");
        let path = child.join("grpc.sock");
        let note = check_uds_parent_for_uid(&path, other).unwrap().unwrap();
        assert!(note.starts_with("not checked: "), "{note}");
        assert!(note.contains(&format!("belongs to uid {uid},")), "{note}");
        assert!(!note.contains("unsafe"), "{note}");
        std::fs::create_dir(&child).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o777)).unwrap();
        let error = check_uds_parent_for_uid(&path, other).unwrap_err();
        assert!(error.contains("unsafe socket parent"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_directory_ownership_distinguishes_ancestors_from_socket_parent() {
        let root = File::open("/").unwrap();
        let root_metadata = root.metadata().unwrap();
        assert_eq!(root_metadata.uid(), 0);
        // An ordinary root-owned ancestor is trusted for an unprivileged
        // daemon, but the final socket directory must belong to that daemon.
        validate_uds_directory(&root_metadata, Path::new("/"), 1, false).unwrap();
        assert!(validate_uds_directory(&root_metadata, Path::new("/"), 1, true).is_err());

        let temp = uds_test_directory();
        let directory = std::fs::metadata(temp.path()).unwrap();
        let actual_uid = directory.uid();
        let other_uid = actual_uid.wrapping_add(1);
        assert!(validate_uds_directory(&directory, temp.path(), other_uid, true).is_err());
        if actual_uid != 0 {
            // A different uid owns the inode and could chmod it even when
            // its current permissions prohibit group/world writes.
            assert!(validate_uds_directory(&directory, temp.path(), other_uid, false).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_rejects_ambiguous_paths_and_preserves_non_socket_entries() {
        use std::os::unix::fs::symlink;

        // Repeated binds in one directory need each released flock closed.
        let _descriptors = FORK_DESCRIPTOR_LOCK
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let temp = uds_test_directory();
        for path in [
            PathBuf::from("relative.sock"),
            temp.path().join("child/../grpc.sock"),
            temp.path().join("child/"),
            temp.path().join("child/."),
        ] {
            assert!(
                bind_uds_listener(&path, 0o600).is_err(),
                "{}",
                path.display()
            );
        }
        assert!(!temp.path().join("child").exists());
        let path = temp.path().join("grpc.sock");
        std::fs::write(&path, b"preserve me").unwrap();
        assert!(
            bind_uds_listener(&path, 0o600)
                .err()
                .unwrap()
                .contains("non-socket")
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"preserve me");
        std::fs::remove_file(&path).unwrap();
        let missing = temp.path().join("missing");
        symlink(&missing, &path).unwrap();
        assert!(
            bind_uds_listener(&path, 0o600)
                .err()
                .unwrap()
                .contains("non-socket")
        );
        assert_eq!(std::fs::read_link(&path).unwrap(), missing);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_preserves_live_socket_and_replaces_confirmed_stale_socket() {
        // The stale half needs `original` and the first bind's flock closed.
        let _descriptors = FORK_DESCRIPTOR_LOCK
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        let original = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        let error = bind_uds_listener(&path, 0o600).err().unwrap();
        assert!(error.contains("existing socket is live"), "{error}");
        let current = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (current.dev(), current.ino()),
            (metadata.dev(), metadata.ino())
        );
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        drop(original);

        let (listener, cleanup) = bind_uds_listener(&path, 0o600).unwrap();
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        drop(listener);
        drop(cleanup);
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_rejects_descriptor_path_overflow_before_touching_existing_socket() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::Builder::new()
            .prefix("")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        // The configured path fits sun_path, but /proc/self/fd/<fd>/name does
        // not. Keep the existing endpoint even at this less common boundary.
        let filename = "s".repeat(107 - temp.path().as_os_str().as_bytes().len() - 1);
        let path = temp.path().join(filename);
        let original = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        let error = bind_uds_listener(&path, 0o600).err().unwrap();
        assert!(
            error.contains("too long for a descriptor-relative bind"),
            "{error}"
        );
        let current = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (current.dev(), current.ino()),
            (metadata.dev(), metadata.ino())
        );
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        drop(original);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_serializes_the_bound_but_not_listening_startup_gap() {
        use nix::sys::socket::{Backlog, UnixAddr, listen};

        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        let parent = prepare_uds_parent(&path).unwrap();
        let lock = lock_uds_directory(&parent).unwrap();
        let socket = bind_uds_socket(&UnixAddr::new(&path).unwrap(), 0o600).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        let contender_path = path.clone();
        let error =
            std::thread::spawn(move || bind_uds_listener(&contender_path, 0o600).err().unwrap())
                .join()
                .unwrap();
        assert!(error.contains("cannot lock socket parent"), "{error}");
        let current = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (current.dev(), current.ino()),
            (metadata.dev(), metadata.ino())
        );
        listen(&socket, Backlog::new(1).unwrap()).unwrap();
        drop(lock);
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        drop(socket);
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_preserves_a_live_socket_with_a_full_accept_queue() {
        use nix::errno::Errno;
        use nix::sys::socket::{
            AddressFamily, Backlog, SockFlag, SockType, UnixAddr, connect, listen, socket,
        };
        use std::os::fd::AsRawFd;

        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        let address = UnixAddr::new(&path).unwrap();
        let server = bind_uds_socket(&address, 0o600).unwrap();
        listen(&server, Backlog::new(0).unwrap()).unwrap();
        let client = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK,
            None,
        )
        .unwrap();
        connect(client.as_raw_fd(), &address).unwrap();
        let full = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK,
            None,
        )
        .unwrap();
        assert_eq!(connect(full.as_raw_fd(), &address), Err(Errno::EAGAIN));
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        let error = bind_uds_listener(&path, 0o600).err().unwrap();
        assert!(
            error.contains("cannot prove existing socket is stale"),
            "{error}"
        );
        let current = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (current.dev(), current.ino()),
            (metadata.dev(), metadata.ino())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_bind_failure_reports_the_occupied_path_and_keeps_it() {
        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        std::fs::write(&path, b"occupied").unwrap();
        let address = nix::sys::socket::UnixAddr::new(&path).unwrap();
        let error = bind_uds_socket(&address, 0o600).unwrap_err();
        assert!(
            error.starts_with(
                "failed to bind socket (descriptor-relative binding requires /proc/self/fd): "
            ),
            "{error}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"occupied");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_socket_mode_is_bounded_before_chmod() {
        use nix::sys::socket::UnixAddr;
        use nix::sys::stat::{Mode, umask};

        const CHILD_ENV: &str = "RUSTBGPD_UDS_MODE_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            // umask is process-wide: alter it only in a dedicated invocation
            // with this one test, never in the shared test process.
            let _fork = FORK_DESCRIPTOR_LOCK
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "server::tests::uds_socket_mode_is_bounded_before_chmod",
                    "--test-threads=1",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let temp = uds_test_directory();
        umask(Mode::empty());
        for mode in [0o600, 0o660] {
            let path = temp.path().join(format!("initial-{mode:o}.sock"));
            let socket = bind_uds_socket(&UnixAddr::new(&path).unwrap(), mode).unwrap();
            assert_eq!(
                std::fs::symlink_metadata(&path).unwrap().mode() & 0o777,
                mode
            );
            drop(socket);
            std::fs::remove_file(path).unwrap();
        }
        umask(Mode::from_bits_truncate(0o077));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let path = temp.path().join("restored.sock");
        let (listener, cleanup) = bind_uds_listener(&path, 0o660).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().mode() & 0o777,
            0o660
        );
        drop(listener);
        drop(cleanup);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_cleanup_stays_in_pinned_parent_after_directory_replacement() {
        let temp = uds_test_directory();
        let parent = temp.path().join("parent");
        let original_parent = temp.path().join("original");
        let path = parent.join("grpc.sock");
        let (listener, cleanup) = bind_uds_listener(&path, 0o600).unwrap();
        std::fs::rename(&parent, &original_parent).unwrap();
        std::fs::create_dir(&parent).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        drop(listener);
        drop(cleanup);
        assert!(!original_parent.join("grpc.sock").exists());
        let current = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (current.dev(), current.ino()),
            (metadata.dev(), metadata.ino())
        );
        drop(replacement);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_cleanup_retains_replacement_socket() {
        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        let moved = temp.path().join("original.sock");
        let (listener, cleanup) = bind_uds_listener(&path, 0o600).unwrap();
        std::fs::rename(&path, &moved).unwrap();

        let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let replacement_metadata = std::fs::symlink_metadata(&path).unwrap();
        let replacement_identity = (replacement_metadata.dev(), replacement_metadata.ino());

        drop(listener);
        drop(cleanup);

        let current = std::fs::symlink_metadata(&path).unwrap();
        assert!(current.file_type().is_socket());
        assert_eq!((current.dev(), current.ino()), replacement_identity);
        drop(replacement);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uds_cleanup_retains_replacement_regular_file() {
        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        let moved = temp.path().join("original.sock");
        let (listener, cleanup) = bind_uds_listener(&path, 0o600).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, b"replacement").unwrap();

        drop(listener);
        drop(cleanup);

        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    }

    #[test]
    fn startup_reports_only_after_every_listener_binds() {
        let source = include_str!("server.rs");
        let serve = source.split_once("pub async fn serve(").unwrap().1;
        let enqueue = serve
            .find("listener_startup.push(listener_startup_rx)")
            .unwrap();
        let aggregate = serve
            .find("for listener_startup_rx in listener_startup {")
            .unwrap();
        let report = serve.find("startup_tx.send(startup_result)").unwrap();
        assert!(enqueue < aggregate);
        assert!(aggregate < report);

        let tcp = source
            .split_once("async fn run_tcp_listener(")
            .unwrap()
            .1
            .split_once("async fn run_uds_listener(")
            .unwrap()
            .0;
        assert!(
            tcp.find("TcpListener::bind(addr).await").unwrap()
                < tcp.find("startup_tx.send(Ok(()))").unwrap()
        );

        let uds = source
            .split_once("async fn run_uds_listener(")
            .unwrap()
            .1
            .split_once("fn bind_uds_listener(")
            .unwrap()
            .0;
        assert!(
            uds.find("bind_uds_listener(&path, mode)").unwrap()
                < uds.find("startup_tx.send(Ok(()))").unwrap()
        );
    }

    #[test]
    fn config_transaction_deadline_maps_exactly_to_grpc() {
        let error = ConfigTransactionApplyError::DeadlineExceeded(
            "config transaction timed out waiting for the runtime config coordinator; \
             coordinator ownership was not acquired and apply did not begin"
                .to_string(),
        );
        assert_eq!(
            error.to_string(),
            "config transaction timed out waiting for the runtime config coordinator; \
             coordinator ownership was not acquired and apply did not begin"
        );
        let status = error.into_status();
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
        assert_eq!(
            status.message(),
            "config transaction timed out waiting for the runtime config coordinator; \
             coordinator ownership was not acquired and apply did not begin"
        );
    }

    #[tokio::test]
    async fn runtime_config_coordinator_close_rejects_waiters_and_future_acquirers() {
        let coordinator = RuntimeConfigCoordinator::new();
        let owner = coordinator.acquire().await.expect("initial owner");
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let coordinator = coordinator.clone();
            let started_tx = started_tx.clone();
            waiters.push(tokio::spawn(async move {
                started_tx.send(()).expect("started receiver");
                coordinator.acquire().await
            }));
        }
        drop(started_tx);
        started_rx.recv().await.expect("first waiter started");
        started_rx.recv().await.expect("second waiter started");
        tokio::task::yield_now().await;

        coordinator.close();
        coordinator.close();
        assert!(coordinator.is_closed());
        for waiter in waiters {
            assert_eq!(
                waiter.await.expect("waiter task").unwrap_err(),
                RuntimeConfigCoordinatorClosed
            );
        }

        // Closure does not revoke the already-issued opaque owner, and
        // releasing that owner cannot reopen the coordinator.
        drop(owner);
        assert!(coordinator.acquire().await.is_err());
    }

    #[tokio::test]
    async fn runtime_config_coordinator_close_drains_physical_owner() {
        let coordinator = RuntimeConfigCoordinator::new();
        let owner = coordinator.acquire().await.expect("initial owner");
        coordinator.close();
        let drain = tokio::spawn({
            let coordinator = coordinator.clone();
            async move { coordinator.wait_until_drained().await }
        });
        tokio::task::yield_now().await;
        assert!(!drain.is_finished());
        drop(owner);
        drain.await.expect("drain waiter");
        coordinator.wait_until_drained().await;
        assert!(coordinator.acquire().await.is_err());
    }

    #[tokio::test]
    async fn runtime_config_coordinator_preserves_fifo_acquisition() {
        let coordinator = RuntimeConfigCoordinator::new();
        let owner = coordinator.acquire().await.expect("initial owner");
        let (order_tx, mut order_rx) = mpsc::unbounded_channel();
        for index in 0..3 {
            let coordinator = coordinator.clone();
            let order_tx = order_tx.clone();
            tokio::spawn(async move {
                let _guard = coordinator.acquire().await.expect("queued owner");
                order_tx.send(index).expect("order receiver");
            });
            tokio::task::yield_now().await;
        }
        drop(order_tx);
        drop(owner);

        assert_eq!(order_rx.recv().await, Some(0));
        assert_eq!(order_rx.recv().await, Some(1));
        assert_eq!(order_rx.recv().await, Some(2));
    }

    #[tokio::test]
    async fn stream_plan_slot_retries_after_runtime_state_repair() {
        use std::os::unix::fs::PermissionsExt as _;

        let runtime = tempfile::tempdir().unwrap();
        let spool = runtime.path().join("stream-plan-v1");
        std::fs::create_dir(&spool).unwrap();
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o500)).unwrap();
        let storage = StreamPlanStorage {
            directory: Arc::new(std::fs::File::open(runtime.path()).unwrap()),
            display_path: runtime.path().to_path_buf(),
        };
        let slot = StreamPlanSlot::default();
        let error = slot.get_or_prepare(Some(&storage)).err().unwrap();
        assert!(error.starts_with(spool.to_str().unwrap()), "{error}");
        assert!(error.contains("mode 0700"), "{error}");
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let prepared = slot
            .get_or_prepare(Some(&storage))
            .expect("repaired runtime state must prepare stream planning");
        let reused = slot
            .get_or_prepare(Some(&storage))
            .expect("prepared state must be retained");
        assert!(Arc::ptr_eq(&prepared, &reused));
    }

    /// Both listener kinds register `ConfigService` through
    /// `with_sighup_reload_status`, so a complete reload reports the RIB's
    /// convergence instead of the `applied` a missing RIB query yields.
    #[tokio::test]
    async fn sighup_reload_status_wiring_reports_rib_convergence() {
        use crate::proto::config_service_server::ConfigService as _;
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let service = with_sighup_reload_status(
            ConfigService::new(AuthTier::SensitiveRead, peer_tx),
            Some(Arc::new(|| crate::proto::GetLastSighupReloadResponse {
                record: Some(crate::proto::SighupReloadRecord {
                    outcome: "complete".to_string(),
                    pending_restart_required_fields: vec!["[mrt].output_dir".to_string()],
                    ..Default::default()
                }),
                convergence: None,
            })),
            rib_tx,
        );
        let rib = tokio::spawn(async move {
            if let Some(RibUpdate::QueryOutboundConvergence { reply }) = rib_rx.recv().await {
                reply
                    .send(rustbgpd_rib::OutboundConvergence::default())
                    .unwrap();
            }
        });
        let response = service
            .get_last_sighup_reload(tonic::Request::new(
                crate::proto::GetLastSighupReloadRequest {},
            ))
            .await
            .unwrap()
            .into_inner();
        drop(service);
        rib.await.unwrap();
        assert_eq!(
            response.record.unwrap().pending_restart_required_fields,
            ["[mrt].output_dir"]
        );
        assert_eq!(
            response.convergence.map(|convergence| convergence.state),
            Some("converged".to_string())
        );
        let production = include_str!("server.rs")
            .split_once("\n#[cfg(test)]\nmod tests")
            .unwrap()
            .0;
        assert_eq!(
            production.matches("with_sighup_reload_status(").count(),
            3,
            "the helper plus the TCP and UDS registrations"
        );
        assert_eq!(
            production.matches(".with_last_sighup_reload(").count(),
            1,
            "only the helper wires the reload receipt"
        );
    }

    #[test]
    fn streamed_config_production_wiring_is_singleton_and_authentication_is_explicit() {
        assert_eq!(
            (
                tcp_stream_plan_authenticated(false, false),
                tcp_stream_plan_authenticated(true, false),
                tcp_stream_plan_authenticated(false, true),
                uds_stream_plan_authenticated(false, 0o660),
                uds_stream_plan_authenticated(false, 0o600),
                uds_stream_plan_authenticated(true, 0o660)
            ),
            (false, true, true, false, true, true)
        );
        let source = include_str!("server.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        let (_, listener_loop) = production.split_once("for listener in listeners").unwrap();
        assert_eq!(
            production
                .matches("slot: config.stream_plan.clone(),")
                .count(),
            1
        );
        assert_eq!(
            production
                .matches("storage: config.stream_plan_runtime_state_directory.clone(),")
                .count(),
            1
        );
        assert_eq!(
            production
                .matches("self.slot.get_or_prepare(self.storage.as_ref())")
                .count(),
            1
        );
        for absent in [
            "prepare_stream_plan_state(",
            "StreamPlanState::prepare(",
            "get_or_prepare(",
        ] {
            assert!(!listener_loop.contains(absent));
        }
        // One state per process, retried only while preparation has failed.
        assert_eq!(
            production
                .matches("let state = prepare_stream_plan_state(runtime_state_directory)?;")
                .count(),
            1
        );
        assert!(production.contains("if let Some(state) = slot.as_ref()"));
        assert_eq!(production.matches("prepare_stream_plan_state(").count(), 2);
        assert_eq!(production.matches("StreamPlanState::prepare(").count(), 1);
        assert!(listener_loop.contains("let stream_plan = stream_plan.clone();"));
        assert!(
            [
                "tcp_stream_plan_authenticated(tls_enabled, auth_enabled)",
                "uds_stream_plan_authenticated(auth_enabled, mode)"
            ]
            .iter()
            .all(|present| production.contains(present))
        );
        assert!(!production.contains("with_stream_plan(stream_plan, true)"));
        let handler = include_str!("config_service/stream.rs")
            .split_once("pub(super) async fn stream_plan_config_transaction")
            .unwrap()
            .1;
        let positions = [
            "let role = principal_role(&request)?",
            "if !authenticated_transport",
            "let state = state.map_err(",
            "let deadline = Instant::now() + state.limits.total_timeout",
            ".admit(\n            role,\n            deadline,",
            ".create_spool(",
        ]
        .map(|needle| handler.find(needle).unwrap());
        assert!(positions.is_sorted());
    }

    fn tier_authz(principal: &str) -> Arc<BTreeMap<String, PrincipalRole>> {
        Arc::new(BTreeMap::from([(
            principal.to_string(),
            PrincipalRole::Operator,
        )]))
    }

    /// Tier enforcement is unconditional: `AuthEnforcement` no longer
    /// exists, so a legacy allow-all context cannot be constructed at the
    /// type level. This pins the builder's principal mapping — dropping it
    /// makes the assertion red.
    #[test]
    fn test_authz_builder_uses_tier_operator_role() {
        let roles = tier_authz("rustbgpd://operator/api-test");
        assert_eq!(
            roles.get("rustbgpd://operator/api-test"),
            Some(&PrincipalRole::Operator)
        );
    }

    #[test]
    fn catalog_mutation_errors_map_by_variant() {
        let cases = [
            (
                CatalogMutationError::not_found("missing policy"),
                tonic::Code::NotFound,
            ),
            (
                CatalogMutationError::StillReferenced {
                    kind: "policy",
                    name: "keep".into(),
                    references: vec!["global import_chain".into()],
                },
                tonic::Code::FailedPrecondition,
            ),
            (
                CatalogMutationError::invalid("bad policy"),
                tonic::Code::InvalidArgument,
            ),
            (
                CatalogMutationError::failed_precondition("session cannot converge"),
                tonic::Code::FailedPrecondition,
            ),
            (
                CatalogMutationError::RestartRequired("tcp_ao delta".into()),
                tonic::Code::FailedPrecondition,
            ),
            (
                CatalogMutationError::internal("runtime apply failed"),
                tonic::Code::Internal,
            ),
            (
                CatalogMutationError::Unavailable("session busy".into()),
                tonic::Code::Unavailable,
            ),
        ];

        for (error, code) in cases {
            assert_eq!(catalog_mutation_error_to_status(&error).code(), code);
        }
    }

    #[test]
    fn still_referenced_display_reports_omitted_count_when_capped() {
        let exact = CatalogMutationError::StillReferenced {
            kind: "peer group",
            name: "ixp".into(),
            references: (1..=16).map(|i| format!("neighbor 10.0.0.{i}")).collect(),
        };
        let exact_msg = exact.to_string();
        assert!(exact_msg.contains("neighbor 10.0.0.16"));
        assert!(!exact_msg.contains("more"));

        let capped = CatalogMutationError::StillReferenced {
            kind: "peer group",
            name: "ixp".into(),
            references: (1..=20).map(|i| format!("neighbor 10.0.0.{i}")).collect(),
        };
        let capped_msg = capped.to_string();
        assert!(capped_msg.contains("neighbor 10.0.0.16"));
        assert!(!capped_msg.contains("neighbor 10.0.0.17"));
        assert!(
            capped_msg.ends_with(", and 4 more"),
            "capped display must report omitted count: {capped_msg}"
        );
    }

    #[test]
    fn fully_compensated_status_preserves_original_status_and_adds_marker() {
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert("existing-trailer", "kept".parse().unwrap());
        let original = Status::with_details_and_metadata(
            tonic::Code::FailedPrecondition,
            "candidate could not settle",
            bytes::Bytes::from_static(b"\0opaque-details\xff"),
            metadata,
        );

        let marked = fully_compensated_status(&original);

        assert_eq!(marked.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            marked.message(),
            "runtime effects were fully compensated; retry may repeat transient runtime changes: candidate could not settle"
        );
        assert!(marked.message().ends_with("candidate could not settle"));
        assert_eq!(marked.details(), b"\0opaque-details\xff");
        assert_eq!(marked.metadata().get("existing-trailer").unwrap(), "kept");
        assert_eq!(
            marked
                .metadata()
                .get("rustbgpd-runtime-config-outcome")
                .unwrap(),
            "fully-compensated"
        );
    }

    #[test]
    fn fully_compensated_status_has_no_trailing_space_for_empty_message() {
        let original = Status::internal("");

        let marked = fully_compensated_status(&original);

        assert_eq!(marked.code(), tonic::Code::Internal);
        assert_eq!(
            marked.message(),
            "runtime effects were fully compensated; retry may repeat transient runtime changes:"
        );
        assert!(!marked.message().ends_with(' '));
        assert_eq!(
            marked
                .metadata()
                .get("rustbgpd-runtime-config-outcome")
                .unwrap(),
            "fully-compensated"
        );
    }

    #[test]
    fn compensated_transaction_errors_keep_their_code_and_add_marker() {
        let marker = |status: &Status| {
            status
                .metadata()
                .get("rustbgpd-runtime-config-outcome")
                .map(|value| value.to_str().unwrap().to_string())
        };
        let error = ConfigTransactionApplyError::FailedPrecondition("rename refused".to_string())
            .fully_compensated()
            .fully_compensated();
        assert_eq!(error.to_string(), "rename refused");
        let status = error.into_status();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            status.message(),
            "runtime effects were fully compensated; retry may repeat transient runtime changes: rename refused"
        );
        assert_eq!(marker(&status).as_deref(), Some("fully-compensated"));

        let fenced = ConfigTransactionApplyError::RecoveryRequired {
            reason: RuntimeConfigFenceReason::KnownDivergence,
            message: "restore failed".to_string(),
        }
        .fully_compensated()
        .into_status();
        assert_eq!(fenced.code(), tonic::Code::Aborted);
        assert_eq!(marker(&fenced), None);

        let gnmi = GnmiSetError::FullyCompensated(Box::new(GnmiSetError::Internal(
            "peer apply failed".to_string(),
        )))
        .into_status();
        assert_eq!(gnmi.code(), tonic::Code::Internal);
        assert_eq!(marker(&gnmi).as_deref(), Some("fully-compensated"));
    }

    #[test]
    fn auth_interceptor_allows_unprotected_requests() {
        let mut interceptor = AuthInterceptor::from_token(None);
        assert!(interceptor.call(Request::new(())).is_ok());
    }

    #[test]
    fn auth_interceptor_rejects_missing_token() {
        let mut interceptor = AuthInterceptor::from_token(Some("secret"));
        let err = interceptor.call(Request::new(())).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn auth_interceptor_accepts_matching_token() {
        let mut interceptor = AuthInterceptor::from_token(Some("secret"));
        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("authorization", "Bearer secret".parse().unwrap());
        assert!(interceptor.call(request).is_ok());
    }

    #[test]
    fn auth_interceptor_rejects_wrong_token() {
        let mut interceptor = AuthInterceptor::from_token(Some("secret"));
        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("authorization", "Bearer wrong".parse().unwrap());
        let err = interceptor.call(request).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    /// RFC 9110 section 11.1: the scheme has no case. The token has, and only
    /// one space separates them.
    #[test]
    fn both_token_stores_take_the_bearer_scheme_in_any_case() {
        let mut token = tempfile::NamedTempFile::new().unwrap();
        token.write_all(b"Secret").unwrap();
        token.flush().unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();
        for mut interceptor in [
            AuthInterceptor::from_token(Some("Secret")),
            AuthInterceptor::new(store, 0),
        ] {
            for (header, accepted) in [
                ("Bearer Secret", true),
                ("bearer Secret", true),
                ("BEARER Secret", true),
                ("bearer secret", false),
                ("bearer wrong", false),
                ("bearer Secret2", false),
                ("bearer  Secret", false),
                ("bearer ", false),
                ("bearer", false),
                ("bearerSecret", false),
                ("Basic Secret", false),
                ("Secret", false),
                (" Secret", false),
            ] {
                let mut request = Request::new(());
                request
                    .metadata_mut()
                    .insert("authorization", header.parse().unwrap());
                assert_eq!(interceptor.call(request).is_ok(), accepted, "{header:?}");
            }
        }
    }

    #[test]
    fn dynamic_interceptor_applies_rotation_to_next_rpc_on_same_instance() {
        let mut token = tempfile::NamedTempFile::new().unwrap();
        token.write_all(b"old").unwrap();
        token.flush().unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();
        let mut interceptor = AuthInterceptor::new(store.clone(), 0);
        let mut old = Request::new(());
        old.metadata_mut()
            .insert("authorization", "Bearer old".parse().unwrap());
        assert!(interceptor.call(old).is_ok());

        token.as_file_mut().set_len(0).unwrap();
        token.rewind().unwrap();
        token.write_all(b"new").unwrap();
        token.flush().unwrap();
        store.reload().unwrap();
        let mut old = Request::new(());
        old.metadata_mut()
            .insert("authorization", "Bearer old".parse().unwrap());
        assert!(interceptor.call(old).is_err());
        let mut new = Request::new(());
        new.metadata_mut()
            .insert("authorization", "Bearer new".parse().unwrap());
        assert!(interceptor.call(new).is_ok());
    }

    mod preface {
        use std::io;
        use std::sync::mpsc::Sender;

        use futures::FutureExt;
        use hyper_util::rt::TokioIo;
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpStream, UnixStream};
        use tokio::time::{Instant, advance, timeout};
        use tonic::transport::{Endpoint, Uri};

        use super::*;

        const MAGIC: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        const LIMIT: Duration = Duration::from_secs(10);

        // Prevent Tokio's paused clock from jumping to the next timer while
        // waiting for real loopback I/O. Drop the sender to allow jumps again.
        pub(super) fn hold_clock() -> Sender<()> {
            let (tx, rx) = std::sync::mpsc::channel();
            tokio::task::spawn_blocking(move || {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            });
            tx
        }

        async fn plain() -> (TcpStream, RustbgpdTcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let accepted = Instant::now();
            // Time queued before admission already counts on plain TCP.
            advance(Duration::from_secs(2)).await;
            let server = admit_tcp(
                server,
                accepted,
                None,
                &BgpMetrics::new(),
                &LogThrottles::default(),
                0,
            )
            .await
            .unwrap();
            (client, server)
        }

        fn service() -> GlobalServiceServer<GlobalService> {
            GlobalServiceServer::new(GlobalService::new(
                65000,
                "192.0.2.1".into(),
                179,
                BgpMetrics::new(),
            ))
        }

        async fn settings(client: &mut (impl AsyncRead + Unpin)) {
            let mut header = [0; 9];
            client.read_exact(&mut header).await.unwrap();
            assert_eq!(header[3], 4);
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
            client.read_exact(&mut vec![0; len as usize]).await.unwrap();
        }

        pub(super) async fn expect_close(
            mut client: impl AsyncRead + Unpin,
            server: RustbgpdTcpStream,
            elapsed: Duration,
            clock: Sender<()>,
        ) {
            // At 9.999 s the server must still be able to send SETTINGS.
            // This also rules out arming the timer on h2's first read.
            let before = Duration::from_millis(9999);
            advance(before.checked_sub(elapsed).unwrap()).await;
            tokio::spawn(
                grpc_tcp_server()
                    .add_service(service())
                    .serve_with_incoming(tokio_stream::once(Ok::<_, io::Error>(server))),
            );
            settings(&mut client).await;
            let mut byte = [0];
            // Allow one timer tick for rounding, then wall time for the FIN.
            advance(Duration::from_millis(2)).await;
            tokio::time::resume();
            drop(clock);
            let result = timeout(Duration::from_millis(500), client.read(&mut byte))
                .await
                .expect("connection stayed open past the preface deadline");
            // rustls reports TCP EOF without close_notify as UnexpectedEof.
            match result {
                Ok(n) => assert_eq!(n, 0),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            }
        }

        #[tokio::test(start_paused = true)]
        async fn silent_plain_tcp() {
            let clock = hold_clock();
            let (client, server) = plain().await;
            expect_close(client, server, Duration::from_secs(2), clock).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_partial_preface_does_not_restart_the_clock() {
            let clock = hold_clock();
            let (mut client, mut server) = plain().await;
            advance(Duration::from_secs(5)).await;
            client.write_all(&MAGIC[..23]).await.unwrap();
            let mut prefix = [0; 23];
            server.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix, MAGIC[..23]);
            expect_close(client, server, Duration::from_secs(7), clock).await;
        }

        #[tokio::test(start_paused = true)]
        async fn byte_24_cancels_the_deadline_even_before_settings() {
            let _clock = hold_clock();
            let (mut client, mut server) = plain().await;
            let mut magic = [0; 24];
            for part in [0..23, 23..24] {
                client.write_all(&MAGIC[part.clone()]).await.unwrap();
                server.read_exact(&mut magic[part]).await.unwrap();
            }
            assert_eq!(&magic, MAGIC);
            advance(LIMIT).await;
            client.write_all(b"\0\0\0\x04\0\0\0\0\0").await.unwrap();
            settings(&mut server).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_fragmented_preface_allows_an_idle_watch_past_the_deadline() {
            let _clock = hold_clock();
            let (mut wire, server) = plain().await;
            let (rib, _) = spawn_fake_rib();
            let (peer, events, _) = spawn_fake_peer_manager();
            tokio::spawn(
                grpc_tcp_server()
                    .add_service(EventServiceServer::new(EventService::new(rib, peer)))
                    .serve_with_incoming(tokio_stream::once(Ok::<_, io::Error>(server))),
            );

            // Split tonic's real preface, then relay the rest unchanged.
            let (client, mut relay) = tokio::io::duplex(8192);
            tokio::spawn(async move {
                let mut magic = [0; 24];
                relay.read_exact(&mut magic).await.unwrap();
                assert_eq!(&magic, MAGIC);
                wire.write_all(&magic[..23]).await.unwrap();
                advance(Duration::from_millis(7999)).await;
                wire.write_all(&magic[23..]).await.unwrap();
                tokio::io::copy_bidirectional(&mut wire, &mut relay)
                    .await
                    .unwrap();
            });
            let mut client = Some(client);
            let channel = Endpoint::from_static("http://preface.test")
                .connect_with_connector(tower::service_fn(move |_: Uri| {
                    std::future::ready(
                        client
                            .take()
                            .map(TokioIo::new)
                            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
                    )
                }))
                .await
                .unwrap();
            let mut events_client = EventServiceClient::new(channel);
            let request = WatchEventsRequest {
                categories: vec![EventCategory::Session as i32],
                ..Default::default()
            };
            let mut watch = events_client
                .watch_events(request.clone())
                .await
                .unwrap()
                .into_inner();
            advance(LIMIT).await;
            let _second = events_client.watch_events(request).await.unwrap();
            events
                .send(Arc::new(session_event(
                    "192.0.2.9".parse().unwrap(),
                    SessionLifecycleEventType::Established,
                )))
                .unwrap();
            assert_eq!(
                watch.message().await.unwrap().unwrap().peer_address,
                "192.0.2.9"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_silent_unix_socket_can_still_start_http2_later() {
            let _clock = hold_clock();
            let (mut client, server) = UnixStream::pair().unwrap();
            tokio::spawn(
                grpc_server()
                    .add_service(service())
                    .serve_with_incoming(tokio_stream::once(Ok::<_, io::Error>(server))),
            );
            settings(&mut client).await;
            advance(2 * LIMIT).await;
            assert!(client.read_u8().now_or_never().is_none());
            client.write_all(MAGIC).await.unwrap();
            client.write_all(b"\0\0\0\x04\0\0\0\0\0").await.unwrap();
            let mut ack = [0; 9];
            client.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"\0\0\0\x04\x01\0\0\0\0");
        }
    }

    mod tls_handshake_metrics {
        use rcgen::{
            BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose,
            IsCa, Issuer, KeyPair,
        };
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;
        use tokio_rustls::TlsConnector;
        use tokio_rustls::rustls::{self, ClientConfig, RootCertStore, ServerConfig};
        use tonic::transport::{Certificate as TonicCertificate, ClientTlsConfig, Identity};

        use super::*;
        use crate::credentials::TlsSource;
        use crate::test_support::metrics_text;

        fn ca(name: &str) -> (Certificate, Issuer<'static, KeyPair>) {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, name);
            let key = KeyPair::generate().unwrap();
            (params.self_signed(&key).unwrap(), Issuer::new(params, key))
        }

        fn leaf(
            issuer: &Issuer<'static, KeyPair>,
            eku: ExtendedKeyUsagePurpose,
            validity: Option<(i32, i32)>,
        ) -> (Certificate, KeyPair) {
            let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, "test");
            params.extended_key_usages.push(eku);
            if let Some((start, end)) = validity {
                params.not_before = rcgen::date_time_ymd(start, 1, 1);
                params.not_after = rcgen::date_time_ymd(end, 1, 1);
            }
            let key = KeyPair::generate().unwrap();
            (params.signed_by(&key, issuer).unwrap(), key)
        }

        fn server_config(ca: &Certificate, issuer: &Issuer<'static, KeyPair>) -> Arc<ServerConfig> {
            let (cert, key) = leaf(issuer, ExtendedKeyUsagePurpose::ServerAuth, None);
            let dir = tempfile::tempdir().unwrap();
            let cert_file = dir.path().join("cert.pem");
            let key_file = dir.path().join("key.pem");
            let ca_file = dir.path().join("ca.pem");
            std::fs::write(&cert_file, cert.pem()).unwrap();
            std::fs::write(&key_file, key.serialize_pem()).unwrap();
            std::fs::write(&ca_file, ca.pem()).unwrap();
            CredentialStore::stage(vec![CredentialSource {
                token_file: None,
                tls: Some(TlsSource {
                    cert_file,
                    key_file,
                    client_ca_file: ca_file,
                    client_crl_file: None,
                }),
            }])
            .unwrap()
            .load()
            .listener(0)
            .tls
            .clone()
            .unwrap()
        }

        fn client_config(
            roots: RootCertStore,
            identity: Option<&(Certificate, KeyPair)>,
            version: &'static rustls::SupportedProtocolVersion,
        ) -> Arc<ClientConfig> {
            let builder = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots);
            let mut config = if let Some((cert, key)) = identity {
                builder
                    .with_client_auth_cert(
                        vec![cert.der().clone()],
                        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                    )
                    .unwrap()
            } else {
                builder.with_no_client_auth()
            };
            config.alpn_protocols = vec![b"h2".to_vec()];
            Arc::new(config)
        }

        async fn connect(
            addr: SocketAddr,
            config: Arc<ClientConfig>,
        ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
            TlsConnector::from(config)
                .connect(
                    "localhost".to_string().try_into().unwrap(),
                    TcpStream::connect(addr).await.unwrap(),
                )
                .await
        }

        fn failure_count(metrics: &BgpMetrics, reason: &str) -> u64 {
            let line = format!("bgp_grpc_tls_handshake_failures_total{{reason=\"{reason}\"}} ");
            metrics_text(metrics)
                .lines()
                .find_map(|sample| sample.strip_prefix(&line))
                .unwrap()
                .parse()
                .unwrap()
        }

        fn authz_count(metrics: &BgpMetrics) -> u64 {
            metrics_text(metrics)
                .lines()
                .filter(|line| line.starts_with("bgp_grpc_authz_decisions_total{"))
                .map(|line| line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
                .sum()
        }

        #[test]
        fn typed_failures_keep_certificate_detail_out_of_labels() {
            use GrpcTlsHandshakeFailureReason as Reason;
            use rustls::{CertificateError, Error};
            let time = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(1));
            for (error, expected) in [
                (Error::NoCertificatesPresented, Reason::MissingCertificate),
                (
                    Error::InvalidCertificate(CertificateError::Expired),
                    Reason::CertificateExpired,
                ),
                (
                    Error::InvalidCertificate(CertificateError::ExpiredContext {
                        time,
                        not_after: time,
                    }),
                    Reason::CertificateExpired,
                ),
                (
                    Error::InvalidCertificate(CertificateError::NotValidYet),
                    Reason::CertificateNotYetValid,
                ),
                (
                    Error::InvalidCertificate(CertificateError::NotValidYetContext {
                        time,
                        not_before: time,
                    }),
                    Reason::CertificateNotYetValid,
                ),
                (
                    Error::InvalidCertificate(CertificateError::UnknownIssuer),
                    Reason::UnknownIssuer,
                ),
                (
                    Error::InvalidCertificate(CertificateError::BadEncoding),
                    Reason::InvalidCertificate,
                ),
                (
                    Error::General("unbounded error detail".to_string()),
                    Reason::TlsError,
                ),
            ] {
                assert_eq!(
                    tls_handshake_failure_reason(&std::io::Error::other(error)),
                    expected
                );
            }
            assert_eq!(
                tls_handshake_failure_reason(&std::io::Error::other("arbitrary transport error")),
                Reason::IoError
            );
        }

        #[tokio::test(start_paused = true)]
        async fn silent_tls_preface_gets_ten_seconds_after_the_handshake() {
            let clock = preface::hold_clock();
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let (ca_cert, issuer) = ca("trusted CA");
            let tls = server_config(&ca_cert, &issuer);
            let identity = leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth, None);
            let mut roots = RootCertStore::empty();
            roots.add(ca_cert.der().clone()).unwrap();
            let config = client_config(roots, Some(&identity), &rustls::version::TLS13);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let metrics = BgpMetrics::new();
            let logs = LogThrottles::default();
            let (server, client) = tokio::join!(
                biased;
                admit_tcp(server, tokio::time::Instant::now(), Some(tls), &metrics, &logs, 0),
                async {
                    tokio::time::advance(Duration::from_secs(3)).await;
                    TlsConnector::from(config)
                        .connect("localhost".try_into().unwrap(), client)
                        .await
                        .unwrap()
                }
            );
            preface::expect_close(client, server.unwrap(), Duration::ZERO, clock).await;
        }

        /// A client without a certificate repeats a handshake at will: each
        /// failure is counted, and one line per reason and second is due.
        #[tokio::test]
        async fn repeated_handshake_failures_log_once_per_reason() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let (ca_cert, issuer) = ca("trusted CA");
            let tls = server_config(&ca_cert, &issuer);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let metrics = BgpMetrics::new();
            let logs = LogThrottles::default();
            for _ in 0..5 {
                let mut client = TcpStream::connect(addr).await.unwrap();
                tokio::io::AsyncWriteExt::write_all(&mut client, b"not a TLS record")
                    .await
                    .unwrap();
                let server = listener.accept().await.unwrap().0;
                assert!(
                    accept_tls(server, tls.clone(), &metrics, &logs, 0)
                        .await
                        .is_none()
                );
            }
            tokio::time::pause();
            tokio::time::advance(rustbgpd_telemetry::LOG_THROTTLE_INTERVAL).await;
            assert!(matches!(logs.should_log("tls_error"), Some(1..=4)));
            assert_eq!(logs.should_log("timeout"), Some(0));
        }

        #[tokio::test]
        async fn accepted_plain_and_tls_sockets_have_tcp_nodelay() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let (ca_cert, issuer) = ca("trusted CA");
            let tls = server_config(&ca_cert, &issuer);
            let identity = leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth, None);
            let mut roots = RootCertStore::empty();
            roots.add(ca_cert.der().clone()).unwrap();
            let config = client_config(roots, Some(&identity), &rustls::version::TLS13);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let metrics = BgpMetrics::new();

            let (plain_client, accepted) =
                tokio::join!(TcpStream::connect(addr), listener.accept());
            let _plain_client = plain_client.unwrap();
            let stream = accepted.unwrap().0;
            // The kernel default, so the assertions below see our setting.
            assert!(!stream.nodelay().unwrap());
            let plain = admit_tcp(
                stream,
                tokio::time::Instant::now(),
                None,
                &metrics,
                &LogThrottles::default(),
                0,
            )
            .await
            .unwrap();
            assert!(plain.nodelay().unwrap());

            let (tls_client, encrypted) = tokio::join!(connect(addr, config), async {
                let stream = listener.accept().await.unwrap().0;
                admit_tcp(
                    stream,
                    tokio::time::Instant::now(),
                    Some(tls),
                    &metrics,
                    &LogThrottles::default(),
                    0,
                )
                .await
            });
            let _tls_client = tls_client.unwrap();
            assert!(encrypted.unwrap().nodelay().unwrap());
        }

        #[tokio::test]
        #[allow(
            clippy::too_many_lines,
            reason = "One live listener and authenticated connection span the rejection matrix and timeout"
        )]
        async fn live_rejections_are_counted_before_rpc_authorization() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let (ca_cert, issuer) = ca("trusted CA");
            let tls = server_config(&ca_cert, &issuer);
            let valid = leaf(&issuer, ExtendedKeyUsagePurpose::ClientAuth, None);
            let (_, other_issuer) = ca("untrusted CA");
            let wrong_ca = leaf(&other_issuer, ExtendedKeyUsagePurpose::ClientAuth, None);
            let expired = leaf(
                &issuer,
                ExtendedKeyUsagePurpose::ClientAuth,
                Some((2000, 2001)),
            );
            let future = leaf(
                &issuer,
                ExtendedKeyUsagePurpose::ClientAuth,
                Some((4090, 4091)),
            );
            let mut roots = RootCertStore::empty();
            roots.add(ca_cert.der().clone()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let metrics = BgpMetrics::new();
            let incoming_metrics = metrics.clone();
            let incoming = bounded_handshakes(FuturesStreamExt::map(
                TcpListenerStream::new(listener),
                move |accepted| {
                    let tls = tls.clone();
                    let metrics = incoming_metrics.clone();
                    async move {
                        match accepted {
                            Ok(stream) => {
                                accept_tls(stream, tls, &metrics, &LogThrottles::default(), 0)
                                    .await
                                    .map(Ok)
                            }
                            Err(error) => Some(Err(error)),
                        }
                    }
                },
            ));
            let context = tcp_audit_context(
                addr,
                AuthTier::SensitiveRead,
                tier_authz("test"),
                false,
                true,
                None,
            );
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let server_metrics = metrics.clone();
            let server = tokio::spawn(async move {
                Server::builder()
                    .layer(GrpcAuthzLayer::new(context, server_metrics.clone()))
                    .add_service(GlobalServiceServer::new(GlobalService::new(
                        65000,
                        "192.0.2.1".into(),
                        179,
                        server_metrics,
                    )))
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .unwrap();
            });
            // A real TLS 1.3 handshake, using the production staged server defaults.
            let version = &rustls::version::TLS13;
            let mut client = connect(addr, client_config(roots.clone(), Some(&valid), version))
                .await
                .unwrap();
            assert_eq!(client.get_ref().1.protocol_version(), Some(version.version));
            let mut byte = [0];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            drop(client);
            let channel = tonic::transport::Endpoint::from_shared(format!("https://{addr}"))
                .unwrap()
                .tls_config(
                    ClientTlsConfig::new()
                        .domain_name("localhost")
                        .ca_certificate(TonicCertificate::from_pem(ca_cert.pem()))
                        .identity(Identity::from_pem(valid.0.pem(), valid.1.serialize_pem())),
                )
                .unwrap()
                .connect()
                .await
                .unwrap();
            let mut rpc = GlobalServiceClient::new(channel);
            rpc.get_global(GetGlobalRequest {}).await.unwrap();
            assert_eq!(authz_count(&metrics), 1);
            for reason in GrpcTlsHandshakeFailureReason::ALL {
                assert_eq!(failure_count(&metrics, reason.as_str()), 0);
            }
            for (reason, identity, alert) in [
                (
                    "missing_certificate",
                    None,
                    rustls::AlertDescription::CertificateRequired,
                ),
                (
                    "unknown_issuer",
                    Some(&wrong_ca),
                    rustls::AlertDescription::UnknownCA,
                ),
                (
                    "certificate_expired",
                    Some(&expired),
                    rustls::AlertDescription::CertificateExpired,
                ),
                (
                    "certificate_not_yet_valid",
                    Some(&future),
                    rustls::AlertDescription::CertificateExpired,
                ),
            ] {
                let config = client_config(roots.clone(), identity, &rustls::version::TLS13);
                let error = tokio::time::timeout(Duration::from_secs(2), async {
                    match connect(addr, config).await {
                        Err(error) => error,
                        Ok(mut stream) => stream.read_u8().await.unwrap_err(),
                    }
                })
                .await
                .unwrap();
                // tokio-rustls attempts a final alert write. Loopback actually receives it;
                // this assertion does not promise delivery under arbitrary network failure.
                assert!(
                    matches!(error.get_ref().and_then(|error| error.downcast_ref::<rustls::Error>()),
                    Some(rustls::Error::AlertReceived(received)) if *received == alert),
                    "{reason}: {error:?}"
                );
                assert_eq!(failure_count(&metrics, reason), 1);
                assert_eq!(authz_count(&metrics), 1);
            }
            // A TLS 1.2-only client with a valid certificate is refused during
            // the handshake and counted, before any RPC authorization.
            let config = client_config(roots.clone(), Some(&valid), &rustls::version::TLS12);
            let error = connect(addr, config).await.unwrap_err();
            assert!(
                matches!(
                    error
                        .get_ref()
                        .and_then(|error| error.downcast_ref::<rustls::Error>()),
                    Some(rustls::Error::AlertReceived(
                        rustls::AlertDescription::ProtocolVersion
                    ))
                ),
                "{error:?}"
            );
            assert_eq!(failure_count(&metrics, "tls_error"), 1);
            assert_eq!(authz_count(&metrics), 1);
            let stalled = TcpStream::connect(addr).await.unwrap();
            tokio::time::timeout(GRPC_TLS_HANDSHAKE_TIMEOUT + Duration::from_secs(2), async {
                while failure_count(&metrics, "timeout") == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            drop(stalled);
            assert_eq!(failure_count(&metrics, "timeout"), 1);
            assert_eq!(authz_count(&metrics), 1);
            // The already authenticated HTTP/2 connection remains usable after all failures.
            rpc.get_global(GetGlobalRequest {}).await.unwrap();
            assert_eq!(authz_count(&metrics), 2);
            drop(rpc);
            shutdown_tx.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn accept_end_bounds_the_connection_drain_to_the_grace() {
        let (ended_tx, ended_rx) = oneshot::channel();
        let mut incoming = std::pin::pin!(report_accept_end(
            tokio_stream::iter([Ok::<u8, ()>(1)]),
            ended_tx
        ));
        assert_eq!(incoming.next().await, Some(Ok(1)));
        assert_eq!(incoming.next().await, None);

        // A serve future still draining an open stream never completes.
        let start = tokio::time::Instant::now();
        let served =
            serve_with_bounded_accept_end_drain(std::future::pending::<()>(), ended_rx).await;
        assert!(served.is_none());
        assert_eq!(start.elapsed(), GRPC_LISTENER_SHUTDOWN_GRACE);

        // Without an accept end (the sender is dropped with the stream after
        // shutdown), only the serve future completes the listener.
        let (ended_tx, ended_rx) = oneshot::channel::<()>();
        drop(ended_tx);
        let served = tokio::time::timeout(
            Duration::from_secs(60),
            serve_with_bounded_accept_end_drain(std::future::pending::<()>(), ended_rx),
        )
        .await;
        assert!(served.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn saturated_tls_handshakes_delay_the_accept_end_by_at_most_the_handshake_timeout() {
        // Every handshake slot holds a client that never finishes, as in
        // `accept_tls`; the accept stream has already ended (a fatal error).
        let handshakes = (0..MAX_CONCURRENT_GRPC_TLS_HANDSHAKES).map(|_| async {
            tokio::time::timeout(GRPC_TLS_HANDSHAKE_TIMEOUT, std::future::pending::<()>())
                .await
                .ok()
                .map(Ok::<(), ()>)
        });
        let (ended_tx, mut ended_rx) = oneshot::channel();
        let mut incoming = std::pin::pin!(bounded_handshakes(report_accept_end(
            tokio_stream::iter(handshakes),
            ended_tx
        )));
        let start = tokio::time::Instant::now();
        let just_before = GRPC_TLS_HANDSHAKE_TIMEOUT.saturating_sub(Duration::from_millis(1));
        let served = tokio::time::timeout(just_before, incoming.next()).await;
        assert!(served.is_err(), "no stalled handshake completes");
        // Full slots stop the stage polling the accept stream, so its end is
        // not yet observed.
        assert!(ended_rx.try_recv().is_err());
        // The first slot freed by the handshake timeout observes it.
        assert_eq!(incoming.next().await, None);
        assert!(ended_rx.try_recv().is_ok());
        assert_eq!(start.elapsed(), GRPC_TLS_HANDSHAKE_TIMEOUT);
    }

    #[tokio::test]
    async fn bounded_handshakes_do_not_serialize_behind_stalled_client() {
        type TestHandshake = Pin<Box<dyn Future<Output = Option<Result<u8, ()>>> + Send>>;
        let stalled = Box::pin(std::future::pending::<Option<Result<u8, ()>>>());
        let ready = Box::pin(std::future::ready(Some(Ok(7))));
        let futures: Vec<TestHandshake> = vec![stalled, ready];
        let mut admitted = bounded_handshakes(tokio_stream::iter(futures));
        let result = tokio::time::timeout(Duration::from_millis(100), admitted.next())
            .await
            .expect("ready handshake must not queue behind stalled handshake");
        assert_eq!(result, Some(Ok(7)));
    }

    #[tokio::test]
    async fn live_http2_channel_uses_rotated_token_on_each_rpc() {
        let mut token = tempfile::NamedTempFile::new().unwrap();
        token.write_all(b"old").unwrap();
        token.flush().unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.path().to_path_buf()),
            tls: None,
        }])
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = FuturesStreamExt::map(TcpListenerStream::new(listener), |stream| {
            stream.map(RustbgpdTcpStream::new)
        });
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, session_events, _) = spawn_fake_peer_manager();
        let context = tcp_audit_context(
            addr,
            AuthTier::SensitiveRead,
            tier_authz("test"),
            true,
            false,
            Some("test"),
        )
        .with_dynamic_bearer(store.clone(), 0);
        let interceptor = AuthInterceptor::new(store.clone(), 0);
        let metrics = BgpMetrics::new();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            Server::builder()
                .layer(GrpcAuthzLayer::new(context, metrics.clone()))
                .add_service(GlobalServiceServer::with_interceptor(
                    GlobalService::new(65000, "192.0.2.1".into(), 179, metrics.clone()),
                    interceptor.clone(),
                ))
                .add_service(EventServiceServer::with_interceptor(
                    EventService::new(rib_tx, peer_tx),
                    interceptor,
                ))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = GlobalServiceClient::new(channel.clone());
        let mut request = Request::new(GetGlobalRequest {});
        request
            .metadata_mut()
            .insert("authorization", "Bearer old".parse().unwrap());
        client.get_global(request).await.unwrap();
        let mut events = EventServiceClient::new(channel);
        let mut watch = Request::new(WatchEventsRequest {
            categories: vec![EventCategory::Session as i32],
            ..Default::default()
        });
        watch
            .metadata_mut()
            .insert("authorization", "Bearer old".parse().unwrap());
        let mut stream = events.watch_events(watch).await.unwrap().into_inner();

        token.as_file_mut().set_len(0).unwrap();
        token.rewind().unwrap();
        token.write_all(b"new").unwrap();
        token.flush().unwrap();
        store.reload().unwrap();
        let mut old = Request::new(GetGlobalRequest {});
        old.metadata_mut()
            .insert("authorization", "Bearer old".parse().unwrap());
        assert_eq!(
            client.get_global(old).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        let mut new = Request::new(GetGlobalRequest {});
        new.metadata_mut()
            .insert("authorization", "Bearer new".parse().unwrap());
        client.get_global(new).await.unwrap();
        session_events
            .send(Arc::new(session_event(
                "192.0.2.9".parse().unwrap(),
                SessionLifecycleEventType::Established,
            )))
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.peer_address, "192.0.2.9");
        drop(stream);
        drop(events);
        drop(client);
        let _ = shutdown_tx.send(());
        server.await.unwrap();
    }

    /// The handler belt follows the listener ceiling: read-only exactly
    /// when it is below `Mutating`.
    #[test]
    fn read_only_belt_follows_the_listener_ceiling() {
        for (tier, read_only) in [
            (AuthTier::Read, true),
            (AuthTier::SensitiveRead, true),
            (AuthTier::Mutating, false),
            (AuthTier::OperatorOnly, false),
        ] {
            assert_eq!(
                read_only_rejection(tier).map(|status| status.code()),
                read_only.then_some(tonic::Code::PermissionDenied),
                "{tier:?}"
            );
        }
    }

    #[test]
    fn tcp_audit_context_uses_configured_bearer_principal() {
        let context = tcp_audit_context(
            "127.0.0.1:50051".parse().unwrap(),
            AuthTier::OperatorOnly,
            tier_authz("automation.example"),
            true,
            false,
            Some("automation.example"),
        );
        assert_eq!(context.authn(), GrpcAuthnKind::BearerToken);
        assert_eq!(context.principal(), "automation.example");
        assert_eq!(context.max_tier(), AuthTier::OperatorOnly);
    }

    #[test]
    fn tcp_audit_context_dynamic_bearer_keeps_configured_principal() {
        // Regression: a bearer listener whose token is served by the
        // dynamic credential store has no static token, yet is still
        // bearer-authenticated (`bearer_enabled = true`). It must carry
        // the configured principal so tier role-mapping resolves — not
        // the "unauthenticated" placeholder, which denies every RPC as
        // principal_unmapped.
        let context = tcp_audit_context(
            "127.0.0.1:50051".parse().unwrap(),
            AuthTier::OperatorOnly,
            tier_authz("rustbgpd://operator/ci"),
            true,
            false,
            Some("rustbgpd://operator/ci"),
        );
        assert_eq!(context.authn(), GrpcAuthnKind::BearerToken);
        assert_eq!(context.principal(), "rustbgpd://operator/ci");
    }

    #[test]
    fn tcp_audit_context_uses_mtls_fallback_until_request_cert_available() {
        let context = tcp_audit_context(
            "127.0.0.1:50051".parse().unwrap(),
            AuthTier::Mutating,
            tier_authz("mtls-unresolved"),
            true,
            true,
            Some("automation.example"),
        );
        assert_eq!(context.authn(), GrpcAuthnKind::Mtls);
        assert_eq!(context.principal(), "mtls-unresolved");
        assert_eq!(context.max_tier(), AuthTier::Mutating);
    }

    #[test]
    fn uds_audit_context_uses_configured_principal() {
        let context = uds_audit_context(
            Path::new("/run/rustbgpd/grpc.sock"),
            0o600,
            AuthTier::SensitiveRead,
            tier_authz("local-admin"),
            false,
            Some("local-admin"),
        );
        assert_eq!(context.authn(), GrpcAuthnKind::Uds);
        assert_eq!(context.principal(), "local-admin");
        assert_eq!(context.max_tier(), AuthTier::SensitiveRead);
    }

    #[test]
    fn uds_audit_context_owner_only_socket_resolves_implicit_local_operator() {
        // Red proof: dropping the implicit-identity resolution turns the
        // principal back into the unmapped `uds:<path>` placeholder and
        // fails these assertions (and the zero-config boot smoke).
        let context = uds_audit_context(
            Path::new("/run/rustbgpd/grpc.sock"),
            0o600,
            AuthTier::OperatorOnly,
            Arc::new(BTreeMap::new()),
            false,
            None,
        );
        assert_eq!(context.authn(), GrpcAuthnKind::UdsOwner);
        assert_eq!(context.principal(), LOCAL_OPERATOR_PRINCIPAL);
    }

    #[test]
    fn uds_audit_context_group_accessible_socket_stays_unmapped() {
        // Red proof: widening the owner-only check to accept group
        // bits (e.g. 0o660) makes this listener resolve the implicit
        // identity and fails this test.
        let context = uds_audit_context(
            Path::new("/run/rustbgpd/grpc.sock"),
            0o660,
            AuthTier::OperatorOnly,
            Arc::new(BTreeMap::new()),
            false,
            None,
        );
        assert_eq!(context.authn(), GrpcAuthnKind::Uds);
        assert_eq!(context.principal(), "uds:/run/rustbgpd/grpc.sock");
    }

    #[tokio::test]
    async fn uds_bearer_audit_labels_preserve_authentication_and_role_ceilings() {
        use std::convert::Infallible;
        use tonic::body::Body;
        use tonic::codegen::http;
        use tower::{Layer, Service};

        let mut token = tempfile::NamedTempFile::new().unwrap();
        token.write_all(b"secret").unwrap();
        token.flush().unwrap();
        for (principal, mode, role) in [
            (None, 0o600, PrincipalRole::Operator),
            (Some("local"), 0o600, PrincipalRole::Operator),
            (Some("local"), 0o660, PrincipalRole::Observer),
        ] {
            for bearer_enabled in [false, true] {
                let store = CredentialStore::stage(vec![CredentialSource {
                    token_file: bearer_enabled.then(|| token.path().to_path_buf()),
                    tls: None,
                }])
                .unwrap();
                let roles = principal.map_or_else(BTreeMap::new, |name| {
                    BTreeMap::from([(name.to_string(), role)])
                });
                let context = uds_audit_context(
                    Path::new("/run/rustbgpd/grpc.sock"),
                    mode,
                    AuthTier::OperatorOnly,
                    Arc::new(roles),
                    bearer_enabled,
                    principal,
                )
                .with_dynamic_bearer(store, 0);
                let expected_authn = if bearer_enabled {
                    GrpcAuthnKind::BearerToken
                } else if principal.is_none() {
                    GrpcAuthnKind::UdsOwner
                } else {
                    GrpcAuthnKind::Uds
                };
                assert_eq!(context.authn(), expected_authn);
                assert_eq!(
                    context.principal(),
                    principal.unwrap_or(LOCAL_OPERATOR_PRINCIPAL)
                );
                let metrics = BgpMetrics::new();
                let mut service = GrpcAuthzLayer::new(context, metrics.clone()).layer(
                    tower::service_fn(move |request: http::Request<Body>| async move {
                        assert_eq!(request.extensions().get::<PrincipalRole>(), Some(&role));
                        Ok::<_, Infallible>(http::Response::new(Body::empty()))
                    }),
                );
                for header in [None, Some("Bearer wrong"), Some("Bearer secret")] {
                    let mut request =
                        http::Request::builder().uri("/rustbgpd.v1.ControlService/Shutdown");
                    if let Some(header) = header {
                        request = request.header("authorization", header);
                    }
                    let response = service
                        .call(request.body(Body::empty()).unwrap())
                        .await
                        .unwrap();
                    let status = Status::from_header_map(response.headers());
                    let expected = if bearer_enabled && header != Some("Bearer secret") {
                        Some(tonic::Code::Unauthenticated)
                    } else if role == PrincipalRole::Observer {
                        Some(tonic::Code::PermissionDenied)
                    } else {
                        None
                    };
                    assert_eq!(status.map(|status| status.code()), expected);
                }
                assert!(
                    crate::test_support::metrics_text(&metrics)
                        .contains(&format!("authn=\"{}\"", expected_authn.as_str()))
                );
            }
        }
    }

    #[test]
    fn rpki_service_is_registered_on_tcp_and_uds() {
        // There are exactly two listener route builders. Pin one registration
        // in each so a future refactor cannot silently make the diagnostic
        // available on only one transport.
        let source = include_str!("server.rs");
        let registration = concat!(
            "routes.add_service(",
            "RpkiServiceServer::with_interceptor("
        );
        assert_eq!(source.matches(registration).count(), 2);
    }

    #[test]
    fn bmp_service_is_registered_on_tcp_and_uds() {
        let source = include_str!("server.rs");
        let registration = concat!("routes.add_service(", "BmpServiceServer::with_interceptor(");
        assert_eq!(source.matches(registration).count(), 2);
    }

    #[test]
    fn vrf_service_is_registered_on_tcp_and_uds() {
        let source = include_str!("server.rs");
        let registration = concat!("routes.add_service(", "VrfServiceServer::with_interceptor(");
        assert_eq!(source.matches(registration).count(), 2);
    }

    #[test]
    fn duplicate_mac_quarantine_snapshot_is_wired_on_tcp_and_uds() {
        let source = include_str!("server.rs");
        let wiring = concat!(
            ".with_duplicate_mac_",
            "quarantine_snapshot(evpn_duplicate_mac_quarantine_snapshot)"
        );
        assert_eq!(source.matches(wiring).count(), 2);
    }

    /// Load-bearing: without a server-side deadline inside
    /// `peer_manager_request`, a wedged peer-manager actor leaves the
    /// request pending forever and the outer test guard expires instead
    /// of observing the production `DeadlineExceeded` status. Mirrors
    /// `actor_read::tests::stalled_peer_manager_read_returns_deadline_exceeded`
    /// for the mutation backbone.
    #[tokio::test(start_paused = true)]
    async fn stalled_peer_manager_request_returns_deadline_exceeded() {
        let (tx, rx) = mpsc::channel(1);
        let result = tokio::time::timeout(
            Duration::from_hours(1),
            peer_manager_request(&tx, |reply| PeerManagerCommand::ListPeers { reply }),
        )
        .await
        .expect("peer-manager request must be bounded server-side");
        assert_eq!(result.unwrap_err().code(), tonic::Code::DeadlineExceeded);
        // Held so the command is accepted but never answered.
        drop(rx);
    }

    /// Load-bearing: a closed peer-manager command channel means the
    /// mutation was never accepted, which the documented status contract
    /// reports as `UNAVAILABLE`; a reply lost after acceptance stays
    /// `INTERNAL` because the command may already have been applied.
    #[tokio::test]
    async fn closed_peer_manager_request_returns_unavailable() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let error = peer_manager_request(&tx, |reply| PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager unavailable");
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_stage_acknowledgement_ends_clean_at_the_pre_effect_deadline() {
        let (config_tx, mut config_rx) = mpsc::channel(1);
        let permit = reserve_config_event_slot(Some(config_tx), None)
            .await
            .unwrap()
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
        let stage = tokio::spawn(stage_runtime_config_event_typed(
            permit,
            Some(deadline),
            |ack| crate::peer_types::ConfigEvent::FibTablesReplaced {
                tables: Vec::new(),
                ack: Some(ack),
            },
        ));
        // Handshake: the persister received the stage and never answers it.
        let Some(crate::peer_types::ConfigEvent::FibTablesReplaced {
            ack: Some(crate::peer_types::ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = config_rx.recv().await
        else {
            panic!("expected a staged event")
        };
        tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
        assert!(!stage.is_finished(), "stage ended before its deadline");
        tokio::time::sleep_until(deadline).await;
        let at_deadline = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(1), stage)
            .await
            .expect("a stalled stage acknowledgement must end at the pre-effect deadline")
            .unwrap();
        assert_eq!(tokio::time::Instant::now(), at_deadline);
        let Err(error) = result else {
            panic!("a stalled stage must not return a commit handle")
        };
        assert!(matches!(error, RuntimeConfigStageError::TimedOut));
        let status = error.into_status();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), STAGE_TIMED_OUT);
        // The dropped commit channel is what makes the bridge discard the
        // stage once the persister answers.
        assert!(commit.await.is_err(), "commit channel must be dropped");
        assert!(staged.send(Ok(())).is_err());
    }

    #[test]
    fn config_and_gnmi_errors_map_to_stable_grpc_statuses() {
        let cases = [
            (
                ConfigTransactionApplyError::NotFound("missing".into()),
                tonic::Code::NotFound,
                "missing",
            ),
            (
                ConfigTransactionApplyError::Unavailable("down".into()),
                tonic::Code::Unavailable,
                "down",
            ),
            (
                ConfigTransactionApplyError::Internal("boom".into()),
                tonic::Code::Internal,
                "boom",
            ),
        ];
        for (error, code, message) in cases {
            assert_eq!(error.to_string(), message);
            let status = error.plain_status();
            assert_eq!(status.code(), code);
            assert_eq!(status.message(), message);
        }
        for (error, code, message) in [
            (
                GnmiSetError::InvalidArgument("bad".into()),
                tonic::Code::InvalidArgument,
                "bad",
            ),
            (
                GnmiSetError::NotFound("missing".into()),
                tonic::Code::NotFound,
                "missing",
            ),
            (
                GnmiSetError::Unimplemented("unsupported".into()),
                tonic::Code::Unimplemented,
                "unsupported",
            ),
            (
                GnmiSetError::FailedPrecondition("pending".into()),
                tonic::Code::FailedPrecondition,
                "pending",
            ),
            (
                GnmiSetError::Unavailable("down".into()),
                tonic::Code::Unavailable,
                "down",
            ),
            (
                GnmiSetError::Internal("boom".into()),
                tonic::Code::Internal,
                "boom",
            ),
        ] {
            assert_eq!(error.to_string(), message);
            let status = error.into_status();
            assert_eq!(status.code(), code);
            assert_eq!(status.message(), message);
        }
        let compensated =
            GnmiSetError::FullyCompensated(Box::new(GnmiSetError::Internal("boom".into())));
        assert_eq!(compensated.to_string(), "boom");
        let status = compensated.into_status();
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(
            status
                .metadata()
                .get(RUNTIME_CONFIG_OUTCOME_METADATA)
                .unwrap(),
            "fully-compensated"
        );
        let closed = GnmiSetError::from(RuntimeConfigCoordinatorClosed);
        assert_eq!(closed.to_string(), "runtime config coordinator is closed");
        let status = closed.into_status();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), "runtime config coordinator is closed");
    }

    async fn commit_outcome(
        outcome: crate::peer_types::ConfigPersistCommitOutcome,
    ) -> Result<(), RuntimeConfigCommitError> {
        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        let staged = StagedConfigWrite { commit_tx };
        let responder = tokio::spawn(async move {
            let ack = commit_rx.await.unwrap();
            ack.send(outcome).unwrap();
        });
        let result = staged.commit_typed().await;
        responder.await.unwrap();
        result
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "one matrix asserts every staged commit outcome and runtime error mapping"
    )]
    async fn staged_commit_outcomes_and_runtime_errors_are_typed() {
        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        drop(commit_rx);
        let staged = StagedConfigWrite { commit_tx };
        assert!(matches!(
            staged.commit_typed().await,
            Err(RuntimeConfigCommitError::HandoffLost)
        ));

        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        let staged = StagedConfigWrite { commit_tx };
        let responder = tokio::spawn(async move {
            let ack = commit_rx.await.unwrap();
            drop(ack);
        });
        assert!(matches!(
            staged.commit_typed().await,
            Err(RuntimeConfigCommitError::AcknowledgementLost)
        ));
        responder.await.unwrap();

        assert!(
            commit_outcome(crate::peer_types::ConfigPersistCommitOutcome::PublishedDurable)
                .await
                .is_ok()
        );
        let outcome = commit_outcome(crate::peer_types::ConfigPersistCommitOutcome::NotPublished(
            "disk full".into(),
        ))
        .await;
        let Err(not_published) = outcome else {
            panic!("NotPublished must fail");
        };
        assert!(
            matches!(&not_published, RuntimeConfigCommitError::NotPublished(message) if message.as_str() == "disk full")
        );
        let outcome = commit_outcome(
            crate::peer_types::ConfigPersistCommitOutcome::PublicationAmbiguous(
                "fsync lost".into(),
            ),
        )
        .await;
        let Err(ambiguous) = outcome else {
            panic!("PublicationAmbiguous must fail");
        };
        assert!(
            matches!(&ambiguous, RuntimeConfigCommitError::PublicationAmbiguous(message) if message.as_str() == "fsync lost")
        );

        let stage_cases = [
            (
                RuntimeConfigStageError::AcknowledgementLost,
                tonic::Code::Internal,
                "config bridge dropped persistence acknowledgement",
            ),
            (
                RuntimeConfigStageError::TimedOut,
                tonic::Code::Unavailable,
                STAGE_TIMED_OUT,
            ),
            (
                RuntimeConfigStageError::Write("disk full".into()),
                tonic::Code::FailedPrecondition,
                "config persistence failed: disk full",
            ),
        ];
        for (error, code, message) in stage_cases {
            let status = error.into_status();
            assert_eq!(status.code(), code);
            assert_eq!(status.message(), message);
        }
        let rejected = RuntimeConfigStageError::Rejected(CatalogMutationError::not_found("memory"))
            .into_status();
        assert_eq!(rejected.code(), tonic::Code::NotFound);

        let commit_cases = [
            (
                RuntimeConfigCommitError::HandoffLost,
                "config bridge rejected the staged config commit before delivery",
                RuntimeConfigFenceReason::KnownDivergence,
            ),
            (
                RuntimeConfigCommitError::AcknowledgementLost,
                COMMIT_LOST,
                RuntimeConfigFenceReason::AcknowledgementLost,
            ),
            (
                RuntimeConfigCommitError::NotPublished("disk full".into()),
                "config persistence commit failed after the runtime change was applied (runtime and persisted config have drifted — SIGHUP or restart to reconcile): disk full",
                RuntimeConfigFenceReason::KnownDivergence,
            ),
            (
                RuntimeConfigCommitError::PublicationAmbiguous("fsync lost".into()),
                "config candidate is visible but its crash durability is unproved: fsync lost",
                RuntimeConfigFenceReason::PublicationAmbiguous,
            ),
        ];
        for (error, message, fence) in commit_cases {
            assert_eq!(error.fence_reason(), fence);
            let status = error.into_status();
            assert_eq!(status.code(), tonic::Code::Internal);
            assert_eq!(status.message(), message);
        }
    }

    #[test]
    fn unauth_tcp_and_non_owner_bearer_uds_audit_contexts_are_closed() {
        let tcp = tcp_audit_context(
            "127.0.0.1:50051".parse().unwrap(),
            AuthTier::Read,
            tier_authz("ignored"),
            false,
            false,
            None,
        );
        assert_eq!(tcp.authn(), GrpcAuthnKind::None);
        assert_eq!(tcp.principal(), "unauthenticated");
        assert_eq!(tcp.max_tier(), AuthTier::Read);

        let uds = uds_audit_context(
            Path::new("/run/rustbgpd/grpc.sock"),
            0o660,
            AuthTier::Read,
            Arc::new(BTreeMap::new()),
            true,
            None,
        );
        assert_eq!(uds.authn(), GrpcAuthnKind::BearerToken);
        assert_eq!(uds.principal(), "bearer-token");
        assert_eq!(uds.max_tier(), AuthTier::Read);
    }

    #[test]
    fn stream_plan_state_requires_runtime_state_directory() {
        let error = prepare_stream_plan_state(None).err().unwrap();
        assert_eq!(error, "the daemon has no usable runtime-state directory");
        let error = StreamPlanSlot::default()
            .get_or_prepare(None)
            .err()
            .unwrap();
        assert_eq!(error, "the daemon has no usable runtime-state directory");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_rejects_socket_mode_above_0777_before_touching_path() {
        let temp = uds_test_directory();
        let path = temp.path().join("grpc.sock");
        let error = bind_uds_listener(&path, 0o1000).err().unwrap();
        assert!(error.contains("socket mode exceeds 0o777"), "{error}");
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_reports_uncreatable_parent_and_unreadable_socket_directory() {
        if nix::unistd::geteuid().as_raw() == 0 {
            return;
        }
        let temp = uds_test_directory();
        let read_only = temp.path().join("read-only");
        std::fs::create_dir(&read_only).unwrap();
        std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o500)).unwrap();
        let error = prepare_uds_parent(&read_only.join("child/grpc.sock")).unwrap_err();
        std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(error.contains("failed to create parent"), "{error}");

        let no_read = temp.path().join("no-read");
        std::fs::create_dir(&no_read).unwrap();
        std::fs::set_permissions(&no_read, std::fs::Permissions::from_mode(0o300)).unwrap();
        let error = prepare_uds_parent(&no_read.join("grpc.sock")).unwrap_err();
        std::fs::set_permissions(&no_read, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            error.contains("failed to open socket parent for locking"),
            "{error}"
        );
    }
}
