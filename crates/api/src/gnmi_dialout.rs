//! gNMI dial-out (LAN-471): device-initiated telemetry push to central
//! collectors.
//!
//! Dial-in gNMI has the collector connect to the device and drive
//! `gnmi.gNMI/Subscribe`. Large fleets ingest the other way around: every
//! device dials OUT to a central collector and pushes the same update
//! stream. This module implements that inversion as a thin transport shim
//! over the existing Subscribe machinery — each configured target gets a
//! persistent outbound gRPC connection carrying the
//! `rustbgpd.gnmi_dialout.v1.GnmiDialout/Publish` stream, whose payload is
//! the exact `SubscribeResponse` sequence a dial-in STREAM subscription
//! would have produced (initial snapshot, `sync_response`, then updates).
//! No update-generation code is duplicated:
//! `GnmiService::spawn_stream_subscription` (crate-internal) drives the
//! same `SAMPLE` / `ON_CHANGE` tasks the Subscribe server uses.
//!
//! Robustness contract: a collector being down never affects the daemon.
//! Each target runs an independent reconnect loop with capped exponential
//! backoff, logs at `warn` only on state transitions (first failure after
//! a success, disconnect) and at `debug` for repeated retries, and surfaces
//! connection state, established-session loss, bounded response backlog, and
//! last transport handoff as per-target metrics.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use futures::FutureExt;
use rustbgpd_telemetry::BgpMetrics;
use tokio::task::AbortHandle;
use tokio_stream::StreamExt;
use tonic::Streaming;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::gnmi;
use crate::gnmi_dialout_proto::gnmi_dialout_client::GnmiDialoutClient;
pub use crate::gnmi_service::GnmiService;
use crate::gnmi_service::{SubscribeQueueProbe, validate_stream_subscription_list};

/// How long a single connection attempt may sit in TCP/TLS establishment
/// before it counts as failed and enters backoff. Also wraps the TLS
/// handshake, which tonic's connector does not bound by itself.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/2 PING cadence for a live dial-out connection. grpc-go enforces a
/// default minimum client PING interval of five minutes and sends
/// `too_many_pings` below it when the collector sends no responses; six
/// minutes leaves headroom above that policy. TCP keepalive catches a dead
/// host quickly between PINGs.
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_mins(6);
/// Time to wait for the PONG before treating the connection as dead.
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
/// TCP keepalive probes for a dead collector host between HTTP/2 PINGs.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_RETRIES: u32 = 3;
/// How long the local subscription queue may stay non-empty without another
/// response being handed to the outbound stream. This observes the local
/// queue and dequeue progress only: it does not measure individual wire bytes
/// or confirm collector delivery. A large response already buffered by the
/// transport with an empty subscription queue is outside this detector.
const QUEUED_DATA_STALL_TIMEOUT: Duration = Duration::from_secs(600);
/// Queue-depth sampling stays independent of transport polling, so a collector
/// that stops reading cannot leave the gauge at its last healthy value.
const QUEUE_OBSERVATION_INTERVAL: Duration = Duration::from_millis(250);

/// One configured dial-out collector target, fully resolved from config.
/// `PartialEq` drives the reload diff: an unchanged target keeps its live
/// connection across SIGHUP; any field edit tears down and redials.
#[derive(Debug, Clone, PartialEq)]
pub struct DialoutTarget {
    /// Unique name — the dial-out metric label and log key.
    pub name: String,
    /// Full endpoint URI (`http://host:port` or `https://host:port`).
    pub endpoint: String,
    /// Outbound TLS material paths; `None` dials plaintext.
    pub tls: Option<DialoutTls>,
    /// The STREAM-mode subscription this target receives, pre-validated by
    /// [`build_subscription_list`].
    pub subscriptions: gnmi::SubscriptionList,
    /// First retry delay after a failure; doubles per consecutive failure.
    pub backoff_initial: Duration,
    /// Retry delay cap.
    pub backoff_max: Duration,
}

/// TLS material *paths* for one dial-out target. Only paths live here —
/// key bytes are read per connection attempt into a [`Zeroizing`] buffer
/// and handed straight to the transport, so no key material is ever held
/// on a long-lived or `Debug`-printable struct.
#[derive(Clone, PartialEq)]
pub struct DialoutTls {
    /// CA bundle (PEM) used to verify the collector's server certificate.
    pub ca_file: PathBuf,
    /// Optional client certificate (PEM) for mutual TLS.
    pub cert_file: Option<PathBuf>,
    /// Optional client private key (PEM); paired with `cert_file`.
    pub key_file: Option<PathBuf>,
    /// Override the expected TLS server name when dialing by IP address.
    pub server_name: Option<String>,
}

// Manual Debug: prints the configured *paths* (operator-supplied config,
// not secrets) and never any file contents. The redaction pin test below
// guards against a future refactor moving loaded key bytes onto this
// struct and deriving Debug over them.
impl std::fmt::Debug for DialoutTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialoutTls")
            .field("ca_file", &self.ca_file)
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("server_name", &self.server_name)
            .finish()
    }
}

/// Delivery mode for a dial-out subscription (maps onto the same STREAM
/// sub-modes the dial-in Subscribe server implements).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialoutMode {
    /// Periodic resample of the subscribed paths.
    Sample,
    /// Event-driven updates (v1: the `session-state` leaf only), sourced
    /// from the live session-event stream like dial-in `ON_CHANGE`.
    OnChange,
}

/// Parse an xpath-style gNMI path string (`a/b[name=x][k=v]/c`) into a
/// structured [`gnmi::Path`]. This is the config-file spelling of the
/// same paths a dial-in collector would put in a `SubscribeRequest`.
///
/// # Errors
/// Returns a human-readable message for empty elements, unterminated or
/// malformed `[key=value]` blocks, and text after a key block that is not
/// another key block.
pub fn parse_path(input: &str) -> Result<gnmi::Path, String> {
    let trimmed = input.strip_prefix('/').unwrap_or(input);
    if trimmed.is_empty() {
        return Err("empty gNMI path".to_string());
    }
    let mut elems = Vec::new();
    // Split on '/' outside [key=value] blocks (values may contain '/').
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut parts = Vec::new();
    for (i, ch) in trimmed.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| format!("unbalanced ']' in gNMI path {input:?}"))?;
            }
            '/' if depth == 0 => {
                parts.push(&trimmed[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(format!("unterminated '[' in gNMI path {input:?}"));
    }
    parts.push(&trimmed[start..]);

    for part in parts {
        let (name, mut rest) = match part.find('[') {
            Some(pos) => (&part[..pos], &part[pos..]),
            None => (part, ""),
        };
        if name.is_empty() {
            return Err(format!("empty path element in gNMI path {input:?}"));
        }
        let mut key = HashMap::new();
        while !rest.is_empty() {
            let Some(stripped) = rest.strip_prefix('[') else {
                return Err(format!(
                    "unexpected text {rest:?} after keys in gNMI path element {part:?}"
                ));
            };
            let Some(end) = stripped.find(']') else {
                return Err(format!("unterminated '[' in gNMI path element {part:?}"));
            };
            let pair = &stripped[..end];
            let Some((k, v)) = pair.split_once('=') else {
                return Err(format!(
                    "key block {pair:?} in gNMI path element {part:?} is not key=value"
                ));
            };
            if k.is_empty() {
                return Err(format!("empty key name in gNMI path element {part:?}"));
            }
            key.insert(k.to_string(), v.to_string());
            rest = &stripped[end + 1..];
        }
        elems.push(gnmi::PathElem {
            name: name.to_string(),
            key,
        });
    }

    Ok(gnmi::Path {
        elem: elems,
        ..Default::default()
    })
}

/// Build (and fully validate) the STREAM `SubscriptionList` for one
/// dial-out target from its config-file fields. Runs the same validation
/// a dial-in `Subscribe` request would, so a bad path or an
/// ON_CHANGE-unsupported leaf is rejected at config load, not at runtime.
///
/// # Errors
/// Returns a human-readable message for unparseable paths and for lists
/// the Subscribe server would reject.
pub fn build_subscription_list(
    paths: &[String],
    mode: DialoutMode,
    sample_interval: Duration,
) -> Result<gnmi::SubscriptionList, String> {
    let mode = match mode {
        DialoutMode::Sample => gnmi::SubscriptionMode::Sample,
        DialoutMode::OnChange => gnmi::SubscriptionMode::OnChange,
    };
    let interval_nanos = u64::try_from(sample_interval.as_nanos()).unwrap_or(u64::MAX);
    let subscription = paths
        .iter()
        .map(|path| {
            Ok(gnmi::Subscription {
                path: Some(parse_path(path)?),
                mode: mode as i32,
                sample_interval: interval_nanos,
                suppress_redundant: false,
                heartbeat_interval: 0,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let list = gnmi::SubscriptionList {
        prefix: None,
        subscription,
        qos: None,
        mode: gnmi::subscription_list::Mode::Stream as i32,
        allow_aggregation: false,
        use_models: Vec::new(),
        encoding: gnmi::Encoding::JsonIetf as i32,
        updates_only: false,
    };
    validate_stream_subscription_list(&list).map_err(|status| status.message().to_string())?;
    Ok(list)
}

/// Run the check that dial-in `Subscribe` applies to a STREAM subscription
/// list. Only the `gnmi_path` fuzz target calls this, to compare it with
/// [`build_subscription_list`].
///
/// # Errors
/// Returns the validator's human-readable refusal message.
#[doc(hidden)]
pub fn validate_dial_in_stream_subscription_list(
    list: &gnmi::SubscriptionList,
) -> Result<(), String> {
    validate_stream_subscription_list(list)
        .map(|_| ())
        .map_err(|status| status.message().to_string())
}

/// Build the endpoint URI for a collector `host:port` address.
#[must_use]
pub fn endpoint_uri(address: &str, tls: bool) -> String {
    if tls {
        format!("https://{address}")
    } else {
        format!("http://{address}")
    }
}

/// Validate a dial-out collector `host:port` address and return its full
/// endpoint URI (`http://...` or `https://...`).
///
/// Builds [`endpoint_uri`] and parses it with `tonic`'s URI parser so
/// unbracketed IPv6 literals, embedded whitespace, paths/queries/userinfo
/// that would misparse the host or port, and port `0` are rejected at config
/// load rather than failing repeatedly in the background dial loop.
///
/// # Errors
/// Returns a human-readable explanation when `address` is not a valid
/// `host:port` authority with a non-zero port.
pub fn validate_target_endpoint(address: &str, tls: bool) -> Result<String, String> {
    if address.is_empty() || address.chars().any(char::is_whitespace) {
        return Err(format!("address {address:?} must be host:port"));
    }
    let uri_str = endpoint_uri(address, tls);
    let uri: tonic::transport::Uri = uri_str
        .parse()
        .map_err(|e| format!("address {address:?} is not a valid host:port URI: {e}"))?;
    if uri.path_and_query().is_some_and(|pq| pq.as_str() != "/")
        || address.contains(['/', '?', '#', '@'])
    {
        return Err(format!(
            "address {address:?} must be host:port without a path, query, or userinfo"
        ));
    }
    let Some(authority) = uri.authority() else {
        return Err(format!("address {address:?} must be host:port"));
    };
    let host = authority.host();
    if authority.as_str() != address || host.is_empty() {
        return Err(format!("address {address:?} must be host:port"));
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        // `http::Uri` only checks bracket pairing, so validate the IPv6 literal
        // explicitly. A raw `%zone` suffix (e.g. `[fe80::1%eth0]`) dials via
        // `hyper-util`'s `GaiResolver` (`getaddrinfo`), so accept a non-empty
        // zone after a single `%` and validate the IPv6 address before it.
        let addr_part = match inner.split_once('%') {
            Some((addr, zone)) if !zone.is_empty() && !zone.contains('%') => addr,
            Some(_) => {
                return Err(format!(
                    "address {address:?}: IPv6 zone identifier must be non-empty"
                ));
            }
            None => inner,
        };
        if addr_part.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!(
                "address {address:?}: bracketed host {host:?} is not a valid IPv6 address"
            ));
        }
    }
    let Some(port) = authority.port_u16() else {
        return Err(format!("address {address:?} must include a valid port"));
    };
    if port == 0 {
        return Err(format!("address {address:?}: port must be > 0"));
    }
    Endpoint::from_shared(uri_str.clone())
        .map_err(|e| format!("address {address:?} is not a valid endpoint: {e}"))?;
    Ok(uri_str)
}

/// Owns every task tonic spawns for one session's channel. The connect
/// guard sets `closed` and aborts the handles when the session or target
/// task ends, so a stalled publish body cannot keep its connection and
/// subscription receiver alive after the replacement starts.
#[derive(Debug, Default)]
struct SessionTasks {
    closed: AtomicBool,
    handles: Mutex<Vec<AbortHandle>>,
}

struct SessionExecutor {
    state: Arc<SessionTasks>,
}

impl<F> hyper::rt::Executor<F> for SessionExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        if self.state.closed.load(Ordering::Acquire) {
            return;
        }
        let handle = tokio::spawn(future);
        let abort = handle.abort_handle();
        let mut handles = self
            .state
            .handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.state.closed.load(Ordering::Acquire) {
            abort.abort();
        } else {
            handles.retain(|handle| !handle.is_finished());
            handles.push(abort);
        }
    }
}

#[derive(Debug)]
struct SessionGuard {
    state: Arc<SessionTasks>,
    live: Option<Arc<RwLock<bool>>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(live) = &self.live {
            // Hold the target-series lock while closing so a metric write
            // already holding its read side finishes before cleanup runs,
            // and every later write sees the closed flag.
            let _live = live.write().unwrap_or_else(PoisonError::into_inner);
            self.state.closed.store(true, Ordering::Release);
        } else {
            self.state.closed.store(true, Ordering::Release);
        }
        let handles: Vec<_> = {
            let mut handles = self
                .state
                .handles
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *handles)
        };
        for handle in handles {
            handle.abort();
        }
    }
}

/// Owns the per-target dial-out tasks. The daemon holds one manager and
/// calls [`DialoutManager::apply`] at startup and after every successful
/// SIGHUP reload; the manager diffs the desired target set against the
/// running one so unchanged targets keep their live connections.
pub struct DialoutManager {
    service: GnmiService,
    metrics: BgpMetrics,
    tasks: HashMap<String, (DialoutTarget, tokio::task::JoinHandle<()>, TargetSeries)>,
}

/// One dial-out task's handle on its target's metric series. Removing a target
/// reaps through the same lock, so a write already past the liveness check
/// lands before the reap and any later write is dropped. Aborting the task is
/// not enough: the transport polls the outbound stream, whose per-response
/// writes would otherwise recreate a removed target's series.
#[derive(Clone)]
struct TargetSeries {
    metrics: BgpMetrics,
    target: String,
    live: Arc<RwLock<bool>>,
}

impl TargetSeries {
    fn new(metrics: BgpMetrics, target: &str) -> Self {
        Self {
            metrics,
            target: target.to_string(),
            live: Arc::new(RwLock::new(true)),
        }
    }

    fn write(&self, update: impl FnOnce(&BgpMetrics, &str)) {
        let live = self.live.read().unwrap_or_else(PoisonError::into_inner);
        if *live {
            update(&self.metrics, &self.target);
        }
    }

    fn write_if_session_open(&self, closed: &AtomicBool, update: impl FnOnce(&BgpMetrics, &str)) {
        self.write(|metrics, target| {
            if !closed.load(Ordering::Acquire) {
                update(metrics, target);
            }
        });
    }

    fn reap(&self) {
        let mut live = self.live.write().unwrap_or_else(PoisonError::into_inner);
        *live = false;
        self.metrics.remove_gnmi_dialout_target(&self.target);
    }
}

impl DialoutManager {
    /// Create a manager with no running targets.
    #[must_use]
    pub fn new(service: GnmiService, metrics: BgpMetrics) -> Self {
        Self {
            service,
            metrics,
            tasks: HashMap::new(),
        }
    }

    /// Reconcile the running dial-out tasks with `targets`: stop removed
    /// targets (reaping their connection and resync series), restart
    /// changed ones, start added ones, and leave unchanged targets — and
    /// their live collector connections — untouched.
    pub fn apply(&mut self, targets: &[DialoutTarget]) {
        self.tasks.retain(|name, (spec, handle, series)| {
            let keep = targets
                .iter()
                .any(|target| &target.name == name && target == spec);
            if !keep {
                handle.abort();
                series.reap();
                info!(target = %name, "gNMI dial-out target stopped");
            }
            keep
        });
        for target in targets {
            if !self.tasks.contains_key(&target.name) {
                let series = TargetSeries::new(self.metrics.clone(), &target.name);
                let handle = tokio::spawn(run_target(
                    self.service.clone(),
                    series.clone(),
                    target.clone(),
                ));
                self.tasks
                    .insert(target.name.clone(), (target.clone(), handle, series));
            }
        }
    }
}

/// One target's connect / stream / reconnect loop. Never returns under
/// normal operation; the manager aborts it on removal or shutdown.
async fn run_target(service: GnmiService, series: TargetSeries, target: DialoutTarget) {
    // Materialize both target series at 0 immediately so a collector that is
    // down at daemon startup is visible on /metrics before the first success.
    series.write(|metrics, name| metrics.set_gnmi_dialout_connected(name, false));
    let mut backoff = target.backoff_initial.max(Duration::from_millis(1));
    let mut delay_before_session = Duration::ZERO;
    let mut failure_announced = false;
    let mut permission_warnings = Vec::new();
    loop {
        let session_started = tokio::time::Instant::now();
        let outcome = publish_session(&service, &series, &target, &mut permission_warnings).await;
        let elapsed = session_started.elapsed();
        if session_restarts_backoff(&outcome, elapsed, delay_before_session) {
            backoff = target.backoff_initial.max(Duration::from_millis(1));
            failure_announced = false;
        }
        let resync = session_was_connected(&outcome);
        series.write(|metrics, name| {
            if resync {
                metrics.record_gnmi_dialout_resync(name);
            }
            // Also clears queue_depth to 0 on every exit, including failed dials.
            metrics.set_gnmi_dialout_connected(name, false);
        });
        if let Err(SessionError::Fatal(message)) = &outcome {
            // Subscription list rejected — config-shaped and validated at
            // load, so this is unreachable in practice; fail loud, once.
            error!(
                target = %target.name,
                error = %message,
                "gNMI dial-out subscription rejected; target disabled until reload"
            );
            return;
        }
        let (first_message, repeat_message, code, detail) = match &outcome {
            Ok(_) => (
                "gNMI dial-out collector disconnected; reconnecting",
                "gNMI dial-out collector disconnected again; reconnecting",
                None,
                None,
            ),
            Err(SessionError::Ended { status, .. } | SessionError::Transport { status, .. }) => (
                "gNMI dial-out session ended with an error; retrying with backoff",
                "gNMI dial-out session ended again",
                Some(status.code()),
                Some(status.message()),
            ),
            Err(SessionError::Connect(message)) => (
                "gNMI dial-out collector unreachable; retrying with backoff",
                "gNMI dial-out connect retry failed",
                None,
                Some(message.as_str()),
            ),
            Err(SessionError::Fatal(_)) => unreachable!("fatal handled above"),
        };
        // One warn per outage, debug afterwards, until a healthy session resets it.
        if failure_announced {
            debug!(
                target = %target.name,
                endpoint = %target.endpoint,
                code = ?code,
                error = ?detail,
                retry_in_secs = backoff.as_secs_f64(),
                "{repeat_message}"
            );
        } else {
            record_failure_warning();
            warn!(
                target = %target.name,
                endpoint = %target.endpoint,
                code = ?code,
                error = ?detail,
                retry_in_secs = backoff.as_secs_f64(),
                "{first_message}"
            );
            failure_announced = true;
        }
        tokio::time::sleep(backoff).await;
        delay_before_session = backoff;
        backoff = (backoff * 2).min(target.backoff_max.max(target.backoff_initial));
    }
}

#[derive(Debug)]
enum SessionError {
    /// Connection-level failure (dial, TLS, or stream refusal) — retry.
    Connect(String),
    /// The subscription itself is invalid — do not retry.
    Fatal(String),
    /// The subscription ended with an error status (a render over the update
    /// bound, a peer-snapshot outage, `ON_CHANGE` lag). `handed_over` is true
    /// if the outbound stream received at least one response before the error.
    Ended {
        status: tonic::Status,
        handed_over: bool,
        connected: bool,
    },
    /// A transport, keepalive, or local-queue stall failure without a
    /// subscription status. `handed_over` is true if the outbound stream
    /// received at least one response before the failure.
    Transport {
        status: tonic::Status,
        handed_over: bool,
    },
}

/// Whether the session was connected, so that its end counts as a resync.
fn session_was_connected(outcome: &Result<bool, SessionError>) -> bool {
    match outcome {
        Ok(_) | Err(SessionError::Transport { .. }) => true,
        Err(SessionError::Ended { connected, .. }) => *connected,
        Err(SessionError::Connect(_) | SessionError::Fatal(_)) => false,
    }
}

/// Whether a finished session restarts the reconnect delay and warning state.
/// A subscription error restarts them when the outbound stream received any
/// response. Every other retry restarts them only when the outbound stream
/// received a response and the session lasted longer than the preceding delay.
fn session_restarts_backoff(
    outcome: &Result<bool, SessionError>,
    elapsed: Duration,
    delay_before: Duration,
) -> bool {
    match outcome {
        // A subscription error resets on any response handed to the stream.
        Err(SessionError::Ended {
            handed_over: true, ..
        }) => true,
        // Other endings reset only after a response and a session that
        // outlasted the retry delay before it.
        Ok(true)
        | Err(SessionError::Transport {
            handed_over: true, ..
        }) => elapsed > delay_before,
        _ => false,
    }
}

fn subscription_queue_depth(probe: &SubscribeQueueProbe) -> usize {
    probe.queued_items()
}

fn refresh_queue_depth(metrics: &BgpMetrics, target: &str, probe: &SubscribeQueueProbe) {
    metrics.set_gnmi_dialout_queue_depth(target, subscription_queue_depth(probe));
}

/// Track whether queued subscription data has stopped advancing toward the
/// transport. `progress` counts responses handed to the outbound stream; a
/// non-zero queue with no progress change past the deadline means the local
/// subscription queue is starved or the transport is not consuming it. This
/// is a local queue observation, not a per-byte or delivery check.
fn queued_data_stalled(
    probe: &SubscribeQueueProbe,
    progress: &AtomicU64,
    observed_progress: &mut u64,
    stall_deadline: &mut Option<tokio::time::Instant>,
) -> bool {
    let queued = subscription_queue_depth(probe);
    let current = progress.load(Ordering::Relaxed);
    let stalled = if queued == 0 {
        *stall_deadline = None;
        false
    } else if current == *observed_progress {
        let deadline = *stall_deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + QUEUED_DATA_STALL_TIMEOUT);
        tokio::time::Instant::now() >= deadline
    } else {
        *stall_deadline = None;
        false
    };
    *observed_progress = current;
    stalled
}

/// Test-only hold on the outbound stream's per-response metric writes, keyed by
/// target so parallel tests never trip it. While armed for a target, the first
/// response poll reports its entry, waits for release, and drops its `entered`
/// sender only after the metric writes, so a test can place a reap between
/// the poll and its writes.
#[cfg(test)]
struct OutboundPollGate {
    target: String,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[cfg(test)]
static OUTBOUND_POLL_GATE: std::sync::Mutex<Option<OutboundPollGate>> = std::sync::Mutex::new(None);

/// Hold here if the gate is armed for `target`; the returned sender is the
/// "writes finished" signal and must live until the writes are done.
#[cfg(test)]
fn outbound_poll_gate(target: &str) -> Option<std::sync::mpsc::Sender<()>> {
    let gate = {
        let mut armed = OUTBOUND_POLL_GATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if armed.as_ref().is_none_or(|gate| gate.target != target) {
            return None;
        }
        armed.take()?
    };
    let _ = gate.entered.send(());
    let _ = gate.release.recv();
    Some(gate.entered)
}

type PublishEstablish = Pin<
    Box<
        dyn Future<
                Output = Result<
                    tonic::Response<Streaming<crate::gnmi_dialout_proto::PublishResponse>>,
                    tonic::Status,
                >,
            > + Send,
    >,
>;

enum PublishState {
    Establishing(PublishEstablish),
    Established(Box<Streaming<crate::gnmi_dialout_proto::PublishResponse>>),
    Done,
}

enum PublishEvent {
    Headers(Result<(), tonic::Status>),
    Message(Result<Option<crate::gnmi_dialout_proto::PublishResponse>, tonic::Status>),
    OutboundEnded { cancelled: bool },
    QueueTick,
}

async fn next_session_event(
    events: &mut (impl futures::Stream<Item = PublishEvent> + Unpin),
    ended: &mut tokio::sync::oneshot::Receiver<()>,
    observation: &mut tokio::time::Interval,
) -> Option<PublishEvent> {
    tokio::select! {
        biased;
        event = events.next() => {
            // Keep refusal priority, but don't let flow control starve reconnects.
            if matches!(event, Some(PublishEvent::Message(Ok(Some(_)))))
                && let Some(result) = ended.now_or_never()
            {
                return Some(PublishEvent::OutboundEnded { cancelled: result.is_err() });
            }
            event
        },
        result = &mut *ended => Some(PublishEvent::OutboundEnded { cancelled: result.is_err() }),
        _ = observation.tick() => Some(PublishEvent::QueueTick),
    }
}

/// Mark the session connected once: either Publish response headers arrived,
/// or a queue observation tick ran for a session at least one tick old that
/// had already received a response.
fn mark_connected(
    series: &TargetSeries,
    target: &DialoutTarget,
    permission_warnings: &mut Vec<String>,
    connected: &mut bool,
) {
    if *connected {
        return;
    }
    *connected = true;
    info!(
        target = %target.name,
        endpoint = %target.endpoint,
        "gNMI dial-out collector connected"
    );
    #[cfg(test)]
    CONNECTED_INFO_LOGGED.with(|count| count.set(count.get() + 1));
    permission_warnings.clear();
    series.write(|metrics, name| metrics.set_gnmi_dialout_connected(name, true));
}

fn session_end_outcome(
    failure: Option<tonic::Status>,
    cancelled: bool,
    handed_over: bool,
    connected: bool,
) -> Result<bool, SessionError> {
    match failure {
        Some(status) => Err(SessionError::Ended {
            status,
            handed_over,
            connected,
        }),
        None if cancelled => Err(SessionError::Transport {
            status: tonic::Status::unavailable("outbound stream cancelled"),
            handed_over,
        }),
        None => Ok(handed_over),
    }
}

fn stream_error_outcome(
    status: tonic::Status,
    failure: Option<tonic::Status>,
    handed_over: bool,
    connected: bool,
) -> Result<bool, SessionError> {
    match failure {
        Some(subscription) => Err(SessionError::Ended {
            status: subscription,
            handed_over,
            connected,
        }),
        None => Err(SessionError::Transport {
            status,
            handed_over,
        }),
    }
}

/// A session that never became connected is a failed connection, not a
/// resync. Recorded subscription failures and fatal configuration errors keep
/// their own outcome.
fn finish_session(
    outcome: Result<bool, SessionError>,
    connected: bool,
) -> Result<bool, SessionError> {
    if connected {
        return outcome;
    }
    match outcome {
        Ok(_) => Err(SessionError::Connect(
            "session ended before connected".to_string(),
        )),
        Err(SessionError::Transport { status, .. }) => {
            Err(SessionError::Connect(status.message().to_string()))
        }
        Err(other) => Err(other),
    }
}

/// Dial the collector, run one Publish session to completion, and report
/// how it ended. `Ok(handed_over)` means the session became connected and
/// later ended cleanly; the caller decides reconnect pacing.
#[expect(
    clippy::too_many_lines,
    reason = "one session function wires establishment, keepalive, progress watchdog and stream teardown together"
)]
async fn publish_session(
    service: &GnmiService,
    series: &TargetSeries,
    target: &DialoutTarget,
    permission_warnings: &mut Vec<String>,
) -> Result<bool, SessionError> {
    let (channel, mut transport_guard) = connect(target, permission_warnings)
        .await
        .map_err(SessionError::Connect)?;
    transport_guard.live = Some(Arc::clone(&series.live));
    let mut client = GnmiDialoutClient::new(channel);

    // Fresh subscription per connection: the spawned task ends when the
    // outbound stream (holding the receiver) is dropped, and a reconnecting
    // collector gets a fresh initial snapshot + sync_response — the same
    // resync contract a dial-in reconnect has.
    let subscription = service
        .spawn_stream_subscription(&target.subscriptions)
        .map_err(|status| SessionError::Fatal(status.message().to_string()))?;
    let session_state = Arc::clone(&transport_guard.state);
    let queue_probe = subscription.queue_probe;
    let publish_series = series.clone();
    let dequeue_probe = queue_probe.clone();
    // How the subscription ended, read once the outbound stream finishes.
    let handed_over = Arc::new(AtomicBool::new(false));
    let outbound_progress = Arc::new(AtomicU64::new(0));
    let failure = Arc::new(Mutex::new(None::<tonic::Status>));
    let (handed_over_flag, failure_slot) = (Arc::clone(&handed_over), Arc::clone(&failure));
    let progress_flag = Arc::clone(&outbound_progress);
    let outbound = subscription.responses.map_while(move |item| match item {
        Ok(response) => {
            #[cfg(test)]
            let _writes_done = outbound_poll_gate(&publish_series.target);
            publish_series.write_if_session_open(&session_state.closed, |metrics, target| {
                refresh_queue_depth(metrics, target, &dequeue_probe);
                metrics.record_gnmi_dialout_publish(target);
            });
            handed_over_flag.store(true, Ordering::Relaxed);
            progress_flag.fetch_add(1, Ordering::Relaxed);
            Some(response)
        }
        Err(status) => {
            publish_series.write_if_session_open(&session_state.closed, |metrics, target| {
                refresh_queue_depth(metrics, target, &dequeue_probe);
            });
            // e.g. ON_CHANGE broadcast lag → DataLoss, or a render over the
            // update bound → RESOURCE_EXHAUSTED. End the stream; the reconnect
            // loop reports the status and backs off.
            *failure_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(status);
            None
        }
    });
    // A compliant collector may never send PublishResponse and never close its
    // response stream, so the outbound stream ending must itself count as a
    // disconnect. Chain a terminal probe that trips a oneshot when the stream
    // completes — or drops it unfired if the transport tears the stream down
    // early, which resolves the receiver just the same — so the session loop
    // returns instead of waiting forever.
    let (ended_tx, mut ended_rx) = tokio::sync::oneshot::channel::<()>();
    let mut ended_tx = Some(ended_tx);
    let outbound = outbound.chain(tokio_stream::iter(std::iter::from_fn(move || {
        if let Some(ended) = ended_tx.take() {
            let _ = ended.send(());
        }
        None::<gnmi::SubscribeResponse>
    })));

    // Drive establishment and the response stream through one select loop.
    // Response headers are optional for receive-only collectors, so the
    // publish future may stay pending while data flows and the same queue
    // stall check runs throughout.
    let establish: PublishEstablish = Box::pin(async move { client.publish(outbound).await });
    let mut publish_events = Box::pin(futures::stream::unfold(
        PublishState::Establishing(establish),
        |mut state: PublishState| async move {
            match std::mem::replace(&mut state, PublishState::Done) {
                PublishState::Establishing(future) => match future.await {
                    Ok(response) => Some((
                        PublishEvent::Headers(Ok(())),
                        PublishState::Established(Box::new(response.into_inner())),
                    )),
                    Err(status) => Some((PublishEvent::Headers(Err(status)), PublishState::Done)),
                },
                PublishState::Established(mut stream) => {
                    let message = stream.message().await;
                    let next = if matches!(message, Ok(Some(_))) {
                        PublishState::Established(stream)
                    } else {
                        PublishState::Done
                    };
                    Some((PublishEvent::Message(message), next))
                }
                PublishState::Done => None,
            }
        },
    ));

    let mut queue_observation = tokio::time::interval(QUEUE_OBSERVATION_INTERVAL);
    queue_observation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let session_started = tokio::time::Instant::now();
    let mut connected = false;

    // Every ending reports a recorded subscription failure, even at simultaneous EOF.
    let session_end = |cancelled: bool, connected: bool| {
        session_end_outcome(
            failure
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
            cancelled,
            handed_over.load(Ordering::Relaxed),
            connected,
        )
    };
    let stream_error = |status: tonic::Status, connected: bool| {
        stream_error_outcome(
            status,
            failure
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
            handed_over.load(Ordering::Relaxed),
            connected,
        )
    };
    let mut observed_progress = 0_u64;
    let mut stall_deadline: Option<tokio::time::Instant> = None;
    loop {
        match next_session_event(&mut publish_events, &mut ended_rx, &mut queue_observation).await {
            Some(PublishEvent::Headers(Ok(()))) => {
                mark_connected(series, target, permission_warnings, &mut connected);
                debug!(
                    target = %target.name,
                    "gNMI dial-out Publish response headers received"
                );
                continue;
            }
            Some(PublishEvent::Headers(Err(status))) => {
                debug!(target = %target.name, error = %status, "gNMI dial-out Publish failed");
                return finish_session(stream_error(status, connected), connected);
            }
            Some(PublishEvent::Message(Ok(None))) | None => {
                return finish_session(session_end(false, connected), connected);
            }
            Some(PublishEvent::Message(Err(status))) => {
                debug!(target = %target.name, error = %status, "gNMI dial-out stream error");
                return finish_session(stream_error(status, connected), connected);
            }
            Some(PublishEvent::OutboundEnded { cancelled }) => {
                debug!(
                    target = %target.name,
                    "gNMI dial-out outbound stream ended; reconnecting to resync"
                );
                return finish_session(session_end(cancelled, connected), connected);
            }
            Some(PublishEvent::Message(Ok(Some(_flow_control)))) => {
                // A steady flow of messages must not starve the watchdog.
                if queue_observation.tick().now_or_never().is_none() {
                    continue;
                }
            }
            Some(PublishEvent::QueueTick) => {}
        }
        series.write(|metrics, name| refresh_queue_depth(metrics, name, &queue_probe));
        if !connected
            && handed_over.load(Ordering::Relaxed)
            && session_started.elapsed() >= QUEUE_OBSERVATION_INTERVAL
        {
            mark_connected(series, target, permission_warnings, &mut connected);
        }
        if queued_data_stalled(
            &queue_probe,
            &outbound_progress,
            &mut observed_progress,
            &mut stall_deadline,
        ) {
            debug!(
                target = %target.name,
                "gNMI dial-out queued data made no progress; reconnecting"
            );
            return finish_session(
                Err(SessionError::Transport {
                    status: tonic::Status::deadline_exceeded(
                        "queued dial-out data made no progress",
                    ),
                    handed_over: handed_over.load(Ordering::Relaxed),
                }),
                connected,
            );
        }
    }
}

/// Establish the (optionally TLS) channel for a target. Key material is
/// read per attempt into a zeroizing buffer and handed to the transport —
/// error strings carry file paths and IO error text only, never contents.
/// The returned guard owns every transport task spawned for the channel.
async fn connect(
    target: &DialoutTarget,
    permission_warnings: &mut Vec<String>,
) -> Result<(Channel, SessionGuard), String> {
    let state = Arc::new(SessionTasks::default());
    let guard = SessionGuard {
        state: Arc::clone(&state),
        live: None,
    };
    let mut endpoint = Endpoint::from_shared(target.endpoint.clone())
        .map_err(|e| format!("invalid endpoint {}: {e}", target.endpoint))?
        .connect_timeout(CONNECT_TIMEOUT)
        .tcp_keepalive(Some(TCP_KEEPALIVE_IDLE))
        .tcp_keepalive_interval(Some(TCP_KEEPALIVE_INTERVAL))
        .tcp_keepalive_retries(Some(TCP_KEEPALIVE_RETRIES))
        .http2_keep_alive_interval(HTTP2_KEEPALIVE_INTERVAL)
        .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .executor(SessionExecutor { state });
    if let Some(tls) = &target.tls {
        let tls_files = tls.clone();
        let config = tokio::task::spawn_blocking(move || {
            use crate::credential_file::{CredentialKind, DaemonIdentity, read_credential};
            let mut warnings = Vec::new();
            let mut read = |path: &std::path::Path, label, kind| {
                let mut bytes = Zeroizing::new(Vec::new());
                let warning =
                    read_credential(path, label, kind, DaemonIdentity::current(), &mut bytes)?;
                warnings.extend(warning);
                Ok::<_, String>(bytes)
            };
            let ca = read(&tls_files.ca_file, "dial-out CA", CredentialKind::Public)?;
            let mut config =
                ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca.as_slice()));
            if let (Some(cert_file), Some(key_file)) = (&tls_files.cert_file, &tls_files.key_file) {
                let cert = read(cert_file, "dial-out certificate", CredentialKind::Public)?;
                let key = read(key_file, "dial-out private key", CredentialKind::Secret)?;
                config = config.identity(Identity::from_pem(cert.as_slice(), key.as_slice()));
            }
            Ok::<_, String>((config, warnings))
        })
        .await
        .map_err(|error| format!("TLS credential reader failed: {error}"))??;
        let (mut config, warnings) = config;
        announce_permission_warnings(&target.name, permission_warnings, warnings);
        if let Some(server_name) = tls.server_name.as_deref().or_else(|| {
            endpoint
                .uri()
                .host()
                .and_then(rustbgpd_tls::scoped_ipv6_identity)
        }) {
            config = config.domain_name(server_name);
        }
        endpoint = endpoint
            .tls_config(config)
            .map_err(|e| format!("TLS config for {}: {e}", target.endpoint))?;
    }
    match tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect()).await {
        Ok(Ok(channel)) => Ok((channel, guard)),
        Ok(Err(e)) => Err(format!("connect {}: {e}", target.endpoint)),
        Err(_) => Err(format!(
            "connect {} timed out after {}s",
            target.endpoint,
            CONNECT_TIMEOUT.as_secs()
        )),
    }
}

/// Log each credential permission warning once per target until the target
/// next connects. A retry that reads the same files stays quiet; a changed
/// mode or owner yields a different message and is logged again.
fn announce_permission_warnings(target: &str, announced: &mut Vec<String>, current: Vec<String>) {
    for warning in &current {
        if !announced.contains(warning) {
            warn!(target = %target, %warning, "gNMI dial-out credential file permissions");
            #[cfg(test)]
            PERMISSION_WARNINGS_LOGGED.with(|count| count.set(count.get() + 1));
        }
    }
    *announced = current;
}

#[cfg(test)]
thread_local! {
    /// Permission warnings logged on this thread, counted instead of
    /// captured from the log because tracing interest is process-wide.
    static PERMISSION_WARNINGS_LOGGED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONNECTED_INFO_LOGGED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FAILURE_WARNINGS_LOGGED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_failure_warning() {
    FAILURE_WARNINGS_LOGGED.with(|count| count.set(count.get() + 1));
}

#[cfg(not(test))]
fn record_failure_warning() {}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::time::Duration;

    use tokio::net::{TcpListener, TcpSocket};
    use tokio::sync::mpsc;
    use tokio_stream::{Stream, wrappers::TcpListenerStream};
    use tonic::{Request, Response, Status, Streaming};

    use super::*;
    use crate::gnmi_dialout_proto::PublishResponse;
    use crate::gnmi_dialout_proto::gnmi_dialout_server::{GnmiDialout, GnmiDialoutServer};
    use crate::test_support::spawn_fake_peer_manager;

    const GLOBAL_AS_PATH: &str = "network-instances/network-instance[name=DEFAULT]/protocols/\
                                  protocol[identifier=BGP][name=BGP]/bgp/global/state/as";
    const SESSION_STATE_PATH: &str = "network-instances/network-instance[name=DEFAULT]/protocols/\
                                      protocol[identifier=BGP][name=BGP]/bgp/neighbors/\
                                      neighbor[neighbor-address=*]/state/session-state";

    #[tokio::test(flavor = "current_thread")]
    async fn fifo_tls_ca_does_not_stall_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("ca");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let target = DialoutTarget {
            name: "fifo".into(),
            endpoint: "https://127.0.0.1:1".into(),
            tls: Some(DialoutTls {
                ca_file: fifo.clone(),
                cert_file: None,
                key_file: None,
                server_name: None,
            }),
            subscriptions: gnmi::SubscriptionList::default(),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(1),
        };
        // A watchdog releases an old blocking open so the red proof cannot hang the suite.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let watchdog = std::thread::spawn(move || {
            if done_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                use std::os::unix::fs::OpenOptionsExt as _;
                let _writer = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                    .open(fifo);
            }
        });
        let started = std::time::Instant::now();
        let attempt = tokio::spawn(async move { connect(&target, &mut Vec::new()).await });
        let (reservation, addr) = reserve_port(None);
        let (server, mut received) = spawn_stub_collector(reservation);
        let mut manager = DialoutManager::new(test_service(), BgpMetrics::new());
        manager.apply(&[test_target("healthy", addr)]);
        expect_update_with_as(&mut received).await;
        let error = attempt.await.unwrap().unwrap_err();
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        watchdog.join().unwrap();
        manager.apply(&[]);
        server.abort();
        let _ = server.await;
        assert!(
            elapsed < Duration::from_secs(1),
            "runtime stalled for {elapsed:?}"
        );
        assert!(error.contains("not a regular file"), "{error}");
    }

    /// A collector outage with a world-readable key logs the permission
    /// warning on the first attempt only; a changed mode is reported again.
    #[tokio::test(flavor = "current_thread")]
    async fn dialout_permission_warning_logged_once_per_outage() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, b"pem\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            path
        };
        let key = file("key");
        let target = DialoutTarget {
            name: "permissions".into(),
            endpoint: "https://127.0.0.1:1".into(),
            tls: Some(DialoutTls {
                ca_file: file("ca"),
                cert_file: Some(file("cert")),
                key_file: Some(key.clone()),
                server_name: None,
            }),
            subscriptions: gnmi::SubscriptionList::default(),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(1),
        };
        let logged = || PERMISSION_WARNINGS_LOGGED.with(std::cell::Cell::get);
        let before = logged();
        let mut announced = Vec::new();
        for _ in 0..2 {
            connect(&target, &mut announced).await.unwrap_err();
        }
        assert_eq!(logged() - before, 1, "{announced:?}");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o604)).unwrap();
        connect(&target, &mut announced).await.unwrap_err();
        assert_eq!(logged() - before, 2, "{announced:?}");
    }

    // ── parse_path units ──────────────────────────────────────────────

    #[test]
    fn parse_path_parses_names_keys_and_wildcards() {
        let path = parse_path(SESSION_STATE_PATH).expect("valid path");
        assert_eq!(path.elem.len(), 9);
        assert_eq!(path.elem[1].name, "network-instance");
        assert_eq!(path.elem[1].key["name"], "DEFAULT");
        assert_eq!(path.elem[3].key.len(), 2);
        assert_eq!(path.elem[3].key["identifier"], "BGP");
        assert_eq!(path.elem[6].key["neighbor-address"], "*");
        assert_eq!(path.elem[8].name, "session-state");
    }

    #[test]
    fn parse_path_accepts_leading_slash() {
        let bare = parse_path(GLOBAL_AS_PATH).expect("valid");
        let slashed = parse_path(&format!("/{GLOBAL_AS_PATH}")).expect("valid");
        assert_eq!(bare, slashed);
    }

    #[test]
    fn parse_path_rejects_malformed_inputs() {
        for bad in [
            "",
            "/",
            "a//b",
            "a/b[unterminated",
            "a/b]c",
            "a/b[no-equals]",
            "a/b[=v]",
            "a/b[k=v]trailing",
        ] {
            assert!(parse_path(bad).is_err(), "expected error for {bad:?}");
        }
    }

    // ── build_subscription_list units ─────────────────────────────────

    #[test]
    fn build_subscription_list_validates_like_dial_in_subscribe() {
        let ok = build_subscription_list(
            &[GLOBAL_AS_PATH.to_string()],
            DialoutMode::Sample,
            Duration::from_secs(10),
        )
        .expect("valid sample subscription");
        assert_eq!(ok.mode, gnmi::subscription_list::Mode::Stream as i32);
        assert_eq!(ok.subscription.len(), 1);

        build_subscription_list(
            &[SESSION_STATE_PATH.to_string()],
            DialoutMode::OnChange,
            Duration::from_secs(10),
        )
        .expect("session-state supports ON_CHANGE");

        // ON_CHANGE is only supported on the session-state leaf.
        let err = build_subscription_list(
            &[GLOBAL_AS_PATH.to_string()],
            DialoutMode::OnChange,
            Duration::from_secs(10),
        )
        .expect_err("global leaf must reject ON_CHANGE");
        assert!(err.contains("ON_CHANGE"), "unexpected error: {err}");

        // Unsupported / unparseable paths and empty lists fail closed.
        assert!(
            build_subscription_list(
                &["interfaces/interface[name=eth0]/state".to_string()],
                DialoutMode::Sample,
                Duration::from_secs(10),
            )
            .is_err()
        );
        assert!(
            build_subscription_list(&[], DialoutMode::Sample, Duration::from_secs(10)).is_err()
        );
    }

    #[test]
    fn build_subscription_list_uses_dial_in_sample_interval_validation() {
        let paths = [GLOBAL_AS_PATH.to_string()];
        for interval in [
            Duration::from_secs(1),
            Duration::from_secs(10),
            Duration::from_hours(1),
        ] {
            build_subscription_list(&paths, DialoutMode::Sample, interval)
                .expect("an in-range SAMPLE interval must be accepted");
        }

        for (interval, raw_nanos) in [
            (Duration::from_nanos(999_999_999), 999_999_999_u64),
            (Duration::from_nanos(3_600_000_000_001), 3_600_000_000_001),
        ] {
            let err = build_subscription_list(&paths, DialoutMode::Sample, interval).unwrap_err();
            assert_eq!(
                err,
                format!(
                    "gNMI subscription 1 sample_interval {raw_nanos}ns is outside supported range \
                     [1000000000ns, 3600000000000ns]"
                )
            );
        }
    }

    // ── zero-key-material pin ─────────────────────────────────────────

    #[test]
    fn dialout_debug_never_prints_key_material() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("client.key");
        let key_material = "-----BEGIN PRIVATE KEY-----\nFAKEKEYMATERIALFAKEKEYMATERIAL\n";
        std::fs::write(&key_path, key_material).expect("write key");

        let target = DialoutTarget {
            name: "collector-a".to_string(),
            endpoint: "https://192.0.2.10:57400".to_string(),
            tls: Some(DialoutTls {
                ca_file: dir.path().join("ca.pem"),
                cert_file: Some(dir.path().join("client.pem")),
                key_file: Some(key_path),
                server_name: Some("collector.example".to_string()),
            }),
            subscriptions: gnmi::SubscriptionList::default(),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
        };
        let debug = format!("{target:?}");
        assert!(debug.contains("client.key"), "paths are config, keep them");
        assert!(
            !debug.contains("FAKEKEYMATERIAL") && !debug.contains("PRIVATE KEY"),
            "Debug output must never include key material: {debug}"
        );
    }

    // ── stub collector plumbing ───────────────────────────────────────

    struct StubCollector {
        received: mpsc::Sender<gnmi::SubscribeResponse>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for StubCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            let mut inbound = request.into_inner();
            let received = self.received.clone();
            tokio::spawn(async move {
                while let Ok(Some(response)) = inbound.message().await {
                    let _ = received.send(response).await;
                }
            });
            // End the response stream when the test drops its receiver —
            // that is the "collector went away" signal for the client.
            // (Aborting the serve task alone is not enough: hyper detaches
            // per-connection tasks, so a live stream would survive it.)
            let done = self.received.clone();
            let stream = futures::stream::unfold(done, |tx| async move {
                tx.closed().await;
                None::<(Result<PublishResponse, Status>, _)>
            });
            Ok(Response::new(Box::pin(stream)))
        }
    }

    /// Hold a loopback port for the lifetime of the test without serving on
    /// it: bind a socket and never `listen` on it.
    ///
    /// Binding `127.0.0.1:0` and dropping the listener to "reserve" the
    /// address reserves nothing — the kernel hands that exact port to the
    /// next binder, and under parallel test execution a rebind of it then
    /// fails `EADDRINUSE` (LAN-941). A bound socket does hold the port, and
    /// while it is not listening the address still refuses connections,
    /// which is the "collector down" condition these tests need.
    ///
    /// `spawn_stub_collector` serves by calling `listen` on this same
    /// socket, so no address is ever bound a second time. Passing `Some`
    /// takes a second reservation of an already-reserved port (hence
    /// `SO_REUSEPORT`), which keeps it held across a collector restart.
    fn reserve_port(addr: Option<SocketAddr>) -> (TcpSocket, SocketAddr) {
        let socket = TcpSocket::new_v4().expect("reservation socket");
        socket.set_reuseport(true).expect("set SO_REUSEPORT");
        socket
            .bind(addr.unwrap_or_else(|| "127.0.0.1:0".parse().expect("valid addr")))
            .expect("bind reservation");
        let addr = socket.local_addr().expect("reservation addr");
        (socket, addr)
    }

    /// Serve a stub collector on a port reserved by [`reserve_port`], and
    /// return the serve task handle plus the received-message channel.
    fn spawn_stub_collector(
        reservation: TcpSocket,
    ) -> (
        tokio::task::JoinHandle<()>,
        mpsc::Receiver<gnmi::SubscribeResponse>,
    ) {
        let listener = reservation.listen(1024).expect("serve stub collector");
        let (tx, rx) = mpsc::channel(64);
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(StubCollector { received: tx }))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        (handle, rx)
    }

    fn test_service() -> GnmiService {
        let (peer_tx, _session_events, _policy_events) = spawn_fake_peer_manager();
        GnmiService::new(
            65000,
            "192.0.2.1".to_string(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        )
    }

    fn test_target(name: &str, addr: SocketAddr) -> DialoutTarget {
        DialoutTarget {
            name: name.to_string(),
            endpoint: endpoint_uri(&addr.to_string(), false),
            tls: None,
            subscriptions: build_subscription_list(
                &[GLOBAL_AS_PATH.to_string()],
                DialoutMode::Sample,
                Duration::from_secs(10),
            )
            .expect("valid subscription"),
            backoff_initial: Duration::from_millis(100),
            backoff_max: Duration::from_millis(400),
        }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "test-only Prometheus gauges under inspection hold bounded integer values"
    )]
    fn labeled_gauge_value(metrics: &BgpMetrics, family_name: &str, target: &str) -> Option<i64> {
        metrics
            .registry()
            .gather()
            .iter()
            .find(|family| family.name() == family_name)?
            .get_metric()
            .iter()
            .find(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "target" && label.value() == target)
            })
            .map(|metric| metric.get_gauge().get_value() as i64)
    }

    fn gauge_value(metrics: &BgpMetrics, target: &str) -> Option<i64> {
        labeled_gauge_value(metrics, "gnmi_dialout_connected", target)
    }

    fn queue_depth_value(metrics: &BgpMetrics, target: &str) -> Option<i64> {
        labeled_gauge_value(metrics, "gnmi_dialout_queue_depth", target)
    }

    fn last_publish_value(metrics: &BgpMetrics, target: &str) -> Option<i64> {
        labeled_gauge_value(
            metrics,
            "gnmi_dialout_last_publish_timestamp_seconds",
            target,
        )
    }

    fn counter_value(metrics: &BgpMetrics, target: &str) -> Option<f64> {
        metrics
            .registry()
            .gather()
            .iter()
            .find(|family| family.name() == "gnmi_dialout_resync_total")?
            .get_metric()
            .iter()
            .find(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "target" && label.value() == target)
            })
            .map(|metric| metric.get_counter().get_value())
    }

    async fn wait_for_gauge(metrics: &BgpMetrics, target: &str, expected: i64) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if gauge_value(metrics, target) == Some(expected) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "gauge gnmi_dialout_connected{{target={target}}} never reached {expected} \
                 (last: {:?})",
                gauge_value(metrics, target)
            )
        });
    }

    async fn wait_for_first_publish(metrics: &BgpMetrics, target: &str) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if last_publish_value(metrics, target).is_some_and(|value| value > 0) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "gnmi_dialout_last_publish_timestamp_seconds{{target={target}}} remained {:?}",
                last_publish_value(metrics, target)
            )
        });
    }

    async fn wait_for_empty_queue(metrics: &BgpMetrics, target: &str) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while queue_depth_value(metrics, target) != Some(0) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "gnmi_dialout_queue_depth{{target={target}}} remained {:?}",
                queue_depth_value(metrics, target)
            )
        });
    }

    async fn expect_update_with_as(rx: &mut mpsc::Receiver<gnmi::SubscribeResponse>) {
        let deadline = Duration::from_secs(10);
        loop {
            let response = tokio::time::timeout(deadline, rx.recv())
                .await
                .expect("timed out waiting for a dial-out SubscribeResponse")
                .expect("stub collector channel closed");
            if let Some(gnmi::subscribe_response::Response::Update(notification)) =
                response.response
            {
                let update = &notification.update[0];
                let path = update.path.as_ref().expect("update path");
                assert_eq!(path.elem.last().expect("leaf").name, "as");
                return;
            }
        }
    }

    // A collector that reads the Publish stream but never sends a
    // PublishResponse and never closes its response stream. The proto
    // reserves PublishResponse for future flow control ("collectors need
    // not send anything"), so this is a fully compliant collector — the
    // client must not depend on inbound traffic to notice its own
    // outbound stream ending.
    struct SilentCollector {
        received: mpsc::Sender<gnmi::SubscribeResponse>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for SilentCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            let mut inbound = request.into_inner();
            let received = self.received.clone();
            tokio::spawn(async move {
                while let Ok(Some(response)) = inbound.message().await {
                    let _ = received.send(response).await;
                }
            });
            Ok(Response::new(Box::pin(futures::stream::pending())))
        }
    }

    async fn expect_sync(rx: &mut mpsc::Receiver<gnmi::SubscribeResponse>) {
        let deadline = Duration::from_secs(10);
        loop {
            let response = tokio::time::timeout(deadline, rx.recv())
                .await
                .expect("timed out waiting for a dial-out sync_response")
                .expect("stub collector channel closed");
            if let Some(gnmi::subscribe_response::Response::SyncResponse(true)) = response.response
            {
                return;
            }
        }
    }

    // ── integration: dial out, stream, reconnect ──────────────────────

    #[test]
    fn only_a_session_that_delivered_data_restarts_backoff() {
        let ended = |handed_over| {
            Err(SessionError::Ended {
                status: Status::resource_exhausted("over the render bound"),
                handed_over,
                connected: true,
            })
        };
        let transport = |handed_over| {
            Err(SessionError::Transport {
                status: Status::unavailable("keepalive timeout"),
                handed_over,
            })
        };
        let disconnected = Err(SessionError::Ended {
            status: Status::resource_exhausted("over the render bound"),
            handed_over: false,
            connected: false,
        });
        assert!(!session_was_connected(&disconnected));
        assert!(session_was_connected(&Ok(false)));
        assert!(session_was_connected(&transport(false)));
        assert!(matches!(
            session_end_outcome(None, true, false, true),
            Err(SessionError::Transport { .. })
        ));
        assert!(matches!(
            session_end_outcome(Some(Status::data_loss("lag")), true, true, false),
            Err(SessionError::Ended {
                handed_over: true,
                connected: false,
                ..
            })
        ));
        assert!(matches!(
            stream_error_outcome(
                Status::unimplemented("headers refused"),
                Some(Status::resource_exhausted("render bound")),
                false,
                false,
            ),
            Err(SessionError::Ended { status, .. })
                if status.code() == tonic::Code::ResourceExhausted
        ));
        let delay = Duration::from_secs(10);
        assert!(session_restarts_backoff(
            &ended(true),
            Duration::ZERO,
            Duration::from_secs(30)
        ));
        assert!(!session_restarts_backoff(
            &ended(false),
            Duration::from_secs(30),
            Duration::from_secs(1)
        ));
        assert!(session_restarts_backoff(
            &Ok(true),
            Duration::from_secs(11),
            delay
        ));
        assert!(!session_restarts_backoff(&Ok(true), delay, delay));
        assert!(!session_restarts_backoff(
            &Ok(false),
            Duration::from_secs(11),
            delay
        ));
        assert!(session_restarts_backoff(
            &transport(true),
            Duration::from_secs(11),
            delay
        ));
        assert!(!session_restarts_backoff(&transport(true), delay, delay));
        assert!(!session_restarts_backoff(
            &transport(false),
            Duration::from_secs(11),
            delay
        ));
        assert!(!session_restarts_backoff(
            &Err(SessionError::Connect("refused".into())),
            Duration::from_secs(11),
            delay
        ));
    }

    /// A service whose roster puts a full-state all-neighbors subscription
    /// over the render bound, and a target subscribing to exactly that.
    fn over_bound_service_and_target(addr: SocketAddr) -> (GnmiService, DialoutTarget) {
        let roster = (0..6_554_u32)
            .map(|index| {
                crate::test_support::peer_info(std::net::IpAddr::from(std::net::Ipv4Addr::from(
                    0x0a00_0000 + index,
                )))
            })
            .collect::<Vec<_>>();
        let service = GnmiService::with_peer_snapshot(65000, "192.0.2.1", move || {
            let peers = roster.clone();
            async move { Ok(peers) }
        });
        let mut target = test_target("collector-over-bound", addr);
        target.subscriptions = build_subscription_list(
            &[
                "network-instances/network-instance[name=DEFAULT]/protocols/\
               protocol[identifier=BGP][name=BGP]/bgp/neighbors"
                    .to_string(),
            ],
            DialoutMode::Sample,
            Duration::from_secs(10),
        )
        .expect("valid subscription");
        (service, target)
    }

    #[tokio::test]
    async fn over_bound_subscription_ends_the_session_as_a_failure() {
        // Load-bearing break: reporting the refused stream as a clean
        // disconnect (`Ok`) restarts backoff, so the target reconnects,
        // handshakes and snapshots the roster every `backoff_initial`.
        let (reservation, addr) = reserve_port(None);
        let (_server, mut received) = spawn_stub_collector(reservation);
        let (service, target) = over_bound_service_and_target(addr);
        let series = TargetSeries::new(BgpMetrics::new(), &target.name);

        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            publish_session(&service, &series, &target, &mut Vec::new()),
        )
        .await
        .expect("refused session ends");
        let Err(SessionError::Ended {
            status,
            handed_over,
            connected,
        }) = &outcome
        else {
            panic!("expected a failed subscription, got {outcome:?}");
        };
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        assert!(!handed_over);
        assert!(!connected);
        assert!(!session_was_connected(&outcome));
        assert!(!session_restarts_backoff(
            &outcome,
            Duration::ZERO,
            Duration::ZERO
        ));
        assert!(received.try_recv().is_err());
    }

    #[derive(Clone)]
    struct RefusingCollector {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        times: std::sync::Arc<Mutex<Vec<tokio::time::Instant>>>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for RefusingCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            _request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.times
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(tokio::time::Instant::now());
            Err(Status::unimplemented("stream refused"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ready_flow_control_cannot_starve_outbound_end() {
        let (sender, mut ended) = tokio::sync::oneshot::channel();
        let mut observation = tokio::time::interval(QUEUE_OBSERVATION_INTERVAL);
        let mut events = tokio_stream::iter(std::iter::repeat_with(|| {
            PublishEvent::Message(Ok(Some(PublishResponse::default())))
        }));
        sender.send(()).unwrap();
        assert!(matches!(
            next_session_event(&mut events, &mut ended, &mut observation).await,
            Some(PublishEvent::OutboundEnded { cancelled: false })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn ready_refusal_precedes_outbound_end_and_queue_observation() {
        let (sender, mut ended) = tokio::sync::oneshot::channel();
        sender.send(()).unwrap();
        let mut observation = tokio::time::interval(QUEUE_OBSERVATION_INTERVAL);
        observation.tick().await;
        // Repeat the tie to catch randomized selection.
        for _ in 0..64 {
            advance_to(tokio::time::Instant::now() + QUEUE_OBSERVATION_INTERVAL).await;
            let mut events = tokio_stream::iter([PublishEvent::Headers(Err(
                Status::unimplemented("stream refused"),
            ))]);
            assert!(matches!(
                next_session_event(&mut events, &mut ended, &mut observation).await,
                Some(PublishEvent::Headers(Err(_)))
            ));
            assert!(observation.tick().now_or_never().is_some());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn refused_stream_is_a_failed_connection_with_growing_backoff() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let times = std::sync::Arc::new(Mutex::new(Vec::new()));
        let collector = RefusingCollector {
            attempts: attempts.clone(),
            times: times.clone(),
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let mut target = test_target("refusing", addr);
        target.backoff_initial = Duration::from_millis(100);
        target.backoff_max = Duration::from_millis(400);
        let metrics = BgpMetrics::new();
        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        let info_before = CONNECTED_INFO_LOGGED.with(std::cell::Cell::get);
        let warnings_before = FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get);
        manager.apply(&[target]);
        for _ in 0..400 {
            if attempts.load(std::sync::atomic::Ordering::SeqCst) >= 4 {
                break;
            }
            advance_steps(1, Duration::from_millis(100)).await;
        }
        assert!(attempts.load(std::sync::atomic::Ordering::SeqCst) >= 4);
        assert_eq!(gauge_value(&metrics, "refusing"), Some(0));
        assert_eq!(counter_value(&metrics, "refusing"), Some(0.0));
        assert_eq!(
            CONNECTED_INFO_LOGGED.with(std::cell::Cell::get) - info_before,
            0,
            "a refused Publish stream must not log connected"
        );
        assert_eq!(
            FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get) - warnings_before,
            1,
            "repeated refusals in one outage log one warning"
        );
        let times = times.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let gaps: Vec<_> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert!(
            gaps[1] > gaps[0] && gaps[2] > gaps[1],
            "refusal backoff did not grow: {times:?}"
        );
        manager.apply(&[]);
        server.abort();
    }

    #[derive(Clone)]
    struct CleanClosingCollector {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for CleanClosingCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            _request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Response::new(Box::pin(futures::stream::empty())))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn clean_disconnects_share_the_outage_warning() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let collector = CleanClosingCollector {
            attempts: attempts.clone(),
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let mut target = test_target("clean-close", addr);
        target.backoff_initial = Duration::from_millis(100);
        target.backoff_max = Duration::from_millis(400);
        let mut manager = DialoutManager::new(test_service(), BgpMetrics::new());
        let warnings_before = FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get);
        manager.apply(&[target]);
        for _ in 0..200 {
            if attempts.load(std::sync::atomic::Ordering::SeqCst) >= 4 {
                break;
            }
            advance_steps(1, Duration::from_millis(100)).await;
        }
        assert!(attempts.load(std::sync::atomic::Ordering::SeqCst) >= 4);
        advance_steps(1, Duration::from_millis(250)).await;
        assert_eq!(
            FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get) - warnings_before,
            1,
            "repeated clean disconnects in one outage log one warning"
        );
        manager.apply(&[]);
        server.abort();
    }

    #[derive(Clone)]
    struct LongSessionThenResetCollector {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        starts: std::sync::Arc<Mutex<Vec<tokio::time::Instant>>>,
        data_seen: mpsc::UnboundedSender<()>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for LongSessionThenResetCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            let attempt = self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.starts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(tokio::time::Instant::now());
            if attempt == 0 {
                return Err(Status::unavailable("first outage"));
            }
            if attempt == 1 {
                let mut inbound = request.into_inner();
                let data_seen = self.data_seen.clone();
                let stream = futures::stream::once(async move {
                    let _ = inbound.message().await;
                    let _ = data_seen.send(());
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    Err::<PublishResponse, Status>(Status::unavailable("transport reset"))
                });
                return Ok(Response::new(Box::pin(stream)));
            }
            Err(Status::unimplemented("stop"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn long_session_transport_error_resets_delay_and_warns_again() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let starts = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (data_tx, mut data_rx) = mpsc::unbounded_channel();
        let collector = LongSessionThenResetCollector {
            attempts: attempts.clone(),
            starts: starts.clone(),
            data_seen: data_tx,
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let mut target = test_target("long-reset", addr);
        target.backoff_initial = Duration::from_millis(100);
        target.backoff_max = Duration::from_millis(400);
        let metrics = BgpMetrics::new();
        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        let info_before = CONNECTED_INFO_LOGGED.with(std::cell::Cell::get);
        let warnings_before = FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get);
        manager.apply(&[target]);
        let mut warned_at = None;
        let mut saw_data = false;
        for _ in 0..2_000 {
            if data_rx.try_recv().is_ok() {
                saw_data = true;
            }
            if warned_at.is_none()
                && FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get) - warnings_before >= 2
            {
                warned_at = Some(tokio::time::Instant::now());
            }
            if warned_at.is_some() && attempts.load(std::sync::atomic::Ordering::SeqCst) >= 3 {
                break;
            }
            advance_steps(1, Duration::from_millis(10)).await;
        }
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "expected the initial failure, long session, and retry"
        );
        assert!(saw_data, "the long session never handed data over");
        let warned_at = warned_at.expect("the long session never failed");
        let starts = starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let gap = starts[2] - warned_at;
        assert!(
            gap >= Duration::from_millis(80) && gap < Duration::from_millis(160),
            "long healthy session did not reset the retry delay: {gap:?}"
        );
        assert_eq!(
            CONNECTED_INFO_LOGGED.with(std::cell::Cell::get) - info_before,
            1
        );
        assert_eq!(
            FAILURE_WARNINGS_LOGGED.with(std::cell::Cell::get) - warnings_before,
            2,
            "the warning must be emitted again after a long healthy session"
        );
        manager.apply(&[]);
        server.abort();
    }

    /// Closes its response stream once the client's request stream ends,
    /// and reports when it accepted a session and when it closed.
    struct EofClosingCollector {
        events: mpsc::Sender<&'static str>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for EofClosingCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            let inbound = request.into_inner();
            let events = self.events.clone();
            let _ = events.send("accepted").await;
            let stream = futures::stream::unfold(Some((inbound, events)), |state| async move {
                let (mut inbound, events) = state?;
                while let Ok(Some(_)) = inbound.message().await {}
                let _ = events.send("closed").await;
                None::<(Result<PublishResponse, Status>, _)>
            });
            Ok(Response::new(Box::pin(stream)))
        }
    }

    #[tokio::test]
    async fn refusal_is_a_failure_when_the_collector_closes_at_request_eof() {
        // Load-bearing break: ending the session `Ok` when the collector's
        // close wins the race against `ended_rx` restarts backoff and drops
        // the warning. Run both orders repeatedly: the refusal must always
        // finish as a failed subscription.
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let (events_tx, mut events) = mpsc::channel(64);
        let _server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(EofClosingCollector {
                    events: events_tx,
                }))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let (service, target) = over_bound_service_and_target(addr);

        for _ in 0..16 {
            let series = TargetSeries::new(BgpMetrics::new(), &target.name);
            let session_service = service.clone();
            let session_target = target.clone();
            let session = tokio::spawn(async move {
                let mut warnings = Vec::new();
                publish_session(&session_service, &series, &session_target, &mut warnings).await
            });
            let outcome = tokio::time::timeout(Duration::from_secs(10), session)
                .await
                .expect("refused session ends")
                .expect("session task");
            assert!(
                matches!(
                    &outcome,
                    Err(SessionError::Ended {
                        handed_over: false,
                        ..
                    })
                ),
                "expected a failed subscription, got {outcome:?}"
            );
            while events.try_recv().is_ok() {}
        }
    }

    #[tokio::test]
    async fn queue_probe_tracks_bounded_subscription_backlog() {
        let metrics = BgpMetrics::new();
        metrics.set_gnmi_dialout_connected("collector-queue", false);
        let (tx, mut rx) = crate::gnmi_service::subscribe_channel(4);
        let probe = tx.downgrade();

        refresh_queue_depth(&metrics, "collector-queue", &probe);
        assert_eq!(queue_depth_value(&metrics, "collector-queue"), Some(0));

        tx.send(Ok(gnmi::SubscribeResponse::default()))
            .await
            .unwrap();
        tx.send(Ok(gnmi::SubscribeResponse::default()))
            .await
            .unwrap();
        tx.send(Err(Status::unavailable("terminal"))).await.unwrap();
        refresh_queue_depth(&metrics, "collector-queue", &probe);
        assert_eq!(queue_depth_value(&metrics, "collector-queue"), Some(3));

        let _ = rx.recv().await;
        refresh_queue_depth(&metrics, "collector-queue", &probe);
        assert_eq!(queue_depth_value(&metrics, "collector-queue"), Some(2));

        drop(tx);
        refresh_queue_depth(&metrics, "collector-queue", &probe);
        assert_eq!(
            queue_depth_value(&metrics, "collector-queue"),
            Some(2),
            "a producer that exited while items remain queued is still observable"
        );

        let _ = rx.recv().await;
        refresh_queue_depth(&metrics, "collector-queue", &probe);
        assert_eq!(queue_depth_value(&metrics, "collector-queue"), Some(1));
        let _ = rx.recv().await;
        refresh_queue_depth(&metrics, "collector-queue", &probe);
        assert_eq!(queue_depth_value(&metrics, "collector-queue"), Some(0));
    }

    async fn advance_to(deadline: tokio::time::Instant) {
        let now = tokio::time::Instant::now();
        if deadline > now {
            tokio::time::advance(deadline - now).await;
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    async fn advance_steps(steps: usize, step: Duration) {
        for _ in 0..steps {
            tokio::time::advance(step).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
    }

    async fn advance_until_attempts(
        attempts: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        target: usize,
        steps: usize,
        step: Duration,
    ) -> usize {
        for _ in 0..steps {
            let now = attempts.load(std::sync::atomic::Ordering::SeqCst);
            if now >= target {
                return now;
            }
            advance_steps(1, step).await;
        }
        attempts.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Reads the Publish request stream but never sends response headers.
    #[derive(Clone)]
    struct DelayedHeaderReader {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        received: mpsc::Sender<gnmi::SubscribeResponse>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for DelayedHeaderReader {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut inbound = request.into_inner();
            let received = self.received.clone();
            tokio::spawn(async move {
                while let Ok(Some(response)) = inbound.message().await {
                    if received.send(response).await.is_err() {
                        break;
                    }
                }
            });
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_response_headers_keep_a_reading_collector() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (received_tx, mut received) = mpsc::channel(128);
        let collector = DelayedHeaderReader {
            attempts: attempts.clone(),
            received: received_tx,
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let mut target = test_target("delayed-headers", addr);
        target.subscriptions = build_subscription_list(
            &[GLOBAL_AS_PATH.to_string()],
            DialoutMode::Sample,
            Duration::from_secs(30),
        )
        .expect("valid subscription");
        let metrics = BgpMetrics::new();
        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        manager.apply(&[target]);

        let started = tokio::time::Instant::now();
        let mut updates = 0usize;
        let mut syncs = 0usize;
        for _ in 0..140 {
            advance_steps(1, Duration::from_secs(5)).await;
            while let Ok(response) = received.try_recv() {
                match response.response {
                    Some(gnmi::subscribe_response::Response::Update(_)) => updates += 1,
                    Some(gnmi::subscribe_response::Response::SyncResponse(true)) => syncs += 1,
                    _ => {}
                }
            }
        }
        assert!(
            started.elapsed() > Duration::from_secs(600),
            "healthy session did not run past the watchdog deadline"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "healthy session was cut off"
        );
        assert_eq!(syncs, 1, "the delayed-header reader got one session");
        assert!(
            updates >= 2,
            "updates stopped while headers stayed absent: {updates}"
        );
        assert_eq!(gauge_value(&metrics, "delayed-headers"), Some(1));
        assert_eq!(queue_depth_value(&metrics, "delayed-headers"), Some(0));
        assert_eq!(counter_value(&metrics, "delayed-headers"), Some(0.0));

        manager.apply(&[]);
        server.abort();
    }

    #[derive(Clone)]
    struct CountingSilentCollector {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        received: mpsc::Sender<gnmi::SubscribeResponse>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for CountingSilentCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut inbound = request.into_inner();
            let received = self.received.clone();
            tokio::spawn(async move {
                while let Ok(Some(response)) = inbound.message().await {
                    if received.send(response).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Response::new(Box::pin(futures::stream::pending())))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_on_change_subscription_survives_watchdog_intervals() {
        use crate::peer_types::PeerManagerCommand;

        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (received_tx, mut received) = mpsc::channel(16);
        let collector = CountingSilentCollector {
            attempts: attempts.clone(),
            received: received_tx,
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let (session_events_tx, _) = tokio::sync::broadcast::channel(16);
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::ListPeers { reply } => {
                        let _ = reply.send(Vec::new());
                    }
                    PeerManagerCommand::SubscribeSessionEvents { reply } => {
                        let _ = reply.send(session_events_tx.subscribe());
                    }
                    _ => {}
                }
            }
        });
        let service = GnmiService::new(
            65000,
            "192.0.2.1".to_string(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        );
        let metrics = BgpMetrics::new();
        let mut target = test_target("idle-on-change", addr);
        target.subscriptions = build_subscription_list(
            &[SESSION_STATE_PATH.to_string()],
            DialoutMode::OnChange,
            Duration::from_secs(1),
        )
        .expect("valid subscription");
        let mut manager = DialoutManager::new(service, metrics.clone());
        let started = tokio::time::Instant::now();
        manager.apply(&[target]);
        advance_steps(180, Duration::from_secs(4)).await;
        assert!(started.elapsed() > Duration::from_secs(600));
        let mut synced = false;
        while let Ok(response) = received.try_recv() {
            if matches!(
                response.response,
                Some(gnmi::subscribe_response::Response::SyncResponse(true))
            ) {
                synced = true;
            }
        }
        assert!(synced, "the ON_CHANGE session never reached sync");
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "idle subscription reconnected"
        );
        assert_eq!(
            queue_depth_value(&metrics, "idle-on-change"),
            Some(0),
            "idle queue did not return to zero"
        );
        manager.apply(&[]);
        server.abort();
    }

    #[derive(Clone)]
    struct NonReadingCollector {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for NonReadingCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let inbound = request.into_inner();
            let stream = futures::stream::unfold(
                inbound,
                |inbound: Streaming<gnmi::SubscribeResponse>| async move {
                    let _held = inbound;
                    std::future::pending::<
                        Option<(
                            Result<PublishResponse, Status>,
                            Streaming<gnmi::SubscribeResponse>,
                        )>,
                    >()
                    .await
                },
            );
            Ok(Response::new(Box::pin(stream)))
        }
    }

    struct HeldResponseStream {
        _inbound: Streaming<gnmi::SubscribeResponse>,
        closed: Option<mpsc::UnboundedSender<&'static str>>,
    }

    impl Stream for HeldResponseStream {
        type Item = Result<PublishResponse, Status>;

        fn poll_next(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    impl Drop for HeldResponseStream {
        fn drop(&mut self) {
            if let Some(closed) = self.closed.take() {
                let _ = closed.send("first-closed");
            }
        }
    }

    #[derive(Clone)]
    struct StalledOnceCollector {
        attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        closed: mpsc::UnboundedSender<&'static str>,
        received: mpsc::Sender<gnmi::SubscribeResponse>,
    }

    #[tonic::async_trait]
    impl GnmiDialout for StalledOnceCollector {
        type PublishStream =
            Pin<Box<dyn Stream<Item = Result<PublishResponse, Status>> + Send + 'static>>;

        async fn publish(
            &self,
            request: Request<Streaming<gnmi::SubscribeResponse>>,
        ) -> Result<Response<Self::PublishStream>, Status> {
            let attempt = self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let inbound = request.into_inner();
            if attempt == 0 {
                return Ok(Response::new(Box::pin(HeldResponseStream {
                    _inbound: inbound,
                    closed: Some(self.closed.clone()),
                })));
            }
            let _ = self.closed.send("second-accepted");
            let mut inbound = inbound;
            let received = self.received.clone();
            tokio::spawn(async move {
                while let Ok(Some(response)) = inbound.message().await {
                    if received.send(response).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Response::new(Box::pin(futures::stream::pending())))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stall_closes_old_transport_and_new_session_resyncs() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (closed_tx, mut closed) = mpsc::unbounded_channel();
        let (received_tx, mut received) = mpsc::channel(32);
        let collector = StalledOnceCollector {
            attempts: attempts.clone(),
            closed: closed_tx,
            received: received_tx,
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .initial_stream_window_size(Some(16))
                .initial_connection_window_size(Some(16))
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let mut target = test_target("stall-recover", addr);
        target.backoff_initial = Duration::from_millis(100);
        target.backoff_max = Duration::from_millis(100);
        target.subscriptions = build_subscription_list(
            &[GLOBAL_AS_PATH.to_string()],
            DialoutMode::Sample,
            Duration::from_secs(1),
        )
        .expect("valid subscription");
        let mut manager = DialoutManager::new(test_service(), BgpMetrics::new());
        let started = tokio::time::Instant::now();
        manager.apply(&[target]);
        assert_eq!(
            advance_until_attempts(&attempts, 1, 100, Duration::from_millis(50)).await,
            1
        );
        advance_steps(8, Duration::from_millis(250)).await;
        advance_to(started + Duration::from_secs(599)).await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "stalled session reconnected before 600 s"
        );
        advance_to(started + Duration::from_secs(620)).await;
        assert_eq!(
            advance_until_attempts(&attempts, 2, 100, Duration::from_millis(50)).await,
            2,
            "stalled session did not reconnect after 600 s"
        );
        let mut events = Vec::new();
        for _ in 0..100 {
            while let Ok(event) = closed.try_recv() {
                events.push(event);
            }
            if events.len() >= 2 {
                break;
            }
            advance_steps(1, Duration::from_millis(50)).await;
        }
        assert_eq!(
            events,
            vec!["first-closed", "second-accepted"],
            "the stalled connection must close before the replacement is accepted"
        );
        let mut fresh_update = false;
        let mut fresh_sync = false;
        for _ in 0..200 {
            while let Ok(response) = received.try_recv() {
                match response.response {
                    Some(gnmi::subscribe_response::Response::Update(_)) => fresh_update = true,
                    Some(gnmi::subscribe_response::Response::SyncResponse(true)) => {
                        fresh_sync = true;
                    }
                    _ => {}
                }
            }
            if fresh_update && fresh_sync {
                break;
            }
            advance_steps(1, Duration::from_millis(50)).await;
        }
        assert!(fresh_update, "replacement session got no snapshot");
        assert!(fresh_sync, "replacement session got no sync_response");
        manager.apply(&[]);
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn target_removal_aborts_session_transport() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (closed_tx, mut closed) = mpsc::unbounded_channel();
        let (received_tx, _received) = mpsc::channel(8);
        let collector = StalledOnceCollector {
            attempts: attempts.clone(),
            closed: closed_tx,
            received: received_tx,
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let mut manager = DialoutManager::new(test_service(), BgpMetrics::new());
        manager.apply(&[test_target("remove-open", addr)]);
        assert_eq!(
            advance_until_attempts(&attempts, 1, 100, Duration::from_millis(50)).await,
            1
        );
        manager.apply(&[]);
        let mut closed_observed = false;
        for _ in 0..100 {
            if closed.try_recv() == Ok("first-closed") {
                closed_observed = true;
                break;
            }
            advance_steps(1, Duration::from_millis(50)).await;
        }
        assert!(
            closed_observed,
            "removed target kept its transport tasks alive"
        );
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn producer_error_behind_blocked_stream_reconnects() {
        use crate::gnmi_service::GnmiService;
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let collector = NonReadingCollector {
            attempts: attempts.clone(),
        };
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .initial_stream_window_size(Some(16))
                .initial_connection_window_size(Some(16))
                .add_service(GnmiDialoutServer::new(collector))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let snapshot_calls = calls.clone();
        let service = GnmiService::with_peer_snapshot(65000, "192.0.2.1", move || {
            let call = snapshot_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let peers = vec![crate::test_support::peer_info(std::net::IpAddr::from(
                std::net::Ipv4Addr::new(192, 0, 2, 9),
            ))];
            let result = if call == 5 {
                Err(Status::unavailable("peer snapshot failed"))
            } else {
                Ok(peers)
            };
            async move { result }
        });
        let mut target = test_target("error-behind-block", addr);
        target.backoff_initial = Duration::from_millis(100);
        target.backoff_max = Duration::from_millis(100);
        target.subscriptions = build_subscription_list(
            &[SESSION_STATE_PATH.to_string()],
            DialoutMode::Sample,
            Duration::from_secs(1),
        )
        .expect("valid subscription");
        let mut manager = DialoutManager::new(service, BgpMetrics::new());
        let started = tokio::time::Instant::now();
        manager.apply(&[target]);
        assert_eq!(
            advance_until_attempts(&attempts, 1, 100, Duration::from_millis(50)).await,
            1
        );
        for _ in 0..20 {
            if calls.load(Ordering::SeqCst) >= 6 {
                break;
            }
            advance_steps(1, Duration::from_secs(1)).await;
        }
        let calls_at_error = calls.load(Ordering::SeqCst);
        assert!(calls_at_error >= 6, "snapshot error was never reached");
        advance_to(started + Duration::from_secs(599)).await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "blocked stream reconnected before 600 s"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_at_error,
            "the snapshot producer did not exit with the queued error"
        );
        advance_to(started + Duration::from_secs(620)).await;
        assert_eq!(
            advance_until_attempts(&attempts, 2, 100, Duration::from_millis(50)).await,
            2,
            "a terminal subscription error behind blocked data did not recover after 600 s"
        );
        manager.apply(&[]);
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn http2_keepalive_reconnects_when_collector_never_sends_frames() {
        let (reservation, addr) = reserve_port(None);
        let listener = reservation.listen(1024).expect("serve collector");
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted = Arc::clone(&attempts);
        let server = tokio::spawn(async move {
            let _first = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let _second = listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        });
        let mut manager = DialoutManager::new(test_service(), BgpMetrics::new());
        let started = tokio::time::Instant::now();
        manager.apply(&[test_target("no-http2-frames", addr)]);
        assert_eq!(
            advance_until_attempts(&attempts, 1, 100, Duration::from_millis(10)).await,
            1
        );

        advance_to(started + HTTP2_KEEPALIVE_INTERVAL).await;
        assert_eq!(
            advance_until_attempts(&attempts, 2, 30, Duration::from_secs(1)).await,
            2,
            "missing PONG did not trigger a reconnect"
        );
        assert!(started.elapsed() >= HTTP2_KEEPALIVE_INTERVAL + HTTP2_KEEPALIVE_TIMEOUT);
        assert!(started.elapsed() < QUEUED_DATA_STALL_TIMEOUT);
        manager.apply(&[]);
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn tls_accept_without_handshake_times_out() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_file = dir.path().join("ca.pem");
        std::fs::write(&ca_file, ca_cert.pem()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            let _held = stream;
            std::future::pending::<()>().await;
        });
        let mut target = test_target("tls-no-handshake", addr);
        target.endpoint = endpoint_uri(&addr.to_string(), true);
        target.tls = Some(DialoutTls {
            ca_file,
            cert_file: None,
            key_file: None,
            server_name: Some("localhost".into()),
        });
        let mut warnings = Vec::new();
        let attempt = tokio::time::timeout(CONNECT_TIMEOUT * 2, connect(&target, &mut warnings));
        tokio::pin!(attempt);
        tokio::select! {
            accepted = accepted_rx => accepted.expect("server accepted TCP"),
            result = &mut attempt => panic!("connect finished before TCP accept: {result:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(9), &mut attempt)
                .await
                .is_err(),
            "connect did not wait for the TLS handshake"
        );
        let result = attempt.await.expect("TLS handshake timeout was unbounded");
        match result {
            Ok(_) => panic!("TLS handshake unexpectedly succeeded"),
            Err(error) => assert!(error.contains("timed out after 10s"), "{error}"),
        }
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dial_out_streams_updates_and_reconnects_after_collector_restart() {
        let metrics = BgpMetrics::new();
        let (first, addr) = reserve_port(None);
        // Second reservation of the same port: it stays held while the
        // collector is down, so the restart below never rebinds.
        let (restart, _) = reserve_port(Some(addr));
        let (server, mut received) = spawn_stub_collector(first);
        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        manager.apply(&[test_target("collector-a", addr)]);

        // Initial snapshot arrives and the gauge rises.
        expect_update_with_as(&mut received).await;
        expect_sync(&mut received).await;
        wait_for_gauge(&metrics, "collector-a", 1).await;
        wait_for_first_publish(&metrics, "collector-a").await;
        // The session's sampler can write an older depth after the stream's 0;
        // its next sample corrects it.
        wait_for_empty_queue(&metrics, "collector-a").await;

        // Kill the collector (stop accepting, then end the live stream):
        // the gauge must drop (disconnect transition). Await the aborted
        // task so its listener is really closed before the restart takes
        // the port over — both sockets are in the same `SO_REUSEPORT`
        // group, and a listening corpse would keep drawing connections.
        server.abort();
        let _ = server.await;
        drop(received);
        wait_for_gauge(&metrics, "collector-a", 0).await;

        // Restart the collector on the same address: the client reconnects
        // by itself and streams a fresh initial snapshot.
        let (server2, mut received2) = spawn_stub_collector(restart);
        expect_update_with_as(&mut received2).await;
        wait_for_gauge(&metrics, "collector-a", 1).await;

        server2.abort();
        manager.apply(&[]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn subscription_error_reconnects_even_when_collector_stays_silent() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::peer_types::PeerManagerCommand;

        let metrics = BgpMetrics::new();

        // Serve the silent collector: accepts Publish, forwards what it
        // receives, never sends or closes its response stream.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, mut received) = mpsc::channel(64);
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GnmiDialoutServer::new(SilentCollector { received: tx }))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        // Peer manager that drops the ListPeers reply exactly once on
        // demand: the next sample snapshot then fails with `UNAVAILABLE`
        // Status, ending the outbound stream mid-session — the same
        // stream-ending error shape as ON_CHANGE broadcast DataLoss.
        let fail_next = Arc::new(AtomicBool::new(false));
        let (peer_tx, mut peer_rx) = mpsc::channel(16);
        let fail = fail_next.clone();
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                if let PeerManagerCommand::ListPeers { reply } = command {
                    if fail.swap(false, Ordering::SeqCst) {
                        drop(reply);
                    } else {
                        let _ = reply.send(Vec::new());
                    }
                }
            }
        });
        let service = GnmiService::new(
            65000,
            "192.0.2.1".to_string(),
            crate::authz::AuthTier::OperatorOnly,
            peer_tx,
        );

        // Global + neighbor paths: the snapshot both carries a real leaf
        // update and requires the (failable) peer snapshot.
        let mut target = test_target("collector-silent", addr);
        target.subscriptions = build_subscription_list(
            &[GLOBAL_AS_PATH.to_string(), SESSION_STATE_PATH.to_string()],
            DialoutMode::Sample,
            Duration::from_secs(1),
        )
        .expect("valid subscription");

        let mut manager = DialoutManager::new(service, metrics.clone());
        manager.apply(&[target]);

        // First connection: initial snapshot + sync_response.
        expect_update_with_as(&mut received).await;
        expect_sync(&mut received).await;
        wait_for_gauge(&metrics, "collector-silent", 1).await;
        assert_eq!(counter_value(&metrics, "collector-silent"), Some(0.0));

        // Fail the next sample tick. The subscription errors and the
        // outbound stream ends; since the collector stays silent forever,
        // only outbound-end-as-disconnect gets the session torn down. The
        // client must reconnect and resync — a fresh initial snapshot and
        // a SECOND sync_response (sent once per subscription) prove it.
        fail_next.store(true, Ordering::SeqCst);
        expect_update_with_as(&mut received).await;
        expect_sync(&mut received).await;
        wait_for_gauge(&metrics, "collector-silent", 1).await;
        assert_eq!(counter_value(&metrics, "collector-silent"), Some(1.0));

        server.abort();
        manager.apply(&[]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn manager_reaps_target_series_on_target_removal() {
        let metrics = BgpMetrics::new();
        let (reservation, addr) = reserve_port(None);
        let (server, mut received) = spawn_stub_collector(reservation);
        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        manager.apply(&[test_target("collector-reap", addr)]);
        expect_update_with_as(&mut received).await;
        wait_for_gauge(&metrics, "collector-reap", 1).await;
        assert_eq!(counter_value(&metrics, "collector-reap"), Some(0.0));

        // Removing the target from config reaps both series entirely rather
        // than retaining stale per-target labels in /metrics.
        manager.apply(&[]);
        assert_eq!(gauge_value(&metrics, "collector-reap"), None);
        assert_eq!(counter_value(&metrics, "collector-reap"), None);
        assert_eq!(queue_depth_value(&metrics, "collector-reap"), None);
        assert_eq!(last_publish_value(&metrics, "collector-reap"), None);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn removal_reap_is_final_across_an_in_flight_outbound_poll() {
        // Load-bearing break: without the reap retiring the task's metric
        // writes, the transport's outbound poll held across `apply(&[])`
        // recreates the removed target's queue-depth series.
        const TARGET: &str = "collector-reap-race";
        let metrics = BgpMetrics::new();
        let (reservation, addr) = reserve_port(None);
        let (server, _received) = spawn_stub_collector(reservation);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *OUTBOUND_POLL_GATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(OutboundPollGate {
            target: TARGET.to_string(),
            entered: entered_tx,
            release: release_rx,
        });
        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        manager.apply(&[test_target(TARGET, addr)]);

        let entered_rx = tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(30))
                .expect("outbound poll never reached the gate");
            entered_rx
        })
        .await
        .unwrap();
        manager.apply(&[]);
        release_tx.send(()).unwrap();
        let finished =
            tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(30)))
                .await
                .unwrap();
        assert_eq!(
            finished,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
            "gated outbound poll never finished its metric writes"
        );

        assert_eq!(gauge_value(&metrics, TARGET), None);
        assert_eq!(counter_value(&metrics, TARGET), None);
        assert_eq!(queue_depth_value(&metrics, TARGET), None);
        assert_eq!(last_publish_value(&metrics, TARGET), None);
        server.abort();
    }

    #[test]
    fn session_close_serializes_with_an_in_flight_metric_write() {
        let metrics = BgpMetrics::new();
        let series = TargetSeries::new(metrics.clone(), "session-close");
        series.write(|metrics, name| {
            metrics.set_gnmi_dialout_connected(name, true);
            metrics.set_gnmi_dialout_queue_depth(name, 3);
        });
        let state = Arc::new(SessionTasks::default());
        let guard = SessionGuard {
            state: Arc::clone(&state),
            live: Some(Arc::clone(&series.live)),
        };
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let poll_series = series.clone();
        let poll_state = Arc::clone(&state);
        let poll = std::thread::spawn(move || {
            poll_series.write_if_session_open(&poll_state.closed, |metrics, name| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                metrics.set_gnmi_dialout_queue_depth(name, 7);
                metrics.record_gnmi_dialout_publish(name);
            });
        });
        entered_rx.recv().unwrap();

        let cleanup_series = series.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let cleanup = std::thread::spawn(move || {
            drop(guard);
            cleanup_series.write(|metrics, name| {
                metrics.set_gnmi_dialout_connected(name, false);
            });
            let _ = done_tx.send(());
        });
        let finished_early = done_rx.recv_timeout(Duration::from_millis(50)).is_ok();
        release_tx.send(()).unwrap();
        poll.join().unwrap();
        cleanup.join().unwrap();
        if !finished_early {
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("session cleanup did not finish");
        }
        assert_eq!(queue_depth_value(&metrics, "session-close"), Some(0));
        assert_eq!(gauge_value(&metrics, "session-close"), Some(0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn collector_down_at_startup_keeps_retrying_without_task_exit() {
        let metrics = BgpMetrics::new();
        // An address held by a bound socket that never listens: nothing
        // serves it, so connections are refused, and nothing else can take
        // the port before the collector comes up on it below.
        let (reservation, addr) = reserve_port(None);

        let mut manager = DialoutManager::new(test_service(), metrics.clone());
        manager.apply(&[test_target("collector-late", addr)]);

        // The series is materialized at 0 while the collector is down.
        wait_for_gauge(&metrics, "collector-late", 0).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(gauge_value(&metrics, "collector-late"), Some(0));
        assert_eq!(counter_value(&metrics, "collector-late"), Some(0.0));
        assert_eq!(queue_depth_value(&metrics, "collector-late"), Some(0));
        assert_eq!(last_publish_value(&metrics, "collector-late"), Some(0));

        // The collector comes up later; the retry loop finds it.
        let (server, mut received) = spawn_stub_collector(reservation);
        expect_update_with_as(&mut received).await;
        wait_for_gauge(&metrics, "collector-late", 1).await;
        server.abort();
        manager.apply(&[]);
    }

    #[tokio::test]
    async fn dialout_prefers_pq_hybrid_while_keeping_classical_and_tls12_compat() {
        use std::sync::Arc;

        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::rustls::{
            HandshakeKind, NamedGroup, ProtocolVersion, ServerConfig, SupportedProtocolVersion,
        };

        const TLS13: &[&SupportedProtocolVersion] = &[&tokio_rustls::rustls::version::TLS13];
        const TLS12: &[&SupportedProtocolVersion] = &[&tokio_rustls::rustls::version::TLS12];

        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf_params =
            CertificateParams::new(vec!["localhost".into(), "::1".into()]).unwrap();
        leaf_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let ca_file = dir.path().join("ca.pem");
        std::fs::write(&ca_file, ca_cert.pem()).unwrap();

        let connect_to = |provider: Arc<CryptoProvider>,
                          versions: &'static [&'static SupportedProtocolVersion],
                          scoped: bool| {
            let ca_file = ca_file.clone();
            let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
            async move {
                let mut server_config = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(versions)
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert_der], key_der)
                    .unwrap();
                server_config.alpn_protocols = vec![b"h2".to_vec()];
                let acceptor = TlsAcceptor::from(Arc::new(server_config));
                // Zone zero exercises a scoped URI without a named interface.
                let host = if scoped { "[::1%0]" } else { "127.0.0.1" };
                let listener = TcpListener::bind(format!("{host}:0")).await.unwrap();
                let addr = listener.local_addr().unwrap();
                let (info_tx, info_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let tls = acceptor.accept(tcp).await.unwrap();
                    let session = tls.get_ref().1;
                    let _ = info_tx.send((
                        session.protocol_version(),
                        session
                            .negotiated_key_exchange_group()
                            .map(SupportedKxGroup::name),
                        session.handshake_kind(),
                    ));
                    let stream = crate::connect_info::RustbgpdTcpStream::from_tls(tls);
                    let _ = tonic::transport::Server::builder()
                        .add_service(GnmiDialoutServer::new(StubCollector {
                            received: mpsc::channel(1).0,
                        }))
                        .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(stream)))
                        .await;
                });

                let mut target = test_target("tls-collector", addr);
                target.endpoint = format!("https://{host}:{}", addr.port());
                target.tls = Some(DialoutTls {
                    ca_file,
                    cert_file: None,
                    key_file: None,
                    server_name: (!scoped).then(|| "localhost".into()),
                });
                let mut warnings = Vec::new();
                let _channel = connect(&target, &mut warnings)
                    .await
                    .expect("gNMI dial-out TLS connect should succeed");
                let negotiated = info_rx.await.unwrap();
                server.abort();
                negotiated
            }
        };

        // 1. Against our PQ-hybrid listener policy: X25519MLKEM768 with no retry.
        let (version, group, kind) = connect_to(rustbgpd_tls::provider(), TLS13, false).await;
        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(kind, Some(HandshakeKind::Full));

        // 2. Against a classical-only TLS 1.3 external collector (X25519 only).
        let mut classical_provider = aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let (version, group, _kind) = connect_to(Arc::new(classical_provider), TLS13, false).await;
        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(group, Some(NamedGroup::X25519));

        // 3. Against a TLS 1.2-only external collector.
        let mut tls12_provider = aws_lc_rs::default_provider();
        tls12_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let (version, _group, _kind) = connect_to(Arc::new(tls12_provider), TLS12, false).await;
        assert_eq!(version, Some(ProtocolVersion::TLSv1_2));

        // The collector's IP SAN contains no client-local zone identifier.
        let (version, _, _) = connect_to(rustbgpd_tls::provider(), TLS13, true).await;
        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn validate_target_endpoint_checks_bracketed_ipv6_and_zone() {
        for bad in [
            "[2001:db8::gg]:57400",
            "[not-an-ip]:57400",
            "[fe80::1%]:57400",
            "[fe80::1%eth0%1]:57400",
            "[2001:db8::gg%eth0]:57400",
        ] {
            assert!(
                validate_target_endpoint(bad, false).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert_eq!(
            validate_target_endpoint("[2001:db8::10]:57400", false).unwrap(),
            "http://[2001:db8::10]:57400"
        );
        assert_eq!(
            validate_target_endpoint("[fe80::1%eth0]:57400", false).unwrap(),
            "http://[fe80::1%eth0]:57400"
        );
        assert_eq!(
            validate_target_endpoint("[fe80::1%3]:57400", true).unwrap(),
            "https://[fe80::1%3]:57400"
        );
    }
}
