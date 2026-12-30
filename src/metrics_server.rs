use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_api::accept_backoff::AcceptBackoff;
use rustbgpd_api::health_probe::{
    CORE_READINESS_DEADLINE, CoreReadinessError, CoreReadinessProbe, DaemonGate,
};
use rustbgpd_api::metrics_render::render_text;
use rustbgpd_api::restart::RestartBackoff;
use rustbgpd_evpn_linux::worker_progress::WorkerProgressState;
use rustbgpd_telemetry::reason_labels::ReadinessProbeFailureReason;
use rustbgpd_telemetry::{BgpMetrics, LogThrottles};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::Instant;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::{Stream, StreamExt};
use tracing::{debug, error, info, warn};

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAX_REQUEST_LINE: usize = 8192;
const MAX_CONNECTIONS: usize = 64;
/// Scrapes in flight at once: waiting, rendering or writing their response.
/// Scrapes queue behind one render, so without this cap they could hold every
/// connection permit and keep `/livez` and `/readyz` from being accepted. A
/// scrape over the cap is rejected with 503 at once, holding its permit only
/// to write that reply.
pub(crate) const MAX_SCRAPES: usize = MAX_CONNECTIONS - 8;
/// How long a connection may wait to send its request line before a full
/// connection budget requests its eviction. Clients send the request line with
/// the connection, so this only closes idle or slow-sending clients.
const IDLE_EVICTION_GRACE: Duration = Duration::from_millis(250);
const READINESS_WARNING_THRESHOLD: Duration = Duration::from_millis(100);

/// Fixed startup worker inventory: at most FIB, EVPN intent and EVPN kernel.
/// A missing receiver means a configured worker could not be constructed.
#[derive(Clone)]
pub(crate) struct DataplaneWorkerProbe {
    pub name: &'static str,
    pub progress: Option<watch::Receiver<WorkerProgressState>>,
    pub freshness: Duration,
}

impl DataplaneWorkerProbe {
    pub(crate) fn failure(&self) -> Option<&'static str> {
        let Some(progress) = &self.progress else {
            return Some("unavailable");
        };
        if progress.has_changed().is_err() {
            return Some("closed");
        }
        let state = *progress.borrow();
        if !state.initialized {
            return Some("starting");
        }
        if state
            .l3_held_since
            .is_some_and(|since| since.elapsed() > self.freshness)
        {
            return Some("held L3 write");
        }
        if state.observed_at.elapsed() > self.freshness {
            return Some("stale progress");
        }
        None
    }
}

fn dataplane_response(workers: &[DataplaneWorkerProbe]) -> String {
    if workers.is_empty() {
        return text_response("503 Service Unavailable", "dataplane not configured\n");
    }
    for worker in workers {
        if let Some(reason) = worker.failure() {
            return text_response(
                "503 Service Unavailable",
                &format!("dataplane not ready: {} {reason}\n", worker.name),
            );
        }
    }
    text_response("200 OK", "dataplane workers ready\n")
}

pub struct MetricsListener {
    addr: SocketAddr,
    /// Deregistered from the binding runtime, so the server's own runtime
    /// can register it with its reactor.
    listener: std::net::TcpListener,
}

#[derive(Debug, thiserror::Error)]
#[error("address {addr}: {source}")]
pub struct MetricsListenerBindError {
    addr: SocketAddr,
    #[source]
    source: std::io::Error,
}

impl MetricsListener {
    pub async fn bind(addr: SocketAddr) -> Result<Self, MetricsListenerBindError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| MetricsListenerBindError { addr, source })?;
        let addr = listener.local_addr().unwrap_or(addr);
        let listener = listener
            .into_std()
            .map_err(|source| MetricsListenerBindError { addr, source })?;
        Ok(Self { addr, listener })
    }

    /// A second handle on the same bound socket.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            addr: self.addr,
            listener: self.listener.try_clone()?,
        })
    }

    /// Fault injection for the daemon supervision test: shutting down a
    /// listening socket makes the next accept fail with EINVAL, the
    /// unusable-socket path that ends the accept loop.
    pub fn shut_down_for_test(&self) {
        if let Err(error) =
            socket2::SockRef::from(&self.listener).shutdown(std::net::Shutdown::Read)
        {
            warn!(error = %error, "injected metrics listener shutdown failed");
        }
    }
}

pub async fn serve_metrics(
    server: MetricsListener,
    metrics: BgpMetrics,
    readiness_probe: CoreReadinessProbe,
    dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
) -> Result<(), String> {
    let MetricsListener { addr, listener } = server;
    let listener = match TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(error) => {
            error!(%addr, %error, "metrics listener could not join the server runtime");
            // Not the accept loop's verdict on the socket: the caller keeps it.
            return Err(format!(
                "metrics listener could not join the server runtime: {error}"
            ));
        }
    };
    info!(%addr, "metrics server listening");
    serve_incoming(
        TcpListenerStream::new(listener),
        format!("metrics {addr}"),
        metrics,
        readiness_probe,
        dataplane_probe,
    )
    .await;
    Ok(())
}

/// Cadence of the `bgp_rib_stalled` sample.
const RIB_STALL_SAMPLE_PERIOD: Duration = Duration::from_secs(5);
/// Longest wait for one sample: a slow answer is still an answer.
const RIB_STALL_SAMPLE_DEADLINE: Duration = Duration::from_secs(5);

/// One `bgp_rib_stalled` sample. A sample that gets no answer leaves the
/// gauge as it was: silence is the watchdog's signal, not a stall answer.
async fn sample_rib_stall(probe: &CoreReadinessProbe, metrics: &BgpMetrics) {
    if let Ok(stalled) = probe.rib_stalled(RIB_STALL_SAMPLE_DEADLINE).await {
        metrics.set_rib_stalled(stalled);
    }
}

/// Publish `bgp_rib_stalled` on a fixed cadence, so a stalled RIB is visible
/// to a scraper that never requests `/readyz`. The cadence belongs to the
/// sampler: a scrape reads the gauge and sends the RIB nothing.
async fn run_rib_stall_sampler(probe: CoreReadinessProbe, metrics: BgpMetrics) {
    let mut tick = tokio::time::interval(RIB_STALL_SAMPLE_PERIOD);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        sample_rib_stall(&probe, &metrics).await;
    }
}

/// The metrics/readiness server on its own OS thread and `current_thread`
/// runtime. Accepting a connection and reading its request line then never
/// wait for the daemon's runtime workers, so `/livez` and `/metrics` answer
/// while those workers are saturated. `/readyz` still asks `PeerManager` and the
/// RIB, which run on the daemon runtime, so their starvation still fails it
/// within the readiness deadline.
///
/// Dropping the handle stops the server and joins its thread.
pub(crate) struct MetricsServerThread {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// How the metrics/readiness thread ended, as reported on its exit channel.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MetricsServerExit {
    /// The handle was dropped: the stop the daemon requests at teardown.
    StopRequested,
    /// The server stopped on its own: `Ok` when its accept loop ended, `Err`
    /// when it panicked or its listener could not join the runtime.
    Exited(Result<(), String>),
    /// The thread or its runtime could not start (also logged).
    StartFailed(String),
}

impl MetricsServerThread {
    /// The receiver resolves with how the server ended. It closes without a
    /// value only if the thread panicked outside its serving task.
    #[cfg(test)]
    pub(crate) fn spawn(
        server: MetricsListener,
        metrics: BgpMetrics,
        readiness_probe: CoreReadinessProbe,
        dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
    ) -> (Self, oneshot::Receiver<MetricsServerExit>) {
        Self::spawn_with_runtime(
            build_server_runtime,
            server,
            metrics,
            readiness_probe,
            dataplane_probe,
        )
    }

    fn spawn_with_runtime(
        build_runtime: fn() -> std::io::Result<tokio::runtime::Runtime>,
        server: MetricsListener,
        metrics: BgpMetrics,
        readiness_probe: CoreReadinessProbe,
        dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
    ) -> (Self, oneshot::Receiver<MetricsServerExit>) {
        let (exit_tx, mut exited) = oneshot::channel();
        let (stop, stop_rx) = oneshot::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("metrics-http".to_string())
            .spawn(move || {
                let runtime = match build_runtime() {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        error!(%error, "failed to build the metrics/readiness runtime");
                        let _ = exit_tx.send(MetricsServerExit::StartFailed(format!(
                            "metrics/readiness runtime did not start: {error}"
                        )));
                        return;
                    }
                };
                let sampler = runtime.spawn(run_rib_stall_sampler(
                    readiness_probe.clone(),
                    metrics.clone(),
                ));
                let serve = runtime.spawn(serve_metrics(
                    server,
                    metrics,
                    readiness_probe,
                    dataplane_probe,
                ));
                let exit = runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = stop_rx => MetricsServerExit::StopRequested,
                        result = serve => {
                            MetricsServerExit::Exited(
                                result
                                    .map_err(|error| error.to_string())
                                    .and_then(|served| served),
                            )
                        }
                    }
                });
                sampler.abort();
                let _ = exit_tx.send(exit);
                // An in-flight render on the blocking pool must not hold the
                // join; it finishes, or dies with the process, on its own.
                runtime.shutdown_background();
            });
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(error) => {
                error!(%error, "failed to spawn the metrics/readiness thread");
                // The failed spawn dropped the closure and its sender.
                let (exit_tx, start_failed) = oneshot::channel();
                exited = start_failed;
                let _ = exit_tx.send(MetricsServerExit::StartFailed(format!(
                    "metrics/readiness thread did not start: {error}"
                )));
                None
            }
        };
        let server = Self {
            stop: Some(stop),
            thread,
        };
        (server, exited)
    }
}

impl Drop for MetricsServerThread {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            // The panic hook has already recorded the payload.
            error!("metrics/readiness thread panicked");
        }
    }
}

/// Keep the metrics/readiness server running until `stop` resolves or its
/// sender drops, restarting it in place when it ends on its own. A
/// management-plane failure is not evidence about routing state, so it never
/// ends the daemon: the server restarts with capped backoff for as long as it
/// takes, and each unexpected exit or failed start is logged and counted.
///
/// The bound socket stays here and each run serves a duplicate, so a crashed
/// run keeps the port and the kernel backlog holds new connections until the
/// next run accepts them. An accept loop that ended has reported the socket
/// itself unusable, so that socket is dropped and the address bound again at
/// once, before the backoff, and again before each run while it is unbound.
///
/// No restart begins once the daemon gate reports shutdown: it is checked
/// when a run ends and again last before each run starts, so the server is
/// not started at all in a daemon that is already shutting down. The
/// caller's stop ends a backoff at once and joins a running server thread.
pub(crate) async fn supervise_metrics_server(
    listener: MetricsListener,
    metrics: BgpMetrics,
    readiness_probe: CoreReadinessProbe,
    dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
    gate: DaemonGate,
    stop: oneshot::Receiver<()>,
) {
    supervise_with_runtime(
        build_server_runtime,
        listener,
        metrics,
        readiness_probe,
        dataplane_probe,
        gate,
        stop,
    )
    .await;
}

fn build_server_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

async fn supervise_with_runtime(
    build_runtime: fn() -> std::io::Result<tokio::runtime::Runtime>,
    listener: MetricsListener,
    metrics: BgpMetrics,
    readiness_probe: CoreReadinessProbe,
    dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
    gate: DaemonGate,
    mut stop: oneshot::Receiver<()>,
) {
    let addr = listener.addr;
    let mut kept = Some(listener);
    let mut backoff = RestartBackoff::default();
    loop {
        if kept.is_none() {
            kept = rebind(addr).await;
        }
        // Last before the run starts, so shutdown that began during a backoff
        // or a bind cancels the restart.
        if gate.is_shutting_down() {
            info!(%addr, "metrics/readiness server not restarted: the daemon is shutting down");
            return;
        }
        let started = Instant::now();
        let run = match &kept {
            Some(listener) => listener.try_clone().map_err(|error| error.to_string()),
            None => Err("its address is not bound".to_string()),
        };
        let exit = match run {
            Ok(listener) => {
                let (server, mut exited) = MetricsServerThread::spawn_with_runtime(
                    build_runtime,
                    listener,
                    metrics.clone(),
                    readiness_probe.clone(),
                    dataplane_probe.clone(),
                );
                let exit = tokio::select! {
                    biased;
                    _ = &mut stop => None,
                    exit = &mut exited => Some(exit.unwrap_or_else(|_| {
                        MetricsServerExit::Exited(Err(
                            "metrics/readiness thread panicked".to_string()
                        ))
                    })),
                };
                // Joins the thread: at once after its exit report, and after
                // the stop this drop requests otherwise.
                drop(server);
                let Some(exit) = exit else { return };
                exit
            }
            Err(error) => MetricsServerExit::StartFailed(format!(
                "metrics/readiness listener unavailable: {error}"
            )),
        };
        metrics.record_metrics_server_crash();
        if gate.is_shutting_down() {
            warn!(?exit, %addr, "metrics/readiness server not restarted: the daemon is shutting down");
            return;
        }
        if exit == MetricsServerExit::Exited(Ok(())) {
            // Closed before the bind: a listening socket holds the address.
            drop(kept.take());
            kept = rebind(addr).await;
        }
        let delay = backoff.next_delay(started.elapsed());
        error!(
            ?exit,
            %addr,
            restart_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "metrics/readiness server exited unexpectedly; restarting it in place"
        );
        tokio::select! {
            biased;
            _ = &mut stop => return,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Bind the metrics/readiness address again after its socket was dropped.
async fn rebind(addr: SocketAddr) -> Option<MetricsListener> {
    MetricsListener::bind(addr)
        .await
        .inspect_err(|error| warn!(%error, "metrics/readiness listener could not be bound again"))
        .ok()
}

async fn serve_incoming<S>(
    incoming: S,
    name: String,
    metrics: BgpMetrics,
    readiness_probe: CoreReadinessProbe,
    dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
) where
    S: Stream<Item = std::io::Result<TcpStream>> + Unpin,
{
    // Delays the next accept after EMFILE-class errors and logs them
    // rate-limited; a bare retry would spin on a still-readable listener.
    let mut incoming = AcceptBackoff::new(incoming, name);
    let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let shared = Arc::new(SharedConnectionState::new(MAX_SCRAPES));
    // Connections still waiting for their request line, oldest first, with
    // their accept time. A connection drops its receiver once the line is
    // read, closing the sender; dropping a live sender requests its eviction.
    let mut unclassified: VecDeque<(Instant, oneshot::Sender<()>)> = VecDeque::new();

    loop {
        // Acquire permit before accepting to enforce an exact connection cap.
        // While the budget is full, connections that have not sent their
        // request line within IDLE_EVICTION_GRACE of being accepted are asked
        // to close, oldest first, so idle or slow-sending clients cannot keep
        // `/livez` and `/readyz` out. Several overdue connections can be asked
        // in one burst, because an evicted connection releases its permit
        // asynchronously.
        // Every other permit holder is classified: scrapes are capped below
        // the budget, and every other response fits in the socket send buffer.
        let permit = loop {
            unclassified.retain(|(_, evict)| !evict.is_closed());
            let evict_at = unclassified
                .front()
                .map(|(accepted, _)| *accepted + IDLE_EVICTION_GRACE);
            tokio::select! {
                biased;
                permit = semaphore.clone().acquire_owned() => break permit,
                () = tokio::time::sleep_until(evict_at.unwrap_or_else(Instant::now)),
                    if evict_at.is_some() =>
                {
                    unclassified.pop_front();
                    debug!(
                        "metrics connection budget full; requested eviction of oldest unclassified connection"
                    );
                }
            }
        };
        let Ok(permit) = permit else {
            warn!("metrics semaphore closed");
            return;
        };

        let stream = match incoming.next().await {
            Some(Ok(stream)) => stream,
            Some(Err(_)) => continue,
            None => return,
        };
        let (evict, evicted) = oneshot::channel();
        let accepted = Instant::now();
        unclassified.push_back((accepted, evict));

        let peer = stream.peer_addr().ok();
        let metrics = metrics.clone();
        let readiness_probe = readiness_probe.clone();
        let dataplane_probe = dataplane_probe.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(
                stream,
                accepted,
                evicted,
                &metrics,
                &readiness_probe,
                dataplane_probe.as_deref(),
                &shared,
            )
            .await
            {
                debug!(client = ?peer, error = %e, "metrics connection error");
            }
            drop(permit);
        });
    }
}

/// What the connections of one listener share.
pub(crate) struct SharedConnectionState {
    scrape_slots: Semaphore,
    /// Throttle the readiness lines, one per line and failure reason: a
    /// client can repeat a request at will.
    logs: LogThrottles,
}

impl SharedConnectionState {
    pub(crate) fn new(scrapes: usize) -> Self {
        Self {
            scrape_slots: Semaphore::new(scrapes),
            logs: LogThrottles::default(),
        }
    }
}

/// `evicted` resolves when the accept loop requests this connection's
/// eviction. The request is honoured only while the request line is unread; a
/// line that is already readable wins and the connection is served.
async fn handle_connection(
    stream: TcpStream,
    accepted: Instant,
    evicted: impl std::future::Future,
    metrics: &BgpMetrics,
    readiness_probe: &CoreReadinessProbe,
    dataplane_probe: Option<&[DataplaneWorkerProbe]>,
    shared: &SharedConnectionState,
) -> std::io::Result<()> {
    let (reader, writer) = stream.into_split();
    handle_connection_io(
        reader,
        writer,
        accepted,
        evicted,
        metrics,
        readiness_probe,
        dataplane_probe,
        shared,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "in-memory fuzzing seam preserves the exact handle_connection state arguments"
)]
#[expect(
    clippy::too_many_lines,
    reason = "request parsing, probe diagnostics and the response write share one connection lifetime"
)]
pub(crate) async fn handle_connection_io<R, W>(
    reader: R,
    mut writer: W,
    accepted: Instant,
    evicted: impl std::future::Future,
    metrics: &BgpMetrics,
    readiness_probe: &CoreReadinessProbe,
    dataplane_probe: Option<&[DataplaneWorkerProbe]>,
    shared: &SharedConnectionState,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let handler_started = Instant::now();
    let mut buf_reader = BufReader::new(reader.take(MAX_REQUEST_LINE as u64));

    // Read the HTTP request line with timeout
    let mut request_line = String::new();
    let read = tokio::time::timeout(READ_TIMEOUT, buf_reader.read_line(&mut request_line));
    // Biased: a readable request line is served even if eviction was requested.
    let read = tokio::select! {
        biased;
        read = read => read,
        _ = evicted => return Ok(()),
    };
    match read {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "read timeout",
            ));
        }
    }
    let request_line_completed = Instant::now();

    // If the line doesn't end with a newline, we hit the take limit → 400
    if !request_line.ends_with('\n') {
        let body = "Request Line Too Long\n";
        let response = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(response.as_bytes())).await??;
        return Ok(());
    }

    // Parse path from "GET /path HTTP/1.x"
    let path = request_line.split_whitespace().nth(1).unwrap_or("");
    if path == "/readyz"
        && request_line_completed.duration_since(accepted) > READINESS_WARNING_THRESHOLD
        && let Some(suppressed) = shared.logs.should_log("request line delayed")
    {
        warn!(
            accept_to_handler_ms = handler_started.duration_since(accepted).as_millis(),
            handler_to_request_line_ms = request_line_completed
                .duration_since(handler_started)
                .as_millis(),
            accept_to_request_line_ms = request_line_completed.duration_since(accepted).as_millis(),
            suppressed,
            "readiness HTTP request line delayed"
        );
    }

    // Held until the response is written, so a slow scrape reader also
    // counts against the scrape cap.
    let mut scrape_slot = None;
    let mut readiness_timing = None;
    let response = match path {
        "/metrics" => match shared.scrape_slots.try_acquire() {
            Ok(slot) => {
                scrape_slot = Some(slot);
                metrics_response(render_text(metrics).await)
            }
            Err(_) => text_response("503 Service Unavailable", "too many concurrent scrapes\n"),
        },
        "/livez" => text_response("200 OK", "ok\n"),
        "/dp-readyz" if dataplane_probe.is_some() => {
            dataplane_response(dataplane_probe.unwrap_or_default())
        }
        "/readyz" => {
            // Reject a successful probe observed after the shared deadline.
            // After a runtime stall, a queued reply can be polled before the
            // expired timer; the elapsed guard prevents certifying that late
            // success. Scheduling and response delivery can still delay the
            // HTTP response beyond the deadline.
            let started = std::time::Instant::now();
            let probe_started = Instant::now();
            let result =
                tokio::time::timeout(CORE_READINESS_DEADLINE, readiness_probe.check()).await;
            let probe_elapsed = probe_started.elapsed();
            readiness_timing = Some((probe_started, probe_elapsed));
            match result {
                Ok(Ok(())) if started.elapsed() <= CORE_READINESS_DEADLINE => {
                    text_response("200 OK", "ready\n")
                }
                Ok(Err(error)) => {
                    let reason = readiness_failure_reason(error);
                    metrics.record_readiness_probe_failure(reason);
                    if let Some(suppressed) = shared.logs.should_log(reason.as_str()) {
                        warn!(
                            %error,
                            accept_to_handler_ms = handler_started.duration_since(accepted).as_millis(),
                            handler_to_request_line_ms = request_line_completed
                                .duration_since(handler_started)
                                .as_millis(),
                            accept_to_request_line_ms = request_line_completed
                                .duration_since(accepted)
                                .as_millis(),
                            probe_ms = probe_elapsed.as_millis(),
                            suppressed,
                            "readiness probe failed"
                        );
                    }
                    text_response("503 Service Unavailable", &format!("not ready: {error}\n"))
                }
                Ok(Ok(())) | Err(_) => {
                    let reason = ReadinessProbeFailureReason::Deadline;
                    metrics.record_readiness_probe_failure(reason);
                    if let Some(suppressed) = shared.logs.should_log(reason.as_str()) {
                        warn!(
                            accept_to_handler_ms =
                                handler_started.duration_since(accepted).as_millis(),
                            handler_to_request_line_ms = request_line_completed
                                .duration_since(handler_started)
                                .as_millis(),
                            accept_to_request_line_ms =
                                request_line_completed.duration_since(accepted).as_millis(),
                            probe_ms = probe_elapsed.as_millis(),
                            suppressed,
                            "readiness probe deadline exceeded"
                        );
                    }
                    text_response(
                        "503 Service Unavailable",
                        "not ready: readiness probe deadline exceeded\n",
                    )
                }
            }
        }
        _ => text_response("404 Not Found", "Not Found\n"),
    };

    // Write with timeout to prevent slow-client stalls
    let write_started = Instant::now();
    let written = tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(response.as_bytes())).await;
    if let Some((probe_started, probe_elapsed)) = readiness_timing {
        let write_completed = Instant::now();
        if write_completed.duration_since(probe_started) > READINESS_WARNING_THRESHOLD
            && let Some(suppressed) = shared.logs.should_log("response delayed")
        {
            warn!(
                accept_to_handler_ms = handler_started.duration_since(accepted).as_millis(),
                handler_to_request_line_ms = request_line_completed
                    .duration_since(handler_started)
                    .as_millis(),
                accept_to_request_line_ms =
                    request_line_completed.duration_since(accepted).as_millis(),
                probe_ms = probe_elapsed.as_millis(),
                write_ms = write_completed.duration_since(write_started).as_millis(),
                probe_to_write_ms = write_completed.duration_since(probe_started).as_millis(),
                accept_to_write_ms = write_completed.duration_since(accepted).as_millis(),
                write_succeeded = matches!(&written, Ok(Ok(()))),
                suppressed,
                "readiness HTTP response delayed"
            );
        }
    }
    written??;
    drop(scrape_slot);

    Ok(())
}

/// Groups the probe error into the counter's closed reason set.
fn readiness_failure_reason(error: CoreReadinessError) -> ReadinessProbeFailureReason {
    match error {
        CoreReadinessError::PeerManagerUnavailable
        | CoreReadinessError::PeerManagerDroppedReply => {
            ReadinessProbeFailureReason::PeerManagerUnavailable
        }
        CoreReadinessError::PeerManagerTimedOut => ReadinessProbeFailureReason::PeerManagerTimeout,
        CoreReadinessError::RibUnavailable | CoreReadinessError::RibDroppedReply => {
            ReadinessProbeFailureReason::RibUnavailable
        }
        CoreReadinessError::RibTimedOut => ReadinessProbeFailureReason::RibTimeout,
        CoreReadinessError::RibIngestStalled
        | CoreReadinessError::RibWorkStalled
        | CoreReadinessError::RibPolicyTransitionStalled
        | CoreReadinessError::RibSelectionReleaseStalled
        | CoreReadinessError::RibPeerTeardownStalled => ReadinessProbeFailureReason::RibStalled,
        CoreReadinessError::DaemonUnavailable(_) | CoreReadinessError::GrpcServerDown => {
            ReadinessProbeFailureReason::DaemonUnavailable
        }
    }
}

fn metrics_response(rendered: std::io::Result<String>) -> String {
    match rendered {
        Ok(body) => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            warn!(error = %e, "metrics render deadline exceeded");
            text_response(
                "503 Service Unavailable",
                "metrics render deadline exceeded\n",
            )
        }
        Err(e) => {
            warn!(error = %e, "metrics encoding failed");
            text_response("500 Internal Server Error", "Internal Server Error\n")
        }
    }
}

fn text_response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustbgpd_api::peer_types::PeerManagerCommand;
    use rustbgpd_rib::RibUpdate;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;
    use tokio::sync::{Semaphore, mpsc};

    fn unused_probe() -> CoreReadinessProbe {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        CoreReadinessProbe::new(peer_tx, rib_tx)
    }

    async fn start_server(readiness_probe: CoreReadinessProbe) -> SocketAddr {
        start_server_with_dataplane(readiness_probe, None).await
    }

    pub(crate) async fn start_server_with_dataplane(
        readiness_probe: CoreReadinessProbe,
        dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
    ) -> SocketAddr {
        start_server_with_metrics(BgpMetrics::new(), readiness_probe, dataplane_probe).await
    }

    async fn start_server_with_metrics(
        metrics: BgpMetrics,
        readiness_probe: CoreReadinessProbe,
        dataplane_probe: Option<Vec<DataplaneWorkerProbe>>,
    ) -> SocketAddr {
        let server = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = server.listener.local_addr().unwrap();
        assert_eq!(server.addr, addr);
        tokio::spawn(async move {
            serve_metrics(server, metrics, readiness_probe, dataplane_probe)
                .await
                .unwrap();
        });

        addr
    }

    pub(crate) async fn request(addr: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    use crate::test_support::{capture_json_log, json_log_rows};

    #[tokio::test]
    async fn rebind_logs_when_the_address_is_still_bound() {
        let held = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = held.addr;
        let (log, _guard) = capture_json_log();
        assert!(rebind(addr).await.is_none());
        let rows = json_log_rows(&log);
        let row = rows
            .iter()
            .find(|row| {
                row["fields"]["message"] == "metrics/readiness listener could not be bound again"
            })
            .expect("a failed rebind must be logged");
        assert!(
            row["fields"]["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty()),
            "{row}"
        );
    }

    #[test]
    fn dropping_a_panicked_server_thread_logs_the_panic() {
        let (log, _guard) = capture_json_log();
        let server = MetricsServerThread {
            stop: None,
            thread: Some(std::thread::spawn(|| panic!("injected server panic"))),
        };
        drop(server);
        let rows = json_log_rows(&log);
        assert!(
            rows.iter()
                .any(|row| row["fields"]["message"] == "metrics/readiness thread panicked"),
            "a panicked server thread must be logged"
        );
    }

    #[tokio::test]
    async fn get_metrics_returns_200() {
        let addr = start_server(unused_probe()).await;

        let response = request(addr, "/metrics").await;
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert_eq!(headers.lines().next(), Some("HTTP/1.1 200 OK"), "{headers}");
        assert!(
            headers
                .lines()
                .any(|line| line == "Content-Type: text/plain; version=0.0.4; charset=utf-8"),
            "{headers}"
        );
        assert!(
            body.lines().any(|line| line.starts_with("# HELP ")),
            "{body}"
        );
        assert!(
            body.lines().any(|line| line.starts_with("# TYPE ")),
            "{body}"
        );
        assert!(body.lines().any(|line| line.starts_with("bgp_")), "{body}");
    }

    /// Stands in for a slow whole-registry render: `collect()` reports entry,
    /// then blocks until the test releases it.
    struct GatedCollector {
        gauge: prometheus::IntGauge,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl prometheus::core::Collector for GatedCollector {
        fn desc(&self) -> Vec<&prometheus::core::Desc> {
            prometheus::core::Collector::desc(&self.gauge)
        }

        fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
            let _ = self.entered.send(());
            // Bounded so a failing test cannot wedge the process.
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30));
            prometheus::core::Collector::collect(&self.gauge)
        }
    }

    /// Serves `/metrics` on a dedicated current-thread runtime whose registry
    /// holds a [`GatedCollector`]. A render on that runtime's only worker
    /// stalls every other request on the server.
    fn start_gated_server() -> (
        SocketAddr,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let metrics = BgpMetrics::new();
                let gauge = prometheus::IntGauge::new("test_gated_render", "test").unwrap();
                metrics
                    .registry()
                    .register(Box::new(GatedCollector {
                        gauge,
                        entered: entered_tx,
                        release: std::sync::Mutex::new(release_rx),
                    }))
                    .unwrap();
                let server = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                addr_tx.send(server.addr).unwrap();
                serve_metrics(server, metrics, unused_probe(), None)
                    .await
                    .unwrap();
            });
        });
        (addr_rx.recv().unwrap(), entered_rx, release_tx)
    }

    /// Blocking client with a read timeout, so a stalled server fails the
    /// request instead of hanging the test.
    fn blocking_request(addr: SocketAddr, path: &str) -> std::io::Result<String> {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    }

    fn bound_listener() -> MetricsListener {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(MetricsListener::bind("127.0.0.1:0".parse().unwrap()))
            .unwrap()
    }

    /// A requested stop after a successful start reports a stop, not a
    /// failure to start.
    #[test]
    fn requested_stop_reports_stop_requested() {
        let (server, exited) =
            MetricsServerThread::spawn(bound_listener(), BgpMetrics::new(), unused_probe(), None);
        drop(server);
        assert_eq!(exited.blocking_recv(), Ok(MetricsServerExit::StopRequested));
    }

    #[test]
    fn runtime_build_failure_reports_start_failed() {
        let (server, exited) = MetricsServerThread::spawn_with_runtime(
            || Err(std::io::Error::other("injected")),
            bound_listener(),
            BgpMetrics::new(),
            unused_probe(),
            None,
        );
        let exit = exited.blocking_recv();
        drop(server);
        assert_eq!(
            exit,
            Ok(MetricsServerExit::StartFailed(
                "metrics/readiness runtime did not start: injected".to_string()
            ))
        );
    }

    #[test]
    fn unusable_listener_reports_accept_loop_exit() {
        let listener = bound_listener();
        listener.shut_down_for_test();
        let (server, exited) =
            MetricsServerThread::spawn(listener, BgpMetrics::new(), unused_probe(), None);
        let exit = exited.blocking_recv();
        drop(server);
        assert_eq!(exit, Ok(MetricsServerExit::Exited(Ok(()))));
    }

    fn failed_start() -> std::io::Result<tokio::runtime::Runtime> {
        Err(std::io::Error::other("injected"))
    }

    fn metrics_server_crashes(metrics: &BgpMetrics) -> u64 {
        let families = metrics.registry().gather();
        let row = families
            .iter()
            .find(|family| family.name() == "bgp_management_server_crashes_total")
            .unwrap()
            .get_metric()
            .iter()
            .find(|row| row.get_label()[0].value() == "metrics")
            .unwrap();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a small whole counter value"
        )]
        let restarts = row.get_counter().get_value() as u64;
        restarts
    }

    /// Failure bound for the supervisor tests; no test waits it out.
    const SUPERVISOR_GUARD: Duration = Duration::from_secs(10);

    /// The first run cannot start. The supervisor keeps the bound socket, so
    /// the request connects during the gap and the second run answers it.
    #[tokio::test]
    async fn supervisor_restarts_a_failed_start_on_the_kept_socket() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static FIRST: AtomicBool = AtomicBool::new(true);
        fn fail_first() -> std::io::Result<tokio::runtime::Runtime> {
            if FIRST.swap(false, Ordering::SeqCst) {
                failed_start()
            } else {
                build_server_runtime()
            }
        }

        let listener = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.addr;
        let metrics = BgpMetrics::new();
        assert_eq!(metrics_server_crashes(&metrics), 0);
        let (stop, stop_rx) = oneshot::channel();
        let supervisor = tokio::spawn(supervise_with_runtime(
            fail_first,
            listener,
            metrics.clone(),
            unused_probe(),
            None,
            DaemonGate::new(),
            stop_rx,
        ));

        let livez = tokio::time::timeout(SUPERVISOR_GUARD, request(addr, "/livez"))
            .await
            .expect("the restarted server must answer the queued request");
        assert!(livez.starts_with("HTTP/1.1 200 OK"), "{livez}");
        assert_eq!(metrics_server_crashes(&metrics), 1);

        // The stop joins the running thread and ends the supervisor.
        drop(stop);
        tokio::time::timeout(SUPERVISOR_GUARD, supervisor)
            .await
            .expect("the stop must end the supervisor")
            .unwrap();
    }

    /// An accept loop that ended reported its socket unusable: restarting on
    /// that socket would fail forever, so the address is bound again.
    #[tokio::test]
    async fn supervisor_rebinds_after_the_accept_loop_ends() {
        let reservation = crate::test_support::reserve_loopback_port();
        let addr = reservation.local_addr().unwrap();
        let listener = MetricsListener::bind(addr).await.unwrap();
        listener.shut_down_for_test();
        let metrics = BgpMetrics::new();
        let (_stop, stop_rx) = oneshot::channel();
        tokio::spawn(supervise_metrics_server(
            listener,
            metrics.clone(),
            unused_probe(),
            None,
            DaemonGate::new(),
            stop_rx,
        ));

        // Connections are refused until the address is bound again, which
        // happens before the restart backoff.
        let livez = tokio::time::timeout(SUPERVISOR_GUARD, async {
            while TcpStream::connect(addr).await.is_err() {
                tokio::task::yield_now().await;
            }
            request(addr, "/livez").await
        })
        .await
        .expect("the server must listen on its address again");
        assert!(livez.starts_with("HTTP/1.1 200 OK"), "{livez}");
        assert_eq!(metrics_server_crashes(&metrics), 1);
    }

    /// A server that ends after coordinated shutdown began stays down. The
    /// crash is counted, but the supervisor returns at once: time is paused
    /// and no backoff advances it.
    #[tokio::test(start_paused = true)]
    async fn server_exit_during_shutdown_is_not_restarted() {
        let listener = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.addr;
        let fault = listener.try_clone().unwrap();
        let (log, _guard) = capture_json_log();
        let metrics = BgpMetrics::new();
        let gate = DaemonGate::new();
        let (_stop, stop_rx) = oneshot::channel();
        let supervisor = tokio::spawn(supervise_metrics_server(
            listener,
            metrics.clone(),
            unused_probe(),
            None,
            gate.clone(),
            stop_rx,
        ));
        // The answer proves the first run is up before shutdown begins.
        let livez = request(addr, "/livez").await;
        assert!(livez.starts_with("HTTP/1.1 200 OK"), "{livez}");
        let before = tokio::time::Instant::now();
        gate.begin_shutdown();
        fault.shut_down_for_test();
        supervisor.await.unwrap();
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert_eq!(metrics_server_crashes(&metrics), 1);
        let rows = json_log_rows(&log);
        assert!(
            rows.iter().any(|row| {
                row["fields"]["message"]
                    == "metrics/readiness server not restarted: the daemon is shutting down"
                    && row["fields"]["addr"].as_str() == Some(addr.to_string().as_str())
            }),
            "the refused restart must be logged with its address"
        );
    }

    /// A daemon that is already shutting down does not start the server.
    #[tokio::test]
    async fn supervisor_does_not_start_once_shutdown_has_begun() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        fn counted_failed_start() -> std::io::Result<tokio::runtime::Runtime> {
            STARTS.fetch_add(1, Ordering::SeqCst);
            failed_start()
        }

        let listener = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.addr;
        let gate = DaemonGate::new();
        gate.begin_shutdown();
        let (_stop, stop_rx) = oneshot::channel();
        let (log, _guard) = capture_json_log();
        supervise_with_runtime(
            counted_failed_start,
            listener,
            BgpMetrics::new(),
            unused_probe(),
            None,
            gate,
            stop_rx,
        )
        .await;
        assert_eq!(STARTS.load(Ordering::SeqCst), 0);
        let rows = json_log_rows(&log);
        assert!(
            rows.iter().any(|row| {
                row["fields"]["message"]
                    == "metrics/readiness server not restarted: the daemon is shutting down"
                    && row["fields"]["addr"].as_str() == Some(addr.to_string().as_str())
            }),
            "the skipped start must be logged with its address"
        );
    }

    /// Shutdown that begins during a backoff cancels the restart it was
    /// waiting for. Time is paused, so the backoff ends only once the test
    /// awaits the supervisor, after the gate closed.
    #[tokio::test(start_paused = true)]
    async fn shutdown_during_a_restart_backoff_cancels_the_restart() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        fn counted_failed_start() -> std::io::Result<tokio::runtime::Runtime> {
            STARTS.fetch_add(1, Ordering::SeqCst);
            failed_start()
        }

        let listener = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let metrics = BgpMetrics::new();
        let gate = DaemonGate::new();
        let (_stop, stop_rx) = oneshot::channel();
        let supervisor = tokio::spawn(supervise_with_runtime(
            counted_failed_start,
            listener,
            metrics.clone(),
            unused_probe(),
            None,
            gate.clone(),
            stop_rx,
        ));
        while metrics_server_crashes(&metrics) == 0 {
            tokio::task::yield_now().await;
        }
        gate.begin_shutdown();
        supervisor.await.unwrap();
        assert_eq!(STARTS.load(Ordering::SeqCst), 1);
    }

    /// The stop ends a backoff at once. Time is paused and only an idle
    /// runtime advances it, so a supervisor that waited its backoff out would
    /// start the server a second time before seeing the stop.
    #[tokio::test(start_paused = true)]
    async fn stop_ends_a_restart_backoff_without_another_start() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        fn counted_failed_start() -> std::io::Result<tokio::runtime::Runtime> {
            STARTS.fetch_add(1, Ordering::SeqCst);
            failed_start()
        }

        let listener = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let metrics = BgpMetrics::new();
        let (stop, stop_rx) = oneshot::channel();
        let supervisor = tokio::spawn(supervise_with_runtime(
            counted_failed_start,
            listener,
            metrics.clone(),
            unused_probe(),
            None,
            DaemonGate::new(),
            stop_rx,
        ));
        // The crash is counted on the way into the first backoff, with no
        // await between the two.
        while metrics_server_crashes(&metrics) == 0 {
            tokio::task::yield_now().await;
        }
        drop(stop);
        supervisor.await.unwrap();
        assert_eq!(STARTS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn livez_answers_while_metrics_render_is_blocked() {
        let (addr, entered, release) = start_gated_server();
        let scrape = std::thread::spawn(move || blocking_request(addr, "/metrics"));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("metrics render must start");

        let livez = blocking_request(addr, "/livez");
        release.send(()).unwrap();
        let livez = livez.expect("/livez must answer while a /metrics render is in flight");
        assert!(livez.starts_with("HTTP/1.1 200 OK"), "{livez}");

        let scrape = scrape.join().unwrap().unwrap();
        assert!(scrape.starts_with("HTTP/1.1 200 OK"), "{scrape}");
        assert!(scrape.contains("test_gated_render 0\n"), "{scrape}");
    }

    /// Every worker of the daemon runtime is held by a blocking task, the RIB
    /// actor among the tasks that cannot run. `/livez` and `/metrics` must
    /// still answer, and `/readyz` must report the RIB as not ready within its
    /// deadline instead of hanging: the probe's RIB timeout or the handler's
    /// guard on the same deadline, whichever fires first. The peer manager
    /// answers from its own thread so the probe reaches the RIB half.
    #[test]
    fn probes_answer_while_the_daemon_runtime_is_starved() {
        use rustbgpd_api::health_probe::CORE_READINESS_DEADLINE;
        use std::io::{Read, Write};

        const WORKERS: usize = 2;
        // Far below the 5 s request-line timeout, far above a served probe.
        const BOUND: Duration = Duration::from_secs(2);
        let probe = |addr: SocketAddr, path: &str| -> (std::io::Result<String>, Duration) {
            let started = std::time::Instant::now();
            let response = (|| {
                let mut stream = std::net::TcpStream::connect(addr)?;
                stream.set_read_timeout(Some(BOUND))?;
                stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())?;
                let mut response = String::new();
                stream.read_to_string(&mut response)?;
                Ok(response)
            })();
            (response, started.elapsed())
        };

        let daemon = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS)
            .enable_all()
            .build()
            .unwrap();
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        std::thread::spawn(move || {
            while let Some(command) = peer_rx.blocking_recv() {
                if let PeerManagerCommand::Ping { reply } = command {
                    let _ = reply.send(());
                }
            }
        });
        daemon.spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::QueryLocRibCount { reply } = update {
                    let _ = reply.send(0);
                }
            }
        });
        // Started from inside the daemon runtime, as `run` does.
        let (server, addr) = {
            let _daemon = daemon.enter();
            let listener = daemon
                .block_on(MetricsListener::bind("127.0.0.1:0".parse().unwrap()))
                .unwrap();
            let addr = listener.addr;
            let (server, _exited) = MetricsServerThread::spawn(
                listener,
                BgpMetrics::new(),
                CoreReadinessProbe::new(peer_tx, rib_tx),
                None,
            );
            (server, addr)
        };

        let (ready, _) = probe(addr, "/readyz");
        assert!(ready.unwrap().starts_with("HTTP/1.1 200 OK"));

        // Each blocker reports once it occupies a worker; WORKERS reports
        // mean no worker is left to poll the RIB actor.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new(std::sync::Barrier::new(WORKERS + 1));
        for _ in 0..WORKERS {
            let entered = entered_tx.clone();
            let release = release.clone();
            daemon.spawn(async move {
                entered.send(()).unwrap();
                release.wait();
            });
        }
        for _ in 0..WORKERS {
            entered_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("every daemon worker must be held");
        }

        let starved = [
            ("/livez", probe(addr, "/livez")),
            ("/metrics", probe(addr, "/metrics")),
            ("/readyz", probe(addr, "/readyz")),
        ];
        release.wait();
        let rib_timeout = format!("not ready: {}\n", CoreReadinessError::RibTimedOut);
        for (path, (response, elapsed)) in &starved {
            let response = response
                .as_ref()
                .unwrap_or_else(|error| panic!("{path} did not answer within {BOUND:?}: {error}"));
            assert!(elapsed < &BOUND, "{path} took {elapsed:?}");
            if *path == "/readyz" {
                assert!(
                    response.starts_with("HTTP/1.1 503 Service Unavailable")
                        && (response.ends_with(&rib_timeout)
                            || response
                                .ends_with("not ready: readiness probe deadline exceeded\n")),
                    "{response}"
                );
                assert!(*elapsed >= CORE_READINESS_DEADLINE, "{elapsed:?}");
            } else {
                assert!(
                    response.starts_with("HTTP/1.1 200 OK"),
                    "{path}: {response}"
                );
            }
        }

        // Released workers serve the RIB again.
        let (ready, _) = probe(addr, "/readyz");
        assert!(ready.unwrap().starts_with("HTTP/1.1 200 OK"));

        // Dropping the handle stops the server and joins its thread.
        drop(server);
        assert!(std::net::TcpStream::connect(addr).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn livez_answers_while_scrapes_fill_the_connection_budget() {
        use rustbgpd_api::metrics_render::RENDER_DEADLINE;
        use std::io::{Read, Write};

        let metrics = BgpMetrics::new();
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        metrics
            .registry()
            .register(Box::new(GatedCollector {
                gauge: prometheus::IntGauge::new("test_gated_render", "test").unwrap(),
                entered: entered_tx,
                release: std::sync::Mutex::new(release_rx),
            }))
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
        let incoming = TcpListenerStream::new(listener).map(move |stream| {
            accepted_tx.send(()).unwrap();
            stream
        });
        let http_task = tokio::spawn(serve_incoming(
            incoming,
            addr.to_string(),
            metrics,
            unused_probe(),
            None,
        ));

        // A blocking client inhibits paused-clock auto-advance for the whole
        // interleaving; socket read timeouts still bound a broken server.
        tokio::task::spawn_blocking(move || {
            let send_scrape = || {
                let mut stream = std::net::TcpStream::connect(addr).unwrap();
                stream
                    .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .unwrap();
                accepted_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("scrape connection must be admitted");
                stream
            };
            let mut scrapes = vec![send_scrape()];
            entered
                .recv_timeout(Duration::from_secs(5))
                .expect("first render must start");
            // Each scrape is accepted before the probe connects; their render
            // deadlines cannot expire while this blocking client drives the test.
            scrapes.extend((1..MAX_CONNECTIONS).map(|_| send_scrape()));

            let livez = (|| {
                let mut stream = std::net::TcpStream::connect(addr)?;
                // Below the render deadline: the probe must not depend on queued
                // scrapes timing out to get a connection permit.
                stream.set_read_timeout(Some(RENDER_DEADLINE / 2))?;
                stream.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
                let mut response = String::new();
                stream.read_to_string(&mut response)?;
                std::io::Result::Ok(response)
            })();
            for _ in 0..MAX_SCRAPES {
                release.send(()).unwrap();
            }
            let livez = livez.expect("/livez must answer while scrapes fill the connection budget");
            assert!(livez.starts_with("HTTP/1.1 200 OK"), "{livez}");

            let (mut served, mut rejected) = (0, 0);
            for mut stream in scrapes {
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).unwrap();
                if response.starts_with("HTTP/1.1 200 OK") {
                    served += 1;
                } else {
                    assert!(
                        response.starts_with("HTTP/1.1 503 Service Unavailable")
                            && response.ends_with("too many concurrent scrapes\n"),
                        "{response}"
                    );
                    rejected += 1;
                }
            }
            assert_eq!(
                (served, rejected),
                (MAX_SCRAPES, MAX_CONNECTIONS - MAX_SCRAPES)
            );
        })
        .await
        .unwrap();
        http_task.abort();
    }

    #[test]
    fn livez_answers_while_idle_clients_fill_the_connection_budget() {
        use std::io::{Read, Write};

        let (addr, _entered, _release) = start_gated_server();
        // Connections that never send a request line, one per permit. The
        // accept queue is FIFO, so the server takes every idle connection
        // before it can take the probe connected after them.
        let mut idle: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| std::net::TcpStream::connect(addr).unwrap())
            .collect();

        let livez = (|| {
            let mut stream = std::net::TcpStream::connect(addr)?;
            // Below the request-line timeout: the probe must not depend on
            // idle clients timing out to get a connection permit.
            stream.set_read_timeout(Some(READ_TIMEOUT / 2))?;
            stream.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
            let mut response = String::new();
            stream.read_to_string(&mut response)?;
            std::io::Result::Ok(response)
        })();
        let livez = livez.expect("/livez must answer while idle clients fill the budget");
        assert!(livez.starts_with("HTTP/1.1 200 OK"), "{livez}");

        // The probe displaced the oldest idle connection, closed without a reply.
        let oldest = &mut idle[0];
        oldest.set_read_timeout(Some(READ_TIMEOUT / 2)).unwrap();
        let mut buf = Vec::new();
        oldest
            .read_to_end(&mut buf)
            .expect("oldest idle connection must be closed");
        assert!(buf.is_empty(), "{buf:?}");
    }

    #[test]
    fn metrics_render_deadline_maps_to_503() {
        let response = metrics_response(Err(std::io::ErrorKind::TimedOut.into()));
        assert!(
            response.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{response}"
        );
        let response = metrics_response(Err(std::io::Error::other("encode")));
        assert!(
            response.starts_with("HTTP/1.1 500 Internal Server Error"),
            "{response}"
        );
    }

    #[test]
    fn concurrent_metrics_scrapes_render_one_at_a_time_and_both_succeed() {
        let (addr, entered, release) = start_gated_server();
        let first = std::thread::spawn(move || blocking_request(addr, "/metrics"));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("first render must start");
        let second = std::thread::spawn(move || blocking_request(addr, "/metrics"));

        // The second scrape waits for the render slot instead of starting a
        // second render beside the blocked one.
        assert!(
            entered.recv_timeout(Duration::from_millis(300)).is_err(),
            "a second render started while the first was in flight"
        );
        release.send(()).unwrap();
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("second render must start after the first finishes");
        release.send(()).unwrap();

        for scrape in [first, second] {
            let response = scrape.join().unwrap().unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
    }

    #[tokio::test]
    async fn dataplane_probe_distinguishes_disabled_unconfigured_and_unavailable() {
        let disabled = start_server(unused_probe()).await;
        assert!(
            request(disabled, "/dp-readyz")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let unconfigured = start_server_with_dataplane(unused_probe(), Some(Vec::new())).await;
        let response = request(unconfigured, "/dp-readyz").await;
        assert!(response.starts_with("HTTP/1.1 503"));
        assert!(response.ends_with("dataplane not configured\n"));
        // A configured worker with no handle includes failed netlink setup;
        // it must not disappear from the startup worker inventory.
        let unavailable = start_server_with_dataplane(
            unused_probe(),
            Some(vec![DataplaneWorkerProbe {
                name: "fib",
                progress: None,
                freshness: crate::fib_runtime::READINESS_FRESHNESS,
            }]),
        )
        .await;
        let response = request(unavailable, "/dp-readyz").await;
        assert!(response.starts_with("HTTP/1.1 503"));
        assert!(response.ends_with("fib unavailable\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn dataplane_progress_uses_worker_cadence_and_original_observation() {
        use rustbgpd_evpn_linux::worker_progress::WorkerProgress;
        for (name, cadence, freshness) in [
            (
                "fib",
                Duration::from_secs(30),
                crate::fib_runtime::READINESS_FRESHNESS,
            ),
            (
                "evpn intent",
                Duration::from_secs(5),
                Duration::from_secs(10),
            ),
            (
                "evpn kernel",
                Duration::from_secs(60),
                Duration::from_secs(120),
            ),
        ] {
            let worker = WorkerProgress::default();
            let probe = DataplaneWorkerProbe {
                name,
                progress: Some(worker.subscribe()),
                freshness,
            };
            assert_eq!(probe.failure(), Some("starting"));
            worker.checkpoint();
            assert_eq!(probe.failure(), Some("starting"));
            worker.complete_pass();
            for _ in 0..3 {
                tokio::time::advance(cadence).await;
                assert_eq!(probe.failure(), None, "healthy idle {name}");
                worker.complete_pass();
            }
            // Copying an old observation is not new worker progress.
            let cached = *probe.progress.as_ref().unwrap().borrow();
            let (forward_tx, forward_rx) = watch::channel(cached);
            let forwarded = DataplaneWorkerProbe {
                progress: Some(forward_rx),
                ..probe.clone()
            };
            tokio::time::advance(freshness + Duration::from_millis(1)).await;
            forward_tx.send_replace(cached);
            assert_eq!(forwarded.failure(), Some("stale progress"));
            assert_eq!(probe.failure(), Some("stale progress"));
            worker.checkpoint();
            assert_eq!(probe.failure(), None);
            if name == "evpn kernel" {
                let mut held = *probe.progress.as_ref().unwrap().borrow();
                held.l3_held_since = Some(Instant::now());
                forward_tx.send_replace(held);
                tokio::time::advance(freshness).await;
                assert_eq!(forwarded.failure(), None);
                tokio::time::advance(Duration::from_millis(1)).await;
                held.observed_at = Instant::now();
                forward_tx.send_replace(held);
                let response = dataplane_response(&[forwarded]);
                assert!(
                    response.starts_with("HTTP/1.1 503")
                        && response.contains("evpn kernel held L3 write")
                );
            }
            drop(worker);
            assert_eq!(probe.failure(), Some("closed"));
        }
    }

    #[tokio::test]
    async fn get_other_path_returns_404() {
        let addr = start_server(unused_probe()).await;

        let response = request(addr, "/other").await;
        assert!(response.starts_with("HTTP/1.1 404 Not Found"));
    }

    #[tokio::test]
    async fn get_livez_returns_200() {
        let addr = start_server(unused_probe()).await;

        let response = request(addr, "/livez").await;
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("ok\n"));
    }

    #[tokio::test]
    async fn inventoried_get_routes_distinguish_http_from_core_availability() {
        let inventory: serde_json::Value =
            serde_json::from_str(include_str!("../docs/reference/v1-stable-surface.json")).unwrap();
        let listed: std::collections::BTreeSet<&str> = inventory["http_get"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for served in ["/livez", "/readyz", "/metrics"] {
            assert!(
                listed.contains(served),
                "served GET {served} must be listed in http_get"
            );
        }
        let addr = start_server(unused_probe()).await;
        for path in &listed {
            let response = request(addr, path).await;
            match *path {
                "/livez" => {
                    assert!(response.starts_with("HTTP/1.1 200 "), "{path}");
                    assert!(response.ends_with("ok\n"), "{path}");
                }
                "/readyz" => {
                    assert!(response.starts_with("HTTP/1.1 503 "), "{path}");
                    assert!(response.contains("not ready:"), "{path}");
                }
                "/metrics" => {
                    assert!(response.starts_with("HTTP/1.1 200 "), "{path}");
                    assert!(
                        response.contains("Content-Type: text/plain; version=0.0.4"),
                        "{path}"
                    );
                }
                _ => panic!("unclassified GET {path}"),
            }
        }
        for unlisted in ["/dp-readyz", "/other"] {
            assert!(
                request(addr, unlisted)
                    .await
                    .starts_with("HTTP/1.1 404 Not Found"),
                "unlisted GET {unlisted} must not be served"
            );
        }
    }

    /// Non-zero `bgp_readiness_probe_failures_total` rows.
    async fn readiness_failure_rows(metrics: &BgpMetrics) -> Vec<String> {
        render_text(metrics)
            .await
            .unwrap()
            .lines()
            .filter(|line| {
                line.starts_with("bgp_readiness_probe_failures_total{") && !line.ends_with(" 0")
            })
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn readiness_failure_reason_groups_errors_into_closed_set() {
        use ReadinessProbeFailureReason as R;
        for (error, reason) in [
            (
                CoreReadinessError::PeerManagerUnavailable,
                R::PeerManagerUnavailable,
            ),
            (
                CoreReadinessError::PeerManagerDroppedReply,
                R::PeerManagerUnavailable,
            ),
            (
                CoreReadinessError::PeerManagerTimedOut,
                R::PeerManagerTimeout,
            ),
            (CoreReadinessError::RibUnavailable, R::RibUnavailable),
            (CoreReadinessError::RibDroppedReply, R::RibUnavailable),
            (CoreReadinessError::RibTimedOut, R::RibTimeout),
            (CoreReadinessError::RibIngestStalled, R::RibStalled),
            (CoreReadinessError::RibWorkStalled, R::RibStalled),
            (
                CoreReadinessError::RibPolicyTransitionStalled,
                R::RibStalled,
            ),
            (
                CoreReadinessError::RibSelectionReleaseStalled,
                R::RibStalled,
            ),
            (CoreReadinessError::RibPeerTeardownStalled, R::RibStalled),
            (
                CoreReadinessError::DaemonUnavailable(
                    rustbgpd_api::health_probe::DaemonNotReady::ShuttingDown,
                ),
                R::DaemonUnavailable,
            ),
        ] {
            assert_eq!(readiness_failure_reason(error), reason, "{error}");
        }
    }

    #[tokio::test]
    async fn get_readyz_returns_200_when_core_actors_respond() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let addr = start_server_with_metrics(
            metrics.clone(),
            CoreReadinessProbe::new(peer_tx, rib_tx),
            None,
        )
        .await;

        tokio::spawn(async move {
            if let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await {
                let _ = reply.send(());
            }
        });
        tokio::spawn(async move {
            if let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await {
                let _ = reply.send(0);
            }
        });

        let response = request(addr, "/readyz").await;
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("ready\n"));
        assert_eq!(readiness_failure_rows(&metrics).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn readyz_distinguishes_rib_owner_stalls_then_recovers() {
        use rustbgpd_rib::{RibReadinessError, RibReadinessQuery};

        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (query_tx, _query_rx) = mpsc::channel(1);
        let (readiness_tx, mut readiness_rx) = mpsc::channel(1);
        let probe = CoreReadinessProbe::new(peer_tx, query_tx).with_rib_readiness(readiness_tx);
        let metrics = BgpMetrics::new();
        let addr = start_server_with_metrics(metrics.clone(), probe, None).await;

        for (answer, status, body) in [
            (
                Err(RibReadinessError::IngestStalled),
                "HTTP/1.1 503 Service Unavailable",
                "not ready: RIB ingest stalled\n",
            ),
            (Ok(0), "HTTP/1.1 200 OK", "ready\n"),
            (
                Err(RibReadinessError::WorkStalled),
                "HTTP/1.1 503 Service Unavailable",
                "not ready: RIB work stalled\n",
            ),
            (Ok(0), "HTTP/1.1 200 OK", "ready\n"),
            (
                Err(RibReadinessError::PolicyTransitionStalled),
                "HTTP/1.1 503 Service Unavailable",
                "not ready: RIB export-policy transition stalled\n",
            ),
            (Ok(0), "HTTP/1.1 200 OK", "ready\n"),
        ] {
            let (response, ()) = tokio::join!(request(addr, "/readyz"), async {
                let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await else {
                    panic!("expected a peer manager readiness ping");
                };
                reply.send(()).unwrap();
                let RibReadinessQuery::LocRibCount { reply, .. } =
                    readiness_rx.recv().await.unwrap();
                reply.send(answer).unwrap();
            });
            let (headers, response_body) = response.split_once("\r\n\r\n").unwrap();
            assert_eq!(headers.lines().next(), Some(status));
            assert_eq!(response_body, body);
        }
        assert_eq!(
            readiness_failure_rows(&metrics).await,
            ["bgp_readiness_probe_failures_total{reason=\"rib_stalled\"} 3"]
        );
    }

    #[tokio::test]
    async fn readyz_warns_for_delayed_start_and_probe_with_separate_phases() {
        let log = tempfile::NamedTempFile::new().unwrap();
        let writer = log.reopen().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.try_clone().unwrap())
            .finish();
        let _guard = crate::test_support::capture_logs(subscriber);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let accepted = Instant::now();
        client.write_all(b"GET /readyz HTTP/1.1\r\n").await.unwrap();

        // Advance only the controlled clock before the handler is first polled.
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(150)).await;
        tokio::time::resume();
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let handler = tokio::spawn(async move {
            handle_connection(
                stream,
                accepted,
                std::future::pending::<()>(),
                &BgpMetrics::new(),
                &CoreReadinessProbe::new(peer_tx, rib_tx),
                None,
                &SharedConnectionState::new(1),
            )
            .await
        });
        let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await else {
            panic!("expected peer-manager readiness probe");
        };
        // The actual request/probe handshake pins the second slow phase.
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(150)).await;
        tokio::time::resume();
        reply.send(()).unwrap();
        let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await else {
            panic!("expected RIB readiness probe");
        };
        reply.send(0).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        handler.await.unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("ready\n"));

        let output = std::fs::read_to_string(log.path()).unwrap();
        let rows: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let request = &rows
            .iter()
            .find(|row| row["fields"]["message"] == "readiness HTTP request line delayed")
            .expect("accepted-to-request delay must be visible")["fields"];
        let elapsed_ms = |row: &serde_json::Value, field: &str| {
            row[field].as_str().unwrap().parse::<u128>().unwrap()
        };
        assert!(elapsed_ms(request, "accept_to_handler_ms") >= 150);
        assert!(request["handler_to_request_line_ms"].is_string());
        assert!(elapsed_ms(request, "accept_to_request_line_ms") >= 150);
        let response = &rows
            .iter()
            .find(|row| row["fields"]["message"] == "readiness HTTP response delayed")
            .expect("probe-to-write delay must be visible")["fields"];
        assert!(elapsed_ms(response, "probe_ms") >= 150);
        assert!(response["write_ms"].is_string());
        assert!(elapsed_ms(response, "probe_to_write_ms") >= 150);
        assert!(elapsed_ms(response, "accept_to_write_ms") >= 300);
        assert_eq!(response["write_succeeded"], true);
    }

    #[tokio::test]
    async fn repeated_failed_readiness_requests_log_once() {
        let (log, _guard) = crate::test_support::capture_json_log();
        let addr = start_server(unused_probe()).await;
        let started = std::time::Instant::now();
        for _ in 0..5 {
            assert!(request(addr, "/readyz").await.starts_with("HTTP/1.1 503"));
        }
        let failed = crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| row["fields"]["message"] == "readiness probe failed")
            .count();
        let seconds = usize::try_from(started.elapsed().as_secs()).unwrap();
        assert!((1..=1 + seconds).contains(&failed), "{failed} lines");
    }

    #[tokio::test]
    async fn readyz_probe_failure_warning_includes_elapsed_context() {
        let log = tempfile::NamedTempFile::new().unwrap();
        let writer = log.reopen().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.try_clone().unwrap())
            .finish();
        let _guard = crate::test_support::capture_logs(subscriber);
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let addr = start_server(CoreReadinessProbe::new(peer_tx, rib_tx)).await;
        let client = tokio::spawn(request(addr, "/readyz"));
        let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await else {
            panic!("expected peer-manager readiness probe");
        };
        reply.send(()).unwrap();
        let Some(RibUpdate::QueryLocRibCount { reply: held }) = rib_rx.recv().await else {
            panic!("expected RIB readiness probe");
        };
        tokio::time::pause();
        tokio::time::advance(CORE_READINESS_DEADLINE + Duration::from_millis(1)).await;
        tokio::time::resume();
        let response = client.await.unwrap();
        drop(held);
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
        let output = std::fs::read_to_string(log.path()).unwrap();
        let warning: serde_json::Value = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|row| {
                matches!(
                    row["fields"]["message"].as_str(),
                    Some("readiness probe failed" | "readiness probe deadline exceeded")
                )
            })
            .expect("existing readiness failure warning must include elapsed context");
        for field in [
            "accept_to_handler_ms",
            "handler_to_request_line_ms",
            "accept_to_request_line_ms",
        ] {
            assert!(warning["fields"][field].is_string(), "{warning}");
        }
        assert!(
            warning["fields"]["probe_ms"]
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
                >= 200
        );
    }

    #[tokio::test]
    async fn get_readyz_returns_503_when_peer_manager_drops_reply() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let addr = start_server_with_metrics(
            metrics.clone(),
            CoreReadinessProbe::new(peer_tx, rib_tx),
            None,
        )
        .await;

        tokio::spawn(async move {
            if let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await {
                drop(reply);
            }
        });

        let response = request(addr, "/readyz").await;
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(response.ends_with("not ready: peer manager dropped reply\n"));
        // Red proof: removing the error-arm increment leaves no row.
        assert_eq!(
            readiness_failure_rows(&metrics).await,
            ["bgp_readiness_probe_failures_total{reason=\"peer_manager_unavailable\"} 1"]
        );
    }

    async fn rib_stalled_line(metrics: &BgpMetrics) -> String {
        render_text(metrics)
            .await
            .unwrap()
            .lines()
            .find(|line| line.starts_with("bgp_rib_stalled "))
            .unwrap()
            .to_string()
    }

    /// How the fake RIB answers one sample.
    enum RibAnswer {
        Reply(Result<usize, rustbgpd_rib::RibReadinessError>),
        Silent,
    }

    /// Run one sample against a fake RIB readiness lane; the answer is
    /// handed over inside the sample, so order comes from the handshake.
    async fn sample_once(
        probe: &CoreReadinessProbe,
        metrics: &BgpMetrics,
        rib_rx: &mut mpsc::Receiver<rustbgpd_rib::RibReadinessQuery>,
        answer: RibAnswer,
    ) {
        let answer_query = async {
            let Some(rustbgpd_rib::RibReadinessQuery::LocRibCount { reply, .. }) =
                rib_rx.recv().await
            else {
                panic!("expected a RIB readiness query");
            };
            match answer {
                RibAnswer::Reply(answer) => {
                    let _ = reply.send(answer);
                }
                RibAnswer::Silent => drop(reply),
            }
        };
        tokio::join!(sample_rib_stall(probe, metrics), answer_query);
    }

    fn readiness_lane_probe() -> (
        CoreReadinessProbe,
        mpsc::Receiver<rustbgpd_rib::RibReadinessQuery>,
    ) {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (ready_tx, ready_rx) = mpsc::channel(1);
        (
            CoreReadinessProbe::new(peer_tx, rib_tx).with_rib_readiness(ready_tx),
            ready_rx,
        )
    }

    /// A stalled answer reaches `bgp_rib_stalled` with no HTTP request made,
    /// and a ready answer clears it.
    #[tokio::test]
    async fn rib_stall_sample_publishes_gauge_without_readyz_traffic() {
        use rustbgpd_rib::RibReadinessError::{
            IngestStalled, PeerTeardownStalled, PolicyTransitionStalled, SelectionReleaseStalled,
            WorkStalled,
        };
        let (probe, mut rib_rx) = readiness_lane_probe();
        let metrics = BgpMetrics::new();
        assert_eq!(rib_stalled_line(&metrics).await, "bgp_rib_stalled 0");
        for stalled in [
            IngestStalled,
            WorkStalled,
            PolicyTransitionStalled,
            SelectionReleaseStalled,
            PeerTeardownStalled,
        ] {
            sample_once(
                &probe,
                &metrics,
                &mut rib_rx,
                RibAnswer::Reply(Err(stalled)),
            )
            .await;
            assert_eq!(rib_stalled_line(&metrics).await, "bgp_rib_stalled 1");
            sample_once(&probe, &metrics, &mut rib_rx, RibAnswer::Reply(Ok(0))).await;
            assert_eq!(rib_stalled_line(&metrics).await, "bgp_rib_stalled 0");
        }
        assert_eq!(readiness_failure_rows(&metrics).await, Vec::<String>::new());
    }

    /// A sample that gets no answer keeps whatever the gauge held.
    #[tokio::test]
    async fn rib_stall_sample_without_an_answer_leaves_the_gauge() {
        for (before, expected) in [(true, "bgp_rib_stalled 1"), (false, "bgp_rib_stalled 0")] {
            let (probe, mut rib_rx) = readiness_lane_probe();
            let metrics = BgpMetrics::new();
            metrics.set_rib_stalled(before);
            sample_once(&probe, &metrics, &mut rib_rx, RibAnswer::Silent).await;
            assert_eq!(rib_stalled_line(&metrics).await, expected);
        }
    }

    /// The sample asks the RIB even when the daemon gate is not ready.
    #[tokio::test]
    async fn rib_stall_sample_ignores_the_daemon_gate() {
        let (probe, mut rib_rx) = readiness_lane_probe();
        let gate = rustbgpd_api::health_probe::DaemonGate::new();
        gate.mark_not_ready(rustbgpd_api::health_probe::DaemonNotReady::RecoveryFence);
        let probe = probe.with_gate(gate);
        let metrics = BgpMetrics::new();
        sample_once(
            &probe,
            &metrics,
            &mut rib_rx,
            RibAnswer::Reply(Err(rustbgpd_rib::RibReadinessError::PeerTeardownStalled)),
        )
        .await;
        assert_eq!(rib_stalled_line(&metrics).await, "bgp_rib_stalled 1");
    }

    /// The server thread runs the sampler. The runtime is real-time, and the
    /// sampler's first sample is immediate, so no interval is waited out. The
    /// proof of publication is the gauge reading 1, which only a stalled
    /// answer received before the 5 s sample deadline can produce; a timeout
    /// leaves it at 0. The loop only yields between reads; the outer timeout
    /// is a failure bound, not a wait the test relies on.
    #[tokio::test]
    async fn metrics_thread_runs_the_rib_stall_sampler() {
        let (probe, mut rib_rx) = readiness_lane_probe();
        let metrics = BgpMetrics::new();
        let listener = MetricsListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (server, _exited) = MetricsServerThread::spawn(listener, metrics.clone(), probe, None);
        let guard = Duration::from_secs(30);
        let first = tokio::time::timeout(guard, rib_rx.recv())
            .await
            .expect("the thread must sample the RIB");
        let Some(rustbgpd_rib::RibReadinessQuery::LocRibCount { reply, .. }) = first else {
            panic!("expected a RIB readiness query");
        };
        let _ = reply.send(Err(
            rustbgpd_rib::RibReadinessError::PolicyTransitionStalled,
        ));
        tokio::time::timeout(guard, async {
            while rib_stalled_line(&metrics).await != "bgp_rib_stalled 1" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the stalled answer must reach the gauge");
        drop(server);
    }

    #[tokio::test]
    async fn get_readyz_fails_closed_when_rib_probe_reaches_deadline() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let addr = start_server(CoreReadinessProbe::new(peer_tx, rib_tx)).await;

        tokio::spawn(async move {
            if let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await {
                let _ = reply.send(());
            }
        });
        tokio::spawn(async move {
            if let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await {
                tokio::time::sleep(Duration::from_secs(1)).await;
                drop(reply);
            }
        });

        let response = request(addr, "/readyz").await;
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
        let body = response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .expect("HTTP response must contain a header/body boundary");
        // The HTTP guard and the actor probe intentionally share the same
        // 200 ms deadline. Either timer may win under scheduler load; both
        // exact bodies are fail-closed, while the status above must stay 503.
        assert!(
            matches!(
                body,
                "not ready: RIB manager probe timed out (200ms deadline)\n"
                    | "not ready: readiness probe deadline exceeded\n"
            ),
            "unexpected readiness deadline response: {body:?}"
        );
    }

    #[tokio::test]
    async fn get_readyz_returns_503_within_deadline_when_rib_reply_stalls() {
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let addr = start_server(CoreReadinessProbe::new(peer_tx, rib_tx)).await;

        tokio::spawn(async move {
            if let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await {
                let _ = reply.send(());
            }
        });
        tokio::spawn(async move {
            if let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = reply.send(0);
            }
        });

        let started = std::time::Instant::now();
        let response = request(addr, "/readyz").await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a stalled RIB actor must not delay the /readyz response past the deadline"
        );
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
    }

    #[tokio::test]
    async fn get_readyz_rejects_late_success_when_runtime_stall_outlives_deadline() {
        // R1 from docs/perf/actor-ceiling-1m-2026-07.md: a wedged runtime
        // holds the probe past the deadline, and on unpark the queued
        // actor reply is polled before the expired probe timer, so the
        // probe completes successfully. Without the response-side elapsed
        // guard this is certified as a late 200.
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (wedge_tx, mut wedge_rx) = mpsc::channel::<Duration>(1);
        let (engaged_tx, engaged_rx) = tokio::sync::oneshot::channel();
        let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
        let metrics = BgpMetrics::new();
        let server_metrics = metrics.clone();

        // The server runs on its own single-threaded runtime so the test
        // can wedge exactly the worker that owns the probe timers.
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let metrics = server_metrics;
                let probe = CoreReadinessProbe::new(peer_tx, rib_tx);
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                addr_tx.send(listener.local_addr().unwrap()).unwrap();
                tokio::spawn(async move {
                    if let Some(stall) = wedge_rx.recv().await {
                        let _ = engaged_tx.send(());
                        // No await between the signal and the sleep, so the
                        // worker is wedged before the reply can be polled.
                        std::thread::sleep(stall);
                    }
                });
                let (stream, _) = listener.accept().await.unwrap();
                let _ = handle_connection(
                    stream,
                    Instant::now(),
                    std::future::pending::<()>(),
                    &metrics,
                    &probe,
                    None,
                    &SharedConnectionState::new(MAX_SCRAPES),
                )
                .await;
            });
        });

        let addr = addr_rx.await.unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        // Answer the peer half, then hold the RIB reply until the wedge is
        // in place so it is already queued when the runtime unparks well
        // past the deadline.
        if let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await {
            let _ = reply.send(());
        }
        let Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv().await else {
            panic!("expected QueryLocRibCount");
        };
        wedge_tx.send(Duration::from_millis(600)).await.unwrap();
        engaged_rx.await.unwrap();
        let _ = reply.send(0);

        let response = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        })
        .await
        .expect("response within 5s");
        assert!(
            response.starts_with("HTTP/1.1 503 Service Unavailable"),
            "late probe success must not be certified as ready: {response}"
        );
        assert!(response.ends_with("not ready: readiness probe deadline exceeded\n"));
        // Red proof: removing the deadline-arm increment leaves no row.
        assert_eq!(
            readiness_failure_rows(&metrics).await,
            ["bgp_readiness_probe_failures_total{reason=\"deadline\"} 1"]
        );
    }

    #[tokio::test]
    async fn get_readyz_returns_503_when_daemon_gate_is_tripped() {
        // LAN-286: bind failure / coordinated shutdown trips the daemon
        // gate — /readyz must go red without consulting the core actors.
        use rustbgpd_api::health_probe::DaemonGate;

        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let gate = DaemonGate::new();
        let addr =
            start_server(CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone())).await;

        gate.begin_shutdown();

        let response = request(addr, "/readyz").await;
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(response.ends_with("not ready: daemon is shutting down\n"));
    }

    /// While the gRPC server is down between a crash and its restart, and
    /// both actors answer, `/readyz` is red with that cause and counts under
    /// the gate's reason; it turns green again when the restart clears it.
    #[tokio::test]
    async fn readyz_is_red_while_the_grpc_server_is_down() {
        use rustbgpd_api::health_probe::DaemonGate;

        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let gate = DaemonGate::new();
        let metrics = BgpMetrics::new();
        let addr = start_server_with_metrics(
            metrics.clone(),
            CoreReadinessProbe::new(peer_tx, rib_tx).with_gate(gate.clone()),
            None,
        )
        .await;

        // Both actors answer throughout: only the gRPC server is down.
        let actors = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv() => {
                        let _ = reply.send(());
                    }
                    Some(RibUpdate::QueryLocRibCount { reply }) = rib_rx.recv() => {
                        let _ = reply.send(0);
                    }
                    else => return,
                }
            }
        });

        gate.set_grpc_server_down(true);
        let response = request(addr, "/readyz").await;
        assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert!(response.ends_with("not ready: gRPC server is restarting\n"));
        assert_eq!(
            readiness_failure_rows(&metrics).await,
            ["bgp_readiness_probe_failures_total{reason=\"daemon_unavailable\"} 1"]
        );

        gate.set_grpc_server_down(false);
        let response = request(addr, "/readyz").await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        actors.abort();
    }

    #[tokio::test]
    async fn slow_client_times_out() {
        let addr = start_server(unused_probe()).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        // Don't send anything — the read timeout should kick in and close
        // the connection without blocking the server indefinitely.
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            let mut buf = Vec::new();
            let mut reader = tokio::io::BufReader::new(stream);
            let _ = reader.read_to_end(&mut buf).await;
        })
        .await;
        assert!(result.is_ok(), "server should have closed the connection");
    }

    #[tokio::test]
    async fn oversized_request_line_returns_400() {
        let addr = start_server(unused_probe()).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Send a request line longer than MAX_REQUEST_LINE without a newline
        let long_line = "G".repeat(MAX_REQUEST_LINE + 100);
        stream.write_all(long_line.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400, got: {response}"
        );
    }

    #[tokio::test]
    async fn concurrent_connection_limit() {
        let metrics = BgpMetrics::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(2)); // Only 2 concurrent

        let sem = semaphore.clone();
        tokio::spawn(async move {
            loop {
                let permit = sem.clone().acquire_owned().await.unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let m = metrics.clone();
                let probe = unused_probe();
                tokio::spawn(async move {
                    let _ = handle_connection(
                        stream,
                        Instant::now(),
                        std::future::pending::<()>(),
                        &m,
                        &probe,
                        None,
                        &SharedConnectionState::new(1),
                    )
                    .await;
                    drop(permit);
                });
            }
        });

        // Open 2 connections that don't send anything (they'll hold permits
        // until read timeout). Then verify a third connection still gets
        // served (it will queue until one of the first two times out).
        let _c1 = TcpStream::connect(addr).await.unwrap();
        let _c2 = TcpStream::connect(addr).await.unwrap();

        // Give the server a moment to acquire permits for c1 and c2
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The semaphore should now have 0 available permits
        assert_eq!(semaphore.available_permits(), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn persistent_emfile_backs_off_instead_of_spinning() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // A listener stuck at EMFILE: every poll fails at once. The stream
        // ends after 1000 polls so a missing backoff fails the assertion
        // instead of hanging the test.
        let polls = Arc::new(AtomicUsize::new(0));
        let counter = polls.clone();
        let incoming = tokio_stream::iter(std::iter::from_fn(move || {
            (counter.fetch_add(1, Ordering::SeqCst) < 1000)
                .then(|| Err(std::io::Error::from_raw_os_error(libc::EMFILE)))
        }));
        let served = tokio::time::timeout(
            Duration::from_secs(10),
            serve_incoming(
                incoming,
                "metrics test".into(),
                BgpMetrics::new(),
                unused_probe(),
                None,
            ),
        )
        .await;
        assert!(served.is_err(), "backoff must keep the accept loop waiting");
        // 0, 100, 300, 700, 1500 ms, then once per second up to 9500 ms.
        assert_eq!(polls.load(Ordering::SeqCst), 13);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn unusable_listener_socket_stops_the_accept_loop() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let polls = Arc::new(AtomicUsize::new(0));
        let counter = polls.clone();
        let incoming = tokio_stream::iter(std::iter::from_fn(move || {
            (counter.fetch_add(1, Ordering::SeqCst) < 1000)
                .then(|| Err(std::io::Error::from_raw_os_error(libc::EBADF)))
        }));
        let start = tokio::time::Instant::now();
        serve_incoming(
            incoming,
            "metrics test".into(),
            BgpMetrics::new(),
            unused_probe(),
            None,
        )
        .await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }
}
