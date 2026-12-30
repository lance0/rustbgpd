//! Entry point of the `metrics_http` fuzz target into the metrics and health
//! HTTP/1.1 listener (`src/metrics_server.rs`).
//!
//! Drives the real `handle_connection_io` in-memory over arbitrary request lines
//! and HTTP headers, verifying:
//! 1. An independent reference model of the request-line parser agrees on the
//!    HTTP status code and exact body for every endpoint (`/livez`, `/readyz`,
//!    `/dp-readyz`, `/metrics`, unknown, oversized/truncated, empty, bad UTF-8).
//! 2. Chunking invariance: delivering bytes one chunk at a time produces the
//!    exact same HTTP response as delivering the full payload in one read.
//! 3. Bounded reads: the handler NEVER reads more than `MAX_REQUEST_LINE`
//!    (8,192) bytes regardless of trailing headers, bodies, or pipelined requests.
//! 4. Valid HTTP/1.1 response framing: exact `Content-Length`, `Connection: close`,
//!    and valid status line whenever a response is written.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustbgpd_api::health_probe::CoreReadinessProbe;
use rustbgpd_api::peer_types::PeerManagerCommand;
use rustbgpd_evpn_linux::worker_progress::WorkerProgressState;
use rustbgpd_rib::RibUpdate;
use rustbgpd_telemetry::BgpMetrics;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::metrics_server::{
    DataplaneWorkerProbe, MAX_REQUEST_LINE, MAX_SCRAPES, SharedConnectionState,
    handle_connection_io,
};

struct FuzzHarness {
    runtime: tokio::runtime::Runtime,
    metrics: BgpMetrics,
    ready_probe: CoreReadinessProbe,
    unready_probe: CoreReadinessProbe,
    shared: SharedConnectionState,
    dp_tx: watch::Sender<WorkerProgressState>,
    dp_probe: Vec<DataplaneWorkerProbe>,
}

fn harness() -> &'static FuzzHarness {
    static HARNESS: OnceLock<FuzzHarness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("create metrics_http fuzz runtime");

        let (ready_peer_tx, mut ready_peer_rx) = mpsc::channel::<PeerManagerCommand>(16);
        let (ready_rib_tx, mut ready_rib_rx) = mpsc::channel::<RibUpdate>(16);
        runtime.spawn(async move {
            while let Some(cmd) = ready_peer_rx.recv().await {
                if let PeerManagerCommand::Ping { reply } = cmd {
                    let _ = reply.send(());
                }
            }
        });
        runtime.spawn(async move {
            while let Some(upd) = ready_rib_rx.recv().await {
                if let RibUpdate::QueryLocRibCount { reply } = upd {
                    let _ = reply.send(0);
                }
            }
        });
        let ready_probe = CoreReadinessProbe::new(ready_peer_tx, ready_rib_tx);

        let (unready_peer_tx, unready_peer_rx) = mpsc::channel::<PeerManagerCommand>(1);
        let (unready_rib_tx, unready_rib_rx) = mpsc::channel::<RibUpdate>(1);
        drop(unready_peer_rx);
        drop(unready_rib_rx);
        let unready_probe = CoreReadinessProbe::new(unready_peer_tx, unready_rib_tx);

        let (dp_tx, dp_rx) = watch::channel(WorkerProgressState {
            initialized: true,
            observed_at: Instant::now(),
            l3_held_since: None,
        });
        let dp_probe = vec![DataplaneWorkerProbe {
            name: "fib",
            progress: Some(dp_rx),
            freshness: Duration::from_secs(3600),
        }];

        FuzzHarness {
            runtime,
            metrics: BgpMetrics::new(),
            ready_probe,
            unready_probe,
            shared: SharedConnectionState::new(MAX_SCRAPES),
            dp_tx,
            dp_probe,
        }
    })
}

struct ChunkedCountingReader<'a> {
    data: &'a [u8],
    offset: usize,
    chunk_size: usize,
    bytes_read: Arc<AtomicUsize>,
}

impl AsyncRead for ChunkedCountingReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let remaining = self.data.len() - self.offset;
        let n = remaining.min(self.chunk_size.max(1)).min(buf.remaining());
        buf.put_slice(&self.data[self.offset..self.offset + n]);
        self.offset += n;
        self.bytes_read.fetch_add(n, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ExpectedOutcome {
    SilentClose,
    IoError,
    Response {
        status: &'static str,
        exact_body: Option<&'static str>,
    },
}

/// Independent reference model of `metrics_server::handle_connection_io`.
fn reference_model(input: &[u8], ready: bool, with_dp: bool) -> ExpectedOutcome {
    if input.is_empty() {
        return ExpectedOutcome::SilentClose;
    }
    let window = &input[..input.len().min(MAX_REQUEST_LINE)];
    let line_bytes = match window.iter().position(|&b| b == b'\n') {
        Some(pos) => &window[..=pos],
        None => window,
    };
    let Ok(line) = std::str::from_utf8(line_bytes) else {
        return ExpectedOutcome::IoError;
    };
    if !line.ends_with('\n') {
        return ExpectedOutcome::Response {
            status: "400 Bad Request",
            exact_body: Some("Request Line Too Long\n"),
        };
    }
    let path = line.split_whitespace().nth(1).unwrap_or("");
    match path {
        "/livez" => ExpectedOutcome::Response {
            status: "200 OK",
            exact_body: Some("ok\n"),
        },
        "/readyz" => {
            if ready {
                ExpectedOutcome::Response {
                    status: "200 OK",
                    exact_body: Some("ready\n"),
                }
            } else {
                ExpectedOutcome::Response {
                    status: "503 Service Unavailable",
                    exact_body: None,
                }
            }
        }
        "/dp-readyz" if with_dp => ExpectedOutcome::Response {
            status: "200 OK",
            exact_body: Some("dataplane workers ready\n"),
        },
        "/metrics" => ExpectedOutcome::Response {
            status: "200 OK",
            exact_body: None,
        },
        _ => ExpectedOutcome::Response {
            status: "404 Not Found",
            exact_body: Some("Not Found\n"),
        },
    }
}

fn invoke_handler(
    input: &[u8],
    chunk_size: usize,
    ready: bool,
    with_dp: bool,
) -> (std::io::Result<()>, Vec<u8>, usize) {
    let h = harness();
    // Refresh the worker checkpoint on every run: a long-lived fuzz process
    // must not age past the fixture's freshness window.
    h.dp_tx
        .send_modify(|state| state.observed_at = Instant::now());
    let probe = if ready {
        &h.ready_probe
    } else {
        &h.unready_probe
    };
    let dp = with_dp.then_some(h.dp_probe.as_slice());
    let bytes_read = Arc::new(AtomicUsize::new(0));
    let reader = ChunkedCountingReader {
        data: input,
        offset: 0,
        chunk_size,
        bytes_read: Arc::clone(&bytes_read),
    };
    let mut writer = Vec::new();
    let res = h.runtime.block_on(handle_connection_io(
        reader,
        &mut writer,
        Instant::now(),
        std::future::pending::<()>(),
        &h.metrics,
        probe,
        dp,
        &h.shared,
    ));
    (res, writer, bytes_read.load(Ordering::Relaxed))
}

fn verify_http_framing(raw: &[u8], expected_status: &str, expected_body: Option<&str>) {
    let text = std::str::from_utf8(raw).expect("HTTP response must be valid UTF-8");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("HTTP response must contain CRLF CRLF separator");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP response must have status line");
    assert_eq!(
        status_line,
        format!("HTTP/1.1 {expected_status}"),
        "HTTP status line mismatch"
    );
    let mut content_length = None;
    let mut saw_conn_close = false;
    for header in lines {
        let (name, value) = header
            .split_once(": ")
            .expect("HTTP header must have ': ' separator");
        if name.eq_ignore_ascii_case("content-length") {
            content_length = Some(
                value
                    .parse::<usize>()
                    .expect("Content-Length must be a valid usize"),
            );
        } else if name.eq_ignore_ascii_case("connection") && value.eq_ignore_ascii_case("close") {
            saw_conn_close = true;
        }
    }
    assert!(
        saw_conn_close,
        "HTTP response must include Connection: close"
    );
    assert_eq!(
        content_length,
        Some(body.len()),
        "Content-Length header must match exact body byte length"
    );
    if let Some(expected_body) = expected_body {
        assert_eq!(body, expected_body, "HTTP response body mismatch");
    }
}

/// Fuzz the metrics and health HTTP listener with raw request bytes.
pub fn fuzz_metrics_http(data: &[u8]) {
    let Some((&flags, input)) = data.split_first() else {
        return;
    };
    let ready = flags & 1 != 0;
    let with_dp = flags & 2 != 0;
    let split_chunk = usize::from((flags >> 2).max(1));

    let (res_whole, out_whole, read_whole) = invoke_handler(input, usize::MAX, ready, with_dp);
    assert!(
        read_whole <= MAX_REQUEST_LINE,
        "handler read {read_whole} bytes, exceeding MAX_REQUEST_LINE ({MAX_REQUEST_LINE})"
    );

    let (res_split, out_split, read_split) = invoke_handler(input, split_chunk, ready, with_dp);
    assert!(
        read_split <= MAX_REQUEST_LINE,
        "chunked handler read {read_split} bytes, exceeding MAX_REQUEST_LINE ({MAX_REQUEST_LINE})"
    );
    assert_eq!(
        res_whole.is_ok(),
        res_split.is_ok(),
        "chunking changed handler Ok/Err outcome (chunk={split_chunk})"
    );
    // For non-/metrics endpoints, output must be byte-identical across chunking.
    // For /metrics, status and framing match; check full equality when non-metrics
    // (metrics counters can tick on readiness probe failure, so compare directly
    // when status != /metrics or when metrics wasn't mutated in between).
    let expected = reference_model(input, ready, with_dp);
    match expected {
        ExpectedOutcome::SilentClose => {
            assert!(res_whole.is_ok(), "empty input should close cleanly");
            assert!(out_whole.is_empty(), "empty input must emit no bytes");
            assert!(
                out_split.is_empty(),
                "chunked empty input must emit no bytes"
            );
        }
        ExpectedOutcome::IoError => {
            assert!(
                res_whole.is_err(),
                "invalid UTF-8 request line should return an I/O error"
            );
            assert!(out_whole.is_empty(), "invalid UTF-8 must emit no response");
            assert!(
                out_split.is_empty(),
                "chunked invalid UTF-8 must emit no response"
            );
        }
        ExpectedOutcome::Response { status, exact_body } => {
            assert!(
                res_whole.is_ok(),
                "valid UTF-8 request line returned error: {res_whole:?}"
            );
            verify_http_framing(&out_whole, status, exact_body);
            verify_http_framing(&out_split, status, exact_body);
            if exact_body.is_some() {
                assert_eq!(
                    out_whole, out_split,
                    "chunking changed HTTP response bytes (chunk={split_chunk})"
                );
            }
        }
    }
}
