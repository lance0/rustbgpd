//! In-memory fuzzing seam for `rustbgpd-mcp` stdio JSON-RPC 2.0 lines.
//!
//! Drives the real `RustbgpdMcp` server over `rmcp::transport::async_rw::AsyncRwTransport`
//! with an in-memory reader/writer and a failing lazy gRPC connector (zero
//! sockets, zero subprocesses, zero 30s timeouts).

use std::collections::HashSet;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use rmcp::ServiceExt as _;
use rmcp::transport::async_rw::AsyncRwTransport;
use tokio::io::AsyncWrite;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Endpoint;

use crate::{BearerInterceptor, RustbgpdMcp, TOOL_METHOD_PATHS, Upstream};

const HANDSHAKE_PREFIX: &str = concat!(
    r#"{"jsonrpc":"2.0","id":"__fuzz_init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fuzz","version":"0"}}}"#,
    "\n",
    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    "\n",
);

const SENTINEL_PING: &str = r#"{"jsonrpc":"2.0","id":"__fuzz_ping","method":"ping"}"#;

/// Reserve every complete JSON string in each byte line of `payload`. A line
/// with invalid UTF-8, an incomplete JSON value, or an oversized transport
/// line can still produce an error reply carrying an id; reserving its complete
/// string values keeps the sentinel ids distinct from that reply.
fn decoded_request_ids(payload: &[u8]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for line in payload.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut index = 0;
        while index < line.len() {
            if line[index] != b'"' {
                index += 1;
                continue;
            }
            let start = index;
            index += 1;
            let mut escaped = false;
            while index < line.len() {
                match line[index] {
                    b'\\' if !escaped => {
                        escaped = true;
                        index += 1;
                    }
                    b'"' if !escaped => {
                        index += 1;
                        if let Ok(value) = serde_json::from_slice::<String>(&line[start..index]) {
                            ids.insert(value);
                        }
                        break;
                    }
                    _ => {
                        escaped = false;
                        index += 1;
                    }
                }
            }
        }
    }
    ids
}

/// Pick a request id absent from `used` with a bounded counter suffix, so the
/// generated line stays within the transport's line limit.
fn sentinel_id(
    used: &mut HashSet<String>,
    base: &str,
    max_line_length: usize,
    render: impl Fn(&str) -> String,
) -> String {
    let mut counter = 0u32;
    loop {
        let candidate = if counter == 0 {
            base.to_string()
        } else {
            format!("{base}_{counter}")
        };
        let rendered = render(&candidate);
        assert!(
            rendered.lines().all(|line| line.len() <= max_line_length),
            "MCP fuzz sentinel line exceeds max_line_length {max_line_length}: {rendered:?}"
        );
        if !used.contains(&candidate) {
            used.insert(candidate.clone());
            return candidate;
        }
        counter = counter
            .checked_add(1)
            .expect("MCP fuzz sentinel id counter overflow");
    }
}

#[derive(Clone)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl AsyncWrite for SharedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = self.0.lock().expect("stdout buffer lock");
        guard.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn fuzz_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("create mcp fuzz tokio runtime")
    })
}

fn failing_upstream() -> Upstream {
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_with_connector_lazy(
        tower::service_fn(|_: tonic::transport::Uri| async {
            Err::<hyper_util::rt::TokioIo<tokio::io::DuplexStream>, _>(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "fuzz stub upstream",
            ))
        }),
    );
    InterceptedService::new(channel, BearerInterceptor::new(None))
}

fn run_session(input: Vec<u8>, max_line_length: usize) -> Vec<u8> {
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = SharedWriter(Arc::clone(&output));
    let reader = Cursor::new(input);
    let transport =
        AsyncRwTransport::new_server(reader, writer).with_max_line_length(max_line_length);
    fuzz_runtime().block_on(async {
        let server = RustbgpdMcp::new(failing_upstream());
        if let Ok(running) = server.serve(transport).await {
            let _ = running.waiting().await;
        }
    });
    let guard = output.lock().expect("stdout buffer lock");
    guard.clone()
}

fn parse_and_validate_stdout(raw: &[u8]) -> Vec<serde_json::Value> {
    let text = std::str::from_utf8(raw).expect("MCP stdout must be valid UTF-8");
    let mut messages = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("MCP stdout emitted non-JSON line ({err}): {line:?}"));
        let obj = val
            .as_object()
            .unwrap_or_else(|| panic!("MCP stdout line is not a JSON object: {line:?}"));
        assert_eq!(
            obj.get("jsonrpc").and_then(serde_json::Value::as_str),
            Some("2.0"),
            "MCP stdout line missing jsonrpc 2.0: {line:?}"
        );
        let has_result = obj.contains_key("result");
        let has_error = obj.contains_key("error");
        let has_method = obj.contains_key("method");
        assert!(
            has_method || (has_result ^ has_error),
            "JSON-RPC response must have exactly one of result or error: {line:?}"
        );
        if let Some(err) = obj.get("error") {
            let err_obj = err.as_object().expect("JSON-RPC error must be an object");
            assert!(
                err_obj
                    .get("code")
                    .and_then(serde_json::Value::as_i64)
                    .is_some(),
                "JSON-RPC error missing integer code: {line:?}"
            );
            assert!(
                err_obj
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .is_some(),
                "JSON-RPC error missing string message: {line:?}"
            );
        }
        if let Some(tools) = obj
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(serde_json::Value::as_array)
        {
            let mut actual: Vec<&str> = tools
                .iter()
                .map(|t| {
                    t.get("name")
                        .and_then(serde_json::Value::as_str)
                        .expect("tool entry must have string name")
                })
                .collect();
            actual.sort_unstable();
            let mut expected: Vec<&str> = TOOL_METHOD_PATHS.iter().map(|(n, _)| *n).collect();
            expected.sort_unstable();
            assert_eq!(
                actual, expected,
                "tools/list drifted from TOOL_METHOD_PATHS"
            );
        }
        messages.push(val);
    }
    messages
}

/// Check that any client-side limit violation in a `tools/call` line in `payload`
/// is rejected with JSON-RPC `-32602` (`Invalid params`) rather than reaching
/// the failing upstream (`-32603`).
fn verify_client_param_refusals(
    payload: &[u8],
    max_line_length: usize,
    responses: &[serde_json::Value],
) {
    let parsed_lines: Vec<(usize, serde_json::Value)> = payload
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let val = serde_json::from_slice::<serde_json::Value>(line).ok()?;
            Some((line.len(), val))
        })
        .collect();
    for (line_len, req) in &parsed_lines {
        if *line_len > max_line_length {
            continue;
        }
        if req.get("method").and_then(serde_json::Value::as_str) != Some("tools/call") {
            continue;
        }
        let Some(id) = req.get("id") else {
            continue;
        };
        if id.is_null() {
            continue;
        }
        // Duplicate JSON-RPC request IDs in the same input can pair with an
        // earlier non-`tools/call` response carrying the same ID.
        let matching_reqs = parsed_lines
            .iter()
            .filter(|(_, other)| other.get("id") == Some(id))
            .count();
        if matching_reqs != 1 {
            continue;
        }
        let Some(params) = req.get("params") else {
            continue;
        };
        let tool_name = params.get("name").and_then(serde_json::Value::as_str);
        let args = params.get("arguments");
        let must_be_invalid_params = match (tool_name, args) {
            (Some("rbgp_list_session_events"), Some(a)) => a
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|n| n == 0 || n > 100),
            (Some("rbgp_list_route_events"), Some(a)) => {
                let bad_limit = a
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|n| n == 0 || n > 100);
                let prefix_without_len = a
                    .get("prefix")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|p| !p.is_empty())
                    && a.get("prefix_length")
                        .is_none_or(serde_json::Value::is_null);
                bad_limit || prefix_without_len
            }
            (Some("rbgp_test_policy"), Some(a)) => {
                a.get("limit").and_then(serde_json::Value::as_u64) == Some(0)
            }
            _ => false,
        };
        if must_be_invalid_params
            && let Some(resp) = responses.iter().find(|r| r.get("id") == Some(id))
        {
            let code = resp
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(serde_json::Value::as_i64);
            let is_tool_error = resp
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(serde_json::Value::as_bool)
                == Some(true);
            assert!(
                matches!(code, Some(-32602..=-32600)) || is_tool_error,
                "invalid client-side params for {tool_name:?} was not rejected before upstream: {resp}"
            );
        }
    }
}

/// Fuzz MCP JSON-RPC 2.0 stdio lines through `RustbgpdMcp` and `AsyncRwTransport`.
pub fn fuzz_mcp_jsonrpc(data: &[u8]) {
    let Some((&flags, payload)) = data.split_first() else {
        return;
    };
    let prepend_handshake = flags & 1 != 0;
    let max_line_length = if flags & 2 != 0 { 256 } else { 4096 };
    let mut used_ids = decoded_request_ids(payload);
    let init_id = sentinel_id(&mut used_ids, "__fuzz_init", max_line_length, |id| {
        HANDSHAKE_PREFIX.replace("__fuzz_init", id)
    });
    let ping_id = sentinel_id(&mut used_ids, "__fuzz_ping", max_line_length, |id| {
        SENTINEL_PING.replace("__fuzz_ping", id)
    });
    let handshake = HANDSHAKE_PREFIX.replace("__fuzz_init", &init_id);
    let sentinel_ping = SENTINEL_PING.replace("__fuzz_ping", &ping_id);

    let mut input = Vec::with_capacity(
        payload.len()
            + if prepend_handshake {
                handshake.len() + sentinel_ping.len() + 2
            } else {
                0
            },
    );
    if prepend_handshake {
        input.extend_from_slice(handshake.as_bytes());
    }
    input.extend_from_slice(payload);
    if prepend_handshake {
        if !payload.ends_with(b"\n") {
            input.push(b'\n');
        }
        input.extend_from_slice(sentinel_ping.as_bytes());
        input.push(b'\n');
    }

    let first = run_session(input.clone(), max_line_length);
    let second = run_session(input, max_line_length);
    assert_eq!(
        first, second,
        "MCP stdio session output was non-deterministic"
    );

    let responses = parse_and_validate_stdout(&first);
    if prepend_handshake {
        let init = responses
            .iter()
            .find(|r| r.get("id").and_then(serde_json::Value::as_str) == Some(init_id.as_str()))
            .expect("initialized MCP session must answer the sentinel initialize request");
        assert_eq!(
            init["result"]["serverInfo"]["name"].as_str(),
            Some("rustbgpd-mcp"),
            "unexpected serverInfo in initialize reply"
        );
        let ping = responses
            .iter()
            .find(|r| r.get("id").and_then(serde_json::Value::as_str) == Some(ping_id.as_str()))
            .expect("initialized MCP session stalled before answering trailing sentinel ping");
        if !payload.windows(10).any(|w| w == b"initialize") {
            assert!(
                ping.get("result").is_some(),
                "trailing sentinel ping failed: {ping}"
            );
        }
        verify_client_param_refusals(payload, max_line_length, &responses);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_utf8_line_does_not_hide_other_request_ids() {
        let payload = b"{\"jsonrpc\":\"2.0\",\"id\":\"__fuzz_ping\",\"method\":\"ping\"}\n\
                        \xff\xfe\n\
                        {\"jsonrpc\":\"2.0\",\"id\":\"other\",\"method\":\"ping\"}\n";
        let ids = decoded_request_ids(payload);
        assert!(ids.contains("__fuzz_ping"));
        assert!(ids.contains("other"));
    }

    #[test]
    fn oversized_incomplete_line_reserves_its_early_id() {
        let mut line =
            br#"{"jsonrpc":"2.0","id":"__fuzz_ping","method":"ping","params":{"pad":""#.to_vec();
        line.extend(std::iter::repeat_n(b'x', 6000));
        line.push(b'\n');
        assert!(decoded_request_ids(&line).contains("__fuzz_ping"));
    }

    #[test]
    fn oversized_invalid_line_id_is_not_the_sentinel_ping() {
        let mut line =
            br#"{"jsonrpc":"2.0","id":"__fuzz_ping","method":"ping","params":{"pad":""#.to_vec();
        line.extend(std::iter::repeat_n(b'x', 6000));
        line.push(b'\n');
        let mut data = vec![1];
        data.extend(line);
        fuzz_mcp_jsonrpc(&data);
    }
}
