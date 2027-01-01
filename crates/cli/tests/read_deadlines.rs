//! Real-process response deadlines, including a response whose headers already arrived.

#![cfg(unix)]

use std::process::{Output, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rustbgpd_api::proto;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

fn start(addr: &str, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start rbgp")
}

async fn finish(mut child: Child) -> Output {
    if tokio::time::timeout(Duration::from_secs(45), child.wait())
        .await
        .is_err()
    {
        child
            .kill()
            .await
            .expect("kill CLI after regression timeout");
        let output = child.wait_with_output().await.expect("reap killed CLI");
        panic!("CLI exceeded its 30-second response deadline: {output:?}");
    }
    child.wait_with_output().await.expect("collect CLI output")
}

fn assert_read_timeout(output: &Output, rpc: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "partial stdout: {output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("deadline exceeded"), "{error}");
    assert!(error.contains(rpc), "{error}");
    assert!(error.contains("response timed out"), "{error}");
}

/// Each case waits for the CLI's 30-second deadline, so they wait together.
#[tokio::test]
async fn stalled_reads_stop_at_the_response_deadline() {
    tokio::join!(
        evpn_explain_stops_at_response_deadline(),
        config_status_and_history_have_lightweight_read_deadlines(),
        established_tcp_and_unix_requests_stop_at_response_deadline(),
        response_headers_do_not_end_tcp_or_unix_deadline(),
        later_rib_page_timeout_never_prints_a_partial_listing(),
        json_lines_emits_route_before_stalled_page_and_omits_end_on_timeout(),
    );
}

async fn evpn_explain_stops_at_response_deadline() {
    let server = test_support::spawn_mock_server(None).await;
    server
        .state
        .explain_evpn_read_stall
        .store(true, Ordering::SeqCst);
    let output = finish(start(
        &server.addr,
        &[
            "evpn",
            "explain",
            "mac-ip",
            "--rd",
            "65000:100",
            "--mac",
            "02:00:00:00:00:01",
        ],
    ))
    .await;
    assert_read_timeout(&output, "ExplainEvpnRoute");
    assert!(server.state.last_explain_evpn.lock().await.is_some());
}

async fn config_status_and_history_have_lightweight_read_deadlines() {
    let server = test_support::spawn_mock_server(None).await;
    server
        .state
        .config_snapshot_read_stall
        .store(true, Ordering::SeqCst);
    let (status, history) = tokio::join!(
        finish(start(&server.addr, &["--json", "config", "status"])),
        finish(start(&server.addr, &["config", "history"])),
    );
    assert_read_timeout(&status, "GetConfigTransactionStatus");
    assert_read_timeout(&history, "ListConfigHistory");
    assert_eq!(server.state.config_status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(server.state.config_history_calls.load(Ordering::SeqCst), 1);
    assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
}

async fn established_tcp_and_unix_requests_stop_at_response_deadline() {
    let tcp = test_support::spawn_mock_server(None).await;
    let directory = tempfile::tempdir().unwrap();
    let uds = test_support::spawn_mock_uds_server(&directory.path().join("read.sock"), None).await;
    tcp.state.global_read_stall.store(true, Ordering::SeqCst);
    uds.state.global_read_stall.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let (tcp_output, uds_output) = tokio::join!(
        finish(start(&tcp.addr, &["global"])),
        finish(start(&uds.addr, &["global"])),
    );
    assert_read_timeout(&tcp_output, "GetGlobal");
    assert_read_timeout(&uds_output, "GetGlobal");
    assert!(started.elapsed() >= Duration::from_secs(25));
    assert_eq!(tcp.state.global_calls.load(Ordering::SeqCst), 1);
    assert_eq!(uds.state.global_calls.load(Ordering::SeqCst), 1);
}

// Minimal HTTP/2 fixture for the one boundary tonic's unary service cannot
// expose: successful response headers followed by an incomplete gRPC body.
async fn stall_response_body<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    stream
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap(); // SETTINGS
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut saw_headers = false;
    let stream_id = loop {
        let mut header = [0; 9];
        stream.read_exact(&mut header).await.unwrap();
        let length =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await.unwrap();
        let kind = header[3];
        let flags = header[4];
        let id: [u8; 4] = header[5..9].try_into().unwrap();
        if kind == 4 && flags & 1 == 0 {
            stream
                .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                .await
                .unwrap(); // SETTINGS ACK
        }
        saw_headers |= kind == 1 && id != [0; 4];
        if id != [0; 4] && matches!(kind, 0 | 1) && flags & 1 != 0 {
            break id;
        }
    };
    assert!(saw_headers, "complete RPC request must reach the fixture");
    // HPACK: indexed :status=200, literal content-type=application/grpc.
    // END_HEADERS deliberately omits END_STREAM.
    let mut headers = vec![0, 0, 20, 1, 4];
    headers.extend_from_slice(&stream_id);
    headers.extend_from_slice(b"\x88\x0f\x10\x10application/grpc");
    stream.write_all(&headers).await.unwrap();
    // An uncompressed 32-byte gRPC message is promised but never delivered.
    let mut data = vec![0, 0, 5, 0, 0];
    data.extend_from_slice(&stream_id);
    data.extend_from_slice(&[0, 0, 0, 0, 32]);
    stream.write_all(&data).await.unwrap();
    // Hold the response open until the CLI deadline closes the connection.
    let mut buffer = [0; 256];
    while let Ok(length) = stream.read(&mut buffer).await {
        if length == 0 {
            break;
        }
    }
}

async fn response_headers_do_not_end_tcp_or_unix_deadline() {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = format!("http://{}", tcp.local_addr().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("body.sock");
    let uds = tokio::net::UnixListener::bind(&path).unwrap();
    let uds_addr = format!("unix://{}", path.display());
    let tcp_server = tokio::spawn(async move {
        stall_response_body(tcp.accept().await.unwrap().0).await;
    });
    let uds_server = tokio::spawn(async move {
        stall_response_body(uds.accept().await.unwrap().0).await;
    });
    let (tcp_output, uds_output) = tokio::join!(
        finish(start(&tcp_addr, &["global"])),
        finish(start(&uds_addr, &["global"])),
    );
    // Both child processes have exited; the socket readers must now finish.
    tcp_server.await.unwrap();
    uds_server.await.unwrap();
    assert_read_timeout(&tcp_output, "GetGlobal");
    assert_read_timeout(&uds_output, "GetGlobal");
}

async fn later_page_stalls(json: bool) {
    let server = test_support::spawn_mock_server(None).await;
    server
        .state
        .list_route_continuation_stall
        .store(true, Ordering::SeqCst);
    server
        .state
        .list_route_pages
        .lock()
        .await
        .push(proto::ListRoutesResponse {
            selection_release: None,
            routes: vec![proto::Route {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                peer_address: "192.0.2.1".into(),
                ..Default::default()
            }],
            next_page_token: "second-page".into(),
            total_count: 2,
            page_version: None,
        });
    let mut args = vec!["rib", "received", "192.0.2.1"];
    if json {
        args.push("--json");
    }
    let output = finish(start(&server.addr, &args)).await;
    assert_read_timeout(&output, "ListReceivedRoutes");
    let requests = server.state.list_route_requests.lock().await;
    assert_eq!(requests.len(), 2, "no retries after the stalled page");
    assert!(requests[0].page_token.is_empty());
    assert_eq!(requests[1].page_token, "second-page");
}

async fn later_rib_page_timeout_never_prints_a_partial_listing() {
    tokio::join!(later_page_stalls(false), later_page_stalls(true));
}

async fn seed_first_route_page(server: &test_support::MockServerHandle) {
    server
        .state
        .list_route_pages
        .lock()
        .await
        .push(proto::ListRoutesResponse {
            selection_release: None,
            routes: vec![proto::Route {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                peer_address: "192.0.2.1".into(),
                path_id: 7,
                ..Default::default()
            }],
            next_page_token: "second-page".into(),
            total_count: 2,
            page_version: None,
        });
}

#[tokio::test]
async fn only_large_unbounded_human_walks_offer_the_streaming_hint_once() {
    for (args, total_count, expect_hint) in [
        (&["rib"][..], 100_001, true),
        (&["rib"][..], 100_000, false),
        (&["rib", "--limit", "1"][..], 100_001, false),
        (&["--json", "rib"][..], 100_001, false),
        (&["--json-lines", "rib"][..], 100_001, false),
    ] {
        let server = test_support::spawn_mock_server(None).await;
        for token in ["next", ""] {
            server
                .state
                .list_route_pages
                .lock()
                .await
                .push(proto::ListRoutesResponse {
                    total_count,
                    next_page_token: token.into(),
                    ..Default::default()
                });
        }
        let output = finish(start(&server.addr, args)).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        let tips = stderr
            .lines()
            .filter(|line| line.contains("--json-lines") && line.contains("--limit"))
            .count();
        assert_eq!(tips, usize::from(expect_hint), "{args:?}: {stderr}");
        assert!(!String::from_utf8(output.stdout).unwrap().contains("tip:"));
    }
}

async fn json_lines_emits_route_before_stalled_page_and_omits_end_on_timeout() {
    let server = test_support::spawn_mock_server(None).await;
    seed_first_route_page(&server).await;
    server
        .state
        .list_route_continuation_stall
        .store(true, Ordering::SeqCst);
    let mut child = start(
        &server.addr,
        &["--json-lines", "rib", "received", "192.0.2.1"],
    );
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut first_records = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        reader.read_line(&mut first_records).await.unwrap();
        reader.read_line(&mut first_records).await.unwrap();
    })
    .await
    .expect("header AND first route must arrive before the continuation finishes");
    let records: Vec<serde_json::Value> = first_records
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["type"], "header");
    assert_eq!(records[1]["type"], "route");
    assert_eq!(records[1]["route"]["prefix"], "203.0.113.0/24");
    assert!(
        child.try_wait().unwrap().is_none(),
        "route arrived only after process exit"
    );
    let output = finish(child).await;
    assert_read_timeout(&output, "ListReceivedRoutes");
    let mut remaining = String::new();
    reader.read_to_string(&mut remaining).await.unwrap();
    assert!(
        remaining.is_empty(),
        "failed stream must not emit an end record"
    );
    assert_eq!(server.state.list_route_requests.lock().await.len(), 2);
}

fn json_lines(output: &Output) -> Vec<serde_json::Value> {
    std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A limited JSON-lines walk ends with the token that continues it; feeding
/// that token back yields the next page, and an exhausted walk ends with an
/// empty token. An invalidated continuation fails without an end record.
#[tokio::test]
async fn json_lines_end_token_continues_a_limited_walk() {
    for view in [
        vec!["rib"],
        vec!["rib", "received", "192.0.2.1"],
        vec!["rib", "advertised", "192.0.2.1"],
    ] {
        let server = test_support::spawn_mock_server(None).await;
        seed_first_route_page(&server).await;
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(proto::ListRoutesResponse {
                selection_release: None,
                routes: vec![proto::Route {
                    prefix: "198.51.100.0".into(),
                    prefix_length: 24,
                    peer_address: "192.0.2.1".into(),
                    path_id: 8,
                    ..Default::default()
                }],
                next_page_token: String::new(),
                total_count: 2,
                page_version: None,
            });
        let run = |token: Option<&str>| {
            let mut args = vec!["--json-lines"];
            args.extend(view.iter().copied());
            args.extend(["--limit", "1"]);
            if let Some(token) = token {
                args.extend(["--page-token", token]);
            }
            start(&server.addr, &args)
        };

        let first = finish(run(None)).await;
        assert_eq!(first.status.code(), Some(0), "{view:?}: {first:?}");
        let first = json_lines(&first);
        assert_eq!(first[0]["format_version"], "1.2");
        assert_eq!(first[1]["route"]["prefix"], "203.0.113.0/24");
        assert_eq!(
            first[2],
            serde_json::json!({
                "type": "end", "returned_count": 1, "total_count": 2,
                "complete": false, "next_page_token": "second-page",
            }),
            "{view:?}"
        );
        let token = first[2]["next_page_token"].as_str().unwrap();

        let second = finish(run(Some(token))).await;
        assert_eq!(second.status.code(), Some(0), "{view:?}: {second:?}");
        let second = json_lines(&second);
        assert_eq!(second[1]["route"]["prefix"], "198.51.100.0/24");
        assert_eq!(
            second[2],
            serde_json::json!({
                "type": "end", "returned_count": 1, "total_count": 2,
                "complete": true, "next_page_token": "",
            }),
            "{view:?}"
        );
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert!(requests[0].page_token.is_empty());
        assert_eq!(requests[1].page_token, token);
        assert!(requests.iter().all(|request| request.page_size == 1));
        assert!(
            requests.iter().all(|request| !request.live_paging),
            "JSON-lines walks keep the snapshot fence"
        );
        drop(requests);

        *server.state.list_route_continuation_error.lock().await =
            Some((tonic::Code::Aborted, "RIB changed".into()));
        let stale = finish(run(Some(token))).await;
        assert_eq!(stale.status.code(), Some(1), "{view:?}: {stale:?}");
        assert!(
            String::from_utf8_lossy(&stale.stderr).contains("route table changed during the walk"),
            "{stale:?}"
        );
        let stale = json_lines(&stale);
        assert_eq!(stale.len(), 1, "header only, no end record: {stale:?}");
        assert_eq!(stale[0]["type"], "header");
        assert_eq!(
            server.state.list_route_requests.lock().await.len(),
            3,
            "no restart or retry"
        );
    }
}

#[tokio::test]
async fn later_page_abort_preserves_legacy_atomicity_and_leaves_stream_unfinished() {
    for view in [
        vec!["rib"],
        vec!["rib", "received", "192.0.2.1"],
        vec!["rib", "advertised", "192.0.2.1"],
    ] {
        for mode in [
            &[][..],
            &["--json"],
            &["--json", "--json-version", "1"],
            &["--json-lines"],
        ] {
            let server = test_support::spawn_mock_server(None).await;
            seed_first_route_page(&server).await;
            *server.state.list_route_continuation_error.lock().await =
                Some((tonic::Code::Aborted, "RIB changed".into()));
            let mut args = mode.to_vec();
            args.extend(view.iter().copied());
            let output = finish(start(&server.addr, &args)).await;
            assert_eq!(output.status.code(), Some(1));
            // A fenced walk (a daemon without live paging) names the cause
            // and the way out instead of the daemon's restart advice.
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("route table changed during the walk")
                    && stderr.contains("--limit or a narrower filter"),
                "{stderr}"
            );
            if mode.first() != Some(&"--json-lines") {
                assert!(output.stdout.is_empty());
            } else {
                let records: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(records.len(), 2);
                assert_eq!(records[1]["type"], "route");
            }
            let requests = server.state.list_route_requests.lock().await;
            assert_eq!(requests.len(), 2, "no restart or retry");
            // Human output walks live; machine formats keep the fence,
            // whose `complete` promises one consistent table.
            assert!(
                requests
                    .iter()
                    .all(|request| request.live_paging == mode.is_empty()),
                "{view:?} {mode:?}: wrong paging mode"
            );
        }
    }
}

/// A token from the other output mode is refused in CLI terms, not with the
/// API's `live_paging` field name.
#[tokio::test]
async fn page_token_from_another_output_mode_names_the_way_out() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_route_continuation_error.lock().await = Some((
        tonic::Code::InvalidArgument,
        "page_token belongs to different route filters or live_paging mode".into(),
    ));
    let args = ["rib", "--limit", "1", "--page-token", "json-token"];
    let output = finish(start(&server.addr, &args)).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("different output mode (human vs --json)")
            && stderr.contains("without --page-token")
            && !stderr.contains("live_paging"),
        "{stderr}"
    );
}

/// Opt-in partial stats name the exited sessions in human output.
#[tokio::test]
async fn partial_policy_stats_text_names_exited_sessions() {
    let server = test_support::spawn_mock_server(None).await;
    let args = ["policy", "stats", "--direction", "both", "--allow-partial"];
    let output = finish(start(&server.addr, &args)).await;
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout.lines().next(),
        Some("Partial import stats — sessions exited: 192.0.2.1"),
        "{stdout}"
    );
}

#[tokio::test]
async fn conditional_advertisement_status_text_names_the_settle_timer() {
    let server = test_support::spawn_mock_server(None).await;
    let output = finish(start(&server.addr, &["policy", "conditional"])).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "backup\n\
         \x20 advertise if:  absent\n\
         \x20 applied:       advertise\n\
         \x20 observed:      present for 2.0s\n\
         \x20 settle:        pending, 3.0s left (settle_time 5s)\n\
         \x20 conditions:    0.0.0.0/0 present\n\
         \x20 attached:      192.0.2.1\n"
    );
}

#[tokio::test]
async fn neighbor_json_preserves_sessions_with_a_null_sent_count() {
    let server = test_support::spawn_mock_server(None).await;
    for flags in [
        &["--json", "neighbor"][..],
        &["--json", "--json-version", "2", "summary"],
    ] {
        server
            .state
            .list_neighbors_pages
            .lock()
            .await
            .push_back(proto::ListNeighborsResponse {
                rib_status: proto::NeighborRibStatus::Timeout.into(),
                neighbors: vec![proto::NeighborState {
                    state: proto::SessionState::Established.into(),
                    prefixes_received: 17,
                    rib_status: proto::NeighborRibStatus::Timeout.into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
        let output = finish(start(&server.addr, flags)).await;
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("retention-only"));
        let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = if flags.contains(&"--json-version") {
            assert_eq!(data["format_version"], "2.1");
            &data["data"]
        } else {
            &data
        };
        assert_eq!(rows[0]["rib_status"], "timeout");
        assert_eq!(rows[0]["prefixes_received"], 17);
        assert_eq!(rows[0].get("prefixes_sent"), Some(&serde_json::Value::Null));
    }
}

#[tokio::test]
async fn versioned_json_wraps_existing_documents() {
    let server = test_support::spawn_mock_server(None).await;
    for command in [
        &["global"][..],
        &["neighbor"],
        &["summary"],
        &["neighbor", "192.0.2.1"],
        &["peer-group", "list"],
        &["peer-group", "get", "customers"],
        &["health"],
        &["health", "--liveness"],
        &["neighbor-set", "list"],
        &["neighbor-set", "get", "customers"],
        &["dynamic-neighbor", "list"],
        &["fib-table", "list"],
        &["rib", "fib", "--neighbor", "192.0.2.1"],
        &["topology", "nodes"],
        &["topology", "links"],
        &["orr"],
        &["bfd"],
        &["evpn", "runtime"],
        &["evpn", "instances"],
        &["evpn", "managed-netdevs"],
        &["evpn", "nexthops"],
        &["evpn", "vrfs"],
        &["evpn", "duplicate-mac-quarantines"],
        &["evpn", "es", "list"],
        &["evpn", "diagnose"],
        &["policy", "list"],
        &["policy", "get", "customers"],
        &["policy", "chain", "show"],
        &["flowspec"],
        &["policy", "stats", "--direction", "export"],
        &["policy", "conditional-advertisements"],
        &["config", "status"],
        &["rib", "--limit", "1"],
        &["neighbor", "192.0.2.1", "enable"],
    ] {
        let (version, format_version) =
            if matches!(command.first().copied(), Some("neighbor" | "summary")) {
                ("2", "2.1")
            } else {
                ("1", "1.9")
            };
        let mut args = vec!["--json"];
        args.extend_from_slice(command);
        let legacy = finish(start(&server.addr, &args)).await;
        assert!(legacy.status.success(), "{args:?}: {legacy:?}");
        args.extend(["--json-version", version]);
        let versioned = finish(start(&server.addr, &args)).await;
        assert_eq!(
            versioned.status.code(),
            legacy.status.code(),
            "{versioned:?}"
        );
        let payload: serde_json::Value = serde_json::from_slice(&legacy.stdout).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&versioned.stdout).unwrap();
        assert_eq!(
            document,
            serde_json::json!({
                "format": "rbgp-json", "format_version": format_version, "data": payload
            }),
            "{args:?}"
        );
        match command {
            ["fib-table", "list"] => assert_eq!(document["data"]["tables"][0]["protocol"], 186),
            ["rib", "fib", ..] => assert_eq!(document["data"][0]["protocol"], 186),
            _ => {}
        }
    }
}

struct InventoryFiles {
    candidate: String,
    neighbor_set: String,
    peer_group: String,
    definition: String,
    policy: String,
}

fn inventory_v1_invocation<'a>(path: &str, files: &'a InventoryFiles) -> Vec<&'a str> {
    match path {
        "config abort" => vec!["config", "abort", "confirm-1"],
        "config apply" => vec![
            "config",
            "apply",
            files.candidate.as_str(),
            "--expected-runtime-snapshot-token",
            "kv1:token:1",
        ],
        "config confirm" => vec!["config", "confirm", "confirm-1"],
        "config effective" => vec!["config", "effective"],
        "config plan" => vec!["config", "plan", files.candidate.as_str()],
        "config status" => vec!["config", "status"],
        "dynamic-neighbor add" => vec![
            "dynamic-neighbor",
            "add",
            "192.0.2.0/24",
            "--peer-group",
            "customers",
            "--remote-asn",
            "65002",
        ],
        "dynamic-neighbor delete" => vec!["dynamic-neighbor", "delete", "192.0.2.0/24"],
        "dynamic-neighbor list" => vec!["dynamic-neighbor", "list"],
        "global" => vec!["global"],
        "gshut" => vec!["gshut", "--neighbor", "192.0.2.1"],
        "health" => vec!["health"],
        "neighbor-set delete" => vec!["neighbor-set", "delete", "customers"],
        "neighbor-set get" => vec!["neighbor-set", "get", "customers"],
        "neighbor-set list" => vec!["neighbor-set", "list"],
        "neighbor-set set" => vec![
            "neighbor-set",
            "set",
            "customers",
            "--from-file",
            files.neighbor_set.as_str(),
        ],
        "peer-group attach" => vec!["peer-group", "attach", "192.0.2.1", "--group", "customers"],
        "peer-group delete" => vec!["peer-group", "delete", "customers"],
        "peer-group detach" => vec!["peer-group", "detach", "192.0.2.1"],
        "peer-group get" => vec!["peer-group", "get", "customers"],
        "peer-group list" => vec!["peer-group", "list"],
        "peer-group set" => vec![
            "peer-group",
            "set",
            "customers",
            "--from-file",
            files.peer_group.as_str(),
        ],
        "policy chain clear-export" => vec!["policy", "chain", "clear-export", "--global", "-y"],
        "policy chain clear-import" => vec!["policy", "chain", "clear-import", "--global", "-y"],
        "policy chain set-export" => vec!["policy", "chain", "set-export", "--global", "-y", "p1"],
        "policy chain set-import" => vec!["policy", "chain", "set-import", "--global", "-y", "p1"],
        "policy chain show" => vec!["policy", "chain", "show"],
        "policy delete" => vec!["policy", "delete", "p1"],
        "policy explain" => vec![
            "policy",
            "explain",
            "--neighbor",
            "192.0.2.1",
            "--prefix",
            "192.0.2.0/24",
            "--direction",
            "import",
        ],
        "policy get" => vec!["policy", "get", "p1"],
        "policy list" => vec!["policy", "list"],
        "policy set" => vec![
            "policy",
            "set",
            "p1",
            "--from-file",
            files.definition.as_str(),
        ],
        "policy stats" => vec!["policy", "stats", "--direction", "export"],
        "policy test" => vec![
            "policy",
            "test",
            files.policy.as_str(),
            "--policy",
            "p1",
            "--direction",
            "import",
        ],
        "rib" => vec!["rib"],
        "rib advertised" => vec!["rib", "advertised", "192.0.2.1"],
        "rib received" => vec!["rib", "received", "192.0.2.1"],
        "shutdown" => vec!["shutdown", "--yes"],
        other => panic!("no CLI invocation for stable inventory path {other:?}"),
    }
}

/// Every `rbgp-json/1.9` inventory path accepts `--json-version 1` and routes
/// its JSON document through the shared wrapper.
#[tokio::test]
async fn versioned_json_wraps_every_inventory_stable_path() {
    let directory = tempfile::tempdir().unwrap();
    let write = |name: &str, contents: &str| {
        let path = directory.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    };
    let files = InventoryFiles {
        candidate: write(
            "candidate.toml",
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n",
        ),
        neighbor_set: write("neighbor-set.json", r#"{"addresses":["192.0.2.2"]}"#),
        peer_group: write("peer-group.json", "{}"),
        definition: write("policy.json", r#"{"default_action":"deny"}"#),
        policy: write("policy.rpol", "policy p1 {}\n"),
    };
    let inventory: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/reference/v1-stable-surface.json"
    ))
    .unwrap();
    let paths: Vec<&str> = inventory["cli"]["versioned_json_contracts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|contract| contract["id"] == "rbgp-json/1.9")
        .unwrap()["command_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    for path in ["policy list", "policy get", "policy set", "policy delete"] {
        assert!(paths.contains(&path), "missing stable JSON path: {path}");
    }

    let server = test_support::spawn_mock_server(None).await;
    for path in paths {
        let command = inventory_v1_invocation(path, &files);
        let expected_code = if path == "config plan" { 2 } else { 0 };

        let mut legacy_args = vec!["--json"];
        legacy_args.extend(command.iter().copied());
        let legacy = finish(start(&server.addr, &legacy_args)).await;
        assert_eq!(
            legacy.status.code(),
            Some(expected_code),
            "{path}: {legacy:?}"
        );
        let payload: serde_json::Value = serde_json::from_slice(&legacy.stdout)
            .unwrap_or_else(|error| panic!("{path}: plain JSON payload: {error}: {legacy:?}"));

        let mut versioned_args = vec!["--json", "--json-version", "1"];
        versioned_args.extend(command.iter().copied());
        let versioned = finish(start(&server.addr, &versioned_args)).await;
        assert_eq!(
            versioned.status.code(),
            Some(expected_code),
            "{path}: {versioned:?}"
        );
        let document: serde_json::Value =
            serde_json::from_slice(&versioned.stdout).unwrap_or_else(|error| {
                panic!("{path}: versioned JSON document: {error}: {versioned:?}")
            });
        assert_eq!(
            document,
            serde_json::json!({
                "format": "rbgp-json",
                "format_version": "1.9",
                "data": payload,
            }),
            "{path}"
        );
    }
}

#[tokio::test]
async fn versioned_json_rejects_other_formats_before_dispatch() {
    for command in [
        &["watch"][..],
        &["events"],
        &["metrics"],
        &["top"],
        &["doctor"],
        &["mrt-dump"],
        &["man"],
        &["completions", "bash"],
        &["policy", "check", "absent.rpol"],
        &["policy", "fmt", "absent.rpol"],
        &["config", "diff", "absent.toml"],
        &["config", "import", "absent.conf"],
        &["diff", "advertised", "--against", "absent.ndjson"],
        &[
            "diff",
            "snapshots",
            "absent-incumbent.ndjson",
            "absent-rustbgpd.ndjson",
        ],
        &[
            "diff",
            "snapshot",
            "from-mrt",
            "absent.mrt",
            "--view",
            "adj-rib-out-capture",
            "--neighbor",
            "192.0.2.1",
            "--neighbor-asn",
            "65002",
        ],
        &["diff", "snapshot", "from-bmp", "absent.bmp"],
    ] {
        let mut args = vec!["--json", "--json-version", "1"];
        args.extend_from_slice(command);
        let output = finish(start("unix:///nonexistent/rbgp.sock", &args)).await;
        // The diff commands follow diff(1), where 1 means "differences".
        let error = if command.contains(&"diff") { 2 } else { 1 };
        assert_eq!(output.status.code(), Some(error), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("--json-version is not supported for this command"),
            "{args:?}: {output:?}"
        );
    }
    for (args, code) in [
        (&["--json-version", "1", "health"][..], 1),
        (&["--json", "--json-version", "3", "health"][..], 64),
        (&["--json", "--json-version", "0", "neighbor"][..], 64),
        (
            &["-j", "--json-version", "1", "rib", "--json-lines"][..],
            64,
        ),
        (
            &["--json-lines", "rib", "received", "192.0.2.1", "-j"][..],
            64,
        ),
        (
            &["rib", "-j", "advertised", "192.0.2.1", "--json-lines"][..],
            64,
        ),
        (
            &["--json", "--json-version", "1", "--json-lines", "rib"][..],
            64,
        ),
    ] {
        let output = finish(start("unix:///nonexistent/rbgp.sock", args)).await;
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stdout.is_empty());
    }
}

#[tokio::test]
async fn neighbor_json_version_requires_major_two_and_others_reject_it() {
    for command in [
        &["neighbor"][..],
        &["summary"],
        &["neighbor", "192.0.2.1"],
        &["neighbor", "192.0.2.1", "enable"],
    ] {
        let mut args = vec!["--json", "--json-version", "1"];
        args.extend_from_slice(command);
        let output = finish(start("unix:///nonexistent/rbgp.sock", &args)).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--json-version 1 is not supported for `neighbor` or `summary`")
                && stderr.contains("use --json-version 2"),
            "{args:?}: {stderr}"
        );
        assert!(
            !stderr.contains("cannot reach rustbgpd"),
            "rejected before connect: {args:?}: {stderr}"
        );
    }
    for command in [&["health"][..], &["rib"], &["global"]] {
        let mut args = vec!["--json", "--json-version", "2"];
        args.extend_from_slice(command);
        let output = finish(start("unix:///nonexistent/rbgp.sock", &args)).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "--json-version 2 is only supported for `neighbor`, `summary`, and `flowspec`"
            ) && stderr.contains("use --json-version 1"),
            "{args:?}: {stderr}"
        );
        assert!(
            !stderr.contains("cannot reach rustbgpd"),
            "rejected before connect: {args:?}: {stderr}"
        );
    }
}

#[tokio::test]
async fn legacy_json_array_and_limited_envelope_keep_their_shapes() {
    for limited in [false, true] {
        let server = test_support::spawn_mock_server(None).await;
        seed_first_route_page(&server).await;
        server
            .state
            .list_route_pages
            .lock()
            .await
            .push(proto::ListRoutesResponse {
                selection_release: None,
                routes: vec![proto::Route {
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                    peer_address: "192.0.2.1".into(),
                    path_id: 8,
                    ..Default::default()
                }],
                next_page_token: String::new(),
                total_count: 2,
                page_version: None,
            });
        let mut args = vec!["--json", "rib", "received", "192.0.2.1"];
        if limited {
            args.extend(["--limit", "1"]);
        }
        let output = finish(start(&server.addr, &args)).await;
        assert!(output.status.success(), "{output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if limited {
            let keys: Vec<_> = value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            // `next_page_token` is an additive field: pass it to `--page-token`.
            assert_eq!(
                keys,
                [
                    "complete",
                    "next_page_token",
                    "returned_count",
                    "routes",
                    "total_count"
                ]
            );
            assert_eq!(value["next_page_token"], "second-page");
            assert_eq!(value["returned_count"], 1);
            assert_eq!(value["total_count"], 2);
            assert_eq!(value["complete"], false);
            assert_eq!(value["routes"][0]["path_id"], 7);
        } else {
            let routes = value
                .as_array()
                .expect("ordinary JSON must remain an array");
            assert_eq!(routes.len(), 2);
            assert_eq!(routes[0]["path_id"], 7);
            assert_eq!(routes[1]["path_id"], 8);
        }
        assert_eq!(
            server.state.list_route_requests.lock().await.len(),
            if limited { 1 } else { 2 }
        );
    }
}

#[tokio::test]
async fn json_lines_rejects_unsupported_offline_and_route_commands_before_connect() {
    for args in [
        vec!["--json-lines", "completions", "bash"],
        vec!["--json-lines", "man"],
        vec!["--json-lines", "doctor"],
        vec!["--json-lines", "global"],
        vec!["--json-lines", "rib", "--count"],
        vec!["--json-lines", "rib", "--age"],
        vec!["--json-lines", "rib", "received", "192.0.2.1", "--rejected"],
        vec!["--json-lines", "rib", "advertised", "192.0.2.1", "--age"],
        vec!["--json-lines", "rib", "--family", "ipv4_flowspec"],
        vec!["--json-lines", "--pager", "always", "rib"],
    ] {
        let output = finish(start("unix:///nonexistent/rbgp-json-lines.sock", &args)).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!error.contains("cannot reach"), "{args:?}: {error}");
        assert!(!error.is_empty());
        if args.contains(&"--pager") {
            assert!(
                error.contains("--pager always cannot be combined with --json or --json-lines"),
                "{error}"
            );
        }
    }
}

/// A real `neighbor ADDR --compare OTHER` process must report an error when
/// the daemon did not read the RIB, not print a comparison with unknown
/// memberships.
#[tokio::test]
async fn neighbor_comparison_refuses_timeout_and_unavailable_rib_status() {
    for (status, label) in [
        (proto::NeighborRibStatus::Timeout, "timeout"),
        (proto::NeighborRibStatus::Unavailable, "unavailable"),
    ] {
        for extra in [Vec::<&str>::new(), vec!["--json-version", "2"]] {
            let server = test_support::spawn_mock_server(None).await;
            *server.state.neighbor_rib_status.lock().await = Some(status);
            let mut args = vec!["--json"];
            args.extend(extra);
            args.extend(["neighbor", "192.0.2.1", "--compare", "192.0.2.2"]);
            let output = finish(start(&server.addr, &args)).await;
            assert_eq!(output.status.code(), Some(1), "{label}: {output:?}");
            assert!(output.stdout.is_empty(), "{label}: {output:?}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains(&format!(
                    "update-group comparison unavailable (RIB: {label})"
                )),
                "{label}: {error}"
            );
            let request = server
                .state
                .last_get_neighbor_state
                .lock()
                .await
                .take()
                .expect("GetNeighborState was called");
            assert_eq!(request.address, "192.0.2.1");
            assert_eq!(request.compare_address, "192.0.2.2");
        }
    }
}

#[tokio::test]
async fn successful_authenticated_read_keeps_its_output() {
    let server = test_support::spawn_mock_server(Some("read-secret")).await;
    let directory = tempfile::tempdir().unwrap();
    let token = directory.path().join("token");
    std::fs::write(&token, "read-secret\n").unwrap();
    let output = finish(start(
        &server.addr,
        &["--token-file", token.to_str().unwrap(), "--json", "global"],
    ))
    .await;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "asn": 65001,
            "router_id": "10.0.0.1",
            "listen_port": 179,
            "tcp_ao_support": "supported",
        })
    );
    assert_eq!(server.state.global_calls.load(Ordering::SeqCst), 1);
}
