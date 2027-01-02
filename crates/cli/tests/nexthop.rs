//! `rbgp nexthop` follows pages and reports tracker and recursive entries.

use rustbgpd_api::proto;
use std::process::Command;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

fn run(addr: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .expect("run rbgp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nexthop_follows_pages_and_keeps_resolver_tables_in_json() {
    let server = test_support::spawn_mock_server(None).await;
    let first = proto::NextHopEntry {
        address: "192.0.2.1".to_string(),
        table_id: Some(100),
        state: "reachable".to_string(),
        reason: String::new(),
        metric: Some(100),
        via: vec!["192.0.2.254 ifindex 7".to_string()],
        changed_at: 1_700_000_000,
        routes: 4,
        prefixes: vec!["203.0.113.0/24".to_string()],
    };
    let resolver = proto::NextHopEntry {
        address: "192.0.2.1".to_string(),
        table_id: Some(254),
        state: "unreachable".to_string(),
        reason: "next_hop_no_route".to_string(),
        metric: None,
        via: vec![],
        changed_at: 0,
        routes: 2,
        prefixes: Vec::new(),
    };
    *server.state.next_hop_pages.lock().await = vec![
        proto::ListNextHopsResponse {
            tracking_enabled: false,
            entries: vec![first],
            next_page_token: "page-2".to_string(),
        },
        proto::ListNextHopsResponse {
            tracking_enabled: false,
            entries: vec![resolver],
            next_page_token: String::new(),
        },
    ];

    let output = run(&server.addr, &["--json", "nexthop", "192.0.2.1"]);
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "tracking_enabled": false,
            "entries": [
                {
                    "address": "192.0.2.1",
                    "table_id": 100,
                    "state": "reachable",
                    "reason": "",
                    "metric": 100,
                    "via": ["192.0.2.254 ifindex 7"],
                    "changed_at": 1_700_000_000u64,
                    "routes": 4,
                    "prefixes": ["203.0.113.0/24"],
                },
                {
                    "address": "192.0.2.1",
                    "table_id": 254,
                    "state": "unreachable",
                    "reason": "next_hop_no_route",
                    "metric": null,
                    "via": [],
                    "changed_at": 0,
                    "routes": 2,
                    "prefixes": [],
                },
            ],
        })
    );

    let requests = server.state.next_hop_requests.lock().await.clone();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].address, "192.0.2.1");
    assert!(!requests[0].unreachable);
    assert_eq!(requests[0].page_token, "");
    assert_eq!(requests[1].address, "192.0.2.1");
    assert!(!requests[1].unreachable);
    assert_eq!(requests[1].page_token, "page-2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nexthop_shows_disabled_tracking_and_lists_recursive_entries() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.next_hop_pages.lock().await = vec![proto::ListNextHopsResponse {
        tracking_enabled: false,
        entries: vec![proto::NextHopEntry {
            address: "198.51.100.1".to_string(),
            table_id: Some(1000),
            state: "unreachable".to_string(),
            reason: "next_hop_no_route".to_string(),
            metric: None,
            via: vec![],
            changed_at: 0,
            routes: 7,
            prefixes: vec!["198.51.100.0/24".to_string()],
        }],
        next_page_token: String::new(),
    }];

    let output = run(&server.addr, &["nexthop", "198.51.100.1", "--unreachable"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("Next-hop tracking: disabled"),
        "missing disabled notice: {stdout}"
    );
    assert!(
        stdout.contains("address=198.51.100.1 table_id=1000 state=unreachable reason=next_hop_no_route via=[] metric=- changed_at=- routes=7"),
        "missing recursive entry: {stdout}"
    );
    assert!(stdout.contains("  prefixes: 198.51.100.0/24"), "{stdout}");
    let requests = server.state.next_hop_requests.lock().await.clone();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].address, "198.51.100.1");
    assert!(requests[0].unreachable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nexthop_rejects_a_repeated_page_token() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.next_hop_pages.lock().await = vec![
        proto::ListNextHopsResponse {
            next_page_token: "same".to_string(),
            ..Default::default()
        },
        proto::ListNextHopsResponse {
            next_page_token: "same".to_string(),
            ..Default::default()
        },
    ];
    let output = run(&server.addr, &["nexthop"]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("repeated page token"), "{stderr}");
    assert_eq!(server.state.next_hop_requests.lock().await.len(), 2);
}
