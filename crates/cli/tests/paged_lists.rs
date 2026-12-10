//! End-to-end CLI pagination contracts for `ListNeighbors`,
//! `ListDynamicNeighbors`, `ListPeerGroups`, and `ListRejectedRoutes`.
use rustbgpd_api::proto;
use std::process::Command;
use std::sync::atomic::Ordering;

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
        .output()
        .expect("run rbgp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_list_commands_page_until_done() {
    let server = test_support::spawn_mock_server(None).await;

    // 1. rbgp neighbor (5 neighbors across 3 pages of 2)
    *server.state.list_neighbors_page_size.lock().await = Some(2);
    *server.state.list_neighbors_response.lock().await = (1..=5_u8)
        .map(|i| proto::NeighborState {
            config: Some(proto::NeighborConfig {
                address: format!("198.51.100.{i}"),
                remote_asn: 65000 + u32::from(i),
                ..Default::default()
            }),
            state: proto::SessionState::Established as i32,
            ..Default::default()
        })
        .collect();
    let out = run(&server.addr, &["--json", "neighbor"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(server.state.list_neighbors_calls.load(Ordering::SeqCst), 3);
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let addrs: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addrs,
        vec![
            "198.51.100.1",
            "198.51.100.2",
            "198.51.100.3",
            "198.51.100.4",
            "198.51.100.5",
        ]
    );

    // 2. rbgp dynamic-neighbor (3 ranges across 2 pages of 2)
    *server.state.list_dynamic_neighbors_page_size.lock().await = Some(2);
    *server.state.list_dynamic_neighbors_response.lock().await = (1..=3_u8)
        .map(|i| proto::DynamicNeighborRange {
            prefix: format!("10.{i}.0.0/16"),
            peer_group: "edge".into(),
            remote_asn: 65000 + u32::from(i),
            description: String::new(),
        })
        .collect();
    let out = run(&server.addr, &["--json", "dynamic-neighbor", "list"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        server
            .state
            .list_dynamic_neighbors_calls
            .load(Ordering::SeqCst),
        2
    );
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let prefixes: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["prefix"].as_str().unwrap())
        .collect();
    assert_eq!(prefixes, vec!["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"]);

    // 3. rbgp peer-group (5 peer groups across 3 pages of 2)
    *server.state.list_peer_groups_page_size.lock().await = Some(2);
    *server.state.list_peer_groups_response.lock().await =
        ["alpha", "bravo", "charlie", "delta", "echo"]
            .into_iter()
            .map(|name| proto::NamedPeerGroup {
                name: name.into(),
                definition: Some(proto::PeerGroupDefinition::default()),
            })
            .collect();
    let out = run(&server.addr, &["--json", "peer-group", "list"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        server.state.list_peer_groups_calls.load(Ordering::SeqCst),
        3
    );
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["alpha", "bravo", "charlie", "delta", "echo"]);

    // 4. rbgp rib received <peer> --rejected (5 rejected routes across 3 pages of 2)
    *server.state.list_rejected_routes_page_size.lock().await = Some(2);
    *server.state.list_rejected_routes_response.lock().await = (1..=5_u8)
        .map(|i| proto::RejectedRoute {
            prefix: format!("203.0.113.{i}"),
            prefix_length: 32,
            path_id: 0,
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            reason: "policy_reject".into(),
            ..Default::default()
        })
        .collect();
    let out = run(
        &server.addr,
        &["--json", "rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        server
            .state
            .list_rejected_route_calls
            .load(Ordering::SeqCst),
        3
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rejected: Vec<&str> = body["rejected_routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["prefix"].as_str().unwrap())
        .collect();
    assert_eq!(
        rejected,
        vec![
            "203.0.113.1/32",
            "203.0.113.2/32",
            "203.0.113.3/32",
            "203.0.113.4/32",
            "203.0.113.5/32",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_rejected_routes_pages_35k_rows_past_4mib_message_cap() {
    use prost::Message;

    const ROWS: usize = 35_000;
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_rejected_routes_page_size.lock().await = Some(1000);
    let routes: Vec<proto::RejectedRoute> = (0..ROWS)
        .map(|i| {
            let b1 = u8::try_from((i >> 8) & 0xff).unwrap();
            let b2 = u8::try_from(i & 0xff).unwrap();
            proto::RejectedRoute {
                prefix: format!("10.{b1}.{b2}.0"),
                prefix_length: 24,
                path_id: 0,
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                reason: "policy_reject".into(),
                reason_detail: "ixp-member-import:deny-bogons-and-unregistered-prefixes".into(),
                next_hop: "198.51.100.1".into(),
                as_path: "65001 65002 65003 65004 65005".into(),
                communities: vec![0x0001_0001, 0x0001_0002, 0x0001_0003],
                large_communities: vec!["65001:100:200".into(), "65001:100:201".into()],
                rpki_validation: "invalid".into(),
                aspa_validation: "unknown".into(),
                rejected_at_unix_ns: 1_700_000_000_000_000_000,
                ..Default::default()
            }
        })
        .collect();
    let encoded_unpaged = proto::ListRejectedRoutesResponse {
        peer_address: "198.51.100.1".into(),
        retention_enabled: true,
        capacity: u32::try_from(ROWS).unwrap(),
        routes: routes.clone(),
        ..Default::default()
    }
    .encoded_len();
    assert!(
        encoded_unpaged > 5 * 1024 * 1024,
        "fixture must exceed tonic's 4 MiB default message limit (got {encoded_unpaged} bytes)"
    );
    *server.state.list_rejected_routes_response.lock().await = routes;

    let out = run(
        &server.addr,
        &["--json", "rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(
        out.status.success(),
        "paged rejected-route listing must succeed past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        server
            .state
            .list_rejected_route_calls
            .load(Ordering::SeqCst),
        35
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["rejected_routes"].as_array().unwrap().len(), ROWS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_rejected_routes_refreshes_eviction_count_across_pages() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_rejected_routes_page_size.lock().await = Some(2);
    *server.state.list_rejected_routes_response.lock().await = (1..=4_u8)
        .map(|i| proto::RejectedRoute {
            prefix: format!("203.0.113.{i}"),
            prefix_length: 32,
            path_id: 0,
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            reason: "policy_reject".into(),
            ..Default::default()
        })
        .collect();

    // JSON path: page 1 reports 0 evictions, page 2 reports 1 eviction.
    *server.state.list_rejected_routes_evictions.lock().await =
        std::collections::VecDeque::from([Some(0), Some(1)]);
    let json_out = run(
        &server.addr,
        &["--json", "rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(json_out.status.success(), "{json_out:?}");
    let body: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(body["evictions_since_reset"], 1);
    assert_eq!(body["rejected_routes"].as_array().unwrap().len(), 4);

    // Text path: page 1 reports 0 evictions, page 2 reports 1 eviction —
    // the completeness warning must still appear.
    *server.state.list_rejected_routes_evictions.lock().await =
        std::collections::VecDeque::from([Some(0), Some(1)]);
    let text_out = run(
        &server.addr,
        &["rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(text_out.status.success(), "{text_out:?}");
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains("WARNING: 1 older rejected route(s) were evicted"),
        "expected completeness warning when later page reports evictions, got:\n{stdout}"
    );
}
