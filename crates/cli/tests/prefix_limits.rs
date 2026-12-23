//! End-to-end `rbgp neighbor prefix-limits` and the matching doctor warning.
use rustbgpd_api::proto;
use std::process::Command;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

/// Also merged into a rendered site by the rs-config-render tests.
const CLIENTS_YML: &str = include_str!("fixtures/prefix-limits-clients.yml");

fn run(addr: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run rbgp")
}

fn stdout(addr: &str, args: &[&str]) -> String {
    let out = run(addr, args);
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn member(
    address: &str,
    remote_asn: u32,
    state: proto::SessionState,
    bounds: &[(&str, &str, u64, u32)],
) -> proto::NeighborState {
    proto::NeighborState {
        config: Some(proto::NeighborConfig {
            address: address.into(),
            remote_asn,
            route_server_client: true,
            ..Default::default()
        }),
        state: state as i32,
        uptime_seconds: 86_400,
        reconnect_in_seconds: Some(0),
        rfc8212_import_policy: proto::Rfc8212PolicyStatus::Present as i32,
        rfc8212_export_policy: proto::Rfc8212PolicyStatus::Present as i32,
        inbound_prefix_limits: bounds
            .iter()
            .map(
                |&(family, stage, usage, limit)| proto::InboundPrefixLimitState {
                    family: family.into(),
                    stage: stage.into(),
                    usage,
                    limit,
                    headroom: limit.saturating_sub(u32::try_from(usage).unwrap()),
                    ..Default::default()
                },
            )
            .collect(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefix_limits_reports_text_json_and_clients_yml() {
    use proto::SessionState::{Active, Established};
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_neighbors_page_size.lock().await = Some(2);
    *server.state.list_neighbors_response.lock().await = vec![
        member(
            "192.0.2.11",
            4242,
            Established,
            &[("ipv4_unicast", "received", 400, 50_000)],
        ),
        member(
            "2001:db8:0:1::22",
            197_000,
            Established,
            &[("ipv6_unicast", "accepted", 60, 12_000)],
        ),
        member(
            "192.0.2.13",
            51_325,
            Established,
            &[("ipv4_unicast", "accepted", 3, 100)],
        ),
        member(
            "192.0.2.14",
            64_496,
            Active,
            &[("ipv4_unicast", "accepted", 0, 50_000)],
        ),
    ];

    assert_eq!(
        stdout(&server.addr, &["neighbor", "prefix-limits"]),
        "\
Neighbor          Family        Counted   Count  Limit   Ratio  Suggested  Note
192.0.2.11        ipv4_unicast  received    400  50000  125.0x        800  limit is more than 10 times the count
2001:db8:0:1::22  ipv6_unicast  accepted     60  12000  200.0x        160  limit is more than 10 times the count
192.0.2.13        ipv4_unicast  accepted      3    100   33.3x          -
192.0.2.14        ipv4_unicast  accepted      -  50000       -          -  no suggestion: session is down

Suggested is twice the current count, and at least 100 above it, shown when it is below the limit.
It comes from one reading: compare it with the neighbor's peak before lowering a limit.
"
    );

    let rows = serde_json::json!([
        {"address": "192.0.2.11", "remote_asn": 4242, "family": "ipv4_unicast",
         "stage": "received", "count": 400, "limit": 50_000, "ratio": 125.0,
         "suggested_limit": 800, "status": "high",
         "note": "limit is more than 10 times the count"},
        {"address": "2001:db8:0:1::22", "remote_asn": 197_000, "family": "ipv6_unicast",
         "stage": "accepted", "count": 60, "limit": 12_000, "ratio": 200.0,
         "suggested_limit": 160, "status": "high",
         "note": "limit is more than 10 times the count"},
        {"address": "192.0.2.13", "remote_asn": 51_325, "family": "ipv4_unicast",
         "stage": "accepted", "count": 3, "limit": 100, "ratio": 33.3, "status": "ok"},
        {"address": "192.0.2.14", "remote_asn": 64_496, "family": "ipv4_unicast",
         "stage": "accepted", "limit": 50_000, "status": "session_down",
         "note": "no suggestion: session is down"},
    ]);
    let json = stdout(&server.addr, &["--json", "neighbor", "prefix-limits"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap(),
        rows
    );
    let json = stdout(
        &server.addr,
        &["--json", "--json-version", "2", "neighbor", "prefix-limits"],
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap(),
        serde_json::json!({"format": "rbgp-json", "format_version": "2.0", "data": rows})
    );

    assert_eq!(
        stdout(
            &server.addr,
            &["neighbor", "prefix-limits", "--clients-yml"]
        ),
        CLIENTS_YML
    );
    let refused = run(
        &server.addr,
        &["--json", "neighbor", "prefix-limits", "--clients-yml"],
    );
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
}

/// The warning is advisory: the same daemon exits 0 with `ok: true` whether or
/// not a limit is high.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn high_limits_warn_without_failing_doctor() {
    use proto::SessionState::Established;
    let server = test_support::spawn_mock_server(None).await;
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.tar.gz");
    let mut warnings = Vec::new();
    for limit in [4_000, 50_000] {
        *server.state.list_neighbors_response.lock().await = vec![member(
            "192.0.2.11",
            4242,
            Established,
            &[("ipv4_unicast", "received", 400, limit)],
        )];
        let report = stdout(
            &server.addr,
            &["--json", "doctor", "--output", bundle.to_str().unwrap()],
        );
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(report["ok"], true, "{report}");
        warnings.push(
            report["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|check| check["name"] == "peers.high_prefix_limits")
                .cloned(),
        );
    }
    assert_eq!(warnings[0], None);
    let check = warnings[1].as_ref().unwrap();
    assert_eq!(check["status"], "warn");
    assert!(
        check["detail"].as_str().unwrap().contains(
            "192.0.2.11 ipv4_unicast (received) limit 50000, count 400, suggested 800. \
             Suggested is twice the current count"
        ),
        "{check}"
    );
}
