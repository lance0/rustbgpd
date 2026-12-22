//! EVPN selectors, explanations and history through the real binary and RPC.
use rustbgpd_api::proto;
use std::process::Command;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_history_command_preserves_current_and_previous_interfaces() {
    let server = test_support::spawn_mock_server(None).await;
    let route = proto::EvpnRouteEntry {
        peer_address: "fe80::1".into(),
        route_type: 2,
        ..Default::default()
    };
    server.state.evpn_events.lock().await.push(proto::BgpEvent {
        category: proto::EventCategory::Evpn as i32,
        event_type: proto::BgpEventType::EvpnRouteBestChanged as i32,
        peer_address: "fe80::1".into(),
        previous_peer_address: "fe80::1".into(),
        payload: Some(proto::bgp_event::Payload::Evpn(proto::EvpnRouteEvent {
            peer_address: "fe80::1".into(),
            previous_peer_address: "fe80::1".into(),
            peer_interface: "eth1".into(),
            previous_peer_interface: "eth0".into(),
            route: Some(route.clone()),
            previous_route: Some(route),
            ..Default::default()
        })),
        ..Default::default()
    });

    let output = run(&server.addr, &["--json", "events", "evpn"]);
    assert!(output.status.success(), "{output:?}");
    let event: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(event["peer_address"], "fe80::1%eth1");
    assert_eq!(event["previous_peer_address"], "fe80::1%eth0");
    assert_eq!(event["route"]["peer_address"], "fe80::1%eth1");
    assert_eq!(event["previous_route"]["peer_address"], "fe80::1%eth0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_history_all_pages_to_completion_in_chronological_order() {
    use std::sync::atomic::Ordering;

    let server = test_support::spawn_mock_server(None).await;
    *server.state.evpn_event_page_size.lock().await = Some(2);
    {
        let mut events = server.state.evpn_events.lock().await;
        for seq in 1..=5_i64 {
            events.push(proto::BgpEvent {
                category: proto::EventCategory::Evpn as i32,
                event_type: proto::BgpEventType::EvpnRouteAdded as i32,
                timestamp_unix_ms: seq * 1_000,
                peer_address: "198.51.100.1".into(),
                payload: Some(proto::bgp_event::Payload::Evpn(proto::EvpnRouteEvent {
                    peer_address: "198.51.100.1".into(),
                    route_type: 2,
                    rd: format!("65000:{seq}"),
                    ..Default::default()
                })),
                ..Default::default()
            });
        }
    }

    let output = run(&server.addr, &["--json", "events", "evpn", "--all"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        server.state.list_evpn_events_calls.load(Ordering::SeqCst),
        3
    );
    let rds: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            value["rd"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(
        rds,
        vec!["65000:1", "65000:2", "65000:3", "65000:4", "65000:5"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_history_all_pages_wide_rt_events_past_4mib_limit() {
    use prost::Message as _;
    use std::sync::atomic::Ordering;

    let server = test_support::spawn_mock_server(None).await;
    // Allow up to 256 events by count so only the 3 MiB encoded byte budget
    // splits this 50-event wide-RT fixture (> 5 MiB total unpaged).
    *server.state.evpn_event_page_size.lock().await = Some(256);
    let wide_rts: Vec<u64> = (0..4096_u64)
        .map(|i| 0x0002_0000_0000_0000_u64 | (65_000_u64 << 32) | i)
        .collect();
    let total = 90usize;
    let mut all_events = Vec::with_capacity(total);
    for seq in 1..=total {
        let route = proto::EvpnRouteEntry {
            peer_address: "198.51.100.1".into(),
            route_type: 2,
            rd: format!("65000:{seq}"),
            extended_communities: wide_rts.clone(),
            ..Default::default()
        };
        all_events.push(proto::BgpEvent {
            category: proto::EventCategory::Evpn as i32,
            event_type: proto::BgpEventType::EvpnRouteBestChanged as i32,
            timestamp_unix_ms: i64::try_from(seq).unwrap() * 1_000,
            peer_address: "198.51.100.1".into(),
            payload: Some(proto::bgp_event::Payload::Evpn(proto::EvpnRouteEvent {
                peer_address: "198.51.100.1".into(),
                previous_peer_address: "198.51.100.2".into(),
                route_type: 2,
                rd: format!("65000:{seq}"),
                route: Some(route.clone()),
                previous_route: Some(route),
                ..Default::default()
            })),
            ..Default::default()
        });
    }
    let unpaged_bytes = proto::ListEvpnEventsResponse {
        events: all_events.clone(),
        next_page_token: String::new(),
    }
    .encoded_len();
    assert!(
        unpaged_bytes > 5 * 1024 * 1024,
        "fixture must exceed 4 MiB unpaged (got {unpaged_bytes} bytes)"
    );
    *server.state.evpn_events.lock().await = all_events;

    let output = run(&server.addr, &["--json", "events", "evpn", "--all"]);
    assert!(
        output.status.success(),
        "rbgp events evpn --all must succeed on >5 MiB wide-RT history: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        server.state.list_evpn_events_calls.load(Ordering::SeqCst) >= 2,
        "wide-RT history must span multiple byte-bounded pages"
    );
    let rds: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            value["rd"].as_str().unwrap().to_string()
        })
        .collect();
    let expected: Vec<String> = (1..=total).map(|seq| format!("65000:{seq}")).collect();
    assert_eq!(rds, expected);
}

fn run(addr: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run rbgp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_selectors_forward_typed_keys_without_fallback() {
    let server = test_support::spawn_mock_server(None).await;
    let esi = "00:11:22:33:44:55:66:77:88:99";
    for (selector, fields, expected) in [
        (
            "mac-ip",
            vec!["--mac", "AA:BB:CC:DD:EE:FF"],
            serde_json::json!({"mac_ip": {"mac": "aa:bb:cc:dd:ee:ff", "ip": "", "ethernet_tag": 0}}),
        ),
        (
            "mac-ip",
            vec![
                "--mac",
                "aa:bb:cc:dd:ee:ff",
                "--ip",
                "192.0.2.9",
                "--ethernet-tag",
                "7",
            ],
            serde_json::json!({"mac_ip": {"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.0.2.9", "ethernet_tag": 7}}),
        ),
        (
            "mac-ip",
            vec!["--mac", "aa:bb:cc:dd:ee:ff", "--ip", "2001:db8::9"],
            serde_json::json!({"mac_ip": {"mac": "aa:bb:cc:dd:ee:ff", "ip": "2001:db8::9", "ethernet_tag": 0}}),
        ),
        (
            "imet",
            vec!["--originator-ip", "2001:db8::3", "--ethernet-tag", "42"],
            serde_json::json!({"imet": {"originator_ip": "2001:db8::3", "ethernet_tag": 42}}),
        ),
        (
            "es",
            vec!["--esi", esi, "--originator-ip", "192.0.2.4"],
            serde_json::json!({"es": {"esi": esi, "originator_ip": "192.0.2.4"}}),
        ),
        (
            "ip-prefix",
            vec!["--prefix", "198.51.100.0/24", "--ethernet-tag", "99"],
            serde_json::json!({"ip_prefix": {"prefix": "198.51.100.0/24", "ethernet_tag": 99}}),
        ),
        (
            "ip-prefix",
            vec!["--prefix", "2001:db8::/48"],
            serde_json::json!({"ip_prefix": {"prefix": "2001:db8::/48", "ethernet_tag": 0}}),
        ),
        (
            "ead-per-es",
            vec!["--esi", esi],
            serde_json::json!({"ead_per_es": {"esi": esi, "ethernet_tag": u32::MAX}}),
        ),
        (
            "ead-per-evi",
            vec!["--esi", esi, "--ethernet-tag", "4294967294"],
            serde_json::json!({"ead_per_evi": {"esi": esi, "ethernet_tag": u32::MAX - 1}}),
        ),
    ] {
        let mut args = vec![
            "--json",
            "evpn",
            "explain",
            selector,
            "--rd",
            "65000:100",
            "--received-from",
            "fe80::2%eth0",
            "--advertised-to",
            "fe80::3%eth1",
        ];
        args.extend(fields);
        let result = run(&server.addr, &args);
        assert!(result.status.success(), "{args:?}: {result:?}");
        let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(value.get("srv6_argument").is_none());
        let mut expected = expected;
        expected["rd"] = serde_json::json!("65000:100");
        assert_eq!(value["key"], expected);
        assert_eq!(value["received_from"], "fe80::2%eth0");
        let request = server.state.last_explain_evpn.lock().await.clone().unwrap();
        // The daemon requires link-local scope, so selectors keep it.
        assert_eq!(request.received_from, "fe80::2%eth0");
        assert_eq!(request.advertised_to, "fe80::3%eth1");
        assert!(request.srv6_argument_companion.is_none());
        assert_eq!(request.key.unwrap().rd, "65000:100");
    }
    *server.state.explain_evpn_error.lock().await =
        Some((tonic::Code::Unimplemented, "older daemon".into()));
    let result = run(
        &server.addr,
        &[
            "evpn",
            "explain",
            "imet",
            "--rd",
            "65000:100",
            "--originator-ip",
            "192.0.2.3",
        ],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("not supported by this daemon")
    );
    assert!(server.state.last_explain_best_path.lock().await.is_none());
    assert!(server.state.last_explain_advertised.lock().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_distinguishes_fresh_selection_retained_source_and_committed_export() {
    let server = test_support::spawn_mock_server(None).await;
    let route = |peer: &str| proto::EvpnRouteEntry {
        route_type: 2,
        rd: "65000:100".into(),
        mac: "aa:bb:cc:dd:ee:ff".into(),
        peer_address: peer.into(),
        next_hop: peer.into(),
        communities: vec![(65000 << 16) | 100, rustbgpd_wire::COMMUNITY_NO_EXPORT],
        extended_communities: vec![0x0002_fde8_0000_0064, u64::MAX],
        prefix_sid: Some(Box::new(test_support::mock_prefix_sid())),
        ..Default::default()
    };
    *server.state.explain_evpn_response.lock().await = proto::ExplainEvpnRouteResponse {
        best: Some(route("192.0.2.1")),
        selection_best: Some(route("192.0.2.2")),
        compared: Some(route("192.0.2.1")),
        candidate_count: 2,
        selection_deferred: true,
        selection_reason: Some(proto::ExplainReason {
            code: "mac_mobility_sequence".into(),
            message: "higher MAC mobility sequence".into(),
        }),
        export: Some(proto::ExplainEvpnExport {
            peer_address: "192.0.2.9".into(),
            decision: proto::ExplainDecision::Deny as i32,
            reasons: vec![proto::ExplainReason {
                code: "policy_denied".into(),
                message: "term block".into(),
            }],
            gates: vec![proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: proto::ExportGateVerdict::Stop as i32,
                detail: "term block".into(),
            }],
            modifications: Some(proto::ExplainModifications {
                set_med: Some(0),
                ..Default::default()
            }),
            advertised: Some(route("192.0.2.1")),
            outbound_dirty: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let args = [
        "evpn",
        "explain",
        "mac-ip",
        "--rd",
        "65000:100",
        "--mac",
        "aa:bb:cc:dd:ee:ff",
        "--received-from",
        "192.0.2.7",
        "--advertised-to",
        "192.0.2.9",
    ];
    let result = run(&server.addr, &args);
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(!text.contains("SRv6 Argument inspection"));
    for expected in [
        "sid-value=fc00:0:1:: behavior=65535",
        "structure=40/24/16/0/16/64",
        "Installed best:",
        "Fresh selection:",
        "Retained accepted source 192.0.2.7: absent",
        "Import rejection history is not retained",
        "Selection reason [mac_mobility_sequence]: higher MAC mobility sequence",
        "Selection deferred: true",
        "Current export to 192.0.2.9: deny (dry run; no state changed)",
        "[stop] export_policy [policy_denied]: term block",
        "Current staged export: absent",
        "Committed local Adj-RIB-Out:",
        "outbound dirty: true",
        "does not prove remote receipt or installation",
    ] {
        assert!(text.contains(expected), "missing {expected:?}: {text}");
    }
    let result = run(&server.addr, &[vec!["--json"], args.to_vec()].concat());
    assert!(result.status.success(), "{result:?}");
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    for row in [
        &value["best"],
        &value["selection_best"],
        &value["compared"],
        &value["export"]["advertised"],
    ] {
        assert_eq!(
            row["communities"],
            serde_json::json!(["65000:100", "NO_EXPORT"])
        );
        assert_eq!(
            row["extended_communities"],
            serde_json::json!(["RT:65000:100", "0xffffffffffffffff"])
        );
        assert_eq!(row["prefix_sid"]["raw_value"], "deadbeef");
        assert_eq!(
            row["prefix_sid"]["services"][0]["sids"][0]["endpoint_behavior"],
            65535
        );
    }
    assert_eq!(value["best"]["peer_address"], "192.0.2.1");
    assert_eq!(value["selection_best"]["peer_address"], "192.0.2.2");
    assert!(value["received"].is_null());
    assert_eq!(value["export"]["decision"], "deny");
    assert!(value["export"]["staged"].is_null());
    assert_eq!(value["export"]["advertised"]["peer_address"], "192.0.2.1");
    assert_eq!(value["export"]["outbound_dirty"], true);
    assert_eq!(value["export"]["modifications"]["set_med"], 0);
    assert_eq!(value["export"]["gates"][0]["code"], "policy_denied");
    {
        let mut response = server.state.explain_evpn_response.lock().await;
        response.received = Some(route("192.0.2.7"));
        let export = response.export.as_mut().unwrap();
        export.staged = Some(route("192.0.2.1"));
        export.decision = proto::ExplainDecision::Advertise as i32;
        export.reasons.clear();
        export.gates.clear();
        export.already_advertised = true;
        export.outbound_dirty = false;
    }
    let result = run(&server.addr, &args);
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("Retained accepted source 192.0.2.7:\n"));
    assert!(!text.contains("Import rejection history is not retained"));
    assert!(text.contains("Current staged export:\n"));
    assert!(text.contains("Already advertised: true; outbound dirty: false"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn argument_pair_preserves_candidate_status_and_snapshot_provenance() {
    let server = test_support::spawn_mock_server(None).await;
    let esi = "00:11:22:33:44:55:66:77:88:99";
    let args = [
        "evpn",
        "explain",
        "imet",
        "--rd",
        "65000:100",
        "--originator-ip",
        "192.0.2.3",
        "--argument-rd",
        "65000:200",
        "--argument-esi",
        esi,
    ];
    for (status, label, scope, peer_flag, peer, source, sid) in [
        (
            proto::Srv6ArgumentStatus::Composed,
            "composed",
            "best",
            None,
            "",
            "192.0.2.7",
            Some("fc00:1:2:3::"),
        ),
        (
            proto::Srv6ArgumentStatus::LocFuncOnly,
            "loc_func_only",
            "received",
            Some("--received-from"),
            "fe80::2%eth0",
            "fe80::2",
            Some("fc00:1:2::"),
        ),
        (
            proto::Srv6ArgumentStatus::Conflict,
            "conflict",
            "advertised",
            Some("--advertised-to"),
            "fe80::3%eth1",
            "fe80::9",
            None,
        ),
        (
            proto::Srv6ArgumentStatus::Unavailable,
            "unavailable",
            "best",
            None,
            "",
            "192.0.2.7",
            None,
        ),
        (
            proto::Srv6ArgumentStatus::Ambiguous,
            "ambiguous",
            "received",
            Some("--received-from"),
            "fe80::2%eth0",
            "fe80::2",
            None,
        ),
    ] {
        *server.state.explain_evpn_response.lock().await = proto::ExplainEvpnRouteResponse {
            srv6_argument: Some(proto::ExplainSrv6Argument {
                companion_key: Some(proto::EvpnRouteSelector {
                    rd: "65000:200".into(),
                    route: Some(proto::evpn_route_selector::Route::EadPerEs(
                        proto::EvpnEadSelector {
                            esi: esi.into(),
                            ethernet_tag: u32::MAX,
                        },
                    )),
                }),
                companion: Some(proto::EvpnRouteEntry {
                    route_type: 1,
                    rd: "65000:200".into(),
                    esi: esi.into(),
                    ethernet_tag: u32::MAX.to_string(),
                    peer_address: source.into(),
                    prefix_sid: Some(Box::new(test_support::mock_prefix_sid())),
                    ..Default::default()
                }),
                scope: scope.into(),
                scope_peer: peer.split('%').next().unwrap().into(),
                scope_peer_interface: String::new(),
                status: status as i32,
                detail: format!("fixture {label}"),
                sid: sid.map(str::to_string),
                association: "caller_selected".into(),
            }),
            ..Default::default()
        };
        let mut request_args = args.to_vec();
        if let Some(flag) = peer_flag {
            request_args.extend([flag, peer]);
        }
        let result = run(
            &server.addr,
            &[vec!["--json"], request_args.clone()].concat(),
        );
        assert!(result.status.success(), "{label}: {result:?}");
        let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        let argument = &value["srv6_argument"];
        assert_eq!(argument["status"], label);
        assert_eq!(argument["detail"], format!("fixture {label}"));
        assert_eq!(argument["association"], "caller_selected");
        assert_eq!(argument["scope"], scope);
        assert_eq!(argument["scope_peer"], peer);
        assert_eq!(argument["companion_key"]["rd"], "65000:200");
        assert_eq!(
            argument["companion_key"]["ead_per_es"]["ethernet_tag"],
            u32::MAX
        );
        assert_eq!(
            argument["companion"]["peer_address"],
            if scope == "received" { peer } else { source }
        );
        assert_eq!(argument["companion"]["prefix_sid"]["raw_value"], "deadbeef");
        if let Some(sid) = sid {
            assert_eq!(argument["sid"], sid);
        } else {
            assert!(argument.get("sid").is_none(), "{label}: {argument}");
        }
        let request = server.state.last_explain_evpn.lock().await.clone().unwrap();
        let companion = request.srv6_argument_companion.unwrap();
        assert_eq!(companion.rd, "65000:200");
        assert_eq!(
            companion.route,
            Some(proto::evpn_route_selector::Route::EadPerEs(
                proto::EvpnEadSelector {
                    esi: esi.into(),
                    ethernet_tag: u32::MAX,
                }
            ))
        );
        let result = run(&server.addr, &request_args);
        assert!(result.status.success(), "{result:?}");
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(text.contains("original egress identity not established"));
        assert!(text.contains("association=caller_selected"));
        assert!(text.contains(&format!("Requested-pair status: {label}")));
        assert_eq!(
            text.contains("Candidate SID for requested pair:"),
            sid.is_some()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn argument_pair_fails_when_older_daemon_ignores_request_field() {
    let server = test_support::spawn_mock_server(None).await;
    let result = run(
        &server.addr,
        &[
            "--json",
            "evpn",
            "explain",
            "imet",
            "--rd",
            "65000:100",
            "--originator-ip",
            "192.0.2.3",
            "--argument-rd",
            "65000:200",
            "--argument-esi",
            "00:11:22:33:44:55:66:77:88:99",
        ],
    );
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("requires a newer daemon")
    );
    assert!(
        server
            .state
            .last_explain_evpn
            .lock()
            .await
            .as_ref()
            .unwrap()
            .srv6_argument_companion
            .is_some()
    );
}

#[test]
fn malformed_keys_fail_before_connecting() {
    let esi = "00:11:22:33:44:55:66:77:88:99";
    for fields in [
        vec!["mac-ip", "--mac", "zz:bb:cc:dd:ee:ff"],
        vec!["mac-ip", "--mac", "+a:bb:cc:dd:ee:ff"],
        vec!["mac-ip", "--mac", "aa:bb:cc:dd:ee:ff", "--ip", ""],
        vec!["imet", "--originator-ip", "192.0.2.1/32"],
        vec!["es", "--esi", "00:11", "--originator-ip", "192.0.2.1"],
        vec!["ip-prefix", "--prefix", "192.0.2.1/24"],
        vec!["ip-prefix", "--prefix", "2001:db8::1/64"],
        vec!["ip-prefix", "--prefix", "192.0.2.1"],
        vec!["ip-prefix", "--prefix", "::/129"],
        vec!["ead-per-es", "--esi", esi, "--ethernet-tag", "1"],
        vec!["ead-per-evi", "--esi", esi, "--ethernet-tag", "4294967295"],
        vec!["ead-per-evi", "--esi", esi],
        vec![
            "imet",
            "--originator-ip",
            "192.0.2.1",
            "--received-from",
            "peer",
        ],
        vec![
            "imet",
            "--originator-ip",
            "192.0.2.1",
            "--advertised-to",
            "2001:db8::1%eth0",
        ],
    ] {
        let mut args = vec!["evpn", "explain"];
        args.extend(fields);
        args.extend(["--rd", "65000:100"]);
        let result = run("http://127.0.0.1:1", &args);
        assert_eq!(result.status.code(), Some(64), "{args:?}: {result:?}");
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("cannot reach rustbgpd")
        );
    }
    for rd in ["", "not-rd", "65000:4294967296"] {
        let result = run(
            "http://127.0.0.1:1",
            &[
                "evpn",
                "explain",
                "imet",
                "--rd",
                rd,
                "--originator-ip",
                "192.0.2.3",
            ],
        );
        assert_eq!(result.status.code(), Some(64), "{result:?}");
    }
    let result = run(
        "http://127.0.0.1:1",
        &[
            "evpn",
            "--neighbor",
            "192.0.2.1",
            "explain",
            "imet",
            "--rd",
            "65000:100",
            "--originator-ip",
            "192.0.2.3",
        ],
    );
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        !String::from_utf8(result.stderr)
            .unwrap()
            .contains("cannot reach rustbgpd")
    );
}

#[test]
fn invalid_argument_pairs_fail_before_connecting() {
    let base = [
        "evpn",
        "explain",
        "imet",
        "--rd",
        "65000:100",
        "--originator-ip",
        "192.0.2.3",
    ];
    let esi = "00:11:22:33:44:55:66:77:88:99";
    for fields in [
        vec!["--argument-rd", "65000:200"],
        vec!["--argument-esi", esi],
        vec!["--argument-rd", "invalid", "--argument-esi", esi],
        vec!["--argument-rd", "65000:200", "--argument-esi", "00:11"],
        vec![
            "--argument-rd",
            "65000:200",
            "--argument-esi",
            "00:00:00:00:00:00:00:00:00:00",
        ],
    ] {
        let result = run("http://127.0.0.1:1", &[base.to_vec(), fields].concat());
        assert_eq!(result.status.code(), Some(64), "{result:?}");
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("cannot reach rustbgpd")
        );
    }
    let result = run(
        "http://127.0.0.1:1",
        &[
            "evpn",
            "explain",
            "ead-per-es",
            "--rd",
            "65000:100",
            "--esi",
            esi,
            "--argument-rd",
            "65000:200",
            "--argument-esi",
            esi,
        ],
    );
    assert_eq!(result.status.code(), Some(64), "{result:?}");
    let result = run(
        "http://127.0.0.1:1",
        &[
            base.to_vec(),
            vec![
                "--argument-rd",
                "65000:200",
                "--argument-esi",
                esi,
                "--received-from",
                "192.0.2.1",
                "--advertised-to",
                "192.0.2.2",
            ],
        ]
        .concat(),
    );
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        !String::from_utf8(result.stderr)
            .unwrap()
            .contains("cannot reach rustbgpd")
    );
}

fn explain_scope_sample_route() -> proto::EvpnRouteEntry {
    proto::EvpnRouteEntry {
        route_type: 3,
        rd: "65000:100".into(),
        next_hop: "fe80::1".into(),
        peer_address: "fe80::1".into(),
        ..Default::default()
    }
}

fn explain_line_for<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find(|line| line.contains(prefix))
        .unwrap_or_else(|| panic!("missing line {prefix:?} in:\n{text}"))
}

fn explain_route_row_after<'a>(text: &'a str, section: &str) -> &'a str {
    let mut lines = text.lines();
    lines
        .find(|line| line.contains(section))
        .unwrap_or_else(|| panic!("missing section {section:?} in:\n{text}"));
    lines
        .find(|line| line.contains("65000:100"))
        .unwrap_or_else(|| panic!("missing route row after {section:?} in:\n{text}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_explain_keeps_non_received_rows_bare_when_received_from_is_scoped() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.explain_evpn_response.lock().await = proto::ExplainEvpnRouteResponse {
        received_from: "fe80::1".into(),
        received: Some(explain_scope_sample_route()),
        best: Some(explain_scope_sample_route()),
        selection_best: Some(explain_scope_sample_route()),
        compared: Some(explain_scope_sample_route()),
        export: Some(proto::ExplainEvpnExport {
            peer_address: "fe80::1".into(),
            decision: 1,
            staged: Some(explain_scope_sample_route()),
            advertised: Some(explain_scope_sample_route()),
            ..Default::default()
        }),
        ..Default::default()
    };

    let base_args = [
        "evpn",
        "explain",
        "imet",
        "--rd",
        "65000:100",
        "--originator-ip",
        "192.0.2.3",
        "--received-from",
        "fe80::1%eth0",
        "--advertised-to",
        "fe80::1%eth2",
    ];
    let json_out = run(&server.addr, &[&["--json"], &base_args[..]].concat());
    assert!(json_out.status.success(), "{json_out:?}");
    let value: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(value["received_from"], "fe80::1%eth0");
    assert_eq!(value["received"]["peer_address"], "fe80::1%eth0");
    assert_eq!(value["best"]["peer_address"], "fe80::1");
    assert_eq!(value["selection_best"]["peer_address"], "fe80::1");
    assert_eq!(value["compared"]["peer_address"], "fe80::1");
    assert_eq!(value["export"]["peer_address"], "fe80::1%eth2");
    assert_eq!(value["export"]["staged"]["peer_address"], "fe80::1");
    assert_eq!(value["export"]["advertised"]["peer_address"], "fe80::1");

    let human_out = run(&server.addr, &base_args);
    assert!(human_out.status.success(), "{human_out:?}");
    let text = String::from_utf8(human_out.stdout).unwrap();
    assert!(explain_line_for(&text, "Retained accepted source").contains("fe80::1%eth0"));
    assert!(explain_route_row_after(&text, "Retained accepted source").contains("fe80::1%eth0"));
    assert!(explain_line_for(&text, "Current export to").contains("fe80::1%eth2"));
    for label in [
        "Installed best:",
        "Fresh selection:",
        "Compared candidate:",
        "Current staged export:",
        "Committed local Adj-RIB-Out:",
    ] {
        let row = explain_route_row_after(&text, label);
        assert!(
            row.contains("fe80::1") && !row.contains("fe80::1%eth0"),
            "{label} stamped received_from scope: {row}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_explain_companion_restores_scope_only_for_received_scope() {
    let server = test_support::spawn_mock_server(None).await;
    let esi = "00:01:02:03:04:05:06:07:08:09";
    for (scope, flag, peer, expected_companion) in [
        (
            "received",
            "--received-from",
            "fe80::1%eth0",
            "fe80::1%eth0",
        ),
        ("best", "--received-from", "fe80::1%eth0", "fe80::1"),
        ("advertised", "--advertised-to", "fe80::1%eth0", "fe80::1"),
    ] {
        *server.state.explain_evpn_response.lock().await = proto::ExplainEvpnRouteResponse {
            received_from: if flag == "--received-from" {
                "fe80::1".into()
            } else {
                String::new()
            },
            srv6_argument: Some(proto::ExplainSrv6Argument {
                companion: Some(explain_scope_sample_route()),
                scope: scope.into(),
                scope_peer: if scope == "best" {
                    String::new()
                } else {
                    "fe80::1".into()
                },
                status: proto::Srv6ArgumentStatus::Composed as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let args = [
            "evpn",
            "explain",
            "imet",
            "--rd",
            "65000:100",
            "--originator-ip",
            "192.0.2.3",
            "--argument-rd",
            "65000:200",
            "--argument-esi",
            esi,
            flag,
            peer,
        ];
        let json_out = run(&server.addr, &[&["--json"], &args[..]].concat());
        assert!(json_out.status.success(), "{scope}: {json_out:?}");
        let value: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
        assert_eq!(
            value["srv6_argument"]["companion"]["peer_address"], expected_companion,
            "scope={scope}: {value}"
        );
        if scope != "best" {
            assert_eq!(value["srv6_argument"]["scope_peer"], peer);
        }
        let human_out = run(&server.addr, &args);
        assert!(human_out.status.success(), "{scope}: {human_out:?}");
        let text = String::from_utf8(human_out.stdout).unwrap();
        let companion_row = explain_route_row_after(&text, "Companion snapshot:");
        if expected_companion.contains('%') {
            assert!(
                companion_row.contains(expected_companion),
                "{companion_row}"
            );
        } else {
            assert!(
                companion_row.contains("fe80::1") && !companion_row.contains("fe80::1%eth0"),
                "scope={scope}: {companion_row}"
            );
        }
    }
}
