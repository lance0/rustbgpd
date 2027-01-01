//! Retained ineligible candidates through the real CLI binary and RPC.
use std::process::Command;

use rustbgpd_api::proto;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

#[test]
fn advertised_explain_help_names_the_unsourced_candidate_and_source_flags() {
    let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["rib", "advertised", "--help"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let help = String::from_utf8(output.stdout).unwrap();
    let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for text in [
        "Without --source-peer and --source-path-id",
        "the ORR vantage winner for an ORR peer",
        "otherwise the Loc-RIB best",
        "not a verdict on every path the peer can receive",
        "another ranked path can still be sent",
    ] {
        assert!(normalized.contains(text), "help omitted {text:?}:\n{help}");
    }
    assert!(help.contains("--source-peer"), "{help}");
    assert!(help.contains("--source-path-id"), "{help}");
}

/// A stopped unsourced best can leave another Add-Path candidate sendable.
/// The hint names the CLI's real paired source flags, and appears only for
/// a selected candidate when effective Add-Path send allows multiple paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advertised_explain_hints_other_paths_only_for_stopped_unsourced_best() {
    let server = test_support::spawn_mock_server(None).await;
    let stopped = |send_max: u32| proto::ExplainAdvertisedRouteResponse {
        decision: proto::ExplainDecision::Deny as i32,
        peer_address: "192.0.2.1".into(),
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        route_peer_address: "198.51.100.2".into(),
        add_path_send_max: send_max,
        gates: vec![proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_denied".into(),
            verdict: proto::ExportGateVerdict::Stop as i32,
            detail: "export policy denied this route".into(),
        }],
        ..Default::default()
    };
    let hint = "Other paths for this prefix can still be sent to this peer; \
                use `--source-peer <addr> --source-path-id <id>` to explain each \
                candidate.";
    let run = |json: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "advertised",
                "192.0.2.1",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    for (send_max, expected) in [(2, true), (u32::MAX, true), (1, true), (0, false)] {
        *server.state.explain_advertised_response.lock().await = Some(stopped(send_max));
        let text = run(false);
        assert_eq!(text.contains(hint), expected, "{send_max}: {text}");
        if expected {
            assert_eq!(text.matches("Other paths for this prefix").count(), 1);
        } else {
            assert!(!text.contains("Other paths for this prefix"), "{text}");
        }
    }

    // JSON carries the effective Add-Path cap without the human-only hint.
    *server.state.explain_advertised_response.lock().await = Some(stopped(2));
    let json = run(true);
    assert!(!json.contains("Other paths for this prefix"), "{json}");
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["add_path_send_max"], 2);

    // A full prefix limit leaves no slot for any path of the new prefix.
    let mut withheld = stopped(2);
    withheld.gates[0].gate = "outbound_prefix_limit".into();
    withheld.gates[0].code = "outbound_prefix_limit_reached".into();
    withheld.gates[0].detail = "outbound prefix limit reached: limit 1, usage 1".into();
    *server.state.explain_advertised_response.lock().await = Some(withheld);
    let text = run(false);
    assert!(text.contains("outbound_prefix_limit"), "{text}");
    assert!(!text.contains("Other paths for this prefix"), "{text}");

    // An explicitly selected source already describes its own candidate.
    let mut with_source = stopped(2);
    with_source.source = Some(proto::RouteSourceIdentity {
        peer_address: "198.51.100.7".into(),
        path_id: 0,
        ..Default::default()
    });
    *server.state.explain_advertised_response.lock().await = Some(with_source);
    assert!(!run(false).contains(hint));

    // No selected candidate (unavailable or no-candidate answer) promises no
    // other path: route_peer_address is empty for those responses.
    let mut no_candidate = stopped(2);
    no_candidate.route_peer_address.clear();
    *server.state.explain_advertised_response.lock().await = Some(no_candidate);
    assert!(!run(false).contains(hint));

    // An advertised best is not stopped.
    let mut advertised = stopped(2);
    advertised.decision = proto::ExplainDecision::Advertise as i32;
    *server.state.explain_advertised_response.lock().await = Some(advertised);
    assert!(!run(false).contains(hint));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advertised_explain_reports_prefix_admission_separately_in_json() {
    let server = test_support::spawn_mock_server(None).await;
    let denied = proto::ExplainAdvertisedRouteResponse {
        decision: proto::ExplainDecision::Deny as i32,
        peer_address: "192.0.2.1".into(),
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        route_peer_address: "198.51.100.2".into(),
        add_path_send_max: 2,
        gates: vec![proto::ExportGateStep {
            gate: "export_policy".into(),
            code: "policy_denied".into(),
            verdict: proto::ExportGateVerdict::Stop as i32,
            detail: "export policy denied this route".into(),
        }],
        ..Default::default()
    };
    let run = |json: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "advertised",
                "192.0.2.1",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    *server.state.explain_advertised_response.lock().await = Some(denied.clone());
    let value: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
    assert!(value.get("prefix_admission").is_none());
    assert_eq!(value["gates"][0]["code"], "policy_denied");

    // A policy-denied candidate at a full outbound prefix limit keeps the
    // independent admission stop in CLI JSON and still suppresses the hint.
    let mut full = denied;
    full.prefix_admission = Some(proto::ExportGateStep {
        gate: "outbound_prefix_limit".into(),
        code: "outbound_prefix_limit_reached".into(),
        verdict: proto::ExportGateVerdict::Stop as i32,
        detail: "IPv4 unicast outbound prefix limit reached for peer 192.0.2.1: \
                 limit 10, usage 10"
            .into(),
    });
    *server.state.explain_advertised_response.lock().await = Some(full);
    let text = run(false);
    assert!(text.contains("[STOP] export_policy"), "{text}");
    assert!(!text.contains("Other paths for this prefix"), "{text}");
    let value: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
    assert_eq!(value["gates"][0]["code"], "policy_denied");
    assert_eq!(
        value["prefix_admission"],
        serde_json::json!({
            "gate": "outbound_prefix_limit",
            "code": "outbound_prefix_limit_reached",
            "verdict": "stop",
            "detail": "IPv4 unicast outbound prefix limit reached for peer 192.0.2.1: \
                       limit 10, usage 10",
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advertised_explain_shows_deny_validation_in_text_and_json() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.explain_advertised_response.lock().await =
        Some(proto::ExplainAdvertisedRouteResponse {
            decision: proto::ExplainDecision::Deny as i32,
            peer_address: "192.0.2.1".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            deny_validation: vec!["rpki_invalid".into(), "aspa_unknown".into()],
            gates: vec![proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: proto::ExportGateVerdict::Stop as i32,
                detail: "export policy denied this route".into(),
            }],
            ..Default::default()
        });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "advertised",
                "192.0.2.1",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(
                value["deny_validation"],
                serde_json::json!(["rpki_invalid", "aspa_unknown"])
            );
        } else {
            assert!(stdout.contains("[STOP] export_policy  export policy denied this route (rpki_invalid, aspa_unknown)"), "{stdout}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advertised_explain_shows_export_policy_statements_in_text_and_json() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.explain_advertised_response.lock().await =
        Some(proto::ExplainAdvertisedRouteResponse {
            decision: proto::ExplainDecision::Deny as i32,
            peer_address: "192.0.2.1".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            gates: vec![proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: proto::ExportGateVerdict::Stop as i32,
                detail: "export policy \"-edge: out\" denied this route".into(),
            }],
            statements: vec![proto::ImportExplainStatementStep {
                policy_index: 0,
                policy_name: "-edge: out".into(),
                default_action: true,
                action: "deny".into(),
                unmatched_statements: vec![
                    "statement 0: community 65001:100 does not match route communities [65001:200]"
                        .into(),
                ],
                unmatched_statements_omitted: 5,
                ..Default::default()
            }],
            ..Default::default()
        });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "advertised",
                "192.0.2.1",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(
                value["statements"][0]["unmatched_statements"][0],
                "statement 0: community 65001:100 does not match route communities [65001:200]"
            );
            assert_eq!(value["statements"][0]["unmatched_statements_omitted"], 5);
        } else {
            assert!(stdout.contains("Policy statements:"), "{stdout}");
            assert!(
                stdout.contains("[0] policy -edge: out default-action deny"),
                "{stdout}"
            );
            assert!(
                stdout.contains("`rbgp policy get -- '-edge: out'`"),
                "{stdout}"
            );
            assert!(
                stdout.contains(
                    "statement 0: community 65001:100 does not match route communities [65001:200]"
                ),
                "{stdout}"
            );
            assert!(
                stdout.contains("... 5 more statement(s) not shown"),
                "{stdout}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_explain_shows_unmatched_statements_in_text_and_json() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.explain_import_response.lock().await = Some(proto::ExplainImportPolicyResponse {
        peer_address: "192.0.2.1".into(),
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
        current_policy_generation: 7,
        cache_size: Some(4096),
        evictions_since_reset: Some(0),
        matches: vec![proto::ImportExplainMatch {
            outcome: proto::ImportExplainOutcome::Deny as i32,
            peer_address: "192.0.2.1".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            matched_policy: "edge-import".into(),
            policy_generation: 7,
            statements: vec![proto::ImportExplainStatementStep {
                policy_index: 0,
                policy_name: "edge-import".into(),
                default_action: true,
                action: "deny".into(),
                unmatched_statements: vec![
                    "statement 0: rpki invalid does not match route rpki not_found".into(),
                ],
                unmatched_statements_omitted: 2,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "policy",
                "explain",
                "--neighbor",
                "192.0.2.1",
                "--prefix",
                "203.0.113.0/24",
                "--direction",
                "import",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            let step = &value["matches"][0]["statements"][0];
            assert_eq!(
                step["unmatched_statements"][0],
                "statement 0: rpki invalid does not match route rpki not_found"
            );
            assert_eq!(step["unmatched_statements_omitted"], 2);
        } else {
            assert!(
                stdout.contains("[0] policy edge-import default-action deny"),
                "{stdout}"
            );
            assert!(
                stdout.contains("statement 0: rpki invalid does not match route rpki not_found"),
                "{stdout}"
            );
            assert!(
                stdout.contains("... 2 more statement(s) not shown"),
                "{stdout}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_text_escapes_control_characters_from_policy_and_neighbor_text() {
    let server = test_support::spawn_mock_server(None).await;
    let bad_name = "edge\nout\u{1b}[31m";
    let bad_term = "term\u{7}name";
    let bad_trace = "term bad: route.as-path == \"65101\\n\" => reject [not matched]\u{1b}";
    let bad_unmatched =
        "statement 0: as_path ~ \"_64500_\" does not match route as_path \"65101\\n\"\u{1b}";
    *server.state.explain_advertised_response.lock().await =
        Some(proto::ExplainAdvertisedRouteResponse {
            decision: proto::ExplainDecision::Deny as i32,
            peer_address: "192.0.2.1".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            gates: vec![proto::ExportGateStep {
                gate: "export_policy".into(),
                code: "policy_denied".into(),
                verdict: proto::ExportGateVerdict::Stop as i32,
                detail: "export policy \"edge\u{1b}\" denied this route".into(),
            }],
            statements: vec![proto::ImportExplainStatementStep {
                policy_index: 0,
                policy_name: bad_name.into(),
                default_action: false,
                statement_index: 0,
                action: "deny".into(),
                term: bad_term.into(),
                matched_conditions: vec!["route.as-path == \"65101\\n\"\u{1b}".into()],
                unmatched_statements: vec![bad_unmatched.into()],
                term_traces: vec![bad_trace.into()],
                term_traces_omitted: 3,
                ..Default::default()
            }],
            ..Default::default()
        });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "advertised",
                "192.0.2.1",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(value["statements"][0]["policy_name"], bad_name);
            assert_eq!(value["statements"][0]["term"], bad_term);
            assert_eq!(value["statements"][0]["term_traces"][0], bad_trace);
            assert_eq!(value["statements"][0]["term_traces_omitted"], 3);
        } else {
            assert!(
                !stdout.contains('\u{1b}') && !stdout.contains('\u{7}'),
                "{stdout}"
            );
            assert!(stdout.contains("edge\\nout\\u{1b}[31m"), "{stdout}");
            assert!(stdout.contains("term\\u{7}name"), "{stdout}");
            assert!(stdout.contains("route.as-path == \"65101\\n\""), "{stdout}");
            assert!(stdout.contains("... 3 more term(s) not shown"), "{stdout}");
        }
    }

    *server.state.explain_import_response.lock().await = Some(proto::ExplainImportPolicyResponse {
        peer_address: "192.0.2.1".into(),
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
        current_policy_generation: 7,
        cache_size: Some(4096),
        evictions_since_reset: Some(0),
        matches: vec![proto::ImportExplainMatch {
            outcome: proto::ImportExplainOutcome::Deny as i32,
            peer_address: "192.0.2.1".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            matched_policy: bad_name.into(),
            policy_generation: 7,
            statements: vec![proto::ImportExplainStatementStep {
                policy_index: 0,
                policy_name: bad_name.into(),
                default_action: false,
                statement_index: 0,
                action: "deny".into(),
                term: bad_term.into(),
                matched_conditions: vec!["route.as-path == \"65101\\n\"\u{1b}".into()],
                unmatched_statements: vec![bad_unmatched.into()],
                term_traces: vec![bad_trace.into()],
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "policy",
                "explain",
                "--neighbor",
                "192.0.2.1",
                "--prefix",
                "203.0.113.0/24",
                "--direction",
                "import",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(value["matches"][0]["matched_policy"], bad_name);
            assert_eq!(
                value["matches"][0]["statements"][0]["policy_name"],
                bad_name
            );
            assert_eq!(value["matches"][0]["statements"][0]["term"], bad_term);
        } else {
            assert!(
                !stdout.contains('\u{1b}') && !stdout.contains('\u{7}'),
                "{stdout}"
            );
            assert!(stdout.contains("edge\\nout\\u{1b}[31m"), "{stdout}");
            assert!(stdout.contains("term\\u{7}name"), "{stdout}");
            assert!(stdout.contains("route.as-path == \"65101\\n\""), "{stdout}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_explain_only_marks_zero_path_ids_filtered_with_add_path() {
    let server = test_support::spawn_mock_server(None).await;
    for add_path_send_max in [0, 2] {
        *server.state.explain_best_path_response.lock().await =
            Some(proto::ExplainBestPathResponse {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                peer_address: "192.0.2.1".into(),
                add_path_send_max,
                candidates: vec![proto::BestPathCandidate {
                    route: Some(proto::Route {
                        peer_address: "192.0.2.2".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            });
        let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args([
                "--addr",
                &server.addr,
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "--explain",
                "--explain-peer",
                "192.0.2.1",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("192.0.2.2"), "{text}");
        for marker in ["Adv-PathID", "(filtered)"] {
            assert_eq!(text.contains(marker), add_path_send_max > 0, "{text}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_aspa_invalid_explain_keeps_hops_with_their_paths() {
    let server = test_support::spawn_mock_server(None).await;
    let route = |peer: &str| proto::Route {
        peer_address: peer.into(),
        aspa_state: "invalid".into(),
        ..Default::default()
    };
    *server.state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        best_route: Some(route("192.0.2.1")),
        best_aspa_invalid_hop: Some(proto::AspaInvalidHop {
            customer_asn: 64496,
            provider_asn: 64497,
        }),
        candidates: vec![
            proto::BestPathCandidate {
                route: Some(route("192.0.2.2")),
                aspa_invalid_hop: Some(proto::AspaInvalidHop {
                    customer_asn: 64498,
                    provider_asn: 64499,
                }),
                ..Default::default()
            },
            proto::BestPathCandidate {
                route: Some(route("192.0.2.3")),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["rib", "--prefix", "203.0.113.0/24", "--explain"])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(
                value["best_aspa_invalid_hop"],
                serde_json::json!({"customer_asn":64496,"provider_asn":64497})
            );
            assert_eq!(
                value["candidates"][0]["aspa_invalid_hop"],
                serde_json::json!({"customer_asn":64498,"provider_asn":64499})
            );
            assert!(value["candidates"][1].get("aspa_invalid_hop").is_none());
        } else {
            for (peer, evidence) in [
                (
                    "192.0.2.1",
                    "NotProviderPlus: customer 64496 / provider 64497",
                ),
                (
                    "192.0.2.2",
                    "NotProviderPlus: customer 64498 / provider 64499",
                ),
                ("192.0.2.3", "no proven hop"),
            ] {
                let line = text.split_once(peer).unwrap().1.lines().nth(1).unwrap();
                assert!(line.contains(evidence), "{text}");
            }
        }
    }
}

/// The text names the skipped steps only when they are off and a path's state
/// differs, since that is when a reader looks for them. JSON always carries
/// what the daemon reported, and nothing for a daemon that reports nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_says_when_selection_ignores_validation_state() {
    let server = test_support::spawn_mock_server(None).await;
    let route = |peer: &str, (rpki, aspa): (&str, &str)| proto::Route {
        peer_address: peer.into(),
        validation_state: rpki.into(),
        aspa_state: aspa.into(),
        ..Default::default()
    };
    for (setting, other, noted) in [
        (Some(false), ("valid", "unknown"), true),
        (Some(false), ("invalid", "invalid"), true),
        // ASPA Valid and Unknown rank alike with the setting on, too.
        (Some(false), ("invalid", "valid"), false),
        (Some(false), ("invalid", "unknown"), false),
        (Some(true), ("valid", "unknown"), false),
        (None, ("valid", "unknown"), false),
        (None, ("invalid", ""), false),
    ] {
        *server.state.explain_best_path_response.lock().await =
            Some(proto::ExplainBestPathResponse {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
                best_route: Some(route("192.0.2.1", ("invalid", "unknown"))),
                candidates: vec![proto::BestPathCandidate {
                    route: Some(route("192.0.2.2", other)),
                    vs_best_reason: "higher_local_pref".into(),
                    ..Default::default()
                }],
                rank_by_validation: setting,
                ..Default::default()
            });
        for json in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
            command.args(["--addr", &server.addr]);
            if json {
                command.arg("--json");
            }
            let output = command
                .args(["rib", "--prefix", "203.0.113.0/24", "--explain"])
                .env("NO_COLOR", "1")
                .output()
                .unwrap();
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            if json {
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(
                    value.get("rank_by_validation"),
                    setting.map(serde_json::Value::Bool).as_ref()
                );
            } else {
                assert_eq!(text.contains("rank_by_validation is off"), noted, "{text}");
                let (winner, candidate) = text.split_once("192.0.2.2").unwrap();
                assert!(winner.contains("ASPA unknown"), "{text}");
                if other.1.is_empty() {
                    assert!(!candidate.contains("ASPA"), "{text}");
                } else {
                    assert!(candidate.contains(&format!("ASPA {}", other.1)), "{text}");
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn srv6_invalid_only_explain_keeps_candidate_details_in_text_and_json() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        prefix: "203.0.113.0".to_string(),
        prefix_length: 24,
        candidates: vec![proto::BestPathCandidate {
            route: Some(proto::Route {
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
                peer_address: "192.0.2.11".to_string(),
                next_hop: "2001:db8::11".to_string(),
                ..Default::default()
            }),
            aspa_invalid_hop: None,
            vs_best_reason: "srv6_sid_invalid".to_string(),
            vs_best_detail: "no semantically valid applicable SRv6 service SID".to_string(),
            vs_best_ordering: "worse".to_string(),
            multipath: "none".to_string(),
            advertised_path_id: 0,
        }],
        ..Default::default()
    });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["rib", "--prefix", "203.0.113.0/24", "--explain"])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("srv6_sid_invalid"));
        assert!(stdout.contains("192.0.2.11"));
        if json {
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert!(value["best_route"].is_null());
            assert_eq!(value["candidates"].as_array().unwrap().len(), 1);
        } else {
            assert!(stdout.contains("No eligible best route"));
            assert!(!stdout.contains("Selected:"));
            assert!(stdout.contains("no semantically valid applicable SRv6 service SID"));
        }
    }
    for retained_invalid in [true, false] {
        {
            let mut response = server.state.explain_best_path_response.lock().await;
            let response = response.as_mut().unwrap();
            response.best_route = Some(proto::Route {
                peer_address: "192.0.2.10".to_string(),
                ..Default::default()
            });
            response.best_reason = "only_path".to_string();
            if !retained_invalid {
                response.candidates.clear();
            }
        }
        let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args([
                "--addr",
                &server.addr,
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(if retained_invalid {
            "Selected:   only eligible path for this prefix"
        } else {
            "Selected:   only path for this prefix"
        }));
    }
    assert!(server.state.last_explain_best_path.lock().await.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_reports_next_hop_unreachable_state_and_reason() {
    let server = test_support::spawn_mock_server(None).await;
    let route = |peer: &str, next_hop: &str, unreachable| proto::Route {
        peer_address: peer.into(),
        next_hop: next_hop.into(),
        next_hop_unreachable: unreachable,
        ..Default::default()
    };
    *server.state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        best_route: Some(route("192.0.2.1", "198.51.100.1", Some(false))),
        candidates: vec![proto::BestPathCandidate {
            route: Some(route("192.0.2.2", "198.51.100.2", Some(true))),
            vs_best_reason: "next_hop_unreachable".into(),
            vs_best_detail: "next_hop 198.51.100.2 unreachable".into(),
            vs_best_ordering: "worse".into(),
            ..Default::default()
        }],
        best_reason: "next_hop_unreachable".into(),
        best_reason_detail: "next_hop 198.51.100.2 unreachable".into(),
        ..Default::default()
    });
    let run = |json: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["rib", "--prefix", "203.0.113.0/24", "--explain"])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let text = run(false);
    assert!(text.contains("next_hop=198.51.100.1, as_path="), "{text}");
    assert!(!text.contains("198.51.100.1 (unreachable)"), "{text}");
    assert!(text.contains("198.51.100.2 (unreachable)"), "{text}");
    assert!(text.contains("next_hop_unreachable"), "{text}");

    let value: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
    assert_eq!(value["best_route"]["next_hop_unreachable"], false);
    assert_eq!(
        value["candidates"][0]["route"]["next_hop_unreachable"],
        true
    );
    assert_eq!(
        value["candidates"][0]["vs_best_reason"],
        "next_hop_unreachable"
    );
    assert_eq!(value["best_reason"], "next_hop_unreachable");

    // A winner that is itself known down is marked too; an absent field from
    // an older or disabled daemon stays absent.
    *server.state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        best_route: Some(route("192.0.2.1", "198.51.100.1", Some(true))),
        best_reason: "only_path".into(),
        ..Default::default()
    });
    let text = run(false);
    assert!(
        text.contains("next_hop=198.51.100.1 (unreachable), as_path="),
        "{text}"
    );
    let value: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
    assert_eq!(value["best_route"]["next_hop_unreachable"], true);

    *server.state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        best_route: Some(route("192.0.2.1", "198.51.100.1", None)),
        best_reason: "only_path".into(),
        ..Default::default()
    });
    let text = run(false);
    assert!(!text.contains("(unreachable)"), "{text}");
    let value: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
    assert!(value["best_route"].get("next_hop_unreachable").is_none());
}
