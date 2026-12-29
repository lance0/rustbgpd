//! Policy and neighbor-set reads whose answers grow with a 64 MiB
//! configuration or 1,000 neighbors must cross tonic's 4 MiB default decode
//! ceiling through the real client.
use prost::Message;
use rustbgpd_api::proto;
use std::process::{Command, Output};

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

const DEFAULT_DECODE_LIMIT: usize = 4 * 1024 * 1024;

fn run(addr: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run rbgp")
}

fn assert_over_default<T: Message>(response: &T, kind: &str) {
    let bytes = response.encoded_len();
    assert!(
        bytes > DEFAULT_DECODE_LIMIT,
        "{kind} fixture must exceed tonic's 4 MiB default limit (got {bytes} bytes)"
    );
}

fn long_names(prefix: &str, count: usize, width: usize) -> Vec<String> {
    (0..count)
        .map(|index| {
            let mut name = format!("{prefix}{index:05}-");
            assert!(name.len() < width);
            name.push_str(&"n".repeat(width - name.len()));
            name
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_list_decodes_catalog_over_default_ceiling() {
    const POLICIES: usize = 1500;
    let server = test_support::spawn_mock_server(None).await;
    let response = proto::ListPoliciesResponse {
        policies: (0..POLICIES)
            .map(|index| proto::NamedPolicy {
                name: format!("policy-{index:05}"),
                definition: Some(proto::PolicyDefinition {
                    default_action: "deny".into(),
                    statements: vec![proto::PolicyStatement {
                        action: "permit".into(),
                        match_as_path: Some("a".repeat(4096)),
                        ..Default::default()
                    }],
                }),
            })
            .collect(),
    };
    assert_over_default(&response, "ListPolicies");
    *server.state.list_policies_response.lock().await = Some(response);

    let out = run(&server.addr, &["--json", "policy", "list"]);
    assert!(
        out.status.success(),
        "policy list must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body.len(), POLICIES);
    assert_eq!(body[0]["name"], "policy-00000");
    assert_eq!(body[POLICIES - 1]["name"], "policy-01499");
    assert_eq!(body[POLICIES - 1]["default_action"], "deny");
    assert_eq!(body[POLICIES - 1]["statement_count"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_get_decodes_definition_over_default_ceiling() {
    const COMMUNITIES: usize = 520_000;
    let server = test_support::spawn_mock_server(None).await;
    let definition = proto::PolicyDefinition {
        default_action: "permit".into(),
        statements: vec![proto::PolicyStatement {
            action: "deny".into(),
            match_community: vec!["65001:1".to_string(); COMMUNITIES],
            ..Default::default()
        }],
    };
    let response = proto::GetPolicyResponse {
        name: "edge".into(),
        definition: Some(definition.clone()),
    };
    assert_over_default(&response, "GetPolicy");
    *server.state.policy_definition.lock().await = definition;

    let out = run(&server.addr, &["--json", "policy", "get", "edge"]);
    assert!(
        out.status.success(),
        "policy get must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["name"], "edge");
    let communities = body["statements"][0]["match_community"].as_array().unwrap();
    assert_eq!(communities.len(), COMMUNITIES);
    assert_eq!(communities[0], "65001:1");
    assert_eq!(communities[COMMUNITIES - 1], "65001:1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neighbor_set_list_decodes_catalog_over_default_ceiling() {
    const ADDRESSES: usize = 370_000;
    let server = test_support::spawn_mock_server(None).await;
    let response = proto::ListNeighborSetsResponse {
        neighbor_sets: vec![proto::NamedNeighborSet {
            name: "customers".into(),
            definition: Some(proto::NeighborSetDefinition {
                addresses: vec!["2001:db8::1".to_string(); ADDRESSES],
                remote_asns: vec![65001],
                peer_groups: vec!["transit".into()],
            }),
        }],
    };
    assert_over_default(&response, "ListNeighborSets");
    *server.state.list_neighbor_sets_response.lock().await = Some(response);

    let out = run(&server.addr, &["--json", "neighbor-set", "list"]);
    assert!(
        out.status.success(),
        "neighbor-set list must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body.len(), 1);
    assert_eq!(body[0]["name"], "customers");
    assert_eq!(body[0]["address_count"], ADDRESSES);
    assert_eq!(body[0]["asn_count"], 1);
    assert_eq!(body[0]["peer_group_count"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neighbor_set_get_decodes_definition_over_default_ceiling() {
    const ADDRESSES: usize = 370_000;
    let server = test_support::spawn_mock_server(None).await;
    let definition = proto::NeighborSetDefinition {
        addresses: vec!["2001:db8::1".to_string(); ADDRESSES],
        remote_asns: vec![65001],
        peer_groups: vec!["transit".into()],
    };
    let response = proto::GetNeighborSetResponse {
        name: "customers".into(),
        definition: Some(definition.clone()),
    };
    assert_over_default(&response, "GetNeighborSet");
    *server.state.neighbor_set_definition.lock().await = Some(definition);

    let out = run(
        &server.addr,
        &["--json", "neighbor-set", "get", "customers"],
    );
    assert!(
        out.status.success(),
        "neighbor-set get must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["name"], "customers");
    let addresses = body["addresses"].as_array().unwrap();
    assert_eq!(addresses.len(), ADDRESSES);
    assert_eq!(addresses[0], "2001:db8::1");
    assert_eq!(addresses[ADDRESSES - 1], "2001:db8::1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_policy_chains_decode_over_default_ceiling() {
    let server = test_support::spawn_mock_server(None).await;
    let import_policy_names = long_names("import-", 600, 8192);
    let response = proto::GlobalPolicyChains {
        import_policy_names: import_policy_names.clone(),
        export_policy_names: vec!["tail".into()],
    };
    assert_over_default(&response, "GetGlobalPolicyChains");
    *server.state.global_policy_chains_response.lock().await = Some(response);

    let out = run(&server.addr, &["--json", "policy", "chain", "show"]);
    assert!(
        out.status.success(),
        "policy chain show must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let names = body["import_policy_names"].as_array().unwrap();
    assert_eq!(names.len(), 600);
    assert_eq!(names[0].as_str(), Some(import_policy_names[0].as_str()));
    assert_eq!(names[599].as_str(), Some(import_policy_names[599].as_str()));
    assert_eq!(body["export_policy_names"], serde_json::json!(["tail"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neighbor_policy_chains_decode_over_default_ceiling() {
    let server = test_support::spawn_mock_server(None).await;
    let export_policy_names = long_names("export-", 600, 8192);
    let response = proto::NeighborPolicyChains {
        address: "192.0.2.1".into(),
        import_policy_names: vec!["head".into()],
        export_policy_names: export_policy_names.clone(),
    };
    assert_over_default(&response, "GetNeighborPolicyChains");
    *server.state.neighbor_policy_chains_response.lock().await = Some(response);

    let out = run(
        &server.addr,
        &[
            "--json",
            "policy",
            "chain",
            "show",
            "--neighbor",
            "192.0.2.1",
        ],
    );
    assert!(
        out.status.success(),
        "policy chain show --neighbor must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["neighbor"], "192.0.2.1");
    let names = body["export_policy_names"].as_array().unwrap();
    assert_eq!(names.len(), 600);
    assert_eq!(names[0].as_str(), Some(export_policy_names[0].as_str()));
    assert_eq!(names[599].as_str(), Some(export_policy_names[599].as_str()));
    assert_eq!(body["import_policy_names"], serde_json::json!(["head"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_stats_decodes_fleet_over_default_ceiling() {
    const CHAINS: usize = 1000;
    const TERMS: usize = 4;
    let server = test_support::spawn_mock_server(None).await;
    let policy_name = "p".repeat(768);
    let term_name = "t".repeat(768);
    let response = proto::GetPolicyStatsResponse {
        chains: (0..CHAINS)
            .map(|index| proto::PolicyChainStats {
                peer_address: format!("10.0.{}.{}", index / 256, index % 256),
                direction: "import".into(),
                routes_evaluated: 100,
                terms: (0..TERMS)
                    .map(|term_index| proto::PolicyTermStat {
                        policy_index: 0,
                        policy: policy_name.clone(),
                        term_index: u32::try_from(term_index).unwrap(),
                        term: term_name.clone(),
                        hits: 7,
                    })
                    .collect(),
                policy_generation: 9,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    assert_over_default(&response, "GetPolicyStats");
    *server.state.get_policy_stats_response.lock().await = Some(response);

    let out = run(
        &server.addr,
        &["--json", "policy", "stats", "--direction", "both"],
    );
    assert!(
        out.status.success(),
        "policy stats must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let chains = body["chains"].as_array().unwrap();
    assert_eq!(chains.len(), CHAINS);
    assert_eq!(chains[0]["peer_address"], "10.0.0.0");
    assert_eq!(chains[CHAINS - 1]["peer_address"], "10.0.3.231");
    let terms = chains[CHAINS - 1]["terms"].as_array().unwrap();
    assert_eq!(terms.len(), TERMS);
    assert_eq!(terms[0]["policy"].as_str(), Some(policy_name.as_str()));
    assert_eq!(terms[TERMS - 1]["term"].as_str(), Some(term_name.as_str()));
    assert_eq!(terms[TERMS - 1]["hits"], 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_import_policy_decodes_over_default_ceiling() {
    const MATCHES: usize = 1600;
    let server = test_support::spawn_mock_server(None).await;
    let matched = "m".repeat(1024);
    let modification = "s".repeat(1024);
    let step = proto::ImportExplainStatementStep {
        policy_index: 0,
        policy_name: "from-transit".into(),
        action: "permit".into(),
        matched_conditions: vec![matched.clone(), matched.clone()],
        modifications: vec![modification.clone()],
        ..Default::default()
    };
    let response = proto::ExplainImportPolicyResponse {
        peer_address: "192.0.2.1".into(),
        prefix: "192.0.2.0".into(),
        prefix_length: 24,
        afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
        current_policy_generation: 3,
        matches: (0..MATCHES)
            .map(|index| proto::ImportExplainMatch {
                outcome: proto::ImportExplainOutcome::Permit as i32,
                peer_address: "192.0.2.1".into(),
                prefix: "192.0.2.0".into(),
                prefix_length: 24,
                path_id: u32::try_from(index).unwrap(),
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                matched_policy: "from-transit".into(),
                rpki_validation: "valid".into(),
                aspa_validation: "unknown".into(),
                policy_generation: 3,
                statements: vec![step.clone()],
                ..Default::default()
            })
            .collect(),
        cache_size: Some(4096),
        evictions_since_reset: Some(0),
        ..Default::default()
    };
    assert_over_default(&response, "ExplainImportPolicy");
    *server.state.explain_import_response.lock().await = Some(response);

    let out = run(
        &server.addr,
        &[
            "--json",
            "policy",
            "explain",
            "--neighbor",
            "192.0.2.1",
            "--prefix",
            "192.0.2.0/24",
            "--direction",
            "import",
        ],
    );
    assert!(
        out.status.success(),
        "policy explain must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let matches = body["matches"].as_array().unwrap();
    assert_eq!(matches.len(), MATCHES);
    assert_eq!(matches[0]["outcome"], "permit");
    assert_eq!(matches[0]["path_id"], 0);
    assert_eq!(matches[MATCHES - 1]["path_id"], MATCHES - 1);
    let statements = matches[0]["statements"].as_array().unwrap();
    assert_eq!(
        statements[0]["matched_conditions"][0].as_str(),
        Some(matched.as_str())
    );
    assert_eq!(
        statements[0]["modifications"][0].as_str(),
        Some(modification.as_str())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compare_policy_decodes_installed_chain_over_default_ceiling() {
    let server = test_support::spawn_mock_server(None).await;
    let installed_chain = long_names("member-", 600, 8192);
    let response = proto::ComparePolicyResponse {
        compiled: true,
        installed_chain: installed_chain.clone(),
        candidate_chain: vec!["p1".into()],
        routes_evaluated: 5,
        newly_rejected: 1,
        newly_accepted: 0,
        attributes_changed: 0,
        newly_rejected_routes: vec![proto::ComparePolicyRoute {
            prefix: "198.18.0.0".into(),
            prefix_length: 15,
            peer: "192.0.2.9".into(),
            ..Default::default()
        }],
        direction: "export".into(),
        samples_truncated: true,
        ..Default::default()
    };
    assert_over_default(&response, "ComparePolicy");
    *server.state.compare_policy_response.lock().await = Some(response);

    let mut source = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut source, b"policy p1 {}\n").unwrap();
    let file = source.path().to_str().unwrap().to_string();
    let out = run(
        &server.addr,
        &[
            "--json",
            "policy",
            "compare",
            &file,
            "--neighbor",
            "192.0.2.1",
            "--policy",
            "p1",
        ],
    );
    assert!(
        out.status.success(),
        "policy compare must decode past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let chain = body["installed_chain"].as_array().unwrap();
    assert_eq!(chain.len(), 600);
    assert_eq!(chain[0].as_str(), Some(installed_chain[0].as_str()));
    assert_eq!(chain[599].as_str(), Some(installed_chain[599].as_str()));
    assert_eq!(body["candidate_chain"], serde_json::json!(["p1"]));
    assert_eq!(body["routes_evaluated"], 5);
    assert_eq!(body["newly_rejected"], 1);
    assert!(body["samples_truncated"].as_bool().unwrap());
    assert_eq!(body["newly_rejected_routes"][0]["prefix"], "198.18.0.0/15");
}
