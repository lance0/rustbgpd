//! Emitted-config gate for `tools/rs-config-render`: what the renderer
//! produces from its checked-in fixture must pass the real daemon's
//! `rustbgpd --check --strict` (which also compiles every referenced
//! `.rpol` file), and the fixture's deliberately-empty IRR bundle must
//! abort the render rather than emit a config at all.
//!
//! Strict, not plain `--check`: the renderer is the IXP adoption path, so
//! its output is the config an operator gates in a refresh loop every day.
//! A plain `--check` here passed while every rendered member session was
//! warned about for resolving no export policy — the tool taught operators
//! that the gate they run is noise.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rs_config_render::{
    Options, RenderError, SiteLocalFile, SiteLocalInput, render, render_site_local,
};
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::ir::{ValidationDimension, ValidationDisposition};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{AsnSet, PrefixSet, PrefixSetEntry, SetStore};
use rustbgpd_policy::{
    NamedPolicy, PolicyAction, PolicyChain, PolicyResult, RouteContext, RouteFamily,
    explain_chain_statements,
};
use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot};
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, AspaValidation, BgpRole, COMMUNITY_BLACKHOLE, Ipv4Prefix,
    LargeCommunity, Prefix, RpkiValidation, Safi,
};
use sha2::{Digest, Sha256};

const FIXTURE: &str = include_str!("../tools/rs-config-render/tests/fixtures/context-small.yml");

fn rtr_options() -> Options {
    Options {
        rtr_caches: vec!["127.0.0.1:3323".to_owned()],
        ..Options::default()
    }
}

fn aspa_context(reject_invalid: bool, blackhole: bool) -> serde_yaml::Value {
    let mut value: serde_yaml::Value = serde_yaml::from_str(FIXTURE).expect("fixture parses");
    value["clients"]
        .as_sequence_mut()
        .expect("clients list")
        .retain(|client| client["id"].as_str() == Some("AS4242_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .expect("irrdb_info mapping")
        .remove(serde_yaml::Value::String("AS197000_bundle".to_owned()));
    value["aspa_supported_by_target"] = true.into();
    value["rpki_aspas"] = serde_yaml::from_str("[]").unwrap();
    value["cfg"]["rpki_aspas"] = serde_yaml::from_str("{source: rtr}").unwrap();
    value["cfg"]["filtering"]["rpki_aspa_verification"] = serde_yaml::from_str(&format!(
        "{{enabled: true, reject_invalid: {reject_invalid}}}"
    ))
    .unwrap();
    value["cfg"]["communities"]["rpki_aspa_verification_invalid"] =
        serde_yaml::from_str("{std: '65500:16', lrg: '65500:1:16'}").unwrap();
    value["clients"][0]["asn"] = 3333.into();
    if blackhole {
        value["cfg"]["blackhole_filtering"]["policy_ipv4"] = "propagate-unchanged".into();
    }
    value
}

fn aspa_route<'a>(
    prefix: Prefix,
    as_path: &'a AsPath,
    communities: &'a [u32],
    large_communities: &'a [LargeCommunity],
    aspa_state: AspaValidation,
) -> RouteContext<'a> {
    RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities,
        large_communities,
        as_path_str: "3333 4444",
        as_path: Some(as_path),
        as_path_len: 2,
        origin_asn: Some(4444),
        validation_state: RpkiValidation::Valid,
        aspa_state,
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))),
        peer_asn: Some(3333),
        peer_group: None,
        route_type: None,
        family: Some(RouteFamily::Ipv4Unicast),
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

fn import_chain(
    rendered: &rs_config_render::Rendered,
    origins: &[u32],
    prefixes: &[Prefix],
    blackhole_prefix: Option<Prefix>,
) -> PolicyChain {
    let hygiene_file = RpolFile::parse(&rendered.files["policy/rs-hygiene.rpol"]).unwrap();
    let client_file = RpolFile::parse(&rendered.files["policy/client-as4242-1.rpol"]).unwrap();
    let mut store = SetStore::new();
    let hygiene = hygiene_file
        .compile_policy("rs-hygiene", &[], &mut store)
        .unwrap();
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::new(DatasetHandle::new(
        "client-as4242-1-origins",
        DatasetKind::Asn,
        DatasetData::Asn(AsnSet::new(origins.iter().copied())),
    )));
    bindings.insert(Arc::new(DatasetHandle::new(
        "client-as4242-1-prefixes",
        DatasetKind::Prefix,
        DatasetData::Prefix(PrefixSet::new(
            prefixes.iter().copied().map(PrefixSetEntry::exact),
        )),
    )));
    if let Some(prefix) = blackhole_prefix {
        bindings.insert(Arc::new(DatasetHandle::new(
            "client-as4242-1-blackhole-cover",
            DatasetKind::Prefix,
            DatasetData::Prefix(PrefixSet::new([PrefixSetEntry::exact(prefix)])),
        )));
    }
    let client = client_file
        .compile_policy_bound("client-as4242-1", &[], &mut store, &bindings)
        .unwrap()
        .unwrap();
    PolicyChain::from_named(vec![
        NamedPolicy::from_rpol("rs-hygiene".to_owned(), Arc::new(hygiene)),
        NamedPolicy::from_rpol("client-as4242-1".to_owned(), Arc::new(client)),
    ])
}

fn evaluate_import_chain(
    rendered: &rs_config_render::Rendered,
    prefix: Prefix,
    as_path: &AsPath,
    communities: &[u32],
    large_communities: &[LargeCommunity],
    aspa_state: AspaValidation,
    blackhole: bool,
) -> PolicyResult {
    let chain = import_chain(rendered, &[4444], &[prefix], blackhole.then_some(prefix));
    chain.evaluate(&aspa_route(
        prefix,
        as_path,
        communities,
        large_communities,
        aspa_state,
    ))
}

fn evaluate_import_chain_matched_terms(
    rendered: &rs_config_render::Rendered,
    prefix: Prefix,
    as_path: &AsPath,
    aspa_state: AspaValidation,
    origins: &[u32],
    prefixes: &[Prefix],
) -> (PolicyResult, Vec<String>) {
    let chain = import_chain(rendered, origins, prefixes, None);
    let route = aspa_route(prefix, as_path, &[], &[], aspa_state);
    let result = chain.evaluate(&route);
    let trace = explain_chain_statements(Some(&chain), &route);
    let terms = trace
        .steps
        .into_iter()
        .filter_map(|step| step.term_name)
        .collect();
    (result, terms)
}

fn evaluate_aspa_export(
    rendered: &rs_config_render::Rendered,
    prefix: Prefix,
    as_path: &AsPath,
    communities: &[u32],
    large_communities: &[LargeCommunity],
    aspa_state: AspaValidation,
) -> PolicyResult {
    let hygiene_file = RpolFile::parse(&rendered.files["policy/rs-hygiene.rpol"]).unwrap();
    let mut store = SetStore::new();
    let export = hygiene_file
        .compile_policy("rs-aspa-export", &[], &mut store)
        .unwrap();
    PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "rs-aspa-export".to_owned(),
        Arc::new(export),
    )])
    .evaluate(&aspa_route(
        prefix,
        as_path,
        communities,
        large_communities,
        aspa_state,
    ))
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn untouched_fixture_aborts_on_the_empty_irr_bundle() {
    match render(FIXTURE, &rtr_options()) {
        Err(RenderError::Implausible(items)) => {
            assert!(items.iter().any(|i| i.contains("AS51325_1")), "{items:?}");
        }
        other => panic!("expected implausible-set abort, got {other:?}"),
    }
}

#[test]
/// Load-bearing proof: dropping the active family ceiling or 37-minute to
/// 2,220-second conversion breaks the exact assertions; emitting a daemon-
/// invalid timer, or dropping the rendered export chain, breaks the real
/// `rustbgpd --check --strict` invocation.
fn emitted_config_passes_rustbgpd_check_strict() {
    // Drop the abort-proving client, then render the healthy context.
    let mut value: serde_yaml::Value = serde_yaml::from_str(FIXTURE).expect("fixture parses");
    value["clients"]
        .as_sequence_mut()
        .expect("clients list")
        .retain(|c| c["id"].as_str() != Some("AS51325_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .expect("irrdb_info mapping")
        .remove(serde_yaml::Value::String("AS51325_bundle".to_owned()));
    value["cfg"]["filtering"]["max_prefix"]["action"] = "restart".into();
    value["cfg"]["filtering"]["max_prefix"]["restart_after"] = 37.into();
    value["cfg"]["filtering"]["max_prefix"]["count_rejected_routes"] = false.into();
    let yaml = serde_yaml::to_string(&value).expect("context serializes");
    let rendered = render(&yaml, &rtr_options()).expect("healthy context renders");
    assert!(
        rendered.files["config.toml"]
            .contains("max_prefixes_ipv6_unicast = 1000\nmax_prefix_restart_seconds = 2220"),
        "{}",
        rendered.files["config.toml"]
    );
    let client = rendered.receipt["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["id"] == "AS197000_1")
        .unwrap();
    assert_eq!(client["max_prefix_restart_seconds"], 2220);

    let out_dir = tempfile::tempdir().expect("tempdir");
    for (rel_path, contents) in &rendered.files {
        let path = out_dir.path().join(rel_path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, contents).expect("write rendered file");
    }

    let config = out_dir.path().join("config.toml");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg("--check")
        .arg("--strict")
        .arg(&config)
        .output()
        .expect("run rustbgpd --check --strict");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "rustbgpd --check --strict rejected the emitted config\nstdout:\n{stdout}\nstderr:\n{stderr}",
    );
    // Assert the summary line, not just the exit code: a warning that
    // somehow exited 0 would otherwise pass this gate silently.
    assert!(
        stdout.contains("config OK"),
        "strict check exited 0 without a clean summary\nstdout:\n{stdout}\nstderr:\n{stderr}",
    );
}

#[test]
fn emitted_rtr_aspa_requires_target_capability() {
    let mut value = aspa_context(true, false);
    value["aspa_supported_by_target"] = false.into();
    let items = match render(&serde_yaml::to_string(&value).unwrap(), &rtr_options()) {
        Err(RenderError::Refused(items)) => items,
        other => panic!("expected target-capability refusal, got {other:?}"),
    };
    assert!(
        items
            .iter()
            .any(|item| item.contains("aspa_supported_by_target is false")),
        "{items:?}"
    );
}

fn verified_aspa_invalid_verdict(as_path: &AsPath) -> AspaValidation {
    let table = AspaTable::new(vec![AspaRecord {
        customer_asn: 4444,
        provider_asns: vec![5555],
    }]);
    let snapshot = ValidationSnapshot::new(None, Some(Arc::new(table)));
    let verdict = snapshot.validate_aspa(
        Some(as_path),
        (Afi::Ipv4, Safi::Unicast),
        rustbgpd_rpki::aspa_verify::validation_context(3333, Some(BgpRole::RouteServer)),
    );
    assert_eq!(verdict, AspaValidation::Invalid);
    verdict
}

#[test]
fn rendered_aspa_chains_follow_the_verifier() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let as_path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![3333, 4444])],
    };
    let verdict = verified_aspa_invalid_verdict(&as_path);
    let invalid_std = (65500u32 << 16) | 16;
    let invalid_lrg = LargeCommunity::new(65500, 1, 16);

    // reject_invalid: false accepts with the configured invalid tag, then the
    // export chain rejects the ordinary invalid route.
    let rendered = render(
        &serde_yaml::to_string(&aspa_context(false, false)).unwrap(),
        &rtr_options(),
    )
    .expect("ASPA reject_invalid=false renders");
    let import = evaluate_import_chain(&rendered, prefix, &as_path, &[], &[], verdict, false);
    assert_eq!(import.action, PolicyAction::Permit);
    assert!(
        import.modifications.communities_add.contains(&invalid_std),
        "{:?}",
        import.modifications
    );
    assert!(
        import
            .modifications
            .large_communities_add
            .contains(&invalid_lrg),
        "{:?}",
        import.modifications
    );
    let export = evaluate_aspa_export(&rendered, prefix, &as_path, &[], &[], verdict);
    assert_eq!(export.action, PolicyAction::Deny);

    // reject_invalid: true denies the same verified-invalid route on import.
    let rendered = render(
        &serde_yaml::to_string(&aspa_context(true, false)).unwrap(),
        &rtr_options(),
    )
    .expect("ASPA reject_invalid=true renders");
    let import = evaluate_import_chain(&rendered, prefix, &as_path, &[], &[], verdict, false);
    assert_eq!(import.action, PolicyAction::Deny);

    // An authorized BLACKHOLE request bypasses both ASPA decisions and never
    // receives the ASPA invalid tag.
    let rendered = render(
        &serde_yaml::to_string(&aspa_context(true, true)).unwrap(),
        &rtr_options(),
    )
    .expect("ASPA with blackhole filtering renders");
    let communities = [COMMUNITY_BLACKHOLE];
    let import = evaluate_import_chain(
        &rendered,
        prefix,
        &as_path,
        &communities,
        &[],
        verdict,
        true,
    );
    assert_eq!(import.action, PolicyAction::Permit);
    assert!(
        !import.modifications.communities_add.contains(&invalid_std),
        "{:?}",
        import.modifications
    );
    assert!(
        !import
            .modifications
            .large_communities_add
            .contains(&invalid_lrg),
        "{:?}",
        import.modifications
    );
    let export = evaluate_aspa_export(&rendered, prefix, &as_path, &communities, &[], verdict);
    assert_eq!(export.action, PolicyAction::Permit);
    assert!(
        !export.modifications.communities_add.contains(&invalid_std),
        "{:?}",
        export.modifications
    );
    assert!(
        !export
            .modifications
            .large_communities_add
            .contains(&invalid_lrg),
        "{:?}",
        export.modifications
    );
}

#[test]
fn white_listed_aspa_invalid_route_is_rejected_by_aspa_term() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 102, 0), 24));
    let as_path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![3333, 4444])],
    };
    let verdict = verified_aspa_invalid_verdict(&as_path);
    let mut value = aspa_context(true, false);
    value["clients"][0]["cfg"]["filtering"]["irrdb"]["white_list_route"] =
        serde_yaml::from_str("[{prefix: \"198.51.102.0\", length: 24}]").unwrap();
    let rendered = render(&serde_yaml::to_string(&value).unwrap(), &rtr_options())
        .expect("ASPA white-list context renders");
    let (result, terms) =
        evaluate_import_chain_matched_terms(&rendered, prefix, &as_path, verdict, &[4444], &[]);
    assert_eq!(result.action, PolicyAction::Deny, "{terms:?}");
    assert_eq!(
        terms.last().map(String::as_str),
        Some("reject-aspa-invalid"),
        "{terms:?}"
    );
}

#[test]
fn roa_as_route_object_aspa_invalid_route_is_rejected_by_aspa_term() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 102, 0), 24));
    let as_path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![3333, 4444])],
    };
    let verdict = verified_aspa_invalid_verdict(&as_path);
    let mut value = aspa_context(true, false);
    value["cfg"]["filtering"]["irrdb"]["use_rpki_roas_as_route_objects"] =
        serde_yaml::from_str("{enabled: true}").unwrap();
    let rendered = render(&serde_yaml::to_string(&value).unwrap(), &rtr_options())
        .expect("ASPA ROA-as-route-object context renders");
    let (result, terms) =
        evaluate_import_chain_matched_terms(&rendered, prefix, &as_path, verdict, &[4444], &[]);
    assert_eq!(result.action, PolicyAction::Deny, "{terms:?}");
    assert_eq!(
        terms.last().map(String::as_str),
        Some("reject-aspa-invalid"),
        "{terms:?}"
    );
}

#[test]
fn large_white_list_aspa_exemption_stays_within_depth_limit() {
    let mut value = aspa_context(true, false);
    value["cfg"]["filtering"]["irrdb"]["use_rpki_roas_as_route_objects"] =
        serde_yaml::from_str("{enabled: true}").unwrap();
    let mut white_list =
        vec![serde_yaml::from_str("{prefix: \"198.51.102.0\", length: 24}").unwrap()];
    for index in 1..300u32 {
        let prefix = format!("10.{}.{}.1", index / 250, index % 250 + 1);
        white_list
            .push(serde_yaml::from_str(&format!("{{prefix: \"{prefix}\", length: 32}}")).unwrap());
    }
    value["clients"][0]["cfg"]["filtering"]["irrdb"]["white_list_route"] =
        serde_yaml::Value::Sequence(white_list);
    let rendered = render(&serde_yaml::to_string(&value).unwrap(), &rtr_options())
        .expect("large white-list ASPA context renders");
    assert_candidate_passes_checks(&rendered.files);

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 102, 0), 24));
    let as_path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![3333, 4444])],
    };
    let verdict = verified_aspa_invalid_verdict(&as_path);
    let (result, terms) =
        evaluate_import_chain_matched_terms(&rendered, prefix, &as_path, verdict, &[4444], &[]);
    assert_eq!(result.action, PolicyAction::Deny, "{terms:?}");
    assert_eq!(
        terms.last().map(String::as_str),
        Some("reject-aspa-invalid"),
        "{terms:?}"
    );
}

#[test]
/// An enabled RTR-sourced ASPA context renders import rejection, the export
/// deny/strip policy, and RTR caches, and the daemon's strict check accepts it
/// (which also compiles the emitted `.rpol` policy).
fn emitted_rtr_aspa_policy_passes_rpol_and_daemon_checks() {
    let mut value: serde_yaml::Value = serde_yaml::from_str(FIXTURE).expect("fixture parses");
    value["clients"]
        .as_sequence_mut()
        .expect("clients list")
        .retain(|c| c["id"].as_str() != Some("AS51325_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .expect("irrdb_info mapping")
        .remove(serde_yaml::Value::String("AS51325_bundle".to_owned()));
    value["aspa_supported_by_target"] = true.into();
    value["rpki_aspas"] = serde_yaml::from_str("[]").unwrap();
    value["cfg"]["rpki_aspas"] = serde_yaml::from_str("{source: rtr}").unwrap();
    value["cfg"]["filtering"]["rpki_aspa_verification"] =
        serde_yaml::from_str("{enabled: true, reject_invalid: true}").unwrap();
    value["cfg"]["communities"]["rpki_aspa_verification_valid"] =
        serde_yaml::from_str("{std: '65500:40', lrg: '65500:1:40'}").unwrap();
    let rendered = render(&serde_yaml::to_string(&value).unwrap(), &rtr_options()).unwrap();
    let config = &rendered.files["config.toml"];
    assert!(
        config.contains("\n[rpki]\nlocal_revalidation = true\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n"),
        "{config}"
    );
    assert!(
        config.contains("\nexport_chain = [\"rs-aspa-export\", \"rs-transparent-export\"]\n"),
        "{config}"
    );
    assert!(
        rendered.files["policy/client-as4242-1.rpol"]
            .contains("term reject-aspa-invalid { if route.aspa == invalid { reject } }")
    );
    assert!(
        rendered.files["policy/client-as4242-1.rpol"]
            .contains("term tag-aspa-valid { if route.aspa == valid { add community 65500:40; add large-community 65500:1:40 } }")
    );
    assert!(rendered.files["policy/rs-hygiene.rpol"].contains(
        "term strip-aspa-valid { remove community 65500:40; remove large-community 65500:1:40 }"
    ));
    assert_candidate_passes_checks(&rendered.files);
}

fn assert_candidate_passes_checks(files: &std::collections::BTreeMap<String, String>) {
    for (path, source) in files.iter().filter(|(path, _)| path.ends_with(".rpol")) {
        let report = rustbgpd_policy::rpol::check_rpol(source);
        assert!(
            report.is_ok(),
            "{path}: diagnostics={:?} tests={:?}",
            report.diagnostics,
            report.tests
        );
    }
    let out_dir = tempfile::tempdir().unwrap();
    for (rel_path, contents) in files {
        let path = out_dir.path().join(rel_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(["--check", "--strict"])
        .arg(out_dir.path().join("config.toml"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("config OK"),
        "stdout={stdout} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
/// Both renderers' RPKI-valid IRR bypass (arouteserver ROAs as route objects
/// with its tag and scrub, origin validation off; IXP Manager's guarded prefix
/// term) compiles, passes its in-language tests, and passes the daemon's
/// strict check.
fn rpki_valid_irr_bypass_passes_rpol_and_daemon_checks() {
    let mut value: serde_yaml::Value = serde_yaml::from_str(FIXTURE).unwrap();
    value["clients"]
        .as_sequence_mut()
        .unwrap()
        .retain(|c| c["id"].as_str() != Some("AS51325_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .unwrap()
        .remove(serde_yaml::Value::String("AS51325_bundle".into()));
    value["cfg"]["filtering"]["rpki_bgp_origin_validation"]["enabled"] = false.into();
    value["cfg"]["filtering"]["irrdb"]["use_rpki_roas_as_route_objects"] =
        serde_yaml::from_str("{enabled: true}").unwrap();
    value["cfg"]["communities"]["prefix_validated_via_rpki_roas"] =
        serde_yaml::from_str("{std: '65500:3', lrg: '65500:1:3'}").unwrap();
    let rendered = render(&serde_yaml::to_string(&value).unwrap(), &rtr_options()).unwrap();
    assert!(rendered.files["config.toml"].contains("\n[rpki]\n[[rpki.cache_servers]]\n"));
    assert!(rendered.files["policy/rs-hygiene.rpol"].contains("term scrub-rpki-roa-tag"));
    assert!(
        rendered.files["policy/client-as4242-1.rpol"]
            .contains("term accept-rpki-roa-as-route-object")
    );
    assert_candidate_passes_checks(&rendered.files);

    let binding = rs_config_render::ixp_manager_host::RenderBinding::new(
        "b2-rs1-lan1-ipv4",
        std::path::Path::new("/var/lib/rustbgpd/b2-rs1-lan1-ipv4"),
    )
    .unwrap();
    let candidate = rs_config_render::ixp_manager::render_document(
        include_bytes!("../tools/rs-config-render/tests/fixtures/ixp-manager-v1-supported.json"),
        300,
        &binding,
        rs_config_render::ixp_manager::SchemaVersion::V1,
    )
    .unwrap();
    assert!(candidate.files["policy/client-3.rpol"].contains("&& route.rpki != valid { reject }"));
    assert_candidate_passes_checks(&candidate.files);
}

/// RPKI and ASPA disposition of every rendered neighbor's import chain, as
/// `rbgp doctor` reads it. The chain is compiled from the rendered files.
fn import_dispositions(
    files: &std::collections::BTreeMap<String, String>,
) -> Vec<[ValidationDisposition; 2]> {
    let policies: Vec<RpolFile> = files
        .iter()
        .filter(|(path, _)| path.ends_with(".rpol"))
        .map(|(_, source)| RpolFile::parse(source).unwrap())
        .collect();
    let mut store = SetStore::new();
    let mut bindings = DatasetBindings::new();
    for (name, kind) in policies.iter().flat_map(RpolFile::dataset_decls) {
        let data = match kind {
            DatasetKind::Asn => DatasetData::Asn(AsnSet::new([4444])),
            _ => DatasetData::Prefix(PrefixSet::new([])),
        };
        bindings.insert(Arc::new(DatasetHandle::new(name, kind, data)));
    }
    let config: toml::Value = toml::from_str(&files["config.toml"]).unwrap();
    config["neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|neighbor| {
            let chain = PolicyChain::from_named(
                neighbor["import_policy_chain"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| {
                        let name = name.as_str().unwrap();
                        let policy = policies
                            .iter()
                            .find_map(|file| {
                                file.compile_policy_bound(name, &[], &mut store, &bindings)
                                    .ok()
                            })
                            .unwrap()
                            .unwrap();
                        NamedPolicy::from_rpol(name.to_owned(), Arc::new(policy))
                    })
                    .collect(),
            );
            [ValidationDimension::Rpki, ValidationDimension::Aspa].map(|dimension| {
                chain
                    .compiled()
                    .invalid_validation_disposition(dimension, &mut 0, 100_000)
            })
        })
        .collect()
}

/// A renderer that rejects invalid routes must not leave the operator with a
/// `rbgp doctor` warning about it. The shared hygiene policy loops over the AS
/// path before its RPKI check.
#[test]
fn rendered_import_chains_are_proven_to_deny_invalid_routes() {
    use ValidationDisposition::{Enforced, Unknown};

    let rendered = |reject_aspa, blackhole| {
        let context = aspa_context(reject_aspa, blackhole);
        let files = render(&serde_yaml::to_string(&context).unwrap(), &rtr_options())
            .unwrap()
            .files;
        assert!(files["policy/rs-hygiene.rpol"].contains("for asn in route.as-path"));
        import_dispositions(&files)
    };
    assert_eq!(rendered(true, false), [[Enforced, Enforced]]);
    assert_eq!(rendered(false, false), [[Enforced, Unknown]]);
    // An authorized blackhole route is accepted ahead of both checks.
    assert_eq!(rendered(true, true), [[Unknown, Unknown]]);

    let candidate = rs_config_render::ixp_manager::render_document(
        include_bytes!("../tools/rs-config-render/tests/fixtures/ixp-manager-v1-supported.json"),
        300,
        &rs_config_render::ixp_manager_host::RenderBinding::new(
            "b2-rs1-lan1-ipv4",
            std::path::Path::new("/var/lib/rustbgpd/b2-rs1-lan1-ipv4"),
        )
        .unwrap(),
        rs_config_render::ixp_manager::SchemaVersion::V1,
    )
    .unwrap();
    let dispositions = import_dispositions(&candidate.files);
    assert!(!dispositions.is_empty());
    for disposition in dispositions {
        assert_eq!(disposition, [Enforced, Enforced]);
    }
}

#[test]
fn emitted_blackhole_policy_passes_rpol_and_daemon_checks() {
    let mut value: serde_yaml::Value = serde_yaml::from_str(FIXTURE).expect("fixture parses");
    value["clients"]
        .as_sequence_mut()
        .unwrap()
        .retain(|c| c["id"].as_str() != Some("AS51325_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .unwrap()
        .remove(serde_yaml::Value::String("AS51325_bundle".into()));
    value["cfg"]["blackhole_filtering"]["policy_ipv4"] = "rewrite-next-hop".into();
    value["cfg"]["blackhole_filtering"]["rewrite_next_hop_ipv4"] = "192.0.2.66".into();
    value["cfg"]["blackhole_filtering"]["add_noexport"] = true.into();
    value["clients"][0]["cfg"]["blackhole_filtering"] = serde_yaml::from_str(
        "{client_community: {action: replace, std: '4242:666', lrg: '4242:666:0'}}",
    )
    .unwrap();
    value["cfg"]["communities"]["blackholing"]["std"] = "65500:666".into();
    value["cfg"]["communities"]["blackholing"]["lrg"] = "65500:666:1".into();
    value["cfg"]["communities"]["blackholing"]["ext"] = "RT:192.0.2.1:65535".into();
    let prefix = &mut value["irrdb_info"]["AS4242_bundle"]["prefixes"][0];
    prefix["exact"] = false.into();
    prefix["ge"] = 26.into();
    prefix["le"] = 28.into();
    let policy = b"policy site-tag { term t { add community 65000:42; accept } }";
    let merge = b"[policy]\nexport_chain=[\"site-tag\"]";
    let site = SiteLocalInput {
        merge: SiteLocalFile {
            source_path: "merge.toml".into(),
            bytes: merge.to_vec(),
        },
        policies: vec![SiteLocalFile {
            source_path: "site.rpol".into(),
            bytes: policy.to_vec(),
        }],
    };
    let rendered = render_site_local(
        &serde_yaml::to_string(&value).unwrap(),
        &rtr_options(),
        &site,
    )
    .unwrap();
    assert!(rendered.files["config.toml"].contains("set_next_hop = \"192.0.2.66\""));
    assert!(
        rendered.files["config.toml"]
            .contains("set_community_add = [\"NO_EXPORT\", \"4242:666\", \"LC:4242:666:0\"]")
    );
    assert!(
        rendered.files["config.toml"]
            .contains("export_policy_chain = [\"site-tag\", \"rs-blackhole-export-1\"]")
    );
    assert_eq!(
        rendered.receipt["site_local"]["config_sha256"],
        sha256(rendered.files["config.toml"].as_bytes())
    );
    assert_eq!(
        rendered.receipt["site_local"]["extra_policies"][0]["emitted_sha256"],
        sha256(policy)
    );
    for (path, source) in rendered
        .files
        .iter()
        .filter(|(path, _)| path.ends_with(".rpol"))
    {
        let mut source = source.clone();
        if path == "policy/rs-hygiene.rpol" {
            source.push_str(r#"
test bh-invalid-passes-hygiene { route { family ipv4-unicast; prefix 203.0.113.0/26; communities [BLACKHOLE]; as-path "4242"; rpki invalid } expect rs-hygiene == accept }
"#);
        }
        if path == "policy/client-as4242-1.rpol" {
            let cases = r#"
test bh-v25-reject { route { family ipv4-unicast; prefix 203.0.113.0/25; communities [BLACKHOLE]; as-path "4242" } expect client-as4242-1 == reject }
test bh-v26-accept { route { family ipv4-unicast; prefix 203.0.113.0/26; communities [BLACKHOLE]; as-path "4242" } expect client-as4242-1 == accept with community BLACKHOLE }
test bh-v26-invalid-accept { route { family ipv4-unicast; prefix 203.0.113.0/26; communities [BLACKHOLE]; as-path "4242"; rpki invalid } expect client-as4242-1 == accept with community BLACKHOLE }
test bh-v32-accept { route { family ipv4-unicast; prefix 203.0.113.0/32; communities [BLACKHOLE]; as-path "4242" } expect client-as4242-1 == accept with community BLACKHOLE }
test ordinary-v24-invalid-reject { route { family ipv4-unicast; prefix 198.51.100.0/24; as-path "4242"; rpki invalid } expect client-as4242-1 == reject }
test bh-unmarked-reject { route { family ipv4-unicast; prefix 203.0.113.0/32; as-path "4242" } expect client-as4242-1 == reject }
test bh-uncovered-reject { route { family ipv4-unicast; prefix 8.8.8.8/32; communities [BLACKHOLE]; as-path "4242" } expect client-as4242-1 == reject }
test bh-origin-reject { route { family ipv4-unicast; prefix 203.0.113.0/32; communities [BLACKHOLE]; as-path "4244" } expect client-as4242-1 == reject }
test bh-std { route { family ipv4-unicast; prefix 203.0.113.0/26; communities [65500:666]; as-path "4242" } expect client-as4242-1 == accept with community BLACKHOLE }
test bh-large { route { family ipv4-unicast; prefix 203.0.113.0/26; large-communities [65500:666:1]; as-path "4242" } expect client-as4242-1 == accept with community BLACKHOLE }
test bh-ext { route { family ipv4-unicast; prefix 203.0.113.0/26; ext-communities [RT:192.0.2.1:65535]; as-path "4242" } expect client-as4242-1 == accept with community BLACKHOLE }
"#;
            let overrides = "dataset client-as4242-1-origins { 4242 } dataset client-as4242-1-prefixes { 198.51.100.0/24 } dataset client-as4242-1-blackhole-cover { 203.0.113.0/24 ge 26 le 32 }";
            source.push_str(&cases.replace("{ route", &format!("{{ {overrides} route")));
        }
        let report = rustbgpd_policy::rpol::check_rpol(&source);
        assert!(
            report.is_ok(),
            "{path}: diagnostics={:?} tests={:?}\n{source}",
            report.diagnostics,
            report.tests
        );
    }
    let out_dir = tempfile::tempdir().unwrap();
    for (rel_path, contents) in &rendered.files {
        let path = out_dir.path().join(rel_path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(["--check", "--strict"])
        .arg(out_dir.path().join("config.toml"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
