use super::*;

#[test]
fn rfc_fix_flowspec_rate_additions_at_policy_load() {
    for (kind, label) in [
        ("8006", "traffic-rate-bytes"),
        ("800c", "traffic-rate-packets"),
    ] {
        let load = |action: &str, bits: &str| {
            let source = format!(
                "policy p {{ term t {{ {action} ext-community 0x{kind}fde8{bits}; accept }} }}"
            );
            load_dir(&rpol_directional_config_dir(&source, "", "\"p\""))
        };
        load("add", "00000000").expect("explicit discard");
        load("add", "3f800000").expect("positive rate");
        load("remove", "bf800000").expect("received rates can still be removed");
        for bits in ["bf800000", "7fc00000"] {
            let error = load("add", bits).unwrap_err();
            assert!(error.contains(label), "{error}");
        }
    }
}

#[test]
fn non_directory_parent_of_rpol_file_is_not_recorded_as_a_file_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let plain = dir.path().join("plain");
    fs::write(&plain, "not a directory").unwrap();
    let mut config = parse(valid_toml()).expect("config");
    config.policy.rpol_files = vec![plain.join("child.rpol").display().to_string()];
    let limits = config.candidate_source_limits();
    assert!(
        !limits.root_files.contains(&plain.canonicalize().unwrap()),
        "a derived parent that is not a directory must not become a file root"
    );
}

#[test]
fn explicit_file_root_wins_when_the_same_path_is_also_a_derived_parent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let plain = dir.path().join("plain");
    fs::write(&plain, "not a directory").unwrap();
    let mut config = parse(valid_toml()).expect("config");
    config.policy.rpol_roots = vec![plain.display().to_string()];
    config.policy.rpol_files = vec![plain.join("child.rpol").display().to_string()];
    let limits = config.candidate_source_limits();
    let canonical = plain.canonicalize().unwrap();
    assert!(limits.root_files.contains(&canonical));
    assert!(!limits.roots.contains(&canonical));
    assert!(crate::config::confined_source_path(&plain, &limits, true).is_ok());
}

#[test]
fn derived_parent_drops_a_filtered_prior_file_root_without_claiming_to_keep_it() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("shared");
    fs::write(&path, "a file when accepted").unwrap();
    let mut prior_config = parse(valid_toml()).expect("prior config");
    prior_config.policy.rpol_roots = vec![path.display().to_string()];
    let prior = prior_config.candidate_source_limits();
    let canonical_file = path.canonicalize().unwrap();
    assert!(prior.root_files.contains(&canonical_file));

    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let child = path.join("child.rpol");
    fs::write(&child, "policy p { term t { accept } }\n").unwrap();
    let mut next = parse(valid_toml()).expect("next config");
    next.policy.rpol_files = vec![child.display().to_string()];

    let sink = Sink(Arc::new(Mutex::new(Vec::new())));
    let writer_sink = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer_sink.clone())
        .finish();
    let limits = tracing::subscriber::with_default(subscriber, || {
        drop(next.candidate_source_limits_with_prior(Some(&prior)));
        tracing::callsite::rebuild_interest_cache();
        sink.0.lock().unwrap().clear();
        next.candidate_source_limits_with_prior(Some(&prior))
    });
    let output = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log output");
    assert!(
        !output.contains("keeping the previously accepted confinement root"),
        "{output}"
    );
    let canonical_dir = path.canonicalize().unwrap();
    assert_eq!(limits.configured_roots.get(&path), Some(&None));
    assert!(!limits.roots.contains(&canonical_dir));
    assert!(!limits.root_files.contains(&canonical_file));
}

#[test]
fn unchanged_sighup_keeps_a_missing_root_unresolved_and_warns_when_it_appears() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    for symlink_case in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().unwrap();
        let root = base.join("later");
        let config_path = base.join("config.toml");
        let toml = format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
             [global.telemetry]\nlog_format = \"json\"\n\n\
             [policy]\nrpol_roots = [{root:?}]\n",
            root = root.display().to_string(),
        );
        fs::write(&config_path, tier_authorized_uds_test_config(&toml)).unwrap();
        let accepted =
            crate::config::AcceptedConfigSnapshot::load(&config_path, None).expect("accepted");
        assert_eq!(
            accepted
                .candidate_source_limits()
                .configured_roots
                .get(&root),
            Some(&None),
            "missing root must be recorded unresolved at accept"
        );

        let leak_parent = if symlink_case {
            let outside = base.join("outside");
            fs::create_dir(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, &root).unwrap();
            outside
        } else {
            fs::create_dir(&root).unwrap();
            root.clone()
        };
        let leak = leak_parent.join("leak.rpol");
        fs::write(&leak, "policy leak { term rest { accept } }\n").unwrap();

        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let writer_sink = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer_sink.clone())
            .finish();
        let live_bindings = accepted.config_ref().policy.dataset_bindings.clone();
        let reloaded = tracing::subscriber::with_default(subscriber, || {
            drop(
                crate::config::AcceptedConfigSnapshot::load_for_reload(
                    &config_path,
                    &accepted,
                    &live_bindings,
                )
                .expect("warm reload"),
            );
            tracing::callsite::rebuild_interest_cache();
            sink.0.lock().unwrap().clear();
            crate::config::AcceptedConfigSnapshot::load_for_reload(
                &config_path,
                &accepted,
                &live_bindings,
            )
            .expect("unchanged reload")
        });
        let output = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log");
        assert!(
            output.contains("keeping the previously accepted confinement root"),
            "symlink_case={symlink_case}: {output}"
        );
        let limits = reloaded.candidate_source_limits();
        assert_eq!(limits.configured_roots.get(&root), Some(&None));
        assert!(!limits.roots.contains(&leak_parent.canonicalize().unwrap()));

        let candidate = format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
             [global.telemetry]\nlog_format = \"json\"\n\n\
             [policy]\nrpol_files = [{leak:?}]\n",
            leak = leak.display().to_string(),
        );
        let error = Config::load_rpc_candidate(
            &tier_authorized_uds_test_config(&candidate),
            "candidate",
            false,
            Some(&limits),
        )
        .expect_err("unchanged SIGHUP must not adopt a root that appeared later");
        assert!(
            error.to_string().contains("is not a file under"),
            "symlink_case={symlink_case}: {error}"
        );
    }
}

#[test]
fn api_commits_keep_protected_identities_bounded_by_credentials() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().canonicalize().unwrap();
    let token = base.join("token");
    fs::write(&token, "secret\n").unwrap();
    let config_path = base.join("config.toml");
    fs::write(&config_path, "old").unwrap();
    let mut config = parse(valid_toml()).expect("config");
    config.file_path = Some(config_path.clone());
    config
        .global
        .telemetry
        .grpc_uds
        .as_mut()
        .expect("tier test config has grpc_uds")
        .token_file = Some(token.display().to_string());
    let canonical_token = token.canonicalize().unwrap();
    let mut snapshot = crate::config::AcceptedConfigSnapshot::from_config_for_test(config);
    let initial = snapshot
        .candidate_source_limits()
        .protected_identities
        .len();
    assert_eq!(initial, 1, "only the credential identity is recorded");
    for commit in 0..40 {
        let next = base.join(format!(".config-{commit}"));
        fs::write(&next, "new").unwrap();
        fs::rename(&next, &config_path).unwrap();
        snapshot = snapshot.derive_config(snapshot.config()).expect("commit");
        let limits = snapshot.candidate_source_limits();
        assert_eq!(
            limits.protected_identities.len(),
            initial,
            "commit {commit} grew identities"
        );
        assert!(
            limits
                .protected_identities
                .iter()
                .all(|(path, _)| path == &canonical_token)
        );
    }
}

#[test]
fn rpol_default_action_survives_imported_parameterized_chain_splicing() {
    use rustbgpd_policy::{PolicyAction, RouteContext};

    let imported = "policy customer-in(lp: u32) {
        default-action reject
        term shape { set med 23 }
        term authorized { if route.local-pref == lp { accept } }
    }
    policy deny-tail { default-action reject }";
    for (references, accepted_action) in [
        (
            r#""continue-default", "customer-in(200)", "toml-pass""#,
            PolicyAction::Permit,
        ),
        (
            r#""continue-default", "customer-in(200)", "deny-tail""#,
            PolicyAction::Deny,
        ),
    ] {
        let dir = rpol_config_dir(
            "import \"defaults.rpol\"\npolicy continue-default { default-action accept }",
            references,
        );
        fs::write(dir.path().join("policies/defaults.rpol"), imported).unwrap();
        let config = load_dir(&dir).expect("imported default declarations load");
        let (chain, _) = config
            .effective_policy_chains_for_neighbor(&config.neighbors[0])
            .expect("parameterized defaults resolve");
        let chain = chain.expect("configured chain");
        assert_eq!(
            chain.compiled().policies[1].default_action,
            PolicyAction::Deny
        );
        let ctx = RouteContext {
            local_pref: Some(200),
            ..route_server_test_context(
                route_server_test_prefix("192.0.2.0/24"),
                rustbgpd_wire::RpkiValidation::NotFound,
                rustbgpd_wire::AspaValidation::Unknown,
            )
        };
        let accepted = chain.evaluate(&ctx);
        assert_eq!(accepted.action, accepted_action);
        assert_eq!(
            accepted.modifications.set_med,
            (accepted_action == PolicyAction::Permit).then_some(23)
        );
        let unmatched = RouteContext {
            local_pref: Some(100),
            ..ctx
        };
        let (denied, attribution) =
            rustbgpd_policy::evaluate_chain_with_attribution(Some(&chain), &unmatched);
        assert_eq!(denied.action, PolicyAction::Deny);
        assert!(denied.modifications.is_empty());
        assert_eq!(
            attribution.matched_policy.as_deref(),
            Some("customer-in(200)")
        );
    }
}

#[test]
fn rpol_files_load_resolve_and_evaluate_in_chains() {
    let dir = rpol_config_dir(
        RPOL_SOURCE,
        r#""customer-in(200)", "bogon-filter", "toml-pass""#,
    );
    let config = load_dir(&dir).expect("config with rpol files loads");

    // Relative path rewritten absolute against the config dir.
    assert_eq!(config.policy.rpol_files.len(), 1);
    assert!(
        Path::new(&config.policy.rpol_files[0]).is_absolute(),
        "{:?}",
        config.policy.rpol_files[0]
    );
    assert_eq!(config.policy.rpol.policies.len(), 2);

    // Resolver equivalence: the neighbor's effective import chain
    // carries pre-compiled rpol members mixed with the TOML policy,
    // and routes flow / are denied per the policy through the same
    // chain-eval seam sessions use.
    let neighbor = &config.neighbors[0];
    let (import, _) = config
        .effective_policy_chains_for_neighbor(neighbor)
        .expect("chains resolve");
    let import = import.expect("import chain configured");
    assert_eq!(import.policies.len(), 3);
    assert_eq!(import.policies[0].name.as_deref(), Some("customer-in(200)"));
    assert!(import.policies[0].rpol.is_some());
    assert!(import.policies[2].rpol.is_none());

    let ctx = |prefix: Prefix| rustbgpd_policy::RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let customer = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        "10.10.3.0".parse().unwrap(),
        24,
    ));
    let bogon = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        "127.0.0.0".parse().unwrap(),
        8,
    ));
    let (result, eval) =
        rustbgpd_policy::evaluate_chain_with_attribution(Some(&import), &ctx(customer));
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
    assert_eq!(result.modifications.set_local_pref, Some(200));
    assert_eq!(
        eval.matched_policy.as_deref(),
        Some(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
    );
    let (result, eval) =
        rustbgpd_policy::evaluate_chain_with_attribution(Some(&import), &ctx(bogon));
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Deny);
    assert_eq!(eval.matched_policy.as_deref(), Some("bogon-filter"));
}

/// LAN-888: a config load emits one phase-attributed timing line
/// (`config source loaded` with `toml_parse_ms` / `rpol_load_ms` /
/// `dataset_bind_ms` / `validate_ms` nested inside `elapsed_ms`), and the
/// once-per-`RpolFile` set-table intern stamps its own line — so a SIGHUP
/// reload's daemon log attributes where load time went with no harness.
#[test]
fn config_load_emits_phase_timing_fields() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let sink = Sink(Arc::new(Mutex::new(Vec::new())));
    let writer_sink = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer_sink.clone())
        .finish();

    let dir = rpol_config_dir(RPOL_SOURCE, r#""customer-in(200)", "bogon-filter""#);
    tracing::subscriber::with_default(subscriber, || {
        // Sibling tests reach these callsites with no subscriber installed,
        // which caches `Interest::never()` process-wide, and a scoped
        // subscriber does not invalidate that cache. Warm the callsites, then
        // re-register them against this subscriber; a callsite is registered
        // once, so the measured load below cannot lose the race afterwards.
        drop(load_dir(&dir).expect("config with rpol files loads"));
        tracing::callsite::rebuild_interest_cache();
        sink.0.lock().unwrap().clear();

        let config = load_dir(&dir).expect("config with rpol files loads");
        // Chain resolution reaches the once-per-file set-table intern
        // regardless of whether validation already built it.
        config
            .effective_policy_chains_for_neighbor(&config.neighbors[0])
            .expect("chains resolve");
    });

    let output = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log output");
    let loaded = output
        .lines()
        .find(|line| line.contains("config source loaded"))
        .unwrap_or_else(|| panic!("config load emits its timing line; captured: {output}"));
    let json: serde_json::Value = serde_json::from_str(loaded).expect("structured log line");
    let fields = &json["fields"];
    let phase = |name: &str| {
        fields[name]
            .as_u64()
            .unwrap_or_else(|| panic!("{name} must be a u64 field on: {loaded}"))
    };
    assert!(
        phase("toml_parse_ms")
            + phase("rpol_load_ms")
            + phase("rpol_test_ms")
            + phase("dataset_bind_ms")
            + phase("validate_ms")
            <= phase("elapsed_ms"),
        "phase timings must nest inside the total: {loaded}"
    );
    assert!(
        output.contains("interned rpol set tables built"),
        "set-table intern build must stamp its own timing line"
    );
}

/// The real startup roster resolves neighbors through bounded set-interning
/// chunks. Common `.rpol` set content within one chunk must share its backing
/// index, distinct content must not alias, and allocation identity must remain
/// invisible to structural policy equality / reload planning.
///
/// Red proofs:
/// - restoring one `SetStore` per neighbor makes the within-chunk `ptr_eq` red;
/// - interning distinct set contents under one key makes the non-alias red;
/// - changing compiled-chain equality to allocation identity makes the
///   independently resolved equality and no-impact diff assertions red.
#[test]
fn resolved_neighbor_batch_shares_only_content_equal_rpol_sets() {
    let source = r"
prefix-set shared { 10.0.0.0/8 le 32, 192.0.2.0/24 }
prefix-set distinct { 198.51.100.0/24, 203.0.113.0/24 }

policy shared-import {
    term allow { if route.prefix in shared { accept } }
}
policy distinct-import {
    term allow { if route.prefix in distinct { accept } }
}
";
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("policies")).expect("mkdir");
    fs::write(dir.path().join("policies/core.rpol"), source).expect("write rpol");
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["policies/core.rpol"]

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["shared-import"]

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65003
import_policy_chain = ["shared-import"]

[[neighbors]]
address = "192.0.2.3"
remote_asn = 65004
import_policy_chain = ["distinct-import"]
"#;
    fs::write(
        dir.path().join("config.toml"),
        tier_authorized_uds_test_config(toml),
    )
    .expect("write config");
    let config = load_dir(&dir).expect("sharing fixture loads");
    let resolved = config
        .resolved_neighbors()
        .expect("startup roster resolves");

    let named_set = |neighbor: &ResolvedNeighbor, name: &str| {
        let chain = neighbor.import_policy.as_ref().expect("import chain");
        let compiled = chain.policies[0].rpol.as_ref().expect("rpol member");
        let index = compiled
            .prefix_set_names
            .iter()
            .position(|candidate| candidate.as_deref() == Some(name))
            .expect("named set");
        std::sync::Arc::clone(&compiled.prefix_sets[index])
    };
    let first = named_set(&resolved[0], "shared");
    let second = named_set(&resolved[1], "shared");
    let distinct = named_set(&resolved[2], "distinct");
    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "content-equal sets in one resolved roster must share one index"
    );
    assert!(
        !std::sync::Arc::ptr_eq(&first, &distinct),
        "content-distinct sets must never alias"
    );

    let independently_resolved = config
        .resolve_neighbor(&config.neighbors[0])
        .expect("standalone resolution");
    assert_eq!(
        resolved[0].import_policy, independently_resolved.import_policy,
        "shared allocation identity must not change structural chain equality"
    );
    let unchanged = diff_config(&config, &config.clone());
    assert!(
        unchanged.effective_neighbor_impact.is_empty(),
        "allocation identity must not manufacture reload impact: {:?}",
        unchanged.effective_neighbor_impact
    );
}

/// Every resolved neighbor shares one canonical copy of an rpol set's
/// data, without changing neighbor order: the compiled unit interns
/// its sets once and every chain instantiation clones the `Arc`s
/// (LAN-788 — per-chunk re-interning gave 320 IRR-scale peers ten
/// independent multi-million-entry copies).
///
/// Red proofs:
/// - restoring per-chain interning (`Lowerer::new` re-interning
///   through the caller's store) makes the identity and
///   canonical-copy-count assertions red;
/// - reordering resolution output makes the address-order assertion
///   red.
#[test]
fn resolved_neighbor_set_sharing_is_global_and_ordered() {
    let source = r"
prefix-set shared { 10.0.0.0/8 le 32, 192.0.2.0/24 }
policy shared-import {
    term allow { if route.prefix in shared { accept } }
}
";
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("policies")).expect("mkdir");
    fs::write(dir.path().join("policies/core.rpol"), source).expect("write rpol");
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["policies/core.rpol"]

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
import_policy_chain = ["shared-import"]
"#;
    fs::write(
        dir.path().join("config.toml"),
        tier_authorized_uds_test_config(toml),
    )
    .expect("write config");
    let mut config = load_dir(&dir).expect("bounded-sharing fixture loads");
    let template = config.neighbors[0].clone();
    config.neighbors = (0..65)
        .map(|index| {
            let mut neighbor = template.clone();
            neighbor.address = format!("192.0.2.{}", index + 1);
            neighbor.remote_asn = (65_002 + index).into();
            neighbor
        })
        .collect();

    let resolved = config
        .resolved_neighbors()
        .expect("bounded roster resolves");
    let set = |neighbor: &ResolvedNeighbor| {
        std::sync::Arc::clone(
            &neighbor.import_policy.as_ref().unwrap().policies[0]
                .rpol
                .as_ref()
                .unwrap()
                .prefix_sets[0],
        )
    };
    assert!(std::sync::Arc::ptr_eq(
        &set(&resolved[0]),
        &set(&resolved[31])
    ));
    assert!(std::sync::Arc::ptr_eq(
        &set(&resolved[31]),
        &set(&resolved[32])
    ));
    let canonical_copies: std::collections::HashSet<_> = resolved
        .iter()
        .map(|neighbor| std::sync::Arc::as_ptr(&set(neighbor)))
        .collect();
    assert_eq!(
        canonical_copies.len(),
        1,
        "all 65 peers must share one canonical copy of the set data"
    );
    let actual_order: Vec<_> = resolved
        .iter()
        .map(|neighbor| neighbor.transport_config.remote_addr.ip().to_string())
        .collect();
    let expected_order: Vec<_> = config
        .neighbors
        .iter()
        .map(|neighbor| neighbor.address.clone())
        .collect();
    assert_eq!(actual_order, expected_order);
}

/// LAN-300: a config-referenced `.rpol` file resolves its `import`
/// graph — from its own directory and from `[policy] rpol_roots`
/// (rewritten absolute like `rpol_files`) — and a broken import
/// anywhere rejects the whole load (one atomic candidate per unit,
/// ADR-0103 Decision 8.1).
#[test]
fn rpol_imports_resolve_through_config_roots_and_fail_atomically() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("policies")).expect("mkdir");
    fs::create_dir_all(dir.path().join("shared/lib")).expect("mkdir");
    fs::write(
        dir.path().join("shared/lib/bogons.rpol"),
        "prefix-set bogons { 127.0.0.0/8 le 32 }",
    )
    .expect("write lib");
    fs::write(
        dir.path().join("policies/core.rpol"),
        "import \"lib/bogons.rpol\"\n\
         policy edge-in { term bogon { if route.prefix in bogons { reject } } }",
    )
    .expect("write rpol");
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["policies/core.rpol"]
rpol_roots = ["shared"]
import_chain = ["edge-in"]
"#;
    fs::write(
        dir.path().join("config.toml"),
        tier_authorized_uds_test_config(toml),
    )
    .expect("write config");
    let config = load_dir(&dir).expect("config with rpol imports loads");
    // Roots rewritten absolute, like rpol_files.
    assert_eq!(config.policy.rpol_roots.len(), 1);
    assert!(Path::new(&config.policy.rpol_roots[0]).is_absolute());
    // The imported prefix-set participates in the compiled chain.
    let chain = config.import_chain().expect("resolves").expect("present");
    let ctx = rustbgpd_policy::RouteContext {
        prefix: Some(Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "127.0.0.1".parse().unwrap(),
            32,
        ))),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Deny);

    // Break the imported leaf: the WHOLE config load is rejected —
    // no partial registry, and the diagnostic names the leaf file.
    fs::write(
        dir.path().join("shared/lib/bogons.rpol"),
        "prefix-set bogons { not-a-prefix }",
    )
    .expect("rewrite lib");
    let err = load_dir(&dir).expect_err("broken import rejects the load");
    assert!(err.contains("bogons.rpol"), "names the leaf module: {err}");
}

#[test]
fn rpol_default_graph_budget_fits_a_multi_mib_irr_scale_unit() {
    // A single ~9 MiB unit — over the pre-configurable 8 MiB budget —
    // loads under the default (IRR-scale renders are single files well
    // past 8 MiB).
    let padding = format!("# padding\n{}\n", "#".repeat(9 * 1024 * 1024));
    let source = format!("{RPOL_BUDGET_POLICY}{padding}");
    let dir = rpol_budget_config_dir(&source, "");
    let config = load_dir(&dir).expect("multi-MiB rpol unit loads under the default budget");
    assert_eq!(
        config.policy.rpol_max_graph_bytes,
        rustbgpd_policy::rpol::DEFAULT_MAX_GRAPH_BYTES
    );
}

#[test]
fn rpol_unit_over_the_configured_graph_budget_is_rejected() {
    // ~1.5 MiB unit against the 1 MiB floor: same diagnostic shape as
    // the pre-configurable budget.
    let padding = format!("# padding\n{}\n", "#".repeat(1536 * 1024));
    let source = format!("{RPOL_BUDGET_POLICY}{padding}");
    let dir = rpol_budget_config_dir(&source, "rpol_max_graph_bytes = 1048576");
    let err = load_dir(&dir).expect_err("unit over the configured budget rejects the load");
    assert!(
        err.contains("resolved module graph exceeds 1048576 total source bytes"),
        "{err}"
    );
}

#[test]
fn rpol_max_graph_bytes_out_of_range_is_a_load_error() {
    for budget in ["1024", "17179869185"] {
        let dir = rpol_budget_config_dir(
            RPOL_BUDGET_POLICY,
            &format!("rpol_max_graph_bytes = {budget}"),
        );
        let err = load_dir(&dir).expect_err("out-of-range budget rejects the load");
        assert!(
            err.contains("rpol_max_graph_bytes") && err.contains("out of range"),
            "{err}"
        );
    }
}

#[test]
fn rpol_parameterized_as0_prepend_rejected_at_attachment() {
    // A loop over a route attribute cannot prepend (the 255-ASN cap), so
    // the loop case iterates an asn-set.
    for action in ["prepend as n 1;", "for value in one { prepend as n 1; }"] {
        let source =
            format!("asn-set one {{ 1 }}\npolicy p(n: u32) {{ term t {{ {action} accept }} }}");
        for (import, export) in [(r#""p(0)""#, ""), ("", r#""p(0)""#)] {
            let dir = rpol_directional_config_dir(&source, import, export);
            let error = load_dir(&dir).expect_err("AS 0 prepend must reject attachment");
            assert!(error.contains("p(0)"), "{error}");
            assert!(
                error.contains("AS 0 cannot be prepended (RFC 7607)"),
                "{error}"
            );
        }
    }
}

/// Prepends accumulate across a chain, so attachment adds the members'
/// bounds: 255 prepended ASNs load, 256 refuse the config, in either
/// direction, naming the member that crossed the limit.
#[test]
fn rpol_chain_prepend_bound_is_checked_at_attachment() {
    let source = "policy a(n: u32) { term t { prepend as 65001 n } }
                  policy b { term t { prepend as 65001 200; accept } }";
    for (import, export) in [(r#""a(55)", "b""#, ""), ("", r#""a(55)", "b""#)] {
        let dir = rpol_directional_config_dir(source, import, export);
        load_dir(&dir).expect("255 prepended ASNs attach");
    }
    for (import, export) in [(r#""a(56)", "b""#, ""), ("", r#""a(56)", "b""#)] {
        let dir = rpol_directional_config_dir(source, import, export);
        let error = load_dir(&dir).expect_err("256 prepended ASNs reject attachment");
        assert!(error.contains("\"b\""), "{error}");
        assert!(
            error.contains("the chain can prepend 256 ASNs to one route; at most 255 fit"),
            "{error}"
        );
    }
}

#[test]
fn rpol_parameterized_prepend_accepts_valid_asns_and_zero_med() {
    let source = "policy p(asn: u32, metric: u32) {
        term t { set med metric; prepend as asn 1; accept }
    }";
    for asn in [1, u32::MAX] {
        let reference = format!("\"p({asn}, 0)\"");
        let dir = rpol_directional_config_dir(source, &reference, &reference);
        let config = load_dir(&dir).expect("nonzero ASN and zero MED are valid");
        let (import, export) = config
            .effective_policy_chains_for_neighbor(&config.neighbors[0])
            .expect("valid parameterized chains resolve");
        let ctx = route_server_test_context(
            route_server_test_prefix("192.0.2.0/24"),
            rustbgpd_wire::RpkiValidation::NotFound,
            rustbgpd_wire::AspaValidation::Unknown,
        );
        for chain in [import, export] {
            let result = chain.expect("configured chain").evaluate(&ctx);
            assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
            assert_eq!(
                result.modifications.as_path_prepend,
                [rustbgpd_policy::AsPathPrepend::asn(asn, 1)]
            );
            assert_eq!(result.modifications.set_med, Some(0));
        }
    }
}

/// Direction legality is enforced when the chain is attached: a
/// `prepend as peer` member is import-only, and binding it as an
/// export chain fails the config load with the exact diagnostic.
#[test]
fn prepend_as_peer_rejected_on_export_attachment() {
    let dir = rpol_directional_config_dir(PREPEND_OPERANDS_RPOL, r#""peer-pad""#, r#""peer-pad""#);
    let error = load_dir(&dir).expect_err("export-bound `prepend as peer` must fail the load");
    assert!(error.contains("peer-pad"), "{error}");
    assert!(error.contains("inbound-pad"), "{error}");
    assert!(error.contains("prepend as peer"), "{error}");
    assert!(error.contains("import-only"), "{error}");
    assert!(error.contains("own-AS loop"), "{error}");
}

/// The legal cells of the matrix: `peer` on import, `self`/`origin` on
/// export (and import). The export chain's rpol members carry the
/// attach-time `[global] asn`, so `prepend as self` resolves to it.
#[test]
fn prepend_operand_legal_directions_attach_and_resolve() {
    let dir = rpol_directional_config_dir(
        PREPEND_OPERANDS_RPOL,
        r#""peer-pad", "origin-pad""#,
        r#""self-pad", "origin-pad""#,
    );
    let config = load_dir(&dir).expect("legal operand placements load");
    let neighbor = &config.neighbors[0];
    let (import, export) = config
        .effective_policy_chains_for_neighbor(neighbor)
        .expect("chains resolve");
    let import = import.expect("import chain configured");
    let export = export.expect("export chain configured");

    // Attach-time local_asn stamp on every rpol member.
    for chain in [&import, &export] {
        for member in &chain.policies {
            let compiled = member.rpol.as_deref().expect("rpol member");
            assert_eq!(compiled.local_asn, Some(65001));
        }
    }

    let ctx = rustbgpd_policy::RouteContext {
        prefix: Some(Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "10.10.3.0".parse().unwrap(),
            24,
        ))),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 1,
        origin_asn: Some(64500),
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: Some(65002),
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    // Import: `prepend as peer` resolves to the neighbor's ASN (the
    // later `origin-pad` member adds its own prepend, so evaluate the
    // peer-pad member's chain alone).
    let peer_only = rustbgpd_policy::PolicyChain::from_named(vec![import.policies[0].clone()]);
    let result = peer_only.evaluate(&ctx);
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
    assert_eq!(
        result.modifications.as_path_prepend,
        [rustbgpd_policy::AsPathPrepend::asn(65002, 3)]
    );

    // Export: `prepend as self` resolves to the daemon's [global] asn.
    let self_only = rustbgpd_policy::PolicyChain::from_named(vec![export.policies[0].clone()]);
    let result = self_only.evaluate(&ctx);
    assert_eq!(
        result.modifications.as_path_prepend,
        [rustbgpd_policy::AsPathPrepend::asn(65001, 3)]
    );

    // Both directions: `origin` resolves from the route, after the
    // `self` member's prepend, so it lands to the left.
    let result = export.evaluate(&ctx);
    assert_eq!(
        result.modifications.as_path_prepend,
        [
            rustbgpd_policy::AsPathPrepend::asn(65001, 3),
            rustbgpd_policy::AsPathPrepend::asn(64500, 2)
        ]
    );
}

/// `prepend as peer` on the GLOBAL export chain is rejected too — the
/// direction check lives in the shared resolver, not per-neighbor.
#[test]
fn prepend_as_peer_rejected_on_global_export_chain() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("policies")).expect("mkdir");
    fs::write(dir.path().join("policies/core.rpol"), PREPEND_OPERANDS_RPOL).expect("write rpol");
    let toml = tier_authorized_uds_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["policies/core.rpol"]
export_chain = ["peer-pad"]
"#,
    );
    fs::write(dir.path().join("config.toml"), toml).expect("write config");
    let error = load_dir(&dir).expect_err("global export `prepend as peer` must fail");
    assert!(error.contains("prepend as peer"), "{error}");
    assert!(error.contains("import-only"), "{error}");
}

#[test]
fn rpol_compile_diagnostics_fail_config_load() {
    let dir = rpol_config_dir(
        "policy broken { term t { if route.nosuch == 1 { reject } } }",
        r#""broken""#,
    );
    let error = load_dir(&dir).expect_err("bad rpol file must fail the load");
    assert!(error.starts_with("error: rpol policy file "), "{error}");
    assert!(error.contains("core.rpol"), "{error}");
    // The ariadne-rendered diagnostic is embedded in the error string.
    assert!(
        error.contains("route.nosuch") || error.contains("nosuch"),
        "{error}"
    );
}

/// `edge-in` with a test pinning its bogon guard; `GUARD` is replaced by
/// the guarded prefix. `127.0.0.0/8` passes the test; anything else fails it.
const RPOL_TESTED: &str = "
policy edge-in { term bogons { if route.prefix == GUARD { reject } } }

test edge-in-drops-loopback {
    route { prefix 127.0.0.0/8 }
    expect edge-in == reject
}
";

fn rpol_tested_dir(guard: &str, require: bool) -> tempfile::TempDir {
    let dir = rpol_config_dir(&RPOL_TESTED.replace("GUARD", guard), r#""edge-in""#);
    let toml_path = dir.path().join("config.toml");
    let toml = fs::read_to_string(&toml_path).unwrap().replace(
        "rpol_files = [\"policies/core.rpol\"]",
        &format!("rpol_files = [\"policies/core.rpol\"]\nrequire_passing_tests = {require}"),
    );
    fs::write(&toml_path, toml).unwrap();
    dir
}

#[test]
fn require_passing_tests_refuses_a_unit_whose_own_test_fails() {
    let error = load_dir(&rpol_tested_dir("192.0.2.0/24", true))
        .expect_err("a failing in-language test must fail the load");
    assert!(error.contains("core.rpol"), "{error}");
    assert!(error.contains("1 of 1 in-language tests failed"), "{error}");
    assert!(error.contains("test \"edge-in-drops-loopback\""), "{error}");
    assert!(error.contains("expected reject, got accept"), "{error}");

    // Default off: the same file loads exactly as before.
    load_dir(&rpol_tested_dir("192.0.2.0/24", false)).expect("knob off keeps the old behavior");
    // A passing unit loads either way.
    load_dir(&rpol_tested_dir("127.0.0.0/8", true)).expect("passing tests load");
    load_dir(&rpol_tested_dir("127.0.0.0/8", false)).expect("passing tests load");
}

#[test]
fn rpol_missing_file_fails_config_load() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""bogon-filter""#);
    fs::remove_file(dir.path().join("policies/core.rpol")).unwrap();
    let error = load_dir(&dir).expect_err("missing rpol file must fail the load");
    assert!(error.contains("failed to read"), "{error}");
}

/// LAN-218: entries are `canonicalize()`d before reading, so an
/// `rpol_files` path that points through a symlink still resolves to and
/// loads the real file's content.
#[cfg(unix)]
#[test]
fn rpol_symlinked_file_canonicalizes_and_loads() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""bogon-filter""#);
    std::os::unix::fs::symlink(
        dir.path().join("policies/core.rpol"),
        dir.path().join("policies/link.rpol"),
    )
    .unwrap();
    let toml_path = dir.path().join("config.toml");
    let toml = fs::read_to_string(&toml_path).unwrap().replace(
        r#"rpol_files = ["policies/core.rpol"]"#,
        r#"rpol_files = ["policies/link.rpol"]"#,
    );
    fs::write(&toml_path, toml).unwrap();

    let config = load_dir(&dir).expect("symlinked rpol file loads");
    // Content read through the symlink: both policies registered.
    assert_eq!(config.policy.rpol.policies.len(), 2);
    assert!(config.policy.rpol.policies.contains_key("bogon-filter"));
    assert!(config.policy.rpol.policies.contains_key("customer-in"));
}

#[test]
fn rpol_name_collision_with_toml_definition_fails() {
    let dir = rpol_config_dir("policy toml-pass { term t { reject } }", r#""toml-pass""#);
    let error = load_dir(&dir).expect_err("collision must fail the load");
    assert!(error.contains("toml-pass"), "{error}");
    assert!(error.contains("policy.definitions"), "{error}");
}

#[test]
fn rpol_name_collision_across_files_fails() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""bogon-filter""#);
    fs::write(
        dir.path().join("policies/dup.rpol"),
        "policy bogon-filter { term t { reject } }",
    )
    .unwrap();
    let toml_path = dir.path().join("config.toml");
    let toml = fs::read_to_string(&toml_path).unwrap().replace(
        r#"rpol_files = ["policies/core.rpol"]"#,
        r#"rpol_files = ["policies/core.rpol", "policies/dup.rpol"]"#,
    );
    fs::write(&toml_path, toml).unwrap();
    let error = load_dir(&dir).expect_err("cross-file collision must fail the load");
    assert!(error.contains("bogon-filter"), "{error}");
    assert!(error.contains("already defined"), "{error}");
}

#[test]
fn rpol_chain_reference_arity_and_argument_errors() {
    // Missing required argument.
    let error = load_dir(&rpol_config_dir(RPOL_SOURCE, r#""customer-in""#))
        .expect_err("arity error must fail the load");
    assert!(error.contains("takes 1 parameter(s), 0 given"), "{error}");
    // Extra argument on a zero-param policy.
    let error = load_dir(&rpol_config_dir(RPOL_SOURCE, r#""bogon-filter(1)""#))
        .expect_err("arity error must fail the load");
    assert!(error.contains("takes 0 parameter(s), 1 given"), "{error}");
    // Non-u32 argument.
    let error = load_dir(&rpol_config_dir(RPOL_SOURCE, r#""customer-in(high)""#))
        .expect_err("argument type error must fail the load");
    assert!(error.contains("is not a u32"), "{error}");
    // Unknown policy.
    let error = load_dir(&rpol_config_dir(RPOL_SOURCE, r#""nope(1)""#))
        .expect_err("unknown policy must fail the load");
    assert!(error.contains("undefined policy"), "{error}");
}

const TYPED_RPOL_SOURCE: &str = r"
prefix-set cust-65001 { 10.10.0.0/16 ge 24 le 28 }
prefix-set cust-65002 { 10.20.0.0/16 ge 24 le 28 }

policy typed-in(lp: u32, pfx: prefix-set, tag: community) {
    default-action reject
    term customer-routes {
        if route.prefix in pfx { set local-pref lp; add community tag; accept }
    }
}
";

/// A typed call-form reference attaches through the real config load: the
/// set argument selects the set and the community argument is added.
#[test]
fn rpol_typed_chain_reference_loads_and_evaluates() {
    use rustbgpd_policy::{PolicyAction, RouteContext};

    let dir = rpol_config_dir(
        TYPED_RPOL_SOURCE,
        r#""typed-in(200, cust-65001, 65000:100)""#,
    );
    let config = load_dir(&dir).expect("typed chain reference loads");
    let (chain, _) = config
        .effective_policy_chains_for_neighbor(&config.neighbors[0])
        .expect("typed reference resolves");
    let chain = chain.expect("configured chain");
    let route = |prefix: &str| -> RouteContext<'_> {
        route_server_test_context(
            route_server_test_prefix(prefix),
            rustbgpd_wire::RpkiValidation::NotFound,
            rustbgpd_wire::AspaValidation::Unknown,
        )
    };
    let accepted = chain.evaluate(&route("10.10.1.0/24"));
    assert_eq!(accepted.action, PolicyAction::Permit);
    assert_eq!(accepted.modifications.set_local_pref, Some(200));
    assert_eq!(
        accepted.modifications.communities_add,
        [(65000 << 16) | 0x64]
    );
    assert_eq!(
        chain.evaluate(&route("10.20.1.0/24")).action,
        PolicyAction::Deny,
        "the other set's prefix is not selected"
    );
}

/// `--check` and reload reject a typed reference whose argument names no
/// set of the parameter's kind, or has the wrong type.
#[test]
fn rpol_typed_chain_reference_argument_errors() {
    for (reference, needle) in [
        (
            r#""typed-in(200, cust-65009, 65000:100)""#,
            "unknown prefix-set `cust-65009`",
        ),
        (
            r#""typed-in(200, 65000:1, 65000:100)""#,
            "is not a prefix-set (parameter `pfx`)",
        ),
        (
            r#""typed-in(200, cust-65001, 7)""#,
            "is not a community (parameter `tag`)",
        ),
        (
            r#""typed-in(cust-65001, cust-65001, 65000:100)""#,
            "is not a u32 (parameter `lp`)",
        ),
    ] {
        let error = load_dir(&rpol_config_dir(TYPED_RPOL_SOURCE, reference))
            .expect_err("argument error must fail the load");
        assert!(error.contains(needle), "{reference}: {error}");
        assert!(error.contains("chain reference"), "{reference}: {error}");
    }
}

/// ADR-0076 planner classification: an edited `.rpol` file whose
/// compiled content differs is a `policy_chain` impact for exactly the
/// peers referencing it; reloading unchanged content is a no-op.
#[test]
fn rpol_edit_classifies_policy_chain_impact_for_referencing_peers_only() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""customer-in(200)""#);
    let old = load_dir(&dir).expect("initial load");

    // Same content reloaded → no diff at all.
    let same = load_dir(&dir).expect("reload");
    let diff = diff_config(&old, &same);
    assert!(!diff.policy.rpol_changed);
    assert!(!diff.has_any_changes(), "{diff:?}");

    // Edited file, materially different compiled content.
    fs::write(
        dir.path().join("policies/core.rpol"),
        RPOL_SOURCE.replace("ge 24 le 28", "ge 24 le 32"),
    )
    .unwrap();
    let new = load_dir(&dir).expect("reload after edit");
    let diff = diff_config(&old, &new);
    assert!(diff.policy.rpol_changed);
    assert!(diff.has_reload_applied_changes());
    // Exactly the referencing neighbor is impacted, as a pure
    // policy-chain move (live-impact executor eligible).
    assert_eq!(diff.effective_neighbor_impact.len(), 1);
    let impact = &diff.effective_neighbor_impact[0];
    assert_eq!(impact.address, "192.0.2.1");
    assert!(impact.kind.is_policy_chain());
    assert!(
        impact
            .reasons
            .iter()
            .any(|r| r == "rpol policy file changed"),
        "{:?}",
        impact.reasons
    );
    // v1 transactions cannot stage .rpol content — fail closed.
    let class = classify_config_transaction_v1(&diff);
    assert!(
        class
            .unsupported_sections
            .iter()
            .any(|s| s.contains("rpol_files")),
        "{class:?}"
    );

    // Comment-only edits compile to identical content → the resolved
    // chains compare equal, but the source-level registry diff still
    // reports the file as changed (refresh is idempotent).
    fs::write(
        dir.path().join("policies/core.rpol"),
        format!("# comment\n{RPOL_SOURCE}"),
    )
    .unwrap();
    let commented = load_dir(&dir).expect("reload after comment edit");
    let diff = diff_config(&old, &commented);
    assert!(diff.policy.rpol_changed);
    // No resolved chain moved, so no per-neighbor impact.
    assert!(diff.effective_neighbor_impact.is_empty(), "{diff:?}");
}

#[test]
fn rpol_term_diff_names_direct_action_and_guard_edits_in_both_formats() {
    let source = "policy customer-in(lp: u32) {
        term customer-routes { if route.med == 10 { set local-pref lp; accept } }
        term other { if route.med == 20 { reject } }
    }";
    // Repeated calls still produce each term reason only once, in first-seen order.
    let dir = rpol_config_dir(source, r#""customer-in(200)", "customer-in(200)""#);
    let old = load_dir(&dir).unwrap();
    for edited in [
        source.replace("set local-pref lp", "set local-pref 300"),
        source.replace("route.med == 10", "route.med == 11"),
    ] {
        fs::write(dir.path().join("policies/core.rpol"), edited).unwrap();
        let diff = diff_config(&old, &load_dir(&dir).unwrap());
        assert_eq!(diff.effective_neighbor_impact.len(), 1);
        let impact = &diff.effective_neighbor_impact[0];
        let reason = "import rpol policy \"customer-in(200)\" term \"customer-routes\" changed";
        assert_eq!(impact.address, "192.0.2.1");
        assert!(impact.kind.is_policy_chain());
        assert_eq!(
            impact.reasons,
            vec![
                "import policy resolved differently",
                "rpol policy file changed",
                reason,
            ]
        );
        assert!(format_config_diff(&diff).contains(reason));
        let json = config_diff_json_value(&diff);
        assert_eq!(
            json["reload_applied"]["effective_neighbor_impact"][0]["reasons"][2],
            reason
        );
        assert_eq!(
            json["reload_applied"]["effective_neighbor_impact"][0]["kind"],
            "policy_chain"
        );
        assert!(!classify_config_transaction_v1(&diff).is_committable());
    }
}

#[test]
fn rpol_term_diff_keeps_coarse_reasons_for_ambiguous_changes() {
    let source = "prefix-set customers { 10.10.0.0/16 ge 24 le 28 }
    policy customer-in(lp: u32) {
        default-action accept
        term customer-routes { if route.prefix in customers { set local-pref lp; accept } }
        term other { if route.med == 20 { reject } }
    }";
    let dir = rpol_config_dir(source, r#""customer-in(200)""#);
    let old = load_dir(&dir).unwrap();
    for edited in [
        source.replace("ge 24 le 28", "ge 24 le 32"),
        source.replace("default-action accept", "default-action reject"),
        source.replace("term customer-routes", "term renamed"),
        source.replace("term other { if route.med == 20 { reject } }", ""),
        source.replace(
            "term other",
            "term added { if route.med == 30 { reject } } term other",
        ),
        source.replace(
            "term customer-routes { if route.prefix in customers { set local-pref lp; accept } }
        term other { if route.med == 20 { reject } }",
            "term other { if route.med == 20 { reject } }
        term customer-routes { if route.prefix in customers { set local-pref lp; accept } }",
        ),
    ] {
        fs::write(dir.path().join("policies/core.rpol"), edited).unwrap();
        let diff = diff_config(&old, &load_dir(&dir).unwrap());
        assert_eq!(diff.effective_neighbor_impact.len(), 1, "{diff:?}");
        assert_eq!(
            diff.effective_neighbor_impact[0].reasons,
            vec![
                "import policy resolved differently",
                "rpol policy file changed",
            ]
        );
    }
    // A changed call argument changes compiled terms but is not a source term edit.
    fs::write(dir.path().join("policies/core.rpol"), source).unwrap();
    let mut new = load_dir(&dir).unwrap();
    new.neighbors[0].import_policy_chain = vec!["customer-in(300)".into()];
    let diff = diff_config(&old, &new);
    assert_eq!(
        diff.effective_neighbor_impact[0].reasons,
        vec!["import policy resolved differently"]
    );
}

#[test]
fn rpol_as_path_set_reload_compares_canonical_members_and_explains_id_shifts() {
    let source = r#"as-path-set unused { "^65002_" }
        as-path-set selected { "^65001_", "65002$" }
        policy members-in { term t { if route.as-path in selected { reject } } }"#;
    let dir = rpol_config_dir(source, r#""members-in""#);
    let old = load_dir(&dir).unwrap();
    let diff = |edited: String| {
        fs::write(dir.path().join("policies/core.rpol"), edited).unwrap();
        diff_config(&old, &load_dir(&dir).unwrap())
    };
    let reordered = source.replace(r#""^65001_", "65002$""#, r#""65002$", "^65001_", "65002$""#);
    assert!(diff(reordered).effective_neighbor_impact.is_empty());
    assert!(
        diff(source.replace("65002$", "65003$")).effective_neighbor_impact[0]
            .kind
            .is_policy_chain()
    );

    // Dropping an unrelated set renumbers the guard's id, and a reload keeps
    // the installed policy. With a real edit beside it, don't blame the term.
    let shifted = source.split_once('\n').unwrap().1;
    assert!(
        diff(shifted.to_owned())
            .effective_neighbor_impact
            .is_empty()
    );
    assert_eq!(
        diff(shifted.replace("65002$", "65003$")).effective_neighbor_impact[0].reasons,
        [
            "import policy resolved differently",
            "rpol policy file changed"
        ]
    );
}

/// A new member brings its own set and policy into the shared file. That
/// renumbers the sets of the other members without a change to their policies.
#[test]
fn rpol_member_added_beside_unchanged_neighbors_reports_only_real_changes() {
    let member = |name: &str, octet: u8| {
        format!(
            "prefix-set {name}-routes {{ 45.{octet}.0.0/16 le 24 }}
            policy {name}-in {{ term own {{ if route.prefix in {name}-routes {{ accept }} }} \
             term rest {{ reject }} }}\n"
        )
    };
    let members =
        |port_octet| member("static", 1) + &member("range", 2) + &member("port", port_octet);
    let dir = rpol_config_dir(&members(3), r#""static-in""#);
    let path = dir.path().join("config.toml");
    let config = fs::read_to_string(&path).unwrap()
        + r#"
[peer_groups.range]
import_policy_chain = ["range-in"]
export_policy_chain = ["range-in"]
[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "range"
remote_asn = 65030
[[neighbors]]
interface = "swp1"
remote_asn = "external"
import_policy_chain = ["port-in"]
export_policy_chain = ["port-in"]
"#;
    fs::write(&path, &config).unwrap();
    let old = load_dir(&dir).unwrap();

    let added = config
        + r#"
[[neighbors]]
address = "192.0.2.4"
remote_asn = 65004
import_policy_chain = ["added-in"]
"#;
    fs::write(&path, added).unwrap();
    let diff = |rpol: String| {
        fs::write(dir.path().join("policies/core.rpol"), rpol).unwrap();
        diff_config(&old, &load_dir(&dir).unwrap())
    };
    let labels = |diff: &ConfigDiff| -> Vec<_> {
        let impacts = diff.effective_neighbor_impact.iter();
        impacts.map(EffectiveNeighborImpact::label).collect()
    };
    let unchanged = diff(member("added", 4) + &members(3));
    assert_eq!(unchanged.neighbors.added.len(), 1);
    assert!(unchanged.policy.rpol_changed);
    assert_eq!(labels(&unchanged), Vec::<String>::new());

    // The same edit with one real change of a set names that neighbor only.
    let changed = diff(member("added", 4) + &members(5));
    assert_eq!(labels(&changed), ["interface swp1"]);
    let changed = diff(member("added", 4) + &members(3).replace("45.2.", "45.6."));
    assert_eq!(labels(&changed), ["10.30.0.0/16"]);
    let changed = diff(member("added", 4) + &members(3).replace("45.1.", "45.6."));
    assert_eq!(labels(&changed), ["192.0.2.1"]);
}

#[test]
fn rpol_term_diff_preserves_generated_names_and_requires_the_same_expansion() {
    let source = "policy shape {
        term edits { set med 10; if route.local-pref >= 500 { add community 65000:1 } }
        term decide { accept }
    }";
    let dir = rpol_config_dir(source, r#""shape""#);
    let old = load_dir(&dir).unwrap();
    for (before, after, term) in [
        ("set med 10", "set med 11", "edits.1"),
        ("local-pref >= 500", "local-pref >= 501", "edits"),
    ] {
        fs::write(
            dir.path().join("policies/core.rpol"),
            source.replace(before, after),
        )
        .unwrap();
        let diff = diff_config(&old, &load_dir(&dir).unwrap());
        assert_eq!(
            diff.effective_neighbor_impact[0].reasons.last().unwrap(),
            &format!("import rpol policy \"shape\" term {term:?} changed")
        );
    }
    fs::write(
        dir.path().join("policies/core.rpol"),
        source.replace("set med 10;", ""),
    )
    .unwrap();
    let diff = diff_config(&old, &load_dir(&dir).unwrap());
    assert_eq!(diff.effective_neighbor_impact[0].reasons.len(), 2);
}

#[test]
fn rpol_term_diff_names_export_edits_for_static_and_dynamic_peers() {
    let source = "policy outbound { term export-routes { if route.med == 10 { accept } } }";
    let dir = rpol_config_dir(source, r#""toml-pass""#);
    let path = dir.path().join("config.toml");
    let config = fs::read_to_string(&path).unwrap().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\nexport_policy_chain = [\"outbound\"]",
    );
    fs::write(
        &path,
        format!(
            "{config}
[peer_groups.dynamic]
import_policy_chain = [\"outbound\"]
export_policy_chain = [\"outbound\"]
[[dynamic_neighbors]]
prefix = \"10.30.0.0/16\"
peer_group = \"dynamic\"
remote_asn = 65030
"
        ),
    )
    .unwrap();
    let old = load_dir(&dir).unwrap();
    fs::write(
        dir.path().join("policies/core.rpol"),
        source.replace("== 10", "== 11"),
    )
    .unwrap();
    let diff = diff_config(&old, &load_dir(&dir).unwrap());
    assert_eq!(diff.effective_neighbor_impact.len(), 2);
    for impact in &diff.effective_neighbor_impact {
        assert!(impact.kind.is_policy_chain());
        assert_eq!(
            impact.reasons.last().unwrap(),
            "export rpol policy \"outbound\" term \"export-routes\" changed"
        );
    }
    assert_eq!(diff.effective_neighbor_impact[0].address, "10.30.0.0/16");
    assert!(diff.effective_neighbor_impact[0].is_dynamic_range);
    assert_eq!(
        diff.effective_neighbor_impact[0].reasons[0],
        "dynamic-range import policy resolved differently"
    );
    assert!(
        diff.effective_neighbor_impact[0].reasons.contains(
            &"import rpol policy \"outbound\" term \"export-routes\" changed".to_string()
        )
    );
    assert!(!diff.effective_neighbor_impact[1].is_dynamic_range);

    // Diagnostics do not turn a combined session/policy edit into a live-policy refresh.
    let mut new = load_dir(&dir).unwrap();
    new.peer_groups.get_mut("dynamic").unwrap().hold_time = Some(45);
    let diff = diff_config(&old, &new);
    assert_eq!(
        diff.effective_neighbor_impact[0].kind,
        EffectiveNeighborImpactKind::SessionReshape
    );
    assert!(
        diff.effective_neighbor_impact[0]
            .reasons
            .last()
            .unwrap()
            .contains("term \"export-routes\" changed")
    );
}

#[test]
fn chain_node_budget_named_mixed_unused_and_implicit_tails() {
    use std::fmt::Write as _;
    let mut source = String::from("policy bulk(x: u32) {\n");
    for i in 0..3333 {
        writeln!(source, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
    }
    source.push_str("}\npolicy empty {}\n");
    let dir = rpol_config_dir(&source, "\"toml-pass\"");
    let mut config = load_dir(&dir).unwrap();
    // Each instantiated bulk is 1 policy + 3333 * (term + guard + action).
    // The unused parameterized definition is valid until attached.
    config.neighbors[0].import_policy_chain = vec!["bulk(1)".to_string(); 100];
    config.validate().unwrap();
    config.neighbors[0]
        .import_policy_chain
        .push("toml-pass".to_string());
    let error = config.validate().unwrap_err();
    assert!(error.to_string().contains("MAX_CHAIN_NODES"), "{error}");
    assert!(matches!(error, ConfigError::PolicyChainTooLarge { .. }));
    let path = dir.path().join("config.toml");
    let text = fs::read_to_string(&path).unwrap();
    let refs = serde_json::to_string(&config.neighbors[0].import_policy_chain).unwrap();
    fs::write(
        &path,
        text.replacen(
            "import_policy_chain = [\"toml-pass\"]",
            &format!("import_policy_chain = {refs}"),
            1,
        ),
    )
    .unwrap();
    assert!(load_dir(&dir).unwrap_err().contains("MAX_CHAIN_NODES"));
    fs::write(&path, text).unwrap();
    config.neighbors[0]
        .import_policy_chain
        .push("missing-after-overflow".to_string());
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("MAX_CHAIN_NODES")
    );
    config.neighbors[0].import_policy_chain.pop();
    config.neighbors[0].import_policy_chain.pop();

    // A mixed chain with 999,992 nodes leaves exactly eight for both tails.
    // The TOML empty policies each charge their one policy node.
    config.neighbors[0].import_policy_chain.truncate(99);
    config.neighbors[0]
        .import_policy_chain
        .extend(vec!["toml-pass".to_string(); 9992]);
    config.global.honor_graceful_shutdown = true;
    config.global.honor_blackhole = true;
    config.validate().unwrap();
    config.neighbors[0]
        .import_policy_chain
        .push("toml-pass".to_string());
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("effective import chain"), "{error}");
    assert!(error.contains("MAX_CHAIN_NODES"), "{error}");
}

#[test]
fn chain_node_budget_inline_and_dynamic_attachment() {
    let dir = rpol_config_dir("policy empty {}", "\"toml-pass\"");
    let mut config = load_dir(&dir).unwrap();
    let statement: PolicyStatementConfig =
        toml::from_str("action = 'permit'\nprefix = '10.0.0.0/8'").unwrap();
    config.neighbors[0].import_policy_chain.clear();
    config.neighbors[0].import_policy = vec![statement; 333_333];
    // Exactly 1,000,000 structural nodes, including inline policy overhead.
    config
        .effective_policy_chains_for_neighbor(&config.neighbors[0])
        .unwrap();
    config.global.honor_graceful_shutdown = true;
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("MAX_CHAIN_NODES")
    );

    // Dynamic peers inherit the same inline shape before any session exists.
    let entries = std::mem::take(&mut config.neighbors[0].import_policy);
    let mut group: PeerGroupConfig = toml::from_str("").unwrap();
    group.import_policy = entries;
    config.peer_groups.insert("dynamic".to_string(), group);
    config.dynamic_neighbors.push(DynamicNeighborConfig {
        prefix: "198.51.100.0/24".to_string(),
        peer_group: "dynamic".to_string(),
        remote_asn: 65002,
        description: None,
        tcp_ao: None,
        bfd: None,
    });
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("MAX_CHAIN_NODES")
    );
}

#[test]
fn chain_node_budget_rejects_named_chains_no_neighbor_inherits() {
    use std::fmt::Write as _;
    let mut source = String::from("policy bulk(x: u32) {\n");
    for i in 0..3333 {
        writeln!(source, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
    }
    source.push_str("}\n");
    let dir = rpol_config_dir(&source, "\"toml-pass\"");
    let config = load_dir(&dir).unwrap();
    let oversized = vec!["bulk(1)".to_string(); 101];

    // Every neighbor overrides the global import chain, and no neighbor
    // joins the group, so no effective chain contains either one.
    let mut global = config.clone();
    global.policy.import_chain.clone_from(&oversized);
    let mut group = config;
    let mut unused: PeerGroupConfig = toml::from_str("").unwrap();
    unused.export_policy_chain = oversized;
    group.peer_groups.insert("unused".to_string(), unused);
    for candidate in [global, group] {
        let error = candidate.validate().unwrap_err().to_string();
        assert!(error.contains("MAX_CHAIN_NODES"), "{error}");
    }
}

#[test]
fn chain_static_loop_fuel_rejects_four_members_and_permits_three() {
    use rustbgpd_policy::{PolicyAction, RouteContext};
    use std::fmt::Write as _;

    let mut source = String::from("asn-set deny_asns { 65501 }\nasn-set s { ");
    for asn in 1..=4096u32 {
        if asn > 1 {
            source.push_str(", ");
        }
        write!(source, "{asn}").unwrap();
    }
    source.push_str(" }\npolicy p {\n");
    for i in 0..81 {
        writeln!(
            source,
            "  term t{i} {{ for a in s {{ if a in deny_asns {{ reject }} }} }}"
        )
        .unwrap();
    }
    source.push_str("}\npolicy q(tag: u32) {\n  term tag { set local-pref tag }\n");
    for i in 0..81 {
        writeln!(
            source,
            "  term t{i} {{ for a in s {{ if a in deny_asns {{ reject }} }} }}"
        )
        .unwrap();
    }
    source.push_str("}\n");

    let dir = rpol_config_dir(&source, "\"p\", \"p\", \"p\"");
    let config = load_dir(&dir).unwrap();
    // Control: 3 * 81 * 4096 = 995,328 static loop iterations <= MAX_EVAL_COST.
    config.validate().unwrap();
    let (import, _) = config
        .effective_policy_chains_for_neighbor(&config.neighbors[0])
        .unwrap();
    let chain = import.expect("three-member import chain");
    let ctx = RouteContext {
        origin_asn: Some(65500),
        ..route_server_test_context(
            route_server_test_prefix("192.0.2.0/24"),
            rustbgpd_wire::RpkiValidation::NotFound,
            rustbgpd_wire::AspaValidation::Unknown,
        )
    };
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);

    let assert_over_fuel = |err: ConfigError, label: &str| {
        assert!(
            matches!(err, ConfigError::PolicyChainTooLarge { .. }),
            "expected PolicyChainTooLarge for {label}, got {err:?}"
        );
        assert!(err.to_string().contains("MAX_EVAL_COST"), "{label}: {err}");
    };

    // Four members: 4 * 81 * 4096 = 1,327,104 > MAX_EVAL_COST -> PolicyChainTooLarge.
    let mut four = config.clone();
    four.neighbors[0].import_policy_chain = vec!["p".to_string(); 4];
    assert_over_fuel(four.validate().unwrap_err(), "neighbor chain");

    // Parameterized policy chain: 4 * q(...) also exceeds MAX_EVAL_COST.
    let mut param = config.clone();
    param.neighbors[0].import_policy_chain = ["q(1)", "q(2)", "q(3)", "q(4)"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_over_fuel(param.validate().unwrap_err(), "parameterized chain");

    // Global chain inherited by a neighbor: 4 * p exceeds MAX_EVAL_COST.
    let mut global = config.clone();
    global.policy.import_chain = vec!["p".to_string(); 4];
    global.neighbors[0].import_policy_chain.clear();
    assert_over_fuel(global.validate().unwrap_err(), "global chain");

    // Peer-group chain (including dynamic neighbor inheritance): 4 * p fails.
    let mut group_cfg = config.clone();
    let mut group: PeerGroupConfig = toml::from_str("").unwrap();
    group.export_policy_chain = vec!["p".to_string(); 4];
    group_cfg.peer_groups.insert("heavy".to_string(), group);
    assert_over_fuel(group_cfg.validate().unwrap_err(), "peer-group chain");
}

#[test]
fn policy_definition_names_reject_parentheses_with_and_without_rpol() {
    // 1. Next to an `.rpol` template `customer-in(lp: u32)`: a TOML definition
    // named `"customer-in(200)"` must be refused instead of shadowing the call.
    let source = "policy customer-in(lp: u32) {\n  term set-lp { set local-pref lp\n accept }\n}\n";
    let dir = rpol_config_dir(source, "\"customer-in(200)\"");
    let mut with_rpol = load_dir(&dir).unwrap();
    with_rpol.validate().expect("rpol call alone is valid");

    let empty_def = NamedPolicyConfig {
        default_action: "deny".to_string(),
        statements: Vec::new(),
    };
    with_rpol
        .policy
        .definitions
        .insert("customer-in(200)".to_string(), empty_def.clone());
    let err = with_rpol.validate().unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidPolicyEntry { .. }),
        "expected InvalidPolicyEntry with rpol, got {err:?}"
    );
    assert!(err.to_string().contains('('), "{err}");

    // 2. Without any `.rpol` file at all: `(`, `)`, and call-shaped names are all refused.
    let raw_toml = format!(
        "{}\n[policy.definitions.\"customer-in(200)\"]\ndefault_action = \"deny\"\n",
        valid_toml()
    );
    let err = parse(&raw_toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidPolicyEntry { .. }),
        "expected InvalidPolicyEntry from TOML without rpol, got {err:?}"
    );
    for bad_name in ["customer-in(200)", "open(only", "close)only"] {
        let mut cfg = parse(valid_toml()).unwrap();
        cfg.policy
            .definitions
            .insert(bad_name.to_string(), empty_def.clone());
        let err = cfg.validate().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidPolicyEntry { .. }),
            "expected InvalidPolicyEntry for {bad_name:?}, got {err:?}"
        );
    }
}
