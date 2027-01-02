use super::*;

#[test]
fn config_round_trips_through_toml() {
    let config = parse(valid_toml()).unwrap();
    let toml_str = toml::to_string_pretty(&config).unwrap();
    let reloaded: Config = toml::from_str(&toml_str).unwrap();
    assert_eq!(config, reloaded);
}

#[test]
fn fib_table_protocol_persists_only_when_non_default_and_round_trips() {
    let base = || {
        format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\
             families = [\"ipv4_unicast\"]\n",
            valid_toml()
        )
    };
    let default = parse(&base()).unwrap();
    assert_eq!(default.fib_tables[0].protocol, DEFAULT_FIB_PROTOCOL);
    let mut default_bounded = default.clone();
    let default_document = persisted_config_document_bounded(&mut default_bounded).unwrap();
    assert_eq!(
        default_document,
        persisted_config_document(&default).unwrap()
    );
    assert!(
        !default_document.contains("protocol"),
        "default protocol must stay out of the persisted config:\n{default_document}"
    );
    let default_raw = toml::to_string_pretty(&default).unwrap();
    assert!(!default_raw.contains("protocol"));
    let reloaded: Config = toml::from_str(&default_document).unwrap();
    assert_eq!(reloaded.fib_tables[0].protocol, DEFAULT_FIB_PROTOCOL);

    let custom = parse(&format!("{}protocol = 201\n", base())).unwrap();
    assert_eq!(custom.fib_tables[0].protocol, 201);
    let mut custom_bounded = custom.clone();
    let custom_document = persisted_config_document_bounded(&mut custom_bounded).unwrap();
    assert_eq!(custom_document, persisted_config_document(&custom).unwrap());
    assert!(
        custom_document.contains("protocol = 201"),
        "non-default protocol must persist:\n{custom_document}"
    );
    let custom_raw = toml::to_string_pretty(&custom).unwrap();
    assert!(custom_raw.contains("protocol = 201"));
    for document in [&custom_document, &custom_raw] {
        let reloaded: Config = toml::from_str(document).unwrap();
        assert_eq!(reloaded.fib_tables[0].protocol, 201);
    }
}

#[test]
fn fib_table_resolve_via_table_persists_only_when_set_and_round_trips() {
    let base = || {
        format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\
             families = [\"ipv4_unicast\"]\n",
            valid_toml()
        )
    };
    let disabled = parse(&base()).unwrap();
    assert_eq!(disabled.fib_tables[0].resolve_via_table, None);
    let mut disabled_bounded = disabled.clone();
    let disabled_document = persisted_config_document_bounded(&mut disabled_bounded).unwrap();
    assert_eq!(
        disabled_document,
        persisted_config_document(&disabled).unwrap()
    );
    assert!(
        !disabled_document.contains("resolve_via_table"),
        "unset resolve_via_table must stay out of the persisted config:\n{disabled_document}"
    );
    let disabled_raw = toml::to_string_pretty(&disabled).unwrap();
    assert!(!disabled_raw.contains("resolve_via_table"));
    let reloaded: Config = toml::from_str(&disabled_document).unwrap();
    assert_eq!(reloaded.fib_tables[0].resolve_via_table, None);

    let enabled = parse(&format!("{}resolve_via_table = 254\n", base())).unwrap();
    assert_eq!(enabled.fib_tables[0].resolve_via_table, Some(254));
    let mut enabled_bounded = enabled.clone();
    let enabled_document = persisted_config_document_bounded(&mut enabled_bounded).unwrap();
    assert_eq!(
        enabled_document,
        persisted_config_document(&enabled).unwrap()
    );
    assert!(
        enabled_document.contains("resolve_via_table = 254"),
        "set resolve_via_table must persist:\n{enabled_document}"
    );
    let enabled_raw = toml::to_string_pretty(&enabled).unwrap();
    assert!(enabled_raw.contains("resolve_via_table = 254"));
    for document in [&enabled_document, &enabled_raw] {
        let reloaded: Config = toml::from_str(document).unwrap();
        assert_eq!(reloaded.fib_tables[0].resolve_via_table, Some(254));
    }
}

#[test]
fn runtime_snapshot_token_is_stable_and_changes_with_config() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.global.honor_graceful_shutdown = !new.global.honor_graceful_shutdown;

    // Same key + same config => same token; same key + changed config => differs.
    let key = RuntimeSnapshotKey::random();
    let token_a = key.token(&old).unwrap();
    let token_b = key.token(&old).unwrap();
    let token_c = key.token(&new).unwrap();

    assert_eq!(token_a, token_b);
    assert_ne!(token_a, token_c);
    assert!(token_a.starts_with("kv1:"));
}

#[test]
fn persisted_config_sorts_every_hash_map_and_round_trips_to_a_fixpoint() {
    use sha2::{Digest as _, Sha256};

    // Load-bearing: every pair has reverse insertion and provably distinct raw
    // iteration order. Removing any serialize_with link makes the bytes differ.
    let (left, right) = reverse_insertion_persistence_pair();
    let left_document = persisted_config_document(&left).unwrap();
    let right_document = persisted_config_document(&right).unwrap();
    assert_eq!(left_document, right_document);
    assert_eq!(
        Sha256::digest(left_document.as_bytes()),
        Sha256::digest(right_document.as_bytes())
    );

    let reloaded: Config = toml::from_str(&left_document).unwrap();
    assert_eq!(persisted_config_document(&reloaded).unwrap(), left_document);
    let statements = &reloaded.policy.definitions["zeta"].statements;
    assert_eq!(statements[0].action, "permit");
    assert_eq!(statements[1].action, "deny");
}

const DEFAULT_OPTIONAL_SECTIONS: [&str; 5] = [
    "security",
    "policy",
    "flowspec",
    "managed_netdevs",
    "inbound_admission",
];

fn canonicalized(mut config: Config) -> Config {
    let posture = config.rfc8212_posture();
    config.config_epoch = Some(posture.config_epoch_effective);
    config.global.ebgp_requires_policy = Some(posture.policy_effective);
    config
}

#[test]
fn canonical_persistence_omits_default_optional_sections_and_reaches_a_fixpoint() {
    let mut config = parse_schema_only(valid_toml()).unwrap();
    let ordinary = persisted_config_document(&config).unwrap();
    let bounded = persisted_config_document_bounded(&mut config).unwrap();
    assert_eq!(bounded, ordinary);

    let value: toml::Value = toml::from_str(&bounded).unwrap();
    let root = value.as_table().unwrap();
    for section in DEFAULT_OPTIONAL_SECTIONS {
        assert!(
            !root.contains_key(section),
            "default [{section}] leaked into canonical persistence:\n{bounded}"
        );
    }
    assert_eq!(root["config_epoch"].as_integer(), Some(1));
    assert_eq!(root["apply_bum_enforcement"].as_bool(), Some(true));
    assert_eq!(
        root["global"]["ebgp_requires_policy"].as_bool(),
        Some(false)
    );

    let reloaded: Config = toml::from_str(&bounded).unwrap();
    assert_eq!(reloaded, canonicalized(config));
    assert_eq!(persisted_config_document(&reloaded).unwrap(), bounded);
}

#[test]
fn effective_config_api_body_retains_default_optional_sections() {
    let mut config = parse_schema_only(valid_toml()).unwrap();
    let persisted = persisted_config_document_bounded(&mut config).unwrap();
    let effective = config.effective_redacted_toml().unwrap();
    let persisted: toml::Value = toml::from_str(&persisted).unwrap();
    let effective: toml::Value = toml::from_str(&effective).unwrap();

    for section in DEFAULT_OPTIONAL_SECTIONS {
        assert!(
            !persisted.as_table().unwrap().contains_key(section),
            "default [{section}] must stay out of durable persistence"
        );
        assert!(
            effective.as_table().unwrap().contains_key(section),
            "GetEffectiveConfig must retain resolved default [{section}]"
        );
    }
}

#[test]
fn canonical_persistence_retains_each_configured_optional_section() {
    let mut config = parse(valid_toml()).unwrap();
    config
        .security
        .grpc
        .roles
        .insert("fixture-operator".into(), GrpcRoleConfig::Operator);
    config.policy.rpol_max_graph_bytes += 1;
    config.flowspec.validation = FlowSpecValidationMode::Rfc9117;
    config.managed_netdevs.owner_token = "fixture-owner".into();
    config
        .managed_netdevs
        .bridges
        .push(ManagedBridgeNetdevConfig {
            name: "br-fixture".into(),
            vlan_filtering: true,
        });
    config.inbound_admission.enabled = true;
    config.validate().unwrap();

    let ordinary = persisted_config_document(&config).unwrap();
    let bounded = persisted_config_document_bounded(&mut config).unwrap();
    assert_eq!(bounded, ordinary);
    let value: toml::Value = toml::from_str(&bounded).unwrap();
    let root = value.as_table().unwrap();
    for section in DEFAULT_OPTIONAL_SECTIONS {
        assert!(
            root.contains_key(section),
            "configured [{section}] missing from canonical persistence:\n{bounded}"
        );
    }

    let reloaded: Config = toml::from_str(&bounded).unwrap();
    assert_eq!(reloaded, canonicalized(config));
    assert_eq!(persisted_config_document(&reloaded).unwrap(), bounded);
}

#[test]
fn archived_configs_emit_only_released_root_schema_keys() {
    let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut manifests: Vec<_> =
        std::fs::read_dir(repository.join("tests/fixtures/v1-stable-schema-root-keys"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
    manifests.sort();
    let mut tags = Vec::new();
    for manifest_path in manifests {
        let tag = manifest_path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
            .unwrap_or_else(|| panic!("{} is not a JSON fixture", manifest_path.display()));
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(manifest["source_tag"], tag, "{}", manifest_path.display());
        assert_eq!(
            manifest["schema_path"],
            "docs/reference/rustbgpd.schema.json",
            "{}",
            manifest_path.display()
        );
        assert_eq!(manifest["additional_properties"], false, "{tag}");
        let allowed: std::collections::BTreeSet<&str> = manifest["properties"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        if tag == "v0.71.0" {
            assert_eq!(
                manifest["schema_sha256"],
                "480e1d69aaa6ab10397e389eb240e124d1f9c35dcdbb9b2dc0bc9d1c1f191a64"
            );
            assert!(
                !allowed.contains("flowspec"),
                "the v0.71.0 red proof requires FlowSpec to be a newer root key"
            );
        }

        let mut exercised = 0;
        for entry in std::fs::read_dir(repository.join("tests/fixtures/v1-stable").join(tag))
            .unwrap_or_else(|error| panic!("{tag} has no archived v1-stable configs: {error}"))
        {
            let directory = entry.unwrap().path();
            if !directory.is_dir() {
                continue;
            }
            let source = std::fs::read_to_string(directory.join("config.toml")).unwrap();
            let mut config: Config = toml::from_str(&source).unwrap();
            config.load_rpol_files(Some(&directory)).unwrap();
            config.validate().unwrap();
            let persisted = persisted_config_document_bounded(&mut config).unwrap();
            let value: toml::Value = toml::from_str(&persisted).unwrap();
            for key in value.as_table().unwrap().keys() {
                assert!(
                    allowed.contains(key.as_str()),
                    "{} canonical persistence emitted root key {key:?} outside the released {tag} schema:\n{persisted}",
                    directory.display()
                );
            }
            exercised += 1;
        }
        assert!(exercised > 0, "no supported {tag} configs were exercised");
        tags.push(tag.to_owned());
    }
    // Every archived release from v0.71.0 onward needs its manifest, so a
    // missed checklist step or a deleted manifest cannot drop coverage.
    let release = |tag: &str| -> (u64, u64, u64) {
        let mut parts = tag
            .strip_prefix('v')
            .unwrap_or_else(|| panic!("{tag} is not a vX.Y.Z tag"))
            .split('.')
            .map(|part| part.parse::<u64>().unwrap());
        let version = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        assert!(parts.next().is_none(), "{tag} is not a vX.Y.Z tag");
        version
    };
    let mut archived: Vec<String> = std::fs::read_dir(repository.join("tests/fixtures/v1-stable"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|tag| release(tag) >= (0, 71, 0))
        .collect();
    archived.sort();
    assert_eq!(
        tags, archived,
        "each archived v1-stable release from v0.71.0 needs a schema root-keys manifest"
    );
}

fn raw_bounded_fixture(
    reverse: bool,
    statement_count: usize,
    epoch: Option<ConfigEpoch>,
    policy: Option<bool>,
) -> Config {
    let mut config = persistence_order_fixture(reverse, 1);
    let statement = config.policy.definitions["zeta"].statements[0].clone();
    config
        .policy
        .definitions
        .get_mut("zeta")
        .unwrap()
        .statements
        .clear();
    config.config_epoch = epoch;
    config.global.ebgp_requires_policy = policy;
    config.neighbors[0].import_policy = vec![statement.clone(); statement_count];
    config.neighbors[0].export_policy = vec![statement.clone(); statement_count];
    config.peer_groups.insert(
        "dotted.key \"雪\"".to_string(),
        PeerGroupConfig {
            import_policy: vec![statement.clone(); statement_count],
            export_policy: vec![statement.clone(); statement_count],
            ..PeerGroupConfig::default()
        },
    );
    config.policy.definitions.insert(
        "quoted.\"policy\".雪".to_string(),
        NamedPolicyConfig {
            default_action: "deny".to_string(),
            statements: vec![statement; statement_count],
        },
    );
    config
}

#[test]
fn many_short_policies_keep_their_own_statements_and_literal_marker_text() {
    let mut config = raw_bounded_fixture(true, 1, None, None);
    config.neighbors[0].description = Some("rustbgpd_bounded_writer_sentinel_one_0_end".into());
    let seed = config.policy.definitions["quoted.\"policy\".雪"].clone();
    for index in (0..128).rev() {
        let mut policy = seed.clone();
        policy.statements[0].set_med = Some(index);
        config
            .policy
            .definitions
            .insert(format!("client.{index}"), policy);
    }
    let original = config.clone();
    assert_eq!(
        super::canonical::render_raw_bounded(&mut config).unwrap().0,
        toml::to_string_pretty(&original).unwrap()
    );
    assert_eq!(
        persisted_config_document_bounded(&mut config).unwrap(),
        persisted_config_document(&original).unwrap()
    );
    assert_eq!(
        config.effective_redacted_toml().unwrap(),
        super::canonical::render_effective(&original.effective_redacted()).unwrap()
    );
    assert_eq!(config, original);
}

#[test]
fn bounded_raw_matches_legacy_for_every_lane_boundary_key_and_posture() {
    use sha2::{Digest as _, Sha256};

    for (epoch, policy) in [
        (None, None),
        (Some(ConfigEpoch::V2), None),
        (None, Some(false)),
        (Some(ConfigEpoch::V2), Some(true)),
    ] {
        for count in [0, 1, 255, 256, 257] {
            let mut config = raw_bounded_fixture(true, count, epoch, policy);
            let original = config.clone();
            let legacy = toml::to_string_pretty(&config).unwrap();
            let (bounded, stats) = super::canonical::render_raw_bounded(&mut config).unwrap();
            assert_eq!(config, original);
            assert_eq!(
                bounded, legacy,
                "count={count} epoch={epoch:?} policy={policy:?}"
            );
            assert_eq!(Sha256::digest(&bounded), Sha256::digest(&legacy));
            assert!(!bounded.contains(PERSISTED_CONFIG_HEADER));
            assert_eq!(stats.statements, count * 5);
            assert_eq!(
                stats.max_chunk_statements,
                if count == 0 { 0 } else { count.min(256) }
            );
            let lanes = usize::from(count != 0);
            assert_eq!(stats.neighbor_import_lanes, lanes);
            assert_eq!(stats.neighbor_export_lanes, lanes);
            assert_eq!(stats.peer_group_import_lanes, lanes);
            assert_eq!(stats.peer_group_export_lanes, lanes);
            assert_eq!(stats.named_policy_lanes, lanes);
            for field in [
                "match_community",
                "set_community_add",
                "set_community_remove",
            ] {
                assert!(!bounded.contains(field), "{field} count={count}");
            }
        }
    }
}

fn raw_lane_storage(config: &Config) -> [(usize, usize, Vec<PolicyStatementConfig>); 5] {
    let group = &config.peer_groups["dotted.key \"雪\""];
    let policy = &config.policy.definitions["quoted.\"policy\".雪"];
    let snapshot =
        |lane: &Vec<PolicyStatementConfig>| (lane.as_ptr() as usize, lane.capacity(), lane.clone());
    [
        snapshot(&config.neighbors[0].import_policy),
        snapshot(&config.neighbors[0].export_policy),
        snapshot(&group.import_policy),
        snapshot(&group.export_policy),
        snapshot(&policy.statements),
    ]
}

#[test]
fn bounded_raw_error_restores_every_lane_allocation_order_and_content() {
    let mut config = raw_bounded_fixture(false, 257, None, None);
    let before = raw_lane_storage(&config);
    let error = super::canonical::render_raw_bounded_with_test_hook(&mut config, |phase| {
        if phase == "before-statement-chunk" {
            Err(<toml::ser::Error as serde::ser::Error>::custom(
                "injected raw bounded-writer failure",
            ))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected raw bounded-writer failure")
    );
    assert_eq!(raw_lane_storage(&config), before);
}

#[test]
fn bounded_effective_matches_legacy_for_every_lane_boundary_key_and_posture() {
    use sha2::{Digest as _, Sha256};

    for (epoch, policy) in [
        (None, None),
        (Some(ConfigEpoch::V2), None),
        (None, Some(false)),
        (Some(ConfigEpoch::V2), Some(true)),
    ] {
        for count in [0, 1, 255, 256, 257] {
            let mut config = raw_bounded_fixture(true, count, epoch, policy);
            config.neighbors[0].md5_password = Some("neighbor-8cc4f711f01a".into());
            config
                .peer_groups
                .get_mut("dotted.key \"雪\"")
                .unwrap()
                .md5_password = Some("group-7ab98100de32".into());
            let original = config.clone();
            let legacy = super::canonical::render_effective(&config.effective_redacted()).unwrap();
            let (bounded, stats) = super::canonical::render_effective_bounded(&mut config).unwrap();
            assert_eq!(config, original);
            assert_eq!(
                bounded, legacy,
                "count={count} epoch={epoch:?} policy={policy:?}"
            );
            assert_eq!(Sha256::digest(&bounded), Sha256::digest(&legacy));
            assert!(!bounded.contains(PERSISTED_CONFIG_HEADER));
            assert!(!bounded.contains("8cc4f711f01a") && !bounded.contains("7ab98100de32"));
            assert!(bounded.contains(REDACTED_SECRET));
            assert_eq!(stats.statements, count * 5);
            assert_eq!(stats.max_chunk_statements, count.min(256));
            let mut reloaded = toml::from_str::<Config>(&bounded).unwrap();
            assert_eq!(reloaded.effective_redacted_toml().unwrap(), bounded);
        }
    }
}

#[test]
fn bounded_effective_errors_restore_whole_config_and_lane_allocations() {
    for rejected in [
        "after-extraction",
        "after-materialization",
        "before-statement-chunk",
    ] {
        let mut config = raw_bounded_fixture(false, 257, None, None);
        config.neighbors[0].md5_password = Some("source-secret-4ed9".into());
        let original = config.clone();
        let storage = raw_lane_storage(&config);
        let error =
            super::canonical::render_effective_bounded_with_test_hook(&mut config, |phase| {
                if phase == rejected {
                    Err(<toml::ser::Error as serde::ser::Error>::custom(
                        "injected effective failure",
                    ))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(error.to_string().contains("injected effective failure"));
        assert_eq!(config, original);
        assert_eq!(raw_lane_storage(&config), storage);
        assert_eq!(
            config.neighbors[0].md5_password.as_deref(),
            Some("source-secret-4ed9")
        );
    }
}

#[test]
fn bounded_effective_panics_restore_whole_config_and_lane_allocations() {
    for rejected in ["after-materialization", "before-statement-chunk"] {
        let mut config = raw_bounded_fixture(false, 257, None, None);
        let original = config.clone();
        let storage = raw_lane_storage(&config);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ =
                super::canonical::render_effective_bounded_with_test_hook(&mut config, |phase| {
                    assert_ne!(phase, rejected, "injected effective panic");
                    Ok(())
                });
        }));
        assert!(panic.is_err());
        assert_eq!(config, original);
        assert_eq!(raw_lane_storage(&config), storage);
    }
}

#[test]
fn production_effective_roster_uses_only_header_free_bounded_rendering() {
    let config = include_str!("../mod.rs");
    let method = config
        .split("pub fn effective_redacted_toml")
        .nth(1)
        .unwrap();
    assert!(method.contains("render_effective_bounded(self)"));
    for forbidden in [
        "canonical::render(",
        "PERSISTED_CONFIG_HEADER",
        "trim_start",
        "replace(",
    ] {
        assert!(
            !method
                .lines()
                .take(8)
                .collect::<String>()
                .contains(forbidden),
            "{forbidden}"
        );
    }
    let canonical = include_str!("../canonical.rs");
    assert!(canonical.contains("DocumentShape::CanonicalBody"));
    assert!(canonical.contains("let effective = extraction.config.effective_redacted()"));
    assert!(!canonical.contains("lane.statements.clone()"));
}

#[test]
fn bounded_tokens_equal_legacy_across_lanes_order_posture_context_and_secrets() {
    let key = RuntimeSnapshotKey::random();
    let context = [9_u8; 8];
    for (epoch, policy) in [
        (None, None),
        (Some(ConfigEpoch::V2), None),
        (None, Some(false)),
        (Some(ConfigEpoch::V2), Some(true)),
    ] {
        let mut left = raw_bounded_fixture(false, 257, epoch, policy);
        let mut right = raw_bounded_fixture(true, 257, epoch, policy);
        for config in [&mut left, &mut right] {
            let original = config.clone();
            for token_context in [&[][..], &context[..]] {
                let legacy = key.token_with_context(config, token_context).unwrap();
                let bounded = key
                    .token_with_context_bounded(config, token_context)
                    .unwrap();
                assert_eq!(bounded, legacy);
                assert!(bounded.starts_with(if token_context.is_empty() {
                    "kv1:"
                } else {
                    "kv2:"
                }));
            }
            assert_eq!(*config, original);
        }
        assert_eq!(
            key.token_with_context_bounded(&mut left, &context).unwrap(),
            key.token_with_context_bounded(&mut right, &context)
                .unwrap()
        );
    }

    let mut old = raw_bounded_fixture(false, 1, None, None);
    old.neighbors[0].md5_password = Some("old-secret".to_string());
    let mut rotated = old.clone();
    rotated.neighbors[0].md5_password = Some("new-secret".to_string());
    assert_ne!(
        key.token_with_context_bounded(&mut old, &context).unwrap(),
        key.token_with_context_bounded(&mut rotated, &context)
            .unwrap()
    );
}

#[test]
fn bounded_persistence_matches_oracle_for_every_statement_lane_and_boundary() {
    use sha2::{Digest as _, Sha256};

    let mut config = persistence_order_fixture(true, 0);
    let mut statement = parse_schema_only(&format!(
        "{}\n[policy.definitions.seed]\n[[policy.definitions.seed.statements]]\n\
         action = \"permit\"\nprefix = \"2001:db8::/32\"\nge = 48\n\
         match_community = [\"65001:7\"]\nset_community_add = [\"NO_EXPORT\"]\n\
         [policy.definitions.seed.statements.set_as_path_prepend]\nasn = 65001\ncount = 2\n",
        valid_toml()
    ))
    .unwrap()
    .policy
    .definitions
    .remove("seed")
    .unwrap()
    .statements
    .remove(0);
    statement.set_med = Some(0);

    config.neighbors[0].import_policy = vec![statement.clone()];
    config.neighbors[0].export_policy = vec![statement.clone(); 256];
    config.peer_groups.insert(
        "plain".to_string(),
        PeerGroupConfig {
            import_policy: vec![statement.clone(); 257],
            ..PeerGroupConfig::default()
        },
    );
    config.peer_groups.insert(
        "dotted.key \"雪\"".to_string(),
        PeerGroupConfig {
            export_policy: vec![statement.clone()],
            ..PeerGroupConfig::default()
        },
    );
    config.policy.definitions.insert(
        "quoted.\"policy\".雪".to_string(),
        NamedPolicyConfig {
            default_action: "deny".to_string(),
            statements: vec![statement],
        },
    );

    let original = config.clone();
    let oracle = persisted_config_document(&config).unwrap();
    let (bounded, stats) = super::canonical::render_document_bounded(&mut config).unwrap();
    assert_eq!(config, original, "the RAII guard must restore every lane");
    assert_eq!(bounded, oracle);
    assert_eq!(
        Sha256::digest(bounded.as_bytes()),
        Sha256::digest(oracle.as_bytes())
    );
    assert_eq!(stats.neighbor_import_lanes, 1);
    assert_eq!(stats.neighbor_export_lanes, 1);
    assert_eq!(stats.peer_group_import_lanes, 1);
    assert_eq!(stats.peer_group_export_lanes, 1);
    assert_eq!(stats.named_policy_lanes, 1);
    assert_eq!(stats.statements, 516);
    assert_eq!(stats.max_chunk_statements, 256);
    assert!(stats.max_chunk_bytes > 0);
    assert_eq!(bounded.matches(PERSISTED_CONFIG_HEADER).count(), 1);
    let reloaded: Config = toml::from_str(&bounded).unwrap();
    assert_eq!(persisted_config_document(&reloaded).unwrap(), bounded);
}

#[test]
fn bounded_persistence_error_restores_exact_config_and_token_body() {
    let mut config = persistence_order_fixture(false, 2);
    config.neighbors[0].import_policy = config.policy.definitions["zeta"].statements.clone();
    let original = config.clone();
    let error = super::canonical::render_document_bounded_with_test_hook(&mut config, |phase| {
        if phase == "before-statement-chunk" {
            Err(<toml::ser::Error as serde::ser::Error>::custom(
                "injected bounded-writer failure",
            ))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected bounded-writer failure")
    );
    assert_eq!(config, original);

    let key = RuntimeSnapshotKey::random();
    let context = [7_u8; 8];
    let document = persisted_config_document_bounded(&mut config).unwrap();
    assert_eq!(
        key.token_with_normalized_document(&document, &context)
            .unwrap(),
        key.token_with_context(&config, &context).unwrap()
    );
    assert_eq!(config, original);
    assert!(
        key.token_with_normalized_document("config_epoch = 1\n", &context)
            .unwrap_err()
            .contains("maintenance header")
    );
}

#[test]
fn production_persisted_document_roster_uses_only_the_bounded_writer() {
    for (name, source, expected) in [
        (
            "source_provenance",
            include_str!("../source_provenance.rs"),
            5,
        ),
        (
            "confirm_journal_v3",
            include_str!("../../confirm_journal/v3.rs"),
            0,
        ),
        (
            "peer_manager_reconcile",
            include_str!("../../peer_manager/reconcile.rs"),
            2,
        ),
    ] {
        assert_eq!(
            source.matches("persisted_config_document_bounded").count(),
            expected,
            "{name}"
        );
        assert!(!source.contains("persisted_config_document("), "{name}");
    }
}

#[test]
fn production_raw_and_token_roster_uses_only_bounded_rendering() {
    let peer_manager = include_str!("../../peer_manager/mod.rs");
    assert_eq!(
        peer_manager.matches("raw_config_document_bounded").count(),
        2
    );
    assert!(!peer_manager.contains("toml::to_string_pretty(&self.current_config)"));

    let reconciliation = include_str!("../../peer_manager/reconcile.rs");
    assert_eq!(
        reconciliation.matches("token_with_context_bounded").count(),
        1
    );
    assert!(!reconciliation.contains(".token_with_context("));

    let controller = include_str!("../../config_transaction_control.rs")
        .split("#[cfg(test)]\nmod tests;")
        .next()
        .unwrap();
    assert_eq!(controller.matches("raw_config_document_bounded").count(), 1);
    assert!(!controller.contains("toml::to_string_pretty(&candidate)"));
}

/// Every canonical sink materializes the effective epoch and policy through
/// one borrowed renderer, while the accepted boot file stays byte-identical.
/// Bypassing the renderer at any sink makes an equality/presence assertion red.
#[test]
fn rfc8212_canonical_sinks_materialize_without_rewriting_boot_input() {
    let raw_source = tier_authorized_uds_test_config(valid_toml());
    let file = NamedTempFile::new().unwrap();
    fs::write(file.path(), &raw_source).unwrap();
    let mut raw = Config::load_with_diagnostics(file.path().to_str().unwrap()).unwrap();
    assert_eq!(fs::read_to_string(file.path()).unwrap(), raw_source);
    assert_eq!(raw.config_epoch, None);
    assert_eq!(raw.global.ebgp_requires_policy, None);

    let mut explicit = parse(&rfc8212_representation_toml(Some("1"), Some(false))).unwrap();
    let persisted = persisted_config_document(&raw).unwrap();
    assert!(persisted.contains("config_epoch = 1"), "{persisted}");
    assert!(
        persisted.contains("ebgp_requires_policy = false"),
        "{persisted}"
    );
    let reloaded = Config::load_toml_with_diagnostics(&persisted, "canonical persisted").unwrap();
    assert_eq!(persisted_config_document(&reloaded).unwrap(), persisted);

    let key = RuntimeSnapshotKey::random();
    assert_eq!(key.token(&raw).unwrap(), key.token(&explicit).unwrap());
    assert_eq!(
        raw.effective_redacted_toml().unwrap(),
        explicit.effective_redacted_toml().unwrap()
    );
}

/// ADR-0119 activated cell through every canonical sink: an epoch-2/omitted
/// boot file stays byte-identical on load while durable persistence, the
/// runtime snapshot token, and the redacted effective config are all
/// indistinguishable from explicit `config_epoch = 2` plus
/// `ebgp_requires_policy = true`. Losing the effective `true` at any sink
/// makes an equality assertion red.
#[test]
fn rfc8212_epoch_two_omission_canonical_sinks_equal_explicit_true() {
    let raw_source = format!(
        "config_epoch = 2\n{}",
        tier_authorized_uds_test_config(valid_toml())
    );
    let file = NamedTempFile::new().unwrap();
    fs::write(file.path(), &raw_source).unwrap();
    let mut raw = Config::load_with_diagnostics(file.path().to_str().unwrap()).unwrap();
    assert_eq!(fs::read_to_string(file.path()).unwrap(), raw_source);
    assert_eq!(raw.config_epoch, Some(ConfigEpoch::V2));
    assert_eq!(raw.global.ebgp_requires_policy, None);
    assert_eq!(
        raw.rfc8212_posture().policy_source,
        Rfc8212PolicySource::Epoch2Default
    );

    let mut explicit = parse(&rfc8212_representation_toml(Some("2"), Some(true))).unwrap();
    let persisted = persisted_config_document(&raw).unwrap();
    assert!(persisted.contains("config_epoch = 2"), "{persisted}");
    assert!(
        persisted.contains("ebgp_requires_policy = true"),
        "{persisted}"
    );

    let key = RuntimeSnapshotKey::random();
    assert_eq!(key.token(&raw).unwrap(), key.token(&explicit).unwrap());
    assert_eq!(
        raw.effective_redacted_toml().unwrap(),
        explicit.effective_redacted_toml().unwrap()
    );
}

/// Load-bearing transaction matrix. Removing the supported-mutation fence,
/// refusing the same effective values in another form, or changing the exact
/// canonical target makes a named row red. The epoch-2/omitted rows pin the
/// ADR-0119 activated cell: it materializes to explicit epoch 2 plus `true`
/// with its effective value preserved, and every effective drift around it
/// stays rejected.
#[test]
fn rfc8212_transaction_materialization_requires_real_mutation_and_exact_posture() {
    for (label, live_epoch, live_policy, candidate_epoch, candidate_policy) in [
        ("raw legacy", None, None, None, None),
        ("caller canonical", None, None, Some("1"), Some(false)),
        ("true posture", None, Some(true), None, Some(true)),
        ("epoch-only omission", Some("1"), None, Some("1"), None),
        ("epoch written out", None, None, Some("1"), None),
        ("boolean written out", None, None, None, Some(false)),
        ("epoch left out", Some("1"), None, None, None),
        ("epoch-2 omission", Some("2"), None, Some("2"), None),
        (
            "epoch-2 caller canonical",
            Some("2"),
            None,
            Some("2"),
            Some(true),
        ),
    ] {
        let live = rfc8212_transaction_fixture(live_epoch, live_policy, false);
        let mut candidate = rfc8212_transaction_fixture(candidate_epoch, candidate_policy, true);
        let operational = materialize_rfc8212_transaction_candidate(
            &live,
            &mut candidate,
            crate::config::ExternalInputsIdentity::Unverified,
            None,
            false,
        )
        .unwrap_or_else(|| panic!("{label} must materialize"));
        assert_eq!(
            classify_config_transaction_v1(&operational).supported_sections,
            vec!["[[neighbors]] add"],
            "{label}"
        );
        let live_posture = live.rfc8212_posture();
        let posture = candidate.rfc8212_posture();
        assert_eq!(
            posture.config_epoch_raw,
            Some(live_posture.config_epoch_effective),
            "{label}"
        );
        assert_eq!(
            posture.policy_raw,
            Some(live_posture.policy_effective),
            "{label}: materialization must preserve the live effective value"
        );
    }

    for (label, live_epoch, live_policy, candidate_epoch, candidate_policy, mutate) in [
        ("no-op", None, None, None, None, false),
        ("representation", None, None, Some("1"), Some(false), false),
        ("effective change", None, None, None, Some(true), true),
        ("epoch move", None, None, Some("2"), Some(false), true),
        (
            "epoch-2 explicit-false drift",
            Some("2"),
            None,
            Some("2"),
            Some(false),
            true,
        ),
        (
            "epoch-2 epoch move",
            Some("2"),
            None,
            None,
            Some(true),
            true,
        ),
    ] {
        let live = rfc8212_transaction_fixture(live_epoch, live_policy, false);
        let mut candidate = rfc8212_transaction_fixture(candidate_epoch, candidate_policy, mutate);
        let before = candidate.rfc8212_posture();
        assert!(
            materialize_rfc8212_transaction_candidate(
                &live,
                &mut candidate,
                crate::config::ExternalInputsIdentity::Unverified,
                None,
                false,
            )
            .is_none(),
            "{label}"
        );
        assert_eq!(candidate.rfc8212_posture(), before, "{label}");
    }
}

/// A running config that already has the explicit form keeps it, however the
/// candidate writes the same values; no tuple change is left to report.
#[test]
fn rfc8212_explicit_running_form_is_kept_for_the_same_effective_values() {
    for (epoch, policy, candidate_epoch, candidate_policy) in [
        ("1", false, None, None),
        ("1", true, None, Some(true)),
        ("2", true, Some("2"), None),
    ] {
        let live = rfc8212_transaction_fixture(Some(epoch), Some(policy), false);
        let mut candidate = rfc8212_transaction_fixture(candidate_epoch, candidate_policy, true);
        let materialized = materialize_rfc8212_transaction_candidate(
            &live,
            &mut candidate,
            crate::config::ExternalInputsIdentity::Unverified,
            None,
            false,
        );
        assert!(materialized.is_none());
        let diff = diff_config(&live, &candidate);
        assert!(diff.config_epoch.is_none() && diff.ebgp_requires_policy.is_none());
        assert_eq!(
            classify_config_transaction_v1(&diff).supported_sections,
            vec!["[[neighbors]] add"]
        );
    }
}

/// Structural companion to the release HWM receipt: the runtime A/B alone
/// cannot detect adding the same internal deep clone to both arms. This pins
/// every large projection field as borrowed, only small Global/map-key clones,
/// and direct serialization (no whole-tree `toml::Value`).
#[test]
fn canonical_projection_borrows_every_large_config_field() {
    let source = include_str!("../canonical.rs");
    for field in [
        "security: Option<&'a SecurityConfig>",
        "neighbors: &'a NeighborList",
        "peer_groups: &'a std::collections::HashMap",
        "policy: Option<&'a PolicyConfig>",
        "dynamic_neighbors: &'a [DynamicNeighborConfig]",
        "evpn_instances: &'a [EvpnInstanceConfig]",
        "ethernet_segments: &'a [EthernetSegmentConfig]",
        "evpn_core_isolation: &'a Option<EvpnCoreIsolationConfig>",
        "evpn_ip_vrfs: &'a [EvpnIpVrfConfig]",
        "fib_tables: &'a [FibTableConfig]",
        "flowspec: Option<&'a FlowSpecConfig>",
        "managed_netdevs: Option<&'a ManagedNetdevsConfig>",
        "bfd_profiles: &'a [BfdProfileConfig]",
        "inbound_admission: Option<&'a InboundAdmissionConfig>",
    ] {
        assert!(source.contains(field), "canonical projection lost {field}");
    }
    assert_eq!(source.matches("name.clone()").count(), 3, "{source}");
    assert_eq!(source.matches(".clone()").count(), 4, "{source}");
    assert!(source.contains("let mut canonical_global = global.clone()"));
    assert!(!source.contains("toml::Value::try_from"), "{source}");
    assert!(source.contains("toml::to_string_pretty(&CanonicalConfig::new("));
    assert!(source.contains("OptionalSections::IncludeDefaults"));
    assert!(source.contains("OptionalSections::OmitDefaults"));
}

#[cfg(target_os = "linux")]
#[test]
fn persistence_probe_comparison_rejects_vacuous_sorted_hwm() {
    // Load-bearing: replacing the two per-arm growth assertions with `||`
    // makes the zero-growth sorted receipt pass and this test fail.
    let direct = [342_422_054, 2_500_000_000, 0, 0, 1_740_000_000];
    let sorted = [342_422_054, 2_500_000_000, 0, 0, 0];
    assert!(
        std::panic::catch_unwind(|| assert_persistence_probe_receipts(&direct, &sorted)).is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn persistence_probe_comparison_rejects_owned_sized_borrowed_projection() {
    let borrowed = [342_422_054, 2_500_000_000, 0, 0, 1_740_000_000, 0];
    let owned = [342_422_054, 2_500_000_000, 0, 0, 1_740_000_000, 1];
    assert!(
        std::panic::catch_unwind(|| {
            assert_borrowed_persistence_probe_receipts(&borrowed, "same", &owned, "same");
        })
        .is_err()
    );
}

#[test]
fn bounded_writer_candidate_receipt_is_load_bearing() {
    let receipt = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/perf/artifacts/persisted-config-serialization-2026-08/candidate.tsv"
    ));
    verify_bounded_writer_receipt(receipt);
    let invalid = receipt.replacen("\t256\n", "\t257\n", 1);
    assert!(std::panic::catch_unwind(|| verify_bounded_writer_receipt(&invalid)).is_err());
}

#[test]
fn persisted_config_phase_receipt_is_load_bearing() {
    let control = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/perf/artifacts/persisted-config-serialization-2026-08/control.tsv"
    ));
    assert_eq!(
        verify_persistence_phase_receipt(control),
        PersistencePhaseDecision::Go
    );
    let edited = |edit: fn(&mut Vec<Vec<String>>)| {
        let mut rows: Vec<_> = control
            .lines()
            .map(|line| line.split('\t').map(str::to_owned).collect())
            .collect();
        edit(&mut rows);
        rows.into_iter()
            .map(|row| row.join("\t"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let invalid = |edit| {
        let source = edited(edit);
        assert!(std::panic::catch_unwind(|| verify_persistence_phase_receipt(&source)).is_err());
    };
    invalid(|rows| {
        rows.remove(4);
    });
    invalid(|rows| rows[1][10] = "0".into());
    invalid(|rows| rows[1][5] = "319".into());
    invalid(|rows| rows.retain(|row| row[0] != "6"));
    invalid(|rows| rows[1][9] = "0".repeat(64));
    let no_go = edited(|rows| {
        for (production, rendered, graph, header) in
            [(2, 5, 6, 7), (14, 10, 11, 12), (16, 19, 20, 21)]
        {
            let resident = rows[graph][12].clone();
            let rss = rows[graph][13].clone();
            let peak = rows[rendered][14].clone();
            rows[header][12] = resident;
            rows[header][13] = rss;
            rows[header][14] = peak.clone();
            rows[production][14] = peak;
        }
    });
    assert_eq!(
        verify_persistence_phase_receipt(&no_go),
        PersistencePhaseDecision::NoGo
    );
    let noisy = edited(|rows| rows[3][11] = "1400000000".into());
    assert_eq!(
        verify_persistence_phase_receipt(&noisy),
        PersistencePhaseDecision::Inconclusive
    );
    let dir = tempfile::tempdir().unwrap();
    retain_persistence_phase_receipt(&dir.path().join("receipt.tsv"), control);
}

/// The maintenance header belongs to files the daemon writes, and nowhere
/// else. Two neighbouring canonical renderings sit right next to the persist
/// path and must stay clean of it: the commit-confirm snapshot token and the
/// `GetEffectiveConfig` response body, which is an API payload, not a file.
///
/// The header is inert comment text, so everything derived from a persisted
/// file must be identical to the same thing derived from a header-free
/// rendering — a header that stopped being inert, or that leaked into a
/// derived surface, shows up here.
#[test]
fn persisted_config_header_stays_out_of_the_token_and_the_effective_dump() {
    let config = parse(valid_toml()).unwrap();
    let document = persisted_config_document(&config).unwrap();
    assert!(document.starts_with(PERSISTED_CONFIG_HEADER));

    let bare = toml::to_string_pretty(&config).unwrap();
    assert!(
        !bare.contains("maintained by rustbgpd"),
        "the bare canonical rendering must carry no header"
    );

    // Same config, one document with the header and one without. Everything
    // downstream must agree.
    let mut from_persisted = Config::load_toml_with_diagnostics(&document, "persisted.toml")
        .expect("the header must stay inert TOML that the loader ignores");
    let mut from_bare = Config::load_toml_with_diagnostics(&bare, "bare.toml").unwrap();

    let key = RuntimeSnapshotKey::random();
    assert_eq!(
        key.token(&from_persisted).unwrap(),
        key.token(&from_bare).unwrap(),
        "the snapshot token must follow the config, not the document it was read from"
    );

    let effective = from_persisted.effective_redacted_toml().unwrap();
    assert_eq!(
        effective,
        from_bare.effective_redacted_toml().unwrap(),
        "the effective dump must not vary with the file header"
    );
    assert!(
        !effective.contains("maintained by rustbgpd"),
        "the effective-config API response must not carry the file header:\n{effective}"
    );
}

#[test]
fn policy_statement_empty_community_lists_round_trip_to_compact_toml() {
    // Destructive proof: removing `skip_serializing_if` from any of the three
    // default-empty vectors makes its persisted-document absence assertion
    // red; dropping `default` makes the compact Config round trip fail;
    // skipping a non-empty value makes the preservation assertions red.
    let legacy_explicit_empty = format!(
        "{}{}",
        valid_toml(),
        r#"
[[neighbors.import_policy]]
action = "permit"
prefix = "192.0.2.0/24"
match_community = []
set_community_add = []
set_community_remove = []
"#
    );
    let config = parse(&legacy_explicit_empty).unwrap();
    let compact = persisted_config_document(&config).unwrap();
    for field in [
        "match_community",
        "set_community_add",
        "set_community_remove",
    ] {
        assert!(!compact.contains(field), "{field} leaked into:\n{compact}");
    }
    let compact_reloaded =
        Config::load_toml_with_diagnostics(&compact, "compacted persisted config").unwrap();
    assert_eq!(
        persisted_config_document(&compact_reloaded).unwrap(),
        compact,
        "old explicit-empty input must reach the canonical fixpoint"
    );

    let populated = parse(&format!(
        "{}{}",
        valid_toml(),
        r#"
[[neighbors.import_policy]]
action = "permit"
prefix = "192.0.2.0/24"
match_community = ["65001:100"]
set_community_add = ["NO_EXPORT"]
set_community_remove = ["BLACKHOLE"]
"#
    ))
    .unwrap();
    let populated_toml = persisted_config_document(&populated).unwrap();
    assert!(populated_toml.contains("match_community = [\"65001:100\"]"));
    assert!(populated_toml.contains("set_community_add = [\"NO_EXPORT\"]"));
    assert!(populated_toml.contains("set_community_remove = [\"BLACKHOLE\"]"));
    let populated_reloaded =
        Config::load_toml_with_diagnostics(&populated_toml, "populated persisted config").unwrap();
    assert_eq!(
        persisted_config_document(&populated_reloaded).unwrap(),
        populated_toml
    );
}

#[test]
fn runtime_snapshot_token_changes_when_only_a_secret_rotates() {
    // The token hashes the full config, secrets included, so a bare secret
    // rotation still invalidates a stale optimistic-concurrency token (ADR-0076:
    // the token must change if any candidate-relevant config byte changes).
    let mut old = parse(valid_toml()).unwrap();
    old.neighbors[0].md5_password = Some("old-secret".to_string());
    let mut new = old.clone();
    new.neighbors[0].md5_password = Some("new-secret".to_string());

    let key = RuntimeSnapshotKey::random();
    assert_ne!(key.token(&old).unwrap(), key.token(&new).unwrap());
}

#[test]
fn runtime_snapshot_token_does_not_encode_config_length() {
    // The normalized rendering includes plaintext secrets, so its byte
    // length must not appear in the token: configs whose secrets differ
    // only in length yield same-shape, digest-only tokens.
    let mut short = parse(valid_toml()).unwrap();
    short.neighbors[0].md5_password = Some("s".to_string());
    let mut long = short.clone();
    long.neighbors[0].md5_password = Some("s".repeat(64));

    let key = RuntimeSnapshotKey::random();
    let token_short = key.token(&short).unwrap();
    let token_long = key.token(&long).unwrap();
    assert_eq!(token_short.len(), "kv1:".len() + 16, "{token_short}");
    assert_eq!(token_short.len(), token_long.len());
    assert_ne!(token_short, token_long);
}

#[test]
fn neighbor_and_peer_group_debug_redact_md5_password() {
    let mut config = parse(valid_toml()).unwrap();
    config.neighbors[0].md5_password = Some("hunter2-secret".to_string());
    let rendered = format!("{:?}", config.neighbors[0]);
    assert!(!rendered.contains("hunter2-secret"), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");

    let group = PeerGroupConfig {
        md5_password: Some("hunter2-secret".to_string()),
        ..PeerGroupConfig::default()
    };
    let rendered = format!("{group:?}");
    assert!(!rendered.contains("hunter2-secret"), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
}

#[test]
fn runtime_snapshot_token_differs_across_keys() {
    // The token is keyed: a caller who does not hold the per-process key cannot
    // reproduce the digest for a known config. That is what closes the
    // secret-guessing oracle — two independently seeded keys must disagree on
    // the same config.
    let config = parse(valid_toml()).unwrap();
    let key_a = RuntimeSnapshotKey::random();
    let key_b = RuntimeSnapshotKey::random();
    assert_ne!(key_a.token(&config).unwrap(), key_b.token(&config).unwrap());
}

#[test]
fn runtime_snapshot_token_canonicalizes_map_order() {
    let mut left = parse(valid_toml()).unwrap();
    let mut right = left.clone();

    left.security.grpc.roles.clear();
    left.security
        .grpc
        .roles
        .insert("operator.example".to_string(), GrpcRoleConfig::Operator);
    left.security
        .grpc
        .roles
        .insert("observer.example".to_string(), GrpcRoleConfig::Observer);

    right.security.grpc.roles.clear();
    right
        .security
        .grpc
        .roles
        .insert("observer.example".to_string(), GrpcRoleConfig::Observer);
    right
        .security
        .grpc
        .roles
        .insert("operator.example".to_string(), GrpcRoleConfig::Operator);

    // Map insertion order must not perturb the token (same key both sides).
    let key = RuntimeSnapshotKey::random();
    assert_eq!(key.token(&left).unwrap(), key.token(&right).unwrap());
}

// ---------------------------------------------------------------------------
// Effective running config dump (`rbgp config effective`, LAN-325)
// ---------------------------------------------------------------------------

#[test]
fn effective_redacted_materializes_neighbor_defaults() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;
    let mut config =
        Config::load_toml_with_diagnostics(&tier_authorized_uds_test_config(toml_str), "test.toml")
            .unwrap();
    let rendered = config.effective_redacted_toml().unwrap();

    // Computed defaults appear as concrete values: DEFAULT_HOLD_TIME and
    // the RFC 9687 §6 derived send-hold default (max(480, 2 × hold)).
    assert!(rendered.contains("hold_time = 90"), "{rendered}");
    assert!(rendered.contains("send_hold_time = 480"), "{rendered}");
    assert!(rendered.contains("graceful_restart = true"), "{rendered}");
    assert!(
        rendered.contains("gr_peer_restart_time_max = 4095"),
        "{rendered}"
    );
    assert!(rendered.contains("gr_restart_time = 120"), "{rendered}");
    assert!(
        rendered.contains("gr_stale_routes_time = 360"),
        "{rendered}"
    );
    assert!(rendered.contains("llgr_stale_time = 0"), "{rendered}");
    assert!(rendered.contains("ttl_security = false"), "{rendered}");
    assert!(rendered.contains("\"ipv4_unicast\""), "{rendered}");
}

#[test]
fn effective_redacted_matches_resolve_neighbor() {
    // Drift guard: the materialization constants in `effective_redacted`
    // must agree with `resolve_neighbor` for both a bare neighbor and a
    // group-inheriting neighbor.
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.rr-clients]
hold_time = 30
min_hold_time = 20
gr_restart_time = 200

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65001
peer_group = "rr-clients"
"#;
    let config =
        Config::load_toml_with_diagnostics(&tier_authorized_uds_test_config(toml_str), "test.toml")
            .unwrap();
    let effective = config.effective_redacted();
    for (original, materialized) in config.neighbors.iter().zip(&effective.neighbors) {
        let resolved = config.resolve_neighbor(original).unwrap();
        let peer = &resolved.transport_config.peer;
        assert_eq!(materialized.hold_time, Some(peer.hold_time));
        assert_eq!(materialized.min_hold_time, peer.min_hold_time);
        assert_eq!(materialized.send_hold_time, Some(peer.send_hold_time));
        assert_eq!(materialized.graceful_restart, Some(peer.graceful_restart));
        assert_eq!(materialized.gr_restart_time, Some(peer.gr_restart_time));
        assert_eq!(
            materialized.gr_peer_restart_time_max,
            Some(resolved.transport_config.gr_peer_restart_time_max)
        );
        assert_eq!(
            materialized.gr_stale_routes_time,
            Some(resolved.transport_config.gr_stale_routes_time)
        );
        assert_eq!(
            materialized.llgr_stale_time,
            Some(resolved.transport_config.llgr_stale_time)
        );
        assert_eq!(
            materialized.ttl_security,
            Some(resolved.transport_config.ttl_security_hops.is_some())
        );
        assert_eq!(
            materialized.ttl_security_hops,
            resolved.transport_config.ttl_security_hops
        );
    }
    // Group inheritance visible on the second neighbor.
    assert_eq!(effective.neighbors[1].hold_time, Some(30));
    assert_eq!(effective.neighbors[1].gr_restart_time, Some(200));
}

#[test]
fn effective_members_show_inherited_and_overridden_export_settings() {
    let input = tier_authorized_uds_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.edge]
role = "peer"
strict_role = true
remove_private_as = "all"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
peer_group = "edge"
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65003
peer_group = "edge"
role = "provider"
remove_private_as = "replace"
"#,
    );
    let mut config = Config::load_toml_with_diagnostics(&input, "effective").unwrap();
    let output = config.effective_redacted_toml().unwrap();
    let table: toml::Table = toml::from_str(&output).unwrap();
    let rows = table["neighbors"].as_array().unwrap();
    for (row, role, removal) in [(&rows[0], "peer", "all"), (&rows[1], "provider", "replace")] {
        assert_eq!(row["strict_role"].as_bool(), Some(true));
        assert_eq!(row["role"].as_str(), Some(role));
        assert_eq!(row["remove_private_as"].as_str(), Some(removal));
    }
}

#[test]
fn effective_redacted_never_leaks_secrets() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.md5-group]
md5_password = "group-hunter2-seed"

[peer_groups.dynamic]
hold_time = 90

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "dynamic"
tcp_ao = { key = "dynamic-hunter2-seed", send_id = 3, recv_id = 4, algorithm = "hmac(sha256)" }

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
md5_password = "neighbor-hunter2-seed"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003

[neighbors.tcp_ao]
key = "tcp-ao-hunter2-seed"
send_id = 1
recv_id = 2
algorithm = "hmac(sha256)"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65001
peer_group = "md5-group"
"#;
    let mut config =
        Config::load_toml_with_diagnostics(&tier_authorized_uds_test_config(toml_str), "test.toml")
            .unwrap();
    let rendered = config.effective_redacted_toml().unwrap();
    assert!(!rendered.contains("hunter2"), "{rendered}");
    assert!(rendered.contains(REDACTED_SECRET), "{rendered}");
}

#[test]
fn effective_redacted_toml_is_deterministic_and_round_trips() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.zeta]
hold_time = 15

[peer_groups.alpha]
hold_time = 45

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
peer_group = "alpha"

[[neighbors]]
address = "2001:db8::2"
remote_asn = 65002
"#;
    let mut config =
        Config::load_toml_with_diagnostics(&tier_authorized_uds_test_config(toml_str), "test.toml")
            .unwrap();
    let first = config.effective_redacted_toml().unwrap();
    let second = config.effective_redacted_toml().unwrap();
    assert_eq!(first, second, "effective dump must be deterministic");

    // Secretless dumps round-trip through the normal loader + validator.
    let mut reloaded = Config::load_toml_with_diagnostics(&first, "effective.toml")
        .expect("secretless effective dump must reload cleanly");
    assert_eq!(reloaded.neighbors[0].hold_time, Some(45));
    // Implicit-family default for the IPv6 neighbor is materialized.
    let v6 = reloaded
        .neighbors
        .iter()
        .find(|n| n.address == "2001:db8::2")
        .unwrap();
    assert_eq!(
        v6.families,
        vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()]
    );

    // Reloading the dump and dumping again is a fixpoint.
    assert_eq!(reloaded.effective_redacted_toml().unwrap(), first);
}

#[test]
fn redacted_placeholder_fails_validation_loudly() {
    for (label, snippet) in [
        (
            "neighbor md5",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nmd5_password = \"<redacted>\"\n",
        ),
        (
            "tcp_ao key",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n[neighbors.tcp_ao]\nkey = \"<redacted>\"\nsend_id = 1\nrecv_id = 2\nalgorithm = \"hmac(sha256)\"\n",
        ),
        (
            "peer group md5",
            "[peer_groups.g]\nmd5_password = \"<redacted>\"\n",
        ),
        (
            "dynamic tcp_ao key",
            "[peer_groups.g]\nhold_time = 90\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"g\"\ntcp_ao = { key = \"<redacted>\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }\n",
        ),
        (
            "rpki cache md5",
            "[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\nmd5_password = \"<redacted>\"\n",
        ),
        (
            "rpki cache tcp_ao key",
            "[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\ntcp_ao = { key = \"<redacted>\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }\n",
        ),
    ] {
        let toml_str = format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"\n\n{snippet}"
        );
        let err = Config::load_toml_with_diagnostics(&toml_str, "effective.toml").expect_err(label);
        assert!(err.contains("rbgp config effective"), "{label}: {err}");
    }
}

#[test]
fn effective_redacted_dump_with_secrets_does_not_reload() {
    // The documented contract: a dump taken from a secret-bearing config
    // must fail --check/load loudly rather than boot with the placeholder.
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
md5_password = "hunter2"
"#;
    let mut config =
        Config::load_toml_with_diagnostics(&tier_authorized_uds_test_config(toml_str), "test.toml")
            .unwrap();
    let rendered = config.effective_redacted_toml().unwrap();
    let err = Config::load_toml_with_diagnostics(&rendered, "effective.toml").unwrap_err();
    assert!(err.contains("md5_password"), "{err}");
}

#[test]
fn config_load_refuses_oversized_document() {
    let file = tempfile::NamedTempFile::new().unwrap();
    file.as_file()
        .set_len(super::MAX_CONFIG_FILE_BYTES + 1)
        .unwrap();
    let diagnostic = Config::load_with_diagnostics(file.path().to_str().unwrap()).unwrap_err();
    assert!(diagnostic.contains("larger than"), "{diagnostic}");
    let error = super::AcceptedConfigSnapshot::load(file.path(), None)
        .err()
        .unwrap();
    assert!(error.contains("larger than"), "{error}");
}

#[test]
fn normalized_config_limit_applies_before_snapshot_derivation() {
    let mut config = parse(valid_toml()).unwrap();
    config.neighbors[0].description = Some(String::new());
    let accepted = AcceptedConfigSnapshot::from_config_for_test(config.clone());
    let overhead = persisted_config_document_bounded(&mut config)
        .unwrap()
        .len();
    let limit = usize::try_from(super::MAX_CONFIG_FILE_BYTES).unwrap();
    config.neighbors[0].description = Some("x".repeat(limit - overhead));
    assert_eq!(
        config.neighbors[0].description.as_ref().unwrap().len(),
        limit - overhead
    );
    let exact = persisted_config_document_bounded(&mut config).unwrap();
    assert_eq!(exact.len(), limit);
    drop(exact);
    config.neighbors[0].description.as_mut().unwrap().push('x');
    let Err(error) = persisted_config_document_bounded(&mut config) else {
        panic!("oversized normalized document was accepted");
    };
    assert!(
        error
            .to_string()
            .contains("normalized config is larger than")
    );
    let Err(error) = accepted.derive_config(config) else {
        panic!("oversized candidate reached an accepted snapshot");
    };
    assert!(error.contains("normalized config is larger than"));
    assert!(accepted.normalized_toml().len() < limit);
}

/// While sessions change, the listener holds the candidate's keys and GTSM
/// selectors plus those of the peers the candidate removes, never two for one
/// peer.
#[test]
fn staged_listener_auth_prefers_the_candidate_and_keeps_removed_peers() {
    use rustbgpd_transport::{Md5ListenerKey, TcpAoListenerOwnerKind, TtlSecurityListenerPolicy};

    let key = |peer: &str, password: &str| Md5ListenerKey {
        peer: peer.parse().unwrap(),
        prefix_len: 32,
        password: password.into(),
        vrf: None,
    };
    let gtsm = |peer: &str, hops: u8| TtlSecurityListenerPolicy {
        owner: TcpAoListenerOwnerKind::Static,
        peer: peer.parse().unwrap(),
        prefix_len: 32,
        hops: std::num::NonZeroU8::new(hops),
        vrf: None,
    };
    let (changed, removed) = ("192.0.2.1", "192.0.2.9");
    let prior = (
        vec![key(changed, "old"), key(removed, "removed")],
        vec![gtsm(changed, 1), gtsm(removed, 1)],
    );
    let candidate = (vec![key(changed, "new")], vec![gtsm(changed, 2)]);
    let staged = super::listener_inbound_auth_staged(&prior, &candidate);
    assert!(
        staged
            == (
                vec![key(changed, "new"), key(removed, "removed")],
                vec![gtsm(changed, 2), gtsm(removed, 1)],
            ),
        "{staged:?}"
    );
}

/// The accepted rpol set must not be attached to a runtime document that
/// lists other policy files.
#[test]
fn a_runtime_document_with_another_rpol_roster_is_refused() {
    let accepted = AcceptedConfigSnapshot::from_config_for_test(parse(valid_toml()).unwrap());
    let policy = &accepted.config_ref().policy;
    let toml = accepted.normalized_toml();
    let runtime = |files: &[String]| {
        accepted.runtime_config_without_sources(
            toml,
            files,
            policy.rpol.clone(),
            &policy.dataset_bindings,
        )
    };
    let transaction = |files: &[String]| accepted.transaction_config_without_sources(toml, files);
    runtime(&[]).unwrap();
    transaction(&[]).unwrap();
    let other = ["/new/source.rpol".to_string()];
    for error in [
        runtime(&other).unwrap_err(),
        transaction(&other).unwrap_err(),
    ] {
        assert!(error.contains("rpol roster disagrees"), "{error}");
    }
}
