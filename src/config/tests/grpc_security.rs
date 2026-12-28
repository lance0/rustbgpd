use super::*;

#[test]
fn grpc_listeners_default_to_uds() {
    let config = parse_schema_only(valid_toml()).unwrap();
    assert_eq!(
        config.grpc_listeners(),
        vec![GrpcListener::Uds {
            path: PathBuf::from("/var/lib/rustbgpd/grpc.sock"),
            mode: 0o600,
            max_tier: GrpcMaxTier::OperatorOnly,
            token_file: None,
            principal: None,
        }]
    );
}

#[test]
fn grpc_tcp_listener_parses_when_enabled() {
    // An explicit TCP listener no longer suppresses the implicit local
    // UDS listener; it rides alongside.
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n",
        valid_toml()
    );
    let config = parse_schema_only(&toml_str).unwrap();
    assert_eq!(
        config.grpc_listeners(),
        vec![
            GrpcListener::Tcp {
                addr: "127.0.0.1:50051".parse().unwrap(),
                max_tier: GrpcMaxTier::OperatorOnly,
                token_file: None,
                principal: None,
                tls: None,
            },
            implicit_uds_listener(&config),
        ]
    );
}

#[test]
fn grpc_tls_expiry_warning_window_defaults_off_and_accepts_u32() {
    let base = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n",
        valid_toml()
    );
    let config = parse_schema_only(&base).unwrap();
    assert_eq!(
        config
            .global
            .telemetry
            .grpc_tcp
            .unwrap()
            .tls_expiry_warning_seconds,
        0
    );
    for value in [0, 604_800, u32::MAX] {
        let config =
            parse_schema_only(&format!("{base}tls_expiry_warning_seconds = {value}\n")).unwrap();
        assert_eq!(
            config
                .global
                .telemetry
                .grpc_tcp
                .unwrap()
                .tls_expiry_warning_seconds,
            value
        );
    }
    for value in ["-1", "4294967296", "1.5", "\"7d\""] {
        assert!(
            parse_schema_only(&format!("{base}tls_expiry_warning_seconds = {value}\n")).is_err()
        );
    }
}

#[test]
fn grpc_tcp_disabled_without_explicit_uds_keeps_the_implicit_listener() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\nenabled = false\n",
        valid_toml_no_grpc_security()
    );
    let config = parse_strict(&toml_str).expect("implicit UDS keeps one listener enabled");
    assert_eq!(
        config.grpc_listeners(),
        vec![implicit_uds_listener(&config)]
    );

    let explicit_opt_out = format!(
        "{}\n[global.telemetry.grpc_uds]\nenabled = false\n",
        valid_toml_no_grpc_security()
    );
    let error = parse_strict(&explicit_opt_out).unwrap_err().to_string();
    assert!(
        error.contains("at least one gRPC listener must be enabled"),
        "{error}"
    );
}

#[test]
fn grpc_uds_mode_limit_depends_on_listener_enablement() {
    let token = NamedTempFile::new().unwrap();
    fs::write(token.path(), "secret").unwrap();
    let base = format!(
        "{}\n[security.grpc.roles]\nops = 'operator'\n\
         [global.telemetry.grpc_tcp]\naddress = '127.0.0.1:50051'\n\
         token_file = {:?}\nprincipal = 'ops'\n\
         [global.telemetry.grpc_uds]\nprincipal = 'ops'\n",
        valid_toml_no_grpc_security(),
        token.path()
    );
    let disabled = parse_strict(&format!("{base}enabled = false\nmode = 512")).unwrap();
    assert!(matches!(
        disabled.grpc_listeners().as_slice(),
        [GrpcListener::Tcp { .. }]
    ));
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let mode = &schema["$defs"]["GrpcUdsListenerConfig"]["properties"]["mode"];
    assert!(mode.as_object().unwrap().get("maximum").is_none(), "{mode}");
    parse_strict(&format!("{base}mode = 511")).unwrap();
    let error = parse_strict(&format!("{base}mode = 512")).unwrap_err();
    assert!(error.to_string().contains("grpc_uds.mode"));

    let both_off = format!(
        "{}\n[global.telemetry.grpc_tcp]\nenabled = false\n\
         [global.telemetry.grpc_uds]\nenabled = false\n",
        valid_toml_no_grpc_security()
    );
    let error = parse_strict(&both_off).unwrap_err();
    assert!(error.to_string().contains("at least one gRPC listener"));
}

#[test]
fn grpc_explicit_uds_opt_out_disables_the_implicit_listener() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\n[global.telemetry.grpc_uds]\nenabled = false\n",
        valid_toml()
    );
    let config = parse_schema_only(&toml_str).unwrap();
    let listeners = config.grpc_listeners();
    assert_eq!(listeners.len(), 1);
    assert!(matches!(listeners[0], GrpcListener::Tcp { .. }));
}

/// `access_mode` was removed; `max_tier` is the only listener ceiling, so
/// the old key is an unknown field on both listener tables.
#[test]
fn grpc_listener_access_mode_is_rejected_as_unknown_field() {
    for uds in [false, true] {
        for mode in ["read_only", "read_write"] {
            let err = parse_schema_only(&listener_toml(uds, &[("access_mode", mode)]))
                .expect_err("access_mode must not load");
            let ConfigError::Parse(err) = err else {
                panic!("expected a TOML parse error, got {err:?}");
            };
            assert!(
                err.to_string().contains("unknown field `access_mode`"),
                "uds={uds} mode={mode}: {err}"
            );
        }
    }
}

/// Load-bearing: the loader still fails closed on `access_mode`, and the
/// retired-key hook replaces the bare unknown-field error with the exact
/// non-widening replacement for each listener table.
#[test]
fn grpc_listener_access_mode_rejection_names_the_replacement() {
    let cases: &[(&str, Option<&str>, &str)] = &[
        (
            "read_only",
            None,
            "delete access_mode and set max_tier = \"sensitive_read\" (the stricter of \"sensitive_read\" and any existing max_tier)",
        ),
        (
            "read_only",
            Some("operator_only"),
            "delete access_mode and set max_tier = \"sensitive_read\"",
        ),
        (
            "read_only",
            Some("read"),
            "delete access_mode and keep max_tier = \"read\"",
        ),
        (
            "read_write",
            None,
            "delete access_mode; without max_tier the listener serves every tier",
        ),
        (
            "read_write",
            Some("mutating"),
            "delete access_mode and keep max_tier = \"mutating\"",
        ),
    ];
    for (uds, table) in [(false, "grpc_tcp"), (true, "grpc_uds")] {
        for &(mode, max_tier, fix) in cases {
            let mut keys = vec![("access_mode", mode)];
            keys.extend(max_tier.map(|tier| ("max_tier", tier)));
            let err = Config::load_toml_with_diagnostics(&listener_toml(uds, &keys), "access_mode")
                .expect_err("access_mode must not load");
            assert!(
                err.starts_with(&format!(
                    "error: global.telemetry.{table}.access_mode was removed; max_tier is the only listener ceiling: "
                )),
                "{table} {mode} {max_tier:?}: {err}"
            );
            assert!(err.contains(fix), "{table} {mode} {max_tier:?}: {err}");
        }
    }
}

#[test]
fn grpc_listener_max_tier_parses() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\nmax_tier = \"mutating\"\n",
        valid_toml()
    );
    let config = parse_schema_only(&toml_str).unwrap();
    assert_eq!(
        config.grpc_listeners(),
        vec![
            GrpcListener::Tcp {
                addr: "127.0.0.1:50051".parse().unwrap(),
                max_tier: GrpcMaxTier::Mutating,
                token_file: None,
                principal: None,
                tls: None,
            },
            implicit_uds_listener(&config),
        ]
    );
}

#[test]
fn grpc_uds_listener_max_tier_parses() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\nmax_tier = \"read\"\n",
        valid_toml()
    );
    let config = parse_schema_only(&toml_str).unwrap();
    assert_eq!(
        config.grpc_listeners(),
        vec![GrpcListener::Uds {
            path: PathBuf::from("/tmp/rustbgpd-test.sock"),
            mode: 0o600,
            max_tier: GrpcMaxTier::Read,
            token_file: None,
            principal: None,
        }]
    );
}

/// Listener ceiling the loader produced for every (`access_mode`,
/// `max_tier`) pair before `access_mode` was removed. The expected
/// column is literal, not computed, so it stays the record of the old
/// effective ceilings.
const LISTENER_CEILING_MAPPING: &[(Option<&str>, Option<&str>, GrpcMaxTier)] = &[
    (None, None, GrpcMaxTier::OperatorOnly),
    (None, Some("read"), GrpcMaxTier::Read),
    (None, Some("sensitive_read"), GrpcMaxTier::SensitiveRead),
    (None, Some("mutating"), GrpcMaxTier::Mutating),
    (None, Some("operator_only"), GrpcMaxTier::OperatorOnly),
    (Some("read_write"), None, GrpcMaxTier::OperatorOnly),
    (Some("read_write"), Some("read"), GrpcMaxTier::Read),
    (
        Some("read_write"),
        Some("sensitive_read"),
        GrpcMaxTier::SensitiveRead,
    ),
    (Some("read_write"), Some("mutating"), GrpcMaxTier::Mutating),
    (
        Some("read_write"),
        Some("operator_only"),
        GrpcMaxTier::OperatorOnly,
    ),
    (Some("read_only"), None, GrpcMaxTier::SensitiveRead),
    (Some("read_only"), Some("read"), GrpcMaxTier::Read),
    (
        Some("read_only"),
        Some("sensitive_read"),
        GrpcMaxTier::SensitiveRead,
    ),
    (
        Some("read_only"),
        Some("mutating"),
        GrpcMaxTier::SensitiveRead,
    ),
    (
        Some("read_only"),
        Some("operator_only"),
        GrpcMaxTier::SensitiveRead,
    ),
];

/// The documented upgrade rule: `read_only` becomes the stricter of
/// `sensitive_read` and any existing `max_tier`; `read_write` (or no
/// `access_mode`) keeps the existing `max_tier`.
fn migrated_max_tier(access_mode: Option<&str>, max_tier: Option<&str>) -> Option<&'static str> {
    const ORDER: [&str; 4] = ["read", "sensitive_read", "mutating", "operator_only"];
    let rank = |tier: &str| ORDER.iter().position(|t| *t == tier).unwrap();
    let existing = max_tier.map(|tier| ORDER[rank(tier)]);
    match access_mode {
        Some("read_only") => Some(existing.map_or("sensitive_read", |tier| {
            ORDER[rank(tier).min(rank("sensitive_read"))]
        })),
        Some("read_write") | None => existing,
        Some(other) => panic!("unknown access_mode {other}"),
    }
}

fn listener_toml(uds: bool, keys: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;
    let mut toml = format!(
        "{}\n{}",
        valid_toml(),
        if uds {
            "[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\n"
        } else {
            "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n"
        }
    );
    for (key, value) in keys {
        writeln!(toml, "{key} = \"{value}\"").unwrap();
    }
    toml
}

fn configured_ceiling(config: &Config, uds: bool) -> GrpcMaxTier {
    config
        .grpc_listeners()
        .into_iter()
        .find_map(|listener| match listener {
            GrpcListener::Tcp { max_tier, .. } if !uds => Some(max_tier),
            GrpcListener::Uds { max_tier, path, .. }
                if uds && path == Path::new("/tmp/rustbgpd-test.sock") =>
            {
                Some(max_tier)
            }
            _ => None,
        })
        .expect("configured listener present")
}

/// Load-bearing for the `access_mode` removal: every old (`access_mode`,
/// `max_tier`) pair keeps its pre-removal effective ceiling once migrated
/// to `max_tier` alone, so no pair widens a listener. The literal table
/// was asserted against the old loader before the key was removed.
#[test]
fn grpc_listener_ceiling_mapping_never_widens_on_migration() {
    for uds in [false, true] {
        for &(access_mode, max_tier, expected) in LISTENER_CEILING_MAPPING {
            let mut old_keys = Vec::new();
            if let Some(mode) = access_mode {
                old_keys.push(("access_mode", mode));
            }
            if let Some(tier) = max_tier {
                old_keys.push(("max_tier", tier));
            }
            let old = parse_schema_only(&listener_toml(uds, &old_keys));
            if access_mode.is_some() {
                assert!(old.is_err(), "access_mode must no longer load");
            } else {
                assert_eq!(
                    configured_ceiling(&old.unwrap(), uds),
                    expected,
                    "ceiling for uds={uds} max_tier={max_tier:?}"
                );
            }

            let migrated = migrated_max_tier(access_mode, max_tier);
            let new_keys: Vec<_> = migrated
                .map(|tier| ("max_tier", tier))
                .into_iter()
                .collect();
            let new = parse_schema_only(&listener_toml(uds, &new_keys)).unwrap();
            assert_eq!(
                configured_ceiling(&new, uds),
                expected,
                "migrated ceiling for uds={uds} access_mode={access_mode:?} max_tier={max_tier:?} -> {migrated:?}"
            );
        }
    }
}

#[test]
fn explicit_legacy_grpc_enforcement_gets_the_plain_unknown_variant_error() {
    // The removed value has no migration pointer: it fails typed
    // deserialization like any other unknown mode.
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"legacy\"\n\n[security.grpc.roles]\n\"operator.example\" = \"operator\"\n",
        valid_toml_no_grpc_security()
    );
    let err = Config::load_toml_with_diagnostics(&toml_str, "legacy removal")
        .expect_err("legacy enforcement must fail to load");
    assert!(err.contains("unknown variant `legacy`"), "{err}");
    assert!(!err.contains("was removed in v0.63.0"), "{err}");
}

#[test]
fn grpc_security_default_is_tier_since_v0_24() {
    // Pinned by the v0.24.0 ADR-0064 slice 4b default flip. If this
    // regresses to Legacy without a deliberate schema change, the
    // production security posture has silently rolled back. The
    // owner-only UDS listener needs no principal or roles: the
    // implicit `local-operator` identity authorizes it under tier.
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-default-tier-test.sock"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90
"#;
    // Strict parsing observes the production schema default without adding
    // the test helper's canonical Tier identity.
    let config = parse_strict(toml_str).unwrap();
    assert_eq!(
        config.security.grpc.enforcement,
        GrpcEnforcementConfig::Tier,
        "GrpcEnforcementConfig default flipped to Tier in v0.24.0; \
         regression would silently restore pre-enforcement behavior"
    );
}

#[test]
fn grpc_security_zero_config_boots_under_tier_with_implicit_local_operator() {
    // Red proof for the implicit local-operator rule: a config with no
    // [security.grpc] block and no declared listener is valid under the
    // default tier enforcement — the implicit owner-only UDS listener
    // authorizes the socket owner as `local-operator`. Removing the
    // implicit rule (or the implicit listener) fails this test.
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90
"#;
    let config = parse_strict(toml_str).expect("zero-config boot must validate under tier");
    assert_eq!(
        config.grpc_listeners(),
        vec![implicit_uds_listener(&config)]
    );
}

#[test]
fn grpc_security_tier_enforcement_parses_with_explicit_uds_principal() {
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"local-admin\" = \"operator\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test/grpc.sock\"\nmode = 0o660\nprincipal = \"local-admin\"\n",
        valid_toml_no_grpc_security()
    );
    let config = parse_strict(&toml_str).unwrap();
    assert_eq!(
        config.security.grpc.enforcement,
        GrpcEnforcementConfig::Tier
    );
    assert_eq!(
        config.security.grpc.roles["local-admin"],
        GrpcRoleConfig::Operator
    );
    assert!(
        config
            .global
            .telemetry
            .grpc_uds
            .unwrap()
            .token_file
            .is_none()
    );
}

#[test]
fn grpc_security_empty_role_principal_rejected() {
    let toml_str = format!(
        "{}\n[security.grpc.roles]\n\"   \" = \"observer\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("principal keys must not be empty"),
        "got unexpected reason: {reason}"
    );
}

#[test]
fn grpc_security_reserved_unresolved_mtls_role_rejected() {
    let toml_str = format!(
        "{}\n[security.grpc.roles]\n\"mtls-unresolved\" = \"operator\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("reserved principal"),
        "got unexpected reason: {reason}"
    );
}

#[test]
fn grpc_security_tier_diagnoses_uds_principal_missing_from_roles() {
    // WP1 one-shot diagnosis: a declared UDS principal with no roles
    // entry gets one error ending in a paste-ready fix built from the
    // operator's own principal string. Red proof: dropping the paste
    // block from the message fails this test.
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\nprincipal = \"local-admin\"\n",
        valid_toml_no_grpc_security()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("grpc_uds.principal \"local-admin\" has no"),
        "got unexpected reason: {reason}"
    );
    assert!(
        reason.contains("add this to fix it:")
            && reason.contains("[security.grpc.roles]")
            && reason.contains("\"local-admin\" = \"operator\""),
        "error must end with a paste-ready fix: {reason}"
    );
    // v0.63.0 removed the legacy escape hatch; the fix must not
    // resurrect it.
    assert!(
        !reason.contains("enforcement = \"legacy\""),
        "error must not offer the removed legacy mode: {reason}"
    );
    assert!(
        reason.contains("docs/reference/configuration.md"),
        "error must point at the migration checklist: {reason}"
    );
}

#[test]
fn grpc_security_tier_accepts_implicit_uds_via_local_operator() {
    // Tier enforcement with roles staged but no declared listener:
    // the implicit owner-only UDS authorizes as `local-operator`.
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"local-admin\" = \"operator\"\n",
        valid_toml_no_grpc_security()
    );
    parse_strict(&toml_str).expect("implicit UDS must validate under tier");
}

#[test]
fn grpc_security_tier_accepts_owner_only_uds_without_principal() {
    // A declared UDS listener with the default owner-only mode and no
    // principal relies on the implicit `local-operator` identity.
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\n",
        valid_toml_no_grpc_security()
    );
    parse_strict(&toml_str).expect("owner-only UDS without principal must validate under tier");
}

#[test]
fn grpc_security_tier_rejects_group_accessible_uds_without_principal() {
    // Red proof for the owner-only gate: widening the implicit rule to
    // accept group-accessible modes (e.g. 0o660) makes this config
    // valid and fails this test. Group/world access buys real scoping,
    // so it keeps the explicit principal ceremony.
    for mode in [0o660, 0o666] {
        let mode_line = format!("mode = 0o{mode:o}");
        let toml_str = format!(
            "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test/grpc.sock\"\n{mode_line}\n",
            valid_toml_no_grpc_security()
        );
        let err = parse_strict(&toml_str).unwrap_err();
        let ConfigError::InvalidGrpcConfig { reason } = err else {
            panic!("expected InvalidGrpcConfig");
        };
        assert!(
            reason.contains(&format!("group/world-accessible (mode 0o{mode:o})"))
                && reason.contains("local-operator"),
            "got unexpected reason: {reason}"
        );
        assert!(
            reason.contains("add this to fix it:")
                && reason.contains("\nmode = 0o600\n")
                && !reason.contains("principal = \"local-admin\"")
                && !reason.contains("\"local-admin\" = \"operator\""),
            "error must end with a paste-ready fix: {reason}"
        );
        parse_strict(&toml_str.replace(&mode_line, "mode = 0o600"))
            .expect("the suggested owner-only mode must fix validation without a roles grant");
    }
}

#[test]
fn grpc_security_tier_diagnoses_bearer_tcp_without_principal() {
    let token_file = NamedTempFile::new().unwrap();
    fs::write(token_file.path(), "secret").unwrap();
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"automation.example\" = \"automation\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken_file = {:?}\n",
        valid_toml_no_grpc_security(),
        token_file.path()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("bearer-token TCP listener has no grpc_tcp.principal"),
        "got unexpected reason: {reason}"
    );
    assert!(
        reason.contains("add this to fix it:")
            && reason.contains("[global.telemetry.grpc_tcp]")
            && reason.contains("principal = \"automation\""),
        "error must end with a paste-ready fix: {reason}"
    );
}

#[test]
fn grpc_security_tier_diagnoses_non_mtls_principal_absent_from_roles() {
    let token_file = NamedTempFile::new().unwrap();
    fs::write(token_file.path(), "secret").unwrap();
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"other.example\" = \"automation\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken_file = {:?}\nprincipal = \"automation.example\"\n",
        valid_toml_no_grpc_security(),
        token_file.path()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("grpc_tcp.principal \"automation.example\" has no"),
        "got unexpected reason: {reason}"
    );
    assert!(
        reason.contains("add this to fix it:")
            && reason.contains("\"automation.example\" = \"operator\""),
        "error must interpolate the operator's own principal into the fix: {reason}"
    );
}

#[test]
fn grpc_security_tier_diagnoses_unauthenticated_tcp() {
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"automation.example\" = \"automation\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n",
        valid_toml_no_grpc_security()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("TCP listener is unauthenticated"),
        "got unexpected reason: {reason}"
    );
    assert!(
        reason.contains("add this to fix it:") && reason.contains("token_file = "),
        "error must end with a paste-ready fix: {reason}"
    );
}

#[test]
fn grpc_security_tier_reports_all_problems_in_one_error() {
    // The whole point of the one-shot diagnosis: two independent
    // problems surface in one numbered error, not one per boot attempt.
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\nmode = 0o660\n",
        valid_toml_no_grpc_security()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("2 problem(s)") && reason.contains("  1. ") && reason.contains("  2. "),
        "both problems must appear in one error: {reason}"
    );
}

#[test]
fn grpc_security_reserved_local_operator_role_rejected() {
    // Red proof: dropping the reserved-name rejection lets an operator
    // map "local-operator" in roles and fails this test.
    let toml_str = format!(
        "{}\n[security.grpc.roles]\n\"local-operator\" = \"observer\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("reserved principal") && reason.contains("local-operator"),
        "got unexpected reason: {reason}"
    );
}

#[test]
fn grpc_listener_reserved_local_operator_principal_rejected() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\nprincipal = \"local-operator\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("reserved principal") && reason.contains("grpc_uds.principal"),
        "got unexpected reason: {reason}"
    );
}

#[test]
fn grpc_security_tier_accepts_native_mtls_without_configured_principal() {
    let cert = write_pem(STUB_CERT);
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"rustbgpd://operator/alice\" = \"operator\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml_no_grpc_security(),
        cert.path(),
        key.path(),
        ca.path()
    );
    let config = parse_strict(&toml_str).unwrap();
    assert_eq!(
        config.security.grpc.enforcement,
        GrpcEnforcementConfig::Tier
    );
    let listeners = config.grpc_listeners();
    let GrpcListener::Tcp { principal, tls, .. } = &listeners[0] else {
        panic!("expected TCP listener");
    };
    assert_eq!(principal, &None);
    assert!(tls.is_some());
}

#[test]
fn grpc_tcp_principal_requires_bearer_token_without_mtls() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\nprincipal = \"automation.example\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("requires grpc_tcp.token_file"),
        "got unexpected reason: {reason}"
    );
}

#[test]
fn grpc_tcp_bearer_principal_parses() {
    let token_file = NamedTempFile::new().unwrap();
    fs::write(token_file.path(), "secret").unwrap();
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken_file = {:?}\nprincipal = \"automation.example\"\n",
        valid_toml(),
        token_file.path()
    );
    let config = parse_schema_only(&toml_str).unwrap();
    assert_eq!(
        config.grpc_listeners(),
        vec![
            GrpcListener::Tcp {
                addr: "127.0.0.1:50051".parse().unwrap(),
                max_tier: GrpcMaxTier::OperatorOnly,
                token_file: Some(token_file.path().to_path_buf()),
                principal: Some("automation.example".to_string()),
                tls: None,
            },
            implicit_uds_listener(&config),
        ]
    );
}

#[test]
fn grpc_security_tier_accepts_bearer_tcp_with_principal_role() {
    let token_file = NamedTempFile::new().unwrap();
    fs::write(token_file.path(), "secret").unwrap();
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"automation.example\" = \"automation\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken_file = {:?}\nprincipal = \"automation.example\"\nmax_tier = \"mutating\"\n",
        valid_toml_no_grpc_security(),
        token_file.path()
    );
    let config = parse_strict(&toml_str).unwrap();
    assert_eq!(
        config.security.grpc.enforcement,
        GrpcEnforcementConfig::Tier
    );
    assert_eq!(
        config.security.grpc.roles["automation.example"],
        GrpcRoleConfig::Automation
    );
    assert_eq!(
        config.grpc_listeners(),
        vec![
            GrpcListener::Tcp {
                addr: "127.0.0.1:50051".parse().unwrap(),
                max_tier: GrpcMaxTier::Mutating,
                token_file: Some(token_file.path().to_path_buf()),
                principal: Some("automation.example".to_string()),
                tls: None,
            },
            implicit_uds_listener(&config),
        ]
    );
}

#[test]
fn grpc_tcp_principal_rejected_with_mtls() {
    let cert = write_pem(STUB_CERT);
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\nprincipal = \"automation.example\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml(),
        cert.path(),
        key.path(),
        ca.path(),
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("non-mTLS bearer-token listeners"),
        "got unexpected reason: {reason}"
    );
}

#[test]
fn grpc_uds_principal_parses() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\nprincipal = \"local-admin\"\n",
        valid_toml()
    );
    let config = parse_schema_only(&toml_str).unwrap();
    assert_eq!(
        config.grpc_listeners(),
        vec![GrpcListener::Uds {
            path: PathBuf::from("/tmp/rustbgpd-test.sock"),
            mode: 0o600,
            max_tier: GrpcMaxTier::OperatorOnly,
            token_file: None,
            principal: Some("local-admin".to_string()),
        }]
    );
}

#[test]
fn grpc_uds_relative_path_rejected() {
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_uds]\npath = \"grpc.sock\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidGrpcConfig { .. }));
}

#[test]
fn grpc_uds_parent_dir_path_rejected() {
    for bad in ["/run/rustbgpd/../grpc.sock", "/run/rustbgpd/.."] {
        let toml_str = format!(
            "{}\n[global.telemetry.grpc_uds]\npath = {bad:?}\n",
            valid_toml()
        );
        let err = parse_strict(&toml_str).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidGrpcConfig { .. }),
            "expected InvalidGrpcConfig for {bad:?}, got {err:?}"
        );
    }

    // Negative case: a clean absolute path without `..` is accepted.
    let ok = format!(
        "{}\n[global.telemetry.grpc_uds]\npath = \"/run/rustbgpd/grpc.sock\"\n",
        valid_toml()
    );
    assert!(parse_strict(&ok).is_ok());
}

#[test]
fn grpc_tls_partial_config_rejected() {
    // Only cert_file set — must reject because mTLS requires all three.
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = \"/tmp/cert.pem\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidGrpcConfig { .. }));

    // cert + key but no client CA — still partial.
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = \"/tmp/cert.pem\"\ntls_key_file = \"/tmp/key.pem\"\n",
        valid_toml()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidGrpcConfig { .. }));
}

#[test]
fn grpc_tls_full_config_accepted() {
    // All three TLS files set together with real PEM content — should
    // parse cleanly. Validation now reads the files at config load /
    // `--check` time, so paths must point at readable PEM-shaped data.
    let cert = write_pem(STUB_CERT);
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[security.grpc.roles]\n\"rustbgpd://operator/test-only\" = \"operator\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml(),
        cert.path(),
        key.path(),
        ca.path(),
    );
    let config = parse_strict(&toml_str).unwrap();
    let listeners = config.grpc_listeners();
    assert_eq!(listeners.len(), 2, "TCP plus the implicit UDS listener");
    let GrpcListener::Tcp { tls, .. } = &listeners[0] else {
        panic!("expected Tcp listener");
    };
    assert!(
        tls.is_some(),
        "tls config must be populated when all three files are set"
    );
}

/// Pre-flight catches a missing cert path before the daemon starts.
/// Otherwise a successful `--check` could be followed by a startup
/// failure during cert rotation — the surprise the adversarial review
/// flagged.
#[test]
fn grpc_tls_missing_file_rejected_at_load() {
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = \"/tmp/rustbgpd-tls-does-not-exist.pem\"\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml(),
        key.path(),
        ca.path(),
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig, got {err:?}");
    };
    assert!(
        reason.contains("tls_cert_file") && reason.contains("failed to read"),
        "error must mention the offending field and read failure: {reason}"
    );
}

/// A CRL needs the mTLS listener it constrains, and must be a CRL.
#[test]
fn grpc_tls_client_crl_requires_tls_and_crl_pem() {
    let crl = write_pem("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n");
    let without_tls = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_client_crl_file = {:?}\n",
        valid_toml(),
        crl.path(),
    );
    let ConfigError::InvalidGrpcConfig { reason } = parse_strict(&without_tls).unwrap_err() else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(reason.contains("tls_client_crl_file requires"), "{reason}");

    let cert = write_pem(STUB_CERT);
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let with_tls = |crl: &std::path::Path| {
        format!(
            "{}\n[security.grpc.roles]\n\"rustbgpd://operator/test-only\" = \"operator\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\ntls_client_crl_file = {:?}\n",
            valid_toml(),
            cert.path(),
            key.path(),
            ca.path(),
            crl,
        )
    };
    let config = parse_strict(&with_tls(crl.path())).unwrap();
    let paths = config
        .grpc_listeners()
        .into_iter()
        .find_map(|listener| match listener {
            GrpcListener::Tcp { tls, .. } => tls,
            GrpcListener::Uds { .. } => None,
        })
        .unwrap();
    assert_eq!(paths.client_crl_file.as_deref(), Some(crl.path()));

    let ConfigError::InvalidGrpcConfig { reason } = parse_strict(&with_tls(ca.path())).unwrap_err()
    else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(reason.contains("tls_client_crl_file"), "{reason}");
}

#[test]
fn grpc_tls_empty_file_rejected_at_load() {
    let cert = NamedTempFile::new().unwrap(); // empty
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml(),
        cert.path(),
        key.path(),
        ca.path(),
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(reason.contains("is empty"), "got: {reason}");
}

#[test]
fn grpc_tls_non_pem_file_rejected_at_load() {
    let cert = write_pem("not a pem file at all\n");
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml(),
        cert.path(),
        key.path(),
        ca.path(),
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("no PEM blocks"),
        "error must mention missing PEM markers: {reason}"
    );
}

/// Operator swapped the cert and key paths — file is structurally
/// PEM but the wrong kind. Catching this at load time prevents a
/// successful `--check` followed by a runtime TLS failure.
#[test]
fn grpc_tls_wrong_kind_pem_rejected_at_load() {
    // cert path points at a private key blob — wrong kind.
    let cert = write_pem(STUB_KEY);
    let key = write_pem(STUB_KEY);
    let ca = write_pem(STUB_CERT);
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
        valid_toml(),
        cert.path(),
        key.path(),
        ca.path(),
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig");
    };
    assert!(
        reason.contains("expected kind") && reason.contains("CERTIFICATE"),
        "error must mention the expected PEM kind: {reason}"
    );
}

#[test]
fn grpc_token_file_must_be_non_empty() {
    let token_file = NamedTempFile::new().unwrap();
    let toml_str = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken_file = {:?}\n",
        valid_toml(),
        token_file.path()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidGrpcConfig { .. }));
}

#[test]
fn grpc_token_file_must_be_text_a_request_can_carry() {
    let token_file = NamedTempFile::new().unwrap();
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"automation.example\" = \"automation\"\n\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken_file = {:?}\nprincipal = \"automation.example\"\n",
        valid_toml_no_grpc_security(),
        token_file.path()
    );
    for (bytes, marker) in [
        ("sécret\n".as_bytes(), "sécret"),
        (b"two\nlines\n", "two"),
        (b"control\x07token\n", "control"),
        (b"secret\xff\n", "secret"),
    ] {
        fs::write(token_file.path(), bytes).unwrap();
        let err = parse_strict(&toml_str).unwrap_err();
        let ConfigError::InvalidGrpcConfig { reason } = err else {
            panic!("expected InvalidGrpcConfig, got {err:?}");
        };
        assert!(reason.contains("grpc_tcp.token_file"), "{reason}");
        assert!(
            reason.contains(&token_file.path().display().to_string()),
            "{reason}"
        );
        assert!(reason.contains("one line of printable ASCII"), "{reason}");
        assert!(!reason.contains(marker), "{reason}");
    }

    fs::write(token_file.path(), b"secret \r\n").unwrap();
    parse_strict(&toml_str).expect("one printable line with trailing whitespace is accepted");

    let uds = NamedTempFile::new().unwrap();
    fs::write(uds.path(), "sécret\n").unwrap();
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"automation.example\" = \"automation\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-uds-token-test.sock\"\ntoken_file = {:?}\nprincipal = \"automation.example\"\n",
        valid_toml_no_grpc_security(),
        uds.path()
    );
    let err = parse_strict(&toml_str).unwrap_err();
    let ConfigError::InvalidGrpcConfig { reason } = err else {
        panic!("expected InvalidGrpcConfig, got {err:?}");
    };
    assert!(reason.contains("grpc_uds.token_file"), "{reason}");
    assert!(!reason.contains("sécret"), "{reason}");
}

// ── Tier gRPC enforcement (legacy mode removed in v0.63.0) ───────────

#[test]
fn tier_grpc_enforcement_does_not_warn() {
    let toml_str = format!(
        "{}\n[security.grpc]\nenforcement = \"tier\"\n\n[security.grpc.roles]\n\"local-admin\" = \"operator\"\n\n[global.telemetry.grpc_uds]\npath = \"/tmp/rustbgpd-test.sock\"\nprincipal = \"local-admin\"\n",
        valid_toml_no_grpc_security()
    )
    .replace(
        "listen_port = 179",
        "listen_port = 179\nebgp_requires_policy = false",
    );
    let config = parse_strict(&toml_str).unwrap();
    assert!(
        config.advisories().is_empty(),
        "no advisory expected: {:?}",
        config.advisories()
    );
}

#[test]
fn production_text_loader_preserves_default_tier_validation() {
    let error = Config::load_toml_with_diagnostics(&raw_tier_invalid_toml(), "raw-text.toml")
        .expect_err("raw text with an unmapped principal must fail closed");
    assert_raw_default_tier_rejected(&error);
}

#[test]
fn production_file_dataset_loader_preserves_default_tier_validation() {
    let file = raw_default_tier_config_file();
    let error = Config::load_with_diagnostics_and_datasets(file.path().to_str().unwrap(), None)
        .expect_err("raw file without gRPC authorization must fail closed");
    assert_raw_default_tier_rejected(&error);
}

#[test]
fn staged_dataset_loader_preserves_default_tier_validation() {
    let file = raw_default_tier_config_file();
    let error = Config::load_with_diagnostics_and_staged_datasets(
        file.path().to_str().unwrap(),
        &rustbgpd_policy::datasets::DatasetBindings::new(),
    )
    .expect_err("raw staged file without gRPC authorization must fail closed");
    assert_raw_default_tier_rejected(&error);
}

#[test]
fn config_loader_has_no_test_only_legacy_bypass() {
    let source = include_str!("../mod.rs");
    let (_, parse_source) = include_str!("mod.rs")
        .split_once("fn parse(toml_str")
        .unwrap();
    let (parse_source, _) = parse_source.split_once("#[test]").unwrap();
    assert!(
        parse_source.contains("tier_authorized_uds_test_config")
            && !parse_source.contains("legacy")
    );
    assert!(
        !source.contains("test_only_inject_legacy_grpc_security"),
        "production loader source must not contain a test-only auth seam"
    );
    assert_eq!(
        include_str!("../schema.rs").matches("Legacy,").count(),
        0,
        "the typed config schema must not accept Legacy"
    );
    assert_eq!(
        include_str!("../validation.rs")
            .matches("GrpcEnforcementConfig::Legacy")
            .count(),
        0,
        "validation must not retain a dead typed Legacy branch"
    );
}

#[test]
fn runtime_structure_validation_keeps_checks_without_reopening_credentials() {
    let token = NamedTempFile::new().unwrap();
    std::fs::write(token.path(), "operator-token\n").unwrap();
    let mut config = parse(valid_toml()).unwrap();
    config
        .global
        .telemetry
        .grpc_uds
        .as_mut()
        .unwrap()
        .token_file = Some(token.path().display().to_string());
    config.validate().unwrap();
    std::fs::remove_file(token.path()).unwrap();
    config.validate_structure().unwrap();
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidGrpcConfig { .. })
    ));
    config.global.asn = 0;
    assert!(matches!(
        config.validate_structure(),
        Err(ConfigError::InvalidLocalAsn { .. })
    ));
    config.global.asn = 65001;
    config
        .global
        .telemetry
        .grpc_uds
        .as_mut()
        .unwrap()
        .token_file = Some("  ".to_string());
    assert!(matches!(
        config.validate_structure(),
        Err(ConfigError::InvalidGrpcConfig { .. })
    ));
}

/// Listeners that could authorize nobody, or whose credential files no TLS
/// stack would load, are refused before the daemon starts.
#[test]
fn grpc_listener_refuses_unusable_credentials() {
    let (good_cert, key) = (write_pem(STUB_CERT), write_pem(STUB_KEY));
    let not_text = NamedTempFile::new().unwrap();
    std::fs::write(not_text.path(), [0xff, 0xfe]).unwrap();
    let unbalanced = write_pem(
        "-----BEGIN CERTIFICATE-----\nA\n-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n",
    );
    let role = "[security.grpc.roles]\n\"rustbgpd://operator/test-only\" = \"operator\"\n";
    let listener = "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n";
    let mtls = |roles: &str, cert: &std::path::Path| {
        format!(
            "{roles}{listener}tls_cert_file = {cert:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n",
            key.path(),
            good_cert.path(),
        )
    };
    let parse_with =
        |tail: &str| parse_strict(&format!("{}\n{tail}", valid_toml_no_grpc_security()));
    parse_with(&mtls(role, good_cert.path())).expect("the base of every row is valid");
    for (tail, expected) in [
        (mtls("", good_cert.path()), "[security.grpc.roles] is empty"),
        (
            format!("{listener}principal = \"  \"\n"),
            "grpc_tcp.principal must not be empty",
        ),
        (
            mtls(role, std::path::Path::new("")),
            "grpc_tcp.tls_cert_file must not be empty",
        ),
        (
            mtls(role, not_text.path()),
            "is not valid UTF-8 (PEM is ASCII)",
        ),
        (
            mtls(role, unbalanced.path()),
            "unbalanced PEM markers (2 BEGIN, 1 END)",
        ),
    ] {
        let error = parse_with(&tail).expect_err(expected).to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}
