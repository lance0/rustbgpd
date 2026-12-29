use super::*;

#[test]
fn blank_catalog_keys_are_not_addressable() {
    for (table, member) in [
        ("peer_groups", "hold_time = 30"),
        ("policy.neighbor_sets", "remote_asns = [65005]"),
    ] {
        let config = |key: &str| format!("{}\n[{table}.\"{key}\"]\n{member}\n", valid_toml());
        for name in ["", "  "] {
            let err = parse(&config(name)).unwrap_err();
            assert!(err.to_string().contains("a name"), "{err}");
        }
        let parsed = parse(&config(" edge ")).unwrap();
        assert!(
            parsed.peer_groups.contains_key(" edge ")
                || parsed.policy.neighbor_sets.contains_key(" edge ")
        );
    }
}

#[test]
fn policy_config_parsed() {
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

[policy]
import_chain = ["import-filter"]
export_chain = ["export-filter"]

[policy.definitions.import-filter]
[[policy.definitions.import-filter.statements]]
action = "deny"
prefix = "10.0.0.0/8"
ge = 24
le = 32

[policy.definitions.export-filter]
[[policy.definitions.export-filter.statements]]
action = "permit"
prefix = "192.168.0.0/16"
"#;
    let config = parse(toml_str).unwrap();
    let import = config.import_chain().unwrap().unwrap();
    assert_eq!(import.policies[0].entries.len(), 1);
    let export = config.export_chain().unwrap().unwrap();
    assert_eq!(export.policies[0].entries.len(), 1);
}

#[test]
fn empty_policy_returns_none() {
    let config = parse(valid_toml()).unwrap();
    assert!(config.import_chain().unwrap().is_none());
    assert!(config.export_chain().unwrap().is_none());
}

#[test]
fn multiple_neighbors() {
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
description = "peer-a"
hold_time = 90

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
hold_time = 180
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].1, "peer-a");
    assert_eq!(peers[1].1, "10.0.0.3"); // no description → address used
}

#[test]
fn per_neighbor_policy_parsed() {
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

[[neighbors.import_policy]]
action = "deny"
prefix = "10.0.0.0/8"

[[neighbors.export_policy]]
action = "permit"
prefix = "192.168.0.0/16"
"#;
    let config = parse(toml_str).unwrap();
    assert_eq!(config.neighbors[0].import_policy.len(), 1);
    assert_eq!(config.neighbors[0].export_policy.len(), 1);

    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].2.is_some()); // import policy
    assert!(peers[0].3.is_some()); // export policy
}

#[test]
fn per_neighbor_without_policy_falls_back_to_global() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy]
export_chain = ["deny-tens"]

[policy.definitions.deny-tens]
[[policy.definitions.deny-tens.statements]]
action = "deny"
prefix = "10.0.0.0/8"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;
    let config = parse(toml_str).unwrap();
    assert_eq!(config.neighbors[0].import_policy.len(), 0);
    assert_eq!(config.neighbors[0].export_policy.len(), 0);

    let peers = config.to_peer_configs().unwrap();
    // Should inherit global export policy
    assert!(peers[0].2.is_none()); // no import (neither neighbor nor global)
    assert!(peers[0].3.is_some()); // export from global
}

#[test]
fn per_neighbor_policy_overrides_global() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy]
export_chain = ["deny-tens"]

[policy.definitions.deny-tens]
[[policy.definitions.deny-tens.statements]]
action = "deny"
prefix = "10.0.0.0/8"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

[[neighbors.export_policy]]
action = "permit"
prefix = "10.0.0.0/8"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();

    // First neighbor: has per-neighbor export → uses that
    let export1 = peers[0].3.as_ref().unwrap();
    assert_eq!(export1.policies[0].entries[0].action, PolicyAction::Permit);

    // Second neighbor: no per-neighbor → falls back to global deny
    let export2 = peers[1].3.as_ref().unwrap();
    assert_eq!(export2.policies[0].entries[0].action, PolicyAction::Deny);
}

#[test]
fn invalid_policy_action_rejected() {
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

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "allow"
prefix = "10.0.0.0/8"
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn invalid_policy_prefix_rejected() {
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

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
prefix = "not-a-prefix"
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn policy_prefix_length_over_32_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
prefix = "10.0.0.0/33"
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn policy_ge_over_32_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
prefix = "10.0.0.0/8"
ge = 33
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn policy_ge_less_than_prefix_len_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
prefix = "10.0.0.0/16"
ge = 8
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn policy_le_less_than_prefix_len_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
prefix = "10.0.0.0/24"
le = 16
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn policy_ge_exceeds_le_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
prefix = "10.0.0.0/8"
ge = 24
le = 16
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn policy_aspath_length_ge_exceeds_le_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.t]
[[policy.definitions.t.statements]]
action = "deny"
match_as_path_length_ge = 50
match_as_path_length_le = 10
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
}

#[test]
fn community_only_entry_parses() {
    let toml = community_toml(
        r#"action = "deny"
            match_community = ["RT:65001:100"]"#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert_eq!(import.policies[0].entries.len(), 1);
    assert!(import.policies[0].entries[0].prefix.is_none());
    assert_eq!(import.policies[0].entries[0].match_community.len(), 1);
}

#[test]
fn prefix_and_community_parses() {
    let toml = community_toml(
        r#"prefix = "10.0.0.0/8"
            action = "deny"
            match_community = ["RT:65001:100", "RO:65002:200"]"#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert!(import.policies[0].entries[0].prefix.is_some());
    assert_eq!(import.policies[0].entries[0].match_community.len(), 2);
}

#[test]
fn ge_without_prefix_rejected() {
    let toml = community_toml(
        r#"action = "deny"
ge = 16
match_community = ["RT:65001:100"]"#,
    );
    assert!(parse(&toml).is_err());
}

#[test]
fn neither_prefix_nor_community_rejected() {
    let toml = community_toml(r#"action = "deny""#);
    assert!(parse(&toml).is_err());
}

#[test]
fn invalid_community_string_rejected() {
    let toml = community_toml(
        r#"action = "deny"
match_community = ["INVALID"]"#,
    );
    assert!(parse(&toml).is_err());
}

#[test]
fn ipv4_community_parses() {
    let toml = community_toml(
        r#"action = "deny"
            match_community = ["RT:192.0.2.1:100"]"#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert_eq!(import.policies[0].entries[0].match_community.len(), 1);
}

// --- AS_PATH regex config tests ---

#[test]
fn match_as_path_only_parses() {
    let toml = community_toml(
        r#"action = "permit"
            match_as_path = "^65100_""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert_eq!(import.policies[0].entries.len(), 1);
    assert!(import.policies[0].entries[0].prefix.is_none());
    assert!(import.policies[0].entries[0].match_as_path.is_some());
}

#[test]
fn match_as_path_with_prefix_parses() {
    let toml = community_toml(
        r#"action = "deny"
            prefix = "10.0.0.0/8"
            match_as_path = "_65200_""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert!(import.policies[0].entries[0].prefix.is_some());
    assert!(import.policies[0].entries[0].match_as_path.is_some());
}

#[test]
fn match_as_path_invalid_regex_rejected() {
    let toml = community_toml(
        r#"action = "deny"
            match_as_path = "[invalid""#,
    );
    assert!(parse(&toml).is_err());
}

#[test]
fn neither_prefix_nor_community_nor_aspath_rejected() {
    let toml = community_toml(r#"action = "deny""#);
    assert!(parse(&toml).is_err());
}

#[test]
fn set_route_communities_use_rfc_admin_specific_encodings_for_add_and_remove() {
    // Red proof: routing numeric AS4 or dotted-IPv4 administrators through the
    // old type-0x00-only TOML builders makes the exact byte matrix fail (or
    // rejects the AS4 values); dropping original spelling makes the IPv4 rows
    // become type 0x02, and wiring only add or remove breaks the parity assert.
    let toml = community_toml(
        r#"action = "permit"
            prefix = "10.0.0.0/8"
            set_community_add = [
                "RT:65001:100", "RO:65001:200",
                "RT:100000:100", "RO:100000:200",
                "RT:192.0.2.1:100", "RO:192.0.2.1:200",
                "RT:65535:70000"
            ]
            set_community_remove = [
                "RT:65001:100", "RO:65001:200",
                "RT:100000:100", "RO:100000:200",
                "RT:192.0.2.1:100", "RO:192.0.2.1:200",
                "RT:65535:70000"
            ]"#,
    );
    let cfg = parse(&toml).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let statement = &import.expect("import chain configured").policies[0].entries[0];
    let expected = vec![
        0x0002_FDE9_0000_0064,
        0x0003_FDE9_0000_00C8,
        0x0202_0001_86A0_0064,
        0x0203_0001_86A0_00C8,
        0x0102_C000_0201_0064,
        0x0103_C000_0201_00C8,
        0x0002_FFFF_0001_1170,
    ];
    let added: Vec<u64> = statement
        .modifications
        .extended_communities_add
        .iter()
        .map(|community| community.as_u64())
        .collect();
    let removed: Vec<u64> = statement
        .modifications
        .extended_communities_remove
        .iter()
        .map(|community| community.as_u64())
        .collect();
    assert_eq!(added, expected);
    assert_eq!(removed, expected);
}

#[test]
fn set_route_community_rejects_as4_local_that_exceeds_u16() {
    // Red proof: deleting `parse_community_match`'s AS4 local-width check
    // routes the invalid value to the shared encoder, changing this exact
    // parser diagnostic and failing the equality assertion below.
    let toml = community_toml(
        r#"action = "permit"
            prefix = "10.0.0.0/8"
            set_community_add = ["RT:100000:70000"]"#,
    );
    let ConfigError::InvalidPolicyEntry { reason } = parse(&toml).unwrap_err() else {
        panic!("expected invalid policy entry")
    };
    assert_eq!(
        reason,
        "neighbor 10.0.0.1: import_policy: statements[0]: \
         invalid local admin 70000: exceeds 65535 for 4-octet ASN 100000"
    );
}

#[test]
fn set_route_community_rejects_ipv4_local_that_exceeds_u16() {
    // Red proof: deleting `parse_community_match`'s dotted-IPv4 local-width
    // check routes the invalid value to the shared encoder and changes this
    // exact parser diagnostic; treating the spelling as an ASN also changes
    // the administrator kind.
    let toml = community_toml(
        r#"action = "permit"
            prefix = "10.0.0.0/8"
            set_community_remove = ["RO:192.0.2.1:70000"]"#,
    );
    let ConfigError::InvalidPolicyEntry { reason } = parse(&toml).unwrap_err() else {
        panic!("expected invalid policy entry")
    };
    assert_eq!(
        reason,
        "neighbor 10.0.0.1: import_policy: statements[0]: \
         invalid local admin 70000: exceeds 65535 for IPv4 global administrator 192.0.2.1"
    );
}

#[test]
fn set_as_path_prepend_rejects_as0_per_rfc7607() {
    let toml = community_toml(
        r#"action = "permit"
            prefix = "10.0.0.0/8"
            set_as_path_prepend = { asn = 0, count = 2 }"#,
    );
    let ConfigError::InvalidPolicyEntry { reason } = parse(&toml).unwrap_err() else {
        panic!("expected invalid policy entry");
    };
    assert_eq!(
        reason,
        "neighbor 10.0.0.1: import_policy: statements[0]: \
         set_as_path_prepend ASN cannot be 0 (RFC 7607)"
    );
}

#[test]
fn ov_well_known_ext_community_names_in_toml_policy() {
    // RFC 8097 origin-validation states ride the well-known-name path
    // in match and set positions.
    let toml = community_toml(
        r#"action = "permit"
            match_community = ["OV_INVALID"]
            set_community_add = ["OV_VALID"]
            set_community_remove = ["OV_NOT_FOUND"]"#,
    );
    let cfg = parse(&toml).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let chain = import.expect("import chain configured");
    let stmt = &chain.policies[0].entries[0];
    assert_eq!(
        stmt.match_community,
        vec![rustbgpd_policy::CommunityMatch::ExactExt(
            rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID.as_u64()
        )]
    );
    assert_eq!(
        stmt.modifications.extended_communities_add,
        vec![rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_VALID]
    );
    assert_eq!(
        stmt.modifications.extended_communities_remove,
        vec![rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND]
    );
}

#[test]
fn set_community_rt_2byte_asn_accepted() {
    let toml = community_toml(
        r#"action = "permit"
            prefix = "10.0.0.0/8"
            set_community_add = ["RT:65535:100"]"#,
    );
    assert!(parse(&toml).is_ok());
}

// -----------------------------------------------------------------------
// Named policies + policy chaining
// -----------------------------------------------------------------------

#[test]
fn empty_policy_definition_name_is_rejected() {
    // The empty name is the inline-policy sentinel in the explain
    // surface; a quoted-empty definition key must not collide with it.
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.""]
default_action = "deny"
[[policy.definitions."".statements]]
action = "permit"
prefix = "10.0.0.0/8"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidPolicyEntry { .. }),
        "{err:?}"
    );
}

#[test]
fn named_policy_parses() {
    let config = parse(&named_policy_toml()).unwrap();
    assert_eq!(config.policy.definitions.len(), 2);
    assert!(config.policy.definitions.contains_key("reject-bogons"));
    assert!(config.policy.definitions.contains_key("set-lp"));
}

#[test]
fn named_policy_default_deny() {
    let config = parse(&named_policy_toml()).unwrap();
    let def = &config.policy.definitions["reject-bogons"];
    assert_eq!(def.default_action, "deny");
    let policy = parse_named_policy(
        "reject-bogons",
        def,
        &config.policy.neighbor_sets,
        &config.peer_groups,
    )
    .unwrap();
    assert_eq!(policy.default_action, PolicyAction::Deny);
}

#[test]
fn empty_statements_deny_is_valid() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.deny-all]
default_action = "deny"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let def = &config.policy.definitions["deny-all"];
    let policy = parse_named_policy(
        "deny-all",
        def,
        &config.policy.neighbor_sets,
        &config.peer_groups,
    )
    .unwrap();
    assert_eq!(policy.entries.len(), 0);
    assert_eq!(policy.default_action, PolicyAction::Deny);
}

#[test]
fn undefined_policy_in_chain_is_error() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy]
import_chain = ["nonexistent"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(err.to_string().contains("nonexistent"));
}

#[test]
fn global_import_chain_works() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.set-lp]
[[policy.definitions.set-lp.statements]]
action = "permit"
prefix = "10.0.0.0/8"
set_local_pref = 200

[policy]
import_chain = ["set-lp"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let chain = config.import_chain().unwrap().unwrap();
    assert_eq!(chain.policies.len(), 1);
    assert_eq!(chain.policies[0].entries.len(), 1);
}

#[test]
fn neighbor_import_chain_overrides_global() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.global-pol]
[[policy.definitions.global-pol.statements]]
action = "deny"
prefix = "10.0.0.0/8"

[policy.definitions.peer-pol]
[[policy.definitions.peer-pol.statements]]
action = "permit"
prefix = "192.168.0.0/16"
set_local_pref = 300

[policy]
import_chain = ["global-pol"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
import_policy_chain = ["peer-pol"]
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let (_, _, import, _) = &peers[1]; // skip the first neighbor from valid_toml
    let chain = import.as_ref().unwrap();
    // Peer chain should have peer-pol, not global-pol
    assert_eq!(
        chain.policies[0].entries[0].modifications.set_local_pref,
        Some(300)
    );
}

#[test]
fn inline_and_chain_mutually_exclusive() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.some-pol]
[[policy.definitions.some-pol.statements]]
action = "permit"
prefix = "10.0.0.0/8"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
import_policy_chain = ["some-pol"]

[[neighbors.import_policy]]
action = "deny"
prefix = "192.168.0.0/16"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(err.to_string().contains("mutually exclusive"));
}

#[test]
fn inline_policy_still_works() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003

[[neighbors.import_policy]]
action = "deny"
prefix = "192.168.0.0/16"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let (_, _, import, _) = &peers[1];
    let chain = import.as_ref().unwrap();
    assert_eq!(chain.policies.len(), 1);
    assert_eq!(chain.policies[0].entries[0].action, PolicyAction::Deny);
}

#[test]
fn no_policy_falls_back_to_global_chain() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.global-pol]
[[policy.definitions.global-pol.statements]]
action = "permit"
prefix = "10.0.0.0/8"
set_local_pref = 150

[policy]
import_chain = ["global-pol"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    // Second neighbor (first is from valid_toml) has no per-peer policy
    let (_, _, import, _) = &peers[1];
    let chain = import.as_ref().unwrap();
    assert_eq!(
        chain.policies[0].entries[0].modifications.set_local_pref,
        Some(150)
    );
}

#[test]
fn neighbor_set_and_route_shape_policy_fields_parse() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.rs-clients]
hold_time = 90

[policy.neighbor_sets.ixp]
addresses = ["10.0.0.3"]
remote_asns = [65003]
peer_groups = ["rs-clients"]

[policy.definitions.prefer-external]
[[policy.definitions.prefer-external.statements]]
action = "permit"
match_neighbor_set = "ixp"
match_route_type = "external"
match_next_hop = "10.0.0.3"
match_local_pref_ge = 200
match_local_pref_le = 200
match_med_ge = 50
match_med_le = 50
set_local_pref = 250

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rs-clients"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let def = &config.policy.definitions["prefer-external"];
    let policy = parse_named_policy(
        "prefer-external",
        def,
        &config.policy.neighbor_sets,
        &config.peer_groups,
    )
    .unwrap();
    let statement = &policy.entries[0];
    assert!(statement.match_neighbor_set.is_some());
    assert_eq!(statement.match_route_type, Some(RouteType::External));
    assert_eq!(statement.match_next_hop, Some("10.0.0.3".parse().unwrap()));
    assert_eq!(statement.match_local_pref_ge, Some(200));
    assert_eq!(statement.match_local_pref_le, Some(200));
    assert_eq!(statement.match_med_ge, Some(50));
    assert_eq!(statement.match_med_le, Some(50));
    assert_eq!(statement.modifications.set_local_pref, Some(250));

    for (bound, inverted) in [
        ("match_local_pref_le = 200", "match_local_pref_le = 199"),
        ("match_med_ge = 50", "match_med_ge = 51"),
    ] {
        assert!(
            parse(&toml_str.replace(bound, inverted)).is_err(),
            "{inverted}"
        );
    }
}

/// Every neighbor and direction resolves its own chain. All of them hold the
/// one compiled set, also after a reload, until its members change.
#[test]
fn neighbors_share_a_compiled_neighbor_set() {
    use rustbgpd_policy::ir::MatchExpr;
    use rustbgpd_policy::sets::NeighborSet;

    let load = |edited: &str| {
        let toml_str = format!(
            r#"
{GLOBAL_HEADER}

[policy.neighbor_sets.edited]
remote_asns = [65101, 65102, 65103, 65104, 65105, {edited}]

[policy.neighbor_sets.kept]
addresses = ["192.0.2.101", "192.0.2.102"]

[policy.definitions.both]
[[policy.definitions.both.statements]]
action = "deny"
match_neighbor_set = "edited"
[[policy.definitions.both.statements]]
action = "deny"
match_neighbor_set = "kept"

[[neighbors]]
address = "192.0.2.101"
remote_asn = 65101
import_policy_chain = ["both"]
export_policy_chain = ["both"]

[[neighbors]]
address = "192.0.2.102"
remote_asn = 65102
import_policy_chain = ["both"]
export_policy_chain = ["both"]
"#,
            GLOBAL_HEADER = valid_toml()
        );
        parse(&toml_str).unwrap().resolved_neighbors().unwrap()
    };
    // The set of the given statement in each chain, as configured and compiled.
    let users = |neighbors: &[ResolvedNeighbor], statement: usize| -> Vec<Arc<NeighborSet>> {
        neighbors[neighbors.len() - 2..]
            .iter()
            .flat_map(|neighbor| [&neighbor.import_policy, &neighbor.export_policy])
            .flat_map(|chain| {
                let chain = chain.as_ref().unwrap();
                let configured = &chain.policies[0].entries[statement].match_neighbor_set;
                let guard = &chain.compiled().policies[0].terms[statement].guard;
                let MatchExpr::NeighborIn(compiled) = guard else {
                    panic!("{guard:?}");
                };
                [
                    Arc::clone(configured.as_ref().unwrap()),
                    Arc::clone(compiled),
                ]
            })
            .collect()
    };
    let one = |sets: &[Arc<NeighborSet>]| {
        assert_eq!(sets.len(), 8, "two neighbors, two directions, two forms");
        assert!(sets.iter().all(|set| Arc::ptr_eq(set, &sets[0])));
        Arc::clone(&sets[0])
    };

    let before = load("65106");
    let (edited, kept) = (one(&users(&before, 0)), one(&users(&before, 1)));
    let after = load("65107");
    let edited_after = one(&users(&after, 0));
    assert_eq!(edited_after.remote_asns.last(), Some(&65_107));
    assert_eq!(edited.remote_asns.last(), Some(&65_106));
    assert!(Arc::ptr_eq(&kept, &one(&users(&after, 1))));
}

#[test]
fn match_next_hop_invalid_rejected() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.bad]
[[policy.definitions.bad.statements]]
action = "permit"
match_next_hop = "not-an-ip"
set_local_pref = 200

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#,
        GLOBAL_HEADER = valid_toml()
    );

    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidPolicyEntry { .. }));
    assert!(err.to_string().contains("invalid match_next_hop"));
}

fn set_next_hop_toml(next_hop: &str) -> String {
    format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.nh]
[[policy.definitions.nh.statements]]
action = "permit"
prefix = "0.0.0.0/0"
le = 32
set_next_hop = "{next_hop}"
"#,
        GLOBAL_HEADER = valid_toml()
    )
}

#[test]
fn set_next_hop_unspecified_or_multicast_rejected() {
    for next_hop in ["0.0.0.0", "::", "224.0.0.5", "ff02::1"] {
        let err = parse(&set_next_hop_toml(next_hop))
            .expect_err("an unusable set_next_hop must fail config load");
        assert!(
            matches!(err, ConfigError::InvalidPolicyEntry { .. }),
            "{next_hop}: {err}"
        );
        let message = err.to_string();
        assert!(
            message.contains(&format!("invalid set_next_hop \"{next_hop}\"")),
            "{message}"
        );
    }
}

#[test]
fn set_next_hop_self_unicast_and_link_local_still_parse() {
    for next_hop in ["self", "192.0.2.1", "2001:db8::1", "fe80::1", "169.254.0.1"] {
        let config = parse(&set_next_hop_toml(next_hop))
            .unwrap_or_else(|err| panic!("{next_hop} must parse: {err}"));
        let policy = parse_named_policy(
            "nh",
            &config.policy.definitions["nh"],
            &config.policy.neighbor_sets,
            &config.peer_groups,
        )
        .unwrap();
        let expected = if next_hop == "self" {
            rustbgpd_policy::NextHopAction::Self_
        } else {
            rustbgpd_policy::NextHopAction::Specific(next_hop.parse().unwrap())
        };
        assert_eq!(policy.entries[0].modifications.set_next_hop, Some(expected));
    }
}

fn evpn_route_type_toml(route_type: i64, prefix: bool) -> String {
    let prefix_line = if prefix {
        "\nprefix = \"10.0.0.0/8\""
    } else {
        ""
    };
    format!(
        r#"
{GLOBAL_HEADER}

[policy.definitions.evpn-match]
[[policy.definitions.evpn-match.statements]]
action = "permit"{prefix_line}
match_evpn_route_type = {route_type}

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65002
"#,
        GLOBAL_HEADER = valid_toml()
    )
}

#[test]
fn match_evpn_route_type_out_of_range_rejected() {
    // 0 alone, 0 alongside a prefix, and 7 are all rejected; 0 must
    // not be treated as unset (a deny term whose only condition is 0
    // would otherwise match nothing, or worse map to "no condition").
    for (route_type, prefix) in [(0, false), (0, true), (7, true)] {
        let err = parse(&evpn_route_type_toml(route_type, prefix))
            .expect_err("an out-of-range match_evpn_route_type must fail config load");
        assert!(
            matches!(err, ConfigError::InvalidPolicyEntry { .. }),
            "route_type {route_type}: {err:?}"
        );
        let message = err.to_string();
        assert!(message.contains("match_evpn_route_type"), "{message}");
        assert!(message.contains("1-6"), "{message}");
    }
}

#[test]
fn match_evpn_route_type_range_bounds_parse() {
    for route_type in [1, 6] {
        let config = parse(&evpn_route_type_toml(route_type, true))
            .unwrap_or_else(|err| panic!("route_type {route_type} must parse: {err}"));
        let policy = parse_named_policy(
            "evpn-match",
            &config.policy.definitions["evpn-match"],
            &config.policy.neighbor_sets,
            &config.peer_groups,
        )
        .unwrap();
        assert_eq!(
            policy.entries[0].match_evpn_route_type,
            Some(u8::try_from(route_type).unwrap())
        );
    }
}

#[test]
fn invalid_named_policy_diagnostic_is_deterministic() {
    let source = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.zeta]
[[policy.definitions.zeta.statements]]
action = "permit"
prefix = "zeta-bad/8"

[policy.definitions.alpha]
[[policy.definitions.alpha.statements]]
action = "permit"
prefix = "alpha-bad/8"
"#;
    let mut first: Option<String> = None;
    for _ in 0..64 {
        let error = Config::load_toml_with_diagnostics(source, "config.toml")
            .expect_err("both policy definitions are invalid");
        assert!(
            error.contains("alpha-bad/8"),
            "expected the alphabetically first definition to report first: {error}"
        );
        if let Some(first) = &first {
            assert_eq!(first, &error, "diagnostic depends on HashMap order");
        } else {
            first = Some(error);
        }
    }
}

#[test]
fn unusable_policy_conditions_and_actions_are_refused() {
    let base = valid_toml();
    let statement = |fields: &str| {
        format!(
            "{base}\n[policy.definitions.bad]\n[[policy.definitions.bad.statements]]\n{fields}\n"
        )
    };
    let set = |fields: &str| format!("{base}\n[policy.neighbor_sets.bad]\n{fields}\n");
    for (toml, expected) in [
        (
            statement("action = \"permit\"\nprefix = \"10.0.0.0/abc\""),
            "invalid prefix length",
        ),
        (
            statement("action = \"permit\"\nprefix = \"2001:db8::/129\""),
            "exceeds 128",
        ),
        (
            statement("action = \"permit\"\nmatch_aspa_validation = \"sometimes\""),
            "invalid match_aspa_validation",
        ),
        (
            statement("action = \"permit\"\nmatch_route_type = \"other\""),
            "invalid match_route_type \"other\"",
        ),
        (
            statement("action = \"permit\"\nmatch_neighbor_set = \"missing\""),
            "policy \"bad\": statements[0]: undefined neighbor set \"missing\"",
        ),
        (
            statement("action = \"deny\"\nprefix = \"10.0.0.0/8\"\nset_local_pref = 100"),
            "set_* fields cannot be used with action = \"deny\"",
        ),
        (
            format!("{base}\n[policy.definitions.bad]\ndefault_action = \"maybe\"\n"),
            "unknown default_action \"maybe\"",
        ),
        (set(""), "must not be empty"),
        (set("addresses = [\"not-an-address\"]"), "invalid address"),
        (set("peer_groups = [\"missing\"]"), "missing"),
    ] {
        let error = parse(&toml).expect_err(expected).to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}
