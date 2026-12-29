use super::*;

fn check_choices(
    schema: &serde_json::Value,
    definition: &str,
    field: &str,
    choices: &[&str],
    invalid: &[&str],
) {
    let property = &schema["$defs"][definition]["properties"][field];
    let mut expected = serde_json::json!(choices);
    if matches!(definition, "Neighbor" | "PeerGroupConfig") || field.starts_with("match_") {
        assert_eq!(property["type"], serde_json::json!(["string", "null"]));
        expected
            .as_array_mut()
            .unwrap()
            .push(serde_json::Value::Null);
    }
    assert_eq!(property["enum"], expected, "{definition}.{field}");
    for value in choices.iter().chain(invalid) {
        let assignment = format!("{field} = {value:?}");
        let section = match definition {
            "PolicyStatementConfig" => {
                let action = if field == "action" {
                    ""
                } else {
                    "action = 'permit'"
                };
                format!(
                    "[[policy.definitions.choice.statements]]\n{assignment}\n{action}\nprefix = '10.0.0.0/8'"
                )
            }
            "NamedPolicyConfig" => format!("[policy.definitions.choice]\n{assignment}"),
            "PeerGroupConfig" => format!("[peer_groups.choice]\n{assignment}"),
            "Neighbor" => assignment,
            "TcpAoConfig" => format!(
                "tcp_ao = {{ key = \"secret\", send_id = 1, recv_id = 1, algorithm = {value:?} }}"
            ),
            "EthernetSegmentConfig" => format!(
                "\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
                     route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\n\
                     [[ethernet_segments]]\n\
                     esi = \"00:00:00:00:00:00:00:00:00:01\"\n\
                     member_vnis = [100]\noriginator_ip = \"10.0.0.100\"\n{assignment}"
            ),
            _ => unreachable!(),
        };
        let result = parse(&format!("{}\n{section}\n", valid_toml()));
        assert_eq!(
            result.is_ok(),
            choices.contains(value),
            "{definition}.{field} = {value:?}: {:?}",
            result.err()
        );
    }
}

#[test]
fn schema_closed_string_choices_match_parser() {
    let schema = serde_json::from_str(&config_json_schema()).unwrap();
    for (definition, field) in [
        ("PolicyStatementConfig", "action"),
        ("NamedPolicyConfig", "default_action"),
    ] {
        check_choices(
            &schema,
            definition,
            field,
            &["permit", "deny"],
            &["Permit", "DENY", "allow", "reject", "accept", ""],
        );
    }
    for definition in ["Neighbor", "PeerGroupConfig"] {
        check_choices(
            &schema,
            definition,
            "max_prefix_action",
            &["shutdown", "block", "warning"],
            &["Shutdown", "BLOCK", "warn", "warning-only", "drop", ""],
        );
        check_choices(
            &schema,
            definition,
            "remove_private_as",
            &["remove", "all", "replace"],
            &[
                "Remove",
                "ALL",
                "remove_all",
                "private_as_remove",
                "none",
                "",
            ],
        );
        check_choices(
            &schema,
            definition,
            "log_level",
            &["error", "warn", "info", "debug", "trace"],
            &["Error", "WARN", "verbose", "warning", "off", ""],
        );
    }
    check_choices(
        &schema,
        "PolicyStatementConfig",
        "match_route_type",
        &["local", "internal", "external"],
        &["Local", "local_only", "ebgp", "ibgp", ""],
    );
    check_choices(
        &schema,
        "PolicyStatementConfig",
        "match_rpki_validation",
        &["valid", "invalid", "not_found"],
        &["Valid", "NOT_FOUND", "not-found", "unknown", ""],
    );
    check_choices(
        &schema,
        "PolicyStatementConfig",
        "match_aspa_validation",
        &["valid", "invalid", "unknown"],
        &["Valid", "UNKNOWN", "not-found", "not_found", ""],
    );
}

#[test]
fn schema_tcp_ao_and_ethernet_segment_choices_match_parser() {
    let schema = serde_json::from_str(&config_json_schema()).unwrap();
    let tcp_ao_algorithms: Vec<&str> = rustbgpd_transport::config::TcpAoAlgorithm::ALL
        .iter()
        .map(|algorithm| algorithm.linux_name())
        .collect();
    check_choices(
        &schema,
        "TcpAoConfig",
        "algorithm",
        &tcp_ao_algorithms,
        &["hmac-sha256", "md5", "HMAC(SHA256)", ""],
    );
    check_choices(
        &schema,
        "EthernetSegmentConfig",
        "df_algorithm",
        &[
            "default-modulo",
            "highest-random-weight",
            "highest-preference",
            "lowest-preference",
        ],
        &[
            "preference-based",
            "modulo",
            "hrw",
            "HIGHEST-PREFERENCE",
            "",
        ],
    );
    check_choices(
        &schema,
        "EthernetSegmentConfig",
        "redundancy_mode",
        &["all-active", "single-active"],
        &["All-Active", "active-standby", "all_active", "none", ""],
    );
}

#[test]
fn schema_family_choices_match_parser() {
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let configured: Vec<&str> = rustbgpd_wire::CONFIGURED_FAMILIES
        .iter()
        .map(|&(label, _, _)| label)
        .collect();
    for definition in ["Neighbor", "PeerGroupConfig"] {
        for field in ["families", "required_families"] {
            assert_eq!(
                schema["$defs"][definition]["properties"][field]["items"]["enum"],
                serde_json::json!(configured),
                "{definition}.{field}"
            );
        }
    }
    assert_eq!(
        schema["$defs"]["FibTableConfig"]["properties"]["families"]["items"]["enum"],
        serde_json::json!(["ipv4_unicast", "ipv6_unicast"])
    );
    for label in &configured {
        super::super::parse::parse_families(&[(*label).to_string()])
            .unwrap_or_else(|error| panic!("configured family {label:?}: {error}"));
        let toml = format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 100\nfamilies = [{label:?}]\n",
            valid_toml()
        );
        if matches!(*label, "ipv4_unicast" | "ipv6_unicast") {
            parse(&toml).unwrap_or_else(|error| panic!("fib family {label:?}: {error}"));
        } else {
            assert!(parse(&toml).is_err(), "fib family {label:?}");
        }
    }
    for bad in ["", "ipv4-unicast", "vpnv4", "IPV4_UNICAST"] {
        assert!(super::super::parse::parse_families(&[bad.to_string()]).is_err());
        assert!(!configured.contains(&bad));
    }
}
