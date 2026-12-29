use super::*;

#[test]
fn schema_closed_string_choices_match_parser() {
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let check = |definition: &str, field: &str, choices: &[&str], invalid: &[&str]| {
        let property = &schema["$defs"][definition]["properties"][field];
        let mut expected = serde_json::json!(choices);
        if matches!(definition, "Neighbor" | "PeerGroupConfig") {
            expected
                .as_array_mut()
                .unwrap()
                .push(serde_json::Value::Null);
            assert_eq!(property["type"], serde_json::json!(["string", "null"]));
        }
        assert_eq!(property["enum"], expected, "{definition}.{field}");
        for value in choices.iter().chain(invalid) {
            let assignment = format!("{field} = {value:?}");
            let section = match definition {
                "PolicyStatementConfig" => format!(
                    "[[policy.definitions.choice.statements]]\n{assignment}\nprefix = '10.0.0.0/8'"
                ),
                "NamedPolicyConfig" => format!("[policy.definitions.choice]\n{assignment}"),
                "PeerGroupConfig" => format!("[peer_groups.choice]\n{assignment}"),
                "Neighbor" => assignment,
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
    };
    for (definition, field) in [
        ("PolicyStatementConfig", "action"),
        ("NamedPolicyConfig", "default_action"),
    ] {
        check(
            definition,
            field,
            &["permit", "deny"],
            &["Permit", "DENY", "allow", "reject", "accept", ""],
        );
    }
    for definition in ["Neighbor", "PeerGroupConfig"] {
        check(
            definition,
            "max_prefix_action",
            &["shutdown", "block", "warning"],
            &["Shutdown", "BLOCK", "warn", "warning-only", "drop", ""],
        );
        check(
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
    }
}
