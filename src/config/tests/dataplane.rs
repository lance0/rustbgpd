use super::*;

// ---------------------------------------------------------------------------
// ADR-0061 — general-purpose unicast Linux FIB config skeleton.
// ---------------------------------------------------------------------------

#[test]
fn fib_tables_default_empty() {
    let config = parse(valid_toml()).unwrap();
    assert_eq!(config.fib_tables.len(), 0);
}

#[test]
fn fib_tables_parse_explicit_opt_in() {
    let toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
"#,
        valid_toml()
    );
    let config = parse(&toml).unwrap();

    assert_eq!(config.fib_tables.len(), 1);
    let table = &config.fib_tables[0];
    assert_eq!(table.name, "edge");
    assert_eq!(table.table_id, 1000);
    assert_eq!(table.metric, 200);
    assert_eq!(table.families, ["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(table.allowed_peer_groups.len(), 0);
    assert_eq!(table.allowed_neighbors.len(), 0);
    assert_eq!(table.max_routes, None);
    assert_eq!(table.policy, None);
}

#[test]
fn fib_tables_reject_reserved_table_ids() {
    for id in [0, 252, 253, 255] {
        let toml = format!(
            r#"
{}

[[fib_tables]]
name = "edge"
table_id = {id}
metric = 200
"#,
            valid_toml()
        );
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidFibTable { reason } = err else {
            panic!("expected InvalidFibTable for table {id}, got {err}");
        };
        assert!(
            reason.contains("reserved"),
            "expected reserved-table error for {id}, got {reason}"
        );
    }
}

#[test]
fn fib_tables_require_a_nonzero_metric_on_load_reload_and_restore() {
    let file = NamedTempFile::new().unwrap();
    let document = |metric: u32| {
        tier_authorized_uds_test_config(&format!(
            "{}\n[[fib_tables]]\nname = 'edge'\ntable_id = 1000\nmetric = {metric}\n",
            valid_toml()
        ))
    };
    fs::write(file.path(), document(1)).unwrap();
    let prior = AcceptedConfigSnapshot::load(file.path(), None).unwrap();
    assert_eq!(prior.config_ref().fib_tables[0].metric, 1);
    let max = AcceptedConfigSnapshot::load_retained(&document(u32::MAX), file.path()).unwrap();
    assert_eq!(max.config_ref().fib_tables[0].metric, u32::MAX);
    let invalid = document(0);
    fs::write(file.path(), &invalid).unwrap();
    let bindings = &prior.config_ref().policy.dataset_bindings;
    for result in [
        AcceptedConfigSnapshot::load(file.path(), None).map(drop),
        AcceptedConfigSnapshot::load_for_reload(file.path(), &prior, bindings).map(drop),
        AcceptedConfigSnapshot::load_retained(&invalid, file.path())
            .map(drop)
            .map_err(Into::into),
    ] {
        let error = result.expect_err("metric zero must not become an owned route key");
        assert!(
            error.contains("edge") && error.contains("metric 0"),
            "{error}"
        );
        assert!(
            error.contains("unset") && error.contains("1 to 4294967295"),
            "{error}"
        );
    }
}

#[test]
fn fib_tables_reject_duplicate_names_and_tables() {
    let toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200

[[fib_tables]]
name = "edge"
table_id = 1001
metric = 200
"#,
        valid_toml()
    );
    assert!(matches!(
        parse(&toml),
        Err(ConfigError::InvalidFibTable { .. })
    ));

    let toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge-a"
table_id = 1000
metric = 200

[[fib_tables]]
name = "edge-b"
table_id = 1000
metric = 200
"#,
        valid_toml()
    );
    assert!(matches!(
        parse(&toml),
        Err(ConfigError::InvalidFibTable { .. })
    ));
}

#[test]
fn fib_tables_reject_non_unicast_families() {
    let toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_flowspec"]
"#,
        valid_toml()
    );
    let err = parse(&toml).unwrap_err();
    let ConfigError::InvalidFibTable { reason } = err else {
        panic!("expected InvalidFibTable, got {err}");
    };
    assert!(reason.contains("unsupported family"));
}

#[test]
fn fib_tables_protocol_defaults_and_validates_range() {
    let table_toml = |protocol: Option<i64>| {
        let protocol = protocol.map_or_else(String::new, |value| format!("protocol = {value}\n"));
        format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n{protocol}",
            valid_toml()
        )
    };
    assert_eq!(DEFAULT_FIB_PROTOCOL, 186);
    assert_eq!(
        parse(&table_toml(None)).unwrap().fib_tables[0].protocol,
        DEFAULT_FIB_PROTOCOL
    );
    for value in [5, 186, 201, 255] {
        assert_eq!(
            parse(&table_toml(Some(value))).unwrap().fib_tables[0].protocol,
            u8::try_from(value).unwrap(),
            "protocol {value}"
        );
    }
    for value in [0, 1, 2, 3, 4, 197] {
        let error = parse(&table_toml(Some(value))).unwrap_err();
        let ConfigError::InvalidFibTable { reason } = error else {
            panic!("expected InvalidFibTable for protocol {value}, got {error}");
        };
        assert!(
            reason.contains("protocol") && reason.contains("5..=255"),
            "{reason}"
        );
        if value == 197 {
            assert!(reason.contains("reserved for SRv6 edge"), "{reason}");
        }
    }
    for value in [-1, 256, 1000] {
        assert!(
            matches!(
                parse(&table_toml(Some(value))).unwrap_err(),
                ConfigError::Parse(_)
            ),
            "a value above 255 must fail deserialization without truncation"
        );
    }
}

#[test]
fn fib_tables_protocol_change_is_hot_applied_and_transactional() {
    let with_protocol = |protocol: Option<u8>| {
        let protocol = protocol.map_or_else(String::new, |value| format!("protocol = {value}\n"));
        parse(&format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\nfamilies = [\"ipv4_unicast\"]\n{protocol}",
            valid_toml()
        ))
        .unwrap()
    };
    let default = with_protocol(None);
    let explicit_default = with_protocol(Some(DEFAULT_FIB_PROTOCOL));
    assert!(!diff_config(&default, &explicit_default).has_any_changes());

    let custom = with_protocol(Some(201));
    assert_eq!(custom.fib_tables[0].protocol, 201);
    for (old, new) in [(&default, &custom), (&custom, &default)] {
        let diff = diff_config(old, new);
        assert!(diff.fib_tables_changed);
        assert!(!diff.fib_tables_requires_restart);
        assert!(diff.has_reload_applied_changes());
        assert!(!diff.has_restart_required_changes());
        let class = classify_config_transaction_v1(&diff);
        assert_eq!(class.supported_sections, vec!["[[fib_tables]]"]);
        assert!(class.is_committable());
    }
}

#[test]
fn fib_tables_resolve_via_table_defaults_and_validates_range() {
    let table_toml = |line: Option<&str>| {
        let line = line.map_or_else(String::new, |value| format!("{value}\n"));
        format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n{line}",
            valid_toml()
        )
    };
    assert_eq!(
        parse(&table_toml(None)).unwrap().fib_tables[0].resolve_via_table,
        None
    );
    for value in [1, 254, 256, 1000, u32::MAX] {
        let line = format!("resolve_via_table = {value}");
        assert_eq!(
            parse(&table_toml(Some(line.as_str()))).unwrap().fib_tables[0].resolve_via_table,
            Some(value),
            "resolve_via_table {value}"
        );
    }
    let same = parse(&table_toml(Some("resolve_via_table = 1000"))).unwrap();
    assert_eq!(same.fib_tables[0].table_id, 1000);
    assert_eq!(same.fib_tables[0].resolve_via_table, Some(1000));
    for value in [0, 255] {
        let line = format!("resolve_via_table = {value}");
        let error = parse(&table_toml(Some(line.as_str()))).unwrap_err();
        let ConfigError::InvalidFibTable { reason } = error else {
            panic!("expected InvalidFibTable for resolve_via_table {value}, got {error}");
        };
        assert!(reason.contains("resolve_via_table"), "{value}: {reason}");
    }
    for value in [-1_i64, 4_294_967_296] {
        let line = format!("resolve_via_table = {value}");
        assert!(
            matches!(
                parse(&table_toml(Some(line.as_str()))).unwrap_err(),
                ConfigError::Parse(_)
            ),
            "out-of-range resolve_via_table {value} must fail deserialization"
        );
    }
}

#[test]
fn fib_tables_resolve_via_table_change_is_hot_applied_and_transactional() {
    let with_table = |line: Option<&str>| {
        let line = line.map_or_else(String::new, |value| format!("{value}\n"));
        parse(&format!(
            "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\nfamilies = [\"ipv4_unicast\"]\n{line}",
            valid_toml()
        ))
        .unwrap()
    };
    let disabled = with_table(None);
    let enabled = with_table(Some("resolve_via_table = 254"));
    assert_eq!(disabled.fib_tables[0].resolve_via_table, None);
    assert_eq!(enabled.fib_tables[0].resolve_via_table, Some(254));
    for (old, new) in [(&disabled, &enabled), (&enabled, &disabled)] {
        let diff = diff_config(old, new);
        assert!(diff.fib_tables_changed);
        assert!(!diff.fib_tables_requires_restart);
        assert!(diff.has_reload_applied_changes());
        assert!(!diff.has_restart_required_changes());
        let class = classify_config_transaction_v1(&diff);
        assert_eq!(class.supported_sections, vec!["[[fib_tables]]"]);
        assert!(class.is_committable());
    }
    let same = with_table(Some("resolve_via_table = 254"));
    assert!(!diff_config(&enabled, &same).has_any_changes());
}

#[test]
fn fib_tables_parse_guardrails() {
    let toml = format!(
        r#"
{}

[peer_groups.transit]

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast"]
allowed_peer_groups = ["transit"]
allowed_neighbors = ["198.51.100.1", "2001:db8::1"]
max_routes = 1000
maximum_paths = 4
"#,
        valid_toml()
    );
    let config = parse(&toml).unwrap();
    let table = &config.fib_tables[0];

    assert_eq!(table.allowed_peer_groups, ["transit"]);
    assert_eq!(table.allowed_neighbors, ["198.51.100.1", "2001:db8::1"]);
    assert_eq!(table.max_routes, Some(1000));
    assert_eq!(table.maximum_paths, Some(4));
}

#[test]
fn fib_tables_maximum_paths_defaults_to_none() {
    let toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
"#,
        valid_toml()
    );
    let config = parse(&toml).unwrap();
    assert_eq!(config.fib_tables[0].maximum_paths, None);
}

#[test]
fn multipath_relax_parses_and_defaults_false() {
    // ADR-0066 multipath-relax is a global best-path knob, default off.
    let base = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
"#;
    assert!(
        !parse(base).unwrap().global.multipath_relax,
        "multipath_relax defaults to false"
    );
    let on = base.replace(
        "listen_port = 179",
        "listen_port = 179\nmultipath_relax = true",
    );
    assert!(parse(&on).unwrap().global.multipath_relax);
}

#[test]
fn link_bandwidth_weighted_parses_and_defaults_false() {
    // ADR-0068 weighted multipath is a global best-path knob, default off.
    let base = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
"#;
    assert!(
        !parse(base).unwrap().global.link_bandwidth_weighted,
        "link_bandwidth_weighted defaults to false"
    );
    let on = base.replace(
        "listen_port = 179",
        "listen_port = 179\nlink_bandwidth_weighted = true",
    );
    assert!(parse(&on).unwrap().global.link_bandwidth_weighted);
}

#[test]
fn fib_tables_reject_invalid_guardrails() {
    let cases = [
        (
            r#"allowed_peer_groups = ["missing"]"#,
            "undefined peer_group",
        ),
        (
            r#"allowed_neighbors = ["not-an-ip"]"#,
            "invalid allowed_neighbors",
        ),
        (
            r#"allowed_neighbors = ["198.51.100.1", "198.51.100.1"]"#,
            "duplicate allowed_neighbors",
        ),
        (r"max_routes = 0", "max_routes must be greater than zero"),
        (
            r"maximum_paths = 0",
            "maximum_paths must be greater than zero",
        ),
        (r"maximum_paths = 9999", "exceeds the supported cap"),
        (
            r"maximum_paths_ebgp = 0",
            "maximum_paths_ebgp must be greater than zero",
        ),
        (
            r"maximum_paths_ibgp = 9999",
            "maximum_paths_ibgp 9999 exceeds the supported cap",
        ),
    ];

    for (line, expected) in cases {
        let toml = format!(
            r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
{line}
"#,
            valid_toml()
        );
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidFibTable { reason } = err else {
            panic!("expected InvalidFibTable, got {err}");
        };
        assert!(
            reason.contains(expected),
            "expected {expected:?} in error, got {reason:?}"
        );
    }
}

#[test]
fn main_table_names_all_missing_settings_at_once() {
    let with = |global: &str, table: &str| {
        let base = valid_toml().replacen("[global]\n", &format!("[global]\n{global}\n"), 1);
        parse(&format!(
            "{base}\n[[fib_tables]]\nname = \"kernel\"\n{table}\n"
        ))
    };
    let reason = |global: &str, table: &str| match with(global, table).unwrap_err() {
        ConfigError::InvalidFibTable { reason } => reason,
        other => panic!("expected InvalidFibTable, got {other}"),
    };

    let all = reason(
        "honor_blackhole = true\ninstall_blackhole_discard = true",
        "table_id = 254\nmetric = 0",
    );
    let omitted = reason(
        "honor_blackhole = true\ninstall_blackhole_discard = true",
        "table_id = 254",
    );
    assert_eq!(omitted, all);
    let own = reason("", "table_id = 1000");
    assert!(own.contains("choose a metric from 1"), "{own}");
    for part in [
        "254 is the main table",
        "a metric from 1",
        "max_routes",
        "allowed_neighbors or allowed_peer_groups",
        "install_blackhole_discard = false",
        "own table id such as 1000",
    ] {
        assert!(all.contains(part), "{part:?} is not in {all:?}");
    }

    let complete = "table_id = 254\nmetric = 200\nmax_routes = 100\n\
                    allowed_neighbors = [\"10.0.0.2\"]";
    let table = &with("", complete).unwrap().fib_tables[0];
    assert!(table.is_main() && !table.allow_default_route);
    for line in ["max_routes", "allowed_neighbors"] {
        let partial: Vec<_> = (complete.lines())
            .filter(|l| !l.starts_with(line))
            .collect();
        let reason = reason("", &partial.join("\n"));
        assert!(reason.contains(line), "{reason}");
        assert!(!reason.contains("a metric from 1"), "{reason}");
    }

    let allowed = format!("{complete}\nallow_default_route = true");
    assert!(with("", &allowed).unwrap().fib_tables[0].allow_default_route);
    let own = reason(
        "",
        "table_id = 1000\nmetric = 200\nallow_default_route = true",
    );
    assert!(own.contains("only for the main table"), "{own}");
}

#[test]
fn preferred_sources_take_one_address_per_family() {
    let with = |list: &str| {
        let table = "name = \"edge\"\ntable_id = 1000\nmetric = 200";
        let toml = format!(
            "{}\n[[fib_tables]]\n{table}\npreferred_sources = [{list}]\n",
            valid_toml()
        );
        parse(&toml).map(|config| config.fib_tables[0].clone())
    };
    let table = with(r#""203.0.113.7", "2001:db8::7""#).unwrap();
    assert_eq!(table.preferred_source(true), "203.0.113.7".parse().ok());
    assert_eq!(table.preferred_source(false), "2001:db8::7".parse().ok());
    for (list, reason) in [
        (r#""203.0.113.7", "203.0.113.8""#, "the second one"),
        (r#""203.0.113.7", "203.0.113.7""#, "the second one"),
        (r#""0.0.0.0""#, "not usable as a source"),
        (r#""fe80::1""#, "not usable as a source"),
        (r#""255.255.255.255""#, "not usable as a source"),
        (r#""::ffff:203.0.113.7""#, "not usable as a source"),
    ] {
        let error = with(list).unwrap_err().to_string();
        assert!(error.contains(reason), "{list}: {error}");
    }
}

#[test]
fn fib_tables_per_class_maximum_paths_round_trip() {
    let toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
maximum_paths = 2
maximum_paths_ebgp = 4
maximum_paths_ibgp = 8
"#,
        valid_toml()
    );
    let t = &parse(&toml).unwrap().fib_tables[0];
    assert_eq!(t.maximum_paths, Some(2));
    assert_eq!(t.maximum_paths_ebgp, Some(4));
    assert_eq!(t.maximum_paths_ibgp, Some(8));
}

#[test]
fn fib_tables_reject_duplicate_allowed_peer_groups() {
    let toml = format!(
        r#"
{}

[peer_groups.transit]

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
allowed_peer_groups = ["transit", "transit"]
"#,
        valid_toml()
    );
    let err = parse(&toml).unwrap_err();
    let ConfigError::InvalidFibTable { reason } = err else {
        panic!("expected InvalidFibTable, got {err}");
    };
    assert!(
        reason.contains("duplicate allowed_peer_groups"),
        "unexpected error: {reason}"
    );
}

#[test]
fn bfd_profiles_parse_and_neighbor_reference() {
    let toml = format!(
        r#"
{}

[[bfd_profiles]]
name = "fast"
min_tx_interval = 250
min_rx_interval = 250
multiplier = 4

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
bfd = {{ profile = "fast", strict = true }}
"#,
        valid_toml()
    );
    let config = parse(&toml).unwrap();
    assert_eq!(config.bfd_profiles.len(), 1);
    assert_eq!(config.bfd_profiles[0].min_tx_interval, 250);
    assert_eq!(config.bfd_profiles[0].multiplier, 4);
    let n = config
        .neighbors
        .iter()
        .find(|n| n.address == "10.0.0.3")
        .unwrap();
    let bfd = n.bfd.as_ref().unwrap();
    assert_eq!(bfd.profile, "fast");
    assert!(bfd.strict);
}

#[test]
fn bfd_profile_defaults_are_300_300_3() {
    let toml = format!(
        r#"
{}

[[bfd_profiles]]
name = "p"
"#,
        valid_toml()
    );
    let p = &parse(&toml).unwrap().bfd_profiles[0];
    assert_eq!(
        (p.min_tx_interval, p.min_rx_interval, p.multiplier),
        (300, 300, 3)
    );
}

#[test]
fn bfd_rejects_invalid_profiles() {
    let cases = [
        ("name = \"p\"\nmin_tx_interval = 50", "must be >= 100"),
        ("name = \"p\"\nmultiplier = 1", "multiplier must be >= 2"),
        // Upper bounds: out-of-range values must be rejected, not silently
        // clamped by the actor's u8 / microsecond conversions.
        (
            "name = \"p\"\nmultiplier = 1000",
            "multiplier must be <= 255",
        ),
        ("name = \"p\"\nmin_rx_interval = 5000000", "must be <= "),
        (
            "name = \"dup\"\n\n[[bfd_profiles]]\nname = \"dup\"",
            "duplicate bfd_profile",
        ),
    ];
    for (body, expected) in cases {
        let toml = format!("{}\n\n[[bfd_profiles]]\n{body}\n", valid_toml());
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidBfd { reason } = err else {
            panic!("expected InvalidBfd, got {err}");
        };
        assert!(
            reason.contains(expected),
            "expected {expected:?} in {reason:?}"
        );
    }
}

#[test]
fn bfd_rejects_undefined_profile_reference() {
    let toml = format!(
        r#"
{}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
bfd = {{ profile = "nope" }}
"#,
        valid_toml()
    );
    let err = parse(&toml).unwrap_err();
    let ConfigError::InvalidBfd { reason } = err else {
        panic!("expected InvalidBfd, got {err}");
    };
    assert!(reason.contains("not defined"), "unexpected: {reason}");
}

#[test]
fn fib_tables_diff_marks_reload_applied() {
    // N→M edit: a table already exists at startup (so the reconciler is live),
    // and the new config tweaks it. These hot-apply via SIGHUP / gRPC
    // (`FibRuntimeCommand::OwnedReplaceTables`), so the static diff classifies them
    // reload-applied, not restart-required.
    let with_table = |metric: u32| {
        format!(
            r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = {metric}
"#,
            valid_toml()
        )
    };
    let old = parse(&with_table(200)).unwrap();
    let new = parse(&with_table(250)).unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.fib_tables_changed);
    assert!(!diff.fib_tables_requires_restart);
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
}

#[test]
fn fib_tables_reordering_is_not_a_change() {
    let row = |name: &str, table_id: u32, metric: u32| {
        format!("[[fib_tables]]\nname = \"{name}\"\ntable_id = {table_id}\nmetric = {metric}\n")
    };
    let old = parse(&format!(
        "{}{}{}",
        valid_toml(),
        row("edge", 1000, 200),
        row("core", 2000, 300)
    ))
    .unwrap();
    let new = parse(&format!(
        "{}{}{}",
        valid_toml(),
        row("core", 2000, 300),
        row("edge", 1000, 200)
    ))
    .unwrap();
    let diff = diff_config(&old, &new);
    assert!(!diff.fib_tables_changed);
    assert!(!diff.has_any_changes());
}

#[test]
fn fib_tables_diff_from_empty_marks_restart_required() {
    // 0→N: no tables at startup means the reconciler was never spawned, so
    // SIGHUP cannot hot-start it — `src/reload.rs` rejects this as
    // restart-required. The static diff knows the empty-startup case (even
    // though it can't predict a netlink spawn failure), so it must match the
    // runtime and classify 0→N restart-required, not reload-applied.
    let old = parse(valid_toml()).unwrap();
    let new_toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
"#,
        valid_toml()
    );
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.fib_tables_changed);
    assert!(diff.fib_tables_requires_restart);
    assert!(diff.has_restart_required_changes());
    assert!(!diff.has_reload_applied_changes());
}

#[test]
fn bfd_accepts_ipv6_link_local_neighbor_with_interface() {
    let toml = format!(
        r#"
{}

[[bfd_profiles]]
name = "fast"

[[neighbors]]
address = "fe80::1"
interface = "lo"
remote_asn = 65003
bfd = {{ profile = "fast" }}
"#,
        valid_toml()
    );
    let config = parse(&toml).expect("scoped link-local BFD is valid");
    let neighbor = config
        .neighbors
        .iter()
        .find(|neighbor| neighbor.address == "fe80::1")
        .expect("link-local neighbor");
    assert_eq!(neighbor.interface.as_deref(), Some("lo"));
}

#[test]
fn bfd_link_local_accepts_peer_group_inheritance() {
    let toml = format!(
        r#"
{}

[[bfd_profiles]]
name = "fast"

[peer_groups.rrc]
bfd = {{ profile = "fast" }}

[[neighbors]]
address = "fe80::2"
interface = "lo"
remote_asn = 65003
peer_group = "rrc"
"#,
        valid_toml()
    );
    let config = parse(&toml).expect("inherited scoped link-local BFD is valid");
    let neighbor = config
        .neighbors
        .iter()
        .find(|neighbor| neighbor.address == "fe80::2")
        .expect("link-local neighbor");
    assert_eq!(neighbor.interface.as_deref(), Some("lo"));
}

#[test]
fn bfd_multihop_parses_and_defaults_single_hop() {
    let toml = format!(
        r#"
{}

[[bfd_profiles]]
name = "fast"

[[neighbors]]
address = "10.0.2.2"
remote_asn = 65003
bfd = {{ profile = "fast", multihop = true }}

[[neighbors]]
address = "2001:db8::2"
remote_asn = 65003
bfd = {{ profile = "fast", multihop = true }}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
bfd = {{ profile = "fast" }}
"#,
        valid_toml()
    );
    let config = parse(&toml).expect("multihop BFD on global peers is valid");
    let bfd_of = |addr: &str| {
        config
            .neighbors
            .iter()
            .find(|n| n.address == addr)
            .and_then(|n| n.bfd.as_ref())
            .expect("bfd block")
    };
    assert!(bfd_of("10.0.2.2").multihop);
    assert!(bfd_of("2001:db8::2").multihop);
    assert!(!bfd_of("10.0.0.3").multihop, "multihop defaults to false");
}

#[test]
fn bfd_multihop_rejects_link_local_neighbor_own_and_inherited() {
    for (label, extra) in [
        (
            "own",
            r#"
[[neighbors]]
address = "fe80::1"
interface = "lo"
remote_asn = 65003
bfd = { profile = "fast", multihop = true }
"#,
        ),
        (
            "inherited",
            r#"
[peer_groups.rrc]
bfd = { profile = "fast", multihop = true }

[[neighbors]]
address = "fe80::2"
interface = "lo"
remote_asn = 65003
peer_group = "rrc"
"#,
        ),
    ] {
        let toml = format!(
            r#"
{}

[[bfd_profiles]]
name = "fast"
{extra}
"#,
            valid_toml()
        );
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidBfd { reason } = err else {
            panic!("{label}: expected InvalidBfd, got {err}");
        };
        assert!(
            reason.contains("multihop") && reason.contains("link-local"),
            "{label}: unexpected: {reason}"
        );
    }
}

fn bfd_reload_config() -> Config {
    parse(&format!(
        r#"
{}

[[bfd_profiles]]
name = "fast"

[peer_groups.rrc]
bfd = {{ profile = "fast" }}

[peer_groups.plain]
hold_time = 30

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rrc"
"#,
        valid_toml()
    ))
    .unwrap()
}

#[test]
fn bfd_member_edits_are_reload_applied_and_transaction_unsupported() {
    let live = bfd_reload_config();
    let mut metadata_only = live.clone();
    metadata_only.neighbors.last_mut().unwrap().description = Some("updated".into());
    let diff = diff_config(&live, &metadata_only);
    assert!(!diff.bfd_members_changed);
    assert!(classify_config_transaction_v1(&diff).is_committable());
    let bfd = live.peer_groups["rrc"].bfd.clone().unwrap();
    let mut candidates = Vec::new();
    let mut explicit = live.clone();
    explicit.neighbors.last_mut().unwrap().bfd = Some(bfd.clone());
    candidates.push(explicit);
    let mut detached = live.clone();
    detached.neighbors.last_mut().unwrap().peer_group = Some("plain".into());
    candidates.push(detached);
    let mut disabled = live.clone();
    disabled
        .peer_groups
        .get_mut("rrc")
        .unwrap()
        .bfd
        .as_mut()
        .unwrap()
        .enabled = false;
    candidates.push(disabled);
    let mut strict = live.clone();
    strict
        .peer_groups
        .get_mut("rrc")
        .unwrap()
        .bfd
        .as_mut()
        .unwrap()
        .strict = true;
    candidates.push(strict);
    let mut multihop = live.clone();
    multihop.neighbors.last_mut().unwrap().bfd = Some(BfdConfig {
        multihop: true,
        ..bfd
    });
    candidates.push(multihop);
    let mut removed = live.clone();
    removed.neighbors.pop();
    candidates.push(removed);
    let mut added = live.clone();
    let mut member = added.neighbors.last().unwrap().clone();
    member.address = "10.0.0.9".into();
    added.neighbors.push(member);
    candidates.push(added);
    for candidate in candidates {
        candidate.validate().unwrap();
        for (prior, next) in [(&live, &candidate), (&candidate, &live)] {
            let diff = diff_config(prior, next);
            assert!(!diff.bfd_changed);
            assert!(diff.bfd_members_changed);
            assert!(diff.has_reload_applied_changes());
            assert!(!diff.has_restart_required_changes());
            let class = classify_config_transaction_v1(&diff);
            assert!(!class.is_committable());
            assert_eq!(class.restart_required_sections.len(), 0);
            assert!(
                class
                    .unsupported_sections
                    .iter()
                    .any(|section| section.contains("BFD"))
            );
        }
    }
}

/// Interface-only neighbors (`interface = "swp1"`, no address) participate in
/// `bfd_member_attachments_changed` just like addressed neighbors: adding,
/// removing, editing, or reassigning BFD on one sets `bfd_members_changed`,
/// refuses v1 config transactions, and keeps SIGHUP on the generation route.
#[cfg(target_os = "linux")]
#[test]
fn interface_only_bfd_member_edits_are_reload_applied_and_transaction_unsupported() {
    let base = format!(
        "{}\n[[bfd_profiles]]\nname = \"fast\"\n\
         [[bfd_profiles]]\nname = \"slow\"\nmultiplier = 5\n\
         [peer_groups.rrc]\nbfd = {{ profile = \"fast\" }}\n\
         [peer_groups.plain]\nhold_time = 30\n\
         [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
         bfd = {{ profile = \"fast\" }}\n",
        valid_toml()
    );
    let live = parse(&base).unwrap();
    let edit_if = |cfg: &Config, iface: &str, f: fn(&mut Neighbor)| {
        let mut c = cfg.clone();
        let mut n = c.neighbors.interface_only_on(iface).unwrap().clone();
        f(&mut n);
        c.neighbors.set_interface_only(iface, Some(n));
        c
    };

    // Non-BFD metadata edit on the interface-only neighbor stays committable.
    let meta = edit_if(&live, "swp1", |n| n.description = Some("updated".into()));
    let meta_diff = diff_config(&live, &meta);
    assert!(!meta_diff.bfd_members_changed);
    assert!(classify_config_transaction_v1(&meta_diff).is_committable());

    let added_neighbor = parse(&format!(
        "{base}\n[[neighbors]]\ninterface = \"swp2\"\nremote_asn = \"external\"\n\
         peer_group = \"rrc\"\n"
    ))
    .unwrap();
    let plain_base = parse(&format!(
        "{base}\n[[neighbors]]\ninterface = \"swp2\"\nremote_asn = \"external\"\n\
         peer_group = \"plain\"\n"
    ))
    .unwrap();
    let moved_to_bfd = edit_if(&plain_base, "swp2", |n| n.peer_group = Some("rrc".into()));

    let pairs = [
        (&live, edit_if(&live, "swp1", |n| n.bfd = None)),
        (
            &live,
            edit_if(&live, "swp1", |n| {
                n.bfd.as_mut().unwrap().profile = "slow".into();
            }),
        ),
        (
            &live,
            edit_if(&live, "swp1", |n| n.bfd.as_mut().unwrap().strict = true),
        ),
        (
            &live,
            edit_if(&live, "swp1", |n| n.bfd.as_mut().unwrap().enabled = false),
        ),
        (
            &live,
            edit_if(&live, "swp1", |n| {
                n.bfd = None;
                n.peer_group = Some("rrc".into());
            }),
        ),
        (&live, added_neighbor),
        (&plain_base, moved_to_bfd),
    ];

    for (a, b) in &pairs {
        b.validate().unwrap();
        for (prior, next) in [(*a, b), (b, *a)] {
            let diff = diff_config(prior, next);
            assert!(!diff.bfd_changed);
            assert!(diff.bfd_members_changed);
            assert!(diff.has_reload_applied_changes());
            assert!(!diff.has_restart_required_changes());
            let class = classify_config_transaction_v1(&diff);
            assert!(!class.is_committable());
            assert_eq!(class.restart_required_sections.len(), 0);
            assert!(class.unsupported_sections.iter().any(|s| s.contains("BFD")));
            let families = SighupReloadFamilies::from_diff(&diff);
            assert_eq!(
                classify_sighup_reload(families),
                SighupReloadRoute::Generation
            );
            assert_eq!(
                classify_sighup_reload(SighupReloadFamilies {
                    tcp_ao: true,
                    ..families
                }),
                SighupReloadRoute::Rejected {
                    reasons: vec!["BFD member changes with TCP-AO keyring rotation".to_string()],
                }
            );
            assert_eq!(
                classify_sighup_reload(SighupReloadFamilies {
                    listener_auth: true,
                    ..families
                }),
                SighupReloadRoute::Rejected {
                    reasons: vec!["BFD member changes with listener MD5/GTSM changes".to_string()],
                }
            );
        }
    }
}

#[test]
fn bfd_catalog_reorder_is_noop_and_unused_edits_are_live() {
    let mut live = bfd_reload_config();
    let mut spare = live.bfd_profiles[0].clone();
    spare.name = "spare".into();
    live.bfd_profiles.push(spare);
    let mut next = live.clone();
    next.bfd_profiles.reverse();
    assert!(!diff_config(&live, &next).has_any_changes());
    next.bfd_profiles[0].multiplier += 1;
    for candidate in [next.clone(), {
        next.bfd_profiles.remove(0);
        next
    }] {
        let diff = diff_config(&live, &candidate);
        assert!(diff.has_reload_applied_changes());
        assert!(!diff.has_restart_required_changes());
        assert!(classify_config_transaction_v1(&diff).is_committable());
        let text = super::format_config_diff(&diff);
        assert!(text.contains("spare") && !text.contains("fast"), "{text}");
    }
}

#[test]
fn bfd_catalog_used_profile_names_group_and_inheriting_neighbor() {
    let live = bfd_reload_config();
    let mut candidate = live.clone();
    candidate.bfd_profiles[0].multiplier += 1;
    let diff = diff_config(&live, &candidate);
    let text = super::format_config_diff(&diff);
    for user in ["rrc", "10.0.0.3", "fast", "restart"] {
        assert!(text.contains(user), "{text}");
    }
    assert!(!diff.has_reload_applied_changes());
    assert!(!classify_config_transaction_v1(&diff).is_committable());
}

#[test]
fn managed_netdevs_default_empty_and_resolve_stamps() {
    let config = parse(&format!(
        "{}\n[[evpn_instances]]\nvni = 100\nrd = \"10.0.0.100:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\nbridge = \"br100\"\nbridge_vlan = 10\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = true\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan200\"\nvni = 200\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.svd_vxlans]]\nname = \"vxlan-svd\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.vlan_uppers]]\nname = \"br100.10\"\nbridge = \"br100\"\nvlan = 10\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\n",
        valid_toml()
    ))
    .unwrap();

    let table = config.resolve_managed_netdevs().unwrap();
    assert_eq!(table.owner_token(), Some("leaf-1"));
    let bridge = table.bridge("br100").unwrap();
    assert_eq!(bridge.name, "br100");
    assert!(bridge.vlan_filtering);
    assert_eq!(bridge.ownership_stamp, "rustbgpd:bridge:leaf-1:br100");
    let vxlan = table.vxlan("vxlan200").unwrap();
    assert_eq!(vxlan.name, "vxlan200");
    assert_eq!(vxlan.spec.vni, 200);
    assert_eq!(
        vxlan.spec.local_ip,
        "10.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(vxlan.spec.dstport, 4789);
    assert_eq!(vxlan.spec.bridge, "br100");
    assert_eq!(vxlan.ownership_stamp, "rustbgpd:vxlan:leaf-1:vxlan200");
    let svd_vxlan = table.svd_vxlan("vxlan-svd").unwrap();
    assert_eq!(svd_vxlan.name, "vxlan-svd");
    assert_eq!(
        svd_vxlan.spec.local_ip,
        Some("10.0.0.1".parse::<std::net::IpAddr>().unwrap())
    );
    assert_eq!(svd_vxlan.spec.dstport, 4789);
    assert_eq!(svd_vxlan.spec.bridge, "br100");
    assert_eq!(svd_vxlan.spec.bindings.len(), 1);
    assert_eq!(svd_vxlan.spec.bindings[0].bridge_vlan, 10);
    assert_eq!(svd_vxlan.spec.bindings[0].vni, 100);
    assert_eq!(
        svd_vxlan.ownership_stamp,
        "rustbgpd:svd-vxlan:leaf-1:vxlan-svd"
    );
    let vlan_upper = table.vlan_upper("br100.10").unwrap();
    assert_eq!(vlan_upper.name, "br100.10");
    assert_eq!(vlan_upper.spec.bridge, "br100");
    assert_eq!(vlan_upper.spec.vlan, 10);
    assert_eq!(
        vlan_upper.ownership_stamp,
        "rustbgpd:vlan-upper:leaf-1:br100.10"
    );
    let vrf = table.vrf("vrf100").unwrap();
    assert_eq!(vrf.name, "vrf100");
    assert_eq!(vrf.spec.table_id, 5000);
    assert_eq!(vrf.ownership_stamp, "rustbgpd:vrf:leaf-1:vrf100");
    let l3vxlan = table.l3vxlan("l3vxlan100").unwrap();
    assert_eq!(l3vxlan.name, "l3vxlan100");
    assert_eq!(l3vxlan.spec.vni, 5000);
    assert_eq!(
        l3vxlan.spec.local_ip,
        "10.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(l3vxlan.spec.dstport, 4789);
    assert_eq!(l3vxlan.spec.vrf, "vrf100");
    assert_eq!(
        l3vxlan.spec.router_mac,
        rustbgpd_wire::MacAddress::new([0x02, 0, 0, 0, 0, 1])
    );
    assert_eq!(
        l3vxlan.ownership_stamp,
        "rustbgpd:l3vxlan:leaf-1:l3vxlan100"
    );

    let owner_only = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n",
        valid_toml()
    ))
    .unwrap();
    let owner_only_table = owner_only.resolve_managed_netdevs().unwrap();
    assert_eq!(owner_only_table.owner_token(), Some("leaf-1"));
    assert!(
        !owner_only_table.is_empty(),
        "owner-only managed_netdevs config must still spawn the dataplane actor for cleanup"
    );

    let empty = parse(valid_toml()).unwrap();
    assert!(empty.resolve_managed_netdevs().unwrap().is_empty());
}

#[test]
fn managed_netdevs_reject_missing_owner_duplicate_and_invalid_names() {
    let missing_owner = parse(&format!(
        "{}\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ));
    assert!(matches!(
        missing_owner,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let duplicate = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = false\n\n[[managed_netdevs.vxlans]]\nname = \"br100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ));
    assert!(matches!(
        duplicate,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let invalid_owner = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf 1\"\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = false\n",
        valid_toml()
    ));
    assert!(matches!(
        invalid_owner,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let invalid_name = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan 100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ));
    match invalid_name {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("must contain only ASCII"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected invalid VXLAN name rejection, got {other:?}"),
    }
}

#[test]
fn managed_netdevs_reject_unknown_fields() {
    let unknown_top_level = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\nunknown = true\n",
        valid_toml()
    ));
    assert!(matches!(unknown_top_level, Err(ConfigError::Parse(_))));

    let unknown_bridge_field = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = true\nmtu = 9000\n",
        valid_toml()
    ));
    assert!(matches!(unknown_bridge_field, Err(ConfigError::Parse(_))));

    let unknown_vxlan_field = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\nexternal = true\n",
        valid_toml()
    ));
    assert!(matches!(unknown_vxlan_field, Err(ConfigError::Parse(_))));

    let unknown_vrf_field = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\nmtu = 9000\n",
        valid_toml()
    ));
    assert!(matches!(unknown_vrf_field, Err(ConfigError::Parse(_))));

    let unknown_l3vxlan_field = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\nexternal = true\n",
        valid_toml()
    ));
    assert!(matches!(unknown_l3vxlan_field, Err(ConfigError::Parse(_))));

    let unknown_vlan_upper_field = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vlan_uppers]]\nname = \"br100.10\"\nbridge = \"br100\"\nvlan = 10\nprotocol = \"802.1ad\"\n",
        valid_toml()
    ));
    assert!(matches!(
        unknown_vlan_upper_field,
        Err(ConfigError::Parse(_))
    ));
}

#[test]
fn managed_netdevs_reject_invalid_vlan_upper_fields() {
    let candidate = |body: &str| parse(&format!("{}\n{body}", valid_toml()));

    let missing_instance = candidate(
        r#"[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vlan_uppers]]
name = "br100.10"
bridge = "br100"
vlan = 10
"#,
    );
    match missing_instance {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("bridge_vlan"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected missing bridge_vlan binding rejection, got {other:?}"),
    }

    let duplicate_binding = candidate(
        r#"[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
bridge_vlan = 10

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vlan_uppers]]
name = "br100.10"
bridge = "br100"
vlan = 10

[[managed_netdevs.vlan_uppers]]
name = "br100.10b"
bridge = "br100"
vlan = 10
"#,
    );
    match duplicate_binding {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(reason.contains("duplicate"), "unexpected reason: {reason}");
        }
        other => panic!("expected duplicate VLAN upper binding rejection, got {other:?}"),
    }

    let zero_vlan = candidate(
        r#"[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
bridge_vlan = 10

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vlan_uppers]]
name = "br100.0"
bridge = "br100"
vlan = 0
"#,
    );
    assert!(matches!(
        zero_vlan,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));
}

#[test]
fn managed_netdevs_reject_invalid_vlan_upper_bindings_and_names() {
    let candidate = |body: &str| parse(&format!("{}\n{body}", valid_toml()));

    // vlan above the Linux upper bound: the range check fires before the
    // binding check, so no matching [[evpn_instances]] is needed.
    let vlan_too_high = candidate(
        r#"[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vlan_uppers]]
name = "br100.95"
bridge = "br100"
vlan = 4095
"#,
    );
    match vlan_too_high {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(reason.contains("1..=4094"), "unexpected reason: {reason}");
        }
        other => panic!("expected out-of-range VLAN upper rejection, got {other:?}"),
    }

    // An in-range vlan whose (bridge, vlan) pair does not match any configured
    // EVI binding is rejected: a *wrong* binding, not merely a missing one.
    let mismatched_binding = candidate(
        r#"[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
bridge_vlan = 10

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vlan_uppers]]
name = "br100.20"
bridge = "br100"
vlan = 20
"#,
    );
    match mismatched_binding {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("must match a configured [[evpn_instances]]"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected mismatched EVI binding rejection, got {other:?}"),
    }

    // Names dedup across all managed-netdev classes: a bridge and a VLAN upper
    // sharing a name collide. Bridges validate before VLAN uppers, so the
    // collision is detected on the VLAN upper insert.
    let cross_class_duplicate_name = candidate(
        r#"[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
bridge_vlan = 10

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.bridges]]
name = "shared0"
vlan_filtering = true

[[managed_netdevs.vlan_uppers]]
name = "shared0"
bridge = "br100"
vlan = 10
"#,
    );
    match cross_class_duplicate_name {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(reason.contains("duplicate"), "unexpected reason: {reason}");
        }
        other => panic!("expected cross-class duplicate name rejection, got {other:?}"),
    }

    // An invalid link name (a space is not an allowed ifname character) is
    // rejected by validate_managed_link_name.
    let invalid_name = candidate(
        r#"[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vlan_uppers]]
name = "br100 10"
bridge = "br100"
vlan = 10
"#,
    );
    match invalid_name {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("must contain only ASCII"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected invalid VLAN-upper name rejection, got {other:?}"),
    }
}

#[test]
fn managed_netdevs_reject_invalid_vxlan_fields() {
    let invalid_vni = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 16777216\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ));
    assert!(matches!(
        invalid_vni,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let invalid_dstport = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\ndstport = 0\nbridge = \"br100\"\n",
        valid_toml()
    ));
    assert!(matches!(
        invalid_dstport,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let learning_enabled = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\nlearning = true\n",
        valid_toml()
    ));
    assert!(matches!(
        learning_enabled,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));
}

#[test]
fn managed_netdevs_reject_duplicate_vxlan_vni() {
    let duplicate_vni = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan200\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br200\"\n",
        valid_toml()
    ));
    match duplicate_vni {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("duplicate vni"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected duplicate-vni rejection, got {other:?}"),
    }

    // Distinct VNIs on distinct names load cleanly.
    let distinct_vnis = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan200\"\nvni = 200\nlocal = \"10.0.0.1\"\nbridge = \"br200\"\n",
        valid_toml()
    ));
    assert!(distinct_vnis.is_ok(), "got {distinct_vnis:?}");
}

#[test]
fn managed_netdevs_reject_fixed_vxlan_vni_colliding_with_svd_binding() {
    let collision = parse(&format!(
        "{}\n[[evpn_instances]]\nvni = 100\nrd = \"10.0.0.100:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\nbridge = \"br100\"\nbridge_vlan = 10\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.svd_vxlans]]\nname = \"vxlan-svd\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ));
    match collision {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("fixed-VNI") && reason.contains("SVD"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected fixed-vxlan/svd VNI collision rejection, got {other:?}"),
    }
}

#[test]
fn managed_netdevs_reject_svd_binding_same_vlan_conflicting_vnis() {
    let conflict = parse(&format!(
        "{}\n[[evpn_instances]]\nvni = 100\nrd = \"10.0.0.100:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\nbridge = \"br100\"\nbridge_vlan = 10\n\n[[evpn_instances]]\nvni = 200\nrd = \"10.0.0.100:200\"\nroute_targets = [\"65000:200\"]\nlocal_vtep_ip = \"10.0.0.100\"\nbridge = \"br100\"\nbridge_vlan = 10\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.svd_vxlans]]\nname = \"vxlan-svd\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ));
    match conflict {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("conflicting"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected SVD bridge_vlan VNI conflict rejection, got {other:?}"),
    }
}

#[test]
fn managed_netdevs_accept_svd_binding_distinct_vlans() {
    let config = parse(&format!(
        "{}\n[[evpn_instances]]\nvni = 100\nrd = \"10.0.0.100:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\nbridge = \"br100\"\nbridge_vlan = 10\n\n[[evpn_instances]]\nvni = 200\nrd = \"10.0.0.100:200\"\nroute_targets = [\"65000:200\"]\nlocal_vtep_ip = \"10.0.0.100\"\nbridge = \"br100\"\nbridge_vlan = 20\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.svd_vxlans]]\nname = \"vxlan-svd\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
        valid_toml()
    ))
    .unwrap();
    let table = config.resolve_managed_netdevs().unwrap();
    let svd_vxlan = table.svd_vxlan("vxlan-svd").unwrap();
    assert_eq!(svd_vxlan.spec.bindings.len(), 2);
    let mapped: std::collections::BTreeMap<u16, u32> = svd_vxlan
        .spec
        .bindings
        .iter()
        .map(|b| (b.bridge_vlan, b.vni))
        .collect();
    assert_eq!(mapped.get(&10), Some(&100));
    assert_eq!(mapped.get(&20), Some(&200));
}

#[test]
fn managed_netdevs_reject_invalid_vrf_and_l3vxlan_fields() {
    let zero_table = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 0\n",
        valid_toml()
    ));
    assert!(matches!(
        zero_table,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let duplicate_table = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\n\n[[managed_netdevs.vrfs]]\nname = \"vrf200\"\ntable_id = 5000\n",
        valid_toml()
    ));
    assert!(matches!(
        duplicate_table,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let duplicate_l3_vni = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan200\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf200\"\nrouter_mac = \"02:00:00:00:00:02\"\n",
        valid_toml()
    ));
    assert!(matches!(
        duplicate_l3_vni,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let learning_enabled = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\nlearning = true\n",
        valid_toml()
    ));
    assert!(matches!(
        learning_enabled,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));

    let multicast_router_mac = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"01:00:5e:00:00:01\"\n",
        valid_toml()
    ));
    assert!(matches!(
        multicast_router_mac,
        Err(ConfigError::InvalidManagedNetdev { .. })
    ));
}

#[test]
fn managed_netdevs_reject_reserved_vrf_table_id() {
    for id in [252, 253, 254, 255] {
        let reserved = parse(&format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = {id}\n",
            valid_toml()
        ));
        match reserved {
            Err(ConfigError::InvalidManagedNetdev { reason }) => {
                assert!(
                    reason.contains("reserved"),
                    "unexpected reason for table_id {id}: {reason}"
                );
            }
            other => panic!("expected reserved-table rejection for {id}, got {other:?}"),
        }
    }

    // A non-reserved table_id still loads.
    let ok = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\n",
        valid_toml()
    ));
    assert!(ok.is_ok(), "got {ok:?}");
}

#[test]
fn managed_netdevs_reject_vrf_table_id_colliding_with_fib_table() {
    let collision = parse(&format!(
        "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 5000\nmetric = 200\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\n",
        valid_toml()
    ));
    match collision {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(reason.contains("fib_tables"), "unexpected reason: {reason}");
        }
        other => panic!("expected vrf/fib_tables collision rejection, got {other:?}"),
    }

    // Distinct table_ids load cleanly.
    let ok = parse(&format!(
        "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\n",
        valid_toml()
    ));
    assert!(ok.is_ok(), "got {ok:?}");
}

#[test]
fn managed_netdevs_reject_l3vxlan_vni_colliding_with_vxlan_vni() {
    let collision = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 6000\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\n",
        valid_toml()
    ));
    match collision {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("L3VNI") && reason.contains("L2VNI"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected l3vxlan/vxlan VNI collision rejection, got {other:?}"),
    }

    // Distinct L2/L3 VNIs load cleanly.
    let ok = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 6000\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\n",
        valid_toml()
    ));
    assert!(ok.is_ok(), "got {ok:?}");
}

#[test]
fn managed_netdevs_reject_l3vxlan_without_managed_vrf_reference() {
    let missing_vrf = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\n",
        valid_toml()
    ));
    match missing_vrf {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("must reference a configured [[managed_netdevs.vrfs]] row"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected missing managed VRF reference rejection, got {other:?}"),
    }
}

#[test]
fn managed_netdevs_reject_ip_vrf_managed_identity_mismatch() {
    let candidate = |vrf_table_id: u32, l3vni: u32, l3_local: &str, router_mac: &str| {
        parse(&format!(
            r#"{}
[[evpn_ip_vrfs]]
name = "blue"
vni = 5000
rd = "10.0.0.1:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf100"
l3vxlan_device = "l3vxlan5000"
table_id = 5000

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vrfs]]
name = "vrf100"
table_id = {vrf_table_id}

[[managed_netdevs.l3vxlans]]
name = "l3vxlan5000"
vni = {l3vni}
local = "{l3_local}"
vrf = "vrf100"
router_mac = "{router_mac}"
"#,
            valid_toml()
        ))
    };

    for (case, result, expected) in [
        (
            "vrf table",
            candidate(5001, 5000, "10.0.0.1", "02:00:00:00:00:01"),
            "table_id",
        ),
        (
            "l3vni",
            candidate(5000, 5001, "10.0.0.1", "02:00:00:00:00:01"),
            "vni",
        ),
        (
            "local",
            candidate(5000, 5000, "10.0.0.2", "02:00:00:00:00:01"),
            "local",
        ),
        (
            "router_mac",
            candidate(5000, 5000, "10.0.0.1", "02:00:00:00:00:02"),
            "router_mac",
        ),
    ] {
        match result {
            Err(ConfigError::InvalidManagedNetdev { reason }) => {
                assert!(
                    reason.contains(expected),
                    "unexpected {case} reason: {reason}"
                );
            }
            other => panic!("expected {case} mismatch rejection, got {other:?}"),
        }
    }

    let ok = candidate(5000, 5000, "10.0.0.1", "02:00:00:00:00:01");
    assert!(ok.is_ok(), "got {ok:?}");
}

#[test]
fn managed_netdevs_reject_ip_vrf_l3vxlan_vrf_mismatch() {
    // Two managed VRFs; the IP-VRF expects `vrf-blue` but the managed
    // L3VXLAN it binds is enslaved to `vrf-green`. vni/local/router_mac
    // and the `vrf-blue` table_id all match the IP-VRF, so the only
    // remaining divergence is the VRF the L3VXLAN attaches to — without
    // this check the lifecycle enslaves to the wrong VRF and IP-VRF
    // readiness (master == vrf_device) can never reach Ready.
    let candidate = |l3vxlan_vrf: &str| {
        parse(&format!(
            r#"{}
[[evpn_ip_vrfs]]
name = "blue"
vni = 5000
rd = "10.0.0.1:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "l3vxlan5000"
table_id = 5000

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vrfs]]
name = "vrf-blue"
table_id = 5000

[[managed_netdevs.vrfs]]
name = "vrf-green"
table_id = 6000

[[managed_netdevs.l3vxlans]]
name = "l3vxlan5000"
vni = 5000
local = "10.0.0.1"
vrf = "{l3vxlan_vrf}"
router_mac = "02:00:00:00:00:01"
"#,
            valid_toml()
        ))
    };

    match candidate("vrf-green") {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("vrf") && reason.contains("vrf_device"),
                "unexpected vrf-mismatch reason: {reason}"
            );
        }
        other => panic!("expected L3VXLAN vrf/vrf_device mismatch rejection, got {other:?}"),
    }

    let ok = candidate("vrf-blue");
    assert!(ok.is_ok(), "matching L3VXLAN vrf should load, got {ok:?}");
}

#[test]
fn managed_netdevs_valid_multi_class_config_loads() {
    let config = parse(&format!(
        "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = true\n\n[[managed_netdevs.vxlans]]\nname = \"vxlan100\"\nvni = 100\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n\n[[managed_netdevs.vrfs]]\nname = \"vrf-blue\"\ntable_id = 5000\n\n[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan5000\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf-blue\"\nrouter_mac = \"02:00:00:00:00:01\"\n",
        valid_toml()
    ))
    .expect("valid multi-class managed-netdev config should load");
    assert_eq!(config.managed_netdevs.bridges.len(), 1);
    assert_eq!(config.managed_netdevs.vxlans.len(), 1);
    assert_eq!(config.managed_netdevs.vrfs.len(), 1);
    assert_eq!(config.managed_netdevs.l3vxlans.len(), 1);
}

#[test]
fn managed_netdevs_diff_marks_restart_required() {
    let old = parse(valid_toml()).unwrap();
    let new = parse(&format!(
        "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = false\n",
        valid_toml()
    ))
    .unwrap();

    let diff = diff_config(&old, &new);
    assert!(diff.managed_netdevs_changed);
    assert!(diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(json["restart_required"]["managed_netdevs_changed"], true);
    let text = format_config_diff(&diff);
    assert!(text.contains("[managed_netdevs] changed"));
}

#[test]
fn evpn_ip_vrf_rejects_fib_table_id_collision() {
    // Reject shared tables even when the configured metric differs
    // from the one Linux assigns to Type-5 routes.
    let toml = format!(
        r#"{}
[[fib_tables]]
name = "edge"
table_id = 100
metric = 200

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.1:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "l3vxlan5000"
table_id = 100
"#,
        valid_toml()
    );
    match parse(&toml) {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("collides with a [[fib_tables]] table_id")
                    && reason.contains("tenant-blue")
                    && reason.contains("100"),
                "unexpected collision reason: {reason}"
            );
        }
        other => panic!("expected fib table_id collision rejection, got {other:?}"),
    }

    // A distinct IP-VRF table_id loads (replace the evpn_ip_vrfs row only).
    let toml = toml.replace(
        "vrf_device = \"vrf-blue\"\nl3vxlan_device = \"l3vxlan5000\"\ntable_id = 100",
        "vrf_device = \"vrf-blue\"\nl3vxlan_device = \"l3vxlan5000\"\ntable_id = 5000",
    );
    let config =
        parse(&toml).unwrap_or_else(|error| panic!("a distinct table_id must load: {error}"));
    assert_eq!(config.evpn_ip_vrfs[0].table_id, 5000);
    assert_eq!(config.fib_tables[0].table_id, 100);
}

#[test]
fn evpn_ip_vrf_managed_binding_keeps_fib_collision_behavior() {
    // A managed VRF whose table_id collides with a [[fib_tables]] table
    // still fails on the managed-VRF check, and the IP-VRF bound to that
    // VRF keeps today's behavior (rejected through the same shared
    // table-space, with the managed-VRF diagnostic).
    let toml = format!(
        r#"{}
[[fib_tables]]
name = "edge"
table_id = 100
metric = 200

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.1:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "l3vxlan5000"
table_id = 100

[managed_netdevs]
owner_token = "leaf-1"

[[managed_netdevs.vrfs]]
name = "vrf-blue"
table_id = 100
"#,
        valid_toml()
    );
    match parse(&toml) {
        Err(ConfigError::InvalidManagedNetdev { reason }) => {
            assert!(
                reason.contains("managed VRF \"vrf-blue\": table_id 100 collides"),
                "unexpected managed-VRF collision reason: {reason}"
            );
        }
        other => panic!("expected managed-VRF collision rejection, got {other:?}"),
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of config section validation refusals"
)]
fn uncovered_config_section_refusals_name_field_and_fix() {
    for (body, expected) in [
        (
            "name = \"\"\ntable_id = 1000\nmetric = 200",
            "name must not be empty",
        ),
        (
            "name = \"1edge\"\ntable_id = 1000\nmetric = 200",
            "name \"1edge\": must match ^[a-zA-Z][a-zA-Z0-9_-]*$",
        ),
        (
            "name = \"edge\"\ntable_id = 1000\nmetric = 200\nfamilies = []",
            "families must not be empty",
        ),
        (
            "name = \"edge\"\ntable_id = 1000\nmetric = 200\nfamilies = [\"ipv4_unicast\", \"ipv4_unicast\"]",
            "duplicate family \"ipv4_unicast\"",
        ),
    ] {
        let toml = format!("{}\n[[fib_tables]]\n{body}\n", valid_toml());
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidFibTable { reason } = err else {
            panic!("expected InvalidFibTable, got {err}");
        };
        assert!(
            reason.contains(expected),
            "expected {expected:?} in {reason:?}"
        );
    }

    let toml = format!("{}\n[[bfd_profiles]]\nname = \"\"\n", valid_toml());
    let err = parse(&toml).unwrap_err();
    let ConfigError::InvalidBfd { reason } = err else {
        panic!("expected InvalidBfd, got {err}");
    };
    assert_eq!(reason, "bfd_profiles[0].name must not be empty");

    for (rows, expected) in [
        (
            concat!(
                "[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = false\n",
                "[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = false\n",
            ),
            "duplicate managed bridge name \"br100\"",
        ),
        (
            "[[managed_netdevs.svd_vxlans]]\nname = \"svd\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\nlearning = true\n",
            "learning=true is unsupported",
        ),
        (
            "[[managed_netdevs.svd_vxlans]]\nname = \"svd\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
            "must match at least one [[evpn_instances]] row with bridge_vlan",
        ),
        (
            concat!(
                "[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5000\n",
                "[[managed_netdevs.vrfs]]\nname = \"vrf100\"\ntable_id = 5001\n",
            ),
            "duplicate managed netdev name \"vrf100\"",
        ),
        (
            concat!(
                "[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5000\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:01\"\n",
                "[[managed_netdevs.l3vxlans]]\nname = \"l3vxlan100\"\nvni = 5001\nlocal = \"10.0.0.1\"\nvrf = \"vrf100\"\nrouter_mac = \"02:00:00:00:00:02\"\n",
            ),
            "duplicate managed netdev name \"l3vxlan100\"",
        ),
        (
            "[[managed_netdevs.bridges]]\nname = \"\"\nvlan_filtering = false\n",
            "managed netdev name must not be empty",
        ),
        (
            "[[managed_netdevs.bridges]]\nname = \"..\"\nvlan_filtering = false\n",
            "managed netdev name \"..\" is reserved",
        ),
        (
            "[[managed_netdevs.bridges]]\nname = \"sixteenchars0000\"\nvlan_filtering = false\n",
            "Linux ifname maximum is 15",
        ),
    ] {
        let toml = format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf-1\"\n{rows}",
            valid_toml()
        );
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidManagedNetdev { reason } = err else {
            panic!("expected InvalidManagedNetdev, got {err}");
        };
        assert!(
            reason.contains(expected),
            "expected {expected:?} in {reason:?}"
        );
    }

    for (rows, expected) in [
        (
            concat!(
                "[[managed_netdevs.svd_vxlans]]\nname = \"svd-a\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
                "[[managed_netdevs.svd_vxlans]]\nname = \"svd-a\"\nlocal = \"10.0.0.1\"\nbridge = \"br200\"\n",
            ),
            "duplicate managed netdev name \"svd-a\"",
        ),
        (
            concat!(
                "[[managed_netdevs.svd_vxlans]]\nname = \"svd-a\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
                "[[managed_netdevs.svd_vxlans]]\nname = \"svd-b\"\nlocal = \"10.0.0.1\"\nbridge = \"br100\"\n",
            ),
            "duplicate bridge \"br100\"",
        ),
    ] {
        let toml = format!(
            "{}\n[[evpn_instances]]\nvni = 100\nrd = \"10.0.0.100:100\"\n\
             route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\
             bridge = \"br100\"\nbridge_vlan = 10\n\n\
             [managed_netdevs]\nowner_token = \"leaf-1\"\n{rows}",
            valid_toml()
        );
        let err = parse(&toml).unwrap_err();
        let ConfigError::InvalidManagedNetdev { reason } = err else {
            panic!("expected InvalidManagedNetdev, got {err}");
        };
        assert!(
            reason.contains(expected),
            "expected {expected:?} in {reason:?}"
        );
    }

    let long_owner = "a".repeat(64);
    let toml = format!(
        "{}\n[managed_netdevs]\nowner_token = {long_owner:?}\n\n[[managed_netdevs.bridges]]\nname = \"br100\"\nvlan_filtering = false\n",
        valid_toml()
    );
    let err = parse(&toml).unwrap_err();
    let ConfigError::InvalidManagedNetdev { reason } = err else {
        panic!("expected InvalidManagedNetdev, got {err}");
    };
    assert!(
        reason.contains("managed_netdevs.owner_token is 64 bytes; maximum is 63"),
        "{reason}"
    );
}

#[test]
fn bfd_catalog_disabled_and_interface_only_neighbors_are_users() {
    let live = parse(&format!(
        r#"{}
[[bfd_profiles]]
name = "used"
[[neighbors]]
address = "10.0.0.7"
remote_asn = 65007
bfd = {{ profile = "used", enabled = false }}
[[neighbors]]
interface = "swp7"
remote_asn = "external"
bfd = {{ profile = "used" }}
"#,
        valid_toml()
    ))
    .unwrap();
    let mut next = live.clone();
    next.bfd_profiles[0].multiplier += 1;
    let text = super::format_config_diff(&diff_config(&live, &next));
    assert!(text.contains("swp7") && text.contains("10.0.0.7"), "{text}");
}

/// A profile loses its last user in the same reload: the next reload applies
/// its edit. With a user left, it waits for a restart.
#[test]
fn bfd_catalog_last_user_leaving_asks_for_another_reload() {
    let live = bfd_reload_config();
    let mut next = live.clone();
    next.bfd_profiles[0].multiplier += 1;
    next.peer_groups.get_mut("rrc").unwrap().bfd = None;
    let diff = diff_config(&live, &next);
    let text = super::format_config_diff(&diff);
    assert!(
        text.contains("Reload again") && text.contains("\"fast\""),
        "{text}"
    );
    assert!(!text.contains("Restart-required"), "{text}");
    assert!(!text.contains("restart required"), "{text}");
    assert!(!diff.has_restart_required_changes());
    let json = super::config_diff_json_value(&diff);
    assert_eq!(
        json["reload_again"]["bfd_profiles"]["fast"],
        serde_json::json!(["neighbor 10.0.0.3", "peer group \"rrc\""])
    );
    assert_eq!(json["restart_required"]["bfd_changed"], false);
    let class = classify_config_transaction_v1(&diff);
    assert!(!class.is_committable());
    assert_eq!(class.restart_required_sections, Vec::<String>::new());

    next.neighbors[0].bfd = live.peer_groups["rrc"].bfd.clone();
    let diff = diff_config(&live, &next);
    assert!(diff.has_restart_required_changes());
    assert!(!super::format_config_diff(&diff).contains("Reload again"));
}

#[test]
fn refused_detach_does_not_promise_a_second_reload() {
    let live = bfd_reload_config();
    let mut next = live.clone();
    next.bfd_profiles[0].multiplier += 1;
    next.peer_groups.get_mut("rrc").unwrap().bfd = None;
    next.global.honor_graceful_shutdown = !next.global.honor_graceful_shutdown;
    let diff = diff_config(&live, &next);
    assert!(diff.sighup_route.describe().contains("rejected"));
    assert!(
        super::config_diff_json_value(&diff)
            .get("reload_again")
            .is_none()
    );
    assert!(!super::format_config_diff(&diff).contains("Reload again"));
}

#[test]
fn bfd_catalog_refused_mixed_reload_names_the_profile() {
    let live = bfd_reload_config();
    let mut next = live.clone();
    next.global.honor_graceful_shutdown = !next.global.honor_graceful_shutdown;
    let mut new = next.bfd_profiles[0].clone();
    new.name = "new".into();
    next.bfd_profiles.push(new);
    let route = diff_config(&live, &next).sighup_route.describe();
    assert!(
        route.contains("rejected")
            && route.contains("[[bfd_profiles]] \"new\" (reload this edit first)"),
        "{route}"
    );
}

// ---------------------------------------------------------------------------
// `[[fib_tables]].policy` — decision-only `.rpol` policy binding.
// ---------------------------------------------------------------------------

const FIB_POLICY_ALLOW: &str = r"
prefix-set edge { 10.0.0.0/8 le 32 }

policy select-edge {
    term inside { if route.prefix in edge { accept } }
    term rest { reject }
}
";

fn fib_policy_config_dir(
    rpol_source: &str,
    policy: Option<&str>,
    extra: &str,
) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("policies")).expect("mkdir");
    fs::write(dir.path().join("policies/core.rpol"), rpol_source).expect("write rpol");
    let policy_line = policy.map_or_else(String::new, |name| format!("policy = {name:?}\n"));
    let toml = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["policies/core.rpol"]
{extra}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast"]
{policy_line}
"#
    );
    fs::write(
        dir.path().join("config.toml"),
        tier_authorized_uds_test_config(&toml),
    )
    .expect("write config");
    dir
}

fn fib_prefix_ctx(prefix: &str) -> rustbgpd_policy::RouteContext<'static> {
    let mut ctx = origin_ctx(64500);
    let (addr, len) = prefix.split_once('/').expect("prefix has length");
    ctx.prefix = Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        addr.parse().expect("ipv4 address"),
        len.parse().expect("prefix length"),
    )));
    ctx
}

#[test]
fn fib_tables_policy_resolves_named_set_and_decides() {
    let dir = fib_policy_config_dir(FIB_POLICY_ALLOW, Some("select-edge"), "");
    let config = load_dir(&dir).expect("config with a decision-only policy loads");
    assert_eq!(config.fib_tables[0].policy.as_deref(), Some("select-edge"));
    let chain = config
        .fib_policy("edge", "select-edge")
        .expect("policy resolves");
    assert_eq!(
        chain.evaluate(&fib_prefix_ctx("10.1.0.0/16")).action,
        rustbgpd_policy::PolicyAction::Permit
    );
    assert_eq!(
        chain.evaluate(&fib_prefix_ctx("192.0.2.0/24")).action,
        rustbgpd_policy::PolicyAction::Deny
    );

    let no_policy = fib_policy_config_dir(FIB_POLICY_ALLOW, None, "");
    let config = load_dir(&no_policy).expect("config without policy loads");
    assert_eq!(config.fib_tables[0].policy, None);
}

/// One edit that both loads a policy file and uses it in a table is refused.
/// The answer must name the order of the two reloads that do work.
#[test]
fn fib_tables_policy_refused_mixed_reload_names_the_order() {
    const OTHER: &str = "policy other { term all { accept } }";
    // One directory for all: a policy file that moves is a policy change.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("policies")).unwrap();
    let load = |rpol: &str, policy| {
        let edit = fib_policy_config_dir(rpol, policy, "");
        for file in ["policies/core.rpol", "config.toml"] {
            fs::copy(edit.path().join(file), dir.path().join(file)).unwrap();
        }
        load_dir(&dir).unwrap()
    };
    let both = format!("{FIB_POLICY_ALLOW}\n{OTHER}");
    let add = "load policy \"select-edge\" first, then name it in [[fib_tables]]";
    let remove = "take policy \"other\" out of [[fib_tables]] first, then remove it";
    for (old, new, expected) in [
        (
            load(OTHER, None),
            load(&both, Some("select-edge")),
            vec![add],
        ),
        (
            load(&both, Some("other")),
            load(FIB_POLICY_ALLOW, None),
            vec![remove],
        ),
        (
            load(OTHER, Some("other")),
            load(FIB_POLICY_ALLOW, Some("select-edge")),
            vec![add, remove],
        ),
    ] {
        let SighupReloadRoute::Rejected { reasons } = diff_config(&old, &new).sighup_route else {
            panic!("the mixed reload was accepted");
        };
        assert_eq!(reasons[0], "[[fib_tables]]");
        assert_eq!(reasons[1..], expected);
    }
    // Each step alone is accepted.
    for (old, new) in [
        ((OTHER, None), (&*both, None)),
        ((&both, None), (&both, Some("select-edge"))),
        ((&both, Some("other")), (&both, None)),
        ((&both, None), (OTHER, None)),
    ] {
        let (old, new) = (load(old.0, old.1), load(new.0, new.1));
        let route = diff_config(&old, &new).sighup_route;
        assert!(
            !matches!(route, SighupReloadRoute::Rejected { .. }),
            "{route:?}"
        );
    }
}

#[test]
fn fib_tables_policy_rejects_unknown_toml_call_and_mutating_policies() {
    const RPOL: &str = r"
prefix-set edge { 10.0.0.0/8 le 32 }

policy okay { term inside { if route.prefix in edge { accept } } term rest { reject } }
policy mut-set { term t { set med 5; accept } }
policy mut-community { term t { add community 65000:1; accept } }
policy mut-remove { term t { remove community 65000:1; accept } }
policy mut-prepend { term t { prepend as self 1; accept } }
policy takes(s: prefix-set) { term inside { if route.prefix in s { accept } } term rest { reject } }
";
    const EXTRA: &str = "[policy.definitions.toml-only]\ndefault_action = \"permit\"\n";

    let dir = fib_policy_config_dir(RPOL, Some("okay"), EXTRA);
    let config = load_dir(&dir).expect("named .rpol policy loads");
    assert!(config.fib_policy("edge", "okay").is_ok());

    for (name, needle) in [
        ("missing-fib", "not defined"),
        ("toml-only", "TOML [policy.definitions]"),
        ("takes", "parameterless"),
        ("takes(edge)", "bare named"),
        ("mut-set", "changes route attributes"),
        ("mut-community", "changes route attributes"),
        ("mut-remove", "changes route attributes"),
        ("mut-prepend", "changes route attributes"),
    ] {
        let dir = fib_policy_config_dir(RPOL, Some(name), EXTRA);
        let error = load_dir(&dir).expect_err("invalid FIB policy must fail validation");
        assert!(
            error.contains(needle) && error.contains(name.split('(').next().unwrap()),
            "policy {name:?}: expected {needle:?} in error, got:\n{error}"
        );
        if name == "missing-fib" {
            assert!(error.contains("fib_tables[edge].policy"), "{error}");
        }
    }

    // `rbgp config check` renders the same validation error with the policy line.
    let dir = fib_policy_config_dir(RPOL, Some("missing-fib"), "");
    let error = load_dir(&dir).expect_err("unknown policy must fail validation");
    assert!(
        error.contains("missing-fib") && error.contains("policy = \"missing-fib\""),
        "{error}"
    );
}
