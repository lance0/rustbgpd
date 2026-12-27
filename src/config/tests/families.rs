use super::*;

fn assert_gr_reason(toml: &str, expected: &str) {
    let err = parse(toml).unwrap_err();
    match err {
        ConfigError::InvalidGrConfig { reason } => assert_eq!(reason, expected),
        other => panic!("expected InvalidGrConfig, got {other:?}"),
    }
}

fn peer_group_gr_toml(gr_fields: &str) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.rr]
{gr_fields}
"#
    )
}

#[test]
fn neighbor_gr_timer_failures_preserve_exact_reasons() {
    let cases = [
        (
            "gr_restart_time = 4096",
            "gr_restart_time 4096 exceeds 4095 (12-bit max)",
        ),
        (
            "gr_restart_time = 0",
            "gr_restart_time must be > 0 when graceful_restart is enabled",
        ),
        (
            "gr_peer_restart_time_max = 0",
            "gr_peer_restart_time_max must be > 0",
        ),
        (
            "gr_peer_restart_time_max = 4096",
            "gr_peer_restart_time_max 4096 exceeds 4095 (12-bit max)",
        ),
        (
            "gr_stale_routes_time = 0",
            "gr_stale_routes_time must be > 0",
        ),
        (
            "gr_stale_routes_time = 3601",
            "gr_stale_routes_time 3601 exceeds 3600 (1 hour max)",
        ),
        (
            "llgr_stale_time = 16777216",
            "llgr_stale_time 16777216 exceeds 16777215 (24-bit max)",
        ),
    ];

    for (fields, expected) in cases {
        assert_gr_reason(&gr_toml(fields), expected);
    }
}

#[test]
fn peer_group_gr_timer_failures_preserve_exact_reasons() {
    let cases = [
        (
            "gr_restart_time = 4096",
            "gr_restart_time 4096 exceeds 4095 (12-bit max)",
        ),
        (
            "gr_restart_time = 0",
            "gr_restart_time must be > 0 when graceful_restart is enabled",
        ),
        (
            "gr_peer_restart_time_max = 0",
            "gr_peer_restart_time_max must be > 0",
        ),
        (
            "gr_peer_restart_time_max = 4096",
            "gr_peer_restart_time_max 4096 exceeds 4095 (12-bit max)",
        ),
        (
            "gr_stale_routes_time = 0",
            "gr_stale_routes_time must be > 0",
        ),
        (
            "gr_stale_routes_time = 3601",
            "gr_stale_routes_time 3601 exceeds 3600 (1 hour max)",
        ),
        (
            "llgr_stale_time = 16777216",
            "llgr_stale_time 16777216 exceeds 16777215 (24-bit max)",
        ),
    ];

    for (fields, expected) in cases {
        assert_gr_reason(
            &peer_group_gr_toml(fields),
            &format!("peer_group \"rr\": {expected}"),
        );
    }
}

#[test]
fn gr_timer_validation_preserves_observable_error_order() {
    let cases = [
        (
            r"graceful_restart = true
gr_restart_time = 4096
gr_peer_restart_time_max = 0
gr_stale_routes_time = 1
llgr_stale_time = 0",
            "gr_restart_time 4096 exceeds 4095 (12-bit max)",
        ),
        (
            r"graceful_restart = true
gr_restart_time = 0
gr_peer_restart_time_max = 0
gr_stale_routes_time = 1
llgr_stale_time = 0",
            "gr_restart_time must be > 0 when graceful_restart is enabled",
        ),
        (
            r"graceful_restart = true
gr_restart_time = 120
gr_peer_restart_time_max = 0
gr_stale_routes_time = 0
llgr_stale_time = 0",
            "gr_peer_restart_time_max must be > 0",
        ),
        (
            r"graceful_restart = true
gr_restart_time = 120
gr_peer_restart_time_max = 4096
gr_stale_routes_time = 0
llgr_stale_time = 0",
            "gr_peer_restart_time_max 4096 exceeds 4095 (12-bit max)",
        ),
        (
            r"graceful_restart = true
gr_restart_time = 120
gr_peer_restart_time_max = 4095
gr_stale_routes_time = 0
llgr_stale_time = 16777216",
            "gr_stale_routes_time must be > 0",
        ),
        (
            r"graceful_restart = true
gr_restart_time = 120
gr_peer_restart_time_max = 4095
gr_stale_routes_time = 3601
llgr_stale_time = 16777216",
            "gr_stale_routes_time 3601 exceeds 3600 (1 hour max)",
        ),
    ];

    for (fields, expected) in cases {
        assert_gr_reason(&gr_toml(fields), expected);
    }
}

#[test]
fn neighbor_enabled_override_rejects_disabled_group_zero_restart_time() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.rr]
graceful_restart = false
gr_restart_time = 0

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rr"
graceful_restart = true
"#;
    assert_gr_reason(
        toml,
        "gr_restart_time must be > 0 when graceful_restart is enabled",
    );
}

#[test]
fn neighbor_disabled_zero_restart_time_overrides_enabled_group() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.rr]
graceful_restart = true
gr_restart_time = 120

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rr"
graceful_restart = false
gr_restart_time = 0
"#;
    assert!(parse(toml).is_ok());
}

#[test]
fn gr_timer_valid_boundaries_are_accepted() {
    let cases = [
        "gr_restart_time = 4095",
        "graceful_restart = false\ngr_restart_time = 0",
        "gr_peer_restart_time_max = 1",
        "gr_peer_restart_time_max = 4095",
        "gr_stale_routes_time = 1",
        "gr_stale_routes_time = 3600",
        "llgr_stale_time = 16777215",
    ];

    for fields in cases {
        assert!(parse(&gr_toml(fields)).is_ok(), "rejected {fields:?}");
    }
}

#[test]
fn gr_peer_restart_time_max_neighbor_overrides_peer_group() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.rr]
gr_peer_restart_time_max = 900

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rr"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rr"
gr_peer_restart_time_max = 300
"#;
    let config = parse(toml).unwrap();

    // Load-bearing: removing group fallback makes the first value 4095;
    // making the group outrank the neighbor makes the second value 900.
    assert_eq!(
        config
            .resolve_neighbor(&config.neighbors[0])
            .unwrap()
            .transport_config
            .gr_peer_restart_time_max,
        900
    );
    assert_eq!(
        config
            .resolve_neighbor(&config.neighbors[1])
            .unwrap()
            .transport_config
            .gr_peer_restart_time_max,
        300
    );
}

#[test]
fn duplicate_families_deduplicated() {
    let toml =
        gr_toml(r#"families = ["ipv4_unicast", "ipv4_unicast", "ipv6_unicast", "ipv6_unicast"]"#);
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.families.len(), 2);
}

#[test]
fn bgpls_families_parse_to_linkstate_afi_safis() {
    let toml = gr_toml(r#"families = ["linkstate", "linkstate_vpn"]"#);
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.peer.families,
        vec![(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)]
    );
}

#[test]
fn l3vpn_families_parse_to_mpls_vpn_afi_safis() {
    let toml = gr_toml(r#"families = ["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"]"#);
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.peer.families,
        vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)]
    );
}

#[test]
fn vpn_flowspec_families_require_explicit_enablement() {
    for (families, expected) in [
        (
            r#"["l3vpn_ipv4_flowspec"]"#,
            vec![(Afi::Ipv4, Safi::FlowSpecVpn)],
        ),
        (
            r#"["l3vpn_ipv6_flowspec"]"#,
            vec![(Afi::Ipv6, Safi::FlowSpecVpn)],
        ),
        (
            r#"["l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec"]"#,
            vec![
                (Afi::Ipv4, Safi::FlowSpecVpn),
                (Afi::Ipv6, Safi::FlowSpecVpn),
            ],
        ),
    ] {
        let config = parse(&gr_toml(&format!(
            "families = {families}\nrequired_families = {families}"
        )))
        .unwrap();
        let peers = config.to_peer_configs().unwrap();
        assert_eq!(peers[0].0.peer.families, expected);
        assert_eq!(peers[0].0.peer.required_families, expected);
    }

    let config = parse(&gr_toml("")).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.families, [(Afi::Ipv4, Safi::Unicast)]);
    assert_eq!(peers[0].0.peer.required_families.len(), 0);
}

#[test]
fn vpn_flowspec_required_family_is_checked_after_group_inheritance() {
    let source = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.vpn]
families = ["l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec"]
required_families = ["l3vpn_ipv6_flowspec"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
peer_group = "vpn"
"#;
    let config = parse(source).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.peer.families,
        [
            (Afi::Ipv4, Safi::FlowSpecVpn),
            (Afi::Ipv6, Safi::FlowSpecVpn)
        ]
    );
    assert_eq!(
        peers[0].0.peer.required_families,
        [(Afi::Ipv6, Safi::FlowSpecVpn)]
    );

    let missing = format!("{source}families = [\"l3vpn_ipv4_flowspec\"]\n");
    let err = parse(&missing).unwrap_err();
    assert!(err.to_string().contains("required_families"), "{err}");
}

#[test]
fn labeled_families_parse_to_labeled_unicast_afi_safis() {
    let toml = gr_toml(r#"families = ["ipv4_labeled_unicast", "ipv6_labeled_unicast"]"#);
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.peer.families,
        vec![
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast)
        ]
    );
}

#[test]
fn rtc_family_parses_to_ipv4_rt_constrain() {
    let toml = gr_toml(r#"families = ["l3vpn_ipv4_unicast", "rtc"]"#);
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.peer.families,
        vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)]
    );
}

#[test]
fn add_path_config_receive_enabled() {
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

[neighbors.add_path]
receive = true
receive_max = 3
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.add_path_receive);
    assert_eq!(peers[0].0.peer.paths_limit_receive_max, 3);
}

#[test]
fn add_path_config_defaults_to_disabled() {
    let config = parse(valid_toml()).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(!peers[0].0.peer.add_path_receive);
}

#[test]
fn add_path_config_send_enabled() {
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

[neighbors.add_path]
send = true
send_max = 4
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.add_path_send);
    assert_eq!(peers[0].0.peer.add_path_send_max, 4);
}

#[test]
fn add_path_config_send_and_receive() {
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

[neighbors.add_path]
receive = true
send = true
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.add_path_receive);
    assert!(peers[0].0.peer.add_path_send);
    // No send_max → defaults to 0 (unlimited at transport layer)
    assert_eq!(peers[0].0.peer.add_path_send_max, 0);
}

#[test]
fn add_path_config_send_defaults_to_disabled() {
    let config = parse(valid_toml()).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(!peers[0].0.peer.add_path_send);
    assert_eq!(peers[0].0.peer.add_path_send_max, 0);
}

#[test]
fn prefix_orf_receive_enabled_on_neighbor() {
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
prefix_orf_receive = true
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.prefix_orf_receive);
}

#[test]
fn prefix_orf_receive_defaults_to_disabled() {
    let config = parse(valid_toml()).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(!peers[0].0.peer.prefix_orf_receive);
}

#[test]
fn prefix_orf_receive_inherited_from_peer_group() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.clients]
prefix_orf_receive = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "clients"
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.prefix_orf_receive);
}

#[test]
fn disable_ipv4_unicast_enabled_on_neighbor() {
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
families = ["ipv6_unicast"]
disable_ipv4_unicast = true
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.disable_ipv4_unicast);
}

#[test]
fn disable_ipv4_unicast_defaults_to_disabled() {
    let config = parse(valid_toml()).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(!peers[0].0.peer.disable_ipv4_unicast);
}

#[test]
fn disable_ipv4_unicast_inherited_from_peer_group() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.fabric]
families = ["ipv6_unicast"]
disable_ipv4_unicast = true

[[neighbors]]
address = "fd00::2"
remote_asn = 65002
peer_group = "fabric"
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.disable_ipv4_unicast);
}

#[test]
fn disable_ipv4_unicast_neighbor_overrides_group() {
    // Option<bool> resolution: an explicit neighbor `false` wins over the
    // group's `true`.
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.fabric]
families = ["ipv6_unicast"]
disable_ipv4_unicast = true

[[neighbors]]
address = "fd00::2"
remote_asn = 65002
peer_group = "fabric"
disable_ipv4_unicast = false
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(!peers[0].0.peer.disable_ipv4_unicast);
}

#[test]
fn disable_ipv4_unicast_rejects_ipv4_only_families() {
    // Explicit ipv4_unicast-only families + the flag is contradictory:
    // nothing could ever be negotiated on the session.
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
families = ["ipv4_unicast"]
disable_ipv4_unicast = true
"#;
    let err = parse(toml_str).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("disable_ipv4_unicast"),
        "error must name the contradictory field, got: {msg}"
    );
}

#[test]
fn disable_ipv4_unicast_rejects_default_ipv4_only_families() {
    // An IPv4 neighbor with no explicit families resolves to the implicit
    // ["ipv4_unicast"] default — also contradictory with the flag.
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
disable_ipv4_unicast = true
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(err.to_string().contains("disable_ipv4_unicast"));
}

#[test]
fn disable_ipv4_unicast_accepts_ipv6_neighbor_default_families() {
    // An IPv6 neighbor's default families are ["ipv4_unicast",
    // "ipv6_unicast"]; the flag simply drops IPv4 from the effective set.
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "fd00::2"
remote_asn = 65002
disable_ipv4_unicast = true
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert!(peers[0].0.peer.disable_ipv4_unicast);
}

const DYNAMIC_WITHOUT_IPV4_UNICAST: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.fabric]
disable_ipv4_unicast = true
"#;

#[test]
fn disable_ipv4_unicast_rejects_unused_ipv4_only_group() {
    let config = format!("{DYNAMIC_WITHOUT_IPV4_UNICAST}families = [\"ipv4_unicast\"]");
    let err = parse(&config).unwrap_err().to_string();
    assert!(
        err.contains("peer_group.fabric") && err.contains("disable_ipv4_unicast"),
        "{err}"
    );
}

#[test]
fn disable_ipv4_unicast_rejects_empty_dynamic_range() {
    for families in ["", "families = [\"ipv4_unicast\"]"] {
        let config = format!(
            "{DYNAMIC_WITHOUT_IPV4_UNICAST}{families}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"fabric\""
        );
        let err = parse(&config).unwrap_err().to_string();
        assert!(
            err.contains("192.0.2.0/24")
                && err.contains("fabric")
                && err.contains("disable_ipv4_unicast"),
            "{err}"
        );
    }
}

#[test]
fn disable_ipv4_unicast_keeps_ipv6_dynamic_default() {
    let config = format!(
        "{DYNAMIC_WITHOUT_IPV4_UNICAST}\n[[dynamic_neighbors]]\nprefix = \"2001:db8::/64\"\npeer_group = \"fabric\""
    );
    parse(&config).expect("the IPv6 prefix supplies a surviving IPv6 family");
}

#[test]
fn required_families_inherit_and_neighbor_nonempty_override_is_validated() {
    // Load-bearing: changing resolution to union/group-first makes the first
    // peer inherit IPv6 despite its non-empty IPv4 override; skipping inherited
    // resolution misses the second peer's IPv6 requirement.
    let valid = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.fabric]
families = ["ipv4_unicast", "ipv6_unicast"]
required_families = ["ipv6_unicast"]
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "fabric"
required_families = ["ipv4_unicast"]
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "fabric"
"#;
    let config = parse(valid).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.peer.required_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    assert_eq!(
        peers[1].0.peer.required_families,
        vec![(Afi::Ipv6, Safi::Unicast)]
    );

    let invalid = valid.replace(
        "required_families = [\"ipv4_unicast\"]",
        "families = [\"ipv4_unicast\"]",
    );
    let err = parse(&invalid).unwrap_err();
    assert!(err.to_string().contains("required_families"), "{err}");
}

#[test]
fn required_families_validate_after_disable_ipv4_unicast() {
    // Load-bearing: validating against raw configured families before the
    // IPv4 suppression would accept a requirement the session can never meet.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[[neighbors]]
address = "2001:db8::2"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast"]
required_families = ["ipv4_unicast"]
disable_ipv4_unicast = true
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("required_families"), "{err}");
}

#[test]
fn dynamic_ipv4_default_rejects_inherited_ipv6_requirement() {
    // Load-bearing: skipping representative-address validation for dynamic
    // ranges would accept this IPv4 range even though its default family set
    // cannot satisfy the inherited IPv6 requirement.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.dynamic]
required_families = ["ipv6_unicast"]
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "dynamic"
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("required family"), "{err}");
}

#[test]
fn unreferenced_group_can_defer_address_dependent_required_family_validation() {
    // Load-bearing: blindly treating an empty group family list as IPv4 would
    // reject this reusable definition before an address-bearing consumer exists.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.future_ipv6]
required_families = ["ipv6_unicast"]
"#;
    parse(toml).unwrap();
}

#[test]
fn flowspec_validation_defaults_off_and_accepts_only_named_modes() {
    let absent = parse(valid_toml()).unwrap();
    assert_eq!(absent.flowspec.validation, FlowSpecValidationMode::Off);
    for fields in ["", "validation = \"off\""] {
        let config = parse(&format!("{}\n[flowspec]\n{fields}\n", valid_toml())).unwrap();
        assert_eq!(config.flowspec, absent.flowspec);
        assert!(!diff_config(&absent, &config).has_any_changes());
    }
    let enabled = parse(&format!(
        "{}\n[flowspec]\nvalidation = \"rfc9117\"\n",
        valid_toml()
    ))
    .unwrap();
    assert_eq!(enabled.flowspec.validation, FlowSpecValidationMode::Rfc9117);

    for fields in [
        "validation = \"rfc8955\"",
        "validation = \"RFC9117\"",
        "validation = \"on\"",
        "validation = true",
        "allow_destinationless = true",
    ] {
        let result = parse(&format!("{}\n[flowspec]\n{fields}\n", valid_toml()));
        assert!(
            matches!(result, Err(ConfigError::Parse(_))),
            "{fields}: {result:?}"
        );
    }
}

#[test]
fn flowspec_validation_survives_raw_effective_and_persisted_config() {
    for (mode, expected) in [
        (FlowSpecValidationMode::Off, "off"),
        (FlowSpecValidationMode::Rfc9117, "rfc9117"),
    ] {
        let mut config = parse(valid_toml()).unwrap();
        config.flowspec.validation = mode;
        assert_eq!(config.effective_redacted().flowspec.validation, mode);
        let ordinary = persisted_config_document(&config).unwrap();
        let bounded = persisted_config_document_bounded(&mut config).unwrap();
        assert_eq!(ordinary, bounded);
        let raw = raw_config_document_bounded(&mut config).unwrap();
        for document in [&raw, &bounded] {
            let decoded = parse_strict(document).unwrap();
            assert_eq!(decoded.flowspec.validation, mode);
        }
        let raw_value: toml::Value = toml::from_str(&raw).unwrap();
        assert_eq!(raw_value["flowspec"]["validation"].as_str(), Some(expected));
        let persisted_value: toml::Value = toml::from_str(&bounded).unwrap();
        if mode == FlowSpecValidationMode::Off {
            assert!(persisted_value.get("flowspec").is_none());
        } else {
            assert_eq!(
                persisted_value["flowspec"]["validation"].as_str(),
                Some(expected)
            );
        }
    }
}

fn v6_over_v4_toml(neighbor: &str, group: &str) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"

[peer_groups.edge]
{group}

[[neighbors]]
peer_group = "edge"
{neighbor}
"#
    )
}

fn v6_next_hop_advisory(config: &Config) -> Option<String> {
    config
        .advisories()
        .into_iter()
        .find(|a| a.headline.contains("local_ipv6_nexthop"))
        .map(|a| a.one_line())
}

#[test]
fn ebgp_ipv6_unicast_over_ipv4_without_next_hop_raises_an_advisory() {
    let families = "families = [\"ipv4_unicast\", \"ipv6_unicast\"]";
    let flagged = parse(&v6_over_v4_toml(
        &format!("address = \"192.0.2.1\"\nremote_asn = 65002\n{families}"),
        "",
    ))
    .unwrap();
    let text = v6_next_hop_advisory(&flagged).expect("eBGP v6 over v4 with no next hop");
    assert!(text.contains("Neighbors: 192.0.2.1."), "{text}");
    assert!(
        text.contains("withheld from export") && text.contains("Set local_ipv6_nexthop"),
        "{text}"
    );

    // Each of these clears it: a next hop on the neighbor or its group, an
    // iBGP or route-server-client session, IPv6 transport, no ipv6_unicast,
    // or an export chain that denies everything.
    let clean = [
        (
            format!(
                "address = \"192.0.2.1\"\nremote_asn = 65002\n{families}\nlocal_ipv6_nexthop = \"2001:db8::1\""
            ),
            String::new(),
        ),
        (
            format!("address = \"192.0.2.1\"\nremote_asn = 65002\n{families}"),
            "local_ipv6_nexthop = \"2001:db8::1\"".to_string(),
        ),
        (
            format!("address = \"192.0.2.1\"\nremote_asn = 65001\n{families}"),
            String::new(),
        ),
        (
            format!(
                "address = \"192.0.2.1\"\nremote_asn = 65002\n{families}\nroute_server_client = true"
            ),
            String::new(),
        ),
        (
            format!("address = \"2001:db8::2\"\nremote_asn = 65002\n{families}"),
            String::new(),
        ),
        (
            "address = \"192.0.2.1\"\nremote_asn = 65002".to_string(),
            String::new(),
        ),
        // A route collector's deny-all export withholds everything anyway.
        (
            format!(
                "address = \"192.0.2.1\"\nremote_asn = 65002\n{families}\n\
                 export_policy_chain = [\"deny-all\"]\n\n\
                 [policy.definitions.deny-all]\ndefault_action = \"deny\""
            ),
            String::new(),
        ),
    ];
    for (neighbor, group) in clean {
        let config = parse(&v6_over_v4_toml(&neighbor, &group)).unwrap();
        assert_eq!(v6_next_hop_advisory(&config), None, "{neighbor} / {group}");
    }
}

/// A session that keeps the received next hop needs an IPv6 address only for
/// export next-hop self on IPv6 routes.
#[test]
fn ipv6_next_hop_self_over_ipv4_without_an_address_raises_an_advisory() {
    let advisory = |remote: &str, entry: &str| {
        let toml = v6_over_v4_toml(
            &format!(
                "address = \"192.0.2.1\"\n{remote}\n\
                 families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\n\
                 [[neighbors.export_policy]]\naction = \"permit\"\n{entry}"
            ),
            "",
        );
        v6_next_hop_advisory(&parse(&toml).unwrap())
    };
    let any_route = "match_as_path = \".*\"";
    let next_hop_self = "set_next_hop = \"self\"";
    for remote in [
        "remote_asn = 65001",
        "remote_asn = 65002\nroute_server_client = true",
    ] {
        for matches in [any_route, "prefix = \"2001:db8::/32\""] {
            let text = advisory(remote, &format!("{matches}\n{next_hop_self}")).expect(remote);
            assert!(text.contains("Neighbors: 192.0.2.1."), "{text}");
            assert!(text.contains("missing_ipv6_next_hop"), "{text}");
        }
        for clean in [
            any_route.to_string(),
            format!("prefix = \"192.0.2.0/24\"\n{next_hop_self}"),
            format!("{any_route}\nset_next_hop = \"2001:db8::1\""),
            format!("match_next_hop = \"192.0.2.9\"\n{next_hop_self}"),
            format!("match_evpn_route_type = 5\n{next_hop_self}"),
        ] {
            assert_eq!(advisory(remote, &clean), None, "{remote} / {clean}");
        }
        // An earlier entry that decides every IPv6 route leaves none to rewrite.
        let next = format!(
            "[[neighbors.export_policy]]\naction = \"permit\"\n{any_route}\n{next_hop_self}"
        );
        for (first, warns) in [
            ("prefix = \"::/0\"\nge = 0", false),
            ("prefix = \"::/0\"\nle = 128", false),
            // Every global route, and every one of an ordinary length.
            ("prefix = \"2000::/3\"\nle = 128", false),
            ("prefix = \"::/0\"\nle = 48", false),
            // Only the default route, and only some of the routes.
            ("prefix = \"::/0\"", true),
            ("prefix = \"::/0\"\nle = 128\nmatch_med_ge = 10", true),
        ] {
            let text = advisory(remote, &format!("{first}\n\n{next}"));
            assert_eq!(text.is_some(), warns, "{remote} / {first}");
        }
        let entry = format!("{any_route}\n{next_hop_self}");
        let addressed = format!("{remote}\nlocal_ipv6_nexthop = \"2001:db8::1\"");
        assert_eq!(advisory(&addressed, &entry), None, "{addressed}");
    }
}

/// Only a route that leaves the whole chain with next-hop self needs the
/// address. In each quiet case none does.
#[test]
fn ipv6_next_hop_self_advisory_follows_the_chain() {
    let all_v4 = "prefix = \"0.0.0.0/0\"\nle = 32";
    let v4_fixed = "prefix = \"0.0.0.0/0\"\nle = 32\nset_next_hop = \"192.0.2.7\"";
    let all_v6 = "prefix = \"::/0\"\nle = 128";
    let one_v6 = "prefix = \"2001:db8::/32\"\nle = 128";
    let fixed = "match_as_path = \".*\"\nset_next_hop = \"2001:db8::1\"";
    let others = "match_neighbor_set = \"others\"\nset_next_hop = \"self\"";
    // The action and the rest of the only statement, and the default action.
    let to_self = (
        "permit",
        "match_as_path = \".*\"\nset_next_hop = \"self\"",
        "permit",
    );
    for (first, second, warns) in [
        (("deny", all_v6, "permit"), to_self, false),
        (("permit", all_v6, "permit"), to_self, true),
        (("permit", all_v4, "deny"), to_self, false),
        (("permit", one_v6, "deny"), to_self, true),
        (("deny", one_v6, "permit"), to_self, true),
        (to_self, ("permit", fixed, "permit"), false),
        (to_self, ("permit", v4_fixed, "permit"), true),
        (to_self, ("deny", all_v6, "permit"), false),
        (to_self, ("permit", all_v4, "deny"), false),
        (to_self, ("permit", one_v6, "deny"), true),
        (("permit", others, "permit"), to_self, true),
        (
            ("permit", others, "permit"),
            ("permit", all_v6, "permit"),
            false,
        ),
    ] {
        let toml = v6_over_v4_toml(
            &format!(
                "address = \"192.0.2.1\"\nremote_asn = 65001\n\
                 families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\
                 export_policy_chain = [\"first\", \"second\"]\n\n\
                 [policy.neighbor_sets.others]\naddresses = [\"192.0.2.9\"]\n\n\
                 [policy.definitions.first]\ndefault_action = \"{}\"\n\
                 [[policy.definitions.first.statements]]\naction = \"{}\"\n{}\n\n\
                 [policy.definitions.second]\ndefault_action = \"{}\"\n\
                 [[policy.definitions.second.statements]]\naction = \"{}\"\n{}",
                first.2, first.0, first.1, second.2, second.0, second.1
            ),
            "",
        );
        let text = v6_next_hop_advisory(&parse(&toml).unwrap());
        assert_eq!(text.is_some(), warns, "{first:?} then {second:?}: {text:?}");
    }
}

/// A link-local neighbor whose interface is absent on the host running
/// `--check` must not hide the advisory for the other neighbors.
#[test]
fn ipv6_next_hop_advisory_survives_a_missing_link_local_interface() {
    let toml = v6_over_v4_toml(
        "address = \"192.0.2.1\"\nremote_asn = 65002\n\
         families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\n\
         [[neighbors]]\naddress = \"fe80::2\"\ninterface = \"rbgp-absent0\"\nremote_asn = 65003",
        "",
    );
    let config = parse(&toml).expect("a missing interface is legal at load");
    let text = v6_next_hop_advisory(&config).expect("the IPv4 eBGP neighbor is still flagged");
    assert!(text.contains("Neighbors: 192.0.2.1."), "{text}");
}

#[test]
fn eor_replay_owners_use_the_lease_owner_rule() {
    let with_owners = |owners: &str| {
        gr_toml("gr_eor_grace_time = 60").replace(
            "listen_port = 179\n",
            &format!("listen_port = 179\ngr_eor_replay_owners = {owners}\n"),
        )
    };
    let accepted = parse(&with_owners(r#"["gobgp-bridge", "ctl.2_b"]"#)).unwrap();
    assert_eq!(
        accepted.global.gr_eor_replay_owners,
        ["gobgp-bridge", "ctl.2_b"]
    );
    assert_eq!(
        parse(&gr_toml("gr_eor_grace_time = 60"))
            .unwrap()
            .global
            .gr_eor_replay_owners,
        Vec::<String>::new()
    );
    assert_gr_reason(
        &with_owners(r#"["gobgp bridge"]"#),
        "gr_eor_replay_owners entry \"gobgp bridge\": owner may contain only A-Z, a-z, 0-9, '.', '_' and '-'",
    );
    assert_gr_reason(
        &with_owners(r#"[""]"#),
        "gr_eor_replay_owners entry \"\": owner must be 1..=64 bytes; got 0",
    );
    assert_gr_reason(
        &with_owners(r#"["a", "a"]"#),
        "gr_eor_replay_owners lists \"a\" twice",
    );
}

#[test]
fn eor_grace_time_is_bounded_by_the_advertised_restart_time() {
    // The default Restart Time (120 s) bounds an unset gr_restart_time.
    assert_gr_reason(
        &gr_toml("gr_eor_grace_time = 121"),
        "gr_eor_grace_time 121 exceeds the Restart Time 120 this daemon advertises",
    );
    assert_gr_reason(
        &gr_toml("gr_restart_time = 30\ngr_eor_grace_time = 31"),
        "gr_eor_grace_time 31 exceeds the Restart Time 30 this daemon advertises",
    );
    assert_gr_reason(
        &gr_toml("graceful_restart = false\ngr_eor_grace_time = 5"),
        "gr_eor_grace_time requires graceful_restart",
    );
    // An inherited window meets the member's own Restart Time.
    let inherited = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.upstream]
gr_eor_grace_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "upstream"
gr_restart_time = 60
"#;
    assert_gr_reason(
        inherited,
        "gr_eor_grace_time 90 exceeds the Restart Time 60 this daemon advertises",
    );

    let accepted = parse(&gr_toml("gr_restart_time = 300\ngr_eor_grace_time = 0")).unwrap();
    assert_eq!(accepted.eor_grace_above_ceiling(), []);
    let accepted = parse(&gr_toml("gr_eor_grace_time = 120")).unwrap();
    let neighbors = accepted.resolved_neighbors().unwrap();
    assert_eq!(neighbors[0].transport_config.gr_eor_grace_time, 120);
    assert_eq!(accepted.eor_grace_above_ceiling(), []);
}

#[test]
fn eor_grace_time_above_the_ceiling_is_an_advisory_not_an_error() {
    let at_ceiling = parse(&gr_toml("gr_restart_time = 600\ngr_eor_grace_time = 240")).unwrap();
    assert!(
        at_ceiling
            .advisories()
            .iter()
            .all(|advisory| !advisory.headline.contains("gr_eor_grace_time"))
    );
    let above = parse(&gr_toml("gr_restart_time = 600\ngr_eor_grace_time = 241")).unwrap();
    let text = above
        .advisories()
        .into_iter()
        .find(|advisory| advisory.headline.contains("gr_eor_grace_time"))
        .expect("advisory above the ceiling")
        .one_line();
    assert!(text.contains("10.0.0.2 (241 s)"), "{text}");
    // The advisory must not claim to have checked the upstream.
    assert!(
        text.contains("heuristic") && text.contains("cannot read it"),
        "{text}"
    );
    assert!(text.contains("gr_stale_routes_time"), "{text}");
}

#[test]
fn inert_gr_timers_with_graceful_restart_off_are_advisories() {
    // 1. Direct neighbor setting all three keys with graceful_restart = false.
    let direct = parse(&gr_toml(
        "graceful_restart = false\nllgr_stale_time = 300\ngr_peer_restart_time_max = 600\ngr_stale_routes_time = 180",
    ))
    .unwrap();
    let direct_advisories: Vec<String> = direct
        .advisories()
        .into_iter()
        .filter(|a| a.headline.contains("graceful_restart is false"))
        .map(|a| a.one_line())
        .collect();
    assert_eq!(direct_advisories.len(), 1, "{direct_advisories:?}");
    assert!(
        direct_advisories[0].contains("10.0.0.2")
            && direct_advisories[0].contains("llgr_stale_time")
            && direct_advisories[0].contains("gr_peer_restart_time_max")
            && direct_advisories[0].contains("gr_stale_routes_time"),
        "{}",
        direct_advisories[0]
    );

    // 2. Peer group with graceful_restart = false + timer, plus a neighbor
    // inheriting graceful_restart = false while setting its own timer, plus
    // a neighbor overriding graceful_restart = true (no advisory for it).
    let grouped = parse(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.no_gr]
graceful_restart = false
gr_stale_routes_time = 180

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "no_gr"
llgr_stale_time = 300

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "no_gr"
graceful_restart = true
llgr_stale_time = 300
"#,
    )
    .unwrap();
    let grouped_advisories: Vec<String> = grouped
        .advisories()
        .into_iter()
        .filter(|a| a.headline.contains("graceful_restart is false"))
        .map(|a| a.one_line())
        .collect();
    assert_eq!(grouped_advisories.len(), 2, "{grouped_advisories:?}");
    assert!(
        grouped_advisories
            .iter()
            .any(|t| t.contains("no_gr") && t.contains("gr_stale_routes_time")),
        "{grouped_advisories:?}"
    );
    assert!(
        grouped_advisories
            .iter()
            .any(|t| t.contains("10.0.0.2") && t.contains("llgr_stale_time")),
        "{grouped_advisories:?}"
    );
    assert!(
        grouped_advisories.iter().all(|t| !t.contains("10.0.0.3")),
        "neighbor overriding graceful_restart = true must not trigger an advisory: {grouped_advisories:?}"
    );

    // 3. Negative cases: GR enabled (default), or GR disabled with llgr_stale_time = 0.
    let enabled = parse(&gr_toml(
        "llgr_stale_time = 300\ngr_peer_restart_time_max = 600\ngr_stale_routes_time = 180",
    ))
    .unwrap();
    assert!(
        enabled
            .advisories()
            .iter()
            .all(|a| !a.headline.contains("graceful_restart is false")),
        "{:?}",
        enabled.advisories()
    );
    let llgr_zero = parse(&gr_toml("graceful_restart = false\nllgr_stale_time = 0")).unwrap();
    assert!(
        llgr_zero
            .advisories()
            .iter()
            .all(|a| !a.headline.contains("graceful_restart is false")),
        "{:?}",
        llgr_zero.advisories()
    );
}

fn render_family_error(source: &str, error: &ConfigError) -> String {
    crate::config::diagnostic::render_diagnostic(source, "config.toml", error)
        .expect("family errors name a source location")
}

#[test]
fn family_typo_keeps_the_existing_reason_and_names_required_fields() {
    let neighbor = valid_toml().replace("hold_time = 90", "required_families = [\"ipv4-unicast\"]");
    let error = parse(&neighbor).unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "10.0.0.2" && field == "required_families"),
        "{error}"
    );
    let message = error.to_string();
    assert!(
        message.contains("unknown address family \"ipv4-unicast\"")
            && message.contains("expected one of:"),
        "{message}"
    );

    let group = format!(
        "{}\n[peer_groups.edge]\nrequired_families = [\"ipv6-unicast\"]\n",
        valid_toml()
    );
    let error = parse(&group).unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "peer_group.edge" && field == "required_families"),
        "{error}"
    );
}

#[test]
fn family_typo_resolution_names_the_record_that_supplied_the_list() {
    let inherited = format!(
        "{}\n[peer_groups.edge]\nfamilies = [\"ipv4-unicast\"]\n\n\
         [[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65002\npeer_group = \"edge\"\n",
        valid_toml()
    );
    let config: Config = toml::from_str(&inherited).unwrap();
    let error = config.to_peer_configs().unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "peer_group.edge" && field == "families"),
        "{error}"
    );

    let overridden = inherited.replace(
        "peer_group = \"edge\"",
        "peer_group = \"edge\"\nfamilies = [\"ipv4-unicast\"]",
    );
    let config: Config = toml::from_str(&overridden).unwrap();
    let error = config.to_peer_configs().unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "10.0.0.9" && field == "families"),
        "{error}"
    );

    let required = format!(
        "{}\n[peer_groups.edge]\nrequired_families = [\"ipv6-unicast\"]\n\n\
         [[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65002\npeer_group = \"edge\"\n",
        valid_toml()
    );
    let config: Config = toml::from_str(&required).unwrap();
    let error = config.to_peer_configs().unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "peer_group.edge" && field == "required_families"),
        "{error}"
    );
}

#[test]
fn family_typo_span_lookup_handles_scoped_and_interface_only_neighbors() {
    let scoped = format!(
        "{}\n[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth0\"\n\
         remote_asn = 65002\n\n[[neighbors]]\naddress = \"fe80::1\"\n\
         interface = \"eth1\"\nremote_asn = 65002\nfamilies = [\"ipv4-unicast\"]\n",
        valid_toml()
    );
    let error = parse(&scoped).unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, .. }
            if address == "fe80::1%eth1"),
        "{error}"
    );
    let rendered = render_family_error(&scoped, &error);
    assert!(rendered.contains("fe80::1%eth1"), "{rendered}");
    assert!(rendered.contains("--> config.toml:"), "{rendered}");

    let interface_only = format!(
        "{}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
         families = [\"ipv6-unicast\"]\n",
        valid_toml()
    );
    let error = parse(&interface_only).unwrap_err();
    assert!(
        matches!(&error, ConfigError::InvalidNeighborConfig { address, .. }
            if address == "interface swp1"),
        "{error}"
    );
    let rendered = render_family_error(&interface_only, &error);
    assert!(rendered.contains("interface swp1"), "{rendered}");
    assert!(rendered.contains("--> config.toml:"), "{rendered}");
}
