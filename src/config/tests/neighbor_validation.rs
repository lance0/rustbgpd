use super::*;

#[test]
fn invalid_router_id_rejected() {
    let toml_str = valid_toml().replace("10.0.0.1", "not-an-ip");
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidRouterId { .. }));
}

#[test]
fn local_as_zero_is_rejected() {
    // Mutation-red: removing the global ASN predicate makes this fixture parse.
    let toml_str = valid_toml().replace("asn = 65001", "asn = 0");
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidLocalAsn { value: 0 }));
}

#[test]
fn local_router_id_zero_is_rejected() {
    // Mutation-red: removing the non-zero router-ID predicate makes this fixture parse.
    let toml_str = valid_toml().replace("router_id = \"10.0.0.1\"", "router_id = \"0.0.0.0\"");
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidRouterId { .. }));
    assert!(err.to_string().contains("must be non-zero"));
}

#[test]
fn invalid_neighbor_address_rejected() {
    let toml_str = valid_toml().replace("10.0.0.2", "bad-addr");
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidNeighborAddress { .. }));
}

#[test]
fn local_injection_address_cannot_name_a_neighbor() {
    let err = parse(&valid_toml().replace("10.0.0.2", "0.0.0.0")).unwrap_err();
    assert!(err.to_string().contains("local injection"), "{err}");
}

#[test]
fn unspecified_ipv6_neighbor_rejected_on_load_reload_and_transaction() {
    let file = NamedTempFile::new().unwrap();
    let source = tier_authorized_uds_test_config(valid_toml());
    fs::write(file.path(), &source).unwrap();
    let prior = AcceptedConfigSnapshot::load(file.path(), None).unwrap();
    let bindings = &prior.config_ref().policy.dataset_bindings;

    for address in ["::", "0:0:0:0:0:0:0:0"] {
        let candidate = source.replace("10.0.0.2", address);
        fs::write(file.path(), &candidate).unwrap();
        for result in [
            AcceptedConfigSnapshot::load(file.path(), None).map(drop),
            AcceptedConfigSnapshot::load_for_reload(file.path(), &prior, bindings).map(drop),
        ] {
            let error = result.expect_err("an unspecified address cannot name a peer");
            assert!(error.contains("unspecified IPv6 address"), "{error}");
        }
        assert!(matches!(
            Config::load_rpc_candidate(&candidate, "transaction", true, None),
            Err(CandidateLoadError::Invalid(reason)) if reason.contains("unspecified IPv6 address")
        ));
    }
}

#[test]
fn duplicate_neighbor_address_rejected() {
    let toml_str = format!(
        r#"
{}

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65099
"#,
        valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborAddress { reason, .. } => {
            assert!(reason.contains("duplicate"));
        }
        other => panic!("expected InvalidNeighborAddress, got {other}"),
    }
}

#[test]
fn duplicate_neighbor_address_canonical_form_rejected() {
    let base = valid_toml().replace("10.0.0.2", "::1");
    let toml_str = format!(
        r#"
{base}

[[neighbors]]
address = "0:0:0:0:0:0:0:1"
remote_asn = 65099
"#
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborAddress { reason, .. } => {
            assert!(reason.contains("duplicate"));
        }
        other => panic!("expected InvalidNeighborAddress, got {other}"),
    }
}

#[test]
fn link_local_neighbor_requires_interface() {
    let toml_str = valid_toml().replace("10.0.0.2", "fe80::1");
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborConfig { field, reason, .. } => {
            assert_eq!(field, "interface");
            assert!(reason.contains("link-local"));
        }
        other => panic!("expected InvalidNeighborConfig, got {other}"),
    }
}

/// Two neighbors on one IPv6 link-local address, on different interfaces,
/// with `extra` appended to the first one's `[[neighbors]]` block.
fn same_address_pair(extra: &str, tail: &str) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
{tail}
[[neighbors]]
address = "fe80::1"
interface = "eth0"
remote_asn = 65002
{extra}

[[neighbors]]
address = "fe80::1"
interface = "eth1"
remote_asn = 65002
"#
    )
}

/// The RIB keys every neighbor by its own identity, so one link-local
/// address may name a neighbor on each of several interfaces (ADR-0069).
#[test]
fn link_local_neighbors_may_share_an_address_across_interfaces() {
    let config = parse(&same_address_pair("", "")).unwrap();
    let scopes: Vec<_> = config
        .neighbors
        .iter()
        .map(|neighbor| (neighbor.address.as_str(), neighbor.interface.as_deref()))
        .collect();
    assert_eq!(
        scopes,
        [("fe80::1", Some("eth0")), ("fe80::1", Some("eth1"))]
    );
}

#[test]
fn neighbor_set_rejects_empty_and_whitespace_names_with_quoted_table_key() {
    for bad_name in ["", "  "] {
        let toml = format!(
            "{header}\n[policy.neighbor_sets.{bad_name:?}]\nremote_asns = [65001]\n",
            header = valid_toml(),
        );
        let Err(ConfigError::InvalidNeighborSet { reason }) = parse(&toml) else {
            panic!("neighbor_set {bad_name:?} must be rejected");
        };
        assert_eq!(
            reason,
            format!(
                "[policy.neighbor_sets.{bad_name:?}]: give the neighbor set a name \
                 containing a non-whitespace character"
            )
        );
    }
}

#[test]
fn neighbor_set_rejects_bare_shared_link_local_address() {
    let result = parse(&same_address_pair(
        "",
        r#"
[policy.neighbor_sets.uplink]
addresses = ["fe80::1"]
"#,
    ));
    let Err(ConfigError::InvalidNeighborSet { reason }) = result else {
        panic!("a bare address must not match both eth0 and eth1");
    };
    assert!(
        reason.contains("peer_groups") && reason.contains("remote_asns"),
        "{reason}"
    );
}

#[test]
fn neighbor_set_allows_global_addresses_with_shared_link_local_peers() {
    let config = parse(&same_address_pair(
        "",
        r#"
[policy.neighbor_sets.uplink]
addresses = ["192.0.2.1", "2001:db8::1"]
"#,
    ))
    .unwrap();
    assert_eq!(
        config.policy.neighbor_sets["uplink"].addresses,
        ["192.0.2.1", "2001:db8::1"]
    );
}

/// Expect a refusal on `field` that names both neighbors.
fn assert_pair_refused(toml: &str, field: &str, needle: &str) {
    match parse(toml).unwrap_err() {
        ConfigError::InvalidNeighborConfig {
            address,
            field: refused,
            reason,
        } => {
            assert_eq!(refused, field, "{reason}");
            assert_eq!(address, "fe80::1%eth0 and fe80::1%eth1");
            assert!(reason.contains("fe80::1%eth0 and fe80::1%eth1"), "{reason}");
            assert!(reason.contains(needle), "{reason}");
        }
        other => panic!("expected InvalidNeighborConfig, got {other}"),
    }
}

/// BMP stays fail-closed: collectors cannot tell same-address sessions
/// apart, so any collector is refused while such a pair exists. The same
/// validator runs at startup, on reload (whose running `[bmp]` is checked
/// against the new neighbors) and for runtime neighbor adds.
#[test]
fn same_address_neighbors_refuse_bmp() {
    let bmp = "[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n";
    assert_pair_refused(&same_address_pair("", bmp), "bmp", "BMP");

    // Collector modes combine strictly: one refusing collector refuses.
    let exclude = "[[bmp.collectors]]\naddress = \"127.0.0.1:11020\"\n\
                   on_identity_conflict = \"exclude\"\n";
    let mixed = format!("[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n{exclude}");
    assert_pair_refused(
        &same_address_pair("", &mixed),
        "bmp",
        "on_identity_conflict",
    );

    // Every collector excludes: the pair is accepted.
    let excluding = format!(
        "[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n\
         on_identity_conflict = \"exclude\"\n{exclude}"
    );
    let config = parse(&same_address_pair("", &excluding)).unwrap();
    assert_eq!(
        config.bmp_identity_conflict(),
        Some(BmpIdentityConflict::Exclude)
    );
    assert!(parse(&same_address_pair("", "[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\non_identity_conflict = \"merge\"\n")).is_err());
}

/// BFD, TCP MD5, TCP-AO and a differing per-neighbor `log_level` are each
/// keyed by bare address somewhere, so a same-address neighbor may not
/// use them.
#[test]
fn same_address_neighbors_refuse_address_keyed_features() {
    let bfd_profile = "[[bfd_profiles]]\nname = \"fast\"\nmin_tx_interval = 300\nmin_rx_interval = 300\nmultiplier = 3\n";
    assert_pair_refused(
        &same_address_pair("bfd = { profile = \"fast\" }", bfd_profile),
        "bfd",
        "BFD",
    );
    assert_pair_refused(
        &same_address_pair("md5_password = \"secret\"", ""),
        "md5_password",
        "TCP MD5",
    );
    assert_pair_refused(
        &same_address_pair(
            "tcp_ao = { key = \"secret\", send_id = 7, recv_id = 9, algorithm = \"hmac(sha256)\" }",
            "",
        ),
        "tcp_ao",
        "TCP-AO",
    );
    assert_pair_refused(
        &same_address_pair("log_level = \"debug\"", ""),
        "log_level",
        "log_level",
    );
    // A disabled BFD block runs no session, so it is not refused.
    parse(&same_address_pair(
        "bfd = { profile = \"fast\", enabled = false }",
        bfd_profile,
    ))
    .unwrap();
}

#[test]
fn link_local_neighbor_rejects_duplicate_address_interface() {
    let base = valid_toml().replace(
        r#"address = "10.0.0.2""#,
        r#"address = "fe80::1"
interface = "lo""#,
    );
    let toml_str = format!(
        r#"
{base}

[[neighbors]]
address = "fe80::1"
interface = "lo"
remote_asn = 65099
"#
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborAddress { reason, .. } => {
            assert!(reason.contains("duplicate"));
        }
        other => panic!("expected InvalidNeighborAddress, got {other}"),
    }
}

#[test]
fn non_link_local_neighbor_rejects_interface() {
    let toml_str = valid_toml().replace(
        r#"address = "10.0.0.2""#,
        r#"address = "2001:db8::1"
interface = "lo""#,
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborConfig { field, reason, .. } => {
            assert_eq!(field, "interface");
            assert!(reason.contains("only valid"));
        }
        other => panic!("expected InvalidNeighborConfig, got {other}"),
    }
}

#[test]
fn no_neighbors_accepted() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;
    let config = parse(toml_str).unwrap();
    assert_eq!(config.neighbors.len(), 0);
}

#[test]
fn hold_time_one_rejected() {
    let toml_str = valid_toml().replace("hold_time = 90", "hold_time = 1");
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidHoldTime { value: 1 }));
}

#[test]
fn hold_time_zero_accepted() {
    let toml_str = valid_toml().replace("hold_time = 90", "hold_time = 0");
    let config = parse(&toml_str).unwrap();
    assert_eq!(config.neighbors[0].hold_time, Some(0));
}

#[test]
fn default_hold_time_applied() {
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
"#;
    let config = parse(toml_str).unwrap();
    assert_eq!(config.neighbors[0].hold_time, None);

    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.hold_time, 90);
}

#[test]
fn hold_timer_validation_matches_neighbor_and_peer_group() {
    fn signature(error: ConfigError) -> (&'static str, u32, u16) {
        match error {
            ConfigError::InvalidHoldTime { value } => ("hold", u32::from(value), 0),
            ConfigError::InvalidMinHoldTime { value } => ("minimum", u32::from(value), 0),
            ConfigError::InvalidMinHoldTimeForHoldTime { minimum, hold_time } => {
                ("minimum_for_hold", u32::from(minimum), hold_time)
            }
            ConfigError::InvalidSendHoldTime { value, hold_time } => ("send", value, hold_time),
            other => panic!("expected a hold-timer error, got {other}"),
        }
    }
    let direct_base = valid_toml().replace("hold_time = 90", "");
    for (fields, expected) in [
        ("hold_time = 1", ("hold", 1, 0)),
        ("min_hold_time = 2", ("minimum", 2, 0)),
        (
            "hold_time = 30\nmin_hold_time = 31",
            ("minimum_for_hold", 31, 30),
        ),
        ("send_hold_time = 90", ("send", 90, 90)),
    ] {
        let direct = format!("{direct_base}\n{fields}");
        let group = format!("{}\n[peer_groups.validation]\n{fields}", valid_toml());
        let direct_error = signature(parse(&direct).unwrap_err());
        let group_error = signature(parse(&group).unwrap_err());
        assert_eq!(direct_error, expected);
        assert_eq!(group_error, expected);
        assert_eq!(direct_error, group_error);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end inheritance and negotiation matrix keeps the floor contract coherent"
)]
fn minimum_hold_time_validates_effective_static_and_group_values() {
    // Mutation-red: deleting validation accepts invalid pairs; deleting the
    // resolver assignment loses static inheritance and dynamic OPEN 2/6.
    let below_range =
        parse(&valid_toml().replace("hold_time = 90", "hold_time = 90\nmin_hold_time = 2"))
            .unwrap_err();
    assert!(matches!(
        below_range,
        ConfigError::InvalidMinHoldTime { value: 2 }
    ));

    for (hold_time, minimum) in [(0, 30), (30, 31)] {
        let invalid = parse(&valid_toml().replace(
            "hold_time = 90",
            &format!("hold_time = {hold_time}\nmin_hold_time = {minimum}"),
        ))
        .unwrap_err();
        assert!(matches!(
            invalid,
            ConfigError::InvalidMinHoldTimeForHoldTime {
                minimum: actual_minimum,
                hold_time: actual_hold
            } if actual_minimum == minimum && actual_hold == hold_time
        ));
    }

    let inherited_invalid = format!(
        r#"
{GLOBAL_HEADER}
[peer_groups.clients]
min_hold_time = 30
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "clients"
hold_time = 20
"#,
        GLOBAL_HEADER = valid_toml()
    );
    assert!(matches!(
        parse(&inherited_invalid).unwrap_err(),
        ConfigError::InvalidMinHoldTimeForHoldTime {
            minimum: 30,
            hold_time: 20
        }
    ));

    let inherited = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.clients]
min_hold_time = 30

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "clients"
hold_time = 45

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "clients"
hold_time = 45
min_hold_time = 20

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "clients"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&inherited).unwrap();
    assert_eq!(
        config
            .resolve_neighbor(&config.neighbors[1])
            .unwrap()
            .transport_config
            .peer
            .min_hold_time,
        Some(30)
    );
    assert_eq!(
        config
            .resolve_neighbor(&config.neighbors[2])
            .unwrap()
            .transport_config
            .peer
            .min_hold_time,
        Some(20)
    );
    let group = &config.peer_groups["clients"];
    let dynamic = config
        .resolve_dynamic_neighbor(
            "192.0.2.1".parse().unwrap(),
            65005,
            "dynamic",
            group,
            "clients",
            false,
        )
        .unwrap();
    assert_eq!(dynamic.transport_config.peer.min_hold_time, Some(30));

    let mut open = rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: 65005,
        hold_time: 29,
        bgp_identifier: "192.0.2.1".parse().unwrap(),
        capabilities: Vec::new(),
    };
    let err = rustbgpd_fsm::negotiation::validate_open(&open, &dynamic.transport_config.peer)
        .unwrap_err();
    assert_eq!(
        err.subcode,
        rustbgpd_wire::notification::open_subcode::UNACCEPTABLE_HOLD_TIME
    );
    open.hold_time = 30;
    assert!(
        rustbgpd_fsm::negotiation::validate_open(&open, &dynamic.transport_config.peer).is_ok()
    );
}

#[test]
fn slow_peer_knobs_parse_and_resolve() {
    let toml_str = valid_toml().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\nslow_peer_threshold_pct = 25\nslow_peer_duration = 10\nslow_peer_isolation = true",
    );
    let config = parse(&toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers[0].0.slow_peer_threshold_pct, 25);
    assert_eq!(peers[0].0.slow_peer_duration, 10);
    assert!(peers[0].0.slow_peer_isolation);
}

#[test]
fn slow_peer_defaults_applied() {
    let config = parse(valid_toml()).unwrap();
    assert_eq!(config.neighbors[0].slow_peer_threshold_pct, None);
    assert_eq!(config.neighbors[0].slow_peer_duration, None);
    assert_eq!(config.neighbors[0].slow_peer_isolation, None);

    let peers = config.to_peer_configs().unwrap();
    assert_eq!(
        peers[0].0.slow_peer_threshold_pct,
        rustbgpd_transport::DEFAULT_SLOW_PEER_THRESHOLD_PCT
    );
    assert_eq!(
        peers[0].0.slow_peer_duration,
        rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS
    );
    assert!(!peers[0].0.slow_peer_isolation);
}

#[test]
fn slow_peer_threshold_zero_rejected() {
    let toml_str = valid_toml().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\nslow_peer_threshold_pct = 0",
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::InvalidSlowPeerThreshold { value: 0 }
    ));
}

#[test]
fn slow_peer_threshold_over_100_rejected() {
    let toml_str = valid_toml().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\nslow_peer_threshold_pct = 101",
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::InvalidSlowPeerThreshold { value: 101 }
    ));
}

fn check_group_threshold(base: &str) {
    let group = format!("{base}\n[peer_groups.slow]\nslow_peer_threshold_pct = ");
    parse(&format!("{group}100")).unwrap();
    assert!(matches!(
        parse(&format!("{group}101")),
        Err(ConfigError::InvalidSlowPeerThreshold { value: 101 })
    ));
}

#[test]
fn group_threshold_is_checked_when_all_members_override_it() {
    check_group_threshold(&valid_toml().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\npeer_group = 'slow'\nslow_peer_threshold_pct = 50",
    ));
}

#[test]
fn group_threshold_is_checked_for_dynamic_only_groups() {
    check_group_threshold(&format!(
        "{}\n[[dynamic_neighbors]]\nprefix = '192.0.2.0/24'\npeer_group = 'slow'",
        valid_toml()
    ));
}

#[test]
fn slow_peer_isolation_requires_positive_effective_duration() {
    let direct = valid_toml().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\nslow_peer_isolation = true\nslow_peer_duration = 0",
    );
    let error = parse(&direct).unwrap_err().to_string();
    assert!(
        error.contains("10.0.0.2")
            && error.contains("slow_peer_isolation")
            && error.contains("slow_peer_duration"),
        "{error}"
    );

    let inherited = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.slow]
slow_peer_duration = 0
slow_peer_isolation = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "slow"
"#;
    let error = parse(inherited).unwrap_err().to_string();
    assert!(
        error.contains("10.0.0.2")
            && error.contains("slow_peer_isolation")
            && error.contains("slow_peer_duration"),
        "{error}"
    );

    let overridden = inherited.replace(
        "peer_group = \"slow\"",
        "peer_group = \"slow\"\nslow_peer_duration = 10",
    );
    parse(&overridden).expect("an explicit positive duration overrides group 0");

    let disabled = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.slow]
slow_peer_duration = 0
slow_peer_isolation = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "slow"
slow_peer_isolation = false
"#;
    parse(disabled).expect("isolation disabled needs no detection");

    let dynamic = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.slow]
slow_peer_duration = 0
slow_peer_isolation = true

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "slow"
"#;
    let error = parse(dynamic).unwrap_err().to_string();
    assert!(
        error.contains("192.0.2.0/24")
            && error.contains("slow_peer_isolation")
            && error.contains("slow_peer_duration"),
        "{error}"
    );
}

#[test]
fn slow_peer_knobs_inherited_from_peer_group() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.clients]
slow_peer_threshold_pct = 30
slow_peer_duration = 15
slow_peer_isolation = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "clients"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "clients"
slow_peer_threshold_pct = 60
slow_peer_duration = 0
slow_peer_isolation = false
"#;
    let config = parse(toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    // First neighbor inherits the group values.
    assert_eq!(peers[0].0.slow_peer_threshold_pct, 30);
    assert_eq!(peers[0].0.slow_peer_duration, 15);
    assert!(peers[0].0.slow_peer_isolation);
    // Second neighbor overrides all three (0 = detection disabled).
    assert_eq!(peers[1].0.slow_peer_threshold_pct, 60);
    assert_eq!(peers[1].0.slow_peer_duration, 0);
    assert!(!peers[1].0.slow_peer_isolation);
}

/// Fast external failover resolves neighbor > peer group > global > on.
#[test]
fn fast_external_failover_precedence_neighbor_group_global_default() {
    let base = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
GLOBAL

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.on]
fast_external_failover = true

[peer_groups.plain]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65002
peer_group = "on"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65002
peer_group = "on"
fast_external_failover = false

[[neighbors]]
address = "10.0.0.5"
remote_asn = 65002
peer_group = "plain"
fast_external_failover = true
"#;
    let resolved = |global: &str| -> Vec<bool> {
        parse(&base.replace("GLOBAL", global))
            .unwrap()
            .to_peer_configs()
            .unwrap()
            .iter()
            .map(|(transport, ..)| transport.fast_external_failover)
            .collect()
    };
    // Unset global: on by default; the neighbor opt-out wins over its group.
    assert_eq!(resolved(""), [true, true, false, true]);
    assert_eq!(
        resolved("fast_external_failover = true"),
        [true, true, false, true]
    );
    // Global opt-out: plain neighbors follow it, a group or neighbor opt-in
    // overrides it.
    assert_eq!(
        resolved("fast_external_failover = false"),
        [false, true, false, true]
    );
}

#[test]
fn fast_external_failover_edits_are_hot_applied() {
    let old = parse(valid_toml()).unwrap();
    let mut neighbor = old.neighbors[0].clone();
    neighbor.fast_external_failover = Some(false);
    assert!(crate::config::neighbor_change_hot_applicable(
        &old.neighbors[0],
        &neighbor
    ));
    let group = crate::config::PeerGroupConfig::default();
    let edited = crate::config::PeerGroupConfig {
        fast_external_failover: Some(false),
        ..Default::default()
    };
    assert!(crate::config::peer_group_change_hot_applicable(
        &group, &edited
    ));
}

#[test]
fn to_peer_configs_maps_correctly() {
    let config = parse(valid_toml()).unwrap();
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers.len(), 1);

    let (transport, label, _, _) = &peers[0];
    assert_eq!(transport.peer.local_asn, 65001);
    assert_eq!(transport.peer.remote_asn, 65002);
    assert_eq!(
        transport.remote_addr,
        SocketAddr::new("10.0.0.2".parse().unwrap(), DIAL_PORT)
    );
    assert_eq!(label, "peer-1");
}

#[test]
fn listen_addrs_cover_both_families() {
    // LAN-907: the BGP listener serves both address families at
    // `listen_port`; there is no listen-address knob.
    let config = parse(valid_toml()).unwrap();
    let (v4, v6) = config.listen_addrs();
    assert_eq!(v4, "0.0.0.0:179".parse::<SocketAddr>().unwrap());
    assert_eq!(v6, "[::]:179".parse::<SocketAddr>().unwrap());
}

#[test]
fn explicit_listen_address_enables_only_its_family_and_threads_active_source() {
    let source = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\nlisten_addresses = [\"127.0.0.2\"]",
    );
    let config = parse(&source).unwrap();
    assert_eq!(
        config.explicit_listen_endpoints().unwrap(),
        ["127.0.0.2:179".parse::<SocketAddr>().unwrap()]
    );
    let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    assert_eq!(
        resolved.transport_config.local_address,
        Some("127.0.0.2".parse().unwrap())
    );
}

#[test]
fn explicit_listen_addresses_reject_invalid_shape_and_omitted_families() {
    for addresses in [
        "[]",
        "[\"127.0.0.2\", \"127.0.0.3\"]",
        "[\"0.0.0.0\"]",
        "[\"224.0.0.1\"]",
        "[\"255.255.255.255\"]",
        "[\"::ffff:127.0.0.1\"]",
        "[\"fe80::1\"]",
    ] {
        let source = valid_toml().replace(
            "listen_port = 179",
            &format!("listen_port = 179\nlisten_addresses = {addresses}"),
        );
        assert!(
            matches!(
                parse(&source),
                Err(ConfigError::InvalidListenAddresses { .. })
            ),
            "{addresses}"
        );
    }

    let v6_peer = valid_toml()
        .replace(
            "listen_port = 179",
            "listen_port = 179\nlisten_addresses = [\"127.0.0.2\"]",
        )
        .replace("address = \"10.0.0.2\"", "address = \"2001:db8::2\"");
    assert!(matches!(
        parse(&v6_peer),
        Err(ConfigError::InvalidListenAddresses { .. })
    ));

    let dynamic = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\nlisten_addresses = [\"127.0.0.2\"]",
    ) + "\n[peer_groups.test-group]\n\n[[dynamic_neighbors]]\nprefix = \"2001:db8::/64\"\npeer_group = \"test-group\"\n";
    assert!(matches!(
        parse(&dynamic),
        Err(ConfigError::InvalidListenAddresses { .. })
    ));

    let link_local_dynamic = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\nlisten_addresses = [\"::1\"]",
    ) + "\n[peer_groups.test-group]\n\n[[dynamic_neighbors]]\nprefix = \"fe80::/10\"\npeer_group = \"test-group\"\n";
    assert!(matches!(
        parse(&link_local_dynamic),
        Err(ConfigError::InvalidListenAddresses { .. })
    ));
}

#[test]
fn prometheus_addr_parsed() {
    let config = parse(valid_toml()).unwrap();
    assert_eq!(
        config.prometheus_addr(),
        Some("0.0.0.0:9179".parse::<SocketAddr>().unwrap())
    );
}

#[test]
fn prometheus_addr_optional() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;
    let config = parse(toml).unwrap();
    assert_eq!(config.prometheus_addr(), None);
}

#[test]
fn runtime_state_dir_defaults_to_var_lib() {
    let config = parse(valid_toml()).unwrap();
    assert_eq!(
        config.runtime_state_dir(),
        PathBuf::from("/var/lib/rustbgpd")
    );
    assert_eq!(
        config.gr_restart_marker_path(),
        PathBuf::from("/var/lib/rustbgpd/gr-restart.toml")
    );
    assert_eq!(
        config.warm_bundle_dir(),
        PathBuf::from("/var/lib/rustbgpd/warm-bundle-v1")
    );
}

#[test]
fn runtime_state_dir_override_is_used() {
    let toml_str = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\nruntime_state_dir = \"/tmp/rustbgpd-test\"",
    );
    let config = parse(&toml_str).unwrap();
    assert_eq!(
        config.runtime_state_dir(),
        PathBuf::from("/tmp/rustbgpd-test")
    );
    assert_eq!(
        config.gr_restart_marker_path(),
        PathBuf::from("/tmp/rustbgpd-test/gr-restart.toml")
    );
    assert_eq!(
        config.warm_bundle_dir(),
        PathBuf::from("/tmp/rustbgpd-test/warm-bundle-v1")
    );
}

#[test]
fn runtime_state_dir_rejects_relative_and_parent_dir_paths() {
    for bad in [
        "var/lib/rustbgpd",
        "./state",
        "state",
        "/var/lib/../tmp/rustbgpd",
        "/var/lib/rustbgpd/..",
    ] {
        let toml_str = valid_toml().replace(
            "listen_port = 179",
            &format!("listen_port = 179\nruntime_state_dir = {bad:?}"),
        );
        let err = parse(&toml_str).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidRuntimeStateDir { .. }),
            "expected InvalidRuntimeStateDir for {bad:?}, got {err:?}"
        );
    }

    // Negative case: a clean absolute path is accepted.
    let ok = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\nruntime_state_dir = \"/var/lib/rustbgpd-clean\"",
    );
    let config = parse(&ok).unwrap();
    assert_eq!(
        config.runtime_state_dir(),
        PathBuf::from("/var/lib/rustbgpd-clean")
    );
}

#[test]
fn ipv6_neighbor_address_accepted() {
    let toml_str = valid_toml().replace("10.0.0.2", "2001:db8::1");
    let config = parse(&toml_str).unwrap();
    assert_eq!(config.neighbors[0].address, "2001:db8::1");
}

#[test]
fn ipv6_neighbor_default_families() {
    let toml_str = valid_toml().replace("10.0.0.2", "2001:db8::1");
    let config = parse(&toml_str).unwrap();
    let peers = config.to_peer_configs().unwrap();
    // IPv6 neighbor gets both IPv4 and IPv6 unicast by default
    assert_eq!(peers[0].0.peer.families.len(), 2);
    assert_eq!(peers[0].0.peer.families[0], (Afi::Ipv4, Safi::Unicast));
    assert_eq!(peers[0].0.peer.families[1], (Afi::Ipv6, Safi::Unicast));
}

#[test]
fn unknown_field_in_global_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
unknown_field = true

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn unknown_field_in_neighbor_rejected() {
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
hold_tme = 90
"#;
    let err = parse(toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn unknown_field_in_peer_group_rejected() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_tme = 90
"#;
    let err = parse(toml_str).unwrap_err();
    let ConfigError::Parse(parse_err) = err else {
        panic!("peer-group unknown field must be rejected by the TOML schema, got {err:?}");
    };
    let message = parse_err.to_string();
    assert!(message.contains("unknown field `hold_tme`"), "{message}");
}

#[test]
fn local_ipv6_nexthop_invalid_values_preserve_typed_payloads() {
    const SEMANTIC_REASON: &str =
        "address is not a valid IPv6 next-hop (loopback, link-local, multicast, or unspecified)";
    let malformed = "not-an-ipv6-address";
    let malformed_reason = malformed
        .parse::<std::net::Ipv6Addr>()
        .unwrap_err()
        .to_string();

    for (value, expected_reason) in [
        (malformed, malformed_reason.as_str()),
        ("::", SEMANTIC_REASON),
        ("::1", SEMANTIC_REASON),
        ("fe80::1", SEMANTIC_REASON),
        ("ff02::1", SEMANTIC_REASON),
    ] {
        let err = parse(&neighbor_with_nexthop(value)).unwrap_err();
        match err {
            ConfigError::InvalidLocalIpv6Nexthop {
                value: actual_value,
                reason,
            } => {
                assert_eq!(actual_value, value);
                assert_eq!(reason, expected_reason);
            }
            other => panic!("expected InvalidLocalIpv6Nexthop for {value:?}, got {other}"),
        }
    }
}

#[test]
fn standalone_peer_group_local_ipv6_nexthop_is_validated_without_members() {
    let value = "::";
    let toml_str = format!(
        r#"
{}

[peer_groups.unused]
local_ipv6_nexthop = "{value}"
"#,
        valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidLocalIpv6Nexthop {
            value: actual_value,
            reason,
        } => {
            assert_eq!(actual_value, value);
            assert_eq!(
                reason,
                "address is not a valid IPv6 next-hop (loopback, link-local, multicast, or unspecified)"
            );
        }
        other => panic!("expected InvalidLocalIpv6Nexthop, got {other}"),
    }
}

#[test]
fn local_ipv6_nexthop_global_accepted() {
    let config = parse(&neighbor_with_nexthop("2001:db8::1")).unwrap();
    assert_eq!(
        config.neighbors[0].local_ipv6_nexthop.as_deref(),
        Some("2001:db8::1")
    );
}

#[test]
fn absent_local_ipv6_nexthop_stays_none_after_resolution() {
    let config = parse(valid_toml()).unwrap();
    let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    assert_eq!(resolved.transport_config.local_ipv6_nexthop, None);
}

#[test]
fn peer_group_local_ipv6_nexthop_is_inherited_by_resolved_neighbor() {
    let value = "2001:db8::10";
    let toml_str = format!(
        r#"
{}

[peer_groups.ipv6]
local_ipv6_nexthop = "{value}"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "ipv6"
"#,
        valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    assert_eq!(config.neighbors[1].local_ipv6_nexthop, None);
    let resolved = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    assert_eq!(
        resolved.transport_config.local_ipv6_nexthop,
        Some(value.parse().unwrap())
    );
}

#[test]
fn neighbor_local_ipv6_nexthop_overrides_peer_group_value() {
    let group_value = "2001:db8::10";
    let neighbor_value = "2001:db8::20";
    let toml_str = format!(
        r#"
{}

[peer_groups.ipv6]
local_ipv6_nexthop = "{group_value}"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "ipv6"
local_ipv6_nexthop = "{neighbor_value}"
"#,
        valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let resolved = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    assert_eq!(
        resolved.transport_config.local_ipv6_nexthop,
        Some(neighbor_value.parse().unwrap())
    );
    assert_ne!(
        resolved.transport_config.local_ipv6_nexthop,
        Some(group_value.parse().unwrap())
    );
}

#[test]
fn local_ipv6_nexthop_validation_precedes_policy_validation() {
    let value = "not-an-ipv6-address";
    let toml_str = format!(
        "{}\nimport_policy = [{{ action = \"permit\", prefix = \"not-a-prefix\" }}]\n",
        neighbor_with_nexthop(value)
    );
    let expected_reason = value.parse::<std::net::Ipv6Addr>().unwrap_err().to_string();
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidLocalIpv6Nexthop {
            value: actual_value,
            reason,
        } => {
            assert_eq!(actual_value, value);
            assert_eq!(reason, expected_reason);
        }
        other => panic!("expected InvalidLocalIpv6Nexthop, got {other}"),
    }
}

#[test]
fn peer_group_inheritance_applies_to_resolved_neighbor() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.rs-clients]
hold_time = 30
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
role = "route_server"
strict_role = true

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rs-clients"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let resolved = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    assert_eq!(resolved.transport_config.peer.hold_time, 30);
    assert_eq!(
        resolved.transport_config.peer.families,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
    );
    assert!(resolved.transport_config.route_server_client);
    assert_eq!(
        resolved.transport_config.peer.local_role,
        Some(BgpRole::RouteServer)
    );
    assert!(resolved.transport_config.peer.strict_role);
    assert_eq!(resolved.peer_group.as_deref(), Some("rs-clients"));
}

#[test]
fn discard_attributes_inherit_canonicalize_and_explicit_empty_clears() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.rs-clients]
route_server_client = true
discard_path_attributes = [8, 4, 8]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rs-clients"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "rs-clients"
discard_path_attributes = []
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let inherited = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    let cleared = config.resolve_neighbor(&config.neighbors[2]).unwrap();
    assert_eq!(
        inherited.transport_config.discard_path_attributes.as_ref(),
        [4, 8]
    );
    assert!(cleared.transport_config.discard_path_attributes.is_empty());
}

#[test]
fn rfc_fix_honor_blackhole_requires_effective_communities() {
    let discard = "route_server_client = true\ndiscard_path_attributes = [4, 8]";
    let direct = format!("{}\n{discard}", valid_toml());
    let inherited = format!(
        "{}\npeer_group = \"rs\"\n[peer_groups.rs]\n{discard}",
        valid_toml()
    );
    let dynamic = dynamic_modes_toml(discard, 0);
    let enable = |source: &str| source.replace("[global]", "[global]\nhonor_blackhole = true");
    for source in [&direct, &inherited, &dynamic] {
        parse(source).expect("discard is allowed without BLACKHOLE handling");
        let error = parse(&enable(source)).unwrap_err().to_string();
        assert!(
            error.contains("honor_blackhole") && error.contains("discard_path_attributes"),
            "{error}"
        );
    }

    for override_codes in ["[]", "[4]"] {
        let cleared = enable(&inherited).replace(
            "[peer_groups.rs]",
            &format!("discard_path_attributes = {override_codes}\n[peer_groups.rs]"),
        );
        parse(&cleared).expect("the neighbor overrides its group's discard list");
    }
}

#[test]
fn discard_attributes_require_route_server_client_and_reject_protected_codes() {
    let missing_role = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
discard_path_attributes = [4]
"#,
        GLOBAL_HEADER = valid_toml()
    );
    assert!(
        parse(&missing_role)
            .unwrap_err()
            .to_string()
            .contains("requires route_server_client")
    );

    for code in [0, 1, 2, 3, 6, 7, 14, 15, 17, 18, 33, 35] {
        let toml_str = format!(
            r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
route_server_client = true
discard_path_attributes = [{code}]
"#,
            GLOBAL_HEADER = valid_toml()
        );
        let error = parse(&toml_str).unwrap_err().to_string();
        let expected = if code == 0 { "reserved" } else { "protected" };
        assert!(
            error.contains(expected),
            "code {code}: unexpected error: {error}"
        );
    }

    let accepted = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
route_server_client = true
discard_path_attributes = [8, 16, 32, 255]
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let resolved = parse(&accepted).unwrap().to_peer_configs().unwrap();
    assert_eq!(
        resolved[1].0.discard_path_attributes.as_ref(),
        [8, 16, 32, 255]
    );
}

#[test]
fn neighbor_values_override_peer_group_defaults() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.transit]
hold_time = 30
role = "provider"
strict_role = false

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "transit"
hold_time = 45
role = "customer"
strict_role = true
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let resolved = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    assert_eq!(resolved.transport_config.peer.hold_time, 45);
    assert_eq!(
        resolved.transport_config.peer.local_role,
        Some(BgpRole::Customer)
    );
    assert!(resolved.transport_config.peer.strict_role);
}

#[test]
fn bgp_role_on_ibgp_neighbor_is_rejected() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65001
role = "peer"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborConfig { field, reason, .. } => {
            assert_eq!(field, "role");
            assert!(reason.contains("eBGP"), "unexpected reason: {reason}");
        }
        other => panic!("expected InvalidNeighborConfig, got {other}"),
    }
}

#[test]
fn bgp_role_config_accepts_rfc_aliases() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
role = "rs"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
role = "rs-client"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();

    let rs = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    let client = config.resolve_neighbor(&config.neighbors[2]).unwrap();
    assert_eq!(
        rs.transport_config.peer.local_role,
        Some(BgpRole::RouteServer)
    );
    assert_eq!(
        client.transport_config.peer.local_role,
        Some(BgpRole::RouteServerClient)
    );
}

/// The published role enum is exactly the set of spellings serde accepts,
/// aliases included, and a misspelling fails both the schema and the parser.
#[test]
fn bgp_role_schema_enum_matches_accepted_spellings() {
    use serde::Deserialize as _;
    use serde::de::{self, Visitor};

    /// Records the variant names serde passes to `deserialize_enum`; serde
    /// includes every alias in that list.
    struct VariantNames<'a>(&'a mut Vec<&'static str>);
    impl<'de> de::Deserializer<'de> for VariantNames<'_> {
        type Error = de::value::Error;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("only enums are captured"))
        }
        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _: &'static str,
            variants: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            self.0.extend_from_slice(variants);
            Err(de::Error::custom("captured"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct identifier ignored_any
        }
    }

    let mut captured = Vec::new();
    let _ = BgpRoleConfig::deserialize(VariantNames(&mut captured));
    let accepted: std::collections::BTreeSet<String> =
        captured.into_iter().map(str::to_string).collect();
    assert!(accepted.contains("rs") && accepted.contains("rs-client"));

    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let published: std::collections::BTreeSet<String> = schema["$defs"]["BgpRoleConfig"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect();
    assert_eq!(published, accepted);

    // The canonical spelling is what the daemon serializes.
    assert_eq!(
        serde_json::to_value(BgpRoleConfig::RouteServer).unwrap(),
        "route_server"
    );
    assert_eq!(
        serde_json::to_value(BgpRoleConfig::RouteServerClient).unwrap(),
        "route_server_client"
    );

    let neighbor_with_role = |role: &str| {
        format!(
            "{}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\nrole = \"{role}\"\n",
            valid_toml()
        )
    };
    for role in &published {
        parse(&neighbor_with_role(role)).unwrap_or_else(|e| panic!("role {role:?}: {e}"));
    }
    let misspelled = "route-server";
    assert!(!published.contains(misspelled));
    assert!(parse(&neighbor_with_role(misspelled)).is_err());
}

#[test]
fn strict_role_without_role_is_rejected() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
strict_role = true
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    match err {
        ConfigError::InvalidNeighborConfig { field, reason, .. } => {
            assert_eq!(field, "strict_role");
            assert!(
                reason.contains("requires role"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected InvalidNeighborConfig, got {other}"),
    }
}

#[test]
fn undefined_peer_group_reference_is_rejected() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "missing"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(err, ConfigError::UndefinedPeerGroup { .. }));
}

#[test]
fn inbound_admission_defaults_off_and_validates_bounds() {
    // ADR-0120: opt-in — a config without the table parses with the
    // limiter disabled and the documented defaults.
    let default = parse(valid_toml()).unwrap();
    assert!(!default.inbound_admission.enabled);
    assert_eq!(default.inbound_admission.rate_per_minute, 12);
    assert_eq!(default.inbound_admission.burst, 5);
    assert_eq!(default.inbound_admission.v4_aggregation_len, 32);
    assert_eq!(default.inbound_admission.v6_aggregation_len, 64);
    assert_eq!(default.inbound_admission.table_capacity, 4096);

    let enabled = |extra: &str| {
        parse(&format!(
            "{}\n[inbound_admission]\nenabled = true\n{extra}\n",
            valid_toml()
        ))
    };
    assert!(enabled("").is_ok());
    for (rejected, needle) in [
        ("rate_per_minute = 0", "rate_per_minute"),
        ("burst = 0", "burst"),
        ("v4_aggregation_len = 7", "v4_aggregation_len"),
        ("v4_aggregation_len = 33", "v4_aggregation_len"),
        ("v6_aggregation_len = 15", "v6_aggregation_len"),
        ("v6_aggregation_len = 129", "v6_aggregation_len"),
        ("table_capacity = 63", "table_capacity"),
        ("table_capacity = 65537", "table_capacity"),
    ] {
        let error = enabled(rejected).unwrap_err().to_string();
        assert!(
            error.contains("inbound_admission") && error.contains(needle),
            "{rejected}: {error}"
        );
    }
    // Prefix lengths are structural and remain checked while disabled.
    for (rejected, needle) in [
        ("v4_aggregation_len = 7", "v4_aggregation_len"),
        ("v4_aggregation_len = 33", "v4_aggregation_len"),
        ("v6_aggregation_len = 15", "v6_aggregation_len"),
        ("v6_aggregation_len = 129", "v6_aggregation_len"),
    ] {
        let error = parse(&format!(
            "{}\n[inbound_admission]\nenabled = false\n{rejected}\n",
            valid_toml()
        ))
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("inbound_admission") && error.contains(needle),
            "{rejected}: {error}"
        );
    }
    // The non-structural limits are enforced only while the limiter is enabled.
    assert!(
        parse(&format!(
            "{}\n[inbound_admission]\nrate_per_minute = 0\n",
            valid_toml()
        ))
        .is_ok()
    );
}

/// Per-peer levels are keyed by the address a session span records as
/// `peer_addr`, which is canonical however the neighbor's address is
/// written, and every level parses as a `tracing` level.
#[test]
fn per_peer_log_levels_key_the_canonical_span_address() {
    let config = parse(&format!(
        "{}log_level = \"debug\"\n\n[[neighbors]]\naddress = \"2001:DB8:0::0002\"\n\
         remote_asn = 65003\nlog_level = \"trace\"\n",
        valid_toml()
    ))
    .unwrap();
    let levels = config.per_peer_log_levels();
    // Mutation-red: the configured spelling never equals the span's
    // `2001:db8::2`.
    assert_eq!(
        levels,
        [
            ("10.0.0.2".to_owned(), "debug".to_owned()),
            ("2001:db8::2".to_owned(), "trace".to_owned()),
        ]
    );
    for (_, level) in &levels {
        level
            .parse::<tracing_subscriber::filter::LevelFilter>()
            .unwrap();
    }
}

// ── RFC 9687 send hold timer config ─────────────────────────────

#[test]
fn send_hold_time_default_is_rfc9687_section6() {
    // hold_time 90 → max(480, 180) = 480 (8 minutes).
    let config = parse(valid_toml()).unwrap();
    assert_eq!(config.neighbors[0].send_hold_time, None);
    let peers = config.to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.send_hold_time, 480);
}

#[test]
fn send_hold_time_default_scales_with_large_hold_time() {
    // hold_time 300 → max(480, 600) = 600.
    let toml_str = valid_toml().replace("hold_time = 90", "hold_time = 300");
    let peers = parse(&toml_str).unwrap().to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.send_hold_time, 600);
}

#[test]
fn send_hold_time_explicit_value_applies() {
    let toml_str = valid_toml().replace("hold_time = 90", "hold_time = 90\nsend_hold_time = 120");
    let peers = parse(&toml_str).unwrap().to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.send_hold_time, 120);
}

#[test]
fn send_hold_time_zero_disables() {
    let toml_str = valid_toml().replace("hold_time = 90", "hold_time = 90\nsend_hold_time = 0");
    let peers = parse(&toml_str).unwrap().to_peer_configs().unwrap();
    assert_eq!(peers[0].0.peer.send_hold_time, 0);
}

#[test]
fn send_hold_time_not_greater_than_hold_time_rejected() {
    // RFC 9687 §4.4: non-zero SendHoldTime MUST be > HoldTime.
    let toml_str = valid_toml().replace("hold_time = 90", "hold_time = 90\nsend_hold_time = 90");
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::InvalidSendHoldTime {
            value: 90,
            hold_time: 90
        }
    ));
}

#[test]
fn send_hold_time_group_inherited_and_validated_against_neighbor_hold_time() {
    // Group supplies send_hold_time = 100; the neighbor overrides
    // hold_time to 120, making the effective pair invalid.
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.transit]
send_hold_time = 100

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "transit"
hold_time = 120
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::InvalidSendHoldTime {
            value: 100,
            hold_time: 120
        }
    ));
}

#[test]
fn send_hold_time_group_inheritance_applies() {
    let toml_str = format!(
        r#"
{GLOBAL_HEADER}

[peer_groups.transit]
send_hold_time = 900

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "transit"
"#,
        GLOBAL_HEADER = valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let resolved = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    assert_eq!(resolved.transport_config.peer.send_hold_time, 900);
}

#[test]
fn send_hold_time_change_is_a_runtime_neighbor_change() {
    // Reload classification matches hold_time: a changed send_hold_time
    // reports the neighbor as changed (session restart applies it).
    let config = parse(valid_toml()).unwrap();
    let old = config.neighbors[0].clone();
    let mut new = old.clone();
    new.send_hold_time = Some(600);
    let diff = super::diff_neighbors(std::slice::from_ref(&old), std::slice::from_ref(&new));
    assert_eq!(diff.changed.len(), 1);
    let changes = super::describe_neighbor_changes(&old, &new);
    assert!(
        changes
            .iter()
            .any(|c| c.render().contains("send_hold_time")),
        "{changes:?}"
    );
}

#[test]
fn per_neighbor_inline_policy_still_loads() {
    // Per-neighbor and per-group inline policy is NOT removed — only
    // the global fallback is.
    let toml_str = format!(
        "{}\nimport_policy = [{{ prefix = \"10.0.0.0/8\", ge = 8, le = 32, action = \"permit\" }}]\n",
        valid_toml()
    );
    let config = Config::load_toml_with_diagnostics(
        &tier_authorized_uds_test_config(&toml_str),
        "test.toml",
    )
    .unwrap();
    assert_ne!(config.neighbors[0].import_policy.len(), 0);
}

fn link_local_next_hop_toml(neighbor: &str, group: &str) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.fabric]
{group}

[[neighbors]]
remote_asn = 65002
peer_group = "fabric"
{neighbor}
"#
    )
}

#[test]
fn link_local_next_hop_is_opt_in_for_interface_bound_neighbors() {
    let scoped = "address = \"fe80::2\"\ninterface = \"lo\"";
    for (neighbor_field, group_field, expected) in [
        ("", "", false),
        ("link_local_next_hop = true", "", true),
        ("", "link_local_next_hop = true", true),
        (
            "link_local_next_hop = false",
            "link_local_next_hop = true",
            false,
        ),
    ] {
        let config = parse(&link_local_next_hop_toml(
            &format!("{scoped}\n{neighbor_field}"),
            group_field,
        ))
        .unwrap();
        let peers = config.to_peer_configs().unwrap();
        assert_eq!(
            peers[0].0.peer.link_local_next_hop, expected,
            "neighbor={neighbor_field:?} group={group_field:?}"
        );
    }
}

#[test]
fn link_local_next_hop_rejects_neighbors_without_interface_scope() {
    for (neighbor, group_field) in [
        ("address = \"10.0.0.2\"\nlink_local_next_hop = true", ""),
        ("address = \"2001:db8::2\"\nlink_local_next_hop = true", ""),
        ("address = \"10.0.0.2\"", "link_local_next_hop = true"),
    ] {
        let err = parse(&link_local_next_hop_toml(neighbor, group_field)).unwrap_err();
        match err {
            ConfigError::InvalidNeighborConfig { field, reason, .. } => {
                assert_eq!(field, "link_local_next_hop");
                assert!(reason.contains("interface-bound"), "{reason}");
            }
            other => panic!("expected InvalidNeighborConfig, got {other}"),
        }
    }
}

#[test]
fn admin_down_resolves_with_peer_group_inheritance_and_override() {
    let toml_str = format!(
        r#"
{}
[peer_groups.parked]
admin_down = true
admin_down_reason = "carrier outage"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "parked"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "parked"
admin_down = false

[[neighbors]]
address = "10.0.0.5"
remote_asn = 65005
admin_down = true
"#,
        valid_toml()
    );
    let config = parse(&toml_str).unwrap();
    let admin_down = |address: &str| {
        let neighbor = config
            .neighbors
            .iter()
            .find(|neighbor| neighbor.address == address)
            .unwrap();
        config.resolve_neighbor(neighbor).unwrap().admin_down
    };
    assert_eq!(admin_down("10.0.0.2"), None);
    assert_eq!(admin_down("10.0.0.3").as_deref(), Some("carrier outage"));
    assert_eq!(
        admin_down("10.0.0.4"),
        None,
        "neighbor false overrides group"
    );
    assert_eq!(admin_down("10.0.0.5").as_deref(), Some(""));
}

#[test]
fn admin_down_reason_longer_than_sent_shutdown_communication_is_rejected() {
    let fits = valid_toml().replace(
        "hold_time = 90",
        &format!(
            "hold_time = 90\nadmin_down = true\nadmin_down_reason = \"{}\"",
            "é".repeat(64)
        ),
    );
    parse(&fits).expect("128 bytes is the sent maximum");

    let neighbor = valid_toml().replace(
        "hold_time = 90",
        &format!(
            "hold_time = 90\nadmin_down_reason = \"{}\"",
            "x".repeat(129)
        ),
    );
    let err = parse(&neighbor).unwrap_err();
    assert!(
        matches!(&err, ConfigError::InvalidNeighborConfig { field, .. } if field == "admin_down_reason"),
        "{err}"
    );

    let group = format!(
        "{}\n[peer_groups.parked]\nadmin_down_reason = \"{}\"\n",
        valid_toml(),
        "x".repeat(129)
    );
    let err = parse(&group).unwrap_err();
    assert!(
        matches!(&err, ConfigError::InvalidNeighborConfig { address, field, .. }
            if address == "peer_group.parked" && field == "admin_down_reason"),
        "{err}"
    );
}

#[test]
fn admin_down_on_a_dynamic_range_peer_group_is_rejected() {
    let toml_str = format!(
        r#"
{}
[peer_groups.ixp]
admin_down = true

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ixp"
"#,
        valid_toml()
    );
    let err = parse(&toml_str).unwrap_err();
    assert!(
        matches!(&err, ConfigError::InvalidDynamicNeighbor { reason } if reason.contains("admin_down")),
        "{err}"
    );
    parse(&toml_str.replace("admin_down = true", "admin_down = false"))
        .expect("an explicit false is allowed");
}

/// The confirmed-transaction rollback check compares each neighbor with its
/// own prior record, not with another neighbor at the same address.
#[test]
fn rollback_limit_check_pairs_same_address_neighbors_by_interface() {
    let with_eth1_limit = |limit: u32| {
        parse(
            &same_address_pair("max_prefixes_out_ipv4_unicast = 100", "").replace(
                "interface = \"eth1\"\nremote_asn = 65002\n",
                &format!(
                    "interface = \"eth1\"\nremote_asn = 65002\n\
                     max_prefixes_out_ipv4_unicast = {limit}\n"
                ),
            ),
        )
        .unwrap()
    };
    let rollback = with_eth1_limit(10);
    assert_eq!(
        rollback.neighbors[1].max_prefixes_out_ipv4_unicast,
        std::num::NonZeroU32::new(10)
    );
    assert!(outbound_prefix_limits_loosen(
        &rollback,
        &with_eth1_limit(20)
    ));
    assert!(!outbound_prefix_limits_loosen(
        &rollback,
        &with_eth1_limit(10)
    ));
    let removed = parse(&same_address_pair(
        "max_prefixes_out_ipv4_unicast = 100",
        "",
    ))
    .unwrap();
    assert!(outbound_prefix_limits_loosen(&rollback, &removed));
}

/// The listener selects GTSM by peer address, so a same-address pair must
/// agree on the effective policy, inherited and disabled states included.
#[test]
fn same_address_neighbors_must_agree_on_gtsm() {
    let group = "[peer_groups.gtsm]\nttl_security = true\n";
    let pair = |eth0: &str, eth1: &str| {
        same_address_pair(eth0, group).replace(
            "interface = \"eth1\"\nremote_asn = 65002\n",
            &format!("interface = \"eth1\"\nremote_asn = 65002\n{eth1}\n"),
        )
    };
    for (eth0, eth1) in [
        ("ttl_security = true", ""),
        ("peer_group = \"gtsm\"", ""),
        (
            "ttl_security = true\nttl_security_hops = 2",
            "ttl_security = true",
        ),
        (
            "peer_group = \"gtsm\"",
            "ttl_security = false\npeer_group = \"gtsm\"",
        ),
    ] {
        assert_pair_refused(&pair(eth0, eth1), "ttl_security", "GTSM");
    }
    for (eth0, eth1) in [
        ("peer_group = \"gtsm\"", "peer_group = \"gtsm\""),
        ("ttl_security = true", "peer_group = \"gtsm\""),
        ("ttl_security = false", ""),
    ] {
        parse(&pair(eth0, eth1)).unwrap();
    }
}

/// Two neighbors that share a link-local address are diffed against their
/// own prior records: an unchanged pair in different peer groups is a no-op,
/// and a peer-group edit impacts only that group's member.
#[test]
fn same_address_neighbors_diff_against_their_own_records() {
    let groups = "[peer_groups.a]\n[peer_groups.b]\n";
    let config = |groups: &str| {
        parse(&same_address_pair("peer_group = \"a\"", groups).replace(
            "interface = \"eth1\"\nremote_asn = 65002\n",
            "interface = \"eth1\"\nremote_asn = 65002\npeer_group = \"b\"\n",
        ))
        .unwrap()
    };
    let current = config(groups);

    let unchanged = diff_config(&current, &config(groups));
    assert!(
        unchanged.effective_neighbor_impact.is_empty(),
        "{:?}",
        unchanged.effective_neighbor_impact
    );
    assert_eq!(unchanged.session_reset_entries(), 0);
    let class = classify_config_transaction_v1(&unchanged);
    assert!(class.unsupported_sections.is_empty(), "{class:?}");

    let changed = diff_config(
        &current,
        &config("[peer_groups.a]\nhold_time = 30\n[peer_groups.b]\n"),
    );
    let impacts = changed
        .effective_neighbor_impact
        .iter()
        .map(|impact| (impact.label(), impact.kind))
        .collect::<Vec<_>>();
    assert_eq!(
        impacts,
        [(
            "fe80::1%eth0".to_string(),
            EffectiveNeighborImpactKind::SessionReshape
        )]
    );
    assert_eq!(changed.session_reset_entries(), 1);
}

/// The TCP-AO startup pin matches each neighbor with its own live record,
/// so it never swaps one same-address neighbor for the other.
#[test]
fn tcp_ao_pin_keeps_same_address_neighbors_apart() {
    let ao =
        "tcp_ao = { key = \"secret\", send_id = 7, recv_id = 9, algorithm = \"hmac(sha256)\" }";
    let single = |extra: &str| {
        parse(&same_address_pair(extra, "").replace(
            "\n[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth1\"\nremote_asn = 65002\n",
            "\n",
        ))
        .unwrap()
    };
    let identities = |config: &Config| {
        config
            .neighbors
            .iter()
            .map(|neighbor| {
                (
                    neighbor.interface.clone().unwrap_or_default(),
                    neighbor.tcp_ao.is_some(),
                )
            })
            .collect::<Vec<_>>()
    };
    let owned = |pairs: &[(&str, bool)]| {
        pairs
            .iter()
            .map(|(interface, ao)| ((*interface).to_string(), *ao))
            .collect::<Vec<_>>()
    };

    // Dropping eth0's key and adding eth1 keeps eth0's live key and leaves
    // the new eth1 record alone.
    let live = single(ao);
    assert_eq!(identities(&live), owned(&[("eth0", true)]));
    let mut runtime = parse(&same_address_pair("", "")).unwrap();
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut runtime, &live).neighbors,
        1
    );
    assert_eq!(
        identities(&runtime),
        owned(&[("eth0", true), ("eth1", false)])
    );

    // Keeping only eth0 and adding a key to it pins eth0 to its own live
    // record; eth1's removal stands.
    let live = parse(&same_address_pair("", "")).unwrap();
    let mut runtime = single(ao);
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut runtime, &live).neighbors,
        1
    );
    assert_eq!(identities(&runtime), owned(&[("eth0", false)]));
}

#[test]
fn neighbor_address_rejects_ipv4_mapped_ipv6() {
    let err =
        parse(&valid_toml().replace(r#"address = "10.0.0.2""#, r#"address = "::ffff:10.0.0.2""#))
            .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("IPv4-mapped IPv6"), "{text}");
    assert!(text.contains("use the IPv4 form 10.0.0.2"), "{text}");
}

/// A link-local neighbor whose interface does not exist yet starts without a
/// scope; a reload that needs the interface at once refuses it.
#[test]
fn a_link_local_neighbor_may_wait_for_its_interface_only_at_startup() {
    let on = |interface: &str| {
        parse(&valid_toml().replace(
            "address = \"10.0.0.2\"\nremote_asn = 65002",
            &format!("address = \"fe80::1\"\ninterface = \"{interface}\"\nremote_asn = 65002"),
        ))
        .unwrap()
    };
    let scope = |config: &Config| {
        config.resolved_neighbors_for_startup().unwrap()[0]
            .transport_config
            .peer_scope_id
    };
    let absent = on("rbgp-absent0");
    let error = Config::validate_neighbor_interface(&absent.neighbors[0]).unwrap_err();
    assert!(
        error.contains("rbgp-absent0") && error.contains("does not exist"),
        "{error}"
    );
    assert_eq!(scope(&absent), None);

    let present = on("lo");
    Config::validate_neighbor_interface(&present.neighbors[0]).unwrap();
    assert!(scope(&present).is_some());
}

#[test]
fn hot_update_refuses_settings_for_another_peer() {
    let config = parse(valid_toml()).unwrap();
    let neighbor = &config.neighbors[0];
    let accepted = config.resolve_neighbor(neighbor).unwrap().transport_config;
    config
        .resolve_neighbor_for_hot_update(neighbor, &accepted)
        .expect("the same peer is updated");

    let mut other_interface = neighbor.clone();
    other_interface.interface = Some("eth0".to_string());
    let mut other_address = neighbor.clone();
    other_address.address = "10.0.0.9".to_string();
    for other in [other_interface, other_address] {
        let Err(error) = config.resolve_neighbor_for_hot_update(&other, &accepted) else {
            panic!("accepted {} for {}", other.label(), neighbor.label());
        };
        assert!(
            error
                .to_string()
                .contains("hot update does not match the accepted peer identity"),
            "{error}"
        );
    }
}

/// Explicit listen addresses open no scoped socket, so a link-local peer
/// could never connect.
#[test]
fn explicit_listen_addresses_refuse_link_local_peers() {
    let listening = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\nlisten_addresses = [\"192.0.2.1\", \"2001:db8::1\"]",
    );
    parse(&listening).unwrap();
    let neighbor = listening.replace(
        "address = \"10.0.0.2\"",
        "address = \"fe80::1\"\ninterface = \"eth0\"",
    );
    let range = format!(
        "{listening}\n[peer_groups.ix]\nhold_time = 90\n\n\
         [[dynamic_neighbors]]\nprefix = \"fe80::/64\"\npeer_group = \"ix\"\n"
    );
    for (toml, expected) in [
        (neighbor, "scoped IPv6 link-local peer"),
        (range, "scoped IPv6 link-local dynamic range"),
    ] {
        let error = parse(&toml).expect_err(expected).to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn contradictory_or_empty_settings_are_refused() {
    let base = format!(
        "{}\n[policy.definitions.known]\ndefault_action = \"permit\"\n",
        valid_toml()
    );
    let both = |direction: &str| {
        format!(
            "{direction}_policy = [{{ action = \"permit\", prefix = \"0.0.0.0/0\" }}]\n\
             {direction}_policy_chain = [\"known\"]\n"
        )
    };
    let neighbor =
        |settings: &str| base.replace("hold_time = 90", &format!("hold_time = 90\n{settings}"));
    let group = |settings: &str| format!("{base}\n[peer_groups.edge]\n{settings}");
    for (toml, expected) in [
        (
            neighbor(&both("export")),
            "export_policy and export_policy_chain are mutually exclusive",
        ),
        (
            group(&both("import")),
            "peer_group \"edge\": import_policy and import_policy_chain are mutually exclusive",
        ),
        (
            group(&both("export")),
            "peer_group \"edge\": export_policy and export_policy_chain are mutually exclusive",
        ),
        (
            group("families = [\"ipv4_unicast\"]\nrequired_families = [\"ipv6_unicast\"]\n"),
            "not in the configured family set",
        ),
        (neighbor("log_level = \"verbose\""), "verbose"),
        (
            base.replace(
                "address = \"10.0.0.2\"",
                "address = \"fe80::1\"\ninterface = \"  \"",
            ),
            "interface must not be empty",
        ),
        (
            base.replace(
                "listen_port = 179",
                "listen_port = 179\nruntime_state_dir = \"\"",
            ),
            "must not be empty",
        ),
        (
            base.replace("\"0.0.0.0:9179\"", "\"nope\""),
            "global.telemetry.prometheus_addr",
        ),
        (
            format!("{base}\n[mrt]\noutput_dir = \"  \"\n"),
            "output_dir must not be empty",
        ),
    ] {
        let error = parse(&toml).expect_err(expected).to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
    for (address, expected) in [
        ("", "grpc_tcp.address is required"),
        ("address = \"not-a-socket\"", "invalid grpc_tcp.address"),
    ] {
        let error = parse_strict(&format!(
            "{}\n[global.telemetry.grpc_tcp]\nenabled = true\n{address}\n",
            valid_toml_no_grpc_security()
        ))
        .expect_err(expected)
        .to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn neighbor_and_peer_group_local_address_inheritance_and_override() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-test-local-addr.sock"
principal = "local-admin"

[security.grpc.roles]
"local-admin" = "operator"

[peer_groups.ibgp_v4]
local_address = "10.255.0.1"

[peer_groups.ibgp_v6]
local_address = "FD00:00ff::0001"

[[neighbors]]
address = "10.255.0.2"
remote_asn = 65001
peer_group = "ibgp_v4"

[[neighbors]]
address = "10.255.0.3"
remote_asn = 65001
peer_group = "ibgp_v4"
local_address = "10.100.0.2"

[[neighbors]]
address = "fd00:ff::2"
remote_asn = 65001
peer_group = "ibgp_v6"

[[neighbors]]
address = "10.100.0.3"
remote_asn = 65002
"#;
    let config = Config::load_toml_with_diagnostics(toml_str, "test.toml").unwrap();
    // Canonicalized IPv6 spelling on peer group
    assert_eq!(
        config.peer_groups["ibgp_v6"].local_address.as_deref(),
        Some("fd00:ff::1")
    );

    // Inherited from peer group
    let r0 = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    assert_eq!(r0.local_address, Some("10.255.0.1".parse().unwrap()));
    assert_eq!(
        r0.transport_config.local_address,
        Some("10.255.0.1".parse().unwrap())
    );

    // Neighbor overrides peer group
    let r1 = config.resolve_neighbor(&config.neighbors[1]).unwrap();
    assert_eq!(r1.local_address, Some("10.100.0.2".parse().unwrap()));
    assert_eq!(
        r1.transport_config.local_address,
        Some("10.100.0.2".parse().unwrap())
    );

    // IPv6 inherited
    let r2 = config.resolve_neighbor(&config.neighbors[2]).unwrap();
    assert_eq!(r2.local_address, Some("fd00:ff::1".parse().unwrap()));
    assert_eq!(
        r2.transport_config.local_address,
        Some("fd00:ff::1".parse().unwrap())
    );

    // Without the option: None (same behavior as today)
    let r3 = config.resolve_neighbor(&config.neighbors[3]).unwrap();
    assert_eq!(r3.local_address, None);
    assert_eq!(r3.transport_config.local_address, None);

    // effective_redacted materializes inherited local_address and leaves unset omitted
    let effective = config.effective_redacted();
    assert_eq!(
        effective.neighbors[0].local_address.as_deref(),
        Some("10.255.0.1")
    );
    assert_eq!(
        effective.neighbors[1].local_address.as_deref(),
        Some("10.100.0.2")
    );
    assert_eq!(effective.neighbors[3].local_address, None);
}

#[test]
fn local_address_rejects_invalid_and_non_unicast_values() {
    // Unusable or malformed local_address values
    for bad in [
        "not-an-ip",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:10.0.0.1",
        "fe80::1",
    ] {
        let toml_str = valid_toml().replace(
            "remote_asn = 65002",
            &format!("remote_asn = 65002\nlocal_address = \"{bad}\""),
        );
        assert!(
            matches!(
                parse(&toml_str),
                Err(ConfigError::InvalidLocalAddress { .. })
            ),
            "neighbor local_address={bad} must fail"
        );
        let group_toml = format!(
            "{}\n[peer_groups.bad]\nlocal_address = \"{bad}\"\n",
            valid_toml()
        );
        assert!(
            matches!(
                parse(&group_toml),
                Err(ConfigError::InvalidLocalAddress { .. })
            ),
            "standalone peer_group local_address={bad} must fail"
        );
    }
}

#[test]
fn local_address_rejects_family_mismatch_link_local_and_unnumbered() {
    // Family mismatch on static neighbor
    let v6_on_v4 = valid_toml().replace(
        "remote_asn = 65002",
        "remote_asn = 65002\nlocal_address = \"fd00:ff::1\"",
    );
    assert!(
        parse(&v6_on_v4)
            .unwrap_err()
            .to_string()
            .contains("address family")
    );

    // Family mismatch inherited from peer group on dynamic range
    let dyn_mismatch = format!(
        "{}\n[peer_groups.v6]\nlocal_address = \"fd00:ff::1\"\n[[dynamic_neighbors]]\nprefix = \"10.0.0.0/24\"\npeer_group = \"v6\"\n",
        valid_toml()
    );
    assert!(
        parse(&dyn_mismatch)
            .unwrap_err()
            .to_string()
            .contains("address family")
    );

    // Refused for IPv6 link-local neighbor (direct and inherited)
    let link_local = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
address = "fe80::2"
interface = "eth0"
remote_asn = 65002
local_address = "fd00:ff::1"
"#;
    assert!(
        parse(link_local)
            .unwrap_err()
            .to_string()
            .contains("link-local")
    );

    // Refused for unnumbered (interface-only) neighbor (direct and inherited)
    let unnumbered = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
interface = "eth0"
remote_asn = "external"
local_address = "fd00:ff::1"
"#;
    assert!(
        parse(unnumbered)
            .unwrap_err()
            .to_string()
            .contains("unnumbered")
    );
    let unnumbered_inherited = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.g]
local_address = "fd00:ff::1"
[[neighbors]]
interface = "eth0"
remote_asn = "external"
peer_group = "g"
"#;
    assert!(
        parse(unnumbered_inherited)
            .unwrap_err()
            .to_string()
            .contains("unnumbered")
    );
}

#[test]
fn local_address_dynamic_link_local_prefix_table() {
    let cases = [
        ("fe80::/0", true),
        ("::/0", true),
        ("fe80::/8", true),
        ("fe80::/10", false),
        ("fe80::/64", false),
        ("febf::/16", false),
    ];
    for (prefix, expect_ok) in cases {
        let toml = format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.v6]
local_address = "fd00:ff::1"
[[dynamic_neighbors]]
prefix = "{prefix}"
peer_group = "v6"
"#
        );
        let res = parse(&toml);
        if expect_ok {
            assert!(
                res.is_ok(),
                "dynamic prefix {prefix} with group local_address should be accepted, got: {res:?}"
            );
        } else {
            let err = res
                .expect_err(&format!(
                    "dynamic prefix {prefix} inside fe80::/10 with group local_address must fail"
                ))
                .to_string();
            assert!(
                err.contains("link-local"),
                "dynamic prefix {prefix} error should mention link-local, got: {err}"
            );
        }
    }
}

#[test]
fn listen_addresses_dynamic_link_local_prefix_table() {
    let cases = [
        ("fe80::/0", true),
        ("::/0", true),
        ("fe80::/8", true),
        ("fe80::/10", false),
        ("fe80::/64", false),
        ("febf::/16", false),
    ];
    for (prefix, expect_ok) in cases {
        let toml = format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
listen_addresses = ["fd00:ff::1"]
[global.telemetry]
log_format = "json"
[peer_groups.v6]
[[dynamic_neighbors]]
prefix = "{prefix}"
peer_group = "v6"
"#
        );
        let res = parse(&toml);
        if expect_ok {
            assert!(
                res.is_ok(),
                "dynamic prefix {prefix} with explicit listen_addresses should be accepted, got: {res:?}"
            );
        } else {
            let err = res
                .expect_err(&format!(
                    "dynamic prefix {prefix} inside fe80::/10 with explicit listen_addresses must fail"
                ))
                .to_string();
            assert!(
                err.contains("link-local"),
                "dynamic prefix {prefix} error should mention link-local, got: {err}"
            );
        }
    }
}

#[test]
fn local_address_listen_addresses_reachability_policy() {
    // Dynamic range with local_address not in explicit listen_addresses is refused.
    let unreachable_dynamic = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
listen_addresses = ["10.255.0.1"]

[global.telemetry]
log_format = "json"

[peer_groups.other]
local_address = "10.255.0.99"

[[dynamic_neighbors]]
prefix = "10.10.0.0/24"
peer_group = "other"
"#;
    assert!(
        parse(unreachable_dynamic)
            .unwrap_err()
            .to_string()
            .contains("global.listen_addresses")
    );

    // Static neighbor with local_address not in explicit listen_addresses is accepted
    // (outgoing still works) with an advisory warning.
    let unreachable_static = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
listen_addresses = ["10.255.0.1"]

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.100.0.3"
remote_asn = 65002
local_address = "10.100.0.2"
"#;
    let config = parse(unreachable_static).unwrap();
    let advisories = config.advisories();
    assert!(
        advisories
            .iter()
            .any(|a| a.headline.contains("local_address") && a.detail.contains("10.100.0.2")),
        "expected unreachable local_address advisory, got: {advisories:?}"
    );
    // Outgoing source still uses the neighbor's local_address over listen_addresses.
    let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    assert_eq!(
        resolved.transport_config.local_address,
        Some("10.100.0.2".parse().unwrap())
    );

    // Wildcard listener (no listen_addresses) emits no local_address advisory.
    let wildcard = unreachable_static.replace("listen_addresses = [\"10.255.0.1\"]\n", "");
    let wildcard_cfg = parse(&wildcard).unwrap();
    assert!(
        !wildcard_cfg
            .advisories()
            .iter()
            .any(|a| a.headline.contains("local_address"))
    );
}

#[test]
fn local_address_reload_change_classifies_as_session_reset_and_replace() {
    let base = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.255.0.3"
remote_asn = 65001
local_address = "10.255.0.1"
"#;
    let next = base.replace("10.255.0.1", "10.255.0.9");
    let old_cfg = parse(base).unwrap();
    let new_cfg = parse(&next).unwrap();

    let changes = describe_neighbor_changes(&old_cfg.neighbors[0], &new_cfg.neighbors[0]);
    assert!(
        changes.iter().any(|c| {
            c.field == "local_address"
                && c.impact == Some(ConfigFieldImpact::SessionReset)
                && c.resets_session()
        }),
        "expected local_address SessionReset change, got: {changes:?}"
    );

    let actions = plan_reload_peer_actions(&old_cfg, &new_cfg).unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].kind, ReloadPeerActionKind::Replace);
}

fn local_asn_base_toml(extra: &str) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
{extra}
"#
    )
}

#[test]
fn local_asn_validation_accepts_ebgp_and_peer_group_inheritance() {
    let valid = local_asn_base_toml(
        r#"
[peer_groups.migrated]
local_asn = 65100

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65101
route_server_client = true

[[neighbors]]
address = "10.0.0.3"
remote_asn = "external"
peer_group = "migrated"

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
peer_group = "migrated"
local_asn = 65102

[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
peer_group = "migrated"
"#,
    );
    let cfg = parse(&valid).expect("valid local_asn config must parse");
    for (idx, expected) in [(0, 65101), (1, 65100), (2, 65102)] {
        let peer = &cfg
            .resolve_neighbor(&cfg.neighbors[idx])
            .unwrap()
            .transport_config
            .peer;
        assert_eq!(peer.local_asn, expected);
        assert_eq!(peer.global_asn, 65001);
    }
}

#[test]
fn local_asn_validation_refuses_invalid_values_and_non_ebgp_roles() {
    let bad_cases = [
        (
            "zero neighbor",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 0",
            "local_asn",
        ),
        ("zero group", "[peer_groups.g]\nlocal_asn = 0", "local_asn"),
        (
            "eq global neighbor",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65001",
            "global asn",
        ),
        (
            "eq global group",
            "[peer_groups.g]\nlocal_asn = 65001",
            "global asn",
        ),
        (
            "eq remote_asn",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65100\nlocal_asn = 65100",
            "requires eBGP",
        ),
        (
            "remote_asn internal",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = \"internal\"\nlocal_asn = 65100",
            "internal",
        ),
        (
            "ibgp numeric",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65001\nlocal_asn = 65100",
            "requires eBGP",
        ),
        (
            "rr neighbor",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100\nroute_reflector_client = true",
            "route_reflector_client",
        ),
        (
            "rr group",
            "[peer_groups.g]\nlocal_asn = 65100\nroute_reflector_client = true",
            "route_reflector_client",
        ),
        (
            "orr neighbor",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100\norr_vantage = \"10.0.0.9\"",
            "orr_vantage",
        ),
        (
            "orr group",
            "[peer_groups.g]\nlocal_asn = 65100\norr_vantage = \"10.0.0.9\"",
            "orr_vantage",
        ),
        (
            "dyn eq global",
            "[peer_groups.g]\nlocal_asn = 65100\n[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\npeer_group = \"g\"\nremote_asn = 65001",
            "requires eBGP",
        ),
        (
            "dyn eq local",
            "[peer_groups.g]\nlocal_asn = 65100\n[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\npeer_group = \"g\"\nremote_asn = 65100",
            "requires eBGP",
        ),
    ];
    for (label, snippet, expected_substr) in bad_cases {
        let err = parse(&local_asn_base_toml(snippet))
            .expect_err(&format!("{label} must be refused"))
            .to_string();
        assert!(
            err.contains(expected_substr),
            "{label}: expected error containing {expected_substr:?}, got: {err}"
        );
    }
}

#[test]
fn local_asn_refuses_export_prepend_as_self_across_config_paths_and_allows_import() {
    let load_case = |extra: &str| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("policies")).expect("mkdir");
        std::fs::write(
            dir.path().join("policies/core.rpol"),
            "policy prepend-self { term pad-self { prepend as self 1; accept } }\n",
        )
        .expect("write rpol");
        let full = tier_authorized_uds_test_config(&local_asn_base_toml(&format!(
            "[policy]\nrpol_files = [\"policies/core.rpol\"]\n{extra}"
        )));
        Config::load_toml_with_diagnostics_at(&full, "config.toml", Some(dir.path()))
    };

    let cases = [
        (
            "10.0.0.2",
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100\nexport_policy_chain = [\"prepend-self\"]",
        ),
        (
            "migrated",
            "[peer_groups.migrated]\nlocal_asn = 65100\nexport_policy_chain = [\"prepend-self\"]",
        ),
        (
            "10.0.0.2",
            "export_chain = [\"prepend-self\"]\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100",
        ),
        (
            "migrated",
            "export_chain = [\"prepend-self\"]\n[peer_groups.migrated]\nlocal_asn = 65100\n[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\npeer_group = \"migrated\"",
        ),
    ];
    for (owner, snippet) in cases {
        let err = load_case(snippet).unwrap_err();
        assert!(
            err.contains(owner) && err.contains("prepend-self") && err.contains("local_asn"),
            "error should name {owner} and prepend-self, got: {err}"
        );
    }

    load_case(
        "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100\nimport_policy_chain = [\"prepend-self\"]",
    )
    .expect("import policy prepend as self must remain allowed with local_asn");
}

#[test]
fn local_asn_reload_change_classifies_as_session_reset_and_replace() {
    let base = local_asn_base_toml(
        "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100\n\
         [[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003",
    );
    let updated = base.replace("local_asn = 65100", "local_asn = 65101");
    let old_cfg = parse(&base).unwrap();
    let new_cfg = parse(&updated).unwrap();

    let changes = describe_neighbor_changes(&old_cfg.neighbors[0], &new_cfg.neighbors[0]);
    assert!(
        changes.iter().any(|c| {
            c.field == "local_asn"
                && c.impact == Some(ConfigFieldImpact::SessionReset)
                && c.resets_session()
        }),
        "expected local_asn SessionReset diff for 10.0.0.2, got: {changes:?}"
    );
    let actions = crate::config::plan_reload_peer_actions(&old_cfg, &new_cfg).unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0].key.address,
        "10.0.0.2".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        actions[0].kind,
        crate::config::ReloadPeerActionKind::Replace
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "table-driven validation matrix for local_asn_mode, inheritance, and route-server client restrictions"
)]
fn local_asn_mode_validation_rules_and_rs_client_limit() {
    // Valid modes with local_asn (neighbor & peer group & inheritance).
    for mode in ["replace", "keep-global", "prepend-both"] {
        let cfg = parse(&local_asn_base_toml(&format!(
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nlocal_asn = 65100\nlocal_asn_mode = \"{mode}\""
        )))
        .expect("valid local_asn_mode must pass");
        let resolved = cfg.resolve_neighbor(&cfg.neighbors[0]).unwrap();
        assert_eq!(resolved.transport_config.peer.local_asn_mode.as_str(), mode);
        assert_eq!(
            resolved
                .local_asn_mode
                .map(rustbgpd_fsm::LocalAsnMode::as_str),
            Some(mode)
        );
    }

    // Neighbor inheriting local_asn from group can override local_asn_mode.
    let inherited = parse(&local_asn_base_toml(
        r#"[peer_groups.migrated]
local_asn = 65100
local_asn_mode = "keep-global"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "migrated"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "migrated"
local_asn_mode = "prepend-both"
"#,
    ))
    .unwrap();
    let r0 = inherited.resolve_neighbor(&inherited.neighbors[0]).unwrap();
    let r1 = inherited.resolve_neighbor(&inherited.neighbors[1]).unwrap();
    assert_eq!(
        r0.transport_config.peer.local_asn_mode,
        rustbgpd_fsm::LocalAsnMode::KeepGlobal
    );
    assert_eq!(
        r1.transport_config.peer.local_asn_mode,
        rustbgpd_fsm::LocalAsnMode::PrependBoth
    );

    // Route-server client allows replace (explicit or default) and refuses keep-global / prepend-both.
    parse(&local_asn_base_toml(
        r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
route_server_client = true
local_asn = 65100
local_asn_mode = "replace"
"#,
    ))
    .expect("RS client with local_asn_mode = replace must be accepted");

    for (case, snippet) in [
        (
            "neighbor without local_asn",
            r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn_mode = "keep-global"
"#,
        ),
        (
            "peer group without local_asn",
            r#"[peer_groups.g]
local_asn_mode = "keep-global"
"#,
        ),
        (
            "unknown mode on neighbor",
            r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
local_asn_mode = "dual-as"
"#,
        ),
        (
            "unknown mode on group",
            r#"[peer_groups.g]
local_asn = 65100
local_asn_mode = "bogus"
"#,
        ),
        (
            "RS client neighbor keep-global",
            r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
route_server_client = true
local_asn = 65100
local_asn_mode = "keep-global"
"#,
        ),
        (
            "RS client neighbor prepend-both",
            r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
route_server_client = true
local_asn = 65100
local_asn_mode = "prepend-both"
"#,
        ),
        (
            "RS client peer group prepend-both",
            r#"[peer_groups.rs]
route_server_client = true
local_asn = 65100
local_asn_mode = "prepend-both"
"#,
        ),
        (
            "RS client neighbor inheriting keep-global from group",
            r#"[peer_groups.g]
local_asn = 65100
local_asn_mode = "keep-global"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "g"
route_server_client = true
"#,
        ),
        (
            "RS client group with neighbor overriding to prepend-both",
            r#"[peer_groups.rs]
route_server_client = true
local_asn = 65100
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rs"
local_asn_mode = "prepend-both"
"#,
        ),
    ] {
        assert!(
            parse(&local_asn_base_toml(snippet)).is_err(),
            "{case} must be rejected"
        );
    }
}

#[test]
fn local_asn_mode_reload_resets_only_that_neighbor_and_default_replace_is_noop() {
    let base = local_asn_base_toml(
        r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
local_asn = 65100
"#,
    );
    let explicit_replace = local_asn_base_toml(
        r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
local_asn_mode = "replace"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
local_asn = 65100
"#,
    );
    let keep_global = local_asn_base_toml(
        r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
local_asn_mode = "keep-global"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
local_asn = 65100
"#,
    );
    let old_cfg = parse(&base).unwrap();
    let noop_cfg = parse(&explicit_replace).unwrap();
    let new_cfg = parse(&keep_global).unwrap();

    assert!(
        crate::config::plan_reload_peer_actions(&old_cfg, &noop_cfg)
            .unwrap()
            .is_empty(),
        "explicit local_asn_mode = \"replace\" must not reset a session already on default replace"
    );

    let changes = describe_neighbor_changes(&old_cfg.neighbors[0], &new_cfg.neighbors[0]);
    assert!(
        changes.iter().any(|c| {
            c.field == "local_asn_mode"
                && c.impact == Some(ConfigFieldImpact::SessionReset)
                && c.resets_session()
        }),
        "expected local_asn_mode SessionReset diff, got: {changes:?}"
    );
    let actions = crate::config::plan_reload_peer_actions(&old_cfg, &new_cfg).unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0].key.address,
        "10.0.0.2".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        actions[0].kind,
        crate::config::ReloadPeerActionKind::Replace
    );
}

#[test]
fn local_asn_mode_explicit_replace_over_group_mode_resets_only_that_neighbor() {
    for group_mode in ["keep-global", "prepend-both"] {
        let inherited_toml = local_asn_base_toml(&format!(
            r#"[peer_groups.migrating]
local_asn = 65100
local_asn_mode = "{group_mode}"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "migrating"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "migrating"
"#
        ));
        let explicit_replace_toml = local_asn_base_toml(&format!(
            r#"[peer_groups.migrating]
local_asn = 65100
local_asn_mode = "{group_mode}"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "migrating"
local_asn_mode = "replace"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "migrating"
"#
        ));

        let inherited = parse(&inherited_toml).unwrap();
        let explicit_replace = parse(&explicit_replace_toml).unwrap();

        for (direction, before, after) in [
            ("add explicit replace", &inherited, &explicit_replace),
            ("remove explicit replace", &explicit_replace, &inherited),
        ] {
            let raw_diff = crate::config::diff_neighbors(&before.neighbors, &after.neighbors);
            assert_eq!(
                raw_diff
                    .changed
                    .iter()
                    .map(|n| n.address.as_str())
                    .collect::<Vec<_>>(),
                vec!["10.0.0.2"],
                "{group_mode} ({direction}): raw diff must report only 10.0.0.2"
            );

            let actions = crate::config::plan_reload_peer_actions(before, after).unwrap();
            assert_eq!(
                actions.len(),
                1,
                "{group_mode} ({direction}): only one session must reset"
            );
            assert_eq!(
                actions[0].key.address,
                "10.0.0.2".parse::<IpAddr>().unwrap(),
                "{group_mode} ({direction})"
            );
            assert_eq!(
                actions[0].kind,
                crate::config::ReloadPeerActionKind::Replace,
                "{group_mode} ({direction})"
            );

            let cfg_diff = crate::config::diff_config(before, after);
            assert_eq!(cfg_diff.neighbors.changed.len(), 1);
            assert_eq!(cfg_diff.neighbors.changed[0].address, "10.0.0.2");
            assert!(
                cfg_diff.neighbors.changed[0].resets_session,
                "{group_mode} ({direction}): direct summary must mark session reset"
            );
            assert!(
                !crate::config::transaction_keeps_session(&cfg_diff.neighbors.changed[0].changes),
                "{group_mode} ({direction}): transaction must rebuild session, not keep it"
            );

            let tx_class = crate::config::classify_config_transaction_v1(&cfg_diff);
            assert_eq!(
                tx_class.unsupported_sections,
                Vec::<String>::new(),
                "{group_mode} ({direction}): transaction must be supported"
            );
            assert!(
                tx_class
                    .supported_sections
                    .iter()
                    .any(|s| s == crate::config::TRANSACTION_NEIGHBOR_MODIFY_SECTION),
                "{group_mode} ({direction}): transaction must classify as neighbor modify, got {:?}",
                tx_class.supported_sections
            );
        }
    }
}

#[test]
fn local_asn_mode_explicit_replace_without_group_mode_resets_nothing() {
    let no_group_default = parse(&local_asn_base_toml(
        r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
"#,
    ))
    .unwrap();
    let no_group_explicit = parse(&local_asn_base_toml(
        r#"[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
local_asn = 65100
local_asn_mode = "replace"
"#,
    ))
    .unwrap();
    for (before, after) in [
        (&no_group_default, &no_group_explicit),
        (&no_group_explicit, &no_group_default),
    ] {
        assert_eq!(
            crate::config::plan_reload_peer_actions(before, after).unwrap(),
            Vec::new()
        );
        let cfg_diff = crate::config::diff_config(before, after);
        assert_eq!(cfg_diff.effective_neighbor_impact.len(), 0);
        assert!(
            cfg_diff
                .neighbors
                .changed
                .iter()
                .all(|c| !c.resets_session && c.config_only())
        );
    }
}

#[test]
fn local_asn_mode_peer_group_explicit_replace_must_be_noop() {
    let base = local_asn_base_toml(
        "[peer_groups.migrated]\nlocal_asn = 65100\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"migrated\"\n",
    );
    let explicit = local_asn_base_toml(
        "[peer_groups.migrated]\nlocal_asn = 65100\nlocal_asn_mode = \"replace\"\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"migrated\"\n",
    );
    let old = parse(&base).unwrap();
    let new = parse(&explicit).unwrap();
    assert_eq!(
        crate::config::plan_reload_peer_actions(&old, &new).unwrap(),
        Vec::new(),
        "resolved sessions must be unchanged"
    );
    let changes = crate::config::describe_peer_group_changes(
        &old.peer_groups["migrated"],
        &new.peer_groups["migrated"],
    );
    assert!(
        !changes
            .iter()
            .any(crate::config::FieldChange::resets_session),
        "got: {changes:?}"
    );
    let cfg_diff = crate::config::diff_config(&old, &new);
    assert_eq!(cfg_diff.peer_groups.changed, Vec::<String>::new());

    // Combining explicit default "replace" with another group field change
    // must still report the group as changed via raw struct equality.
    let explicit_plus_hold = local_asn_base_toml(
        "[peer_groups.migrated]\nlocal_asn = 65100\nlocal_asn_mode = \"replace\"\nhold_time = 60\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"migrated\"\n",
    );
    let with_hold = parse(&explicit_plus_hold).unwrap();
    let hold_diff = crate::config::diff_peer_groups(&old.peer_groups, &with_hold.peer_groups);
    assert_eq!(hold_diff.changed, vec!["migrated"]);

    // Changing from implicit default to a non-default mode still counts.
    let keep_global = parse(&local_asn_base_toml(
        "[peer_groups.migrated]\nlocal_asn = 65100\nlocal_asn_mode = \"keep-global\"\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\npeer_group = \"migrated\"\n",
    ))
    .unwrap();
    let mode_diff = crate::config::diff_peer_groups(&old.peer_groups, &keep_global.peer_groups);
    assert_eq!(mode_diff.changed, vec!["migrated"]);
}
