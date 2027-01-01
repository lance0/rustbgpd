use super::*;

// --- RPKI config tests ---

#[test]
fn rfc_rule_rov_retention_is_global_even_with_per_peer_pre_policy() {
    let input = format!(
        "{}\n{}",
        rpki_limits_toml("local_revalidation = true"),
        r#"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
retain_pre_policy = true

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
retain_pre_policy = false
"#
    );
    let config = parse(&input).unwrap();
    assert_eq!(config.neighbors.len(), 2);
    for (neighbor, full) in config.neighbors.iter().zip([true, false]) {
        let transport = config.resolve_neighbor(neighbor).unwrap().transport_config;
        assert_eq!(transport.retain_pre_policy, full);
        assert!(transport.local_revalidation);
    }
    let err = parse(&format!("{input}local_revalidation = false")).unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown field `local_revalidation`"),
        "{err}"
    );
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_rtr_default_retries_before_first_success() {
    use rustbgpd_rpki::{CacheInventoryAttachment, RtrClient, RtrClientConfig};
    use tokio::time::{Duration, Instant, advance};

    let config = parse(&rpki_toml("")).unwrap();
    let cache = &config.rpki.as_ref().unwrap().cache_servers[0];
    let server_addr = cache.address.parse().unwrap();
    let (_attachment, updates, _queries) = CacheInventoryAttachment::new([server_addr]);
    let (tx, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    let mut rtr_config = RtrClientConfig::new(server_addr);
    rtr_config.refresh_interval = cache.refresh_interval;
    rtr_config.retry_interval = cache.retry_interval;
    rtr_config.expire_interval = cache.expire_interval;
    rtr_config.max_expire_interval = cache.max_expire_interval;
    let client = RtrClient::new(rtr_config, updates).with_dialer(move |_| {
        tx.send(Instant::now()).unwrap();
        std::future::ready(Err(std::io::ErrorKind::ConnectionRefused.into()))
    });
    let start = Instant::now();
    let handle = tokio::spawn(client.run());
    tokio::task::yield_now().await;
    assert_eq!(attempts.try_recv().unwrap(), start);
    for elapsed in [600, 1200] {
        advance(Duration::from_secs(599)).await;
        tokio::task::yield_now().await;
        assert!(attempts.is_empty());
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.try_recv().unwrap() - start,
            Duration::from_secs(elapsed)
        );
    }
    handle.abort();
}

#[test]
fn rfc_rule_rtr_cache_auth_accepts_full_printable_keys() {
    let key = "0123456789abcdef".repeat(5);
    let config = parse(&rpki_toml(&format!("md5_password = {key:?}"))).unwrap();
    assert_eq!(
        config.rpki.unwrap().cache_servers[0]
            .md5_password
            .as_deref(),
        Some(key.as_str())
    );
    for algorithm in ["hmac(sha1)", "cmac(aes128)"] {
        let config = parse(&rpki_toml(&format!(
            "tcp_ao = {{ key = {key:?}, send_id = 1, recv_id = 2, algorithm = {algorithm:?} }}"
        )))
        .unwrap();
        let cache = &config.rpki.as_ref().unwrap().cache_servers[0];
        let ring = transport_tcp_ao_keyring(cache.tcp_ao.as_ref().unwrap());
        let selected = ring.selected().unwrap();
        assert_eq!(selected.key.as_ref(), key.as_str());
        assert_eq!(selected.algorithm.linux_name(), algorithm);
    }
}

#[test]
fn rpki_single_cache_server_parses() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"
"#;
    let config = parse(toml_str).unwrap();
    let rpki = config.rpki.as_ref().unwrap();
    assert_eq!(rpki.cache_servers.len(), 1);
    assert_eq!(rpki.cache_servers[0].address, "127.0.0.1:3323");
    // Check defaults
    assert_eq!(rpki.cache_servers[0].refresh_interval, 3600);
    assert_eq!(rpki.cache_servers[0].retry_interval, 600);
    assert_eq!(rpki.cache_servers[0].expire_interval, 7200);
    assert_eq!(rpki.cache_servers[0].max_expire_interval, None);
}

#[test]
fn rpki_multiple_cache_servers_parses() {
    let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[rpki]
[[rpki.cache_servers]]
address = "10.0.0.10:3323"
refresh_interval = 1800
retry_interval = 300
expire_interval = 3600

[[rpki.cache_servers]]
address = "10.0.0.11:8282"
"#;
    let config = parse(toml_str).unwrap();
    let rpki = config.rpki.as_ref().unwrap();
    assert_eq!(rpki.cache_servers.len(), 2);
    assert_eq!(rpki.cache_servers[0].refresh_interval, 1800);
    assert_eq!(rpki.cache_servers[0].retry_interval, 300);
    assert_eq!(rpki.cache_servers[0].expire_interval, 3600);
    // Second server uses defaults
    assert_eq!(rpki.cache_servers[1].refresh_interval, 3600);
}

#[test]
fn rpki_absent_means_none() {
    let config = parse(valid_toml()).unwrap();
    assert!(config.rpki.is_none());
}

#[test]
fn rpki_policy_match_rpki_validation_parses() {
    let toml = community_export_toml(
        r#"action = "deny"
            match_rpki_validation = "invalid""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let export = peers[0].3.as_ref().unwrap();
    assert_eq!(export.policies[0].entries.len(), 1);
    assert_eq!(
        export.policies[0].entries[0].match_rpki_validation,
        Some(rustbgpd_wire::RpkiValidation::Invalid)
    );
}

#[test]
fn rpki_policy_match_rpki_validation_valid() {
    let toml = community_export_toml(
        r#"action = "permit"
            match_rpki_validation = "valid""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let export = peers[0].3.as_ref().unwrap();
    assert_eq!(
        export.policies[0].entries[0].match_rpki_validation,
        Some(rustbgpd_wire::RpkiValidation::Valid)
    );
}

#[test]
fn rpki_policy_match_rpki_validation_not_found() {
    let toml = community_export_toml(
        r#"action = "permit"
            match_rpki_validation = "not_found""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let export = peers[0].3.as_ref().unwrap();
    assert_eq!(
        export.policies[0].entries[0].match_rpki_validation,
        Some(rustbgpd_wire::RpkiValidation::NotFound)
    );
}

#[test]
fn rpki_policy_match_rpki_validation_bad_value_rejected() {
    let toml = community_toml(
        r#"action = "deny"
            match_rpki_validation = "unknown_state""#,
    );
    assert!(parse(&toml).is_err());
}

#[test]
fn rpki_policy_match_rpki_validation_standalone() {
    // match_rpki_validation alone (without prefix/community/aspath) is valid in export policy
    let toml = community_export_toml(
        r#"action = "deny"
            match_rpki_validation = "invalid""#,
    );
    assert!(parse(&toml).is_ok());
}

#[test]
fn rpki_policy_match_rpki_validation_import_accepted() {
    let toml = community_toml(
        r#"action = "deny"
            match_rpki_validation = "invalid""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert_eq!(
        import.policies[0].entries[0].match_rpki_validation,
        Some(rustbgpd_wire::RpkiValidation::Invalid)
    );
}

#[test]
fn aspa_policy_match_aspa_validation_import_accepted() {
    let toml = community_toml(
        r#"action = "deny"
            match_aspa_validation = "invalid""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let import = peers[0].2.as_ref().unwrap();
    assert_eq!(
        import.policies[0].entries[0].match_aspa_validation,
        Some(rustbgpd_wire::AspaValidation::Invalid)
    );
}

#[test]
fn aspa_policy_match_aspa_validation_export_parses() {
    let toml = community_export_toml(
        r#"action = "deny"
            match_aspa_validation = "invalid""#,
    );
    let config = parse(&toml).unwrap();
    let peers = config.to_peer_configs().unwrap();
    let export = peers[0].3.as_ref().unwrap();
    assert_eq!(
        export.policies[0].entries[0].match_aspa_validation,
        Some(rustbgpd_wire::AspaValidation::Invalid)
    );
}

#[test]
fn rpki_cache_address_accepts_dns_hostname_and_keeps_configured_text() {
    for address in [
        "rpki.example.com:3323",
        "RTR.Example.NET:3323",
        "localhost:3323",
        "rtr.example.net.:3323",
        "a-b.c0.example:65535",
        "1.example:1",
        "rtr.example.invalid:3323",
    ] {
        let config = parse(&rpki_toml("").replace("127.0.0.1:3323", address))
            .unwrap_or_else(|e| panic!("expected address {address:?} to be accepted: {e}"));
        assert_eq!(
            config.rpki.as_ref().unwrap().cache_servers[0].address,
            address
        );
    }
    let label63 = "a".repeat(63);
    // Four labels of 63+63+63+61 bytes plus three dots are the 253-byte maximum.
    let max_host = format!("{label63}.{label63}.{label63}.{}:3323", "b".repeat(61));
    let config = parse(&rpki_toml("").replace("127.0.0.1:3323", &max_host)).unwrap();
    assert_eq!(
        config.rpki.as_ref().unwrap().cache_servers[0].address,
        max_host
    );
}

#[test]
fn rpki_cache_address_rejects_malformed_hostnames_and_ports() {
    let too_long_host = format!(
        "{}.{}.{}.{}.example",
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63)
    );
    let label64 = format!("{}.example", "a".repeat(64));
    let cases: Vec<(String, &str)> = vec![
        (String::new(), "missing address"),
        ("rtr.example.net".to_string(), "missing port"),
        (":3323".to_string(), "missing host"),
        ("rtr.example.net:0".to_string(), "port must be > 0"),
        ("rtr.example.net:00000".to_string(), "port must be > 0"),
        ("127.0.0.1:0".to_string(), "port must be > 0"),
        ("[2001:db8::1]:0".to_string(), "port must be > 0"),
        ("rtr.example.net:".to_string(), "invalid port"),
        ("rtr.example.net:abc".to_string(), "invalid port"),
        ("rtr.example.net:65536".to_string(), "invalid port"),
        ("rtr.example.net:+3323".to_string(), "invalid port"),
        ("rtr.example.net:-1".to_string(), "invalid port"),
        ("rtr.example.net: 3323".to_string(), "without whitespace"),
        ("rtr example.net:3323".to_string(), "without whitespace"),
        (
            "bad_label.example:3323".to_string(),
            "invalid character '_'",
        ),
        (
            "-bad.example:3323".to_string(),
            "must not start or end with '-'",
        ),
        (
            "bad-.example:3323".to_string(),
            "must not start or end with '-'",
        ),
        (".bad.example:3323".to_string(), "empty label"),
        ("bad..example:3323".to_string(), "empty label"),
        ("bad.example..:3323".to_string(), "empty label"),
        ("bad..example.:3323".to_string(), "empty label"),
        ("rtr.exämple:3323".to_string(), "invalid character"),
        ("rtr%zone.example:3323".to_string(), "invalid character"),
        ("127.0.0.1.2:3323".to_string(), "invalid IPv4 address"),
        ("999.999.999.999:3323".to_string(), "invalid IPv4 address"),
        ("2001:db8::1:3323".to_string(), "bracket IPv6"),
        (format!("{label64}.example:3323"), "maximum is 63"),
        (format!("{too_long_host}:3323"), "maximum is 253"),
    ];
    for (address, expected) in cases {
        let source = rpki_toml("").replace("127.0.0.1:3323", &address);
        let err = parse(&source).unwrap_err().to_string();
        assert!(
            err.contains("invalid RPKI config: cache_servers[0]"),
            "{address:?}: {err}"
        );
        assert!(
            err.contains(&format!("invalid address {address:?}")),
            "{address:?}: {err}"
        );
        assert!(
            err.contains(expected),
            "{address:?}: expected {expected:?} in {err}"
        );
    }
}

#[test]
fn rpki_cache_address_rejects_auth_on_hostname() {
    for (fields, field) in [
        ("md5_password = \"rtr-key\"", "md5_password"),
        (
            "tcp_ao = { key = \"rtr-key\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }",
            "tcp_ao",
        ),
    ] {
        let source = rpki_toml(fields).replace("127.0.0.1:3323", "rtr.example.net:3323");
        let err = parse(&source).unwrap_err().to_string();
        assert!(err.contains("cache_servers[0]"), "{field}: {err}");
        assert!(
            err.contains(&format!(
                "{field} is not supported for a DNS hostname address"
            )),
            "{field}: {err}"
        );
    }
}

#[test]
fn rpki_cache_address_rejects_duplicate_exact_hostname_text() {
    let mut source = rpki_toml("").replace("127.0.0.1:3323", "rtr.example.net:3323");
    source.push_str(
        r#"
[[rpki.cache_servers]]
address = "rtr.example.net:3323"
"#,
    );
    let err = parse(&source).unwrap_err().to_string();
    assert!(
        err.contains("invalid RPKI config: cache_servers[1]"),
        "{err}"
    );
    assert!(
        err.contains(r#"duplicate address "rtr.example.net:3323""#),
        "{err}"
    );
    assert!(err.contains("matches cache_servers[0]"), "{err}");
}

#[test]
fn rpki_cache_address_allows_distinct_hostname_text_and_mixed_numeric() {
    let mut source = rpki_toml("").replace("127.0.0.1:3323", "rtr.example.net:3323");
    source.push_str(
        r#"
[[rpki.cache_servers]]
address = "RTR.example.net:3323"

[[rpki.cache_servers]]
address = "rtr.example.net.:3323"

[[rpki.cache_servers]]
address = "rtr.example.net:3324"

[[rpki.cache_servers]]
address = "192.0.2.1:3323"
"#,
    );
    assert!(parse(&source).is_ok());
}

#[test]
fn rpki_cache_address_rejects_canonical_duplicate() {
    let mut source = rpki_toml("").replace("127.0.0.1:3323", "[2001:0db8::1]:3323");
    source.push_str(
        r#"
[[rpki.cache_servers]]
address = "[2001:db8:0:0:0:0:0:1]:3323"
"#,
    );
    let err = parse(&source).unwrap_err().to_string();
    assert!(err.contains("cache_servers[1]"), "{err}");
    assert!(err.contains(r#""[2001:db8:0:0:0:0:0:1]:3323""#), "{err}");
}

#[test]
fn rpki_cache_address_accepts_unique_numeric_ipv4_and_ipv6() {
    let mut source = rpki_toml("");
    source.push_str(
        r#"
[[rpki.cache_servers]]
address = "[2001:db8::1]:3323"
"#,
    );
    assert!(parse(&source).is_ok());
}

#[test]
fn rpki_zero_refresh_interval_rejected() {
    let err = parse(&rpki_toml("refresh_interval = 0"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("cache_servers[0]: refresh_interval"), "{err}");
}

#[test]
fn rpki_zero_retry_interval_rejected() {
    let err = parse(&rpki_toml("retry_interval = 0"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("cache_servers[0]: retry_interval"), "{err}");
}

#[test]
fn rpki_zero_expire_interval_rejected() {
    let err = parse(&rpki_toml("expire_interval = 0"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("cache_servers[0]: expire_interval"), "{err}");
}

#[test]
fn rpki_expire_less_than_refresh_rejected() {
    let err = parse(&rpki_toml(
        "refresh_interval = 3600\nexpire_interval = 1800",
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("cache_servers[0]: expire_interval"), "{err}");
}

#[test]
fn rpki_expire_equals_refresh_accepted() {
    assert!(
        parse(&rpki_toml(
            "refresh_interval = 3600\nexpire_interval = 3600",
        ))
        .is_ok()
    );
}

#[test]
fn rpki_valid_custom_timers_accepted() {
    let config = parse(&rpki_toml(
        "refresh_interval = 1800\nretry_interval = 300\nexpire_interval = 3600",
    ))
    .unwrap();
    let rpki = config.rpki.as_ref().unwrap();
    assert_eq!(rpki.cache_servers[0].refresh_interval, 1800);
    assert_eq!(rpki.cache_servers[0].retry_interval, 300);
    assert_eq!(rpki.cache_servers[0].expire_interval, 3600);
}

#[test]
fn rpki_max_expire_interval_accepted_and_parsed() {
    let config = parse(&rpki_toml(
        "refresh_interval = 600\nmax_expire_interval = 1800",
    ))
    .unwrap();
    let rpki = config.rpki.as_ref().unwrap();
    assert_eq!(rpki.cache_servers[0].max_expire_interval, Some(1800));
}

#[test]
fn rpki_max_expire_interval_above_two_day_maximum_rejected() {
    let err = parse(&rpki_toml("max_expire_interval = 172801"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("cache_servers[0]: max_expire_interval (172801) must be <= 172800"),
        "{err}"
    );
}

#[test]
fn rpki_max_expire_interval_not_above_refresh_rejected() {
    let err = parse(&rpki_toml("max_expire_interval = 3600"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(
            "cache_servers[0]: max_expire_interval (3600) must be > refresh_interval (3600)"
        ),
        "{err}"
    );
}

#[test]
fn rpki_max_expire_interval_not_above_retry_rejected() {
    let err = parse(&rpki_toml(
        "refresh_interval = 300\nmax_expire_interval = 600",
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("cache_servers[0]: max_expire_interval (600) must be > retry_interval (600)"),
        "{err}"
    );
}

/// `rpki_toml` with `[rpki]` keys placed before the cache table.
fn rpki_limits_toml(rpki_fields: &str) -> String {
    rpki_toml("").replace("[rpki]\n", &format!("[rpki]\n{rpki_fields}\n"))
}

#[test]
fn rank_by_validation_is_off_unless_set() {
    use rustbgpd_rib::ValidationRanking;
    let ranking = |toml: &str| parse(toml).unwrap().validation_ranking();
    assert_eq!(ranking(valid_toml()), ValidationRanking::Off, "no [rpki]");
    assert_eq!(ranking(&rpki_toml("")), ValidationRanking::Off);
    assert_eq!(
        ranking(&rpki_limits_toml("rank_by_validation = true")),
        ValidationRanking::On
    );
}

/// Validation state that nothing uses is reported, and each thing that would
/// use it, or a daemon that passes nothing on, silences the report.
#[test]
fn unused_validation_state_is_noticed() {
    let unused = |toml: &str| parse(toml).unwrap().validation_state_is_unused();
    let neighbor = |chain: &str| {
        format!("\n[[neighbors]]\naddress = \"10.9.0.2\"\nremote_asn = 65009\n{chain}\n")
    };
    let definitions = |matcher: &str| {
        format!(
            "\n[policy.definitions.check]\n[[policy.definitions.check.statements]]\n\
             action = \"deny\"\n{matcher}\n\
             [policy.definitions.none]\ndefault_action = \"deny\"\n"
        )
    };
    let invalid = "match_rpki_validation = \"invalid\"";
    let import = "import_policy_chain = [\"check\"]";
    let export = "export_policy_chain = [\"check\"]";
    let silent = "export_policy_chain = [\"none\"]";
    let with = |rpki: &str, matcher: &str, chain: &str| {
        unused(&(rpki_limits_toml(rpki) + &neighbor(chain) + &definitions(matcher)))
    };
    assert!(with("", invalid, ""), "defined, not attached");
    assert!(with("", "match_local_pref_ge = 5", import));
    assert!(!with("rank_by_validation = true", invalid, ""));
    assert!(!with("", invalid, import));
    assert!(!with("", invalid, export));
    assert!(!with("", "match_aspa_validation = \"invalid\"", import));
    assert!(!with("", invalid, silent), "a collector");
    let collector = include_str!("../../../examples/route-collector/config.toml");
    let collector: Config = toml::from_str(collector).unwrap();
    assert!(!collector.validation_state_is_unused());
    assert!(!unused(&rpki_toml("")), "no neighbor");
    assert!(!unused(valid_toml()), "no cache");

    let two = |second: &str| {
        let second = neighbor(second).replace("10.9.0.2", "10.9.0.3");
        unused(&(rpki_toml("") + &neighbor(silent) + &second + &definitions(invalid)))
    };
    assert!(two(""), "one of them exports");
    assert!(!two(import), "one of them checks");

    let range = |chain: &str| {
        let range = format!(
            "\n[peer_groups.members]\n{chain}\n[[dynamic_neighbors]]\n\
             prefix = \"10.8.0.0/24\"\npeer_group = \"members\"\nremote_asn = 0\n"
        );
        unused(&(rpki_toml("") + &range + &definitions(invalid)))
    };
    assert!(range(""));
    assert!(!range(import), "a range's group imports it");

    let gate = |matcher: &str, advertise: &str, condition: &str, attachment: &str| {
        unused(&format!(
            "{}{}{}\n[policy.definitions.all]\ndefault_action = \"permit\"\n\
             [policy.conditional_advertisements.backup]\nadvertise_policy = \"{advertise}\"\n\
             advertise_if = \"present\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\
             condition_policy = \"{condition}\"\n",
            rpki_toml(""),
            neighbor(attachment),
            definitions(matcher),
        ))
    };
    let attach = "conditional_advertisements = [\"backup\"]";
    assert!(gate(invalid, "all", "check", ""));
    assert!(!gate(invalid, "all", "check", attach));
    assert!(!gate(
        "match_aspa_validation = \"invalid\"",
        "check",
        "all",
        &format!("peer_group = \"members\"\n[peer_groups.members]\n{attach}")
    ));
}

/// The hosting-provider example has a cache and rejects Invalid routes by
/// origin and path in its effective import policy, so the cache is not unused.
#[test]
fn hosting_provider_example_rejects_invalid_origin_and_path() {
    use rustbgpd_policy::ir::{ValidationDimension, ValidationDisposition};
    let config: Config = toml::from_str(include_str!(
        "../../../examples/hosting-provider/config.toml"
    ))
    .unwrap();
    assert!(!config.validation_state_is_unused());
    let mut checked = 0;
    for neighbor in &config.neighbors {
        let chains = config
            .effective_policy_for_neighbor(neighbor, false)
            .unwrap();
        let import = chains
            .import
            .as_ref()
            .expect("hosting-provider import chain");
        for dimension in [ValidationDimension::Rpki, ValidationDimension::Aspa] {
            assert_eq!(
                import
                    .compiled()
                    .invalid_validation_disposition(dimension, &mut 0, 100_000),
                ValidationDisposition::Enforced,
                "{} does not reject every {dimension:?} Invalid route",
                neighbor.label()
            );
        }
        checked += 1;
    }
    assert_eq!(
        checked, 2,
        "the example's two edge sessions were not checked"
    );
}

#[test]
fn rpki_record_limits_default_and_parse() {
    let config = parse(&rpki_toml("")).unwrap();
    let rpki = config.rpki.as_ref().unwrap();
    assert_eq!(rpki.max_records_per_cache, None);
    assert_eq!(rpki.max_records_per_cache(), 4_000_000);
    assert_eq!(rpki.max_records_total(), 10_000_000);

    let config = parse(&rpki_limits_toml(
        "max_records_per_cache = 50000\nmax_records_total = 120000",
    ))
    .unwrap();
    let rpki = config.rpki.as_ref().unwrap();
    assert_eq!(rpki.max_records_per_cache(), 50_000);
    assert_eq!(rpki.max_records_total(), 120_000);
}

#[test]
fn rpki_record_limits_reject_zero_and_per_cache_above_total() {
    for fields in ["max_records_per_cache = 0", "max_records_total = 0"] {
        let err = parse(&rpki_limits_toml(fields)).unwrap_err().to_string();
        assert!(
            err.contains("max_records_per_cache and max_records_total must be >= 1"),
            "{err}"
        );
    }
    let err = parse(&rpki_limits_toml(
        "max_records_per_cache = 200\nmax_records_total = 100",
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("max_records_per_cache (200) must be <= max_records_total (100)"),
        "{err}"
    );
    // The per-cache default is above an explicit lower total.
    let err = parse(&rpki_limits_toml("max_records_total = 100"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("max_records_per_cache (4000000)"), "{err}");
}

#[test]
fn rpki_cache_server_md5_password_parses_and_never_debug_prints() {
    let config = parse(&rpki_toml("md5_password = \"rtr-md5-hunter2\"")).unwrap();
    let server = &config.rpki.as_ref().unwrap().cache_servers[0];
    assert_eq!(server.md5_password.as_deref(), Some("rtr-md5-hunter2"));
    assert!(server.tcp_ao.is_none());
    let debug = format!("{server:?}");
    assert!(!debug.contains("hunter2"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
}

#[test]
fn rpki_cache_server_rejects_empty_and_oversized_md5_passwords() {
    for password in [String::new(), "k".repeat(81), "é".repeat(41)] {
        let err = parse(&rpki_toml(&format!("md5_password = {password:?}")))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cache_servers[0]: md5_password must be 1..=80 bytes"),
            "{err}"
        );
    }
}

#[test]
fn rpki_cache_server_tcp_ao_parses_in_neighbor_shape() {
    let config = parse(&rpki_toml(
        "tcp_ao = { key = \"rtr-ao-hunter2\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap();
    let server = &config.rpki.as_ref().unwrap().cache_servers[0];
    let ring = server.tcp_ao.as_ref().unwrap();
    assert_eq!(ring.len(), 1);
    assert_eq!((ring.0[0].send_id, ring.0[0].recv_id), (1, 2));
    let transport = transport_tcp_ao_keyring(ring);
    assert_eq!(transport.0.len(), 1);
    assert_eq!(transport.selected().unwrap().send_id, 1);
    assert!(!format!("{server:?}").contains("hunter2"));
}

#[test]
fn rpki_cache_server_rejects_md5_with_tcp_ao_and_invalid_tcp_ao() {
    let err = parse(&rpki_toml(
        "md5_password = \"x\"\ntcp_ao = { key = \"k\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("cache_servers[0]"), "{err}");
    assert!(err.contains("mutually exclusive"), "{err}");

    let err = parse(&rpki_toml(
        "tcp_ao = { key = \"k\", send_id = 1, recv_id = 2, algorithm = \"md5\" }",
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("cache_servers[0]"), "{err}");
    assert!(err.contains("tcp_ao.algorithm"), "{err}");

    let err = parse(&rpki_toml(
        "tcp_ao = { key = \"\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("tcp_ao.key"), "{err}");
}

#[test]
fn rpki_cache_server_secrets_are_redacted_in_effective_dump() {
    for fields in [
        "md5_password = \"rtr-md5-hunter2\"",
        "tcp_ao = { key = \"rtr-ao-hunter2\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }",
    ] {
        let mut config = parse(&rpki_toml(fields)).unwrap();
        let rendered = config.effective_redacted_toml().unwrap();
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains(REDACTED_SECRET), "{rendered}");
        let err = Config::load_toml_with_diagnostics(&rendered, "effective.toml").unwrap_err();
        assert!(err.contains("rbgp config effective"), "{err}");
        assert!(
            err.contains("invalid RPKI config: cache_servers[0]"),
            "{err}"
        );
    }
}
