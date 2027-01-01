use super::*;

/// A valid configuration with extra `[global]` lines and further tables.
fn config(global: &str, tables: &str) -> Config {
    let source = format!(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n{global}\n\n\
         [global.telemetry]\nlog_format = \"json\"\n\n{tables}\n"
    );
    let parsed = if source.contains("[global.telemetry.grpc_tcp]") {
        parse_schema_only(&source)
    } else {
        parse(&source)
    };
    parsed.unwrap_or_else(|error| panic!("{error}\n{source}"))
}

/// A neighbor numbered `host`; ASN 65001 makes it iBGP.
fn neighbor(host: u8, asn: &str, settings: &str) -> String {
    format!("[[neighbors]]\naddress = \"10.0.0.{host}\"\nremote_asn = {asn}\n{settings}\n")
}

/// The "who sets what" line of every inert-setting advisory.
fn reports(config: &Config) -> Vec<String> {
    (config.advisories().iter())
        .filter(|advisory| advisory.headline.contains("no effect"))
        .map(|advisory| advisory.detail.lines().next().unwrap().to_string())
        .collect()
}

fn check(cases: &[(&str, String, &[&str])]) {
    for (name, tables, expected) in cases {
        assert_eq!(reports(&config("", tables)), *expected, "{name}");
    }
}

#[test]
fn a_neighbor_key_without_its_other_half_is_reported() {
    let gr = "gr_restart_time = 60\ngr_peer_restart_time_max = 100\ngr_stale_routes_time = 200\nllgr_stale_time = 300";
    let limits = "max_prefix_warning_percent = 90\nmax_prefix_restart_seconds = 300";
    let paths = "add_path = { send_max = 4, receive_max = 3 }";
    let ebgp = "send_non_transitive_extended_communities = true\naccept_origin_validation_state = true\ninterpret_rfc1997 = false\nfast_external_failover = false";
    let two_paths = "Neighbor 10.0.0.2 sets send_max, receive_max.";
    let four_ebgp = "Neighbor 10.0.0.2 sets send_non_transitive_extended_communities, accept_origin_validation_state, interpret_rfc1997, fast_external_failover.";
    check(&[
        (
            "graceful restart off",
            neighbor(2, "65002", &format!("graceful_restart = false\n{gr}")),
            &[
                "Neighbor 10.0.0.2 sets gr_restart_time, gr_peer_restart_time_max, gr_stale_routes_time, llgr_stale_time.",
            ],
        ),
        (
            "graceful restart on by default",
            neighbor(2, "65002", gr),
            &[],
        ),
        (
            "no inbound limit",
            neighbor(
                2,
                "65002",
                &format!("max_prefixes_out_ipv4_unicast = 9\n{limits}"),
            ),
            &["Neighbor 10.0.0.2 sets max_prefix_warning_percent, max_prefix_restart_seconds."],
        ),
        (
            "action without a limit",
            neighbor(2, "65002", "max_prefix_action = \"warning\""),
            &["Neighbor 10.0.0.2 sets max_prefix_action."],
        ),
        (
            "action for a path limit",
            neighbor(
                2,
                "65002",
                "max_prefix_action = \"warning\"\nadd_path = { receive = true, receive_max = 4 }",
            ),
            &[],
        ),
        (
            "IPv4 limit on the default family",
            neighbor(
                2,
                "65002",
                &format!("max_prefixes_received_ipv4_unicast = 9\n{limits}"),
            ),
            &[],
        ),
        (
            "IPv6 limit on an IPv4-only neighbor still supplies a configured limit",
            neighbor(
                2,
                "65002",
                &format!("max_prefixes_received_ipv6_unicast = 9\n{limits}"),
            ),
            &[],
        ),
        (
            "a path limit uses the restart, not the percentage",
            neighbor(
                2,
                "65002",
                &format!("add_path = {{ receive = true, receive_max = 4 }}\n{limits}"),
            ),
            &["Neighbor 10.0.0.2 sets max_prefix_warning_percent."],
        ),
        (
            "no Add-Path mode",
            neighbor(2, "65002", paths),
            &[two_paths],
        ),
        (
            "each Add-Path mode covers its own limit",
            neighbor(
                2,
                "65002",
                "add_path = { send = true, send_max = 4, receive_max = 3 }",
            ),
            &["Neighbor 10.0.0.2 sets receive_max."],
        ),
        ("iBGP", neighbor(2, "65001", ebgp), &[four_ebgp]),
        ("internal", neighbor(2, "\"internal\"", ebgp), &[four_ebgp]),
        ("eBGP", neighbor(2, "65002", ebgp), &[]),
        ("external", neighbor(2, "\"external\"", ebgp), &[]),
        (
            "route-server client",
            neighbor(2, "65002", &format!("route_server_client = true\n{ebgp}")),
            &[
                "Neighbor 10.0.0.2 sets send_non_transitive_extended_communities, accept_origin_validation_state.",
            ],
        ),
    ]);
}

#[test]
fn a_port_that_nothing_dials_is_reported() {
    check(&[
        (
            "never dialed",
            neighbor(2, "65002", "passive = true\nremote_port = 1179"),
            &["Neighbor 10.0.0.2 sets remote_port."],
        ),
        ("dialed", neighbor(2, "65002", "remote_port = 1179"), &[]),
    ]);
}

#[test]
fn a_value_equal_to_the_default_is_not_reported() {
    let defaults = "graceful_restart = false\ngr_restart_time = 120\ngr_peer_restart_time_max = 4095\ngr_stale_routes_time = 360\nllgr_stale_time = 0\nmax_prefix_action = \"shutdown\"\nadd_path = { send_max = 0, receive_max = 0 }\nsend_non_transitive_extended_communities = false\naccept_origin_validation_state = false\ninterpret_rfc1997 = true\nfast_external_failover = true";
    let written = config("", &neighbor(2, "65001", defaults));
    assert_eq!(reports(&written), [""; 0]);
}

/// `rbgp config effective` writes defaults and inherited values out on every
/// neighbor.
#[test]
fn the_effective_form_of_a_clean_file_is_clean() {
    let group = "[peer_groups.g]\ngr_restart_time = 60\ngr_peer_restart_time_max = 100\ngr_stale_routes_time = 200\nllgr_stale_time = 300\nmax_prefix_action = \"warning\"\nmax_prefix_warning_percent = 90\nsend_non_transitive_extended_communities = true\naccept_origin_validation_state = true\ninterpret_rfc1997 = false\n\n[peer_groups.r]\nmax_prefix_restart_seconds = 300\n\n";
    let tables = [
        group.to_string(),
        neighbor(2, "65001", "peer_group = \"g\"\ngraceful_restart = false"),
        neighbor(3, "65002", "peer_group = \"g\"\nmax_prefixes = 9"),
        neighbor(4, "65002", "peer_group = \"r\"\nmax_prefixes = 9"),
        neighbor(5, "65001", "peer_group = \"r\""),
        neighbor(6, "65001", ""),
    ];
    let mut source = config("", &tables.concat());
    assert_eq!(reports(&source), [""; 0]);
    let effective = source.effective_redacted_toml().unwrap();
    assert_eq!(reports(&parse_strict(&effective).unwrap()), [""; 0]);
}

#[test]
#[expect(clippy::too_many_lines, reason = "one table of peer-group shapes")]
fn a_group_key_is_reported_only_when_every_session_ignores_it() {
    let group = |settings: &str| format!("[peer_groups.g]\n{settings}\n\n");
    let member =
        |host, asn, settings: &str| neighbor(host, asn, &format!("peer_group = \"g\"\n{settings}"));
    let range = |asn: u32| {
        format!(
            "[[dynamic_neighbors]]\nprefix = \"10.9.0.0/16\"\npeer_group = \"g\"\nremote_asn = {asn}\n"
        )
    };
    let restart = &group("max_prefix_restart_seconds = 300");
    let timers = &group("gr_stale_routes_time = 200");
    let failover = &group("fast_external_failover = false");
    let paths = &group("add_path = { send_max = 4 }");
    let limit = &member(2, "65002", "max_prefixes = 9");
    check(&[
        ("limits: no member", restart.clone(), &[]),
        (
            "dialing: only a range",
            format!("{}{}", group("remote_port = 1179"), range(65002)),
            &["Peer group \"g\" sets remote_port."],
        ),
        (
            "limits: one member without",
            format!("{restart}{limit}{}", member(3, "65003", "")),
            &[],
        ),
        (
            "limits: no member with",
            format!(
                "{restart}{}{}",
                member(2, "65002", ""),
                member(3, "65003", "")
            ),
            &["Peer group \"g\" sets max_prefix_restart_seconds."],
        ),
        (
            "limits: the only member with one writes its own value",
            format!(
                "{restart}{}{}",
                member(
                    2,
                    "65002",
                    "max_prefixes = 9\nmax_prefix_restart_seconds = 60"
                ),
                member(3, "65003", "")
            ),
            &["Peer group \"g\" sets max_prefix_restart_seconds."],
        ),
        (
            "limits: every member writes its own value",
            format!(
                "{restart}{}",
                member(
                    2,
                    "65002",
                    "max_prefixes = 9\nmax_prefix_restart_seconds = 60"
                )
            ),
            &[],
        ),
        (
            "restart: one member off",
            format!(
                "{timers}{}{}",
                member(2, "65002", "graceful_restart = false"),
                member(3, "65003", "")
            ),
            &[],
        ),
        (
            "restart: every member off",
            format!("{timers}{}", member(2, "65002", "graceful_restart = false")),
            &["Peer group \"g\" sets gr_stale_routes_time."],
        ),
        (
            "restart: inherited by the neighbor that sets a timer",
            format!(
                "{}{}",
                group("graceful_restart = false"),
                member(2, "65002", "gr_restart_time = 60")
            ),
            &["Neighbor 10.0.0.2 sets gr_restart_time."],
        ),
        (
            "Add-Path: a member's own table replaces the group's",
            format!(
                "{paths}{}{}",
                member(2, "65002", "add_path = { send = true }"),
                member(3, "65003", "")
            ),
            &["Peer group \"g\" sets send_max."],
        ),
        (
            "peer type: only iBGP",
            format!("{failover}{}{}", member(2, "65001", ""), range(65001)),
            &["Peer group \"g\" sets fast_external_failover."],
        ),
        (
            "peer type: iBGP and eBGP",
            format!(
                "{failover}{}{}",
                member(2, "65001", ""),
                member(3, "65002", "")
            ),
            &[],
        ),
        (
            "peer type: iBGP and a range that accepts any ASN",
            format!("{failover}{}{}", member(2, "65001", ""), range(0)),
            &[],
        ),
    ]);
}

#[test]
fn a_global_key_without_its_other_half_is_reported() {
    let multipath = "multipath_relax = true\nlink_bandwidth_weighted = true";
    let table = |paths: &str| {
        format!("[[fib_tables]]\nname = \"edge\"\ntable_id = 100\nmetric = 100\n{paths}\n")
    };
    let discard = "allow_blackhole_broad_prefixes = true\nblackhole_discard_max_active = 10\nblackhole_discard_install_rate_per_minute = 60\nblackhole_discard_install_burst = 20";
    let admission = "rate_per_minute = 30\nburst = 6\nv4_aggregation_len = 24\nv6_aggregation_len = 48\ntable_capacity = 100";
    let rpki =
        "[rpki]\nlocal_revalidation = true\nmax_records_per_cache = 100\nmax_records_total = 200\n";
    let expiry = "[global.telemetry.grpc_tcp]\nenabled = true\ntls_expiry_warning_seconds = 3600\n";
    let cases: [(&str, &str, String, &[&str]); 18] = [
        ("discard alone", "install_blackhole_discard = true", String::new(),
            &["The file sets install_blackhole_discard."]),
        ("discard honored", "honor_blackhole = true\ninstall_blackhole_discard = true", String::new(), &[]),
        ("discard and its limits, not honored", &format!("install_blackhole_discard = true\n{discard}"), String::new(),
            &["The file sets install_blackhole_discard, allow_blackhole_broad_prefixes, blackhole_discard_max_active, blackhole_discard_install_rate_per_minute, blackhole_discard_install_burst."]),
        ("discard limits alone", &format!("honor_blackhole = true\n{discard}"), String::new(),
            &["The file sets allow_blackhole_broad_prefixes, blackhole_discard_max_active, blackhole_discard_install_rate_per_minute, blackhole_discard_install_burst."]),
        ("discard limits used",
            &format!("honor_blackhole = true\ninstall_blackhole_discard = true\n{discard}"), String::new(), &[]),
        ("no FIB table", multipath, String::new(),
            &["The file sets multipath_relax, link_bandwidth_weighted."]),
        ("one path per table", multipath, table("maximum_paths = 1"),
            &["The file sets multipath_relax, link_bandwidth_weighted."]),
        ("both classes capped", multipath, table("maximum_paths = 4\nmaximum_paths_ebgp = 1\nmaximum_paths_ibgp = 1"),
            &["The file sets multipath_relax, link_bandwidth_weighted."]),
        ("two iBGP paths", multipath, table("maximum_paths_ibgp = 2"), &[]),
        ("admission off", "", format!("[inbound_admission]\n{admission}"),
            &["The file sets rate_per_minute, burst, v4_aggregation_len, v6_aggregation_len, table_capacity."]),
        ("admission defaults", "",
            "[inbound_admission]\nrate_per_minute = 12\nburst = 5\nv4_aggregation_len = 32\nv6_aggregation_len = 64\ntable_capacity = 4096".into(), &[]),
        ("admission on", "", format!("[inbound_admission]\nenabled = true\n{admission}"), &[]),
        ("RPKI without a cache", "", rpki.into(),
            &["The file sets max_records_per_cache, max_records_total."]),
        ("RPKI defaults", "",
            "[rpki]\nmax_records_per_cache = 4000000\nmax_records_total = 10000000\n".into(), &[]),
        ("RPKI with a cache", "",
            format!("{rpki}\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n"), &[]),
        ("no certificate", "", expiry.into(), &["The file sets tls_expiry_warning_seconds."]),
        ("certificate", "", format!("{expiry}tls_cert_file = \"/tmp/cert.pem\"\n"), &[]),
        ("certificate, listener off", "",
            format!("{expiry}tls_cert_file = \"/tmp/cert.pem\"\n").replace("= true", "= false"),
            &["The file sets tls_expiry_warning_seconds."]),
    ];
    let wrong: Vec<_> = (cases.iter())
        .map(|(name, global, tables, expected)| (name, reports(&config(global, tables)), expected))
        .filter(|(_, reported, expected)| reported != *expected)
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
