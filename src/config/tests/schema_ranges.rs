//! Keep published numeric schema bounds in sync with daemon validation.
//!
//! The walk below visits every numeric schema property with a non-zero minimum
//! or any maximum. Fields whose schema bounds are only the Rust integer type's
//! inherent range are listed in `TYPE_ONLY`; every other field must have a
//! builder here, so adding a `#[schemars(range(...))]` without a test row fails.

use super::*;

const TYPE_ONLY: &[(&str, &str)] = &[
    ("AddPathConfig", "receive_max"),
    ("ConditionPrefixConfig", "ge"),
    ("ConditionPrefixConfig", "le"),
    ("Global", "listen_port"),
    ("Global", "max_as_path_length"),
    ("Neighbor", "hold_time"),
    ("PeerGroupConfig", "hold_time"),
    ("PolicyStatementConfig", "ge"),
    ("PolicyStatementConfig", "le"),
    ("TcpAoConfig", "recv_id"),
    ("TcpAoConfig", "send_id"),
];

fn global_line(line: &str) -> String {
    valid_toml().replacen(
        "listen_port = 179",
        &format!("listen_port = 179\n{line}"),
        1,
    )
}

fn neighbor_lines(lines: &str) -> String {
    valid_toml().replacen(
        "remote_asn = 65002",
        &format!("remote_asn = 65002\n{lines}"),
        1,
    )
}

fn group_lines(lines: &str) -> String {
    format!(
        "{}\n[peer_groups.g]\n{lines}\n",
        valid_toml_no_grpc_security()
    )
}

fn neighbor_or_group(definition: &str, lines: &str) -> String {
    if definition == "Neighbor" {
        neighbor_lines(lines)
    } else {
        group_lines(lines)
    }
}

fn evpn_instance_lines(lines: &str) -> String {
    format!(
        "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
         route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n{lines}\n",
        evpn_toml_with("")
    )
}

fn evpn_vrf_lines(lines: &str) -> String {
    format!(
        "{}\n[[evpn_ip_vrfs]]\nname = \"tenant-blue\"\nvni = 5000\n\
         rd = \"65000:5000\"\nroute_targets = [\"65000:5000\"]\n\
         local_vtep_ip = \"10.0.0.100\"\nrouter_mac = \"02:00:00:00:00:01\"\n\
         vrf_device = \"vrf-blue\"\nl3vxlan_device = \"vni5000\"\ntable_id = 5000\n\
         {lines}\n",
        evpn_toml_with("")
    )
}

fn segment_and_instance() -> String {
    evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.100"
"#,
    )
}

fn conditional_config(settle: i64) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.backup-routes]
default_action = "deny"

[policy.definitions.transit-a]
default_action = "permit"

[policy.conditional_advertisements.backup]
advertise_policy = "backup-routes"
advertise_if = "absent"
settle_time = {settle}
condition_prefixes = ["0.0.0.0/0", "2001:db8::/32"]
condition_policy = "transit-a"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
conditional_advertisements = ["backup"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#
    )
}

fn dampening_config(fields: &str) -> String {
    format!(
        "{}\n[policy.route_flap_dampening]\n{fields}\n",
        valid_toml()
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "one builder per numeric config field keeps schema range parity rows in one place"
)]
fn config_for(definition: &str, field: &str, value: i64) -> Option<String> {
    let line = format!("{field} = {value}");
    Some(match (definition, field) {
        ("Global", "asn") => valid_toml().replacen("asn = 65001", &format!("asn = {value}"), 1),
        ("Global", "dynamic_neighbor_limit" | "blackhole_discard_max_active") => global_line(&line),
        ("Global", "blackhole_discard_install_rate_per_minute") => {
            global_line(&format!("{line}\nblackhole_discard_install_burst = 1"))
        }
        ("Global", "blackhole_discard_install_burst") => global_line(&format!(
            "blackhole_discard_install_rate_per_minute = 1\n{line}"
        )),
        ("GrpcUdsListenerConfig", "mode") => format!(
            "{}\n[security.grpc.roles]\n\"ops\" = \"operator\"\n\
             [global.telemetry.grpc_uds]\nmode = {value}\nprincipal = \"ops\"\n",
            valid_toml_no_grpc_security()
        ),
        ("Neighbor", "min_hold_time") => {
            valid_toml().replacen("hold_time = 90", &format!("hold_time = {value}\n{line}"), 1)
        }
        ("PeerGroupConfig", "min_hold_time") => {
            group_lines(&format!("hold_time = {value}\n{line}"))
        }
        ("Neighbor" | "PeerGroupConfig", "gr_restart_time") => {
            neighbor_or_group(definition, &format!("graceful_restart = false\n{line}"))
        }
        ("Neighbor" | "PeerGroupConfig", "gr_eor_grace_time") => neighbor_or_group(
            definition,
            &format!("graceful_restart = true\ngr_restart_time = 4095\n{line}"),
        ),
        (
            "Neighbor" | "PeerGroupConfig",
            "max_prefix_restart_seconds" | "max_prefix_warning_percent",
        ) => neighbor_or_group(definition, &format!("max_prefixes = 10\n{line}")),
        ("Neighbor" | "PeerGroupConfig", "ttl_security_hops") => {
            neighbor_or_group(definition, &format!("ttl_security = true\n{line}"))
        }
        (
            "Neighbor" | "PeerGroupConfig",
            "gr_peer_restart_time_max"
            | "gr_stale_routes_time"
            | "llgr_stale_time"
            | "max_prefixes_out_ipv4_unicast"
            | "max_prefixes_out_ipv6_unicast"
            | "slow_peer_threshold_pct"
            | "tcp_mss",
        ) => neighbor_or_group(definition, &line),
        ("InboundAdmissionConfig", "v4_aggregation_len" | "v6_aggregation_len") => format!(
            "{}\n[inbound_admission]\nenabled = false\n{line}\n",
            valid_toml()
        ),
        ("BfdProfileConfig", "min_tx_interval" | "min_rx_interval" | "multiplier") => {
            format!("{}\n[[bfd_profiles]]\nname = \"a\"\n{line}\n", valid_toml())
        }
        ("BmpCollector", "reconnect_interval" | "version") => format!(
            "{}\n[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n{line}\n",
            valid_toml()
        ),
        ("MrtConfig", "dump_interval" | "max_files") => format!(
            "{}\n[mrt]\noutput_dir = \"/tmp/mrt\"\n{line}\n",
            valid_toml()
        ),
        ("GnmiDialoutTarget", "sample_interval" | "backoff_initial" | "backoff_max") => {
            gnmi_dialout_toml(&line)
        }
        ("CacheServer", "refresh_interval" | "retry_interval") => format!(
            "{}\n[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n{line}\n",
            valid_toml()
        ),
        ("CacheServer", "expire_interval") => format!(
            "{}\n[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n\
             refresh_interval = 1\nretry_interval = 1\n{line}\n",
            valid_toml()
        ),
        ("CacheServer", "max_expire_interval") => format!(
            "{}\n[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n\
             refresh_interval = 1\nretry_interval = 1\nexpire_interval = 1\n{line}\n",
            valid_toml()
        ),
        ("RpkiConfig", "max_records_per_cache") => format!("{}\n[rpki]\n{line}\n", valid_toml()),
        ("RpkiConfig", "max_records_total") => format!(
            "{}\n[rpki]\nmax_records_per_cache = 1\n{line}\n",
            valid_toml()
        ),
        ("PolicyConfig", "rpol_max_graph_bytes") => format!("{}\n[policy]\n{line}\n", valid_toml()),
        ("PolicyExplainConfig", "cache_size") => format!(
            "{}\n[policy.explain]\nenabled = true\n{line}\n",
            valid_toml()
        ),
        ("PolicyRejectRetentionConfig", "capacity") => format!(
            "{}\n[policy.reject_retention]\nenabled = true\n{line}\n",
            valid_toml()
        ),
        ("PolicyStatementConfig", "match_evpn_route_type") => format!(
            "{}\n[policy.definitions.p]\n[[policy.definitions.p.statements]]\n\
             action = \"permit\"\n{line}\n",
            valid_toml()
        ),
        ("AsPathPrependConfig", "asn") => format!(
            "{}\n[policy.definitions.p]\n[[policy.definitions.p.statements]]\n\
             action = \"permit\"\nprefix = \"10.0.0.0/8\"\n\
             set_as_path_prepend = {{ asn = {value}, count = 1 }}\n",
            valid_toml()
        ),
        ("AsPathPrependConfig", "count") => format!(
            "{}\n[policy.definitions.p]\n[[policy.definitions.p.statements]]\n\
             action = \"permit\"\nprefix = \"10.0.0.0/8\"\n\
             set_as_path_prepend = {{ asn = 65001, count = {value} }}\n",
            valid_toml()
        ),
        ("ConditionalAdvertisementConfig", "settle_time") => conditional_config(value),
        ("RouteFlapDampeningConfig", "half_life") => dampening_config(&format!(
            "half_life = {value}\nreuse = 1\nsuppress = 2\nmax_suppress_time = {}",
            (value * 2).max(60)
        )),
        ("RouteFlapDampeningConfig", "max_suppress_time") => dampening_config(&format!(
            "half_life = {}\nreuse = 1\nsuppress = 2\nmax_suppress_time = {value}",
            if value <= 2700 { value.max(60) } else { 2700 }
        )),
        ("RouteFlapDampeningConfig", "reuse") => dampening_config(&format!(
            "half_life = 900\nreuse = {value}\nsuppress = {}\nmax_suppress_time = 900",
            value + 1
        )),
        ("RouteFlapDampeningConfig", "suppress") => dampening_config(&format!(
            "half_life = 900\nreuse = 1\nsuppress = {value}\nmax_suppress_time = 14400"
        )),
        ("EvpnInstanceConfig", "vni") => format!(
            "{}\n[[evpn_instances]]\nvni = {value}\nrd = \"65000:1\"\n\
             route_targets = [\"65000:1\"]\nlocal_vtep_ip = \"10.0.0.100\"\n",
            evpn_toml_with("")
        ),
        ("EvpnInstanceConfig", "bridge_vlan") => {
            evpn_instance_lines(&format!("bridge = \"br100\"\nbridge_vlan = {value}"))
        }
        ("EvpnInstanceConfig", "ethernet_tag") => evpn_instance_lines(&format!(
            "service_interface = \"vlan_aware_bundle\"\nethernet_tag = {value}"
        )),
        ("EvpnIpVrfConfig", "vni") => format!(
            "{}\n[[evpn_ip_vrfs]]\nname = \"tenant-blue\"\nvni = {value}\n\
             rd = \"65000:5000\"\nroute_targets = [\"65000:5000\"]\n\
             local_vtep_ip = \"10.0.0.100\"\nrouter_mac = \"02:00:00:00:00:01\"\n\
             vrf_device = \"vrf-blue\"\nl3vxlan_device = \"vni5000\"\ntable_id = 5000\n",
            evpn_toml_with("")
        ),
        ("EvpnIpVrfConfig", "table_id") => {
            evpn_vrf_lines(&format!("table_id = {value}")).replacen("table_id = 5000\n", "", 1)
        }
        ("EvpnIpVrfConfig", "overlay_index_l2vni") => format!(
            "{}\n[[evpn_instances]]\nvni = {value}\nrd = \"10.0.0.100:100\"\n\
             route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\
             ip_vrf = \"tenant-blue\"\n\n[[ethernet_segments]]\n\
             esi = \"00:00:00:00:00:00:00:00:00:01\"\nmember_vnis = [{value}]\n\
             originator_ip = \"10.0.0.100\"\n\n[[evpn_ip_vrfs]]\n\
             name = \"tenant-blue\"\nvni = 5000\nrd = \"65000:5000\"\n\
             route_targets = [\"65000:5000\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\
             router_mac = \"02:00:00:00:00:01\"\nvrf_device = \"vrf-blue\"\n\
             l3vxlan_device = \"vni5000\"\ntable_id = 5000\n\
             overlay_index_mode = \"esi\"\n\
             overlay_index_esi = \"00:00:00:00:00:00:00:00:00:01\"\n\
             overlay_index_mac = \"02:aa:bb:cc:dd:ee\"\n\
             overlay_index_l2vni = {value}\n",
            evpn_toml_with("")
        ),
        ("ManagedVxlanNetdevConfig", "vni") => format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf\"\n\
             [[managed_netdevs.vxlans]]\nname = \"vxlan200\"\nvni = {value}\n\
             local = \"10.0.0.1\"\nbridge = \"br100\"\n",
            valid_toml()
        ),
        ("ManagedVxlanNetdevConfig", "dstport") => format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf\"\n\
             [[managed_netdevs.vxlans]]\nname = \"vxlan200\"\nvni = 200\n\
             local = \"10.0.0.1\"\nbridge = \"br100\"\n{line}\n",
            valid_toml()
        ),
        ("ManagedSvdVxlanNetdevConfig", "dstport") => format!(
            "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
             route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\
             bridge = \"br100\"\nbridge_vlan = 10\n\n[managed_netdevs]\n\
             owner_token = \"leaf\"\n[[managed_netdevs.svd_vxlans]]\n\
             name = \"svd\"\nbridge = \"br100\"\n{line}\n",
            evpn_toml_with("")
        ),
        ("ManagedVrfNetdevConfig", "table_id") => format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf\"\n\
             [[managed_netdevs.vrfs]]\nname = \"vrf5000\"\n{line}\n",
            valid_toml()
        ),
        ("ManagedL3VxlanNetdevConfig", "vni") => format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf\"\n\
             [[managed_netdevs.vrfs]]\nname = \"vrf5000\"\ntable_id = 5000\n\
             [[managed_netdevs.l3vxlans]]\nname = \"l3vxlan5000\"\nvni = {value}\n\
             local = \"10.0.0.1\"\nvrf = \"vrf5000\"\n\
             router_mac = \"02:00:00:00:00:01\"\n",
            valid_toml()
        ),
        ("ManagedL3VxlanNetdevConfig", "dstport") => format!(
            "{}\n[managed_netdevs]\nowner_token = \"leaf\"\n\
             [[managed_netdevs.vrfs]]\nname = \"vrf5000\"\ntable_id = 5000\n\
             [[managed_netdevs.l3vxlans]]\nname = \"l3vxlan5000\"\nvni = 5000\n\
             local = \"10.0.0.1\"\nvrf = \"vrf5000\"\n\
             router_mac = \"02:00:00:00:00:01\"\n{line}\n",
            valid_toml()
        ),
        ("ManagedVlanUpperNetdevConfig", "vlan") => format!(
            "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
             route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\
             bridge = \"br100\"\nbridge_vlan = {value}\n\n[managed_netdevs]\n\
             owner_token = \"leaf\"\n[[managed_netdevs.vlan_uppers]]\n\
             name = \"br100.1\"\nbridge = \"br100\"\n{line}\n",
            evpn_toml_with("")
        ),
        ("FibTableConfig", "table_id") => format!(
            "{}\n[[fib_tables]]\nname = \"main\"\ntable_id = {value}\n\
             metric = 100\nfamilies = [\"ipv4_unicast\"]\n",
            valid_toml()
        ),
        ("FibTableConfig", "metric") => format!(
            "{}\n[[fib_tables]]\nname = \"main\"\ntable_id = 100\n\
             families = [\"ipv4_unicast\"]\n{line}\n",
            valid_toml()
        ),
        (
            "FibTableConfig",
            "max_routes" | "maximum_paths" | "maximum_paths_ebgp" | "maximum_paths_ibgp",
        ) => format!(
            "{}\n[[fib_tables]]\nname = \"main\"\ntable_id = 100\n\
             metric = 100\nfamilies = [\"ipv4_unicast\"]\n{line}\n",
            valid_toml()
        ),
        ("EthernetSegmentConfig", "df_preference" | "recovery_delay_seconds") => format!(
            "{}\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\n\
             route_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.100\"\n\
             [[ethernet_segments]]\n\
             esi = \"00:00:00:00:00:00:00:00:00:01\"\n\
             member_vnis = [100]\noriginator_ip = \"10.0.0.100\"\n\
             df_algorithm = \"highest-preference\"\ninterface = \"eth0\"\n{line}\n",
            evpn_toml_with("")
        ),
        ("EvpnCoreIsolationConfig", "hold_after_sync_seconds") => format!(
            "{}\n[evpn_core_isolation]\nbackstop_seconds = 3600\n{line}\n",
            segment_and_instance().replacen(
                "originator_ip = \"10.0.0.100\"",
                "originator_ip = \"10.0.0.100\"\ninterface = \"eth0\"",
                1
            )
        ),
        ("EvpnCoreIsolationConfig", "backstop_seconds") => format!(
            "{}\n[evpn_core_isolation]\nhold_after_sync_seconds = 0\n{line}\n",
            segment_and_instance().replacen(
                "originator_ip = \"10.0.0.100\"",
                "originator_ip = \"10.0.0.100\"\ninterface = \"eth0\"",
                1
            )
        ),
        ("EvpnDuplicateIpDetectionConfig", "threshold" | "window_seconds") => {
            evpn_instance_lines(&format!("duplicate_ip_detection = {{ {line} }}"))
        }
        (
            "EvpnDuplicateMacDetectionConfig",
            "threshold" | "window_seconds" | "recovery_seconds",
        ) => evpn_instance_lines(&format!("duplicate_mac_detection = {{ {line} }}")),
        ("UnnumberedConfig", "ra_interval_secs") => {
            format!("{}\n[global.unnumbered]\n{line}\n", valid_toml())
        }
        _ => return None,
    })
}

fn accepts(definition: &str, field: &str, config: &str) -> Result<(), String> {
    if definition == "PolicyConfig" && field == "rpol_max_graph_bytes" {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, config).unwrap();
        return Config::load_with_diagnostics(path.to_str().unwrap()).map(|_| ());
    }
    parse_strict(config)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[test]
fn schema_numeric_ranges_match_daemon_validation() {
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let mut checked = 0;
    for (definition, def) in schema["$defs"].as_object().unwrap() {
        let Some(properties) = def.get("properties").and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (field, property) in properties {
            let Some(minimum) = property.get("minimum").and_then(serde_json::Value::as_i64) else {
                continue;
            };
            let maximum = property.get("maximum").and_then(serde_json::Value::as_i64);
            if maximum.is_none() && minimum == 0 {
                continue;
            }
            if TYPE_ONLY.contains(&(definition.as_str(), field.as_str())) {
                continue;
            }
            let at_min = config_for(definition, field, minimum).unwrap_or_else(|| {
                panic!(
                    "schema range field {definition}.{field} has no config builder in schema_ranges.rs"
                )
            });
            accepts(definition, field, &at_min).unwrap_or_else(|error| {
                panic!("{definition}.{field} minimum {minimum} must load: {error}\n{at_min}")
            });
            let below = config_for(definition, field, minimum - 1).unwrap_or_else(|| {
                panic!(
                    "schema range field {definition}.{field} has no config builder in schema_ranges.rs"
                )
            });
            assert!(
                accepts(definition, field, &below).is_err(),
                "{definition}.{field} one below minimum {minimum} must be rejected\n{below}"
            );
            if let Some(maximum) = maximum {
                let at_max = config_for(definition, field, maximum).unwrap_or_else(|| {
                    panic!(
                        "schema range field {definition}.{field} has no config builder in schema_ranges.rs"
                    )
                });
                accepts(definition, field, &at_max).unwrap_or_else(|error| {
                    panic!("{definition}.{field} maximum {maximum} must load: {error}\n{at_max}")
                });
                let above = config_for(definition, field, maximum + 1).unwrap_or_else(|| {
                    panic!(
                        "schema range field {definition}.{field} has no config builder in schema_ranges.rs"
                    )
                });
                assert!(
                    accepts(definition, field, &above).is_err(),
                    "{definition}.{field} one above maximum {maximum} must be rejected\n{above}"
                );
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 80,
        "expected a broad range walk, checked {checked}"
    );
}

#[test]
fn schema_does_not_forbid_duplicate_discard_path_attributes() {
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    for definition in ["Neighbor", "PeerGroupConfig"] {
        let property = &schema["$defs"][definition]["properties"]["discard_path_attributes"];
        assert!(
            property.get("uniqueItems").is_none(),
            "{definition}.discard_path_attributes must not set uniqueItems; daemon deduplicates"
        );
    }
    let config = valid_toml().replacen(
        "remote_asn = 65002",
        "remote_asn = 65002\nroute_server_client = true\ndiscard_path_attributes = [4, 4]",
        1,
    );
    parse_strict(&config).expect("duplicate discard_path_attributes must load like the daemon");
}
