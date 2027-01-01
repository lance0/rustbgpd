use super::*;
use std::collections::BTreeSet;

const EBGP: &str = "address = \"10.0.0.2\"\nremote_asn = 65002";
const IBGP: &str = "address = \"10.0.0.2\"\nremote_asn = 65001";
const LINK_LOCAL: &str = "address = \"fe80::2\"\ninterface = \"eth9\"\nremote_asn = 65002";
const RS: &str = "route_server_client = true";
const LIMIT: &str = "max_prefixes = 100";
const DUAL: &str = "families = [\"ipv4_unicast\", \"ipv6_unicast\"]";

/// Field, neighbor identity, other settings it needs, and two values. An empty
/// first value leaves the field out.
type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

#[rustfmt::skip]
const SHARED: &[Row] = &[
    ("admin_down", EBGP, "", "false", "true"),
    ("admin_down_reason", EBGP, "admin_down = true", "'a'", "'b'"),
    ("hold_time", EBGP, "", "90", "60"),
    ("min_hold_time", EBGP, "", "10", "20"),
    ("send_hold_time", EBGP, "", "480", "500"),
    ("slow_peer_threshold_pct", EBGP, "", "50", "60"),
    ("slow_peer_duration", EBGP, "", "30", "40"),
    ("slow_peer_isolation", EBGP, "", "false", "true"),
    ("fast_external_failover", EBGP, "", "true", "false"),
    ("max_prefixes", EBGP, "", "10", "20"),
    ("max_prefixes_ipv4_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_ipv6_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_received_ipv4_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_received_ipv6_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_l3vpn_ipv4_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_l3vpn_ipv6_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_ipv4_labeled_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_ipv6_labeled_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_l2vpn_evpn", EBGP, "", "10", "20"),
    ("max_prefixes_ipv4_flowspec", EBGP, "", "10", "20"),
    ("max_prefixes_ipv6_flowspec", EBGP, "", "10", "20"),
    ("max_prefixes_rtc", EBGP, "", "10", "20"),
    ("max_prefixes_linkstate", EBGP, "", "10", "20"),
    ("max_prefixes_linkstate_vpn", EBGP, "", "10", "20"),
    ("max_prefix_action", EBGP, LIMIT, "'shutdown'", "'warning'"),
    ("max_prefix_warning_percent", EBGP, LIMIT, "70", "80"),
    ("max_prefixes_out_ipv4_unicast", EBGP, "", "10", "20"),
    ("max_prefixes_out_ipv6_unicast", EBGP, "", "10", "20"),
    ("max_prefix_restart_seconds", EBGP, LIMIT, "10", "20"),
    ("md5_password", EBGP, "", "'a'", "'b'"),
    ("tcp_mss", EBGP, "", "1000", "1200"),
    ("bfd", EBGP, "", "{ profile = 'p' }", "{ profile = 'q' }"),
    ("bfd", EBGP, "", "{ profile = 'p' }", "{ profile = 'p', strict = true }"),
    ("bfd", EBGP, "", "{ profile = 'p' }", "{ profile = 'p', enabled = false }"),
    ("ttl_security", EBGP, "", "false", "true"),
    ("ttl_security_hops", EBGP, "ttl_security = true", "1", "2"),
    ("families", EBGP, "", "['ipv4_unicast']", "['ipv4_unicast', 'ipv6_unicast']"),
    ("required_families", EBGP, DUAL, "['ipv4_unicast']", "['ipv6_unicast']"),
    ("graceful_restart", EBGP, "", "true", "false"),
    ("gr_restart_time", EBGP, "", "120", "130"),
    ("gr_peer_restart_time_max", EBGP, "", "4095", "100"),
    ("gr_stale_routes_time", EBGP, "", "360", "300"),
    ("gr_eor_grace_time", EBGP, "", "0", "5"),
    ("llgr_stale_time", EBGP, "", "0", "100"),
    ("local_address", EBGP, "", "'10.255.0.1'", "'10.255.0.2'"),
    ("local_asn", EBGP, "", "65100", "65101"),
    (
        "local_asn_mode",
        EBGP,
        "local_asn = 65100",
        "'replace'",
        "'keep-global'",
    ),
    ("allow_own_as", EBGP, "", "0", "1"),
    ("as_override", EBGP, "", "false", "true"),
    ("remote_port", EBGP, "", "179", "1179"),
    ("passive", EBGP, "", "false", "true"),
    ("connect_retry_time", EBGP, "", "5", "20"),
    ("local_ipv6_nexthop", EBGP, DUAL, "'2001:db8::1'", "'2001:db8::2'"),
    ("route_reflector_client", IBGP, "", "false", "true"),
    ("orr_vantage", IBGP, "route_reflector_client = true", "'192.0.2.1'", "'192.0.2.2'"),
    ("route_server_client", EBGP, "", "false", "true"),
    ("send_non_transitive_extended_communities", EBGP, "", "false", "true"),
    ("per_client_best", EBGP, RS, "false", "true"),
    ("next_hop_ownership", EBGP, RS, "", "'strict_peer'"),
    ("interpret_rfc1997", EBGP, "", "true", "false"),
    ("accept_origin_validation_state", EBGP, "", "false", "true"),
    ("retain_pre_policy", EBGP, "", "false", "true"),
    ("rs_control_communities", EBGP, RS, "true", "false"),
    ("role", EBGP, "", "'provider'", "'customer'"),
    ("strict_role", EBGP, "role = 'peer'", "false", "true"),
    ("prefix_orf_receive", EBGP, "", "false", "true"),
    ("disable_ipv4_unicast", EBGP, "families = ['ipv6_unicast']", "false", "true"),
    ("link_local_next_hop", LINK_LOCAL, "", "false", "true"),
    ("remove_private_as", EBGP, "", "'all'", "'replace'"),
    ("discard_path_attributes", EBGP, RS, "[20]", "[21]"),
    ("add_path", EBGP, "", "{ receive = true }", "{ receive = true, receive_max = 5 }"),
    ("add_path", EBGP, "", "{ send = true }", "{ send = true, send_max = 5 }"),
    ("log_level", EBGP, "", "'info'", "'debug'"),
    ("import_policy", EBGP, "", "[{ action = 'permit', prefix = '10.0.0.0/8' }]", "[{ action = 'deny', prefix = '10.0.0.0/8' }]"),
    ("export_policy", EBGP, "", "[{ action = 'permit', prefix = '10.0.0.0/8' }]", "[{ action = 'deny', prefix = '10.0.0.0/8' }]"),
    ("import_policy_chain", EBGP, "", "['p']", "['q']"),
    ("export_policy_chain", EBGP, "", "['p']", "['q']"),
    ("route_flap_dampening", EBGP, "", "", "false"),
    ("conditional_advertisements", EBGP, "", "['p']", "['q']"),
];

#[rustfmt::skip]
const NEIGHBOR_ONLY: &[Row] = &[
    ("remote_asn", "address = \"10.0.0.2\"", "", "65002", "65003"),
    ("remote_asn", "address = \"10.0.0.2\"", "", "65002", "'external'"),
    ("description", EBGP, "", "'a'", "'b'"),
    ("peer_group", EBGP, "", "", "'g'"),
    ("tcp_ao", EBGP, "",
     "[{ key = 'a', send_id = 1, recv_id = 1, algorithm = 'hmac(sha256)' }]", "[{ key = 'b', send_id = 1, recv_id = 1, algorithm = 'hmac(sha256)' }]"),
    ("tcp_ao", EBGP, "",
     "[{ key = 'a', send_id = 1, recv_id = 1, algorithm = 'hmac(sha256)' }]", "[{ key = 'a', send_id = 1, recv_id = 2, algorithm = 'hmac(sha256)' }]"),
];

fn config(neighbor: &str, group: &str, action: &str) -> Config {
    let toml = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[bfd_profiles]]
name = "p"
[[bfd_profiles]]
name = "q"
[policy.route_flap_dampening]
[policy.definitions.p]
default_action = "{action}"
[policy.definitions.q]
default_action = "permit"
[policy.conditional_advertisements.p]
advertise_policy = "p"
advertise_if = "absent"
condition_prefixes = ["0.0.0.0/0"]
[policy.conditional_advertisements.q]
advertise_policy = "q"
advertise_if = "absent"
condition_prefixes = ["0.0.0.0/0"]
[peer_groups.g]
{group}
[[neighbors]]
{neighbor}
"#
    );
    parse(&toml).unwrap_or_else(|error| panic!("{neighbor}\n{group}: {error}"))
}

fn unchanged(old: &Config, new: &Config) -> bool {
    let (prior, next) = (&old.neighbors[0], &new.neighbors[0]);
    NeighborComparison::default().unchanged(old, prior, new, next)
}

fn line(field: &str, value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        format!("{field} = {value}")
    }
}

fn fields<T: schemars::JsonSchema>() -> BTreeSet<String> {
    let schema = schemars::schema_for!(T);
    let properties = schema.as_value()["properties"].as_object().unwrap();
    properties.keys().cloned().collect()
}

/// A setting that the comparison leaves out would be saved, but never reach
/// the session. A new field needs a row here.
#[test]
fn every_neighbor_and_group_setting_counts_as_a_change() {
    let listed = |rows: &[&[Row]]| -> BTreeSet<String> {
        rows.concat().iter().map(|row| row.0.to_string()).collect()
    };
    let mut own = listed(&[SHARED, NEIGHBOR_ONLY]);
    // These two name the neighbor, so an edit is a removal and an addition.
    own.extend(["address".to_string(), "interface".to_string()]);
    assert_eq!(fields::<Neighbor>(), own);
    assert_eq!(fields::<PeerGroupConfig>(), listed(&[SHARED]));

    for &(field, identity, needs, a, b) in SHARED {
        let member = format!("{identity}\npeer_group = \"g\"\n");
        let group = |value| config(&member, &format!("{needs}\n{}", line(field, value)), "deny");
        let (old, new) = (group(a), group(b));
        assert!(!unchanged(&old, &new), "group {field}: {a} to {b}");
        // Writing out the inherited value changes nothing, until the group does.
        if !a.is_empty() {
            let pin = |value| {
                let group = format!("{needs}\n{}", line(field, value));
                config(&format!("{member}{}", line(field, a)), &group, "deny")
            };
            assert!(unchanged(&old, &pin(a)), "{field}: pinned {a}");
            assert!(unchanged(&pin(a), &pin(b)), "{field}: pinned {a} over {b}");
        }
    }
    for &(field, identity, needs, a, b) in SHARED.iter().chain(NEIGHBOR_ONLY) {
        let own = |value| {
            config(
                &format!("{identity}\n{needs}\n{}", line(field, value)),
                "",
                "deny",
            )
        };
        let (old, new) = (own(a), own(b));
        assert!(!unchanged(&old, &new), "{field}: {a} to {b}");
        let changes = describe_neighbor_changes(&old.neighbors[0], &new.neighbors[0]);
        assert!(
            changes.iter().any(|change| change.field == field),
            "{field}"
        );
    }
}

#[test]
fn a_policy_that_keeps_its_name_counts_as_a_change() {
    let own = format!("{EBGP}\nimport_policy_chain = [\"p\"]");
    let old = config(&own, "", "deny");
    assert!(unchanged(&old, &config(&own, "", "deny")));
    assert!(!unchanged(&old, &config(&own, "", "permit")));

    let load = |prefix| {
        let source = RPOL_SOURCE.replace("10.10.0.0/16", prefix);
        let dir = rpol_config_dir(&source, "\"customer-in(100)\"");
        load_dir(&dir).unwrap()
    };
    assert!(unchanged(&load("10.10.0.0/16"), &load("10.10.0.0/16")));
    assert!(!unchanged(&load("10.10.0.0/16"), &load("10.20.0.0/16")));
}
