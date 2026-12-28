//! Export `set_next_hop` is refused where it can reach a labeled-unicast or
//! VPN route: the route keeps its received labels, which are valid only at
//! the received next hop (RFC 8277 §3.2.2).

use super::*;

const LABELED_FAMILIES: [&str; 4] = [
    "ipv4_labeled_unicast",
    "ipv6_labeled_unicast",
    "l3vpn_ipv4_unicast",
    "l3vpn_ipv6_unicast",
];

/// Load `body` (appended to a minimal `[global]`) with `rpol` as the only
/// `.rpol` file.
fn load(rpol: &str, body: &str) -> Result<Config, String> {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("policies")).expect("mkdir");
    fs::write(dir.path().join("policies/core.rpol"), rpol).expect("write rpol");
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
{body}"#
    );
    fs::write(
        dir.path().join("config.toml"),
        tier_authorized_uds_test_config(&toml),
    )
    .expect("write config");
    load_dir(&dir)
}

fn toml_set_next_hop(next_hop: &str) -> String {
    format!(
        r#"
[policy.definitions.nh]
default_action = "permit"

[[policy.definitions.nh.statements]]
action = "permit"
match_as_path_length_ge = 0
set_next_hop = "{next_hop}"

[policy.definitions.plain]
default_action = "permit"
"#
    )
}

const UNUSED_RPOL: &str = "policy unused { term t { accept } }";

#[test]
fn set_next_hop_refused_for_each_labeled_and_vpn_family() {
    for family in LABELED_FAMILIES {
        for next_hop in ["self", "192.0.2.9", "2001:db8::9"] {
            let body = format!(
                r#"{}
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "{family}"]
export_policy_chain = ["nh"]
"#,
                toml_set_next_hop(next_hop)
            );
            let error = load(UNUSED_RPOL, &body)
                .expect_err("labeled/VPN export set_next_hop must fail validation");
            for needle in [
                family,
                "export policy \"nh\"",
                "neighbor 192.0.2.1",
                "RFC 8277",
            ] {
                assert!(
                    error.contains(needle),
                    "{family} {next_hop}: missing {needle:?} in {error}"
                );
            }
        }
    }
}

/// The binding named in the error carries the group the chain came from.
#[test]
fn set_next_hop_refusal_names_peer_group_binding() {
    let body = format!(
        r#"{}
[peer_groups.rr]
families = ["l3vpn_ipv6_unicast"]
export_policy_chain = ["nh"]

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65001
peer_group = "rr"
"#,
        toml_set_next_hop("self")
    );
    let error = load(UNUSED_RPOL, &body).expect_err("group binding must fail");
    assert!(
        error.contains("neighbor 192.0.2.1 (peer_group \"rr\")"),
        "{error}"
    );
    assert!(error.contains("l3vpn_ipv6_unicast"), "{error}");
}

/// A shared policy bound only to unicast peers stays legal, and a `.rpol`
/// term whose family guard excludes every labeled family (directly or
/// through an `else` branch) stays legal on a peer that carries them.
#[test]
fn set_next_hop_allowed_when_unreachable_for_labeled_families() {
    let shared = format!(
        r#"{}
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
export_policy_chain = ["nh"]

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65003
families = ["l3vpn_ipv4_unicast"]
export_policy_chain = ["plain"]
"#,
        toml_set_next_hop("self")
    );
    load(UNUSED_RPOL, &shared).expect("unicast-only binding is legal");

    let all_families = r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast", "ipv4_labeled_unicast", "ipv6_labeled_unicast", "l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"]
export_policy_chain = ["guarded"]
"#;
    for rpol in [
        "policy guarded {
            term v4 { if route.family == ipv4-unicast { set next-hop self } }
            term v6 { if route.family == ipv6-unicast && route.med >= 10 { set next-hop 2001:db8::9 } }
            term done { accept }
        }",
        "policy guarded {
            term t { if route.family != ipv6-unicast { accept } else { set next-hop self; accept } }
        }",
    ] {
        let config = load(rpol, all_families).unwrap_or_else(|error| panic!("{rpol}: {error}"));
        let (_, export) = config
            .effective_policy_chains_for_neighbor(&config.neighbors[0])
            .expect("chains resolve");
        assert!(export.is_some(), "the guarded chain is bound");
    }
}

/// Guards the analysis cannot prove exclusive are refused, with the term and
/// the scoping hint in the error.
#[test]
fn set_next_hop_refused_when_guard_does_not_exclude_labeled_families() {
    let body = r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "ipv4_labeled_unicast"]
export_policy_chain = ["shared"]
"#;
    for (rpol, term) in [
        (
            "policy shared { term all { set next-hop self; accept } }",
            "all",
        ),
        (
            "policy shared { term edge { if route.prefix == 10.0.0.0/8 { set next-hop self } accept } }",
            "edge",
        ),
        (
            "policy shared { term v4 { if route.family == ipv4-unicast || route.med == 5 { set next-hop self } accept } }",
            "v4",
        ),
    ] {
        let error = load(rpol, body).expect_err(rpol);
        for needle in [
            "export policy \"shared\"",
            term,
            "ipv4_labeled_unicast",
            "route.family == ipv4-unicast",
        ] {
            assert!(
                error.contains(needle),
                "{rpol}: missing {needle:?} in {error}"
            );
        }
    }
}

/// A non-EVPN route carries no EVPN route type, so the evaluator matches
/// neither `route.evpn-route-type ==` nor `!=` for it: those guards exclude
/// every labeled and VPN family. Their negations match such a route and are
/// refused.
#[test]
fn evpn_route_type_guards_follow_evaluator_semantics() {
    let body = r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "ipv4_labeled_unicast", "ipv6_labeled_unicast", "l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"]
export_policy_chain = ["evpn"]
"#;
    let policy = |guard: &str| {
        format!("policy evpn {{ term t {{ if {guard} {{ set next-hop self }} accept }} }}")
    };
    for guard in [
        "route.evpn-route-type == 2",
        "route.evpn-route-type != 2",
        "route.evpn-route-type == 2 || route.family == ipv4-unicast",
    ] {
        load(&policy(guard), body).unwrap_or_else(|error| panic!("{guard}: {error}"));
    }
    for guard in [
        "!(route.evpn-route-type == 2)",
        "!(route.evpn-route-type != 2)",
    ] {
        let error = load(&policy(guard), body).expect_err(guard);
        assert!(
            error.contains("export policy \"evpn\" (t.1)"),
            "{guard}: {error}"
        );
        assert!(error.contains("ipv4_labeled_unicast"), "{guard}: {error}");
    }
}

/// A dynamic range inherits its group's families and export chain; the
/// error names the range.
#[test]
fn set_next_hop_refusal_names_dynamic_range_binding() {
    let body = format!(
        r#"{}
[peer_groups.rr]
families = ["ipv4_labeled_unicast"]
export_policy_chain = ["nh"]

[[dynamic_neighbors]]
prefix = "10.1.0.0/24"
peer_group = "rr"
remote_asn = 65002
"#,
        toml_set_next_hop("self")
    );
    let error = load(UNUSED_RPOL, &body).expect_err("dynamic range binding must fail");
    assert!(
        error.contains("dynamic_neighbors range 10.1.0.0/24 (peer_group \"rr\")"),
        "{error}"
    );
    assert!(error.contains("ipv4_labeled_unicast"), "{error}");
}

/// Interface-only neighbors (ADR-0142) carry no address, but the same chain
/// on one is refused the same way. Mutation-red: validating addressed
/// neighbors only, or parsing the empty address for families, accepts it.
#[cfg(target_os = "linux")]
#[test]
fn set_next_hop_refused_on_an_interface_only_neighbor() {
    let body = format!(
        r#"{}
[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast", "ipv6_labeled_unicast"]
export_policy_chain = ["nh"]
"#,
        toml_set_next_hop("self")
    );
    let error = load(UNUSED_RPOL, &body)
        .expect_err("labeled export set_next_hop must fail on an interface-only neighbor");
    for needle in [
        "ipv6_labeled_unicast",
        "neighbor interface swp1",
        "RFC 8277",
    ] {
        assert!(error.contains(needle), "missing {needle:?} in {error}");
    }
}

/// EVPN joins the labeled/VPN refusal: both `self` and an explicit IP address
/// are rejected when export `set_next_hop` can reach `l2vpn_evpn`, while a
/// `.rpol` guard that excludes EVPN stays legal.
#[test]
fn set_next_hop_refused_for_evpn_and_allowed_when_guarded() {
    for next_hop in ["self", "192.0.2.9", "2001:db8::9"] {
        let body = format!(
            r#"{}
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "l2vpn_evpn"]
export_policy_chain = ["nh"]
"#,
            toml_set_next_hop(next_hop)
        );
        let error =
            load(UNUSED_RPOL, &body).expect_err("EVPN export set_next_hop must fail validation");
        for needle in ["l2vpn_evpn", "export policy \"nh\"", "neighbor 192.0.2.1"] {
            assert!(
                error.contains(needle),
                "l2vpn_evpn {next_hop}: missing {needle:?} in {error}"
            );
        }
    }

    let evpn_neighbor = r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "l2vpn_evpn"]
export_policy_chain = ["evpn_pol"]
"#;
    let unguarded =
        "policy evpn_pol { term t { if route.evpn-route-type == 2 { set next-hop self } accept } }";
    let error = load(unguarded, evpn_neighbor).expect_err("EVPN route-type guard reaches EVPN");
    assert!(error.contains("l2vpn_evpn"), "{error}");

    let guarded = "policy evpn_pol { term t { if route.family == ipv4-unicast { set next-hop self } accept } }";
    load(guarded, evpn_neighbor).expect("unicast-guarded next-hop stays legal with l2vpn_evpn");
}

/// RTC and BGP-LS refuse `set_next_hop = "self"` (which is never resolved on
/// export for those families) while keeping explicit IP overrides legal.
#[test]
fn set_next_hop_self_refused_for_rtc_and_bgpls_while_explicit_ip_loads() {
    for family in ["rtc", "linkstate", "linkstate_vpn"] {
        let self_body = format!(
            r#"{}
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "{family}"]
export_policy_chain = ["nh"]
"#,
            toml_set_next_hop("self")
        );
        let error = load(UNUSED_RPOL, &self_body)
            .expect_err("RTC/BGP-LS export set_next_hop = self must fail validation");
        for needle in [family, "export policy \"nh\"", "neighbor 192.0.2.1"] {
            assert!(
                error.contains(needle),
                "{family} self: missing {needle:?} in {error}"
            );
        }

        // An explicit IP override followed by an unguarded `self` term in
        // `.rpol` must still catch the second term.
        let rpol_neighbor = format!(
            r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "{family}"]
export_policy_chain = ["mixed"]
"#
        );
        let mixed = "policy mixed { \
            term ip { set next-hop 192.0.2.9 } \
            term bad { set next-hop self; accept } \
        }";
        let error = load(mixed, &rpol_neighbor)
            .expect_err("second-term self must fail validation on RTC/BGP-LS");
        assert!(error.contains(family), "{error}");
        assert!(error.contains("bad"), "{error}");

        let guarded = "policy mixed { \
            term ip { set next-hop 192.0.2.9 } \
            term ok { if route.family == ipv4-unicast { set next-hop self } accept } \
        }";
        load(guarded, &rpol_neighbor)
            .unwrap_or_else(|err| panic!("{family} guarded self should load: {err}"));

        for explicit_ip in ["192.0.2.9", "2001:db8::9"] {
            let ip_body = format!(
                r#"{}
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "{family}"]
export_policy_chain = ["nh"]
"#,
                toml_set_next_hop(explicit_ip)
            );
            load(UNUSED_RPOL, &ip_body)
                .unwrap_or_else(|err| panic!("{family} {explicit_ip} should load: {err}"));
        }
    }
}

/// `--check` does not judge `.rpol` terms: it cannot tell whether one applies
/// to an IPv6 route. The same TOML policy raises the warning.
#[test]
fn ipv6_next_hop_self_advisory_leaves_rpol_out() {
    let neighbor = r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65001
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["nh"]
"#;
    let rpol = "policy nh { term t { set next-hop self; accept } }";
    let toml = toml_set_next_hop("self") + neighbor;
    for (config, warns) in [
        (load(rpol, neighbor).unwrap(), false),
        (load(UNUSED_RPOL, &toml).unwrap(), true),
    ] {
        let warned = config
            .advisories()
            .iter()
            .any(|advisory| advisory.headline.contains("next-hop self"));
        assert_eq!(warned, warns);
    }
}

#[test]
fn an_inline_export_next_hop_is_refused_for_a_labeled_family() {
    let error = load(
        UNUSED_RPOL,
        r#"
[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
families = ["ipv4_unicast", "ipv4_labeled_unicast"]
export_policy = [{ action = "permit", prefix = "0.0.0.0/0", le = 32, set_next_hop = "self" }]
"#,
    )
    .expect_err("an inline policy is checked like a named one");
    assert!(
        error.contains("inline export_policy") && error.contains("ipv4_labeled_unicast"),
        "{error}"
    );
}
