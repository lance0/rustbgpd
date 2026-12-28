use super::*;

#[test]
fn dynamic_neighbor_effective_mode_validation_matrix() {
    // Load-bearing: removing the dynamic shared-validator call makes every
    // invalid inherited mode below load successfully and turns this test red.
    let rr = "route_reflector_client = true";
    let orr = "orr_vantage = \"192.0.2.7\"";
    let rr_router = "route_reflector_client = true\norr_vantage = \"10.0.0.1\"";
    let rr_unspecified = "route_reflector_client = true\norr_vantage = \"0.0.0.0\"";
    let rr_loopback = "route_reflector_client = true\norr_vantage = \"127.0.0.1\"";
    let cases = [
        (rr, 65002, "route_reflector_client requires iBGP"),
        (rr, 0, "route_reflector_client requires iBGP"),
        (orr, 65002, "orr_vantage requires iBGP"),
        (orr, 65001, "requires route_reflector_client = true"),
        // The `peer_address` sentinel is exempt from the
        // address-shape checks, never from the mode checks.
        (
            "orr_vantage = \"peer_address\"",
            65002,
            "orr_vantage requires iBGP",
        ),
        (
            "orr_vantage = \"peer_address\"",
            65001,
            "requires route_reflector_client = true",
        ),
        (rr_router, 65001, "router_id"),
        (rr_unspecified, 65001, "unspecified or loopback"),
        (rr_loopback, 65001, "unspecified or loopback"),
        ("route_server_client = true", 65001, "requires eBGP"),
        (
            "remove_private_as = \"all\"",
            65001,
            "remove_private_as requires eBGP",
        ),
        (
            "per_client_best = true",
            65002,
            "per_client_best on neighbor",
        ),
        (
            "next_hop_ownership = \"strict_peer\"",
            65002,
            "next_hop_ownership",
        ),
        ("role = \"peer\"", 65001, "BGP Roles require eBGP"),
        ("strict_role = true", 65002, "strict_role requires role"),
        (
            "link_local_next_hop = true",
            65002,
            "link_local_next_hop requires an interface-bound neighbor",
        ),
    ];
    for (group_fields, remote_asn, expected) in cases {
        let err = parse(&dynamic_modes_toml(group_fields, remote_asn)).unwrap_err();
        let ConfigError::InvalidDynamicNeighbor { reason } = err else {
            panic!("expected dynamic rejection for {group_fields:?}, got {err}");
        };
        assert!(reason.contains("dynamic_neighbors[0] prefix \"10.0.0.0/24\""));
        assert!(reason.contains("peer_group \"modes\""));
        assert!(reason.contains(expected), "{group_fields:?}: {reason}");
    }
}

#[test]
fn dynamic_open_enforces_only_the_configured_asn_constraint() {
    use rustbgpd_fsm::negotiation::validate_open;
    use rustbgpd_wire::notification::open_subcode::BAD_PEER_AS;
    use rustbgpd_wire::{Capability, OpenMessage};

    let open_from = |asn: u16| OpenMessage {
        version: 4,
        my_as: asn,
        hold_time: 90,
        bgp_identifier: "10.0.0.42".parse().unwrap(),
        capabilities: vec![Capability::FourOctetAs {
            asn: u32::from(asn),
        }],
    };

    for (fields, asn, accepts_local) in [
        ("", 0, true),
        ("route_server_client = false", 0, true),
        ("route_server_client = true", 0, false),
        ("role = \"peer\"", 0, false),
        ("remove_private_as = \"replace\"", 0, false),
        (
            "route_server_client = true\nnext_hop_ownership = \"strict_peer\"",
            0,
            false,
        ),
        ("route_server_client = true", 65002, false),
    ] {
        let cfg = parse(&dynamic_modes_toml(fields, asn)).unwrap();
        let peer = resolve_dynamic_modes(&cfg, asn).transport_config.peer;
        let group = &cfg.dynamic_neighbors[0].peer_group;
        for from in [65001, 65002, 65003] {
            assert_eq!(
                cfg.dynamic_range_accepts_asn(asn, group, u32::from(from)),
                validate_open(&open_from(from), &peer).is_ok(),
                "{fields}: AS {from}"
            );
        }
        let local = validate_open(&open_from(65001), &peer);
        if accepts_local {
            local.unwrap();
        } else {
            assert_eq!(local.unwrap_err().subcode, BAD_PEER_AS, "{fields}");
        }
        validate_open(&open_from(65002), &peer).unwrap();
        if asn != 0 {
            assert_eq!(
                validate_open(&open_from(65003), &peer).unwrap_err().subcode,
                BAD_PEER_AS
            );
        }
    }
}

#[test]
fn dynamic_local_as_remove_private_as_is_invalid_for_transactions() {
    let source = tier_authorized_uds_test_config(&dynamic_modes_toml(
        "remove_private_as = \"remove\"",
        65001,
    ));
    assert!(matches!(
        Config::load_rpc_candidate(&source, "transaction", true, None),
        Err(CandidateLoadError::Invalid(reason)) if reason.contains("remove_private_as requires eBGP")
    ));
}

#[test]
fn dynamic_discard_attributes_require_route_server_client_group_mode() {
    let error = parse(&dynamic_modes_toml("discard_path_attributes = [4]", 65002))
        .unwrap_err()
        .to_string();
    assert!(error.contains("discard_path_attributes requires route_server_client"));

    let accepted = parse(&dynamic_modes_toml(
        "route_server_client = true\ndiscard_path_attributes = [4, 8]",
        65002,
    ))
    .unwrap();
    assert_eq!(
        resolve_dynamic_modes(&accepted, 65002)
            .transport_config
            .discard_path_attributes
            .as_ref(),
        [4, 8]
    );
}

#[test]
fn valid_dynamic_peer_modes_resolve_cluster_and_transport() {
    // Load-bearing: removing the dynamic cluster scan loses the cluster
    // assertion; treating wildcard ASN 0 as iBGP or dropping group inheritance
    // breaks the valid route-server controls and resolved transport tuple.
    let rr = parse(&dynamic_modes_toml(
        "route_reflector_client = true\norr_vantage = \"192.0.2.7\"",
        65001,
    ))
    .unwrap();
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(rr.cluster_id(), cluster_id);
    let rr_resolved = resolve_dynamic_modes(&rr, 65001);
    assert_eq!(
        (
            rr_resolved.transport_config.route_reflector_client,
            rr_resolved.transport_config.orr_vantage,
        ),
        (true, Some("192.0.2.7".parse().unwrap()))
    );

    let rs_fields = "route_server_client = true\nper_client_best = true\n\
                     next_hop_ownership = \"strict_peer\"\nrole = \"route_server\"\n\
                     strict_role = true";
    for (configured_asn, accepted_asn) in [(65002, 65002), (0, 65003)] {
        let rs = parse(&dynamic_modes_toml(rs_fields, configured_asn)).unwrap();
        let resolved = resolve_dynamic_modes(&rs, accepted_asn);
        assert_eq!(
            (
                resolved.transport_config.route_server_client,
                resolved.transport_config.per_client_best,
                resolved.transport_config.next_hop_ownership_strict_peer,
                resolved.transport_config.peer.local_role,
                resolved.transport_config.peer.strict_role,
            ),
            (true, true, true, Some(BgpRole::RouteServer), true)
        );
    }
    assert_eq!(
        parse(&dynamic_modes_toml("", 0)).unwrap().cluster_id(),
        None
    );
}

#[test]
fn dynamic_peer_address_orr_rejects_degenerate_derived_vantages() {
    let config = parse(&dynamic_modes_toml(
        "route_reflector_client = true\norr_vantage = \"peer_address\"",
        65001,
    ))
    .unwrap();
    let group = &config.peer_groups["modes"];
    for (peer, expected) in [
        ("10.0.0.1", "router_id"),
        ("0.0.0.0", "unspecified or loopback"),
        ("127.0.0.1", "unspecified or loopback"),
    ] {
        let err = config
            .resolve_dynamic_neighbor(
                peer.parse().unwrap(),
                65001,
                "dynamic",
                group,
                "modes",
                false,
            )
            .err()
            .expect("a degenerate derived vantage must fail");
        assert!(
            matches!(err, ConfigError::InvalidOrrVantage { .. })
                && err.to_string().contains(peer)
                && err.to_string().contains(expected),
            "unexpected diagnostic for {peer}: {err}"
        );
    }
}

#[test]
fn dynamic_neighbor_parses() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-members]
hold_time = 90

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
remote_asn = 0
description = "IXP auto-accept"
"#;
    let config = parse(toml).unwrap();
    assert_eq!(config.dynamic_neighbors.len(), 1);
    assert_eq!(config.dynamic_neighbors[0].prefix, "10.0.0.0/24");
    assert_eq!(config.dynamic_neighbors[0].peer_group, "ix-members");
    assert_eq!(config.dynamic_neighbors[0].remote_asn, 0);
}

#[test]
fn dynamic_neighbor_tcp_ao_parses_directly_and_redacts_debug() {
    let config = parse(&dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "dynamic-secret", send_id = 7, recv_id = 9, algorithm = "hmac(sha256)" }
"#,
    ))
    .unwrap();
    let tcp_ao = config.dynamic_neighbors[0].tcp_ao.as_ref().unwrap();
    let tcp_ao = &tcp_ao.0[0];
    assert_eq!(tcp_ao.send_id, 7);
    assert_eq!(tcp_ao.recv_id, 9);
    let rendered = format!("{tcp_ao:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("dynamic-secret"));
}

#[test]
fn dynamic_neighbor_tcp_ao_rejects_overlapping_dynamic_auth_boundaries() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }

[[dynamic_neighbors]]
prefix = "10.0.0.128/25"
peer_group = "ix-members"
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("TCP-AO and non-TCP-AO authentication boundary")
    );
}

#[test]
fn dynamic_neighbor_tcp_ao_rejects_static_peer_inside_prefix() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "2001:db8::/32"
peer_group = "ix-members"
tcp_ao = { key = "secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }

[[neighbors]]
address = "2001:db8::42"
remote_asn = 65002
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("TCP-AO and non-TCP-AO authentication boundary")
    );
}

#[test]
fn md5_dynamic_range_rejects_plaintext_static_neighbor_inside_prefix() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "md5-members"

[[neighbors]]
address = "10.0.0.42"
remote_asn = 65002
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("has no md5_password: the kernel's prefix key would require a signature"),
        "unexpected error: {err}"
    );

    // The same shape with a password on the inside neighbor is accepted: the
    // kernel resolves the host key by longest prefix match.
    parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "md5-members"

[[neighbors]]
address = "10.0.0.42"
remote_asn = 65002
md5_password = "host-secret"
"#,
    ))
    .unwrap();
}

#[test]
fn md5_dynamic_range_rejects_nested_plaintext_dynamic_range() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "10.0.0.0/16"
peer_group = "md5-members"

[[dynamic_neighbors]]
prefix = "10.0.7.0/24"
peer_group = "ix-members"
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("nests inside MD5-protected"),
        "unexpected error: {err}"
    );

    // The inverse nesting is consistent: the more specific MD5 range wins
    // both the accept-time group match and the kernel key lookup.
    parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "10.0.0.0/16"
peer_group = "ix-members"

[[dynamic_neighbors]]
prefix = "10.0.7.0/24"
peer_group = "md5-members"
"#,
    ))
    .unwrap();
}

#[test]
fn overlapping_tcp_ao_owners_require_directionally_disjoint_ids() {
    let allowed = dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "covering", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }

[[dynamic_neighbors]]
prefix = "10.0.0.128/25"
peer_group = "ix-members"
tcp_ao = { key = "specific", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
"#,
    );
    parse(&allowed).expect("disjoint directional IDs permit overlapping AO owners");

    for (send_id, recv_id, expected) in [(1, 12, "SendID"), (2, 11, "RecvID")] {
        let candidate = allowed.replace(
            "send_id = 2, recv_id = 12",
            &format!("send_id = {send_id}, recv_id = {recv_id}"),
        );
        let err = parse(&candidate).unwrap_err().to_string();
        assert!(err.contains(expected), "{err}");
        assert!(err.contains("disjoint SendID and RecvID"), "{err}");
    }
}

#[test]
fn overlapping_static_exact_and_dynamic_tcp_ao_requires_disjoint_ids() {
    let source = dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "range", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }

[[neighbors]]
address = "10.0.0.42"
remote_asn = 65002
tcp_ao = { key = "exact", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
"#,
    );
    parse(&source).expect("static exact AO may overlap with disjoint IDs");

    let err = parse(&source.replace("send_id = 2", "send_id = 1"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("SendID"), "{err}");
}

#[test]
fn overlapping_ipv6_tcp_ao_owners_follow_the_same_directional_id_rules() {
    let source = dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "2001:db8::/64"
peer_group = "ix-members"
tcp_ao = { key = "range", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }

[[neighbors]]
address = "2001:db8::42"
remote_asn = 65002
tcp_ao = { key = "exact", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
"#,
    );
    parse(&source).expect("IPv6 static and dynamic AO owners may overlap with disjoint IDs");

    let err = parse(&source.replace("recv_id = 12", "recv_id = 11"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("RecvID"), "{err}");
}

#[test]
fn tcp_ao_overlap_with_static_inherited_md5_fails_closed() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.legacy]
md5_password = "legacy"

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "range", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }

[[neighbors]]
address = "10.0.0.42"
peer_group = "legacy"
remote_asn = 65002
"#,
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("TCP-AO and non-TCP-AO authentication boundary"),
        "{err}"
    );
}

#[test]
fn tcp_ao_overlap_with_static_md5_fails_closed() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "range", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }

[[neighbors]]
address = "10.0.0.42"
remote_asn = 65002
md5_password = "legacy"
"#,
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("TCP-AO and non-TCP-AO authentication boundary"),
        "{err}"
    );
}

#[test]
fn plaintext_dynamic_overlap_with_static_tcp_ao_fails_closed() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"

[[neighbors]]
address = "10.0.0.42"
remote_asn = 65002
tcp_ao = { key = "exact", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }
"#,
    ))
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("TCP-AO and non-TCP-AO authentication boundary"),
        "{err}"
    );
}

#[test]
fn dynamic_neighbor_tcp_ao_rejects_peer_group_md5_inheritance() {
    let mut source = dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
tcp_ao = { key = "secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#,
    );
    source = source.replace(
        "hold_time = 90",
        "hold_time = 90\nmd5_password = \"legacy\"",
    );
    let err = parse(&source).unwrap_err();
    assert!(
        err.to_string()
            .contains("md5_password inherited from peer group")
    );
}

#[test]
fn dynamic_neighbor_invalid_prefix_rejected() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-members]
hold_time = 90

[[dynamic_neighbors]]
prefix = "not-a-prefix"
peer_group = "ix-members"
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("invalid prefix"));
}

#[test]
fn dynamic_neighbor_peer_group_with_bfd_rejected() {
    // A range never inherits its group's BFD: a range whose peer group enables
    // BFD must be rejected so the operator isn't misled into thinking dynamic
    // peers are BFD-protected by the group block.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[bfd_profiles]]
name = "fast"

[peer_groups.ix-members]
hold_time = 90
bfd = { profile = "fast" }

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
"#;
    let err = parse(toml).unwrap_err();
    assert!(
        err.to_string()
            .contains("dynamic ranges do not inherit BFD from their peer group"),
        "unexpected error: {err}"
    );

    // The same group with BFD explicitly disabled is accepted.
    let ok = toml.replace(
        r#"bfd = { profile = "fast" }"#,
        r#"bfd = { profile = "fast", enabled = false }"#,
    );
    assert!(
        parse(&ok).is_ok(),
        "explicitly-disabled BFD should be allowed"
    );
}

const RANGE_BFD_BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[bfd_profiles]]
name = "fast"

[peer_groups.ix-members]
hold_time = 90

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
"#;

/// A range's own `bfd` block is accepted single-hop and non-strict, for IPv4
/// and IPv6 ranges.
#[test]
fn dynamic_neighbor_range_bfd_is_accepted_single_hop() {
    let config = parse(&format!("{RANGE_BFD_BASE}bfd = {{ profile = \"fast\" }}\n")).unwrap();
    let bfd = config.dynamic_neighbors[0].bfd.as_ref().unwrap();
    assert_eq!(
        (bfd.profile.as_str(), bfd.enabled, bfd.strict, bfd.multihop),
        ("fast", true, false, false)
    );
    let v6 = RANGE_BFD_BASE.replace("10.0.0.0/24", "2001:db8::/64");
    assert!(parse(&format!("{v6}bfd = {{ profile = \"fast\" }}\n")).is_ok());
    // A disabled block is accepted and runs nothing.
    assert!(
        parse(&format!(
            "{RANGE_BFD_BASE}bfd = {{ profile = \"fast\", enabled = false }}\n"
        ))
        .is_ok()
    );
    assert!(
        parse(RANGE_BFD_BASE).unwrap().dynamic_neighbors[0]
            .bfd
            .is_none()
    );
}

/// Strict and multihop are rejected on a range, and the profile must exist.
#[test]
fn dynamic_neighbor_range_bfd_rejects_strict_multihop_and_unknown_profile() {
    for block in [
        r#"bfd = { profile = "fast", strict = true }"#,
        r#"bfd = { profile = "fast", multihop = true }"#,
    ] {
        let err = parse(&format!("{RANGE_BFD_BASE}{block}\n")).unwrap_err();
        assert!(
            err.to_string()
                .contains("bfd.strict and bfd.multihop are not supported on a dynamic range"),
            "{block}: {err}"
        );
    }
    let err = parse(&format!("{RANGE_BFD_BASE}bfd = {{ profile = \"slow\" }}\n")).unwrap_err();
    assert!(
        err.to_string()
            .contains("bfd.profile \"slow\" is not defined in [[bfd_profiles]]"),
        "{err}"
    );
}

#[test]
fn dynamic_neighbor_ipv4_prefix_too_long_rejected() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-members]
hold_time = 90

[[dynamic_neighbors]]
prefix = "10.0.0.0/40"
peer_group = "ix-members"
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("IPv4 prefix length"));
}

#[test]
fn dynamic_neighbor_ipv6_prefix_too_long_rejected() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-v6]
hold_time = 90

[[dynamic_neighbors]]
prefix = "2001:db8::/129"
peer_group = "ix-v6"
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("IPv6 prefix length"));
}

#[test]
fn dynamic_neighbor_missing_peer_group_rejected() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "nonexistent"
"#;
    let err = parse(toml).unwrap_err();
    let rendered = err.to_string();
    assert!(
        rendered.contains("dynamic_neighbors[0]")
            && rendered.contains("10.0.0.0/24")
            && rendered.contains("nonexistent"),
        "startup/--check error must name index, prefix and group: {rendered}"
    );
    assert!(matches!(
        &err,
        ConfigError::UndefinedPeerGroup { name, context: Some(context) }
            if name == "nonexistent"
                && context.contains("dynamic_neighbors[0]")
                && context.contains("10.0.0.0/24")
    ));
}

#[test]
fn dynamic_neighbor_duplicate_effective_prefix_rejected() {
    // 10.0.0.0/24 and 10.0.0.9/24 both normalize to 10.0.0.0/24 — ambiguous.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.g]
families = ["ipv4_unicast"]

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "g"

[[dynamic_neighbors]]
prefix = "10.0.0.9/24"
peer_group = "g"
"#;
    let err = parse(toml).unwrap_err();
    assert!(
        err.to_string().contains("duplicate effective prefix"),
        "{err}"
    );
}

#[test]
fn dynamic_neighbor_overlapping_different_lengths_allowed() {
    // Overlapping ranges of DIFFERENT lengths are fine — longest-prefix-match
    // resolves them at accept time, so this must NOT be rejected.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.g]
families = ["ipv4_unicast"]

[[dynamic_neighbors]]
prefix = "10.0.0.0/16"
peer_group = "g"

[[dynamic_neighbors]]
prefix = "10.0.5.0/24"
peer_group = "g"
"#;
    parse(toml).expect("overlapping ranges of different lengths are allowed");
}

#[test]
fn static_neighbor_remote_asn_zero_rejected() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 0
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("remote_asn"));
}

#[test]
fn dynamic_neighbor_limit_zero_rejected() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
dynamic_neighbor_limit = 0
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;
    let err = parse(toml).unwrap_err();
    assert!(err.to_string().contains("dynamic_neighbor_limit"));
}

#[test]
fn dynamic_neighbor_limit_valid_accepted() {
    // 50000 exceeds the removed 5000 ceiling: any positive value is
    // accepted, since both consumers are live counter compares with no
    // pre-allocation.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
dynamic_neighbor_limit = 50000
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;
    let config = parse(toml).unwrap();
    assert_eq!(config.global.dynamic_neighbor_limit, Some(50000));
}

#[test]
fn dynamic_neighbor_ipv6_prefix_parses() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-v6]
hold_time = 90

[[dynamic_neighbors]]
prefix = "2001:db8::/32"
peer_group = "ix-v6"
"#;
    let config = parse(toml).unwrap();
    assert_eq!(config.dynamic_neighbors[0].prefix, "2001:db8::/32");
}

#[test]
fn dynamic_neighbors_diff_marks_reload_applied() {
    let old_toml = format!(
        r#"
{}

[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
"#,
        valid_toml()
    );
    let new_toml = format!(
        r#"
{}

[peer_groups.ix-members]

[[dynamic_neighbors]]
prefix = "192.0.3.0/24"
peer_group = "ix-members"
"#,
        valid_toml()
    );
    let old = parse(&old_toml).unwrap();
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let json = config_diff_json_value(&diff);
    let text = format_config_diff(&diff);

    assert!(diff.dynamic_neighbors_changed);
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    assert_eq!(
        json["reload_applied"]["dynamic_neighbors_changed"],
        serde_json::Value::Bool(true)
    );
    assert!(text.contains("[[dynamic_neighbors]] matcher rebuilt"));
}

#[test]
fn dynamic_neighbor_limit_diff_marks_reload_applied() {
    let old_toml = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\ndynamic_neighbor_limit = 100",
    );
    let new_toml = valid_toml().replace(
        "listen_port = 179",
        "listen_port = 179\ndynamic_neighbor_limit = 200",
    );
    let old = parse(&old_toml).unwrap();
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let json = config_diff_json_value(&diff);
    let text = format_config_diff(&diff);

    assert!(diff.dynamic_neighbor_limit_changed);
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    assert_eq!(
        json["reload_applied"]["dynamic_neighbor_limit_changed"],
        serde_json::Value::Bool(true)
    );
    assert!(text.contains("[global] dynamic_neighbor_limit updated"));
}

/// Editing an existing range's `bfd` is a BFD member change: on its own it
/// takes the generation route, whose preflight and fence settle it, and with
/// another edit to that range it is rejected with its own reason. Adding or
/// removing a range that runs BFD is an ordinary range edit.
#[test]
fn a_range_bfd_edit_reloads_through_the_generation() {
    let route = |old: &str, new: &str| {
        let (old, new) = (parse(old).unwrap(), parse(new).unwrap());
        classify_sighup_reload(SighupReloadFamilies::from_diff(&diff_config(&old, &new)))
    };
    let with_bfd = format!("{RANGE_BFD_BASE}bfd = {{ profile = \"fast\" }}\n");
    let disabled = format!("{RANGE_BFD_BASE}bfd = {{ profile = \"fast\", enabled = false }}\n");
    // Mutation-red: ignoring ranges in the member comparison routes these
    // sequentially, outside any BFD settlement.
    for (old, new) in [
        (RANGE_BFD_BASE, with_bfd.as_str()),
        (with_bfd.as_str(), RANGE_BFD_BASE),
        (with_bfd.as_str(), disabled.as_str()),
    ] {
        assert_eq!(route(old, new), SighupReloadRoute::Generation, "{new}");
    }
    let described = with_bfd.replace(
        "peer_group = \"ix-members\"\n",
        "peer_group = \"ix-members\"\ndescription = \"leaves\"\n",
    );
    assert_eq!(
        route(RANGE_BFD_BASE, &described),
        SighupReloadRoute::Rejected {
            reasons: vec![DYNAMIC_RANGE_BFD_REJECTION.to_string()]
        }
    );
    // Mutation-red: comparing ranges present on one side only rejects these.
    let other_range = "\n[[dynamic_neighbors]]\nprefix = \"10.1.0.0/24\"\n\
                       peer_group = \"ix-members\"\nbfd = { profile = \"fast\" }\n";
    let added = format!("{RANGE_BFD_BASE}{other_range}");
    // A `bfd` edit to one range with another range added is rejected with
    // the same reason.
    assert_eq!(
        route(RANGE_BFD_BASE, &format!("{with_bfd}{other_range}")),
        SighupReloadRoute::Rejected {
            reasons: vec![DYNAMIC_RANGE_BFD_REJECTION.to_string()]
        }
    );
    let moved = with_bfd.replace("10.0.0.0/24", "10.2.0.0/24");
    for (old, new) in [
        (RANGE_BFD_BASE, added.as_str()),
        (added.as_str(), RANGE_BFD_BASE),
        (with_bfd.as_str(), moved.as_str()),
    ] {
        assert!(
            matches!(route(old, new), SighupReloadRoute::Sequential { .. }),
            "{new}"
        );
    }
    let other_asn = with_bfd.replace(
        "peer_group = \"ix-members\"\n",
        "peer_group = \"ix-members\"\nremote_asn = 65010\n",
    );
    assert!(matches!(
        route(&with_bfd, &other_asn),
        SighupReloadRoute::Sequential { .. }
    ));
}

/// `rustbgpd --diff` reports an existing range's `bfd` edit as reload-applied,
/// in text and JSON, without the range-matcher flag.
#[test]
fn diff_reports_a_range_bfd_edit() {
    let old = parse(RANGE_BFD_BASE).unwrap();
    let new = parse(&format!("{RANGE_BFD_BASE}bfd = {{ profile = \"fast\" }}\n")).unwrap();
    let diff = diff_config(&old, &new);
    // Mutation-red: without the predicate the diff reads "No changes."
    assert!(diff.has_reload_applied_changes());
    assert!(
        format_config_diff(&diff).contains("[[dynamic_neighbors]] bfd applied to running sessions")
    );
    let json = config_diff_json_value(&diff);
    assert_eq!(
        json["reload_applied"]["dynamic_neighbors_bfd_changed"],
        true
    );
    assert_eq!(json["reload_applied"]["dynamic_neighbors_changed"], false);
}

#[test]
fn md5_range_rejects_ipv4_mapped_prefix() {
    // A mapped range can never match: the IPv6 listener is V6ONLY, IPv4 SYNs
    // arrive as V4, and `DynamicRange::covers` is family-exact. Reject it with
    // and without MD5, naming the IPv4 form to write instead.
    for group in ["ix-members", "md5-members"] {
        let extra = if group == "md5-members" {
            "[peer_groups.md5-members]\nmd5_password = \"range-secret\"\n\n"
        } else {
            ""
        };
        let err = parse(&dynamic_tcp_ao_toml(&format!(
            r#"
{extra}[[dynamic_neighbors]]
prefix = "::ffff:192.0.2.0/120"
peer_group = "{group}"
"#
        )))
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("IPv4-mapped IPv6"), "{text}");
        assert!(text.contains("192.0.2.0/24"), "{text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ipv4_mapped_looking_short_prefix_is_accepted() {
    // Only the effective network matters: `::ffff:192.0.2.0/0` masks to
    // `::/0`, an ordinary IPv6 default range, and `/64` masks inside `::/64`.
    for prefix in ["::ffff:192.0.2.0/0", "::ffff:192.0.2.0/64"] {
        parse(&dynamic_tcp_ao_toml(&format!(
            r#"
[[dynamic_neighbors]]
prefix = "{prefix}"
peer_group = "ix-members"
"#
        )))
        .unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn md5_range_over_link_local_rejects_interface_only_neighbor() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "fe80::/10"
peer_group = "md5-members"

[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast"]
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("fe80::/10"),
        "unexpected error: {err}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn tcp_ao_range_over_link_local_rejects_interface_only_neighbor() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[[dynamic_neighbors]]
prefix = "fe80::/10"
peer_group = "ix-members"
tcp_ao = { key = "secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }

[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast"]
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("fe80::/10"),
        "unexpected error: {err}"
    );
}

#[test]
fn host_length_md5_range_rejects_static_neighbor_address() {
    let err = parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "192.0.2.1/32"
peer_group = "md5-members"

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
md5_password = "host-secret"
"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("already owned by static neighbor"),
        "unexpected error: {err}"
    );
}

#[test]
fn md5_range_covering_static_neighbor_is_accepted_when_not_host_length() {
    // Only the equal host-length range shadows the neighbor's key; a broader
    // range keeps longest-prefix-match ownership.
    parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "md5-members"

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
md5_password = "host-secret"
"#,
    ))
    .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn md5_range_outside_link_local_is_accepted_with_interface_only_neighbor() {
    parse(&dynamic_tcp_ao_toml(
        r#"
[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "2001:db8::/64"
peer_group = "md5-members"

[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast"]
"#,
    ))
    .unwrap();
}

#[test]
fn dynamic_tcp_ao_rejects_invalid_key_and_algorithm() {
    for key in [
        r#"key = "secret", send_id = 1, recv_id = 1, algorithm = "md5""#,
        r#"key = "", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)""#,
    ] {
        let error = parse(&dynamic_tcp_ao_toml(&format!(
            "[[dynamic_neighbors]]\nprefix = \"10.0.0.0/24\"\n\
             peer_group = \"ix-members\"\ntcp_ao = {{ {key} }}\n"
        )))
        .unwrap_err();
        assert!(
            matches!(&error, ConfigError::InvalidDynamicNeighbor { reason }
                if reason.starts_with("dynamic_neighbors[0]:") && reason.contains("tcp_ao")),
            "{key}: {error}"
        );
    }
}

/// The password a static neighbor takes from its group decides whether the
/// range's kernel key would refuse its unsigned segments.
#[test]
fn md5_dynamic_range_checks_the_inherited_password_of_a_static_member() {
    let member = |group: &str| {
        parse(&dynamic_tcp_ao_toml(&format!(
            r#"
[peer_groups.plain]
hold_time = 90

[peer_groups.md5-members]
md5_password = "range-secret"

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "md5-members"

[[neighbors]]
address = "10.0.0.42"
remote_asn = 65002
peer_group = "{group}"
"#
        )))
    };
    let error = member("plain").unwrap_err().to_string();
    assert!(error.contains("has no md5_password"), "{error}");
    member("md5-members").expect("the inherited password protects the neighbor");
}
