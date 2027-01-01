//! ADR-0142 interface-only neighbors: the `[[neighbors]]` shape,
//! `remote_asn` modes, `[global.unnumbered]` and their validation.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

use rustbgpd_wire::notification::open_subcode;
use rustbgpd_wire::{Capability, OpenMessage};

use super::*;
use crate::test_support::EventCount;

const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;

fn with(extra: &str) -> String {
    format!("{BASE}{extra}")
}

const SWP1: &str = r#"
[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv6_unicast"]
"#;

fn rejected(extra: &str) -> String {
    parse(&with(extra)).unwrap_err().to_string()
}

#[test]
fn interface_only_neighbor_is_kept_apart_and_round_trips() {
    let config = parse(&with(SWP1)).unwrap();
    assert!(config.neighbors.is_empty(), "no addressed neighbor");
    let neighbor = &config.neighbors.interface_only()[0];
    assert_eq!(neighbor.interface.as_deref(), Some("swp1"));
    assert_eq!(neighbor.remote_asn, RemoteAsn::External);
    assert_eq!(neighbor.label(), "interface swp1");

    // Serialization writes it back into the one [[neighbors]] array, with
    // no address key and the string ASN form.
    let rendered = toml::to_string(&config).unwrap();
    let reparsed: Config = toml::from_str(&rendered).unwrap();
    assert_eq!(reparsed, config);
    assert!(rendered.contains("remote_asn = \"external\""), "{rendered}");
    assert!(!rendered.contains("address = \"\""), "{rendered}");
}

#[test]
fn an_absent_interface_is_accepted_at_load() {
    // Mutation-red: requiring the interface to exist (as static link-local
    // neighbors do) rejects this config.
    parse(&with(&SWP1.replace("swp1", "rbgp-absent0"))).unwrap();
}

#[test]
fn a_neighbor_without_address_or_interface_is_rejected() {
    // Mutation-red: partitioning on an empty address alone admits it as
    // interface-only.
    let error = rejected("\n[[neighbors]]\nremote_asn = 65002\n");
    assert!(error.contains("address is required"), "{error}");
}

#[test]
fn numeric_remote_asn_parses_and_resolves_exactly_as_before() {
    let config = parse(valid_toml()).unwrap();
    let neighbor = &config.neighbors[0];
    assert_eq!(neighbor.remote_asn, RemoteAsn::Asn(65002));
    let resolved = config.resolve_neighbor(neighbor).unwrap();
    assert_eq!(resolved.transport_config.peer.remote_asn, 65002);
    assert!(!resolved.transport_config.peer.remote_asn_external);
    let rendered = toml::to_string(&config).unwrap();
    assert!(rendered.contains("remote_asn = 65002"), "{rendered}");
    // The same TOML still serializes back to an identical config.
    assert_eq!(toml::from_str::<Config>(&rendered).unwrap(), config);
}

#[test]
fn remote_asn_string_forms_are_valid_on_static_neighbors() {
    for (form, asn, external) in [("\"external\"", 0, true), ("\"internal\"", 65001, false)] {
        let config =
            parse(&valid_toml().replace("remote_asn = 65002", &format!("remote_asn = {form}")))
                .unwrap();
        let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
        assert_eq!(resolved.transport_config.peer.remote_asn, asn, "{form}");
        assert_eq!(
            resolved.transport_config.peer.remote_asn_external, external,
            "{form}"
        );
    }
}

#[test]
fn remote_asn_zero_is_still_rejected_on_static_neighbors() {
    let error = rejected(&SWP1.replace("\"external\"", "0"));
    assert!(error.contains("must be > 0"), "{error}");
}

fn open_from(asn: u32) -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: u16::try_from(asn).unwrap(),
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: rustbgpd_wire::Afi::Ipv6,
                safi: rustbgpd_wire::Safi::Unicast,
            },
            Capability::FourOctetAs { asn },
        ],
    }
}

fn bound_peer_config(remote_asn: &str) -> rustbgpd_fsm::PeerConfig {
    let config = parse(&with(&SWP1.replace("\"external\"", remote_asn))).unwrap();
    config
        .resolve_bound_interface_neighbor(
            &config.neighbors.interface_only()[0],
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
            7,
        )
        .unwrap()
        .transport_config
        .peer
}

#[test]
fn external_refuses_an_open_carrying_the_local_asn() {
    // Mutation-red: resolving "external" to the 0 accept-any wildcard
    // without the external check negotiates the iBGP OPEN.
    let peer = bound_peer_config("\"external\"");
    assert!(rustbgpd_fsm::negotiation::validate_open(&open_from(65002), &peer).is_ok());
    let error = rustbgpd_fsm::negotiation::validate_open(&open_from(65001), &peer).unwrap_err();
    assert_eq!(error.subcode, open_subcode::BAD_PEER_AS);
}

#[test]
fn internal_refuses_an_open_carrying_another_asn() {
    // Mutation-red: resolving "internal" to 0 negotiates the eBGP OPEN.
    let peer = bound_peer_config("\"internal\"");
    let mut open = open_from(65001);
    open.bgp_identifier = Ipv4Addr::new(10, 0, 0, 9);
    assert!(rustbgpd_fsm::negotiation::validate_open(&open, &peer).is_ok());
    let error = rustbgpd_fsm::negotiation::validate_open(&open_from(65002), &peer).unwrap_err();
    assert_eq!(error.subcode, open_subcode::BAD_PEER_AS);
}

#[test]
fn a_bound_neighbor_is_scoped_to_the_learned_endpoint_with_failover_forced() {
    let config = parse(&with(&format!("{SWP1}fast_external_failover = true\n"))).unwrap();
    let resolved = config
        .resolve_bound_interface_neighbor(
            &config.neighbors.interface_only()[0],
            "fe80::2".parse().unwrap(),
            7,
        )
        .unwrap();
    let transport = resolved.transport_config;
    let dialed = SocketAddrV6::new("fe80::2".parse().unwrap(), DIAL_PORT, 0, 7);
    assert_eq!(transport.remote_addr, dialed.into());
    assert_eq!(transport.peer_interface.as_deref(), Some("swp1"));
    assert_eq!(transport.peer_scope_id, Some(7));
    assert!(transport.fast_external_failover);
}

#[test]
fn interface_only_rules_are_enforced() {
    let static_on_swp1 =
        "\n[[neighbors]]\naddress = \"fe80::9\"\ninterface = \"swp1\"\nremote_asn = 65009\n";
    let cases: &[(&str, &str)] = &[
        (&format!("{SWP1}{SWP1}"), "only one interface-only neighbor"),
        (
            &format!("{SWP1}{static_on_swp1}"),
            "already has a static link-local",
        ),
        (&format!("{SWP1}md5_password = \"secret\"\n"), "TCP MD5"),
        (
            &format!(
                "{SWP1}tcp_ao = {{ key = \"0123456789abcdef\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }}\n"
            ),
            "TCP-AO",
        ),
        (
            &format!("{SWP1}ttl_security = true\nttl_security_hops = 2\n"),
            "ttl_security_hops must be 1",
        ),
        (
            &format!("{SWP1}fast_external_failover = false\n"),
            "fast_external_failover",
        ),
        (&SWP1.replace("swp1", " "), "must not be empty"),
    ];
    for (extra, expected) in cases {
        let error = rejected(extra);
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

/// GTSM on an interface-only neighbor, directly or from its peer group,
/// resolves to one hop, so active opens to the learned endpoint use TTL 255.
#[test]
fn interface_only_gtsm_is_accepted_at_one_hop() {
    for extra in [
        format!("{SWP1}ttl_security = true\n"),
        format!("{SWP1}ttl_security = true\nttl_security_hops = 1\n"),
        format!(
            "\n[peer_groups.fabric]\nttl_security = true\n{}peer_group = \"fabric\"\n",
            SWP1.trim_end_matches('\n').to_owned() + "\n"
        ),
    ] {
        let config = parse(&with(&extra)).unwrap_or_else(|error| panic!("{extra}: {error}"));
        let neighbor = &config.neighbors.interface_only()[0];
        let resolved = config
            .resolve_bound_interface_neighbor(neighbor, "fe80::2".parse().unwrap(), 7)
            .unwrap();
        assert_eq!(
            resolved.transport_config.ttl_security_hops,
            Some(std::num::NonZeroU8::MIN),
            "{extra}"
        );
    }
    let error = rejected(&format!(
        "\n[peer_groups.fabric]\nttl_security = true\nttl_security_hops = 3\n{SWP1}peer_group = \"fabric\"\n"
    ));
    assert!(error.contains("ttl_security_hops must be 1"), "{error}");
}

#[test]
fn interface_only_single_hop_bfd_is_accepted() {
    let config = parse(&with(&format!(
        "\n[[bfd_profiles]]\nname = \"fast\"\n{SWP1}bfd = {{ profile = \"fast\", strict = true }}\n"
    )))
    .unwrap();
    let neighbor = config.neighbors.interface_only_on("swp1").unwrap();
    assert!(neighbor.bfd.as_ref().is_some_and(|bfd| bfd.strict));
}

/// Mutation-red: without it an undefined profile fails only at bind time.
#[test]
fn interface_only_bfd_profile_must_be_defined() {
    let error = rejected(&format!("{SWP1}bfd = {{ profile = \"missing\" }}\n"));
    assert!(
        error.contains("is not defined in [[bfd_profiles]]"),
        "{error}"
    );
}

/// Mutation-red: dropping either source of the multihop check accepts it.
#[test]
fn interface_only_multihop_bfd_is_rejected_from_the_neighbor_and_its_group() {
    let own = rejected(&format!(
        "\n[[bfd_profiles]]\nname = \"fast\"\n{SWP1}bfd = {{ profile = \"fast\", multihop = true }}\n"
    ));
    assert!(own.contains("bfd.multihop"), "{own}");
    let inherited = rejected(&format!(
        "\n[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.fabric]\nbfd = {{ profile = \"fast\", multihop = true }}\n{SWP1}peer_group = \"fabric\"\n"
    ));
    assert!(inherited.contains("bfd.multihop"), "{inherited}");
}

#[test]
fn interface_only_neighbors_refuse_explicit_listen_addresses() {
    let config = with(SWP1).replace(
        "listen_port = 179",
        "listen_port = 179\nlisten_addresses = [\"192.0.2.1\", \"2001:db8::1\"]",
    );
    let error = parse(&config).unwrap_err().to_string();
    assert!(error.contains("listen_addresses"), "{error}");
}

#[test]
fn ra_interval_secs_is_bounded() {
    for (interval, ok) in [(3, false), (4, true), (1800, true), (1801, false)] {
        let config = with(SWP1).replace(
            "[global.telemetry]",
            &format!("[global.unnumbered]\nra_interval_secs = {interval}\n\n[global.telemetry]"),
        );
        assert_eq!(parse(&config).is_ok(), ok, "ra_interval_secs = {interval}");
    }
    let config = parse(&with(SWP1).replace(
        "[global.telemetry]",
        "[global.unnumbered]\nrouter_advertisements = false\n\n[global.telemetry]",
    ))
    .unwrap();
    assert_eq!(
        config.global.unnumbered.unwrap().router_advertisements,
        Some(false)
    );
}

#[test]
fn interface_only_edits_are_reload_applied_in_the_diff() {
    let old = parse(&with(SWP1)).unwrap();
    let new = parse(&with(&SWP1.replace("\"external\"", "65002"))).unwrap();
    let diff = diff_config(&old, &new);
    assert!(diff.interface_only_neighbors_changed);
    // Mutation-red: counting the edit as restart-required pins it again.
    assert!(!diff.has_restart_required_changes());
    assert!(diff.has_reload_applied_changes());
    assert_eq!(
        diff.sighup_route,
        crate::config::SighupReloadRoute::Generation,
        "an interface-only change is one owned generation"
    );
    assert!(!diff_config(&old, &old).interface_only_neighbors_changed);
    // Static neighbor machinery never sees interface-only neighbors.
    let neighbor_diff = diff_neighbors(&old.neighbors, &new.neighbors);
    assert!(neighbor_diff.added.is_empty() && neighbor_diff.changed.is_empty());
}

#[test]
fn the_persisted_document_keeps_interface_only_neighbors() {
    // Mutation-red: projecting `neighbors` as the addressed slice drops the
    // interface-only neighbor from every runtime persist.
    let mut config = parse(&with(&format!(
        "{SWP1}\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n"
    )))
    .unwrap();
    for document in [
        crate::config::persisted_config_document_bounded(&mut config).unwrap(),
        crate::config::raw_config_document_bounded(&mut config).unwrap(),
    ] {
        let reparsed: Config = toml::from_str(&document).unwrap();
        assert_eq!(
            reparsed.neighbors.interface_only(),
            config.neighbors.interface_only()
        );
        assert_eq!(reparsed.neighbors.len(), 1);
    }
}

#[test]
fn neighbor_record_maps_a_bound_peer_to_its_interface_only_neighbor() {
    let config = parse(&with(&format!(
        "{SWP1}export_policy_chain = []\n\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n"
    )))
    .unwrap();
    let numbered = PeerKey::new("10.0.0.2".parse().unwrap(), None, None);
    assert_eq!(
        config.neighbor_record(&numbered).unwrap().address,
        "10.0.0.2"
    );

    let bound = PeerKey::new("fe80::2".parse().unwrap(), Some("swp1".into()), None);
    let record = config
        .neighbor_record(&bound)
        .expect("bound peer has a record");
    assert_eq!(record.address, "fe80::2");
    assert_eq!(record.interface.as_deref(), Some("swp1"));
    assert_eq!(record.remote_asn, RemoteAsn::External);

    // No interface-only neighbor there, or not a link-local address.
    assert!(
        config
            .neighbor_record(&PeerKey::new(
                "fe80::2".parse().unwrap(),
                Some("swp2".into()),
                None
            ))
            .is_none()
    );
    assert!(
        config
            .neighbor_record(&PeerKey::new(
                "2001:db8::2".parse().unwrap(),
                Some("swp1".into()),
                None
            ))
            .is_none()
    );
}

#[test]
fn an_unpoliced_interface_only_neighbor_is_reported() {
    // The ADR's example stanza carries no policy: --check and startup must
    // say so. Mutation-red: walking addressed neighbors only reports nothing.
    let config = parse(&with(SWP1)).unwrap();
    let unpoliced = config.unpoliced_ebgp_neighbors();
    assert_eq!(unpoliced.len(), 1);
    assert_eq!(unpoliced[0].address, "interface swp1");
    assert_eq!(unpoliced[0].remote_asn, RemoteAsn::External);
}

#[test]
fn serialization_keeps_the_operator_order_of_neighbors() {
    let numbered = |last: u8| {
        format!("\n[[neighbors]]\naddress = \"10.0.0.{last}\"\nremote_asn = 6500{last}\n")
    };
    let mut config = parse(&with(&format!("{}{SWP1}{}", numbered(2), numbered(3)))).unwrap();
    // A runtime add appends an addressed neighbor; the interface-only entry
    // stays between the two it was loaded between.
    let mut added = config.neighbors[0].clone();
    added.address = "10.0.0.4".into();
    config.neighbors.push(added);
    let rendered = toml::to_string(&config).unwrap();
    let positions: Vec<usize> = ["10.0.0.2", "swp1", "10.0.0.3", "10.0.0.4"]
        .iter()
        .map(|needle| rendered.find(needle).unwrap())
        .collect();
    // Mutation-red: chaining interface-only entries after the addressed ones
    // moves swp1 to the end.
    assert!(positions.is_sorted(), "{rendered}");
}

#[test]
fn reordering_interface_only_neighbors_is_not_a_change() {
    let swp2 = SWP1.replace("swp1", "swp2");
    let old = parse(&with(&format!("{SWP1}{swp2}"))).unwrap();
    let new = parse(&with(&format!("{swp2}{SWP1}"))).unwrap();
    // Mutation-red: an order-sensitive comparison reports a restart.
    assert!(!diff_config(&old, &new).interface_only_neighbors_changed);
    assert!(!interface_only_neighbors_changed(&old, &new));
}

#[test]
fn diff_json_keeps_remote_asn_an_integer_and_names_the_mode() {
    let old = parse(&with("")).unwrap();
    let new = parse(&with(
        "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = \"external\"\n",
    ))
    .unwrap();
    let json = config_diff_json_value(&diff_config(&old, &new));
    let added = &json["reload_applied"]["neighbors"]["added"][0];
    assert_eq!(added["remote_asn"], 0);
    assert_eq!(added["remote_asn_mode"], "external");
}

#[test]
fn address_keyed_per_peer_settings_are_accepted_on_interface_only_neighbors() {
    // Mutation-red: restoring the refusal of either setting fails its parse.
    parse(&with(&format!("{SWP1}log_level = \"debug\"\n"))).unwrap();
    parse(&with(&format!(
        "{CONDITIONAL}{SWP1}conditional_advertisements = [\"backup\"]\n"
    )))
    .unwrap();
    // Peer-group outbound maxima reach a bound peer through its group.
    parse(&with(&format!(
        "\n[peer_groups.fabric]\nmax_prefixes_out_ipv6_unicast = 10\n{SWP1}peer_group = \"fabric\"\n"
    )))
    .unwrap();
}

const CONDITIONAL: &str = "\n[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\n\
    [policy.definitions.transit-a]\ndefault_action = \"permit\"\n\n\
    [policy.conditional_advertisements.backup]\nadvertise_policy = \"backup-routes\"\n\
    advertise_if = \"absent\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\
    condition_policy = \"transit-a\"\n";

/// Conditional advertisements, own or inherited, are accepted on an
/// interface-only neighbor and attach at each live binding's endpoint.
#[test]
fn interface_only_conditional_advertisements_attach_at_the_binding() {
    for extra in [
        format!("{CONDITIONAL}{SWP1}conditional_advertisements = [\"backup\"]\n"),
        format!(
            "{CONDITIONAL}[peer_groups.fabric]\nconditional_advertisements = [\"backup\"]\n\
             {SWP1}peer_group = \"fabric\"\n"
        ),
    ] {
        let config = parse(&with(&extra)).unwrap();
        let unbound = config.conditional_advertisement_set().unwrap();
        assert!(unbound.attachments.is_empty());
        // Mutation-red: definitions collected from bindings only miss the
        // startup install, and its settle time.
        assert!(
            unbound
                .definitions
                .iter()
                .any(|definition| &*definition.name == "backup"),
            "installed before any binding"
        );
        let learned: std::net::IpAddr = "fe80::2".parse().unwrap();
        let set = config
            .conditional_advertisement_set_with_bindings(&[(learned, "swp1".to_owned())])
            .unwrap();
        assert_eq!(
            set.attachments
                .get(&rustbgpd_rib::PeerEndpoint::new(
                    learned,
                    Some("swp1"),
                    None
                ))
                .map(Vec::len),
            Some(1)
        );
        assert!(
            set.definitions
                .iter()
                .any(|definition| &*definition.name == "backup")
        );
    }
}

/// An interface-only neighbor's own outbound maxima are keyed by its
/// interface, so every endpoint it learns there takes them; raising one is a
/// loosening a transaction's automatic undo may not reverse.
#[test]
fn interface_only_outbound_maxima_are_keyed_by_interface() {
    let config = parse(&with(&format!(
        "{SWP1}max_prefixes_out_ipv6_unicast = 10\n"
    )))
    .unwrap();
    let limits = config.outbound_prefix_limits();
    // Mutation-red: an address-keyed table has no row for the neighbor.
    assert_eq!(
        limits.interfaces["swp1"]
            .ipv6
            .map(std::num::NonZeroU32::get),
        Some(10)
    );
    assert!(limits.neighbors.is_empty());
    let raised = parse(&with(&format!(
        "{SWP1}max_prefixes_out_ipv6_unicast = 20\n"
    )))
    .unwrap();
    // Mutation-red: comparing addressed neighbors only misses the raise.
    assert!(crate::config::outbound_prefix_limits_loosen(
        &config, &raised
    ));
    assert!(!crate::config::outbound_prefix_limits_loosen(
        &raised, &config
    ));
}

#[test]
fn policy_validation_covers_interface_only_neighbors() {
    // A dangling named chain on an interface-only neighbor is caught like
    // any other. Mutation-red: chain checks over addressed neighbors only.
    let error = rejected(&format!("{SWP1}export_policy_chain = [\"missing\"]\n"));
    assert!(error.contains("missing"), "{error}");
}

#[test]
fn bounded_rendering_chunks_an_interface_only_neighbors_inline_policy() {
    let mut statement = parse_schema_only(&format!(
        "{}\n[policy.definitions.seed]\n[[policy.definitions.seed.statements]]\n\
         action = \"permit\"\nprefix = \"2001:db8::/32\"\nge = 48\n",
        valid_toml()
    ))
    .unwrap()
    .policy
    .definitions
    .remove("seed")
    .unwrap()
    .statements
    .remove(0);
    statement.set_med = Some(7);
    let mut config = parse(&with(&format!(
        "\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n{SWP1}"
    )))
    .unwrap();
    let mut swp1 = config.neighbors.interface_only()[0].clone();
    swp1.import_policy = vec![statement; 257];
    config.neighbors.set_interface_only_for_test(vec![swp1]);

    let original = config.clone();
    let oracle = persisted_config_document(&config).unwrap();
    let (bounded, stats) = super::canonical::render_document_bounded(&mut config).unwrap();
    // Mutation-red: extracting addressed neighbors only leaves the 257
    // statements in one serializer graph and reports no lane.
    assert_eq!(stats.neighbor_import_lanes, 1);
    assert_eq!(stats.statements, 257);
    assert_eq!(stats.max_chunk_statements, 256);
    assert_eq!(config, original, "every lane restored in place");
    assert_eq!(
        config.neighbors.interface_only()[0].import_policy.len(),
        257
    );
    assert_eq!(bounded, oracle, "byte-identical to the unbounded render");
}

/// A config transaction carries an interface-only change as its own section
/// in the snapshot-staging family; `[global.unnumbered]` stays
/// restart-required.
#[test]
fn an_interface_only_change_is_a_committable_snapshot_transaction() {
    let old = parse(&with(SWP1)).unwrap();
    let new = parse(&with(&SWP1.replace("\"external\"", "65002"))).unwrap();
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    // Mutation-red: classifying it restart-required rejects the transaction.
    assert_eq!(
        class.supported_sections,
        [
            TRANSACTION_INTERFACE_ONLY_SECTION,
            TRANSACTION_SESSION_RESHAPE_SECTION
        ]
    );
    assert!(class.is_committable(), "{class:?}");

    let mut unnumbered = old.clone();
    unnumbered.global.unnumbered = Some(UnnumberedConfig {
        router_advertisements: Some(false),
        ra_interval_secs: None,
    });
    let class = classify_config_transaction_v1(&diff_config(&old, &unnumbered));
    assert!(
        class
            .restart_required_sections
            .iter()
            .any(|section| section == "[global.unnumbered]"),
        "{class:?}"
    );
    assert!(!class.is_committable());
}

/// An interface-only neighbor's clamp is part of the shared `tcp_mss`
/// comparison, so `--diff` and transactions see it as SIGHUP pins it.
#[test]
fn an_interface_only_tcp_mss_change_is_restart_required_in_the_diff() {
    let old = parse(&with(SWP1)).unwrap();
    let direct = parse(&with(&format!("{SWP1}tcp_mss = 1300\n"))).unwrap();
    // Mutation-red: comparing addressed neighbors only misses both.
    let diff = diff_config(&old, &direct);
    assert!(diff.tcp_mss_changed);
    assert!(diff.has_restart_required_changes());
    let class = classify_config_transaction_v1(&diff);
    assert!(!class.is_committable(), "{class:?}");

    // A move between groups with different clamps.
    let grouped = |group: &str| {
        parse(&with(&format!(
            "[peer_groups.a]\ntcp_mss = 1300\n[peer_groups.b]\ntcp_mss = 1400\n{SWP1}peer_group = \"{group}\"\n"
        )))
        .unwrap()
    };
    assert!(diff_config(&grouped("a"), &grouped("b")).tcp_mss_changed);
    assert!(!diff_config(&grouped("a"), &grouped("a")).tcp_mss_changed);
}

/// The configured kernel families of `[[fib_tables]]` follow a reload
/// without a rebind, so a FIB-only edit is not an interface-only change.
#[test]
fn a_fib_table_edit_is_not_an_interface_only_change() {
    let old = parse(&with(SWP1)).unwrap();
    let new = parse(&with(&format!(
        "{SWP1}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n"
    )))
    .unwrap();
    // Mutation-red: the projection carries local_forwarding_state.
    assert!(!diff_config(&old, &new).interface_only_neighbors_changed);
}

/// A policy-only edit of an interface-only neighbor is a live policy-chain
/// impact on its bound peer, committed by the live-policy executor.
#[test]
fn an_interface_only_policy_edit_is_a_live_policy_impact() {
    let policies = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let old = parse(&with(&format!("{policies}{SWP1}"))).unwrap();
    for (field, moved) in [
        ("import_policy_chain", "import policy resolved differently"),
        ("export_policy_chain", "export policy resolved differently"),
    ] {
        let new = parse(&with(&format!(
            "{policies}{SWP1}{field} = [\"deny-all\"]\n"
        )))
        .unwrap();
        let diff = diff_config(&old, &new);
        // Mutation-red: impact planning walks addressed neighbors only.
        let impact = diff
            .effective_neighbor_impact
            .iter()
            .find(|impact| impact.interface_only.as_deref() == Some("swp1"))
            .expect("interface-only impact");
        assert!(impact.kind.is_policy_chain());
        assert_eq!(impact.reasons, [moved]);
        let class = classify_config_transaction_v1(&diff);
        assert!(class.is_committable(), "{field}: {class:?}");
        assert!(
            class
                .supported_sections
                .iter()
                .any(|section| section == TRANSACTION_POLICY_LIVE_IMPACT_SECTION),
            "{field}: {class:?}"
        );
    }
}

/// The interface-only section is registered before the guards that read
/// the supported sections: an unverified external input fences it like any
/// full-snapshot family, and it does not mix with the static neighbor
/// executor.
#[test]
fn interface_only_transactions_meet_the_family_and_external_input_guards() {
    let old = parse(&with(SWP1)).unwrap();
    let new = parse(&with(&SWP1.replace("\"external\"", "65002"))).unwrap();
    let mut diff = diff_config(&old, &new);
    diff.policy.external_inputs_present = true;
    // Mutation-red: registering the section after the guards commits it.
    let fenced = classify_config_transaction_v1(&diff);
    assert!(
        fenced
            .unsupported_sections
            .iter()
            .any(|section| section.contains("external inputs")),
        "{fenced:?}"
    );
    assert!(!fenced.is_committable());

    let mixed = parse(&with(&format!(
        "{}\n[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\n",
        SWP1.replace("\"external\"", "65002")
    )))
    .unwrap();
    let class = classify_config_transaction_v1(&diff_config(&old, &mixed));
    assert!(
        class
            .unsupported_sections
            .iter()
            .any(|section| section == "mixed transaction families"),
        "{class:?}"
    );
    assert!(!class.is_committable());
}

/// An interface-only clamp edit together with a `[[dynamic_neighbors]]`
/// edit: SIGHUP pins the clamp, keeping the running neighbor, and applies
/// the range change on the sequential route. `--diff` reports that route
/// and keeps the clamp restart-required.
#[test]
fn an_interface_only_clamp_edit_with_a_range_edit_routes_as_sighup_runs_it() {
    let range = |prefix: &str| {
        format!("[[dynamic_neighbors]]\nprefix = \"{prefix}\"\npeer_group = \"edge\"\n")
    };
    let group = "[peer_groups.edge]\nhold_time = 90\n";
    let old = parse(&with(&format!("{group}{SWP1}{}", range("10.1.0.0/24")))).unwrap();
    let new = parse(&with(&format!(
        "{group}{SWP1}tcp_mss = 1300\n{}",
        range("10.2.0.0/24")
    )))
    .unwrap();
    let diff = diff_config(&old, &new);
    assert!(diff.tcp_mss_changed, "the raw clamp difference is kept");
    assert!(diff.has_restart_required_changes());
    assert!(diff.dynamic_neighbors_reload_applied_changed);
    // Mutation-red: routing from the raw interface-only change selects the
    // generation family and rejects the pair.
    assert!(!diff.interface_only_neighbors_changed);
    assert!(
        matches!(
            diff.sighup_route,
            crate::config::SighupReloadRoute::Sequential { .. }
        ),
        "{:?}",
        diff.sighup_route
    );
}

/// An interface-only bind-time edit rebinds the neighbor, directly or
/// through its peer group, so the diff counts a session reset; a
/// policy-only edit and a pinned clamp edit do not.
#[test]
fn an_interface_only_rebind_is_a_session_reset_in_the_diff() {
    let group = |hold: u16| format!("[peer_groups.fabric]\nhold_time = {hold}\n");
    let member = format!("{SWP1}peer_group = \"fabric\"\n");
    let old = parse(&with(&format!("{}{member}", group(90)))).unwrap();
    let resets = |extra: &str| {
        let diff = diff_config(&old, &parse(&with(extra)).unwrap());
        (diff.session_reset_entries(), format_config_diff(&diff))
    };

    // Mutation-red: leaving interface-only neighbors out of the count
    // reports "no session resets expected" for each rebind.
    let direct = resets(&format!(
        "{}{}",
        group(90),
        member.replace("\"external\"", "65002")
    ));
    assert_eq!(direct.0, 1, "{}", direct.1);
    assert!(direct.1.contains("1 session will reset"), "{}", direct.1);
    let inherited = resets(&format!("{}{member}", group(30)));
    assert_eq!(inherited.0, 1, "{}", inherited.1);

    let policies = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let policy_only = resets(&format!(
        "{policies}{}{member}import_policy_chain = [\"deny-all\"]\n",
        group(90)
    ));
    assert_eq!(policy_only.0, 0, "{}", policy_only.1);
    let clamp_only = resets(&format!("{}{member}tcp_mss = 1300\n", group(90)));
    assert_eq!(clamp_only.0, 0, "the pinned neighbor keeps running");
}

/// The plan line and the JSON summary count an interface-only neighbor as they
/// count a static one, for `--diff`, SIGHUP and transactions alike.
#[test]
fn the_plan_summary_counts_interface_only_neighbors() {
    let swp = |name: &str| SWP1.replace("swp1", name);
    let old = parse(&with(&format!("{}{}", swp("swp1"), swp("swp2")))).unwrap();
    let asn = swp("swp1").replace("\"external\"", "65002");
    for (new, counts, line) in [
        (
            format!("{asn}{}", swp("swp2")),
            [0, 1, 0, 1],
            "Plan: 1 to change · 1 session will reset",
        ),
        (
            format!("{asn}{}", swp("swp3")),
            [1, 1, 1, 1],
            "Plan: 1 to add, 1 to change, 1 to remove · 1 session will reset",
        ),
        (
            format!("{}description = \"up\"\n{}", swp("swp1"), swp("swp2")),
            [0, 1, 0, 0],
            "Plan: 1 to change · no session resets expected",
        ),
    ] {
        let diff = diff_config(&old, &parse(&with(&new)).unwrap());
        assert_eq!(plan_summary_line(&diff), line);
        let summary = &config_diff_json_value(&diff)["summary"];
        let keys = [
            "neighbors_added",
            "neighbors_changed",
            "neighbors_removed",
            "sessions_will_reset",
        ];
        assert_eq!(keys.map(|key| summary[key].clone()), counts, "{line}");
    }
}

/// A restart-only global edit (`asn`, `router_id`) rebinds no
/// interface-only neighbor under SIGHUP, which pins those fields; `--diff`
/// reports it the same way, also beside a `[[dynamic_neighbors]]` edit.
#[test]
fn a_restart_only_global_edit_is_no_interface_only_change_in_the_diff() {
    let range = |prefix: &str| {
        format!("[[dynamic_neighbors]]\nprefix = \"{prefix}\"\npeer_group = \"edge\"\n")
    };
    let group = "[peer_groups.edge]\nhold_time = 90\n";
    let internal = SWP1.replace("\"external\"", "\"internal\"");
    let old = parse(&with(&format!("{group}{internal}{}", range("10.1.0.0/24")))).unwrap();
    let edited = with(&format!("{group}{internal}{}", range("10.2.0.0/24")))
        .replace("asn = 65001", "asn = 65009")
        .replace("router_id = \"10.0.0.1\"", "router_id = \"10.0.0.9\"");
    let diff = diff_config(&old, &parse(&edited).unwrap());
    assert!(
        diff.has_restart_required_changes(),
        "the global edit is restart-required"
    );
    // Mutation-red: projecting the unpinned globals rebinds the internal
    // neighbor and rejects the range edit.
    assert!(!diff.interface_only_neighbors_changed);
    assert_eq!(diff.session_reset_entries(), 0);
    assert!(
        matches!(
            diff.sighup_route,
            crate::config::SighupReloadRoute::Sequential { .. }
        ),
        "{:?}",
        diff.sighup_route
    );
}

/// No interface name holds whitespace: a padded or spaced name is rejected
/// for an interface-only and for a static link-local neighbor, as the
/// selectors that trim would never reach it.
#[test]
fn an_interface_name_with_whitespace_is_rejected() {
    for interface in [" swp1", "swp1 ", "sw p1"] {
        let error = rejected(&SWP1.replace("\"swp1\"", &format!("{interface:?}")));
        assert!(error.contains("whitespace"), "{interface:?}: {error}");
    }
    // Mutation-red: only an empty name was refused.
    let error = rejected(
        "[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth 0\"\nremote_asn = 65002\n",
    );
    assert!(error.contains("whitespace"), "{error}");
}

/// A name no link can have is refused: the neighbor would wait for it forever.
#[test]
fn a_link_local_neighbor_on_an_impossible_interface_name_is_rejected() {
    let block = |interface: &str| {
        format!(
            "[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"{interface}\"\nremote_asn = 65002\n"
        )
    };
    for interface in ["sixteen-bytes-00", "a/b", ".", "..", r"swp\u00001"] {
        let source = with(&block(interface));
        let cause = parse(&source).unwrap_err();
        let error = crate::config::diagnostic::render_diagnostic(&source, "config.toml", &cause)
            .expect("the raw neighbor label must still locate the interface");
        assert!(!error.contains('\0'), "{error:?}");
        assert!(
            error.contains(&format!("interface = \"{interface}\"")),
            "{error}"
        );
        assert!(
            error.contains("not a usable interface name"),
            "{interface}: {error}"
        );
    }
    // The kernel finds `eth0` for `eth0:1`, and an alternative name may hold `%`.
    for interface in ["fifteen-bytes-0", "eth0:1", "uplink%1"] {
        parse(&with(&block(interface))).unwrap_or_else(|error| panic!("{interface}: {error}"));
    }
}

/// As above; discovery compares this name with the kernel's.
#[test]
fn an_interface_only_neighbor_on_an_impossible_interface_name_is_rejected() {
    for (interface, reason) in [
        ("sixteen-bytes-00", "15-byte"),
        ("a/b", "must not contain '/'"),
        ("eth0:1", "must not contain '/'"),
        ("..", "must not be '.' or '..'"),
    ] {
        let error = rejected(&SWP1.replace("swp1", interface));
        assert!(error.contains(reason), "{interface}: {error}");
    }
    for interface in ["fifteen-bytes-0", "uplink%1"] {
        parse(&with(&SWP1.replace("swp1", interface))).unwrap();
    }
}

/// A per-neighbor log level on an interface-only neighbor is keyed by its
/// `interface:<name>` span label: a reload reaches the bound session's
/// running span, follows every address the neighbor binds, keeps the level
/// on an unchanged reload, and selects no other session, including a static
/// neighbor's session at the same learned address.
#[test]
fn interface_only_log_level_reaches_the_running_bound_session() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::layer::SubscriberExt;

    // Interface names are keys, not patterns: `.` and `,` are literal.
    let debug = SWP1.replace("swp1", "swp1.100");
    let wildcard = SWP1.replace("swp1", "swp1x100");
    let odd = SWP1.replace("swp1", "swp1,x");
    let unlevelled = parse(&with(&format!("{debug}{wildcard}{odd}"))).unwrap();
    let config = parse(&with(&format!(
        "{debug}log_level = \"debug\"\n{wildcard}{odd}log_level = \"trace\"\n\
         \n[[neighbors]]\naddress = \"fe80::2\"\ninterface = \"lo\"\nremote_asn = 65009\n"
    )))
    .unwrap();
    // The level applies through the live filter, not by rebinding.
    assert_eq!(
        interface_only_rebinds(&unlevelled, &config),
        Vec::<String>::new()
    );
    assert_eq!(
        config.per_peer_log_levels(),
        [
            ("interface:swp1.100".to_owned(), "debug".to_owned()),
            ("interface:swp1,x".to_owned(), "trace".to_owned()),
        ]
    );

    let count = Arc::new(AtomicUsize::new(0));
    let (layer, levels) = rustbgpd_telemetry::peer_level_layer(
        EventCount(count.clone()),
        tracing_subscriber::EnvFilter::new("info"),
    );
    let subscriber = tracing_subscriber::registry().with(layer);
    let _guard = crate::test_support::capture_logs(subscriber);
    let session = |name: &str, host: u16| {
        let neighbor = config.neighbors.interface_only_on(name).unwrap();
        let transport = config
            .resolve_bound_interface_neighbor(
                neighbor,
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, host),
                7,
            )
            .unwrap()
            .transport_config;
        rustbgpd_transport::handle::peer_session_span(&transport)
    };
    let debug_events = |span: &tracing::Span| {
        let before = count.load(Ordering::SeqCst);
        span.in_scope(|| tracing::debug!("probe"));
        count.load(Ordering::SeqCst) - before
    };
    // Sessions that are already running when the levels load.
    let bound = session("swp1.100", 2);
    let wildcard = session("swp1x100", 3);
    let static_session = rustbgpd_transport::handle::peer_session_span(
        &config
            .resolve_neighbor(&config.neighbors[0])
            .unwrap()
            .transport_config,
    );
    assert_eq!(debug_events(&bound), 0, "base info");

    // Mutation-red: a level matched only when a span is created never
    // reaches `bound`; an address key misses its learned address.
    levels.replace(&config.per_peer_log_levels()).unwrap();
    assert_eq!(debug_events(&bound), 1, "running bound session");
    assert_eq!(debug_events(&session("swp1.100", 4)), 1, "after a rebind");
    levels.replace(&config.per_peer_log_levels()).unwrap();
    assert_eq!(debug_events(&bound), 1, "unchanged reload keeps it");
    assert_eq!(debug_events(&wildcard), 0, "other interface");
    assert_eq!(debug_events(&session("swp1,x", 5)), 1, "a literal comma");

    // A static neighbor's address-keyed level does not select a bound
    // session that learned the same address.
    levels
        .replace(&[("fe80::2".to_owned(), "debug".to_owned())])
        .unwrap();
    assert_eq!(debug_events(&static_session), 1, "the static neighbor");
    assert_eq!(debug_events(&bound), 0, "not the bound fe80::2 session");

    levels.replace(&[]).unwrap();
    assert_eq!(debug_events(&static_session), 0, "removed");
}

/// A group's log level reaches the members of its dynamic range, at accept
/// and on a reload, although the configuration does not list them. A static
/// neighbor's own level still wins over its group's.
#[test]
fn a_group_log_level_reaches_a_dynamic_member() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::layer::SubscriberExt;

    let config = |level: &str| {
        parse(&with(&format!(
            "[[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65002\n\
             peer_group = \"ix\"\nlog_level = \"info\"\n\
             [[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n\
             peer_group = \"ix\"\n\
             [peer_groups.ix]\n{level}\n[peer_groups.other]\n\
             [[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\n\
             peer_group = \"ix\"\nremote_asn = 65002\n"
        )))
        .unwrap()
    };
    let quiet = config("");
    let debug = config("log_level = \"debug\"");
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let (layer, levels) = rustbgpd_telemetry::peer_level_layer(
        EventCount(count.clone()),
        tracing_subscriber::EnvFilter::new("info"),
    );
    let _guard = crate::test_support::capture_logs(tracing_subscriber::registry().with(layer));
    let member = |group: &str| {
        let address = "198.51.100.7".parse().unwrap();
        let transport = debug.dynamic_member_transport(address, 65002, group);
        rustbgpd_transport::handle::peer_session_span(&transport.unwrap())
    };
    let fixed = |index: usize| {
        let resolved = debug.resolve_neighbor(&debug.neighbors[index]).unwrap();
        rustbgpd_transport::handle::peer_session_span(&resolved.transport_config)
    };
    let running = member("ix");
    for (config, shown) in [(&quiet, 0), (&debug, 1), (&quiet, 0)] {
        levels.replace(&config.per_peer_log_levels()).unwrap();
        for (name, span, expected) in [
            ("running member", running.clone(), shown),
            ("accepted later", member("ix"), shown),
            ("inheriting neighbor", fixed(1), shown),
            ("neighbor with its own level", fixed(0), 0),
            ("member of another group", member("other"), 0),
        ] {
            let before = count.load(Ordering::SeqCst);
            span.in_scope(|| tracing::debug!("probe"));
            assert_eq!(count.load(Ordering::SeqCst) - before, expected, "{name}");
        }
    }
}

/// The sequential route has no step for interface-only neighbors, so a reload
/// that needs both is refused instead of leaving the neighbor out.
#[test]
fn sequential_reload_refuses_an_interface_only_change() {
    use crate::config::SighupReloadRoute;

    let old = parse(&with("")).unwrap();
    let route = |new: &Config| {
        let reasons = vec!["EVPN runtime tables".into()];
        reject_unappliable_sequential_reload(SighupReloadRoute::Sequential { reasons }, &old, new)
    };
    let changed = route(&parse(&with(SWP1)).unwrap());
    let SighupReloadRoute::Rejected { reasons } = changed else {
        panic!("expected a refusal, got {changed:?}");
    };
    assert_eq!(
        reasons,
        ["interface-only [[neighbors]] changed together with EVPN runtime tables"]
    );
    assert!(matches!(route(&old), SighupReloadRoute::Sequential { .. }));
}
