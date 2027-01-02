use super::*;
use crate::config::{diff_config, pin_srv6_runtime_fields};

const BLUE: &str = "[[vrfs]]\nname = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = 4200\n";
const RED: &str = "[[vrfs]]\nname = \"red\"\ndevice = \"vrf-red\"\ntable_id = 4300\n";

/// A neighbor of VRF `blue` at the address of the global fixture's neighbor.
fn blue_neighbor(extra: &str) -> String {
    format!("[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65003\nvrf = \"blue\"\n{extra}\n")
}

fn fib_table(name: &str, place: &str) -> String {
    format!(
        "[[fib_tables]]\nname = \"{name}\"\n{place}\nmetric = 200\nfamilies = [\"ipv4_unicast\"]\n"
    )
}

fn with(parts: &[&str]) -> String {
    format!("{}\n{}", valid_toml(), parts.join("\n"))
}

#[test]
fn one_address_is_a_neighbor_in_each_table() {
    let red = blue_neighbor("").replace("blue", "red");
    let toml = with(&[&blue_neighbor(""), &red, BLUE, RED]);
    let config = parse(&toml).unwrap();
    let neighbors = config.resolved_neighbors().unwrap();
    let tables: Vec<_> = (neighbors.iter())
        .map(|neighbor| {
            let transport = &neighbor.transport_config;
            (transport.vrf.as_deref(), transport.vrf_device.as_deref())
        })
        .collect();
    assert_eq!(
        tables,
        [
            (None, None),
            (Some("blue"), Some("vrf-blue")),
            (Some("red"), Some("vrf-red"))
        ]
    );
    assert!(
        (neighbors.iter()).all(|neighbor| neighbor.transport_config.fast_external_failover),
        "a lost link ends the session in every table"
    );
    // An entry for neighbors has no part in the VPN edge.
    assert_eq!(config.resolve_srv6().unwrap().vrfs.len(), 0);

    let twice = with(&[&blue_neighbor(""), &blue_neighbor(""), BLUE]);
    assert!(parse(&twice).is_err(), "the same neighbor twice in one VRF");
}

#[test]
fn a_neighbor_in_a_vrf_refuses_what_only_the_global_table_has() {
    let refused = |parts: &[&str]| parse(&with(parts)).unwrap_err().to_string();
    let error = refused(&[&blue_neighbor("")]);
    assert!(
        error.contains("no [[vrfs]] entry is named \"blue\""),
        "{error}"
    );
    let bfd = "bfd = { profile = \"p\" }";
    let profile = "[[bfd_profiles]]\nname = \"p\"\n";
    for (field, setting) in [
        (
            "max_prefixes_out_ipv4_unicast",
            "max_prefixes_out_ipv4_unicast = 10",
        ),
        (
            "max_prefixes_out_ipv6_unicast",
            "max_prefixes_out_ipv6_unicast = 10",
        ),
        ("families", "families = [\"ipv4_unicast\", \"l2vpn_evpn\"]"),
        ("bfd", bfd),
    ] {
        let error = refused(&[&blue_neighbor(setting), BLUE, profile]);
        assert!(
            error.contains(field) && error.contains("VRF"),
            "{setting}: {error}"
        );
        // The same setting from the peer group.
        let group = format!("[peer_groups.edge]\n{setting}\n");
        let error = refused(&[
            &blue_neighbor("peer_group = \"edge\""),
            BLUE,
            profile,
            &group,
        ]);
        assert!(
            error.contains(field) && error.contains("VRF"),
            "{setting}: {error}"
        );
    }
}

/// The explicit listen addresses belong to the global table: a VRF's neighbor
/// can be of a family, and dial from an address, that they leave out.
#[test]
fn listen_addresses_do_not_limit_a_vrf() {
    let neighbor = blue_neighbor("passive = true\nlocal_address = \"2001:db8::1\"");
    let toml = with(&[&neighbor.replace("10.0.0.2", "2001:db8::2"), BLUE]).replace(
        "[global]\n",
        "[global]\nlisten_addresses = [\"10.0.0.1\"]\n",
    );
    let config = parse(&toml).unwrap();
    let neighbors = config.resolved_neighbors().unwrap();
    let sources = neighbors.iter().map(|n| n.transport_config.local_address);
    let expected = ["10.0.0.1", "2001:db8::1"].map(|address| address.parse().ok());
    assert_eq!(sources.collect::<Vec<_>>(), expected);

    let advisories = config.advisories();
    let of = |headline: &str| advisories.iter().find(|a| a.headline.contains(headline));
    assert!(of("local_address is not bound").is_none());
    let withheld = of("ipv4_unicast is configured toward eBGP neighbors on IPv6");
    let detail = &withheld.expect("the neighbor has no IPv4 next hop").detail;
    assert!(detail.contains("vrf=blue/2001:db8::2"), "{detail}");
}

/// BMP leaves the neighbors of a VRF out, so its collectors cannot mix up two
/// of them at one link-local address.
#[test]
fn bmp_does_not_limit_the_addresses_in_a_vrf() {
    let on = |interface: &str| {
        blue_neighbor(&format!("interface = \"{interface}\"")).replace("10.0.0.2", "fe80::2")
    };
    let bmp = "[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n";
    let pair = with(&[&on("b0"), &on("b1"), BLUE, bmp]);
    parse(&pair).unwrap();
    let error = parse(&pair.replace("vrf = \"blue\"\n", "")).unwrap_err();
    assert!(
        error.to_string().contains("tell their sessions apart"),
        "{error}"
    );
}

/// A customer's sites often share one AS, and some of them only accept or only
/// open connections.
#[test]
fn a_neighbor_in_a_vrf_takes_the_session_options() {
    let neighbor = blue_neighbor(
        "allow_own_as = 2\nas_override = true\nremote_port = 1179\npassive = true\n\
         connect_retry_time = 20",
    );
    let neighbors = parse(&with(&[&neighbor, BLUE]))
        .unwrap()
        .resolved_neighbors()
        .unwrap();
    let options = neighbors.iter().map(|n| n.transport_config.session_options);
    let set = rustbgpd_transport::SessionOptions {
        allow_own_as: Some(2),
        as_override: Some(true),
        remote_port: Some(1179),
        passive: Some(true),
        connect_retry_time: Some(20),
    };
    assert!(options.eq([rustbgpd_transport::SessionOptions::default(), set]));
    assert_eq!(neighbors[1].transport_config.remote_addr.port(), 1179);
}

#[test]
fn a_kernel_table_names_a_table_or_a_vrf() {
    let row = "vrf = \"blue\"\npreferred_sources = [\"10.0.0.7\"]";
    let config = parse(&with(&[BLUE, &fib_table("blue", row)])).unwrap();
    assert_eq!(config.global_fib_tables().len(), 0);
    let tables = config.vrf_fib_tables(config.plain_vrf("blue").unwrap());
    assert_eq!(tables.len(), 1);
    assert_eq!((tables[0].table_id, &tables[0].vrf), (4200, &None));
    assert_eq!(tables[0].preferred_source(true), "10.0.0.7".parse().ok());
    // Nor can a VRF have the main table.
    let main = BLUE.replace("4200", "254");
    let error = parse(&with(&[&main])).unwrap_err().to_string();
    assert!(error.contains("table 254 is reserved"), "{error}");

    for (row, reason) in [
        ("vrf = \"green\"", "green"),
        ("vrf = \"blue\"\ntable_id = 4200", "table_id"),
        (
            "vrf = \"blue\"\ntable_id = 254",
            "already names the kernel table",
        ),
        (
            "vrf = \"blue\"\nallow_default_route = true",
            "takes a default route without it",
        ),
        (
            "vrf = \"blue\"\npolicy = \"small\"",
            "policy is not supported",
        ),
        (
            "vrf = \"blue\"\nresolve_via_table = 4200",
            "resolve_via_table is not supported",
        ),
        // The VRF's own table is not the global table's to write.
        ("table_id = 4200", "4200"),
    ] {
        let error = parse(&with(&[BLUE, &fib_table("t", row)]))
            .unwrap_err()
            .to_string();
        assert!(error.contains(reason), "{row}: {error}");
    }
    let rows = ["t", "u"].map(|name| fib_table(name, "vrf = \"blue\""));
    let error = parse(&with(&[BLUE, &rows[0], &rows[1]])).unwrap_err();
    assert!(error.to_string().contains("duplicate vrf"), "{error}");
}

#[test]
fn mixed_plain_vrf_plan_names_the_vrf_section_not_a_vpn_edge() {
    let old = parse(valid_toml()).unwrap();
    let new = parse(&with(&[&blue_neighbor(""), BLUE])).unwrap();
    let diff = diff_config(&old, &new);
    let class = crate::config::classify_config_transaction_v1(&diff);
    let note = crate::config::mixed_transaction_note(&diff, &class.unsupported_sections);
    assert!(
        note.contains("[[vrfs]]") && note.contains("separately"),
        "{note}"
    );
    assert!(!note.contains("SRv6") && !note.contains("[srv6"), "{note}");
}

#[test]
fn a_reload_adds_and_removes_vrfs_but_changes_none() {
    let running = parse(&with(&[&blue_neighbor(""), BLUE])).unwrap();

    // A new neighbor in a running VRF is an ordinary change.
    let second = blue_neighbor("").replace("10.0.0.2", "10.0.0.3");
    let mut next = parse(&with(&[&blue_neighbor(""), &second, BLUE])).unwrap();
    let wanted = next.clone();
    assert!(!pin_srv6_runtime_fields(&mut next, &running).is_restart_required());
    assert_eq!(next, wanted);

    // So is a new VRF with a neighbor and a kernel table, and its removal.
    let red = blue_neighbor("").replace("blue", "red");
    let red_table = fib_table("red", "vrf = \"red\"");
    let both = parse(&with(&[&blue_neighbor(""), &red, BLUE, RED, &red_table])).unwrap();
    for (from, to) in [(&running, &both), (&both, &running)] {
        let mut next = to.clone();
        let change = pin_srv6_runtime_fields(&mut next, from).vrfs;
        assert!(change.is_live() && !change.is_restart_required());
        assert_eq!(&next, to);
        let json = crate::config::config_diff_json_value(&diff_config(from, to));
        assert_eq!(json["restart_required"]["vrfs_changed"], false);
    }

    // Another device or table for a running VRF waits for a restart. So does
    // a new VRF that takes the device or table of a running one, with its
    // neighbors.
    let green = BLUE.replace("\"blue\"", "\"green\"");
    for (wanted, known) in [
        (BLUE.replace("4200", "4209"), true),
        (green.replace("4200", "4209"), false),
        (green.replace("vrf-blue", "vrf-green"), false),
    ] {
        let neighbor =
            blue_neighbor("").replace("\"blue\"", if known { "\"blue\"" } else { "\"green\"" });
        let raw = parse(&with(&[&neighbor, &wanted])).unwrap();
        let mut next = raw.clone();
        let change = pin_srv6_runtime_fields(&mut next, &running).vrfs;
        assert!(
            change.is_restart_required() && !change.is_live(),
            "{wanted}"
        );
        assert_eq!(next.vrfs, running.vrfs);
        assert_eq!(next.validate_structure().is_ok(), known);
        let json = crate::config::config_diff_json_value(&diff_config(&running, &raw));
        assert_eq!(json["restart_required"]["vrfs_changed"], true);
    }

    // An SRv6 VRF that loses its SRv6 settings stops, and is a new VRF for the
    // next reload of the same file.
    let wanted = parse(&with(&[BLUE])).unwrap();
    let mut edge = wanted.clone();
    edge.vrfs[0].locator = Some("main".into());
    let mut stopped = wanted.clone();
    let change = pin_srv6_runtime_fields(&mut stopped, &edge).vrfs;
    assert!(change.is_restart_required() && change.is_live());
    assert_eq!(stopped.vrfs, []);
    let mut next = wanted.clone();
    let change = pin_srv6_runtime_fields(&mut next, &stopped).vrfs;
    assert!(change.is_live() && !change.is_restart_required());
    assert_eq!(next, wanted);

    // So does a kernel table of a running VRF, but not one beside it.
    let global = fib_table("edge", "table_id = 100");
    let blue = fib_table("blue", "vrf = \"blue\"");
    let mut next = parse(&with(&[&blue_neighbor(""), BLUE, &global, &blue])).unwrap();
    assert!(
        pin_srv6_runtime_fields(&mut next, &running)
            .vrfs
            .is_restart_required()
    );
    assert_eq!(next.fib_tables, next.global_fib_tables());
    assert_eq!(next.fib_tables.len(), 1);

    // Nor does a running VRF lose the one it has.
    let installing = parse(&with(&[&blue_neighbor(""), BLUE, &blue])).unwrap();
    let mut next = running.clone();
    let change = pin_srv6_runtime_fields(&mut next, &installing).vrfs;
    assert!(change.is_restart_required());
    assert_eq!(next, installing);
}

/// The `SRv6` VRFs beside a VRF for neighbors change while the daemon runs.
#[test]
fn a_running_vrf_leaves_the_srv6_vrfs_live() {
    const EDGE: &str = "[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n\
         [[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\nblock_len = 32\nusid = false\n";
    let red = format!(
        "{RED}locator = \"loc1\"\nrd = \"65001:10\"\nexport_route_targets = [\"65001:10\"]\n"
    );
    let green = red.replace("red", "green").replace("4300", "4400");
    let green = green.replace("65001:10", "65001:20");
    let neighbor = blue_neighbor("");
    let running = parse(&with(&[&neighbor, BLUE, EDGE, &red])).unwrap();

    // None of them is left, or another one follows.
    for edge in [
        String::new(),
        format!("{}{green}", EDGE.replace("lo\"", "up\"")),
    ] {
        let mut next = parse(&with(&[&neighbor, BLUE, &edge])).unwrap();
        let wanted = next.clone();
        let change = pin_srv6_runtime_fields(&mut next, &running);
        assert!(change.is_live() && !change.is_restart_required(), "{edge}");
        assert_eq!(next, wanted);
        let vrfs = next.resolve_srv6().unwrap().vrfs;
        assert!(vrfs.iter().all(|vrf| vrf.table_id == 4400));
    }

    // The device of `blue` is free with the next start. Until then both stay.
    let moved = red.replace("vrf-red", "vrf-blue");
    let mut next = parse(&with(&[EDGE, &moved])).unwrap();
    let change = pin_srv6_runtime_fields(&mut next, &running);
    assert!(change.is_restart_required() && !change.is_live());
    assert_eq!(
        next.resolve_srv6().unwrap(),
        running.resolve_srv6().unwrap()
    );
    assert!(next.plain_vrfs().eq(running.plain_vrfs()));
}

/// Three neighbors at one address: a change, a removal and a saved edit reach
/// the one they name, whatever its place in the file.
// The benchmark build of this crate has no `policy_admin`.
#[cfg(not(feature = "bench-internals"))]
#[test]
fn a_change_reaches_the_neighbor_of_its_table() {
    use crate::config::{NeighborKey, diff_neighbors, neighbor_key};
    use crate::policy_admin::apply_config_event;
    use rustbgpd_api::peer_types::{ConfigEvent, PeerKey};

    const ADDRESS: &str = "10.0.0.2";
    let tables: [NeighborKey<'_>; 3] = [
        (ADDRESS, None, None),
        (ADDRESS, None, Some("blue")),
        (ADDRESS, None, Some("red")),
    ];
    let red = blue_neighbor("").replace("blue", "red");
    let mut config = parse(&with(&[&blue_neighbor(""), &red, BLUE, RED])).unwrap();
    for _ in 0..3 {
        config.neighbors.rotate_left(1);
        for key in tables {
            let peer = PeerKey::new(ADDRESS.parse().unwrap(), None, key.2.map(Into::into));
            let at = |config: &Config| {
                let mut found = config.neighbors.iter().map(neighbor_key);
                found.position(|found| found == key).unwrap()
            };

            let mut edited = config.clone();
            let index = at(&edited);
            edited.neighbors[index].description = Some("edited".into());
            let diff = diff_neighbors(&config.neighbors, &edited.neighbors);
            assert!(diff.added.is_empty() && diff.removed.is_empty());
            let changed: Vec<_> = diff.changed.iter().map(neighbor_key).collect();
            assert_eq!(changed, [key]);

            let mut deleted = config.clone();
            let event = ConfigEvent::NeighborDeleted {
                peer: peer.clone(),
                ack: None,
            };
            apply_config_event(&mut deleted, &event).unwrap();
            assert_eq!(deleted.neighbors.len(), 2);
            assert!(!deleted.neighbors.iter().any(|n| neighbor_key(n) == key));
            let diff = diff_neighbors(&config.neighbors, &deleted.neighbors);
            assert!(diff.added.is_empty() && diff.changed.is_empty());
            assert_eq!(diff.removed, [peer]);
        }

        // A policy edit by address names the neighbor of the global table.
        let mut edited = config.clone();
        edited.policy.definitions.insert(
            "all".to_string(),
            toml::from_str("default_action = \"permit\"").unwrap(),
        );
        let event = ConfigEvent::SetNeighborImportChain {
            address: ADDRESS.parse().unwrap(),
            interface: None,
            policy_names: vec!["all".into()],
            ack: None,
        };
        apply_config_event(&mut edited, &event).unwrap();
        for neighbor in &edited.neighbors {
            let global = neighbor.vrf.is_none();
            assert_eq!(!neighbor.import_policy_chain.is_empty(), global);
        }
    }

    // A neighbor that moves to another table is a new one there.
    let mut moved = config.clone();
    let index = (moved.neighbors.iter())
        .position(|n| n.vrf.as_deref() == Some("red"))
        .unwrap();
    moved.neighbors.remove(index);
    let mut blue_only = moved.clone();
    let index = (blue_only.neighbors.iter())
        .position(|n| n.vrf.is_some())
        .unwrap();
    blue_only.neighbors[index].vrf = Some("red".into());
    let diff = diff_neighbors(&moved.neighbors, &blue_only.neighbors);
    let added: Vec<_> = diff.added.iter().map(neighbor_key).collect();
    assert_eq!(added, [tables[2]]);
    assert_eq!(diff.removed[0].vrf.as_deref(), Some("blue"));
    assert_eq!(diff.changed.len(), 0);
}
