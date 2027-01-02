//! Per-neighbor session options: inheritance, defaults and refused values.

use super::*;
use rustbgpd_transport::SessionOptions;

const KEYS: &[&str] = &[
    "allow_own_as",
    "as_override",
    "remote_port",
    "passive",
    "connect_retry_time",
];

fn with_options(group: &str, members: &[&str]) -> Result<Config, ConfigError> {
    let mut toml = format!("{}\n[peer_groups.edge]\n{group}\n", valid_toml());
    for (i, options) in members.iter().enumerate() {
        let _ = std::fmt::Write::write_fmt(
            &mut toml,
            format_args!(
                "[[neighbors]]\naddress = \"10.0.1.{}\"\nremote_asn = 65010\n\
                 peer_group = \"edge\"\n{options}\n",
                i + 1
            ),
        );
    }
    parse(&toml)
}

/// The session options of each member of the group, in order.
fn resolved(config: &Config) -> Vec<SessionOptions> {
    (config.neighbors.iter().skip(1))
        .map(|neighbor| {
            let resolved = config.resolve_neighbor(neighbor).unwrap();
            resolved.transport_config.session_options
        })
        .collect()
}

#[test]
fn no_option_leaves_the_config_text_and_the_session_alone() {
    let config = with_options("", &[""]).unwrap();
    assert_eq!(resolved(&config), [SessionOptions::default()]);
    let text = toml::to_string(&config).unwrap();
    let effective = toml::to_string(&config.effective_redacted()).unwrap();
    for key in KEYS {
        assert!(!text.contains(key) && !effective.contains(key), "{key}");
    }
}

#[test]
fn a_member_overrides_its_group_and_a_written_default_is_no_option() {
    let config = with_options(
        "allow_own_as = 3",
        &["", "allow_own_as = 1", "allow_own_as = 0"],
    )
    .unwrap();
    let times: Vec<_> = resolved(&config).iter().map(|o| o.allow_own_as).collect();
    assert_eq!(times, [Some(3), Some(1), None]);
    let effective = config.effective_redacted();
    let shown: Vec<_> = (effective.neighbors.iter().skip(1))
        .map(|n| n.allow_own_as)
        .collect();
    assert_eq!(shown, [Some(3), Some(1), Some(0)]);
}

#[test]
fn as_override_is_inherited_and_a_written_false_is_no_option() {
    let config = with_options("as_override = true", &["", "as_override = false"]).unwrap();
    let on: Vec<_> = resolved(&config).iter().map(|o| o.as_override).collect();
    assert_eq!(on, [Some(true), None]);
    let effective = config.effective_redacted();
    let shown: Vec<_> = (effective.neighbors.iter().skip(1))
        .map(|n| n.as_override)
        .collect();
    assert_eq!(shown, [Some(true), Some(false)]);
}

/// A config transaction starts from this list. An edit that is missing here
/// is reported as applied and changes nothing.
#[test]
fn an_edited_option_is_a_changed_neighbor() {
    let prior = with_options("", &[""]).unwrap();
    for option in [
        "allow_own_as = 1",
        "as_override = true",
        "remote_port = 1179",
        "passive = true",
        "connect_retry_time = 20",
    ] {
        let next = with_options("", &[option]).unwrap();
        let diff = diff_neighbors(&prior.neighbors, &next.neighbors);
        assert_eq!(diff.changed.len(), 1, "{option}");
    }
}

#[test]
fn a_dynamic_member_takes_the_path_options_of_its_group_but_none_for_dialing() {
    let config = with_options("allow_own_as = 3\nas_override = true\nremote_port = 1179\npassive = true\nconnect_retry_time = 20", &[]).unwrap();
    let member = config
        .resolve_dynamic_neighbor(
            "10.9.0.1".parse().unwrap(),
            65_010,
            "member",
            &config.peer_groups["edge"],
            "edge",
            true,
        )
        .unwrap();
    assert_eq!(
        member.transport_config.session_options,
        SessionOptions {
            allow_own_as: Some(3),
            as_override: Some(true),
            ..SessionOptions::default()
        }
    );
}

/// Each refusal names a way out, and that way out is accepted.
#[test]
fn as_override_is_refused_where_the_path_is_sent_unchanged() {
    let toml = |group: &str, own: &str, asn: &str| {
        format!(
            "{}\n[peer_groups.edge]\n{group}\n[[neighbors]]\naddress = \"10.0.1.1\"\n\
             remote_asn = {asn}\npeer_group = \"edge\"\n{own}\n",
            valid_toml()
        )
    };
    let on = "as_override = true";
    for (group, own, asn, expected) in [
        (on, "", "65001", "requires eBGP"),
        ("", on, "65001", "set it to false here"),
        ("", on, "\"internal\"", "requires eBGP"),
        (
            "route_reflector_client = true",
            on,
            "65001",
            "requires eBGP",
        ),
        (
            "route_server_client = true",
            on,
            "65010",
            "remove one of them",
        ),
        (
            on,
            "route_server_client = true",
            "65010",
            "remove one of them",
        ),
    ] {
        let error = parse(&toml(group, own, asn)).unwrap_err().to_string();
        assert!(error.contains(expected), "{group} {own} {asn}: {error}");
    }
    for (group, own, asn) in [
        (on, "as_override = false", "65001"),
        (on, "", "\"external\""),
        (
            "route_server_client = true\nas_override = true",
            "as_override = false",
            "65010",
        ),
    ] {
        parse(&toml(group, own, asn)).expect(own);
    }
}

/// A range that takes every AS still takes no iBGP session into a group
/// that only makes sense for eBGP.
#[test]
fn as_override_makes_a_wildcard_range_external() {
    for (option, accepted) in [
        ("", true),
        ("as_override = false", true),
        ("as_override = true", false),
    ] {
        let toml = format!(
            "{}\n[peer_groups.edge]\n{option}\n[[dynamic_neighbors]]\n\
             prefix = \"10.9.0.0/24\"\npeer_group = \"edge\"\nremote_asn = 0\n",
            valid_toml()
        );
        let config = parse(&toml).unwrap();
        assert_eq!(
            config.dynamic_range_accepts_asn(0, "edge", 65_001),
            accepted,
            "{option}"
        );
        assert!(config.dynamic_range_accepts_asn(0, "edge", 65_010));
        let pinned = toml.replace("remote_asn = 0", "remote_asn = 65001");
        assert_eq!(parse(&pinned).is_ok(), accepted, "{option}");
    }
}

#[test]
fn remote_port_goes_into_the_dialed_address() {
    let config = with_options(
        "remote_port = 1179",
        &["", "remote_port = 2179", "remote_port = 179"],
    );
    let config = config.unwrap();
    let options: Vec<_> = resolved(&config).iter().map(|o| o.remote_port).collect();
    assert_eq!(options, [Some(1179), Some(2179), None]);
    let dialed: Vec<_> = (config.neighbors.iter().skip(1))
        .map(|n| {
            config
                .resolve_neighbor(n)
                .unwrap()
                .transport_config
                .remote_addr
        })
        .map(|addr| addr.port())
        .collect();
    // Unit tests never dial the real default port.
    assert_eq!(dialed, [1179, 2179, super::super::schema::DIAL_PORT]);
}

#[test]
fn connect_retry_time_is_the_base_of_the_session_timer() {
    let own = ["", "connect_retry_time = 300", "connect_retry_time = 5"];
    let config = with_options("connect_retry_time = 20", &own).unwrap();
    let secs: Vec<_> = (config.neighbors.iter().skip(1))
        .map(|n| config.resolve_neighbor(n).unwrap().transport_config)
        .map(|t| t.peer.connect_retry_secs)
        .collect();
    assert_eq!(secs, [20, 300, 5]);
}

/// A passive neighbor whose connection cannot arrive would stay down for
/// good. Each refusal names the address to listen on, and that is enough.
#[test]
fn passive_needs_a_listener_for_the_neighbor() {
    let toml = |listen: &str, group: &str, neighbor: &str| {
        valid_toml().replace(
            "listen_port = 179\n",
            &format!("listen_port = 179\nlisten_addresses = [{listen}]\n"),
        ) + &format!(
            "\n[peer_groups.edge]\n{group}\n[[neighbors]]\npeer_group = \"edge\"\n\
             remote_asn = 65010\n{neighbor}\n"
        )
    };
    let address = "address = \"10.0.1.1\"";
    let (local, on) = ("local_address = \"10.0.1.9\"", "passive = true");
    let (other, its) = ("\"10.0.0.1\"", "\"10.0.1.9\"");
    let refused = Some("list 10.0.1.9 as its address");
    for (listen, group, neighbor, expected) in [
        (other, "", format!("{address}\n{on}\n{local}"), refused),
        (other, local, format!("{address}\n{on}"), refused),
        (its, local, format!("{address}\n{on}"), None),
        (other, on, address.to_string(), None),
        (
            other,
            on,
            format!("{address}\n{local}\npassive = false"),
            None,
        ),
    ] {
        match (parse(&toml(listen, group, &neighbor)), expected) {
            (Ok(_), None) => {}
            (Err(error), Some(text)) => assert!(error.to_string().contains(text), "{error}"),
            (result, _) => panic!("{neighbor} {group}: {:?}", result.map(|_| ())),
        }
    }
}

#[test]
fn bad_values_are_refused_on_neighbors_and_groups() {
    for (line, expected) in [
        ("allow_own_as = 11", "use 1 to 10, or 0"),
        ("allow_own_as = 256", "invalid value"),
        ("allow_own_as = -1", "invalid value"),
        ("allow_own_as = true", "invalid type"),
        ("allow_own_as = \"3\"", "invalid type"),
        ("as_override = 1", "invalid type"),
        ("passive = 1", "invalid type"),
        ("remote_port = 0", "use 1 to 65535"),
        ("connect_retry_time = 0", "use 1 to 300 seconds"),
        ("connect_retry_time = 301", "use 1 to 300 seconds"),
        ("remote_port = 65536", "invalid value"),
        ("remote_port = \"bgp\"", "invalid type"),
        ("as_override = \"yes\"", "invalid type"),
    ] {
        for (group, member) in [(line, ""), ("", line)] {
            let error = with_options(group, &[member]).unwrap_err().to_string();
            assert!(error.contains(expected), "{line}: {error}");
        }
    }
}
