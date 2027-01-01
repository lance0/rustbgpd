//! Per-neighbor session options: inheritance, defaults and refused values.

use super::*;
use rustbgpd_transport::SessionOptions;

const KEYS: &[&str] = &["allow_own_as", "as_override"];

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
    for option in ["allow_own_as = 1", "as_override = true"] {
        let next = with_options("", &[option]).unwrap();
        let diff = diff_neighbors(&prior.neighbors, &next.neighbors);
        assert_eq!(diff.changed.len(), 1, "{option}");
    }
}

#[test]
fn a_dynamic_member_takes_the_options_of_its_group() {
    let config = with_options("allow_own_as = 3\nas_override = true", &[]).unwrap();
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
fn bad_values_are_refused_on_neighbors_and_groups() {
    for (line, expected) in [
        ("allow_own_as = 11", "use 1 to 10, or 0"),
        ("allow_own_as = 256", "invalid value"),
        ("allow_own_as = -1", "invalid value"),
        ("allow_own_as = true", "invalid type"),
        ("allow_own_as = \"3\"", "invalid type"),
        ("as_override = 1", "invalid type"),
        ("as_override = \"yes\"", "invalid type"),
    ] {
        for (group, member) in [(line, ""), ("", line)] {
            let error = with_options(group, &[member]).unwrap_err().to_string();
            assert!(error.contains(expected), "{line}: {error}");
        }
    }
}
