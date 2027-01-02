use super::*;
use crate::config::networks::MAX_NETWORK_PREFIXES;
use crate::config::{
    classify_config_transaction_v1, config_diff_json_value, diff_config, format_config_diff,
};
use rustbgpd_wire::PathAttribute;

fn with(entries: &str) -> Config {
    parse(&format!("{}\n{entries}", valid_toml())).unwrap()
}

fn refusal(entries: &str) -> String {
    parse(&format!("{}\n{entries}", valid_toml()))
        .unwrap_err()
        .to_string()
}

#[test]
fn networks_resolve_to_local_routes_of_both_families() {
    let config = with(
        r#"
[[networks]]
prefixes = ["192.0.2.0/24", "2001:db8::/32"]
communities = ["65001:100", "NO_EXPORT", "LC:65001:1:2", "RT:65001:9"]
local_pref = 200
med = 10

[[networks]]
prefixes = ["198.51.100.0/24"]
next_hop = "192.0.2.1"
"#,
    );
    let routes = config.resolve_networks().unwrap();
    let shown: Vec<_> = routes
        .iter()
        .map(|route| (route.prefix.to_string(), route.next_hop.to_string()))
        .collect();
    assert_eq!(
        shown,
        [
            ("192.0.2.0/24".to_string(), "0.0.0.0".to_string()),
            ("2001:db8::/32".to_string(), "::".to_string()),
            ("198.51.100.0/24".to_string(), "192.0.2.1".to_string()),
        ]
    );
    assert!(routes.iter().all(rustbgpd_rib::route::Route::is_configured));
    for route in &routes[..2] {
        assert!(route.attributes.contains(&PathAttribute::LocalPref(200)));
        assert!(route.attributes.contains(&PathAttribute::Med(10)));
        assert_eq!(route.communities(), [0xFDE9_0064, 0xFFFF_FF01]);
        assert_eq!(route.large_communities().len(), 1);
        assert_eq!(route.extended_communities().len(), 1);
    }
    assert_eq!(routes[2].communities(), [0_u32; 0]);

    // The canonical forms keep the section, and stay as they were without it.
    let text = toml::to_string(&config).unwrap();
    assert_eq!(
        toml::from_str::<Config>(&text).unwrap().networks,
        config.networks
    );
    assert!(
        !toml::to_string(&parse(valid_toml()).unwrap())
            .unwrap()
            .contains("networks")
    );
}

#[test]
fn networks_refuse_what_cannot_be_announced() {
    for (entry, expected) in [
        ("prefixes = []", "at least one prefix"),
        (
            "prefixes = [\"192.0.2.1/24\"]",
            "has host bits set; use 192.0.2.0/24",
        ),
        ("prefixes = [\"192.0.2.0\"]", "not in CIDR notation"),
        ("prefixes = [\"192.0.2.0/33\"]", "length exceeds 32"),
        (
            "prefixes = [\"192.0.2.0/24\", \"192.0.2.0/24\"]",
            "prefix 192.0.2.0/24 is already listed in networks[0]",
        ),
        (
            "prefixes = [\"192.0.2.0/24\"]\nnext_hop = \"0.0.0.0\"",
            "omit next_hop",
        ),
        (
            "prefixes = [\"192.0.2.0/24\"]\nnext_hop = \"edge\"",
            "next_hop \"edge\" is not an IP address",
        ),
        (
            "prefixes = [\"192.0.2.0/24\"]\nnext_hop = \"224.0.0.1\"",
            "prefix 192.0.2.0/24: ",
        ),
        (
            "prefixes = [\"192.0.2.0/24\", \"2001:db8::/32\"]\nnext_hop = \"192.0.2.1\"",
            "prefix 2001:db8::/32: ",
        ),
        (
            "prefixes = [\"192.0.2.0/24\"]\ncommunities = [\"fast\"]",
            "communities: ",
        ),
    ] {
        let error = refusal(&format!("[[networks]]\n{entry}\n"));
        assert!(
            error.contains("networks[0]") && error.contains(expected),
            "{entry}: {error}"
        );
    }
    let list = |count: usize| {
        let prefixes: Vec<_> = (0..count)
            .map(|index| format!("\"10.{}.{}.0/24\"", index / 256, index % 256))
            .collect();
        format!("[[networks]]\nprefixes = [{}]\n", prefixes.join(", "))
    };
    assert_eq!(
        with(&list(MAX_NETWORK_PREFIXES))
            .resolve_networks()
            .unwrap()
            .len(),
        MAX_NETWORK_PREFIXES
    );
    assert!(refusal(&list(MAX_NETWORK_PREFIXES + 1)).contains("more than 4096 prefixes"));
}

#[test]
fn network_diff_names_each_prefix_and_ignores_grouping() {
    let old = with(
        "[[networks]]\nprefixes = [\"192.0.2.0/24\", \"198.51.100.0/24\", \"2001:db8::/32\"]\n",
    );
    let regrouped = with(
        "[[networks]]\nprefixes = [\"2001:db8::/32\"]\n\n[[networks]]\n\
         prefixes = [\"198.51.100.0/24\", \"192.0.2.0/24\"]\n",
    );
    assert!(!diff_config(&old, &regrouped).has_any_changes());

    let new = with(
        "[[networks]]\nprefixes = [\"192.0.2.0/24\", \"2001:db8:1::/48\"]\n\n\
         [[networks]]\nprefixes = [\"2001:db8::/32\"]\nmed = 5\n",
    );
    let diff = diff_config(&old, &new);
    assert_eq!(diff.networks.added, ["2001:db8:1::/48"]);
    assert_eq!(diff.networks.changed, ["2001:db8::/32"]);
    assert_eq!(diff.networks.removed, ["198.51.100.0/24"]);
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let text = format_config_diff(&diff);
    for line in [
        "  + [[networks]] 2001:db8:1::/48\n",
        "  ~ [[networks]] 2001:db8::/32\n",
        "  - [[networks]] 198.51.100.0/24\n",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }
    let json = config_diff_json_value(&diff);
    assert_eq!(
        json["reload_applied"]["networks"],
        serde_json::json!({
            "added": ["2001:db8:1::/48"],
            "changed": ["2001:db8::/32"],
            "removed": ["198.51.100.0/24"],
        })
    );
    assert_eq!(json["summary"]["sessions_will_reset"], 0);
}

/// Alone or with any edit whose executor adopts the full candidate. The FIB
/// executor adopts only the tables.
#[test]
fn transaction_v1_commits_networks() {
    let mut old = parse(valid_toml()).unwrap();
    old.fib_tables = vec![crate::test_support::basic_fib_table("edge", 1000)];
    let mut new = old.clone();
    new.networks = with("[[networks]]\nprefixes = [\"192.0.2.0/24\"]\n").networks;
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert_eq!(class.supported_sections, ["[[networks]]"]);
    assert!(class.is_committable(), "{class:?}");

    let mut with_neighbor = new.clone();
    (with_neighbor.neighbors).push(test_neighbor("10.0.0.77", 65077));
    let class = classify_config_transaction_v1(&diff_config(&old, &with_neighbor));
    assert!(class.is_committable(), "{class:?}");

    new.fib_tables[0].metric += 1;
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert_eq!(class.unsupported_sections, ["mixed transaction families"]);
}

/// A long list reaches the RIB in messages that one turn can handle, and only
/// the difference is sent.
#[test]
fn rib_updates_carry_the_difference_in_pages() {
    use crate::config::network_rib_updates;
    use rustbgpd_rib::{CONFIGURED_ROUTES_PAGE, RibUpdate};
    let list = |from: usize, to: usize, med: u32| {
        let prefixes: Vec<_> = (from..to)
            .map(|n| format!("\"10.{}.{}.0/24\"", n / 256, n % 256))
            .collect();
        with(&format!(
            "[[networks]]\nprefixes = [{}]\nmed = {med}\n",
            prefixes.join(", ")
        ))
        .networks
    };
    let sizes = |old: &[_], new: &[_]| -> Vec<(usize, usize)> {
        network_rib_updates(old, new)
            .iter()
            .map(|update| match update {
                RibUpdate::UpdateConfiguredRoutes { routes, withdrawn } => {
                    (routes.len(), withdrawn.len())
                }
                _ => unreachable!(),
            })
            .collect()
    };
    let page = CONFIGURED_ROUTES_PAGE;
    let (short, long) = (list(0, page, 1), list(1, 2 * page + 2, 1));
    assert_eq!(sizes(&short, &short), []);
    assert_eq!(sizes(&short, &long), [(page, 0), (2, 0), (0, 1)]);
    assert_eq!(sizes(&long, &[]), [(0, page), (0, page), (0, 1)]);
    assert_eq!(sizes(&short, &list(0, page, 2)), [(page, 0)]);
}
