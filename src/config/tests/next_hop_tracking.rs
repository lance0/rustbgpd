//! `[global.next_hop_tracking]`: schema, validation, restart-required diff,
//! and reload pinning against a mixed SIGHUP.

use std::net::{Ipv4Addr, Ipv6Addr};

use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};

use super::*;
use crate::config::{
    SighupReloadRoute, classify_config_transaction_v1, diff_config,
    pin_unreconciled_daemon_runtime_fields, validate_next_hop_tracking_on,
};

const TRACKING_V4: &str = "ipv4 = [\"10.239.0.0/24\"]\n";

fn with_tracking(ranges: &str) -> String {
    valid_toml().replacen(
        "[global.telemetry]",
        &format!("[global.next_hop_tracking]\n{ranges}\n[global.telemetry]"),
        1,
    )
}

#[test]
fn tracking_is_off_by_default_and_serializes_unchanged() {
    let plain = parse(valid_toml()).unwrap();
    assert!(!plain.global.next_hop_tracking.enabled());
    let serialized = toml::to_string_pretty(&plain).unwrap();
    assert!(
        !serialized.contains("next_hop_tracking"),
        "an empty next_hop_tracking table must not appear in serialized output:\n{serialized}"
    );

    let empty = parse(&with_tracking("")).unwrap();
    assert_eq!(plain, empty);
    assert_eq!(serialized, toml::to_string_pretty(&empty).unwrap());
    let diff = diff_config(&plain, &empty);
    assert!(!diff.has_any_changes());
    assert!(classify_config_transaction_v1(&diff).is_noop());
}

#[test]
fn tracking_ranges_keep_order_and_validate_into_prefixes() {
    let config = parse(&with_tracking(
        "ipv4 = [\"10.239.0.1/24\", \"192.0.2.0/24\"]\n\
         ipv6 = [\"2001:db8:1::/64\"]\n",
    ))
    .unwrap();
    assert!(config.global.next_hop_tracking.enabled());
    assert_eq!(
        config.next_hop_ranges(),
        vec![
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 239, 0, 0), 24)),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)),
            Prefix::V6(Ipv6Prefix::new(
                "2001:db8:1::".parse::<Ipv6Addr>().unwrap(),
                64
            )),
        ]
    );
    let serialized = toml::to_string_pretty(&config).unwrap();
    let reloaded: Config = toml::from_str(&serialized).unwrap();
    assert_eq!(config, reloaded);
    assert!(serialized.contains("[global.next_hop_tracking]"));
}

#[test]
fn tracking_allows_one_family_only() {
    let v4 = parse(&with_tracking(TRACKING_V4)).unwrap();
    assert!(v4.global.next_hop_tracking.enabled());
    assert_eq!(v4.next_hop_ranges().len(), 1);

    let v6 = parse(&with_tracking("ipv6 = [\"2001:db8:1::/64\"]\n")).unwrap();
    assert!(v6.global.next_hop_tracking.enabled());
    assert_eq!(v6.next_hop_ranges().len(), 1);
    let serialized = toml::to_string_pretty(&v6).unwrap();
    assert!(!serialized.contains("ipv4"), "{serialized}");
}

#[test]
fn tracking_rejects_zero_prefix_wrong_family_and_malformed_ranges() {
    for (ranges, expected) in [
        ("ipv4 = [\"0.0.0.0/0\"]\n", "/0"),
        ("ipv6 = [\"::/0\"]\n", "/0"),
        ("ipv4 = [\"2001:db8::/64\"]\n", "wrong address family"),
        ("ipv6 = [\"10.0.0.0/8\"]\n", "wrong address family"),
        ("ipv6 = [\"::ffff:10.0.0.0/104\"]\n", "under ipv4"),
        ("ipv4 = [\"10.0.0.0\"]\n", "invalid CIDR"),
        ("ipv4 = [\"10.0.0.0/33\"]\n", "invalid CIDR"),
        ("ipv6 = [\"2001:db8::/129\"]\n", "invalid CIDR"),
        ("ipv4 = [\"not-an-ip/24\"]\n", "invalid CIDR"),
        ("ipv4 = [\"10.0.0.0/x\"]\n", "invalid CIDR"),
    ] {
        let err = parse(&with_tracking(ranges)).unwrap_err();
        assert!(
            matches!(&err, ConfigError::InvalidNextHopTracking { .. }),
            "{ranges}: {err:?}"
        );
        let message = err.to_string();
        assert!(
            message.contains("invalid global.next_hop_tracking") && message.contains(expected),
            "{ranges}: expected {expected:?} in {message:?}"
        );
    }
}

#[test]
fn tracking_rejects_route_server_neighbors_groups_and_dynamic_ranges() {
    let direct = format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n\
         route_server_client = true\n",
        with_tracking(TRACKING_V4)
    );
    let group = format!(
        "{}\n[peer_groups.rs]\nroute_server_client = true\nfamilies = [\"ipv4_unicast\"]\n\
         \n[[neighbors]]\naddress = \"192.0.2.3\"\nremote_asn = 65002\npeer_group = \"rs\"\n",
        with_tracking(TRACKING_V4)
    );
    let dynamic = format!(
        "{}\n[peer_groups.rs]\nroute_server_client = true\nfamilies = [\"ipv4_unicast\"]\n\
         \n[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\nremote_asn = 65002\n\
         peer_group = \"rs\"\n",
        with_tracking(TRACKING_V4)
    );
    for (label, source) in [
        ("direct neighbor", direct),
        ("peer group", group),
        ("dynamic range", dynamic),
    ] {
        let message = parse(&source).unwrap_err().to_string();
        assert!(
            message.contains("route_server_client"),
            "{label}: expected route-server refusal in {message:?}"
        );
    }
}

#[test]
fn tracking_rejects_fib_tables_and_blackhole_discard() {
    let fib = format!(
        "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\
         families = [\"ipv4_unicast\"]\n",
        with_tracking(TRACKING_V4)
    );
    let message = parse(&fib).unwrap_err().to_string();
    assert!(message.contains("fib_tables"), "{message}");

    let blackhole = with_tracking(TRACKING_V4).replacen(
        "listen_port = 179",
        "listen_port = 179\nhonor_blackhole = true\ninstall_blackhole_discard = true",
        1,
    );
    let message = parse(&blackhole).unwrap_err().to_string();
    assert!(message.contains("install_blackhole_discard"), "{message}");
}

#[test]
fn tracking_is_rejected_on_non_linux() {
    let config: Config = toml::from_str(&with_tracking(TRACKING_V4)).unwrap();
    let message = validate_next_hop_tracking_on(&config, false)
        .unwrap_err()
        .to_string();
    assert!(message.contains("Linux only"), "{message}");

    let off: Config = toml::from_str(&with_tracking("")).unwrap();
    validate_next_hop_tracking_on(&off, false).unwrap();
}

#[test]
fn tracking_change_is_restart_required_and_pinned() {
    let old = parse(valid_toml()).unwrap();
    let new = parse(&with_tracking(TRACKING_V4)).unwrap();
    let diff = diff_config(&old, &new);
    assert!(diff.global_changed);
    assert!(diff.has_restart_required_changes());
    assert!(!diff.has_reload_applied_changes());
    assert_eq!(diff.global_changes.len(), 1);
    assert_eq!(diff.global_changes[0].field.as_ref(), "next_hop_tracking");
    let class = classify_config_transaction_v1(&diff);
    assert!(!class.is_committable());
    assert!(
        class
            .restart_required_sections
            .contains(&"[global].next_hop_tracking".to_string())
    );

    let mut runtime = new.clone();
    pin_unreconciled_daemon_runtime_fields(&mut runtime, &old);
    assert!(!runtime.global.next_hop_tracking.enabled());
    assert_eq!(
        runtime.global.next_hop_tracking,
        old.global.next_hop_tracking
    );

    let changed = parse(&with_tracking("ipv4 = [\"10.239.0.0/25\"]\n")).unwrap();
    let diff = diff_config(&new, &changed);
    assert!(diff.global_changed);
    assert_eq!(
        diff.global_changes[0].field.as_ref(),
        "next_hop_tracking.ipv4"
    );
}

#[test]
fn mixed_sighup_validates_the_pinned_tracking_against_the_candidate_role() {
    let running = parse(&with_tracking(TRACKING_V4)).unwrap();

    let role_candidate = format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n\
         route_server_client = true\n",
        valid_toml()
    );
    let fib_candidate = format!(
        "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\
         families = [\"ipv4_unicast\"]\n",
        valid_toml()
    );
    let blackhole_candidate = valid_toml().replacen(
        "listen_port = 179",
        "listen_port = 179\nhonor_blackhole = true\ninstall_blackhole_discard = true",
        1,
    );
    // Discard installation is itself pinned at startup. Neither side of
    // this edit takes effect on reload, so the running pair remains valid.
    let mut discard = parse(&blackhole_candidate).unwrap();
    let diff = diff_config(&running, &discard);
    assert!(diff.reload_validation_error.is_none());
    assert!(diff.has_restart_required_changes());
    pin_unreconciled_daemon_runtime_fields(&mut discard, &running);
    assert!(discard.global.next_hop_tracking.enabled());
    assert!(!discard.global.install_blackhole_discard);
    for (label, source, expected) in [
        ("route server", role_candidate, "route_server_client"),
        ("FIB tables", fib_candidate, "fib_tables"),
    ] {
        let candidate = parse(&source)
            .unwrap_or_else(|err| panic!("{label}: candidate must be valid on its own: {err}"));
        let diff = diff_config(&running, &candidate);
        let error = diff
            .reload_validation_error
            .as_deref()
            .unwrap_or_else(|| panic!("{label}: mixed reload must fail validation"));
        assert!(
            error.contains(expected) && error.contains("waits for a restart"),
            "{label}: {error}"
        );
        assert!(!diff.has_reload_applied_changes(), "{label}");
        assert!(
            matches!(diff.sighup_route, SighupReloadRoute::Rejected { .. }),
            "{label}"
        );
    }
}

#[test]
fn mixed_sighup_may_remove_the_running_role_and_request_tracking() {
    let running = parse(&format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n\
         route_server_client = true\n",
        valid_toml()
    ))
    .unwrap();
    let candidate = parse(&with_tracking(TRACKING_V4)).unwrap();
    let diff = diff_config(&running, &candidate);
    assert!(
        diff.reload_validation_error.is_none(),
        "{:?}",
        diff.reload_validation_error
    );
    assert!(diff.global_changed);
    assert!(diff.has_restart_required_changes());
}
