use super::*;
use crate::config::{
    ResolvedSrv6, VrfSidBehavior, VrfSidRequest, assign_sid_functions,
    classify_config_transaction_v1, config_diff_json_value, diff_config, format_config_diff,
    pin_unreconciled_daemon_runtime_fields, srv6_restart_sections, validate_srv6_supported_on,
};

fn raw(toml: &str) -> Config {
    toml::from_str(toml).expect("config parses")
}

fn with_extra(extra: &str) -> Config {
    raw(&format!("{}\n{extra}", valid_toml()))
}

fn srv6_toml(extra: &str) -> Config {
    with_extra(&format!(
        r#"
[srv6]
source_address = "fd00:111::1"
underlay_device = "lo"
encapsulation = "reduced"

[[srv6_locators]]
name = "loc1"
prefix = "fd00:1:1::/48"
block_len = 32
usid = false

{extra}
"#
    ))
}

fn vrf_toml(name: &str, device: &str, table_id: u32, extra: &str) -> String {
    format!(
        "[[vrfs]]\nname = \"{name}\"\ndevice = \"{device}\"\ntable_id = {table_id}\n\
         rd = \"65001:{table_id}\"\nimport_route_targets = [\"65001:{table_id}\"]\n\
         export_route_targets = [\"65001:{table_id}\"]\nlocator = \"loc1\"\n{extra}\n"
    )
}

fn supported_vrf_toml(name: &str, device: &str, table_id: u32, extra: &str) -> String {
    format!(
        "[[vrfs]]\nname = \"{name}\"\ndevice = \"{device}\"\ntable_id = {table_id}\n\
         rd = \"65001:{table_id}\"\n\
         export_route_targets = [\"65001:{table_id}\"]\nlocator = \"loc1\"\n{extra}\n"
    )
}

fn supported_srv6_config(extra_vrfs: &str) -> String {
    format!(
        "{}\n[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n\
         encapsulation = \"reduced\"\n\n[[srv6_locators]]\nname = \"loc1\"\n\
         prefix = \"fd00:1:1::/48\"\nblock_len = 32\nusid = false\n\n{extra_vrfs}",
        valid_toml()
    )
}

#[test]
fn smallest_valid_srv6_config_resolves() {
    let config = srv6_toml(&vrf_toml("red", "lo", 10, ""));
    let resolved: ResolvedSrv6 = config.resolve_srv6().unwrap();
    assert_eq!(
        resolved.source_address,
        Some("fd00:111::1".parse().unwrap())
    );
    assert_eq!(resolved.underlay_device.as_deref(), Some("lo"));
    assert_eq!(
        resolved.encapsulation,
        crate::config::Srv6Encapsulation::Reduced
    );
    assert_eq!(resolved.locators.len(), 1);
    let locator = &resolved.locators[0];
    assert_eq!(
        locator.prefix,
        rustbgpd_wire::Ipv6Prefix::new("fd00:1:1::".parse().unwrap(), 48)
    );
    assert_eq!((locator.block_len, locator.node_len), (32, 16));
    assert!(!locator.usid);
    let vrf = &resolved.vrfs[0];
    assert_eq!(vrf.name, "red");
    assert_eq!(vrf.device, "lo");
    assert_eq!(vrf.table_id, 10);
    assert_eq!(vrf.sid_behavior, VrfSidBehavior::Dt46);
    assert_eq!(vrf.functions.dt46, Some(10));
    assert_eq!(vrf.functions.dt4, None);
    assert_eq!(vrf.sids.dt46, Some("fd00:1:1:a::".parse().unwrap()));
    assert_eq!(vrf.sids.dt4, None);
    assert_eq!(vrf.import_route_targets.len(), 1);
    assert_eq!(vrf.export_route_targets.len(), 1);
}

#[test]
fn per_family_vrf_gets_two_sids() {
    let config = srv6_toml(&vrf_toml("red", "lo", 10, "sid_behavior = \"per_family\""));
    let resolved = config.resolve_srv6().unwrap();
    let vrf = &resolved.vrfs[0];
    assert_eq!(vrf.sid_behavior, VrfSidBehavior::PerFamily);
    assert_eq!(vrf.functions.dt4, Some(10));
    assert_eq!(vrf.functions.dt6, Some(11));
    assert_eq!(vrf.functions.dt46, None);
    assert_eq!(vrf.sids.dt4, Some("fd00:1:1:a::".parse().unwrap()));
    assert_eq!(vrf.sids.dt6, Some("fd00:1:1:b::".parse().unwrap()));
    assert_eq!(vrf.sids.dt46, None);
}

#[test]
fn usid_locator_layout_is_accepted() {
    let toml = format!(
        r#"{}
[srv6]
source_address = "fd00:111::1"
underlay_device = "lo"

[[srv6_locators]]
name = "loc1"
prefix = "fd00:1:1::/48"
block_len = 32
usid = true

{}
"#,
        valid_toml(),
        vrf_toml("red", "lo", 1, "")
    );
    let resolved = raw(&toml).resolve_srv6().unwrap();
    assert!(resolved.locators[0].usid);
    assert_eq!(
        resolved.vrfs[0].sids.dt46,
        Some("fd00:1:1:1::".parse().unwrap())
    );
}

#[test]
fn supported_startup_subset_validates() {
    let toml = supported_srv6_config(&supported_vrf_toml("red", "absent-vrf", 4200, ""));
    let config = parse(&toml).expect("supported slice-1 SRv6 config validates offline");
    let resolved = config.resolve_srv6().unwrap();
    assert_eq!(resolved.vrfs.len(), 1);
    assert_eq!(resolved.vrfs[0].device, "absent-vrf");
    assert_eq!(
        resolved.vrfs[0].sids.dt46,
        Some("fd00:1:1:1068::".parse().unwrap())
    );
}

#[test]
fn bare_and_incomplete_vrfs_are_refused() {
    let bare =
        supported_srv6_config("[[vrfs]]\nname = \"red\"\ndevice = \"vrf-red\"\ntable_id = 4200\n");
    let error = parse(&bare).unwrap_err().to_string();
    assert!(error.contains("vrfs[red].locator"), "{error}");
    assert!(error.contains("bare VRF"), "{error}");

    let bare_without_srv6 = format!(
        "{}\n[[vrfs]]\nname = \"red\"\ndevice = \"vrf-red\"\ntable_id = 4200\n",
        valid_toml()
    );
    let error = parse(&bare_without_srv6).unwrap_err().to_string();
    assert!(error.contains("vrfs[red].locator"), "{error}");
    assert!(error.contains("bare VRF"), "{error}");

    let no_rd = supported_srv6_config(
        "[[vrfs]]\nname = \"red\"\ndevice = \"vrf-red\"\ntable_id = 4200\n\
         export_route_targets = [\"65001:4200\"]\nlocator = \"loc1\"\n",
    );
    let error = parse(&no_rd).unwrap_err().to_string();
    assert!(error.contains("vrfs[red].rd"), "{error}");
    assert!(error.contains("requires an rd"), "{error}");

    let no_export = supported_srv6_config(
        "[[vrfs]]\nname = \"red\"\ndevice = \"vrf-red\"\ntable_id = 4200\n\
         rd = \"65001:4200\"\nlocator = \"loc1\"\n",
    );
    let error = parse(&no_export).unwrap_err().to_string();
    assert!(error.contains("vrfs[red].export_route_targets"), "{error}");
    assert!(
        error.contains("at least one export route target"),
        "{error}"
    );
}

#[test]
fn slice_two_and_three_settings_are_refused() {
    let vrf = supported_vrf_toml(
        "red",
        "vrf-red",
        4200,
        "import_route_targets = [\"65001:4200\"]",
    );
    let error = parse(&supported_srv6_config(&vrf)).unwrap_err().to_string();
    assert!(error.contains("vrfs[red].import_route_targets"), "{error}");
    assert!(error.contains("not supported yet"), "{error}");

    let vrf = supported_vrf_toml("red", "vrf-red", 4200, "");
    let full = supported_srv6_config(&vrf)
        .replace("encapsulation = \"reduced\"", "encapsulation = \"full\"");
    let error = parse(&full).unwrap_err().to_string();
    assert!(error.contains("srv6.encapsulation"), "{error}");
    assert!(error.contains("full encapsulation"), "{error}");

    let usid = supported_srv6_config(&vrf).replace("usid = false", "usid = true");
    let error = parse(&usid).unwrap_err().to_string();
    assert!(error.contains("srv6_locators[loc1].usid"), "{error}");
    assert!(error.contains("uSID"), "{error}");
}

#[test]
fn duplicate_rd_locator_prefix_and_sids_are_refused() {
    let red = supported_vrf_toml("red", "vrf-red", 4200, "");
    let blue = supported_vrf_toml("blue", "vrf-blue", 4201, "");
    let duplicate_rd = supported_srv6_config(&format!(
        "{red}{}",
        blue.replace("rd = \"65001:4201\"", "rd = \"65001:4200\"")
    ));
    let error = parse(&duplicate_rd).unwrap_err().to_string();
    assert!(error.contains("vrfs[blue].rd"), "{error}");
    assert!(error.contains("unique rd"), "{error}");

    let mut duplicate_prefix = supported_srv6_config(&red);
    duplicate_prefix.push_str("\n[[srv6_locators]]\nname = \"loc2\"\nprefix = \"fd00:1:1::/48\"\n");
    let error = parse(&duplicate_prefix).unwrap_err().to_string();
    assert!(error.contains("srv6_locators[loc2].prefix"), "{error}");
    assert!(error.contains("duplicates locator"), "{error}");

    let per_family = supported_vrf_toml("red", "vrf-red", 4200, "sid_behavior = \"per_family\"");
    let df46 = supported_vrf_toml("blue", "vrf-blue", 4201, "");
    let conflicting = supported_srv6_config(&format!("{per_family}{df46}"));
    let error = parse(&conflicting).unwrap_err().to_string();
    assert!(error.contains("SID function 4201"), "{error}");

    let config = parse(&supported_srv6_config(&format!("{red}{blue}"))).unwrap();
    let mut resolved = config.resolve_srv6().unwrap();
    resolved.vrfs[1].sids = resolved.vrfs[0].sids;
    let error = validate_srv6_supported_on(&config, &resolved, true)
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicates"), "{error}");
    assert!(error.contains("distinct SIDs"), "{error}");
}

#[test]
fn nonlinux_srv6_configuration_is_refused() {
    let config = parse(&supported_srv6_config(&supported_vrf_toml(
        "red", "vrf-red", 4200, "",
    )))
    .unwrap();
    let resolved = config.resolve_srv6().unwrap();
    let error = validate_srv6_supported_on(&config, &resolved, false)
        .unwrap_err()
        .to_string();
    assert!(error.contains("Linux only"), "{error}");
}

#[test]
fn srv6_sections_are_restart_required_for_sighup_and_transactions() {
    let old = parse(valid_toml()).unwrap();
    let new = parse(&supported_srv6_config(&supported_vrf_toml(
        "red", "vrf-red", 4200, "",
    )))
    .unwrap();
    for (before, after, label) in [(&old, &new, "add"), (&new, &old, "remove")] {
        let diff = diff_config(before, after);
        assert!(diff.vrfs_changed, "{label}");
        assert!(diff.srv6_changed, "{label}");
        assert!(diff.srv6_locators_changed, "{label}");
        assert!(diff.has_restart_required_changes(), "{label}");
        assert!(!diff.has_reload_applied_changes(), "{label}");
        assert!(
            diff.reload_validation_error.is_none(),
            "{label}: {:?}",
            diff.reload_validation_error
        );
        let json = config_diff_json_value(&diff);
        assert_eq!(json["restart_required"]["vrfs_changed"], true, "{label}");
        assert_eq!(json["restart_required"]["srv6_changed"], true, "{label}");
        assert_eq!(
            json["restart_required"]["srv6_locators_changed"], true,
            "{label}"
        );
        let text = format_config_diff(&diff);
        for section in ["[[vrfs]]", "[srv6]", "[[srv6_locators]]"] {
            assert!(text.contains(section), "{label}: {text}");
        }
        let class = classify_config_transaction_v1(&diff);
        assert!(!class.is_committable(), "{label}");
        assert!(class.supported_sections.is_empty(), "{label}");
        assert_eq!(
            class.restart_required_sections,
            ["[[vrfs]]", "[srv6]", "[[srv6_locators]]"],
            "{label}"
        );
    }
    let changed_vrf = parse(
        &supported_srv6_config(&supported_vrf_toml("red", "vrf-red", 4200, ""))
            .replace("65001:4200", "65001:4201"),
    )
    .unwrap();
    let vrf_only = diff_config(&new, &changed_vrf);
    assert!(vrf_only.vrfs_changed);
    assert!(!vrf_only.srv6_changed);
    assert!(!vrf_only.srv6_locators_changed);
    assert!(!diff_config(&new, &new).has_any_changes());

    let mut pinned = new.clone();
    pin_unreconciled_daemon_runtime_fields(&mut pinned, &old);
    assert_eq!(pinned.vrfs, []);
    assert!(pinned.srv6.is_none());
    assert_eq!(pinned.srv6_locators, []);
    assert_eq!(
        srv6_restart_sections(&old, &new),
        ["[[vrfs]]", "[srv6]", "[[srv6_locators]]"]
    );
}

#[test]
fn existing_configs_without_srv6_sections_are_unchanged() {
    let config = parse(valid_toml()).unwrap();
    let resolved = config.resolve_srv6().unwrap();
    assert_eq!(
        resolved,
        ResolvedSrv6 {
            source_address: None,
            underlay_device: None,
            encapsulation: crate::config::Srv6Encapsulation::Reduced,
            locators: Vec::new(),
            vrfs: Vec::new(),
        }
    );
}

fn assert_resolve_error(config: &Config, field: &str, what: &str) {
    let error = config.resolve_srv6().unwrap_err().to_string();
    assert!(error.contains(field), "expected {field:?} in {error:?}");
    assert!(error.contains(what), "expected {what:?} in {error:?}");
}

#[test]
fn invalid_vrf_fields_are_refused() {
    assert_resolve_error(
        &srv6_toml("[[vrfs]]\nname = \"1bad\"\ndevice = \"lo\"\ntable_id = 10\n"),
        "vrfs[1bad].name",
        "must match",
    );
    assert_resolve_error(
        &srv6_toml(&format!(
            "{}{}",
            vrf_toml("red", "lo", 10, ""),
            "[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 11\n"
        )),
        "vrfs[red].name",
        "duplicate VRF name",
    );
    assert_resolve_error(
        &srv6_toml("[[vrfs]]\nname = \"red\"\ndevice = \"bad/vrf\"\ntable_id = 10\n"),
        "vrfs[red].device",
        "not a usable Linux interface name",
    );
    assert_resolve_error(
        &srv6_toml(&format!(
            "[[vrfs]]\nname = \"red\"\ndevice = \"{}\"\ntable_id = 10\n",
            "x".repeat(16)
        )),
        "vrfs[red].device",
        "not a usable Linux interface name",
    );
    assert_resolve_error(
        &srv6_toml("[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 0\n"),
        "vrfs[red].table_id",
        "reserved",
    );
    assert_resolve_error(
        &srv6_toml("[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 253\n"),
        "vrfs[red].table_id",
        "reserved",
    );
    assert_resolve_error(
        &srv6_toml("[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 10\nrd = \"bogus\"\n"),
        "vrfs[red].rd",
        "invalid rd",
    );
    assert_resolve_error(
        &srv6_toml(
            "[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 10\n\
             import_route_targets = [\"not-an-rt\"]\n",
        ),
        "vrfs[red].import_route_targets[0]",
        "invalid route target",
    );
    assert_resolve_error(
        &srv6_toml(
            "[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 10\n\
             export_route_targets = [\"65001:bad\"]\n",
        ),
        "vrfs[red].export_route_targets[0]",
        "invalid route target",
    );
    assert_resolve_error(
        &srv6_toml(
            "[[vrfs]]\nname = \"red\"\ndevice = \"lo\"\ntable_id = 10\nlocator = \"missing\"\n",
        ),
        "vrfs[red].locator",
        "does not match any declared",
    );
}

#[test]
fn table_ids_are_unique_across_vrfs_fib_and_evpn() {
    let config = with_extra(
        r#"
[srv6]
source_address = "fd00:111::1"
underlay_device = "lo"

[[srv6_locators]]
name = "loc1"
prefix = "fd00:1:1::/48"

[[vrfs]]
name = "red"
device = "lo"
table_id = 100

[[fib_tables]]
name = "one"
table_id = 100
metric = 20
"#,
    );
    assert_resolve_error(&config, "vrfs[red].table_id", "[[fib_tables]]");

    let config = with_extra(
        r#"
[srv6]
source_address = "fd00:111::1"
underlay_device = "lo"

[[srv6_locators]]
name = "loc1"
prefix = "fd00:1:1::/48"

[[vrfs]]
name = "red"
device = "lo"
table_id = 5000

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    );
    assert_resolve_error(&config, "vrfs[red].table_id", "[[evpn_ip_vrfs]]");
}

#[test]
fn multiple_vrfs_require_distinct_devices_and_table_ids() {
    let config = srv6_toml(&format!(
        "{}{}",
        vrf_toml("red", "vrf-red", 10, ""),
        vrf_toml("blue", "vrf-blue", 10, "")
    ));
    assert_resolve_error(&config, "vrfs[blue].table_id", "already used");
    let config = srv6_toml(&format!(
        "{}{}",
        vrf_toml("red", "vrf-red", 10, ""),
        vrf_toml("blue", "vrf-red", 11, "")
    ));
    assert_resolve_error(&config, "vrfs[blue].device", "duplicate device");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of malformed global and locator fields keeps the refusals together"
)]
fn srv6_global_and_locator_refusals_name_the_field() {
    let with_global =
        |global: &str, locator: &str, vrf: &str| with_extra(&format!("{global}\n{locator}\n{vrf}"));
    assert_resolve_error(
        &with_global(
            "[srv6]\nsource_address = \"10.0.0.1\"\nunderlay_device = \"lo\"\n",
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\n",
            "",
        ),
        "srv6.source_address",
        "invalid IPv6 address",
    );
    for bad in ["::", "::1", "fe80::1", "ff05::1", "::ffff:10.0.0.1"] {
        assert_resolve_error(
            &with_global(
                &format!("[srv6]\nsource_address = \"{bad}\"\nunderlay_device = \"lo\"\n"),
                "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\n",
                "",
            ),
            "srv6.source_address",
            "unicast",
        );
    }
    assert_resolve_error(
        &with_global(
            "[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"bad/underlay\"\n",
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\n",
            "",
        ),
        "srv6.underlay_device",
        "not a usable Linux interface name",
    );
    assert_resolve_error(
        &with_global(
            "",
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\n",
            "",
        ),
        "srv6",
        "[srv6] is required",
    );
    assert_resolve_error(
        &with_global(
            "[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n",
            "[[srv6_locators]]\nname = \"1loc\"\nprefix = \"fd00:1:1::/48\"\n",
            "",
        ),
        "srv6_locators[1loc].name",
        "must match",
    );
    assert_resolve_error(
        &with_global(
            "[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n",
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\n\
             [[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:2:2::/48\"\n",
            "",
        ),
        "srv6_locators[loc1].name",
        "duplicate locator name",
    );
    for (prefix, field, what) in [
        (
            "fd00:1:1::",
            "srv6_locators[loc1].prefix",
            "not an IPv6 prefix",
        ),
        (
            "fd00:1:1::/129",
            "srv6_locators[loc1].prefix",
            "exceeds 128",
        ),
        (
            "fd00:1:1::/113",
            "srv6_locators[loc1].prefix",
            "16-bit SID function",
        ),
    ] {
        assert_resolve_error(
            &with_global(
                "[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n",
                &format!("[[srv6_locators]]\nname = \"loc1\"\nprefix = \"{prefix}\"\n"),
                "",
            ),
            field,
            what,
        );
    }
    for (locator, field, what) in [
        (
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\nblock_len = 0\n",
            "srv6_locators[loc1].block_len",
            "must be between 1 and the prefix length",
        ),
        (
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\nblock_len = 64\n",
            "srv6_locators[loc1].block_len",
            "must be between 1 and the prefix length",
        ),
        (
            "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\nblock_len = 16\nusid = true\n",
            "srv6_locators[loc1].block_len",
            "NEXT-CSID requires block_len 32 or 48",
        ),
    ] {
        assert_resolve_error(
            &with_global(
                "[srv6]\nsource_address = \"fd00:111::1\"\nunderlay_device = \"lo\"\n",
                locator,
                "",
            ),
            field,
            what,
        );
    }
}

#[test]
fn locator_vrf_requires_srv6_section() {
    let config = with_extra(&format!(
        "[[srv6_locators]]\nname = \"loc1\"\nprefix = \"fd00:1:1::/48\"\n\n{}",
        vrf_toml("red", "lo", 10, "")
    ));
    assert_resolve_error(&config, "srv6", "[srv6] is required");
}

#[test]
fn sid_function_assignment_is_pure_and_stable_across_vrf_changes() {
    let red = VrfSidRequest {
        name: "red",
        table_id: 10,
        behavior: VrfSidBehavior::Dt46,
    };
    let blue = VrfSidRequest {
        name: "blue",
        table_id: 20,
        behavior: VrfSidBehavior::Dt46,
    };
    let green = VrfSidRequest {
        name: "green",
        table_id: 30,
        behavior: VrfSidBehavior::Dt46,
    };
    let baseline = assign_sid_functions(&[red, blue]).unwrap();
    assert_eq!(baseline[0].dt46, Some(10));
    assert_eq!(baseline[1].dt46, Some(20));
    let added = assign_sid_functions(&[red, blue, green]).unwrap();
    assert_eq!(added[0], baseline[0]);
    assert_eq!(added[1], baseline[1]);
    assert_eq!(added[2].dt46, Some(30));
    let removed = assign_sid_functions(&[red, green]).unwrap();
    assert_eq!(removed[0], baseline[0]);
    let reordered = assign_sid_functions(&[green, red, blue]).unwrap();
    assert_eq!(reordered[0].dt46, Some(30));
    assert_eq!(reordered[1], baseline[0]);
    assert_eq!(reordered[2], baseline[1]);

    let per_family = assign_sid_functions(&[VrfSidRequest {
        name: "red",
        table_id: 10,
        behavior: VrfSidBehavior::PerFamily,
    }])
    .unwrap();
    assert_eq!(per_family[0].dt4, Some(10));
    assert_eq!(per_family[0].dt6, Some(11));
}

#[test]
fn sid_function_conflicts_and_range_errors() {
    let conflict = assign_sid_functions(&[
        VrfSidRequest {
            name: "red",
            table_id: 10,
            behavior: VrfSidBehavior::PerFamily,
        },
        VrfSidRequest {
            name: "blue",
            table_id: 11,
            behavior: VrfSidBehavior::Dt46,
        },
    ])
    .unwrap_err();
    assert!(conflict.contains("table_id"), "{conflict}");
    assert!(conflict.contains("function 11"), "{conflict}");
    assert!(conflict.contains("red"), "{conflict}");
    assert!(conflict.contains("blue"), "{conflict}");

    let overflow = assign_sid_functions(&[VrfSidRequest {
        name: "red",
        table_id: 65536,
        behavior: VrfSidBehavior::Dt46,
    }])
    .unwrap_err();
    assert!(overflow.contains("table_id"), "{overflow}");
    assert!(
        overflow.contains("exceeds the 16-bit SID function range"),
        "{overflow}"
    );

    let pair_overflow = assign_sid_functions(&[VrfSidRequest {
        name: "red",
        table_id: 65535,
        behavior: VrfSidBehavior::PerFamily,
    }])
    .unwrap_err();
    assert!(pair_overflow.contains("table_id"), "{pair_overflow}");
    assert!(pair_overflow.contains("65536"), "{pair_overflow}");
}

#[cfg(target_os = "linux")]
#[test]
fn unusable_derived_sids_fail_before_kernel_or_rib_admission() {
    for locator in ["fe80::/48", "ff01::/48"] {
        let config = raw(
            &supported_srv6_config(&supported_vrf_toml("red", "red", 10, ""))
                .replace("fd00:1:1::/48", locator),
        );
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("SID") && error.contains("unicast"),
            "{error}"
        );
    }
}
