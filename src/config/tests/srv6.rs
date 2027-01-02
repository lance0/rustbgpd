use super::*;
use crate::config::{
    ResolvedSrv6, VrfSidBehavior, VrfSidRequest, assign_sid_functions,
    classify_config_transaction_v1, config_diff_json_value, diff_config, fib_table_handoff_error,
    format_config_diff, pin_srv6_runtime_fields, validate_srv6_supported_on,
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

fn locator(name: &str, prefix: &str) -> String {
    format!(
        "[[srv6_locators]]\nname = \"{name}\"\nprefix = \"{prefix}\"\nblock_len = 32\nusid = false\n"
    )
}

fn vrf_row(
    name: &str,
    device: &str,
    table_id: u32,
    rd: &str,
    export: &str,
    locator: &str,
    behavior: &str,
) -> String {
    format!(
        "[[vrfs]]\nname = \"{name}\"\ndevice = \"{device}\"\ntable_id = {table_id}\n\
         rd = \"{rd}\"\nimport_route_targets = []\nexport_route_targets = [\"{export}\"]\n\
         locator = \"{locator}\"\nsid_behavior = \"{behavior}\"\n"
    )
}

fn srv6_config(
    rows: &str,
    locators: &str,
    source: &str,
    underlay: &str,
    encapsulation: &str,
) -> String {
    format!(
        "{}\n[srv6]\nsource_address = \"{source}\"\nunderlay_device = \"{underlay}\"\n\
         encapsulation = \"{encapsulation}\"\n\n{locators}\n{rows}",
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
fn import_and_full_encapsulation_are_supported() {
    let vrf = supported_vrf_toml(
        "red",
        "vrf-red",
        4200,
        "import_route_targets = [\"65001:4200\"]",
    );
    parse(&supported_srv6_config(&vrf)).expect("RT import");
    let full = supported_srv6_config(&vrf)
        .replace("encapsulation = \"reduced\"", "encapsulation = \"full\"");

    parse(&full).expect("full encapsulation with RT import");
    let usid = supported_srv6_config(&vrf).replace("usid = false", "usid = true");
    parse(&usid).expect("uSID locator with RT import");
}

#[test]
fn usid_profiles_keep_a_nonzero_node_and_reload_active_bindings() {
    let vrf = vrf_row("red", "vrf-red", 10, "65001:10", "65001:10", "loc1", "dt46");
    let base = supported_srv6_config(&vrf).replace("block_len = 32\nusid = false", "usid = true");
    for (prefix, block, sid) in [
        ("fd00:1:2::/48", 32, "fd00:1:2:a::"),
        ("fd00:1:2:3::/64", 48, "fd00:1:2:3:a::"),
    ] {
        let implicit = base.replace("fd00:1:1::/48", prefix);
        let explicit =
            implicit.replace("usid = true", &format!("usid = true\nblock_len = {block}"));
        let config = parse(&implicit).unwrap();
        let plan = config.resolve_srv6().unwrap();
        assert_eq!(plan, parse(&explicit).unwrap().resolve_srv6().unwrap());
        assert_eq!(
            (plan.locators[0].block_len, plan.locators[0].node_len),
            (block, 16)
        );
        assert_eq!(plan.vrfs[0].sids.dt46, Some(sid.parse().unwrap()));
        let wrong = implicit.replace(
            "usid = true",
            &format!("usid = true\nblock_len = {}", 80 - block),
        );
        assert!(
            parse(&wrong)
                .unwrap_err()
                .to_string()
                .contains(".block_len")
        );
        let classic = parse(&implicit.replace("usid = true", "usid = false")).unwrap();
        assert_eq!(classic.resolve_srv6().unwrap().locators[0].block_len, 32);
        let usid_locators = config.srv6_locators.clone();
        let mut next = config;
        let change = pin_srv6_runtime_fields(&mut next, &classic);
        assert!(change.srv6_locators.is_live());
        assert!(!change.srv6_locators.is_restart_required());
        assert_eq!(next.srv6_locators, usid_locators);
    }
    for prefix in [
        "fd00:1::/48",
        "fd00:1:2::/64",
        "fd00:1:2::/47",
        "fd00:1:2::/49",
        "fd00:1:2:3::/63",
        "fd00:1:2:3::/65",
    ] {
        let error = parse(&base.replace("fd00:1:1::/48", prefix))
            .unwrap_err()
            .to_string();
        assert!(error.contains("srv6_locators[loc1].prefix"), "{error}");
    }
    let per_family = base.replace("dt46", "per_family");
    let blue = vrf_row(
        "blue", "vrf-blue", 11, "65001:11", "65001:11", "loc1", "dt46",
    );
    assert!(
        parse(&format!("{per_family}\n{blue}"))
            .unwrap_err()
            .to_string()
            .contains("function 11")
    );
    assert!(
        parse(&per_family.replace("table_id = 10", "table_id = 65535"))
            .unwrap_err()
            .to_string()
            .contains("65536")
    );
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
fn srv6_enable_and_disable_hot_apply() {
    let old = parse(valid_toml()).unwrap();
    let new = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    for (before, after, label) in [(&old, &new, "enable"), (&new, &old, "disable")] {
        let diff = diff_config(before, after);
        assert!(diff.vrfs_changed, "{label}");
        assert!(diff.srv6_changed, "{label}");
        assert!(diff.srv6_locators_changed, "{label}");
        assert!(diff.has_reload_applied_changes(), "{label}");
        assert!(!diff.has_restart_required_changes(), "{label}");
        assert!(
            diff.reload_validation_error.is_none(),
            "{label}: {:?}",
            diff.reload_validation_error
        );
        let change = diff.srv6_runtime_change;
        assert!(
            change.vrfs.is_live() && change.srv6.is_live() && change.srv6_locators.is_live(),
            "{label}"
        );
        assert!(
            !change.vrfs.is_restart_required()
                && !change.srv6.is_restart_required()
                && !change.srv6_locators.is_restart_required(),
            "{label}"
        );
        let json = config_diff_json_value(&diff);
        for section in ["vrfs_changed", "srv6_changed", "srv6_locators_changed"] {
            assert_eq!(json["reload_applied"][section], true, "{label}: {section}");
            assert_eq!(
                json["restart_required"][section], false,
                "{label}: {section}"
            );
        }
        assert!(json.get("srv6_runtime_change").is_none(), "{label}");
        let text = format_config_diff(&diff);
        assert!(
            text.contains("SRv6 VPN-edge changes hot-applied"),
            "{label}: {text}"
        );
        assert!(
            !text.contains("Restart-required changes"),
            "{label}: {text}"
        );
        let class = classify_config_transaction_v1(&diff);
        assert!(class.is_committable(), "{label}: {class:?}");
        assert_eq!(
            class.supported_sections,
            ["[[vrfs]]", "[srv6]", "[[srv6_locators]]"],
            "{label}"
        );
        assert!(class.unsupported_sections.is_empty(), "{label}");
        assert!(class.restart_required_sections.is_empty(), "{label}");
        assert!(change.restart_sections().is_empty(), "{label}");
    }
}

#[test]
fn srv6_vrf_metadata_and_encapsulation_hot_apply() {
    let old_toml = srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    )
    .replace(
        "import_route_targets = []",
        "import_route_targets = [\"65001:4200\"]",
    );
    let old = parse(&old_toml).unwrap();
    let new_toml = srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4300",
            "65001:4300",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "full",
    )
    .replace(
        "import_route_targets = []",
        "import_route_targets = [\"65001:4201\"]",
    );
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    assert!(diff.vrfs_changed && diff.srv6_changed && !diff.srv6_locators_changed);
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let change = diff.srv6_runtime_change;
    assert!(change.vrfs.is_live() && change.srv6.is_live());
    assert!(!change.vrfs.is_restart_required() && !change.srv6.is_restart_required());
    let class = classify_config_transaction_v1(&diff);
    assert!(class.is_committable());
    assert_eq!(class.supported_sections, ["[[vrfs]]", "[srv6]"]);
    let mut pinned = new.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old);
    assert!(change.vrfs.is_live() && change.srv6.is_live());
    assert!(!change.is_restart_required());
    assert_eq!(pinned.vrfs, new.vrfs);
    assert_eq!(pinned.srv6, new.srv6);
}

#[test]
fn srv6_device_and_rd_changes_hot_apply() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let raw_new = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-blue",
            4200,
            "65001:4300",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let mut pinned = raw_new.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old);
    assert!(change.vrfs.is_live());
    assert!(!change.vrfs.is_restart_required());
    assert_eq!(pinned.vrfs[0].device, "vrf-blue");
    assert_eq!(pinned.vrfs[0].rd.as_deref(), Some("65001:4300"));
    assert_eq!(pinned.vrfs[0].name, "red");
    assert_eq!(change.restart_sections(), [] as [&str; 0]);
    assert!(pinned.validate_structure().is_ok());
    assert_eq!(pinned.vrfs, raw_new.vrfs);

    let first = diff_config(&old, &raw_new);
    assert!(first.has_reload_applied_changes());
    assert!(!first.has_restart_required_changes());
    let json = config_diff_json_value(&first);
    assert_eq!(json["reload_applied"]["vrfs_changed"], true);
    assert_eq!(json["restart_required"]["vrfs_changed"], false);
    let class = classify_config_transaction_v1(&first);
    assert!(class.is_committable());
    assert_eq!(class.supported_sections, ["[[vrfs]]"]);
    assert_eq!(class.restart_required_sections, [] as [&str; 0]);
    assert_eq!(class.unsupported_sections, Vec::<String>::new());

    let second = diff_config(&pinned, &raw_new);
    assert!(!second.has_any_changes());
    assert!(!diff_config(&raw_new, &raw_new).has_any_changes());
}

#[test]
fn srv6_locator_layout_change_is_live_and_new_vrf_uses_new_prefix() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let raw_new = parse(&srv6_config(
        &format!(
            "{}{}",
            vrf_row(
                "red",
                "vrf-red",
                4200,
                "65001:4200",
                "65001:4200",
                "loc1",
                "dt46"
            ),
            vrf_row(
                "blue",
                "vrf-blue",
                4201,
                "65001:4201",
                "65001:4201",
                "loc1",
                "dt46"
            )
        ),
        &locator("loc1", "fd00:2:2::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let mut pinned = raw_new.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old);
    assert!(change.vrfs.is_live());
    assert!(!change.vrfs.is_restart_required());
    assert!(change.srv6_locators.is_live());
    assert!(!change.srv6_locators.is_restart_required());
    assert_eq!(pinned.srv6_locators[0].prefix, "fd00:2:2::/48");
    let resolved = pinned.resolve_srv6().unwrap();
    let blue = resolved.vrfs.iter().find(|vrf| vrf.name == "blue").unwrap();
    assert_eq!(blue.sids.dt46, Some("fd00:2:2:1069::".parse().unwrap()));
    assert!(pinned.validate_structure().is_ok());
    let diff = diff_config(&old, &raw_new);
    let json = config_diff_json_value(&diff);
    assert_eq!(json["reload_applied"]["vrfs_changed"], true);
    assert_eq!(json["reload_applied"]["srv6_locators_changed"], true);
    assert_eq!(json["restart_required"]["srv6_locators_changed"], false);
    let class = classify_config_transaction_v1(&diff);
    assert!(class.is_committable());
    assert_eq!(class.supported_sections, ["[[vrfs]]", "[[srv6_locators]]"]);
    assert_eq!(class.restart_required_sections, [] as [&str; 0]);
    let second = diff_config(&pinned, &raw_new);
    assert!(!second.has_any_changes());
}

#[test]
fn srv6_locator_reassignment_is_live() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let raw_new = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc2",
            "dt46",
        ),
        &locator("loc2", "fd00:2:2::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let mut pinned = raw_new.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old);
    assert!(change.vrfs.is_live());
    assert!(!change.vrfs.is_restart_required());
    assert!(change.srv6_locators.is_live());
    assert!(!change.srv6_locators.is_restart_required());
    assert_eq!(pinned.vrfs[0].locator.as_deref(), Some("loc2"));
    assert_eq!(
        pinned
            .srv6_locators
            .iter()
            .map(|locator| locator.name.as_str())
            .collect::<Vec<_>>(),
        ["loc2"]
    );
    let resolved = pinned.resolve_srv6().unwrap();
    assert_eq!(resolved.locators.len(), 1);
    assert_eq!(
        resolved.vrfs[0].sids.dt46,
        Some("fd00:2:2:1068::".parse().unwrap())
    );
    assert!(pinned.validate_structure().is_ok());
    let diff = diff_config(&old, &raw_new);
    assert!(!diff.has_restart_required_changes());
    let class = classify_config_transaction_v1(&diff);
    assert!(class.is_committable());
    assert_eq!(class.supported_sections, ["[[vrfs]]", "[[srv6_locators]]"]);
    let second = diff_config(&pinned, &raw_new);
    assert!(!second.has_any_changes());
}

#[test]
fn srv6_source_hot_applies_while_underlay_stays_pinned() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let raw_new = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:222::2",
        "uplink0",
        "full",
    ))
    .unwrap();
    let mut pinned = raw_new.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old);
    assert!(change.srv6.is_live());
    assert!(change.srv6.is_restart_required());
    let srv6 = pinned.srv6.as_ref().unwrap();
    assert_eq!(srv6.source_address, "fd00:222::2");
    assert_eq!(srv6.underlay_device, "lo");
    assert_eq!(
        srv6.encapsulation,
        crate::config::Srv6EncapsulationConfig::Full
    );
    assert_eq!(change.restart_sections(), ["[srv6]"]);
    let first = diff_config(&old, &raw_new);
    let json = config_diff_json_value(&first);
    assert_eq!(json["reload_applied"]["srv6_changed"], true);
    assert_eq!(json["restart_required"]["srv6_changed"], true);
    let class = classify_config_transaction_v1(&first);
    assert!(!class.is_committable());
    assert_eq!(class.supported_sections, ["[srv6]"]);
    assert_eq!(class.restart_required_sections, ["[srv6]"]);
    let second = diff_config(&pinned, &raw_new);
    assert!(!second.srv6_runtime_change.is_live());
    assert!(second.srv6_runtime_change.srv6.is_restart_required());

    let replacement = parse(&srv6_config(
        &vrf_row(
            "blue",
            "vrf-blue",
            4300,
            "65001:4300",
            "65001:4300",
            "loc2",
            "dt46",
        ),
        &locator("loc2", "fd00:3:3::/48"),
        "fd00:222::2",
        "uplink0",
        "full",
    ))
    .unwrap();
    let diff = diff_config(&old, &replacement);
    assert!(!diff.srv6_runtime_change.is_restart_required());
    assert!(diff.srv6_runtime_change.is_live());
    assert!(classify_config_transaction_v1(&diff).is_committable());
}

#[test]
fn srv6_vrf_changes_use_table_identity_only() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let added = parse(&srv6_config(
        &format!(
            "{}{}",
            vrf_row(
                "red",
                "vrf-red",
                4200,
                "65001:4200",
                "65001:4200",
                "loc1",
                "dt46"
            ),
            vrf_row(
                "blue",
                "vrf-blue",
                4201,
                "65001:4201",
                "65001:4201",
                "loc1",
                "dt46"
            )
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let diff = diff_config(&old, &added);
    assert!(diff.srv6_runtime_change.vrfs.is_live());
    assert!(!diff.srv6_runtime_change.vrfs.is_restart_required());
    assert!(classify_config_transaction_v1(&diff).is_committable());

    // Same name, another table: identity by table makes this a removal and an
    // addition, not a pinned old table.
    let moved = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4300,
            "65001:4300",
            "65001:4300",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let diff = diff_config(&old, &moved);
    assert!(diff.srv6_runtime_change.vrfs.is_live());
    assert!(!diff.srv6_runtime_change.vrfs.is_restart_required());
    assert_eq!(diff.srv6_runtime_change.restart_sections(), [] as [&str; 0]);
    let mut pinned = moved.clone();
    assert!(!pin_srv6_runtime_fields(&mut pinned, &old).is_restart_required());
    assert_eq!(pinned.vrfs, moved.vrfs);
}

#[test]
fn srv6_table_identity_renames_by_table_and_accepts_device_move() {
    // Running A on table 10; file A on 20 and B on 10. Table 10 stays with
    // the renamed row B, while A is a new table-20 addition.
    let old_a = parse(&srv6_config(
        &vrf_row("A", "vrf-a", 10, "65001:10", "65001:10", "loc1", "dt46"),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let file = parse(&srv6_config(
        &format!(
            "{}{}",
            vrf_row("A", "vrf-b", 20, "65001:20", "65001:20", "loc1", "dt46"),
            vrf_row("B", "vrf-c", 10, "65001:10", "65001:10", "loc1", "dt46")
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let mut pinned = file.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old_a);
    assert!(change.vrfs.is_live());
    assert!(!change.vrfs.is_restart_required());
    assert_eq!(pinned.vrfs, file.vrfs);
    let table_10 = pinned.vrfs.iter().find(|vrf| vrf.table_id == 10).unwrap();
    assert_eq!(table_10.name, "B");
    assert_eq!(table_10.device, "vrf-c");
    let table_20 = pinned.vrfs.iter().find(|vrf| vrf.table_id == 20).unwrap();
    assert_eq!(table_20.name, "A");
    assert_eq!(table_20.device, "vrf-b");
    assert!(pinned.validate_structure().is_ok());

    // A running table's old device may be claimed by the addition in the
    // same candidate; the runtime serializes the release and the new claim.
    let collision = parse(&srv6_config(
        &format!(
            "{}{}",
            vrf_row("A", "vrf-a", 20, "65001:20", "65001:20", "loc1", "dt46"),
            vrf_row("B", "vrf-c", 10, "65001:10", "65001:10", "loc1", "dt46")
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let mut pinned = collision.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old_a);
    assert!(change.vrfs.is_live());
    assert!(!change.vrfs.is_restart_required());
    assert_eq!(pinned.vrfs, collision.vrfs);
    assert!(pinned.validate_structure().is_ok());
    let diff = diff_config(&old_a, &collision);
    assert!(
        diff.reload_validation_error.is_none(),
        "{:?}",
        diff.reload_validation_error
    );
    assert!(classify_config_transaction_v1(&diff).is_committable());
}

fn srv6_vrf(table: u32) -> String {
    srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            table,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    )
}

#[test]
fn srv6_table_handoff_guard_covers_fib_evpn_and_srv6() {
    let fib = "[[fib_tables]]\nname = \"edge\"\ntable_id = 5000\nmetric = 200\n";
    let evpn = r#"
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
"#;
    let with_fib = parse(&format!("{}\n{fib}", valid_toml())).unwrap();
    let with_evpn = parse(&format!("{}{evpn}", valid_toml())).unwrap();
    let with_srv6 = parse(&srv6_vrf(5000)).unwrap();

    for (old, new, owner) in [
        (&with_fib, parse(&srv6_vrf(5000)).unwrap(), "[[fib_tables]]"),
        (
            &with_evpn,
            parse(&srv6_vrf(5000)).unwrap(),
            "[[evpn_ip_vrfs]]",
        ),
    ] {
        let diff = diff_config(old, &new);
        let error = diff
            .reload_validation_error
            .expect("running owner blocks handoff");
        assert!(error.contains(owner), "{owner}: {error}");
        assert!(error.contains("in one reload"), "{error}");
    }
    let fib_only = parse(&format!("{}\n{fib}", valid_toml())).unwrap();
    let evpn_only = parse(&format!("{}{evpn}", valid_toml())).unwrap();
    for (new, owner) in [(&fib_only, "[[vrfs]]"), (&evpn_only, "[[vrfs]]")] {
        let diff = crate::config::diff_config_running(
            &with_srv6,
            new,
            crate::config::EvpnActors::of(new),
            |_, _| false,
        );
        let error = diff
            .reload_validation_error
            .expect("running SRv6 owner blocks handoff");
        assert!(error.contains(owner), "{owner}: {error}");
        assert!(error.contains("in one reload"), "{error}");
    }
    let diff = diff_config(&with_srv6, &fib_only);
    let error = diff
        .reload_validation_error
        .expect("running SRv6 owner blocks FIB");
    assert!(error.contains("[[vrfs]]"), "{error}");
    assert!(error.contains("in one reload"), "{error}");

    let diff = crate::config::diff_config_running(
        &with_fib,
        &evpn_only,
        crate::config::EvpnActors::of(&evpn_only),
        |_, _| false,
    );
    let error = diff
        .reload_validation_error
        .expect("running FIB owner blocks EVPN");
    assert!(error.contains("[[fib_tables]]"), "{error}");
    assert!(error.contains("in one reload"), "{error}");
}

#[test]
fn srv6_removed_locator_used_by_a_kept_vrf_is_rejected() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let without_locator = raw(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        "",
        "fd00:111::1",
        "lo",
        "reduced",
    ));
    let mut pinned = without_locator.clone();
    let change = pin_srv6_runtime_fields(&mut pinned, &old);
    assert!(change.srv6_locators.is_live());
    assert!(!change.is_restart_required());
    assert_eq!(pinned.srv6_locators, without_locator.srv6_locators);
    let error = pinned.validate_structure().unwrap_err().to_string();
    assert!(error.contains("locator \"loc1\""), "{error}");
    let diff = diff_config(&old, &without_locator);
    let error = diff
        .reload_validation_error
        .expect("an unresolved locator is rejected");
    assert!(error.contains("locator \"loc1\""), "{error}");

    let with_new_vrf = raw(&srv6_config(
        &format!(
            "{}{}",
            vrf_row(
                "red",
                "vrf-red",
                4200,
                "65001:4200",
                "65001:4200",
                "loc1",
                "dt46"
            ),
            vrf_row(
                "blue",
                "vrf-blue",
                4201,
                "65001:4201",
                "65001:4201",
                "loc1",
                "dt46"
            )
        ),
        "",
        "fd00:111::1",
        "lo",
        "reduced",
    ));
    let diff = diff_config(&old, &with_new_vrf);
    let error = diff
        .reload_validation_error
        .expect("an unresolved locator is rejected");
    assert!(error.contains("locator \"loc1\""), "{error}");
}

#[test]
fn srv6_table_guard_sees_a_running_owner_that_waits_for_restart() {
    let evpn = r#"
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
"#;
    let old = parse(&format!("{}{evpn}", valid_toml())).unwrap();
    let changed = evpn.replace("table_id = 5000", "table_id = 5002");
    let new = parse(&format!("{}{changed}", srv6_vrf(5000))).unwrap();
    let error = fib_table_handoff_error(&new, &old).expect("old owner still blocks the table");
    assert!(error.contains("[[evpn_ip_vrfs]]"), "{error}");
    assert!(error.contains("in one reload"), "{error}");
}
#[test]
fn srv6_transactions_are_one_family_and_reject_mixed_edits() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let mut live_toml = srv6_config(
        &format!(
            "{}{}",
            vrf_row(
                "red",
                "vrf-red",
                4200,
                "65001:4900",
                "65001:4900",
                "loc1",
                "dt46"
            ),
            vrf_row(
                "blue",
                "vrf-blue",
                4201,
                "65001:4201",
                "65001:4201",
                "loc1",
                "dt46"
            )
        ),
        &format!(
            "{}{}",
            locator("loc1", "fd00:1:1::/48"),
            locator("loc2", "fd00:2:2::/48")
        ),
        "fd00:111::1",
        "lo",
        "full",
    );
    let live = parse(&live_toml).unwrap();
    let diff = diff_config(&old, &live);
    let class = classify_config_transaction_v1(&diff);
    assert!(class.is_committable());
    assert_eq!(
        class.supported_sections,
        ["[[vrfs]]", "[srv6]", "[[srv6_locators]]"]
    );

    live_toml = live_toml.replace("description = \"peer-1\"", "description = \"peer-2\"");
    let mixed = parse(&live_toml).unwrap();
    let diff = diff_config(&old, &mixed);
    let class = classify_config_transaction_v1(&diff);
    assert!(!class.is_committable());
    assert!(
        class
            .unsupported_sections
            .contains(&"mixed transaction families".to_string())
    );
}

#[test]
fn srv6_traffic_loss_lines_name_vrfs_for_device_behavior_and_source_changes() {
    let old = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let locator_only = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-red",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "dt46",
        ),
        &locator("loc1", "fd00:2:2::/48"),
        "fd00:111::1",
        "lo",
        "reduced",
    ))
    .unwrap();
    let diff = diff_config(&old, &locator_only);
    assert!(
        diff.srv6_traffic_loss.is_empty(),
        "{:?}",
        diff.srv6_traffic_loss
    );
    assert!(!format_config_diff(&diff).contains("loses traffic"));

    let changed = parse(&srv6_config(
        &vrf_row(
            "red",
            "vrf-blue",
            4200,
            "65001:4200",
            "65001:4200",
            "loc1",
            "per_family",
        ),
        &locator("loc1", "fd00:1:1::/48"),
        "fd00:222::2",
        "lo",
        "reduced",
    ))
    .unwrap();
    let diff = diff_config(&old, &changed);
    let expected = "SRv6 VRF \"red\" (table 4200) loses traffic: device \"vrf-red\" -> \"vrf-blue\"; sid_behavior dt46 -> per_family; source_address \"fd00:111::1\" -> \"fd00:222::2\".";
    assert_eq!(diff.srv6_traffic_loss, vec![expected.to_string()]);
    let text = format_config_diff(&diff);
    assert!(text.contains(expected), "{text}");
    let json = config_diff_json_value(&diff);
    assert_eq!(json["srv6_traffic_loss"][0], expected);

    let rollback = diff_config(&changed, &old);
    assert!(classify_config_transaction_v1(&rollback).is_committable());
    let reversed = "SRv6 VRF \"red\" (table 4200) loses traffic: device \"vrf-blue\" -> \"vrf-red\"; sid_behavior per_family -> dt46; source_address \"fd00:222::2\" -> \"fd00:111::1\".";
    assert_eq!(rollback.srv6_traffic_loss, vec![reversed.to_string()]);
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
            "requires block_len 32 for /48",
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

#[test]
fn srv6_refuses_a_new_neighbor_even_with_its_own_catalog() {
    let base = supported_srv6_config(&supported_vrf_toml("red", "vrf-red", 4200, ""));
    let old = parse(&base).unwrap();
    for extra in [
        "",
        r#"peer_group = "customers"
[peer_groups.customers]
import_policy_chain = ["customers-in"]
[policy.definitions.customers-in]
default_action = "permit""#,
    ] {
        let candidate =
            format!("{base}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n{extra}");
        let neighbor = parse(&candidate).unwrap();
        let diff = diff_config(&old, &neighbor);
        let class = classify_config_transaction_v1(&diff);
        assert!(class.is_committable() || class.new_neighbor_catalog(&diff, &neighbor));
        let mixed = parse(&candidate.replace(
            "export_route_targets = [\"65001:4200\"]",
            "export_route_targets = [\"65001:4900\"]",
        ))
        .unwrap();
        let diff = diff_config(&old, &mixed);
        assert!(diff.srv6_runtime_change.vrfs.is_live());
        let class = classify_config_transaction_v1(&diff);
        assert_eq!(class.unsupported_sections, ["mixed transaction families"]);
        assert!(!class.new_neighbor_catalog(&diff, &mixed));
        let note = crate::config::mixed_transaction_note(&diff, &class.unsupported_sections);
        assert!(
            note.contains("10.0.0.3 (added)")
                && note.contains("[[vrfs]]")
                && note.contains("separately"),
            "{note}"
        );
    }
}

/// One generation takes a chain edit with a neighbor. Each of these sections
/// has an owner outside it, so the plan refuses the mix and names the reason.
#[test]
fn transaction_refuses_a_generation_with_a_section_it_does_not_own() {
    let policy = "\n[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let fib = "[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 20\n\
               families = [\"ipv4_unicast\"]\n";
    let base = format!("{}{policy}\n{fib}", supported_srv6_config(""));
    let old = parse(&base).unwrap();
    let vrf = supported_vrf_toml("red", "vrf-red", 4200, "");
    let range = "[peer_groups.edge]\n[[dynamic_neighbors]]\nprefix = \"10.9.0.0/16\"\n\
                 peer_group = \"edge\"\nremote_asn = 65009\n";
    let bmp = "[bmp]\n[[bmp.collectors]]\naddress = \"192.0.2.20:5000\"\n";
    for (section, text) in [
        ("none", ""),
        ("[[vrfs]]", vrf.as_str()),
        ("[[fib_tables]]", ""),
        ("[[dynamic_neighbors]]", range),
        ("[bmp]", bmp),
    ] {
        let mut new = parse(&format!("{base}\n{text}")).unwrap();
        if section == "[[fib_tables]]" {
            new.fib_tables[0].metric += 1;
        }
        new.neighbors[0].import_policy_chain = vec!["deny-all".to_string()];
        let diff = diff_config(&old, &new);
        let mut class = classify_config_transaction_v1(&diff);
        let admitted = class.admit_generation(&diff);
        assert_eq!(admitted, section == "none", "{section}: {class:?}");
        if !admitted {
            assert!(
                (class.unsupported_sections.iter())
                    .any(|reason| reason == "mixed transaction families"),
                "{section}: {class:?}"
            );
            let note = crate::config::mixed_transaction_note(&diff, &class.unsupported_sections);
            assert!(note.contains("Every other section needs its own"), "{note}");
        }
    }
}
