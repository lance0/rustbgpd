use super::*;

#[test]
fn evpn_instances_default_empty() {
    // No `[[evpn_instances]]` block ⇒ empty list, valid config (RR mode).
    let config = parse(valid_toml()).unwrap();
    assert_eq!(config.evpn_instances.len(), 0);
    assert_eq!(config.resolve_evpn_instances().unwrap().len(), 0);
}

#[test]
fn evpn_instance_minimal_parses() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let config = parse(&toml).unwrap();
    assert_eq!(config.evpn_instances.len(), 1);
    let table = config.resolve_evpn_instances().unwrap();
    assert_eq!(table.len(), 1);
    let inst = table.sorted()[0];
    assert_eq!(inst.id.as_u32(), 100);
    assert_eq!(inst.route_targets.len(), 1);
    assert!(!inst.advertise_svi_mac);
    assert!(inst.bridge.is_none());
}

#[test]
fn evpn_instance_auto_derives_route_target() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
auto_derive_route_target = true
local_vtep_ip = "10.0.0.100"
"#,
    );
    let config = parse(&toml).unwrap();
    let table = config.resolve_evpn_instances().unwrap();
    let inst = table.sorted()[0];
    assert_eq!(
        inst.route_targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["65000:268435556"]
    );
}

#[test]
fn evpn_instance_auto_derives_and_preserves_explicit_route_targets() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100", "65000:268435556"]
auto_derive_route_target = true
local_vtep_ip = "10.0.0.100"
"#,
    );
    let config = parse(&toml).unwrap();
    let table = config.resolve_evpn_instances().unwrap();
    let inst = table.sorted()[0];
    assert_eq!(
        inst.route_targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        vec!["65000:100", "65000:268435556"],
        "explicit RTs are preserved and the derived RT is deduped"
    );
}

#[test]
fn evpn_instance_auto_derive_rejects_four_octet_asn() {
    let toml = r#"
[global]
asn = 4200000000
router_id = "10.0.0.100"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
auto_derive_route_target = true
local_vtep_ip = "10.0.0.100"
"#;
    let err = parse(toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("auto_derive_route_target")
            && msg.contains("2-octet AS")
            && msg.contains("route_targets manually"),
        "msg must explain the 4-octet ASN limitation: {msg}"
    );
}

#[test]
fn evpn_instance_full_parses() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200", "65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br200"
bridge_vlan = 20
advertise_svi_mac = true
"#,
    );
    let config = parse(&toml).unwrap();
    let table = config.resolve_evpn_instances().unwrap();
    let inst = table.sorted()[0];
    assert_eq!(inst.id.as_u32(), 200);
    assert_eq!(inst.bridge.as_deref(), Some("br200"));
    assert_eq!(inst.bridge_vlan.unwrap().as_u32(), 20);
    assert!(inst.advertise_svi_mac);
    // RTs are sorted/deduped on construction.
    assert_eq!(inst.route_targets.len(), 2);
}

#[test]
fn evpn_instance_rejects_invalid_kernel_bridge_names() {
    for bad in [
        "0123456789abcdef",
        "br/100",
        "br:100",
        "br 100",
        "br100 ",
        "brà1",
        ".",
        "..",
    ] {
        let toml = evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
bridge = {bad:?}
"#
        ));
        let err = parse(&toml).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidEvpnInstance { .. }),
            "expected InvalidEvpnInstance for bridge {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn evpn_instance_accepts_non_managed_charset_bridge_names() {
    for ok in ["br+100", "br@100", "0123456789abcde", "br\u{2003}1"] {
        let toml = evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
bridge = "{ok}"
"#
        ));
        let config = parse(&toml).unwrap_or_else(|e| panic!("expected {ok:?} to parse: {e}"));
        let table = config.resolve_evpn_instances().unwrap();
        assert_eq!(table.sorted()[0].bridge.as_deref(), Some(ok));
    }
}

#[test]
fn evpn_instance_rejects_unknown_field() {
    // `deny_unknown_fields` — typos must surface, not silently drop.
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
oops_typo = true
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::Parse(_)),
        "expected toml parse error, got {err}"
    );
}

#[test]
fn evpn_instance_rejects_zero_vni() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 0
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "expected InvalidEvpnInstance, got {msg}",
    );
    assert!(msg.contains("VNI 0"), "msg must explain why: {msg}");
}

#[test]
fn evpn_instance_rejects_overflow_vni() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 16777216
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    assert!(err.to_string().contains("24-bit"));
}

#[test]
fn evpn_instance_accepts_max_vni() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 16777215
rd = "10.0.0.100:1"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    parse(&toml).unwrap();
}

#[test]
fn evpn_instance_rejects_invalid_rd() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "not-a-real-rd"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    assert!(err.to_string().contains("rd"));
}

#[test]
fn evpn_instance_rejects_empty_route_targets() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = []
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {msg}"
    );
    assert!(msg.contains("route_targets"));
}

#[test]
fn evpn_instance_rejects_missing_route_targets_without_auto_derive() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {msg}"
    );
    assert!(msg.contains("route_targets"));
}

#[test]
fn evpn_instance_rejects_invalid_route_target() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["not-an-rt"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    assert!(err.to_string().contains("route_target"));
}

#[test]
fn evpn_instance_rejects_non_unicast_vtep_ip() {
    for bad in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "::", "::1"] {
        let toml = evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "{bad}"
"#
        ));
        let err = parse(&toml).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidEvpnInstance { .. }),
            "expected InvalidEvpnInstance for {bad}, got {err}",
        );
    }
}

#[test]
fn evpn_instance_rejects_unparseable_vtep_ip() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "not-an-ip"
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    assert!(err.to_string().contains("local_vtep_ip"));
}

#[test]
fn evpn_instance_rejects_empty_bridge() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "   "
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    assert!(err.to_string().contains("bridge"));
}

#[test]
fn evpn_instance_bridge_vlan_accepts_bounds() {
    for vlan in [1, 4094] {
        let toml = evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = {vlan}
rd = "10.0.0.100:{vlan}"
route_targets = ["65000:{vlan}"]
local_vtep_ip = "10.0.0.100"
bridge = "br{vlan}"
bridge_vlan = {vlan}
"#
        ));
        let config = parse(&toml).unwrap();
        let table = config.resolve_evpn_instances().unwrap();
        let inst = table.get(EvpnInstanceId::new(vlan).unwrap()).unwrap();
        let bridge = format!("br{vlan}");
        assert_eq!(inst.bridge.as_deref(), Some(bridge.as_str()));
        assert_eq!(inst.bridge_vlan.unwrap().as_u32(), vlan);
    }
}

#[test]
fn evpn_instance_bridge_vlan_requires_bridge() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge_vlan = 10
"#,
    );
    let err = parse(&toml).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    assert!(
        err.to_string().contains("bridge_vlan requires bridge"),
        "got {err}"
    );
}

#[test]
fn evpn_instance_bridge_vlan_rejects_out_of_range() {
    for bad in [0, 4095, 70_000] {
        let toml = evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
bridge_vlan = {bad}
"#
        ));
        let err = parse(&toml).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidEvpnInstance { .. }),
            "expected InvalidEvpnInstance for bridge_vlan={bad}, got {err}"
        );
        assert!(
            err.to_string().contains("bridge_vlan must be in 1..=4094"),
            "unexpected message for bridge_vlan={bad}: {err}"
        );
    }
}

#[test]
fn evpn_instance_rejects_duplicate_vni() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 100
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {msg}"
    );
    assert!(msg.contains("duplicate VNI"), "msg: {msg}");
}

#[test]
fn evpn_instance_rejects_duplicate_rd() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:100"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {msg}"
    );
    assert!(msg.contains("duplicate route distinguisher"), "msg: {msg}");
}

#[test]
fn evpn_instances_resolve_in_declaration_order_for_first_error() {
    // First entry is fine; second has a bad RT. The error should
    // identify the second entry, not the first.
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["bad-rt"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("vni 200"), "msg: {msg}");
}

#[test]
fn evpn_instance_multiple_distinct_instances_resolve_cleanly() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 300
rd = "10.0.0.100:300"
route_targets = ["65000:300", "65000:301"]
local_vtep_ip = "10.0.0.100"
bridge = "br300"
advertise_svi_mac = true
"#,
    );
    let config = parse(&toml).unwrap();
    let table = config.resolve_evpn_instances().unwrap();
    assert_eq!(table.len(), 3);
    let sorted: Vec<u32> = table.sorted().iter().map(|i| i.id.as_u32()).collect();
    assert_eq!(sorted, vec![100, 200, 300]);

    // Spot-check display shape on the most-loaded entry.
    let inst300 = table.get(EvpnInstanceId::new(300).unwrap()).unwrap();
    let s = inst300.to_string();
    assert!(
        s.contains("vni=300")
            && s.contains("rd=10.0.0.100:300")
            && s.contains("bridge=br300")
            && s.contains("advertise-svi-mac"),
        "display surface broke: {s}",
    );
}

#[test]
fn evpn_runtime_diff_uses_only_the_domain_plan_shape_classifier() {
    let source = include_str!("../mod.rs");
    assert_eq!(
        source.matches("validate_supported_plan_shape(").count(),
        1,
        "config diff must contain exactly one domain classifier call"
    );
    assert!(
        source.contains("validate_supported_plan_shape(&current, &candidate, &plan).is_ok()"),
        "config diff must classify the exact generated plan directly"
    );
    let helpers: Vec<_> = source
        .lines()
        .map(|line| line.strip_prefix("pub(crate) ").unwrap_or(line))
        .filter_map(|line| line.strip_prefix("fn evpn_runtime_"))
        .map(|signature| signature.split(['(', '<']).next().unwrap())
        .collect();
    assert_eq!(
        helpers,
        [
            "config_changed",
            "model_from_config",
            "candidate_from_config",
        ],
        "a config-local EVPN plan-shape ladder must not return"
    );
    assert!(
        !source.contains("EvpnRuntimePlan"),
        "config diff must not retain the plan type used by the deleted ladder"
    );
}

/// A reload keeps the running ASN, so an ASN edit does not change the route
/// targets that it derives.
#[test]
fn evpn_diff_beside_an_asn_edit_derives_route_targets_from_the_running_asn() {
    let ip_vrf = r#"
[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
auto_derive_route_target = true
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
table_id = 5000
l3vxlan_device = "vni5000"
"#;
    let instance = r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#;
    let started = format!(
        "{ip_vrf}{}",
        instance.replace("100\"", "200\"").replace("= 100", "= 200")
    );
    let old = parse(&evpn_toml_with(&started)).unwrap();
    let mut new = parse(&evpn_toml_with(&format!("{started}{instance}"))).unwrap();
    new.global.asn = old.global.asn + 1;
    let diff = diff_config(&old, &new);
    assert!(diff.global_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
}

#[test]
fn evpn_instance_single_add_diff_marks_reload_applied_if_its_actors_run() {
    let without_evi = parse(&evpn_toml_with("")).unwrap();
    let with_evi = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();

    // The daemon started without EVPN: no actor can take the first L2VNI.
    let first = diff_config(&without_evi, &with_evi);
    assert_eq!(
        first.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::RestartRequired
    );
    assert!(!first.has_reload_applied_changes());
    assert!(first.has_restart_required_changes());
    let json = config_diff_json_value(&first);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], true);
    let text = format_config_diff(&first);
    assert!(!text.contains("hot-applied"), "{text}");
    assert!(text.contains("the first L2VNI"), "{text}");

    // It started with one, which a reload has deleted since: they still run.
    let actors = EvpnActors::of(&with_evi);
    let added = diff_config_running(&without_evi, &with_evi, actors, |_, _| false);
    assert!(added.evpn_instances_changed);
    assert_eq!(
        added.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(added.has_reload_applied_changes());
    assert!(!added.has_restart_required_changes());

    let removed = diff_config(&with_evi, &without_evi);
    assert!(removed.evpn_instances_changed);
    assert_eq!(
        removed.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(removed.has_reload_applied_changes());
    assert!(!removed.has_restart_required_changes());

    let json = config_diff_json_value(&added);
    assert_eq!(json["evpn_runtime_change_class"], "reload_applied");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["reload_applied"]["evpn_instances_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
    let text = format_config_diff(&added);
    assert!(
        text.contains("EVPN runtime model hot-applied through the ADR-0063 coordinator"),
        "expected EVPN runtime reload-applied text, got:\n{text}"
    );
    assert!(
        !text.contains("[[evpn_instances]] changed"),
        "supported EVPN runtime shape must not be listed as restart-required:\n{text}"
    );

    // No-op: same config on both sides ⇒ not flagged.
    let same = diff_config(&with_evi, &with_evi);
    assert!(!same.evpn_instances_changed);
    assert_eq!(
        same.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::Unchanged
    );
}

#[test]
fn evpn_missing_actors_stage_restart_beside_an_independent_live_edit() {
    let neighbor = |hold: u32| {
        format!("\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nhold_time = {hold}\n")
    };
    let vni = |vni: u32| {
        format!(
            "[[evpn_instances]]\nvni = {vni}\nrd = \"65000:{vni}\"\n\
             route_targets = [\"65000:{vni}\"]\nlocal_vtep_ip = \"10.0.0.1\"\n"
        )
    };

    // The daemon started without actors: the live neighbor edit still applies
    // beside the EVPN edit that waits for a restart.
    let without_evi = parse(&evpn_toml_with(&neighbor(90))).unwrap();
    let mixed_missing = parse(&evpn_toml_with(&format!("{}{}", neighbor(45), vni(100)))).unwrap();
    let missing = diff_config(&without_evi, &mixed_missing);
    assert!(missing.evpn_actor_missing);
    assert_eq!(
        missing.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::RestartRequired
    );
    assert!(!missing.neighbors.changed.is_empty());
    assert!(
        missing.has_reload_applied_changes(),
        "the independent neighbor edit must still apply"
    );
    assert!(missing.has_restart_required_changes());
    assert_eq!(
        missing.sighup_route,
        SighupReloadRoute::Generation,
        "a restart-required EVPN edit must not reject the live neighbor edit"
    );
    let text = format_config_diff(&missing);
    assert!(text.contains("Reload-applied changes:"), "{text}");
    assert!(text.contains("[[evpn_instances]] changed"), "{text}");
    assert!(text.contains("the first L2VNI"), "{text}");

    // Started with L2VNI 200: the actors exist, so adding another L2VNI is
    // hot-applied. It cannot share a reload with a neighbor edit, and alone it
    // takes the sequential route.
    let started = parse(&evpn_toml_with(&format!("{}{}", neighbor(90), vni(200)))).unwrap();
    let mixed_with_actors = parse(&evpn_toml_with(&format!(
        "{}{}{}",
        neighbor(45),
        vni(200),
        vni(100)
    )))
    .unwrap();
    let with_actors = diff_config(&started, &mixed_with_actors);
    assert!(!with_actors.evpn_actor_missing);
    assert_eq!(
        with_actors.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(matches!(
        &with_actors.sighup_route,
        SighupReloadRoute::Rejected { reasons }
            if reasons.iter().any(|reason| reason == "EVPN runtime tables")
    ));
    assert!(!with_actors.has_reload_applied_changes());

    let alone_candidate = parse(&evpn_toml_with(&format!(
        "{}{}{}",
        neighbor(90),
        vni(200),
        vni(100)
    )))
    .unwrap();
    let alone = diff_config(&started, &alone_candidate);
    assert_eq!(
        alone.sighup_route,
        SighupReloadRoute::Sequential {
            reasons: Vec::new()
        }
    );
}

#[test]
fn evpn_instance_reordering_is_not_a_change() {
    let row = |vni: u32| {
        format!(
            "[[evpn_instances]]\nvni = {vni}\nrd = \"10.0.0.100:{vni}\"\n\
             route_targets = [\"65000:{vni}\"]\nlocal_vtep_ip = \"10.0.0.100\"\n"
        )
    };
    let old = parse(&evpn_toml_with(&format!("{}{}", row(100), row(200)))).unwrap();
    let new = parse(&evpn_toml_with(&format!("{}{}", row(200), row(100)))).unwrap();
    let diff = diff_config(&old, &new);
    assert!(!diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::Unchanged
    );
    assert!(!diff.has_any_changes());
}

#[test]
fn evpn_instance_standalone_swap_diff_marks_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(json["evpn_runtime_change_class"], "reload_applied");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_bridge_vlan_redefine_marks_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
bridge = "br100"
bridge_vlan = 10
"#,
    ))
    .unwrap();

    let diff = diff_config(&old, &new);
    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
}

#[test]
fn evpn_instance_swap_with_es_member_delete_decomposes_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 300
rd = "10.0.0.100:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    assert!(diff.ethernet_segments_changed);
    // #268: the ES-member delete decomposes into an atomic-teardown step
    // (L2VNI 100 + its ES) followed by the L2VNI 300 add step.
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadAppliedDecomposed { steps: 2 }
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
}

#[test]
fn evpn_instance_add_existing_es_member_expansion_marks_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100, 200]
originator_ip = "10.0.0.100"
"#,
    ))
    .unwrap();

    let diff = diff_config(&old, &new);
    assert!(diff.evpn_instances_changed);
    assert!(diff.ethernet_segments_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let class = classify_config_transaction_v1(&diff);
    assert!(class.restart_required_sections.is_empty(), "{class:?}");
    let json = config_diff_json_value(&diff);
    assert_eq!(json["evpn_runtime_change_class"], "reload_applied");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_add_existing_es_field_change_decomposes_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100, 200]
originator_ip = "10.0.0.101"
"#,
    ))
    .unwrap();

    let diff = diff_config(&old, &new);
    assert!(diff.evpn_instances_changed);
    assert!(diff.ethernet_segments_changed);
    // #268: the ES field change + add-only build-up decomposes into an ES
    // redefine step followed by the add step, each its own generation.
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadAppliedDecomposed { steps: 2 }
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
}

#[test]
fn evpn_instance_swap_with_ip_vrf_link_marks_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 300
rd = "10.0.0.100:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(json["evpn_runtime_change_class"], "reload_applied");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_mixed_redefine_swap_with_ip_vrf_link_marks_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 300
rd = "10.0.0.100:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(json["evpn_runtime_change_class"], "reload_applied");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_multi_redefine_marks_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:222"
route_targets = ["65000:222"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(json["evpn_runtime_change_class"], "reload_applied");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_multi_redefine_relink_decomposes_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:222"
route_targets = ["65000:222"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    // #268: decomposes into a batch L2VNI redefine step and a pure relink step.
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadAppliedDecomposed { steps: 2 }
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(
        json["evpn_runtime_change_class"]["reload_applied_decomposed"]["steps"],
        2
    );
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_mixed_redefine_relink_decomposes_reload_applied() {
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:111"
route_targets = ["65000:111"]
local_vtep_ip = "10.0.0.100"

[[evpn_instances]]
vni = 300
rd = "10.0.0.100:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    // #268: decomposes into deletes, L2VNI redefine, relink, and add steps.
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadAppliedDecomposed { steps: 4 }
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(
        json["evpn_runtime_change_class"]["reload_applied_decomposed"]["steps"],
        4
    );
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], true);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], false);
}

#[test]
fn evpn_instance_linked_swap_with_ip_vrf_identity_change_stays_restart_required() {
    // A linked L2VNI swap hot-applies, but only when the referenced IP-VRF
    // *row* is unchanged. Pin the boundary this slice moved: a swap that also
    // flips an IP-VRF identity field (here table_id) must fail closed to
    // restart-required, never riding the reload-applied swap path.
    let old = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "10.0.0.100:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#,
    ))
    .unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "10.0.0.100:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 300
rd = "10.0.0.100:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.100"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.100:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5001
"#,
    ))
    .unwrap();
    let diff = diff_config(&old, &new);

    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::RestartRequired
    );
    assert!(!diff.has_reload_applied_changes());
    assert!(diff.has_restart_required_changes());
    let json = config_diff_json_value(&diff);
    assert_eq!(json["evpn_runtime_change_class"], "restart_required");
    assert_eq!(json["reload_applied"]["evpn_runtime_changed"], false);
    assert_eq!(json["restart_required"]["evpn_instances_changed"], true);
}

#[test]
fn evpn_instance_ipv6_vtep_accepted() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "2001:db8::1"
"#,
    );
    let config = parse(&toml).unwrap();
    let table = config.resolve_evpn_instances().unwrap();
    let inst = table.get(EvpnInstanceId::new(100).unwrap()).unwrap();
    assert_eq!(
        inst.local_vtep_ip,
        std::net::IpAddr::V6("2001:db8::1".parse().unwrap())
    );
}

// ---------------------------------------------------------------------------
// ADR-0056 — sticky_macs schema. Validates parse, dedupe, and the
// restart-required diff path.
// ---------------------------------------------------------------------------

#[test]
fn evpn_sticky_macs_default_empty() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let table = parse(&toml).unwrap().resolve_evpn_instances().unwrap();
    let inst = table.get(EvpnInstanceId::new(100).unwrap()).unwrap();
    assert!(inst.sticky_macs.is_empty());
}

#[test]
fn evpn_sticky_macs_round_trip() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
sticky_macs = ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]
"#,
    );
    let table = parse(&toml).unwrap().resolve_evpn_instances().unwrap();
    let inst = table.get(EvpnInstanceId::new(100).unwrap()).unwrap();
    assert_eq!(inst.sticky_macs.len(), 2);
    let want_a = rustbgpd_wire::MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    let want_b = rustbgpd_wire::MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
    assert!(inst.sticky_macs.contains(&want_a));
    assert!(inst.sticky_macs.contains(&want_b));
}

#[test]
fn evpn_sticky_macs_rejects_malformed() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
sticky_macs = ["not-a-mac"]
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "expected InvalidEvpnInstance, got {msg}"
    );
    assert!(msg.contains("sticky_mac"), "msg must explain why: {msg}");
}

#[test]
fn evpn_sticky_macs_rejects_duplicate_within_instance() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
sticky_macs = ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01"]
"#,
    );
    let err = parse(&toml).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "expected InvalidEvpnInstance, got {msg}"
    );
    assert!(
        msg.to_lowercase().contains("duplicate"),
        "msg must call out duplicate: {msg}"
    );
}

#[test]
fn evpn_sticky_macs_diff_marks_reload_applied() {
    // Adding sticky_macs to an existing instance is a single L2VNI
    // redefine. The ADR-0063 runtime coordinator can reconfigure that
    // shape live, so `--diff` must not leave it in the old
    // restart-required bucket.
    let base = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let with_sticky = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
sticky_macs = ["aa:bb:cc:dd:ee:01"]
"#,
    );
    let old = parse(&base).unwrap();
    let new = parse(&with_sticky).unwrap();
    let diff = diff_config(&old, &new);
    assert!(
        diff.evpn_instances_changed,
        "adding sticky_macs must flip evpn_instances_changed"
    );
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
}

// ---------------------------------------------------------------------------
// RFC 7432 §15.1 — duplicate MAC detection / local suppression schema.
// ---------------------------------------------------------------------------

#[test]
fn evpn_duplicate_mac_detection_defaults_detect_only() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let table = parse(&toml).unwrap().resolve_evpn_instances().unwrap();
    let inst = table.get(EvpnInstanceId::new(100).unwrap()).unwrap();
    assert_eq!(
        inst.duplicate_mac_detection.action,
        rustbgpd_evpn::DuplicateMacAction::DetectOnly
    );
    assert_eq!(
        inst.duplicate_mac_detection.window,
        std::time::Duration::from_mins(3)
    );
    assert_eq!(inst.duplicate_mac_detection.threshold, 5);
    assert_eq!(
        inst.duplicate_mac_detection.recovery,
        std::time::Duration::from_mins(9)
    );
}

#[test]
fn evpn_duplicate_mac_detection_round_trip_suppress_local() {
    let toml = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
duplicate_mac_detection = { action = "suppress_local", window_seconds = 30, threshold = 2, recovery_seconds = 90 }
"#,
    );
    let table = parse(&toml).unwrap().resolve_evpn_instances().unwrap();
    let inst = table.get(EvpnInstanceId::new(100).unwrap()).unwrap();
    assert_eq!(
        inst.duplicate_mac_detection.action,
        rustbgpd_evpn::DuplicateMacAction::SuppressLocal
    );
    assert_eq!(
        inst.duplicate_mac_detection.window,
        std::time::Duration::from_secs(30)
    );
    assert_eq!(inst.duplicate_mac_detection.threshold, 2);
    assert_eq!(
        inst.duplicate_mac_detection.recovery,
        std::time::Duration::from_secs(90)
    );
}

/// The published schema bounds and the daemon validator must agree: each
/// bound is accepted, and the value just outside it is rejected by both.
#[test]
fn evpn_duplicate_mac_detection_schema_bounds_match_validation() {
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let properties = &schema["$defs"]["EvpnDuplicateMacDetectionConfig"]["properties"];
    let mac_toml = |field: &str, value: u64| {
        evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
duplicate_mac_detection = {{ {field} = {value} }}
"#
        ))
    };
    for (field, min, max) in [
        ("window_seconds", 1, None),
        ("threshold", 1, None),
        ("recovery_seconds", 1, Some(31_536_000_u64)),
    ] {
        assert_eq!(properties[field]["minimum"], min, "{field} schema minimum");
        if let Some(max) = max {
            assert_eq!(properties[field]["maximum"], max, "{field} schema maximum");
        } else {
            assert!(
                properties[field].get("maximum").is_none(),
                "{field} has no validator maximum, so the schema must not publish one"
            );
        }

        let mut rejected = vec![min - 1];
        let mut accepted = vec![min];
        if let Some(max) = max {
            rejected.push(max + 1);
            accepted.push(max);
        }
        for value in rejected {
            let err = parse(&mac_toml(field, value)).unwrap_err();
            let msg = err.to_string();
            assert!(
                matches!(err, ConfigError::InvalidEvpnInstance { .. }),
                "expected InvalidEvpnInstance for {field} = {value}, got {msg}"
            );
            assert!(msg.contains(field), "message should name {field}: {msg}");
        }
        for value in accepted {
            parse(&mac_toml(field, value))
                .unwrap_or_else(|e| panic!("{field} = {value} is inside the schema bounds: {e}"));
        }
    }
}

#[test]
fn evpn_duplicate_mac_detection_diff_marks_reload_applied() {
    let base = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let suppress = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
duplicate_mac_detection = { action = "suppress_local" }
"#,
    );
    let old = parse(&base).unwrap();
    let new = parse(&suppress).unwrap();
    let diff = diff_config(&old, &new);
    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
}

#[test]
fn apply_bum_enforcement_default_is_true() {
    // Pinned by the v0.23.0 production-default flip after the
    // Gate 8b 24h MAC-churn soak (2026-05-16, postmortem
    // `docs/soaks/soak-gate8b-mac-churn-24h.md`) and the M37
    // local-origination 24h soak (2026-05-19, postmortem
    // `docs/soaks/soak-m37-local-origination-churn-24h.md`) both passed
    // clean. If this regresses to `false` without a deliberate
    // schema change, the production posture has silently rolled back.
    let config = parse(valid_toml()).unwrap();
    assert!(
        config.apply_bum_enforcement,
        "apply_bum_enforcement default flipped to true in v0.23.0; \
         regression would silently restore observe-only behavior"
    );
}

#[test]
fn apply_bum_enforcement_honors_explicit_false() {
    // Operators who need the prior observe-only posture must still
    // be able to opt out explicitly after the default flip.
    let toml = format!("apply_bum_enforcement = false\n{}", valid_toml());
    let config = parse(&toml).unwrap();
    assert!(
        !config.apply_bum_enforcement,
        "explicit `apply_bum_enforcement = false` must be honored \
         after the v0.23.0 default flip"
    );
}

#[test]
fn apply_bum_enforcement_diff_marks_restart_required() {
    // Default is now true, so the diff has to be driven by an
    // explicit opt-out on the new side.
    let old = parse(valid_toml()).unwrap();
    let new_toml = format!("apply_bum_enforcement = false\n{}", valid_toml());
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    assert!(diff.apply_bum_enforcement_changed);
    assert!(diff.has_restart_required_changes());
}

#[test]
fn evpn_duplicate_ip_detection_defaults_and_reload_round_trip() {
    let base = evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    );
    let old = parse(&base).unwrap();
    let table = old.resolve_evpn_instances().unwrap();
    assert_eq!(
        table
            .get(EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .duplicate_ip_detection,
        rustbgpd_evpn::DuplicateIpConfig::default()
    );
    let enabled = format!(
        "{base}\nduplicate_ip_detection = {{ enabled = true, window_seconds = 30, threshold = 2 }}\n"
    );
    let new = parse(&enabled).unwrap();
    let round_trip: Config = toml::from_str(&toml::to_string(&new).unwrap()).unwrap();
    round_trip.validate().unwrap();
    let table = round_trip.resolve_evpn_instances().unwrap();
    assert_eq!(
        table
            .get(EvpnInstanceId::new(100).unwrap())
            .unwrap()
            .duplicate_ip_detection,
        rustbgpd_evpn::DuplicateIpConfig::new(true, std::time::Duration::from_secs(30), 2).unwrap()
    );
    let diff = diff_config(&old, &new);
    assert!(diff.evpn_instances_changed);
    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(!diff.has_restart_required_changes());
}

#[test]
fn evpn_duplicate_ip_detection_rejects_invalid_and_suppression_settings() {
    let schema: serde_json::Value = serde_json::from_str(&config_json_schema()).unwrap();
    let properties = &schema["$defs"]["EvpnDuplicateIpDetectionConfig"]["properties"];
    for field in ["window_seconds", "threshold"] {
        assert_eq!(properties[field]["minimum"], 1);
    }
    for setting in [
        "window_seconds = 0",
        "threshold = 0",
        "action = 'suppress_local'",
        "recovery_seconds = 30",
        "enabled = 'yes'",
    ] {
        let text = evpn_toml_with(&format!(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
duplicate_ip_detection = {{ {setting} }}
"#
        ));
        assert!(parse(&text).is_err(), "accepted {setting}");
    }
}

// ── ADR-0092 VLAN-aware bundle rows (LAN-65 S1: validated, then refused) ──

/// One `[[evpn_instances]]` row on `br0`; `extra` adds or overrides keys.
fn bundle_row(vni: u32, rt: &str, extra: &str) -> String {
    format!(
        r#"
[[evpn_instances]]
vni = {vni}
rd = "10.0.0.100:{vni}"
route_targets = ["{rt}"]
local_vtep_ip = "10.0.0.100"
bridge = "br0"
{extra}
"#
    )
}

fn evpn_instance_error(rows: &str) -> String {
    let err = parse(&evpn_toml_with(rows)).unwrap_err();
    assert!(
        matches!(err, ConfigError::InvalidEvpnInstance { .. }),
        "got {err}"
    );
    err.to_string()
}

/// Resolve `rows` and return each instance's `(vni, ethernet_tag)`, sorted.
fn resolved_tags(rows: &str) -> Vec<(u32, u32)> {
    parse(&evpn_toml_with(rows))
        .unwrap()
        .resolve_evpn_instances()
        .unwrap()
        .sorted()
        .into_iter()
        .map(|inst| (inst.id.as_u32(), inst.ethernet_tag.0))
        .collect()
}

#[test]
fn vlan_aware_bundle_rows_resolve_with_their_member_tags() {
    let member = |vni, tag, vlan| {
        bundle_row(
            vni,
            "65000:100",
            &format!(
                "service_interface = \"vlan_aware_bundle\"\nethernet_tag = {tag}\nbridge_vlan = {vlan}"
            ),
        )
    };
    let rows = format!("{}{}", member(10010, 10, 10), member(10020, 20, 20));
    assert_eq!(resolved_tags(&rows), vec![(10010, 10), (10020, 20)]);
    // The highest tag is valid.
    assert_eq!(
        resolved_tags(&member(10010, 16_777_215, 10)),
        vec![(10010, 16_777_215)]
    );
}

#[test]
fn vlan_aware_bundle_irb_links_members_only_to_interface_less_ip_vrfs() {
    let members = [10, 20]
        .map(|tag| {
            bundle_row(
                10000 + tag,
                "65000:100",
                &format!(
                    "service_interface = \"vlan_aware_bundle\"\nethernet_tag = {tag}\n\
                     bridge_vlan = {tag}\nip_vrf = \"blue\""
                ),
            )
        })
        .join("");
    let vrf = r#"
[[evpn_ip_vrfs]]
name = "blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.100"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "vni5000"
table_id = 5000
"#;
    let config = parse(&evpn_toml_with(&format!("{members}{vrf}"))).unwrap();
    let instances = config.resolve_evpn_instances().unwrap();
    let vrfs = config.resolve_evpn_ip_vrfs().unwrap();
    let linked: Vec<_> = vrfs
        .referenced_l2vnis("blue")
        .unwrap()
        .iter()
        .map(|vni| {
            let member = instances.get(*vni).unwrap();
            (vni.as_u32(), member.ethernet_tag.0)
        })
        .collect();
    assert_eq!(linked, vec![(10010, 10), (10020, 20)]);

    // Both full config validation and direct resolution enforce the same
    // boundary, including runtime candidates assembled from existing config.
    for mode in [
        OverlayIndexModeConfig::GatewayIp,
        OverlayIndexModeConfig::Esi,
    ] {
        let mut candidate = config.clone();
        candidate.evpn_ip_vrfs[0].overlay_index_mode = mode;
        if mode == OverlayIndexModeConfig::Esi {
            candidate.evpn_ip_vrfs[0].overlay_index_esi =
                Some("00:00:00:00:00:00:00:00:00:01".to_string());
            candidate.evpn_ip_vrfs[0].overlay_index_mac = Some("02:00:00:00:00:02".to_string());
        }
        let error = candidate.resolve_evpn_ip_vrfs().unwrap_err().to_string();
        assert!(
            error.contains(
                "vlan_aware_bundle ip_vrf \"blue\" requires overlay_index_mode = \"interface_less\""
            ),
            "{error}"
        );
    }
    let missing = parse(&evpn_toml_with(&members)).unwrap_err().to_string();
    assert!(missing.contains("does not match any declared [[evpn_ip_vrfs]]"));
}

#[test]
fn vlan_aware_bundle_row_level_rules_are_pinned() {
    let bundle = "service_interface = \"vlan_aware_bundle\"";
    for (extra, expected) in [
        (
            "ethernet_tag = 10".to_string(),
            "vni 10010: ethernet_tag requires service_interface = \"vlan_aware_bundle\"",
        ),
        (
            "service_interface = \"vlan_based\"\nethernet_tag = 10".to_string(),
            "vni 10010: ethernet_tag requires service_interface = \"vlan_aware_bundle\"",
        ),
        (
            bundle.to_string(),
            "vni 10010: service_interface = \"vlan_aware_bundle\" requires ethernet_tag",
        ),
        (
            format!("{bundle}\nethernet_tag = 0"),
            "vni 10010: ethernet_tag must be in 1..=16777215 (got 0)",
        ),
        (
            format!("{bundle}\nethernet_tag = 16777216"),
            "vni 10010: ethernet_tag must be in 1..=16777215 (got 16777216)",
        ),
        (
            format!("{bundle}\nethernet_tag = 4294967295"),
            "vni 10010: ethernet_tag must be in 1..=16777215 (got 4294967295)",
        ),
        (
            format!("{bundle}\nethernet_tag = 10\nauto_derive_route_target = true"),
            "vni 10010: auto_derive_route_target is not supported with \
             service_interface = \"vlan_aware_bundle\"; configure the bundle's shared \
             route_targets explicitly",
        ),
    ] {
        assert_eq!(
            evpn_instance_error(&bundle_row(10010, "65000:100", &extra)),
            format!("invalid EVPN instance config: {expected}"),
            "{extra}"
        );
    }
}

#[test]
fn vlan_aware_bundle_table_level_rules_are_pinned() {
    let member = |vni, rt, tag, vlan| {
        bundle_row(
            vni,
            rt,
            &format!(
                "service_interface = \"vlan_aware_bundle\"\nethernet_tag = {tag}\nbridge_vlan = {vlan}"
            ),
        )
    };
    let based = |vni, rt, vlan| bundle_row(vni, rt, &format!("bridge_vlan = {vlan}"));
    for (rows, expected) in [
        (
            member(10010, "65000:100", 10, 10) + &member(10020, "65000:100", 10, 20),
            "vni 10020: ethernet_tag 10 for route target 65000:100 is already used by vni 10010",
        ),
        (
            based(100, "65000:100", 30) + &member(10010, "65000:100", 10, 10),
            "vni 10010: route target 65000:100 is also used by vlan_based vni 100; a route \
             target cannot be shared between vlan_based and vlan_aware_bundle instances",
        ),
        (
            member(10010, "65000:100", 10, 10) + &based(100, "65000:100", 30),
            "vni 100: route target 65000:100 is also used by vlan_aware_bundle vni 10010; a \
             route target cannot be shared between vlan_based and vlan_aware_bundle instances",
        ),
        (
            based(100, "65000:1", 10) + &member(10010, "65000:100", 10, 10),
            "vni 10010: bridge \"br0\" bridge_vlan 10 is already claimed by vlan_based vni \
             100; a vlan_aware_bundle row needs its own (bridge, bridge_vlan)",
        ),
        (
            member(10010, "65000:100", 10, 10) + &member(10020, "65000:100", 20, 10),
            "vni 10020: bridge \"br0\" bridge_vlan 10 is already claimed by vlan_aware_bundle \
             vni 10010; a vlan_aware_bundle row needs its own (bridge, bridge_vlan)",
        ),
        (
            member(10010, "65000:100", 10, 10) + &member(10010, "65000:100", 20, 20),
            "duplicate VNI 10010: an EVPN instance with that VNI is already installed \
             (existing rd=10.0.0.100:10010)",
        ),
    ] {
        assert_eq!(
            evpn_instance_error(&rows),
            format!("invalid EVPN instance config: {expected}"),
            "{rows}"
        );
    }

    // Different tags under one RT, or one tag under different RTs, are a
    // valid bundle shape.
    for (rows, tags) in [
        (
            member(10010, "65000:100", 10, 10) + &member(10020, "65000:100", 20, 20),
            vec![(10010, 10), (10020, 20)],
        ),
        (
            member(10010, "65000:100", 10, 10) + &member(10020, "65000:200", 10, 20),
            vec![(10010, 10), (10020, 10)],
        ),
    ] {
        assert_eq!(resolved_tags(&rows), tags, "{rows}");
    }
}

/// The duplicate `(bridge, bridge_vlan)` rule applies only when a bundle row
/// is involved: VLAN-Based-only configurations keep their existing behavior.
#[test]
fn vlan_based_rows_may_still_share_bridge_vlan() {
    let rows = bundle_row(100, "65000:100", "bridge_vlan = 10")
        + &bundle_row(200, "65000:200", "bridge_vlan = 10");
    let table = parse(&evpn_toml_with(&rows))
        .unwrap()
        .resolve_evpn_instances()
        .unwrap();
    assert_eq!(table.len(), 2);
    assert!(
        table
            .iter()
            .all(|inst| inst.ethernet_tag == rustbgpd_wire::EthernetTagId(0))
    );
}

#[test]
fn vlan_aware_bundle_row_cannot_join_an_ethernet_segment() {
    let rows = bundle_row(
        10010,
        "65000:100",
        "service_interface = \"vlan_aware_bundle\"\nethernet_tag = 10",
    ) + r#"
[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [10010]
originator_ip = "10.0.0.100"
"#;
    assert_eq!(
        evpn_instance_error(&rows),
        "invalid EVPN instance config: vni 10010: ethernet segment esi \
         \"00:00:00:00:00:00:00:00:00:01\" lists this vlan_aware_bundle row in member_vnis; \
         multi-homing is not supported for bundle members yet"
    );
}

/// SIGHUP and runtime-apply candidates resolve through the same
/// `resolve_evpn_instances`, so a candidate that already passed `validate`
/// elsewhere still cannot smuggle an invalid bundle shape through resolution.
#[test]
fn vlan_aware_bundle_rules_hold_on_resolution_too() {
    let rows = bundle_row(10010, "65000:100", "bridge_vlan = 10")
        + &bundle_row(10020, "65000:100", "bridge_vlan = 20");
    let mut config = parse(&evpn_toml_with(&rows)).unwrap();
    for row in &mut config.evpn_instances {
        row.service_interface = EvpnServiceInterfaceConfig::VlanAwareBundle;
        row.ethernet_tag = Some(10);
    }
    assert_eq!(
        config.resolve_evpn_instances().unwrap_err().to_string(),
        "invalid EVPN instance config: vni 10020: ethernet_tag 10 for route target \
         65000:100 is already used by vni 10010"
    );
    config.evpn_instances[1].ethernet_tag = Some(20);
    let table = config.resolve_evpn_instances().unwrap();
    assert!(
        table
            .iter()
            .all(rustbgpd_evpn::EvpnInstance::is_vlan_aware_bundle)
    );
}
