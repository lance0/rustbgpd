use super::*;

#[test]
fn external_inputs_identity_gates_full_snapshot_families() {
    let with_description = |description: &str| {
        format!(
            r#"
{}

[[neighbors]]
address = "10.0.0.99"
remote_asn = 65099
description = "{description}"
"#,
            valid_toml()
        )
    };
    let old = parse(&with_description("before")).unwrap();
    let new = parse(&with_description("after")).unwrap();
    let mut diff = diff_config(&old, &new);
    assert_eq!(
        diff.policy.external_inputs_identity,
        ExternalInputsIdentity::Unverified,
        "diff_config must always start unverified"
    );

    // Presence-fenced: external inputs present and no identity verification
    // rejects every full-snapshot family. This is the #1370 behavior every
    // non-verifying caller keeps — the gNMI Set bridge included.
    diff.policy.external_inputs_present = true;
    let fenced = classify_config_transaction_v1(&diff);
    assert_eq!(fenced.supported_sections, vec!["[[neighbors]] modify"]);
    assert!(
        fenced
            .unsupported_sections
            .iter()
            .any(|section| section.contains("external inputs")),
        "{fenced:?}"
    );
    assert!(!fenced.is_committable());

    // Identity-verified (ADR-0130): the same diff becomes committable once
    // the plan path has proven the candidate's external sources
    // byte-identical to the accepted snapshot's.
    diff.policy.external_inputs_identity = ExternalInputsIdentity::VerifiedUnchanged;
    let verified = classify_config_transaction_v1(&diff);
    assert_eq!(verified.supported_sections, vec!["[[neighbors]] modify"]);
    assert!(verified.unsupported_sections.is_empty(), "{verified:?}");
    assert!(verified.is_committable());

    // A declared-roster change stays rejected regardless of the verdict:
    // identity only lifts the presence clause, never the rpol/datasets
    // change clauses.
    diff.policy.rpol_changed = true;
    let changed = classify_config_transaction_v1(&diff);
    assert!(
        changed
            .unsupported_sections
            .iter()
            .any(|section| section.contains("external inputs")),
        "{changed:?}"
    );
}

#[test]
fn bfd_profiles_require_verified_external_inputs_for_a_full_snapshot() {
    let base = valid_toml();
    let old = parse(base).unwrap();
    let new = parse(&format!("{base}\n[[bfd_profiles]]\nname = \"fast\"\n")).unwrap();
    let mut diff = diff_config(&old, &new);
    diff.policy.external_inputs_present = true;

    let fenced = classify_config_transaction_v1(&diff);
    assert_eq!(
        fenced.unsupported_sections,
        [TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );
    assert!(!fenced.is_committable());

    diff.policy.external_inputs_identity = ExternalInputsIdentity::VerifiedUnchanged;
    let verified = classify_config_transaction_v1(&diff);
    assert_eq!(
        verified.supported_sections,
        [TRANSACTION_BFD_PROFILES_SECTION]
    );
    assert!(verified.is_committable(), "{verified:?}");
}

#[test]
fn transaction_v1_rejects_a_plan_that_adds_or_removes_a_bfd_dynamic_range() {
    let base = format!(
        "{}\n[[bfd_profiles]]\nname = \"fast\"\n\
         \n[peer_groups.dyn-members]\nhold_time = 90\n\
         \n[peer_groups.other-members]\nhold_time = 90\n",
        valid_toml()
    );
    let prior = parse(&base).unwrap();
    let range = "\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\n\
                 peer_group = \"dyn-members\"\nremote_asn = 65010\n\
                 bfd = { profile = \"fast\" }\n";
    let with_range = parse(&format!("{base}{range}")).unwrap();
    let plain_range = parse(&format!(
        "{base}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\n\
         peer_group = \"dyn-members\"\nremote_asn = 65010\n"
    ))
    .unwrap();

    for (old, new) in [(&prior, &with_range), (&with_range, &prior)] {
        let diff = diff_config(old, new);
        assert!(
            !diff.bfd_members_changed,
            "neighbor BFD membership is unchanged"
        );
        assert!(diff.dynamic_range_bfd_member_changed);
        let class = classify_config_transaction_v1(&diff);
        assert!(!class.is_committable(), "{class:?}");
        assert!(
            class
                .unsupported_sections
                .iter()
                .any(|s| s == "[[dynamic_neighbors]] bfd (apply via SIGHUP reload)"),
            "{class:?}"
        );
    }

    // SIGHUP keeps the route it has today: adding or removing the BFD
    // range classifies like the same edit without BFD, so the reload is not
    // refused because of BFD.
    for (bfd, plain) in [
        (
            diff_config(&prior, &with_range),
            diff_config(&prior, &plain_range),
        ),
        (
            diff_config(&with_range, &prior),
            diff_config(&plain_range, &prior),
        ),
    ] {
        assert_eq!(
            SighupReloadFamilies::from_diff(&bfd).bfd_members,
            SighupReloadFamilies::from_diff(&plain).bfd_members
        );
        assert_eq!(bfd.sighup_route, plain.sighup_route);
        assert!(!matches!(
            bfd.sighup_route,
            SighupReloadRoute::Rejected { ref reasons }
                if reasons.iter().any(|reason| reason.contains("BFD member"))
        ));
    }

    // A range without BFD keeps planning as before.
    let diff = diff_config(&prior, &plain_range);
    assert!(!diff.bfd_members_changed);
    assert!(!diff.dynamic_range_bfd_member_changed);
    assert!(classify_config_transaction_v1(&diff).is_committable());

    // An explicit disabled BFD block runs no session, so it plans as before.
    let disabled = parse(&format!(
        "{base}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\n\
         peer_group = \"dyn-members\"\nremote_asn = 65010\n\
         bfd = {{ profile = \"fast\", enabled = false }}\n"
    ))
    .unwrap();
    let diff = diff_config(&prior, &disabled);
    assert!(!diff.dynamic_range_bfd_member_changed);
    assert!(classify_config_transaction_v1(&diff).is_committable());

    // Changing a BFD range's prefix or peer group is a removal plus an
    // addition.
    for (prefix, group) in [
        ("192.0.2.0/25", "dyn-members"),
        ("192.0.2.0/24", "other-members"),
    ] {
        let moved = parse(&format!(
            "{base}\n[[dynamic_neighbors]]\nprefix = \"{prefix}\"\n\
             peer_group = \"{group}\"\nremote_asn = 65010\n\
             bfd = {{ profile = \"fast\" }}\n"
        ))
        .unwrap();
        let diff = diff_config(&with_range, &moved);
        assert!(diff.dynamic_range_bfd_member_changed, "{prefix} {group}");
        let class = classify_config_transaction_v1(&diff);
        assert!(!class.is_committable(), "{prefix} {group}: {class:?}");
        assert!(
            class
                .unsupported_sections
                .iter()
                .any(|s| s == "[[dynamic_neighbors]] bfd (apply via SIGHUP reload)"),
            "{prefix} {group}: {class:?}"
        );
    }
}

#[test]
fn transaction_v1_classifies_noop_candidate() {
    let config = parse(valid_toml()).unwrap();
    let diff = diff_config(&config, &config);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_noop());
    assert!(!class.is_committable());
}

#[test]
fn transaction_v1_classifies_supported_runtime_sections() {
    let with_table = |table_id: u32| {
        format!(
            r#"
{}

[peer_groups.ix-members]

[[neighbors]]
address = "10.0.0.99"
remote_asn = 65099

[[fib_tables]]
name = "edge"
table_id = {table_id}
metric = 200

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
"#,
            valid_toml()
        )
    };
    let old = parse(&with_table(1000)).unwrap();
    let new_toml = format!(
        r#"
{}

[peer_groups.ix-members]

[[neighbors]]
address = "10.0.0.100"
remote_asn = 65100

[[fib_tables]]
name = "edge"
table_id = 1001
metric = 200

[[dynamic_neighbors]]
prefix = "192.0.3.0/24"
peer_group = "ix-members"
"#,
        valid_toml()
    );
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!class.is_committable());
    assert_eq!(
        class.supported_sections,
        vec![
            "[[neighbors]] add",
            "[[neighbors]] delete",
            "[[dynamic_neighbors]]",
            "[[fib_tables]]",
        ]
    );
    assert_eq!(
        class.unsupported_sections,
        vec!["mixed transaction families"]
    );
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn transaction_v1_classifies_evpn_runtime_shape_as_unsupported_coordinator() {
    let old = parse(&evpn_toml_with("")).unwrap();
    let new = parse(&evpn_toml_with(
        r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.100"
"#,
    ))
    .unwrap();
    let diff = diff_config_running(&old, &new, EvpnActors::of(&new), |_, _| false);
    let class = classify_config_transaction_v1(&diff);

    assert_eq!(
        diff.evpn_runtime_change_class,
        EvpnRuntimeChangeClass::ReloadApplied
    );
    assert!(!class.is_committable());
    assert!(class.supported_sections.is_empty(), "{class:?}");
    assert_eq!(class.unsupported_sections, vec!["EVPN runtime coordinator"]);
    assert!(class.restart_required_sections.is_empty(), "{class:?}");

    // Without the actors, the plan names the restart instead.
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert!(!class.is_committable());
    assert_eq!(class.restart_required_sections, vec!["[[evpn_instances]]"]);
}

#[test]
fn transaction_v1_classifies_static_neighbor_add_delete_as_one_family() {
    let old_toml = format!(
        r#"
{}

[[neighbors]]
address = "10.0.0.99"
remote_asn = 65099
"#,
        valid_toml()
    );
    let new_toml = format!(
        r#"
{}

[[neighbors]]
address = "10.0.0.100"
remote_asn = 65100
"#,
        valid_toml()
    );
    let old = parse(&old_toml).unwrap();
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable());
    assert_eq!(
        class.supported_sections,
        vec!["[[neighbors]] add", "[[neighbors]] delete"]
    );
    assert_eq!(class.unsupported_sections.len(), 0);
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn transaction_v1_rejects_unsupported_reload_sections() {
    let old_toml = format!(
        r#"
{}

[peer_groups.ix-members]
hold_time = 90

[[neighbors]]
address = "10.0.0.101"
remote_asn = 65101
hold_time = 90
peer_group = "ix-members"
"#,
        valid_toml()
    );
    let new_toml = format!(
        r#"
{}

[peer_groups.ix-members]
hold_time = 120

[[neighbors]]
address = "10.0.0.101"
remote_asn = 65101
hold_time = 120
peer_group = "ix-members"
"#,
        valid_toml()
    );
    let old = parse(&old_toml).unwrap();
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!class.is_committable());
    assert_eq!(
        class.supported_sections,
        vec![
            "[[neighbors]] modify",
            "[peer_groups] catalog",
            "effective neighbor session reshape",
        ]
    );
    assert!(
        class
            .unsupported_sections
            .contains(&"mixed transaction families".to_string())
    );
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn transaction_v1_classifies_catalog_only_policy_and_peer_group_changes() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = format!(
        r#"
{}

[peer_groups.unused]
hold_time = 120

[policy.neighbor_sets.ixp]
addresses = ["10.0.0.2"]

[policy.definitions.prep-only]
default_action = "permit"
"#,
        valid_toml()
    );
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable());
    assert_eq!(
        class.supported_sections,
        vec![
            "[policy] definitions",
            "[policy] neighbor_sets",
            "[peer_groups] catalog",
        ]
    );
    assert_eq!(class.unsupported_sections.len(), 0);
    assert_eq!(class.restart_required_sections.len(), 0);
    assert!(
        diff.effective_neighbor_impact.is_empty(),
        "catalog-only changes must not affect existing neighbors"
    );
}

#[test]
fn transaction_v1_classifies_catalog_only_global_chain_without_neighbors() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

"#;
    let new_toml = format!(
        r#"
{old_toml}

[policy]
import_chain = ["prep-only"]

[policy.definitions.prep-only]
default_action = "permit"
"#
    );
    let old = parse(old_toml).unwrap();
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable());
    assert_eq!(
        class.supported_sections,
        vec!["[policy] definitions", "[policy] global chains"]
    );
    assert_eq!(class.unsupported_sections.len(), 0);
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn transaction_v1_classifies_static_neighbor_policy_chain_move_as_live_impact() {
    // A policy-definition edit referenced via a static neighbor's import chain
    // moves that neighbor's resolved import policy with no transport/peer-group
    // reshape — committable by the live-impact executor (re-apply in place).
    let with_policy = |default_action: &str| {
        format!(
            r#"
{}

[policy.definitions.import-filter]
default_action = "{default_action}"
"#,
            valid_toml().replace(
                "hold_time = 90",
                "hold_time = 90\nimport_policy_chain = [\"import-filter\"]",
            )
        )
    };
    let old = parse(&with_policy("permit")).unwrap();
    let new = parse(&with_policy("deny")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        class.supported_sections,
        vec!["[policy] definitions", "[policy] live impact"]
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert_eq!(class.restart_required_sections.len(), 0);
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .all(
                |impact| impact.kind == EffectiveNeighborImpactKind::PolicyChain
                    && !impact.is_dynamic_range
            ),
        "{:?}",
        diff.effective_neighbor_impact
    );
    let json = super::config_diff_json_value(&diff);
    assert_eq!(
        json["reload_applied"]["effective_neighbor_impact"][0]["kind"],
        serde_json::json!("policy_chain")
    );
}

#[test]
fn transaction_v1_rejects_policy_chain_move_with_tcp_ao_key_rotation_as_non_policy_impact() {
    // TCP-AO key material is redacted from Debug, so the live-impact classifier
    // must compare resolved transport config structurally rather than through
    // rendered strings. A key rotation is restart-required transport impact even
    // when the same candidate also moves a policy chain.
    let with_policy_and_tcp_ao = |default_action: &str, key: &str| {
        format!(
            r#"
{}

[policy.definitions.import-filter]
default_action = "{default_action}"
"#,
            valid_toml().replace(
                "hold_time = 90",
                &format!(
                    "hold_time = 90\nimport_policy_chain = [\"import-filter\"]\ntcp_ao = {{ key = \"{key}\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }}"
                ),
            )
        )
    };
    let old = parse(&with_policy_and_tcp_ao("permit", "old-secret")).unwrap();
    let new = parse(&with_policy_and_tcp_ao("deny", "new-secret")).unwrap();
    let peer_groups = diff_peer_groups(&old.peer_groups, &new.peer_groups);
    let policy = diff_policy(&old.policy, &new.policy);
    let impact =
        super::compute_effective_neighbor_impact(&old, &new, &peer_groups, &policy, &mut []);

    assert!(
        impact
            .iter()
            .any(|impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape),
        "{impact:?}"
    );
}

#[test]
fn transaction_v1_classifies_peer_group_field_reshape_with_live_neighbor_impact() {
    // A peer-group hold_time edit reshapes the resolved transport_config of its
    // member neighbor — that needs a session reconfigure, not an in-place chain
    // re-apply, so it routes to the session-reshape executor.
    let with_hold = |hold: u32| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = {hold}

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"
"#
        )
    };
    let old = parse(&with_hold(90)).unwrap();
    let new = parse(&with_hold(45)).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        class.supported_sections,
        vec![
            "[peer_groups] catalog",
            "effective neighbor session reshape",
        ]
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert!(
        class.restart_required_sections.is_empty(),
        "{:?}",
        class.restart_required_sections
    );
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .any(|impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape),
        "{:?}",
        diff.effective_neighbor_impact
    );
    let json = super::config_diff_json_value(&diff);
    assert_eq!(
        json["reload_applied"]["effective_neighbor_impact"][0]["kind"],
        serde_json::json!("session_reshape")
    );
}

/// A setting the peer manager owns is outside the transport config, but the
/// live-policy executor installs chains only, so it cannot apply one either.
#[test]
fn transaction_v1_reshapes_a_policy_move_with_a_manager_owned_setting() {
    let config = |action: &str, setting: &str| {
        let toml = format!(
            r#"{}
[policy.definitions.f]
default_action = "{action}"

[peer_groups.edge]
import_policy_chain = ["f"]

[peer_groups.range]
import_policy_chain = ["f"]
{setting}

[[neighbors]]
address = "10.0.0.20"
remote_asn = 65020
peer_group = "edge"

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "range"
remote_asn = 65030
"#,
            valid_toml()
        );
        parse(&toml).unwrap()
    };
    let kinds = |old: &Config, new: &Config| -> Vec<_> {
        diff_config(old, new)
            .effective_neighbor_impact
            .iter()
            .map(|impact| (impact.address.clone(), impact.kind))
            .collect()
    };
    let (policy, reshape) = (
        EffectiveNeighborImpactKind::PolicyChain,
        EffectiveNeighborImpactKind::SessionReshape,
    );
    let restart = "max_prefix_restart_seconds = 30";
    let old = config("permit", "");
    assert_eq!(
        kinds(&old, &config("deny", restart)),
        [
            ("10.0.0.20".into(), policy),
            ("10.30.0.0/16".into(), reshape)
        ]
    );
    for edit in [
        (|group| group.admin_down = Some(true)) as fn(&mut PeerGroupConfig),
        |group| group.max_prefix_restart_seconds = std::num::NonZero::new(30),
    ] {
        let mut new = config("deny", "");
        edit(new.peer_groups.get_mut("edge").unwrap());
        assert_eq!(
            kinds(&old, &new),
            [
                ("10.0.0.20".into(), reshape),
                ("10.30.0.0/16".into(), policy)
            ]
        );
    }
    // The running listener follows an authentication edit only on SIGHUP.
    let mut new = config("deny", "");
    new.peer_groups.get_mut("edge").unwrap().admin_down = Some(true);
    new.peer_groups.get_mut("range").unwrap().md5_password = Some("secret".into());
    let plan = classify_config_transaction_v1(&diff_config(&old, &new));
    assert_eq!(
        plan.unsupported_sections,
        ["listener MD5/GTSM authentication (apply via SIGHUP reload)"]
    );
    // An in-place setting alone has no executor of its own either.
    let mut new = config("permit", "");
    new.peer_groups.get_mut("edge").unwrap().log_level = Some("debug".into());
    assert_eq!(kinds(&old, &new), [("10.0.0.20".into(), reshape)]);
}

#[test]
fn gtsm_distance_edit_needs_reload_not_a_daemon_restart() {
    let old = format!(
        "{}\nttl_security = true\nttl_security_hops = 1\n",
        valid_toml()
    );
    let new = old.replace("ttl_security_hops = 1", "ttl_security_hops = 2");
    let plan =
        classify_config_transaction_v1(&diff_config(&parse(&old).unwrap(), &parse(&new).unwrap()));
    assert_eq!(
        plan.unsupported_sections,
        ["listener MD5/GTSM authentication (apply via SIGHUP reload)"]
    );
    assert_eq!(plan.restart_required_sections, Vec::<String>::new());
}

#[test]
fn transaction_v1_classifies_static_peer_group_reassignment_as_session_reshape() {
    let config = |group: &str| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[peer_groups.core]
hold_time = 45

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "{group}"
"#
        )
    };
    let old = parse(&config("edge")).unwrap();
    let new = parse(&config("core")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        class.supported_sections,
        vec!["[[neighbors]] modify", "effective neighbor session reshape",]
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .all(|impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape),
        "{:?}",
        diff.effective_neighbor_impact
    );
}

#[test]
fn transaction_v1_rejects_mixed_policy_and_session_reshape_impact() {
    // A candidate that only needs a policy refresh for one peer and a session
    // rebuild for another requires a combined executor. The planner must not
    // route this to the session-reshape executor and silently skip the
    // policy-only peer.
    let config = |hold: u32, action: &str| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.rebuild]
hold_time = {hold}

[policy.definitions.filter]
default_action = "{action}"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rebuild"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
import_policy_chain = ["filter"]
"#
        )
    };
    let old = parse(&config(90, "permit")).unwrap();
    let new = parse(&config(45, "deny")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!class.is_committable(), "{class:?}");
    assert!(
        class
            .unsupported_sections
            .contains(&"effective neighbor inheritance impact".to_string()),
        "{:?}",
        class.unsupported_sections
    );
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .any(|impact| impact.kind == EffectiveNeighborImpactKind::PolicyChain),
        "{:?}",
        diff.effective_neighbor_impact
    );
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .any(|impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape),
        "{:?}",
        diff.effective_neighbor_impact
    );
    let json = super::config_diff_json_value(&diff);
    assert_eq!(
        json["reload_applied"]["effective_neighbor_impact"][0]["kind"],
        serde_json::json!("session_reshape")
    );
}

#[test]
fn transaction_v1_classifies_catalog_policy_change_feeding_dynamic_range_as_live_impact() {
    // A policy-definition edit reaches an established dynamic session through
    // its peer group's chain, even with no static neighbor referencing it.
    // SIGHUP live-reconciles dynamic peers, so the transaction planner must
    // surface the range as live-policy impact rather than treating the edit as
    // catalog-only.
    let config = |action: &str| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
import_policy_chain = ["import-filter"]

[policy.definitions.import-filter]
default_action = "{action}"

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
        )
    };
    let old = parse(&config("permit")).unwrap();
    let new = parse(&config("deny")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        class.supported_sections,
        vec!["[policy] definitions", "[policy] live impact"]
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert_eq!(
        diff.effective_neighbor_impact
            .iter()
            .map(|impact| impact.address.clone())
            .collect::<Vec<_>>(),
        vec!["10.30.0.0/16".to_string()],
        "the dynamic range inheriting the changed policy must be flagged"
    );
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .all(
                |impact| impact.kind == EffectiveNeighborImpactKind::PolicyChain
                    && impact.is_dynamic_range
            ),
        "{:?}",
        diff.effective_neighbor_impact
    );
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn dynamic_rr_role_change_requires_reshape_even_when_range_base_is_our_router_id() {
    for router_id in ["192.0.2.1", "192.0.2.16"] {
        let config = |role: &str| {
            parse(&format!(
                r#"
[global]
asn = 65001
router_id = "{router_id}"
cluster_id = "192.0.2.254"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.clients]
{role}

[[dynamic_neighbors]]
prefix = "192.0.2.16/28"
peer_group = "clients"
remote_asn = 65001
"#
            ))
            .unwrap()
        };
        let old = config("route_reflector_client = false");
        let new = config("route_reflector_client = true\norr_vantage = \"peer_address\"");
        let member = "192.0.2.17".parse().unwrap();
        for (cfg, client) in [(&old, false), (&new, true)] {
            let resolved = cfg
                .resolve_dynamic_neighbor(
                    member,
                    65001,
                    "",
                    &cfg.peer_groups["clients"],
                    "clients",
                    false,
                )
                .unwrap();
            assert_eq!(resolved.transport_config.route_reflector_client, client);
            assert_eq!(
                resolved.transport_config.orr_vantage,
                client.then_some(member)
            );
        }
        let policy = |selector: &str, action: &str| {
            config(&format!(
                "route_reflector_client = true\norr_vantage = \"{selector}\"\n\
                 import_policy_chain = [\"filter\"]\n[policy.definitions.filter]\n\
                 default_action = \"{action}\""
            ))
        };
        let prior = policy("peer_address", "permit");
        let changed = policy("peer-address", "deny");
        let diff = diff_config(&prior, &changed);
        assert_eq!(
            diff.effective_neighbor_impact[0].kind,
            EffectiveNeighborImpactKind::PolicyChain
        );
        if router_id != "192.0.2.16" {
            let literal = policy("192.0.2.16", "deny");
            let diff = diff_config(&prior, &literal);
            assert_eq!(
                diff.effective_neighbor_impact[0].kind,
                EffectiveNeighborImpactKind::SessionReshape
            );
        }
        for (from, to) in [(&old, &new), (&new, &old)] {
            let diff = diff_config(from, to);
            let plan = classify_config_transaction_v1(&diff);
            assert!(plan.is_committable(), "{plan:?}");
            assert_eq!(
                plan.supported_sections,
                [
                    "[peer_groups] catalog",
                    "effective neighbor session reshape"
                ],
                "router ID {router_id}: the live member must reconnect under the new role"
            );
        }
    }
}

#[test]
fn transaction_v1_classifies_dynamic_range_peer_group_field_reshape_as_session_reshape() {
    // A dynamic range whose peer-group policy did not move but whose inherited
    // session settings did move is not a dynamic live-policy impact; it routes
    // to the session reshape executor, which gracefully resets the range's
    // live sessions after persist so they re-accept under the committed
    // config.
    let config = |hold: u32| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
hold_time = {hold}

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
        )
    };
    let old = parse(&config(90)).unwrap();
    let new = parse(&config(45)).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        class.supported_sections,
        vec![
            "[peer_groups] catalog",
            "effective neighbor session reshape"
        ]
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .all(
                |impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape
                    && impact.is_dynamic_range
            ),
        "{:?}",
        diff.effective_neighbor_impact
    );

    // The accepted-hold floor is also inherited session state, so changing it
    // must take the same dynamic reshape path rather than a hot update.
    // Removing it from resolved PeerConfig leaves no floor SessionReshape.
    let with_minimum = |minimum: u32| {
        config(90).replace(
            "hold_time = 90",
            &format!("hold_time = 90\nmin_hold_time = {minimum}"),
        )
    };
    let floor_diff = diff_config(
        &parse(&with_minimum(30)).unwrap(),
        &parse(&with_minimum(45)).unwrap(),
    );
    assert!(floor_diff.effective_neighbor_impact.iter().any(|impact| {
        impact.kind == EffectiveNeighborImpactKind::SessionReshape && impact.is_dynamic_range
    }));
}

#[test]
fn transaction_v1_required_family_edit_reshapes_dynamic_range() {
    // Load-bearing: reverting the config field makes the candidate fail to
    // parse; removing changed-group attribution for dynamic ranges leaves no
    // exact SessionReshape impact for this prefix.
    let config = |required: &str| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[peer_groups.ix]
families = ["ipv4_unicast", "ipv6_unicast"]
required_families = [{required}]
[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
        )
    };
    let old = parse(&config("")).unwrap();
    let new = parse(&config("\"ipv6_unicast\"")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        diff.effective_neighbor_impact
            .iter()
            .map(|impact| (&impact.address, impact.kind, impact.is_dynamic_range))
            .collect::<Vec<_>>(),
        vec![(
            &"10.30.0.0/16".to_string(),
            EffectiveNeighborImpactKind::SessionReshape,
            true,
        )]
    );
}

#[test]
fn transaction_v1_classifies_dynamic_range_combined_transport_and_policy_change_as_session_reshape()
{
    // A peer-group edit that moves BOTH the resolved policy chain AND a
    // transport/session field (hold_time) for a dynamic range is not a pure
    // policy-chain move: the live-impact executor reconfigures policy via a
    // Route Refresh but cannot reconfigure the session transport. It routes to
    // the session reshape executor instead — the post-persist graceful reset
    // covers both deltas, because the re-accepted session resolves its
    // transport AND policy chains from the committed config. It must never be
    // mis-classified as a committable dynamic live-policy move (which would
    // silently drop the reconfigure).
    let config = |hold: u32, action: &str| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
hold_time = {hold}
import_policy_chain = ["filter"]

[policy.definitions.filter]
default_action = "{action}"

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#
        )
    };
    let old = parse(&config(90, "permit")).unwrap();
    let new = parse(&config(45, "deny")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_committable(), "{class:?}");
    assert!(
        class
            .supported_sections
            .contains(&"effective neighbor session reshape".to_string()),
        "{:?}",
        class.supported_sections
    );
    assert!(
        !class
            .supported_sections
            .contains(&"[policy] live impact".to_string()),
        "{:?}",
        class.supported_sections
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .all(
                |impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape
                    && impact.is_dynamic_range
            ),
        "{:?}",
        diff.effective_neighbor_impact
    );
}

#[test]
fn transaction_v1_rejects_dynamic_range_peer_group_reassignment_as_inheritance_impact() {
    // Reassigning a `[[dynamic_neighbors]]` range to a different peer group is
    // a range-record edit, not a peer-group field reshape: sessions accepted
    // under the old group cannot be live-reassigned, and the record edit
    // belongs to the dynamic-neighbor executor family. The reshape family must
    // not claim it.
    let config = |group: &str| {
        format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
hold_time = 90

[peer_groups.transit]
hold_time = 45

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "{group}"
remote_asn = 65030
"#
        )
    };
    let old = parse(&config("ix")).unwrap();
    let new = parse(&config("transit")).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!class.is_committable(), "{class:?}");
    assert!(
        class
            .unsupported_sections
            .contains(&"effective neighbor inheritance impact".to_string()),
        "{:?}",
        class.unsupported_sections
    );
    assert!(
        !class
            .supported_sections
            .contains(&"effective neighbor session reshape".to_string()),
        "{:?}",
        class.supported_sections
    );
}

#[test]
fn transaction_v1_classifies_prefix_orf_receive_toggle_as_neighbor_modify() {
    // A bare prefix_orf_receive toggle on an existing neighbor is a
    // [[neighbors]] modify. The transaction surface now commits static neighbor
    // modifies by reconfiguring the peer, so this must be committable — not a
    // no-op (which it silently was while prefix_orf_receive was invisible to
    // the diff).
    let with_orf = |orf: bool| {
        format!(
            r#"
{}

[[neighbors]]
address = "10.0.0.102"
remote_asn = 65102
prefix_orf_receive = {orf}
"#,
            valid_toml()
        )
    };
    let old = parse(&with_orf(false)).unwrap();
    let new = parse(&with_orf(true)).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!class.is_noop(), "ORF toggle must not classify as a no-op");
    assert!(class.is_committable());
    assert_eq!(
        class.supported_sections,
        ["[[neighbors]] modify", "effective neighbor session reshape"]
    );
    assert_eq!(class.unsupported_sections.len(), 0);
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn transaction_v1_rejects_restart_required_sections() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = format!(
        r#"
{}

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
"#,
        valid_toml()
    );
    let new = parse(&new_toml).unwrap();
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!class.is_committable());
    assert_eq!(class.supported_sections.len(), 0);
    assert!(
        class
            .restart_required_sections
            .contains(&"[[fib_tables]] startup-from-empty".to_string())
    );
}

#[test]
fn transaction_v1_rejects_dynamic_tcp_ao_add_remove_rotate_and_move() {
    let absent = dynamic_tcp_ao_transaction_config(None, "");
    let original = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "old-secret")), "");
    let rotated = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "new-secret")), "");
    let moved = dynamic_tcp_ao_transaction_config(Some(("192.0.3.0/24", "old-secret")), "");

    for (label, old, new) in [
        ("add", &absent, &original),
        ("remove", &original, &absent),
        ("rotate", &original, &rotated),
        ("move", &original, &moved),
    ] {
        let diff = diff_config(old, new);
        let class = classify_config_transaction_v1(&diff);
        assert!(diff.dynamic_neighbor_tcp_ao_changed, "{label}");
        assert!(!diff.has_reload_applied_changes(), "{label}");
        assert!(!class.is_committable(), "{label}");
        assert!(class.supported_sections.is_empty(), "{label}: {class:?}");
        assert_eq!(
            class.restart_required_sections,
            vec!["[[dynamic_neighbors]].tcp_ao"],
            "{label}"
        );
        let json = config_diff_json_value(&diff);
        assert_eq!(json["reload_applied"]["dynamic_neighbors_changed"], false);
        assert_eq!(
            json["restart_required"]["dynamic_neighbor_tcp_ao_changed"],
            true
        );
    }
}

#[test]
fn transaction_v1_allows_disjoint_unprotected_dynamic_edit_beside_tcp_ao_range() {
    let old = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "secret")), "");
    let new = dynamic_tcp_ao_transaction_config(
        Some(("192.0.2.0/24", "secret")),
        "[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\npeer_group = \"dynamic\"\n",
    );
    let diff = diff_config(&old, &new);
    let class = classify_config_transaction_v1(&diff);

    assert!(!diff.dynamic_neighbor_tcp_ao_changed);
    assert!(diff.has_reload_applied_changes());
    assert!(class.is_committable(), "{class:?}");
    assert_eq!(class.supported_sections, vec!["[[dynamic_neighbors]]"]);
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn protected_dynamic_range_reorder_is_not_a_tcp_ao_restart_change() {
    let first = dynamic_tcp_ao_transaction_config(
        Some(("192.0.2.0/24", "first-secret")),
        "[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\npeer_group = \"dynamic\"\ntcp_ao = { key = \"second-secret\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }\n",
    );
    let second = dynamic_tcp_ao_transaction_config(
        Some(("198.51.100.0/24", "second-secret")),
        "[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"dynamic\"\ntcp_ao = { key = \"first-secret\", send_id = 1, recv_id = 2, algorithm = \"hmac(sha256)\" }\n",
    );

    let diff = diff_config(&first, &second);
    let class = classify_config_transaction_v1(&diff);
    assert!(!diff.dynamic_neighbor_tcp_ao_changed);
    assert!(diff.dynamic_neighbors_reload_applied_changed);
    assert!(class.is_committable(), "{class:?}");
    assert_eq!(class.supported_sections, vec!["[[dynamic_neighbors]]"]);
    assert_eq!(class.restart_required_sections.len(), 0);
}

#[test]
fn protected_dynamic_range_effective_prefix_identity_avoids_restart_change() {
    let canonical = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "secret")), "");
    let host_bits = dynamic_tcp_ao_transaction_config(Some(("192.0.2.1/24", "secret")), "");

    let diff = diff_config(&canonical, &host_bits);
    assert!(!diff.dynamic_neighbor_tcp_ao_changed);
    assert!(diff.dynamic_neighbors_reload_applied_changed);
}

#[test]
fn mixed_dynamic_tcp_ao_and_disjoint_unprotected_diff_reports_both_portions() {
    let old = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "old-secret")), "");
    let new = dynamic_tcp_ao_transaction_config(
        Some(("192.0.2.0/24", "new-secret")),
        "[[dynamic_neighbors]]\nprefix = \"198.51.100.0/24\"\npeer_group = \"dynamic\"\n",
    );
    let diff = diff_config(&old, &new);
    let json = config_diff_json_value(&diff);
    let text = format_config_diff(&diff);

    assert!(diff.dynamic_neighbor_tcp_ao_changed);
    assert!(diff.dynamic_neighbors_reload_applied_changed);
    assert!(diff.has_restart_required_changes());
    assert!(diff.has_reload_applied_changes());
    assert_eq!(
        json["restart_required"]["dynamic_neighbor_tcp_ao_changed"],
        true
    );
    assert_eq!(json["reload_applied"]["dynamic_neighbors_changed"], true);
    assert!(
        text.contains("[[dynamic_neighbors]] matcher rebuilt"),
        "{text}"
    );
    assert!(
        text.contains("[[dynamic_neighbors]].tcp_ao changed"),
        "{text}"
    );

    let class = classify_config_transaction_v1(&diff);
    assert!(!class.is_committable());
    assert!(class.supported_sections.is_empty(), "{class:?}");
    assert_eq!(
        class.restart_required_sections,
        vec!["[[dynamic_neighbors]].tcp_ao"]
    );
}

#[test]
fn full_snapshot_transaction_with_rpol_inputs_is_rejected() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""customer-in(200)""#);
    let current = load_dir(&dir).expect("config with rpol input loads");
    let mut candidate = load_dir(&dir).expect("candidate independently reloads rpol input");
    candidate.neighbors[1].description = Some("changed by transaction".to_string());

    let diff = diff_config(&current, &candidate);
    assert!(!diff.policy.rpol_changed, "external inputs are unchanged");
    let class = classify_config_transaction_v1(&diff);

    assert_eq!(class.supported_sections, vec!["[[neighbors]] modify"]);
    assert_eq!(
        class.unsupported_sections,
        vec![TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );
    assert!(!class.is_committable());
}

#[test]
fn rpol_resolution_settings_change_is_unsupported() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""customer-in(200)""#);
    let current = load_dir(&dir).expect("config with rpol input loads");

    let mut roots_candidate = current.clone();
    roots_candidate
        .policy
        .rpol_roots
        .push(dir.path().join("policies").display().to_string());
    let roots_diff = diff_config(&current, &roots_candidate);
    assert!(roots_diff.policy.rpol_changed);
    assert_eq!(
        classify_config_transaction_v1(&roots_diff).unsupported_sections,
        vec![TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );

    let mut budget_candidate = current.clone();
    budget_candidate.policy.rpol_max_graph_bytes /= 2;
    let budget_diff = diff_config(&current, &budget_candidate);
    assert!(budget_diff.policy.rpol_changed);
    assert_eq!(
        classify_config_transaction_v1(&budget_diff).unsupported_sections,
        vec![TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );
    let json = config_diff_json_value(&budget_diff);
    assert_eq!(json["reload_applied"]["rpol_changed"], true);
    let text = format_config_diff(&budget_diff);
    assert!(text.contains("rpol_max_graph_bytes"), "{text}");

    // The test gate decides what the load admits, so it is a load setting
    // like the budget: SIGHUP only, never a transaction.
    let mut gate_candidate = current.clone();
    gate_candidate.policy.require_passing_tests = true;
    let gate_diff = diff_config(&current, &gate_candidate);
    assert!(gate_diff.policy.rpol_changed);
    assert_eq!(
        classify_config_transaction_v1(&gate_diff).unsupported_sections,
        vec![TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );
    assert!(format_config_diff(&gate_diff).contains("require_passing_tests"));
}

#[test]
fn targeted_fib_transaction_with_unchanged_external_inputs_remains_committable() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""customer-in(200)""#);
    let mut current = load_dir(&dir).expect("config with rpol input loads");
    current.fib_tables.push(FibTableConfig {
        name: "edge".to_string(),
        table_id: 1000,
        vrf: None,
        metric: 200,
        protocol: DEFAULT_FIB_PROTOCOL,
        resolve_via_table: None,
        families: vec!["ipv4_unicast".to_string()],
        allowed_peer_groups: Vec::new(),
        allowed_neighbors: Vec::new(),
        max_routes: None,
        maximum_paths: None,
        maximum_paths_ebgp: None,
        maximum_paths_ibgp: None,
        policy: None,
        allow_default_route: false,
        preferred_sources: Vec::new(),
    });
    let mut candidate = current.clone();
    candidate.fib_tables[0].metric = 201;

    let diff = diff_config(&current, &candidate);
    let class = classify_config_transaction_v1(&diff);

    assert_eq!(class.supported_sections, vec!["[[fib_tables]]"]);
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert!(class.is_committable(), "{class:?}");

    let mut budget_candidate = candidate.clone();
    budget_candidate.policy.rpol_max_graph_bytes /= 2;
    let mixed_budget = classify_config_transaction_v1(&diff_config(&current, &budget_candidate));
    assert_eq!(mixed_budget.supported_sections, vec!["[[fib_tables]]"]);
    assert_eq!(
        mixed_budget.unsupported_sections,
        vec![TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );
    assert!(!mixed_budget.is_committable());

    let mut roots_candidate = candidate;
    roots_candidate
        .policy
        .rpol_roots
        .push(dir.path().join("policies").display().to_string());
    let mixed_roots = classify_config_transaction_v1(&diff_config(&current, &roots_candidate));
    assert_eq!(mixed_roots.supported_sections, vec!["[[fib_tables]]"]);
    assert_eq!(
        mixed_roots.unsupported_sections,
        vec![TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION]
    );
    assert!(!mixed_roots.is_committable());
}

#[test]
fn external_input_noop_remains_noop() {
    let dir = rpol_config_dir(RPOL_SOURCE, r#""customer-in(200)""#);
    let current = load_dir(&dir).expect("config with rpol input loads");
    let candidate = load_dir(&dir).expect("candidate independently reloads rpol input");

    let diff = diff_config(&current, &candidate);
    let class = classify_config_transaction_v1(&diff);

    assert!(class.is_noop(), "{class:?}");
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
}

/// `dynamic_neighbor_limit` is hot-applied by SIGHUP but has no transaction
/// executor. A candidate that edits only it must be rejected as unsupported,
/// not planned as a no-op.
#[test]
fn transaction_v1_rejects_dynamic_neighbor_limit_only_edit() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.global.dynamic_neighbor_limit = Some(7);
    let diff = super::diff_config(&old, &new);
    assert!(diff.dynamic_neighbor_limit_changed);

    let class = super::classify_config_transaction_v1(&diff);
    assert!(!class.is_noop(), "{class:?}");
    assert!(!class.is_committable());
    assert_eq!(
        class.unsupported_sections,
        vec!["[global].dynamic_neighbor_limit (apply via SIGHUP reload)".to_string()]
    );
}

/// A direct chain edit alone takes a generation. With a setting that rebuilds
/// the neighbor, one rebuild applies both, as `reload-matrix.md` says.
#[test]
fn transaction_v1_takes_a_chain_edit_only_with_a_rebuild() {
    let mut old = parse(valid_toml()).unwrap();
    old.policy.definitions.insert(
        "deny-all".to_string(),
        toml::from_str("default_action = \"deny\"").unwrap(),
    );
    let mut new = old.clone();
    new.neighbors[0].import_policy_chain = vec!["deny-all".to_string()];
    let mut diff = diff_config(&old, &new);
    let mut class = classify_config_transaction_v1(&diff);
    assert_eq!(class.unsupported_sections, ["mixed transaction families"]);
    let note = mixed_transaction_note(&diff, &class.unsupported_sections);
    assert!(class.admit_generation(&diff) && class.is_committable());
    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 0);
    let neighbor = &old.neighbors[0].address;
    assert!(
        note.contains(&format!(
            "Neighbors in this change: {neighbor} (import_policy_chain)\n"
        )),
        "{note}"
    );
    assert!(note.contains("run `rbgp reload`"), "{note}");

    new.neighbors[0].hold_time = Some(61);
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert!(class.is_committable(), "{class:?}");
}

/// A new neighbor, a policy edit and the prefix for it are one change. `[bmp]`
/// and the FIB tables still need their own.
#[test]
fn transaction_v1_takes_own_prefixes_with_a_mixed_edit() {
    let mut old = parse(valid_toml()).unwrap();
    old.policy.definitions.insert(
        "own".to_string(),
        toml::from_str("default_action = \"deny\"").unwrap(),
    );
    old.fib_tables = vec![crate::test_support::basic_fib_table("edge", 1000)];
    let mut new = old.clone();
    (new.neighbors).push(test_neighbor("10.0.0.77", 65077));
    new.neighbors[0].export_policy_chain = vec!["own".to_string()];
    new.networks = vec![toml::from_str("prefixes = [\"192.0.2.0/24\"]").unwrap()];
    // The undo is the same change the other way.
    for (old, new) in [(&old, &new), (&new, &old)] {
        let diff = diff_config(old, new);
        let mut class = classify_config_transaction_v1(&diff);
        assert!(!class.is_committable(), "{class:?}");
        assert!(class.admit_generation(&diff) && class.is_committable());
        let sections = &class.supported_sections;
        assert!(sections.iter().any(|s| s == "[[networks]]"), "{class:?}");
    }
    let mut with_bmp = new.clone();
    with_bmp.bmp = Some(toml::from_str("sys_name = \"edge\"").unwrap());
    let mut with_fib = new;
    with_fib.fib_tables[0].metric += 1;
    for new in [with_bmp, with_fib] {
        let diff = diff_config(&old, &new);
        assert!(!classify_config_transaction_v1(&diff).admit_generation(&diff));
    }
}

/// The policy and session of a neighbor with a password can change together. A
/// new neighbor with one needs the listener, alone or with other edits.
#[test]
fn transaction_v1_edits_but_does_not_add_a_neighbor_with_a_password() {
    let mut old = parse(valid_toml()).unwrap();
    old.neighbors[0].md5_password = Some("secret".into());
    old.policy.definitions.insert(
        "deny-all".to_string(),
        toml::from_str("default_action = \"deny\"").unwrap(),
    );
    let mut new = old.clone();
    new.neighbors[0].import_policy_chain = vec!["deny-all".to_string()];
    let diff = diff_config(&old, &new);
    let mut class = classify_config_transaction_v1(&diff);
    assert!(class.admit_generation(&diff) && class.is_committable());

    let mut added = test_neighbor("10.0.0.77", 65077);
    added.md5_password = Some("secret".into());
    for mut new in [old.clone(), new] {
        new.neighbors.push(added.clone());
        let diff = diff_config(&old, &new);
        let mut class = classify_config_transaction_v1(&diff);
        class.admit_generation(&diff);
        assert!(!class.is_committable(), "{class:?}");
        let listener = "listener MD5/GTSM authentication (apply via SIGHUP reload)";
        let reasons = &class.unsupported_sections;
        assert!(reasons.iter().any(|reason| reason == listener), "{class:?}");
    }
}

/// The diagnostic settings need no daemon restart, so a transaction commits
/// them, alone or with any edit whose executor adopts the full candidate.
#[test]
fn transaction_v1_commits_next_session_settings() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.policy.explain.enabled = !old.policy.explain.enabled;
    new.policy.reject_retention.capacity += 1;
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert_eq!(
        class.supported_sections,
        ["[policy.explain]", "[policy.reject_retention]"]
    );
    assert!(class.is_committable(), "{class:?}");
    assert_eq!(
        next_session_note(&class.supported_sections),
        "[policy.explain], [policy.reject_retention]: applies at each neighbor's next session; \
         reset a neighbor to use it now.\n"
    );
    assert_eq!(next_session_note(&["[policy] definitions".to_string()]), "");

    new.neighbors.push(test_neighbor("10.0.0.77", 65077));
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert!(class.is_committable(), "{class:?}");

    // The FIB executor adopts only the tables.
    let mut old = old;
    old.fib_tables = vec![crate::test_support::basic_fib_table("edge", 1000)];
    let mut new = old.clone();
    new.fib_tables[0].metric += 1;
    assert!(classify_config_transaction_v1(&diff_config(&old, &new)).is_committable());
    new.policy.explain.cache_size += 1;
    let class = classify_config_transaction_v1(&diff_config(&old, &new));
    assert_eq!(class.unsupported_sections, ["mixed transaction families"]);
    assert!(!class.clone().admit_generation(&diff_config(&old, &new)));
    for port in 0..12 {
        (new.neighbors).push(test_neighbor(&format!("10.0.1.{port}"), 65078));
    }
    let diff = diff_config(&old, &new);
    let note = mixed_transaction_note(&diff, &class.unsupported_sections);
    // The first ten in file order.
    let first = (0..10).map(|port| format!("10.0.1.{port} (added)"));
    let first = first.collect::<Vec<_>>().join("; ");
    assert!(note.contains(&format!("{first}; and 2 more\n")), "{note}");
    assert!(note.contains("Apply them one after the other"), "{note}");
    assert_eq!(mixed_transaction_note(&diff, &[]), "");
}

/// The diagnostic settings are no session change: they must not turn a live
/// policy edit into a reset, nor reset the sessions of a dynamic range.
#[test]
fn transaction_v1_next_session_settings_reset_no_session() {
    let toml = format!(
        r#"{}
import_policy_chain = ["edge"]

[policy.definitions.edge]
[[policy.definitions.edge.statements]]
action = "deny"
prefix = "192.0.2.0/24"

[peer_groups.clients]
families = ["ipv4_unicast"]

[[dynamic_neighbors]]
prefix = "10.9.0.0/16"
peer_group = "clients"
remote_asn = 65009
"#,
        valid_toml()
    );
    let old = parse(&toml).unwrap();
    let mut new = old.clone();
    new.policy.explain.enabled = !old.policy.explain.enabled;
    new.policy.reject_retention.enabled = !old.policy.reject_retention.enabled;
    let diff = diff_config(&old, &new);
    assert!(
        diff.effective_neighbor_impact.is_empty(),
        "{:?}",
        diff.effective_neighbor_impact
    );

    let edited = toml.replace("192.0.2.0/24", "198.51.100.0/24");
    let mut new = parse(&edited).unwrap();
    new.policy.reject_retention.enabled = !old.policy.reject_retention.enabled;
    assert_eq!(
        classify_config_transaction_v1(&diff_config(&old, &new)).supported_sections,
        [
            "[policy] definitions",
            "[policy] live impact",
            "[policy.reject_retention]"
        ]
    );
}

/// No transaction executor applies these, so a commit that carries one is
/// refused instead of publishing a setting that never takes effect.
#[test]
fn transaction_v1_refuses_changes_no_executor_applies() {
    let base = valid_toml();
    let old = parse(base).unwrap();
    let class =
        |toml: &str| classify_config_transaction_v1(&diff_config(&old, &parse(toml).unwrap()));
    let global = |field: &str| {
        base.replace(
            "listen_port = 179",
            &format!("listen_port = 179\n{field} = true"),
        )
    };
    for (toml, section) in [
        (
            global("honor_graceful_shutdown"),
            "[global].honor_graceful_shutdown",
        ),
        (global("honor_blackhole"), "[global].honor_blackhole"),
    ] {
        let class = class(&toml);
        assert!(
            class
                .unsupported_sections
                .iter()
                .any(|name| name == section),
            "{section}: {class:?}"
        );
        assert!(!class.is_committable(), "{section}: {class:?}");
    }
}

#[test]
fn transaction_v1_bmp_is_live_alone_mixed_and_on_rollback() {
    let absent = parse(valid_toml()).unwrap();
    let with_collector = format!(
        "{}\n[bmp]\nsys_name = \"edge\"\n[[bmp.collectors]]\naddress = \"192.0.2.20:5000\"\nmonitor = [\"loc_rib\"]\n",
        valid_toml()
    );
    let present = parse(&with_collector).unwrap();

    for (old, new) in [(&absent, &present), (&present, &absent)] {
        let diff = diff_config(old, new);
        assert!(diff.bmp_changed);
        assert!(diff.has_reload_applied_changes());
        assert!(!diff.has_restart_required_changes());
        assert!(
            diff.bmp_changes
                .iter()
                .all(|change| { change.impact == Some(ConfigFieldImpact::HotApplied) })
        );
        let class = classify_config_transaction_v1(&diff);
        assert_eq!(class.supported_sections, [TRANSACTION_BMP_SECTION]);
        assert!(class.unsupported_sections.is_empty(), "{class:?}");
        assert!(class.restart_required_sections.is_empty(), "{class:?}");
        assert!(class.is_committable(), "{class:?}");
        let json = config_diff_json_value(&diff);
        assert_eq!(json["reload_applied"]["bmp_changed"], true);
        assert!(json["restart_required"]["bmp_changed"].is_null());
        let text = format_config_diff(&diff);
        assert!(text.contains("[bmp] collectors reconciled"), "{text}");
        assert!(!text.contains("Restart-required changes:"), "{text}");
    }

    // Collector identity is the configured address text, so reordering the
    // list is not a change.
    let two = |order: &[&str]| {
        let collector = |address: &str| {
            format!("[[bmp.collectors]]\naddress = \"{address}\"\nmonitor = [\"rib_in_pre\"]\n")
        };
        parse(&format!(
            "{}\n[bmp]\n{}",
            valid_toml(),
            order
                .iter()
                .map(|address| collector(address))
                .collect::<String>()
        ))
        .unwrap()
    };
    let first = two(&["192.0.2.20:5000", "192.0.2.21:5000"]);
    let reversed = two(&["192.0.2.21:5000", "192.0.2.20:5000"]);
    let reorder = diff_config(&first, &reversed);
    assert!(!reorder.has_any_changes(), "{:?}", reorder.bmp_changes);
    assert!(classify_config_transaction_v1(&reorder).is_noop());

    // `sys_name` alone is still a live BMP change.
    let mut renamed = present.clone();
    renamed.bmp.as_mut().unwrap().sys_name = "edge-2".to_string();
    let diff = diff_config(&present, &renamed);
    assert!(diff.bmp_changed);
    assert_eq!(
        classify_config_transaction_v1(&diff).supported_sections,
        [TRANSACTION_BMP_SECTION]
    );
    assert!(classify_config_transaction_v1(&diff).is_committable());

    // A BMP edit mixes with a neighbor edit and stays one full-snapshot family.
    let added_neighbor =
        format!("{with_collector}\n[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n");
    let mixed = parse(&added_neighbor).unwrap();
    let diff = diff_config(&absent, &mixed);
    let class = classify_config_transaction_v1(&diff);
    assert_eq!(
        class.supported_sections,
        ["[[neighbors]] add", TRANSACTION_BMP_SECTION]
    );
    assert!(class.is_committable(), "{class:?}");
    assert!(class.restart_required_sections.is_empty(), "{class:?}");

    // The FIB executor does not adopt the full candidate, so BMP plus FIB is
    // refused as mixed families.
    let with_fib = |metric: u32, sys_name: &str| {
        format!(
            "{}\n[bmp]\nsys_name = \"{sys_name}\"\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = {metric}\nfamilies = [\"ipv4_unicast\"]\n",
            valid_toml()
        )
    };
    let fib_old = parse(&with_fib(100, "edge")).unwrap();
    let fib_new = parse(&with_fib(200, "edge-2")).unwrap();
    let diff = diff_config(&fib_old, &fib_new);
    let class = classify_config_transaction_v1(&diff);
    assert!(
        class
            .unsupported_sections
            .iter()
            .any(|section| section == "mixed transaction families"),
        "{class:?}"
    );
    assert!(!class.is_committable(), "{class:?}");
    assert!(class.restart_required_sections.is_empty(), "{class:?}");
}
