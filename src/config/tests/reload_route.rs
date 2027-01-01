use super::*;

const RS_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.members-in]
default_action = "permit"

[policy.definitions.members-out]
default_action = "permit"

[peer_groups.members]
hold_time = 90
max_prefixes = 1000
import_policy_chain = ["members-in"]
export_policy_chain = ["members-out"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "members"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "members"

[[neighbors]]
address = "2001:db8::4"
remote_asn = 65004
hold_time = 180
"#;

fn rs(toml: &str) -> Config {
    parse(toml).unwrap()
}

fn action(actions: &[ReloadPeerAction], address: &str) -> Option<ReloadPeerActionKind> {
    let key = PeerKey::new(address.parse().unwrap(), None, None);
    actions
        .iter()
        .find(|action| action.key == key)
        .map(|action| action.kind)
}

#[test]
fn plan_collapses_group_reshape_and_member_edit_into_one_replace() {
    let prior = rs(RS_TOML);
    // Group hold_time is session-bound (reshape) and 10.0.0.2 also edits its
    // own session-bound remote_asn: the legacy path rebuilt 10.0.0.2 twice.
    let candidate = rs(&RS_TOML
        .replace("hold_time = 90", "hold_time = 60")
        .replace("remote_asn = 65002", "remote_asn = 65012"));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert_eq!(
        action(&actions, "10.0.0.2"),
        Some(ReloadPeerActionKind::Replace)
    );
    assert_eq!(
        action(&actions, "10.0.0.3"),
        Some(ReloadPeerActionKind::Replace)
    );
    assert_eq!(
        action(&actions, "2001:db8::4"),
        None,
        "bystander gets no action"
    );
    assert_eq!(
        actions.len(),
        2,
        "exactly one action per touched peer: {actions:?}"
    );
}

#[test]
fn plan_hot_updates_inherited_live_fields_without_reshape() {
    let prior = rs(RS_TOML);
    let candidate = rs(&RS_TOML.replace("max_prefixes = 1000", "max_prefixes = 2000"));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert_eq!(
        action(&actions, "10.0.0.2"),
        Some(ReloadPeerActionKind::HotUpdate)
    );
    assert_eq!(
        action(&actions, "10.0.0.3"),
        Some(ReloadPeerActionKind::HotUpdate)
    );
    assert_eq!(actions.len(), 2);
}

/// Mutant: leaving `max_prefixes_family` out of the hot-knob probe turns an
/// inherited per-family limit edit into a session-resetting Replace.
#[test]
fn plan_hot_updates_an_inherited_per_family_max_prefix_change() {
    let prior = rs(&RS_TOML.replace(
        "max_prefixes = 1000",
        "max_prefixes = 1000\nmax_prefixes_l2vpn_evpn = 10",
    ));
    let candidate = rs(&RS_TOML.replace(
        "max_prefixes = 1000",
        "max_prefixes = 1000\nmax_prefixes_l2vpn_evpn = 20",
    ));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert_eq!(
        action(&actions, "10.0.0.2"),
        Some(ReloadPeerActionKind::HotUpdate)
    );
    assert_eq!(
        action(&actions, "10.0.0.3"),
        Some(ReloadPeerActionKind::HotUpdate)
    );
    assert_eq!(actions.len(), 2, "{actions:?}");
}

#[test]
fn plan_ignores_per_peer_explain_knobs() {
    let prior = rs(RS_TOML);
    let candidate = rs(&format!(
        "{RS_TOML}\n[policy.explain]\nenabled = true\ncache_size = 64\n"
    ));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert!(
        actions.is_empty(),
        "explain applies on the next session: {actions:?}"
    );
}

#[test]
fn listener_auth_family_ignores_roster_changes_without_authentication() {
    let prior = rs(RS_TOML);
    let added = rs(&format!(
        "{RS_TOML}\n[[neighbors]]\naddress = \"10.0.0.7\"\nremote_asn = 65007\n"
    ));
    let prior_inventory = listener_inbound_auth_inventory(&prior).unwrap();
    let added_inventory = listener_inbound_auth_inventory(&added).unwrap();
    assert_ne!(
        prior_inventory, added_inventory,
        "every neighbor has a selector"
    );
    assert_eq!(
        listener_inbound_auth_bearing(&prior_inventory),
        listener_inbound_auth_bearing(&added_inventory)
    );
    assert!(!diff_config(&prior, &added).listener_inbound_auth_changed);
    let gtsm = rs(&RS_TOML.replace("hold_time = 180", "hold_time = 180\nttl_security = true"));
    assert!(diff_config(&prior, &gtsm).listener_inbound_auth_changed);
}

/// A route-server member joining or leaving with its own MD5 password or
/// GTSM selector, together with its datasets, is one generation: the listener
/// entries belong to a whole neighbor the generation adds or removes. Editing
/// an existing neighbor's password or GTSM setting alongside datasets still
/// rejects.
#[test]
fn authenticated_member_join_and_leave_with_datasets_take_the_generation_route() {
    let dir = dataset_config_dir("64500\n");
    let bound = load_dir(&dir).unwrap();
    let with_datasets = |toml: &str| {
        let mut config = rs(toml);
        config.policy.datasets = bound.policy.datasets.clone();
        config.policy.dataset_bindings = bound.policy.dataset_bindings.clone();
        config
    };
    let prior = rs(RS_TOML);
    let member = |auth: &str| {
        format!("{RS_TOML}\n[[neighbors]]\naddress = \"10.0.0.7\"\nremote_asn = 65007\n{auth}\n")
    };
    let rejected = SighupReloadRoute::Rejected {
        reasons: vec!["dataset changes with listener MD5/GTSM changes".to_string()],
    };

    for auth in ["md5_password = \"member-secret\"", "ttl_security = true"] {
        let join = diff_config(&prior, &with_datasets(&member(auth)));
        assert!(join.policy.datasets_changed, "{auth}");
        assert!(!join.listener_inbound_auth_changed, "join {auth}");
        assert_eq!(
            join.sighup_route,
            SighupReloadRoute::Generation,
            "join {auth}"
        );

        let leave = diff_config(&with_datasets(&member(auth)), &prior);
        assert!(!leave.listener_inbound_auth_changed, "leave {auth}");
        assert_eq!(
            leave.sighup_route,
            SighupReloadRoute::Generation,
            "leave {auth}"
        );

        // The same authentication applied to an existing neighbor is an
        // in-place edit, alone or next to a whole-member join.
        let edit_toml = RS_TOML.replace("hold_time = 180", &format!("hold_time = 180\n{auth}"));
        let edit = diff_config(&prior, &with_datasets(&edit_toml));
        assert!(edit.listener_inbound_auth_changed, "edit {auth}");
        assert_eq!(edit.sighup_route, rejected, "edit {auth}");
        let edit_and_join = format!(
            "{edit_toml}\n[[neighbors]]\naddress = \"10.0.0.7\"\nremote_asn = 65007\n{auth}\n"
        );
        assert_eq!(
            diff_config(&prior, &with_datasets(&edit_and_join)).sighup_route,
            rejected,
            "edit and join {auth}"
        );
    }

    // A changed password or hop count on a member present on both sides.
    let md5_member = member("md5_password = \"member-secret\"");
    let rotated = md5_member.replace("member-secret", "rotated-secret");
    assert_eq!(
        diff_config(&rs(&md5_member), &with_datasets(&rotated)).sighup_route,
        rejected
    );
    let gtsm_member = member("ttl_security = true");
    let hops = gtsm_member.replace(
        "ttl_security = true",
        "ttl_security = true\nttl_security_hops = 2",
    );
    assert_eq!(
        diff_config(&rs(&gtsm_member), &with_datasets(&hops)).sighup_route,
        rejected
    );
    // A peer-group password reaches its existing members in place.
    let group_md5 = RS_TOML.replace(
        "max_prefixes = 1000",
        "max_prefixes = 1000\nmd5_password = \"group-secret\"",
    );
    assert_eq!(
        diff_config(&prior, &with_datasets(&group_md5)).sighup_route,
        rejected
    );
}

#[test]
fn plan_gives_policy_only_movement_no_session_action() {
    let prior = rs(RS_TOML);
    let candidate = rs(&RS_TOML.replace(
        "[policy.definitions.members-out]\ndefault_action = \"permit\"",
        "[policy.definitions.members-out]\ndefault_action = \"deny\"",
    ));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert!(actions.is_empty(), "{actions:?}");
}

#[test]
fn plan_adds_removes_and_treats_group_reassignment_as_replace() {
    let prior = rs(RS_TOML);
    let candidate = rs(&RS_TOML
        .replace(
            "[[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\npeer_group = \"members\"\n",
            "[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\n",
        )
        .replace(
            "address = \"2001:db8::4\"\nremote_asn = 65004\nhold_time = 180",
            "address = \"2001:db8::4\"\nremote_asn = 65004\npeer_group = \"members\"\nhold_time = 90",
        ));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert_eq!(
        action(&actions, "10.0.0.3"),
        Some(ReloadPeerActionKind::Remove)
    );
    assert_eq!(
        action(&actions, "10.0.0.9"),
        Some(ReloadPeerActionKind::Add)
    );
    assert_eq!(
        action(&actions, "2001:db8::4"),
        Some(ReloadPeerActionKind::Replace),
        "a reassignment is a reshape even when the resolved transport is unchanged"
    );
    assert_eq!(action(&actions, "10.0.0.2"), None);
}

#[test]
fn route_is_sequential_without_generation_class_changes() {
    let families = SighupReloadFamilies {
        fib_tables: true,
        honor_knobs: true,
        ..SighupReloadFamilies::default()
    };
    assert_eq!(
        classify_sighup_reload(families),
        SighupReloadRoute::Sequential {
            reasons: Vec::new()
        }
    );
    assert_eq!(
        classify_sighup_reload(SighupReloadFamilies::default()),
        SighupReloadRoute::Sequential {
            reasons: Vec::new()
        }
    );
}

#[test]
fn route_is_generation_for_pure_generation_class_changes() {
    let families = SighupReloadFamilies {
        generation: true,
        ..SighupReloadFamilies::default()
    };
    assert_eq!(
        classify_sighup_reload(families),
        SighupReloadRoute::Generation
    );
}

#[test]
fn route_rejects_generation_changes_combined_with_uncompensated_families() {
    for (name, families) in [
        (
            "dynamic ranges",
            SighupReloadFamilies {
                generation: true,
                dynamic_ranges: true,
                ..SighupReloadFamilies::default()
            },
        ),
        (
            "evpn",
            SighupReloadFamilies {
                generation: true,
                evpn_runtime: true,
                ..SighupReloadFamilies::default()
            },
        ),
        (
            "fib",
            SighupReloadFamilies {
                generation: true,
                fib_tables: true,
                ..SighupReloadFamilies::default()
            },
        ),
        (
            "honor",
            SighupReloadFamilies {
                generation: true,
                honor_knobs: true,
                ..SighupReloadFamilies::default()
            },
        ),
    ] {
        let route = classify_sighup_reload(families);
        assert!(
            matches!(&route, SighupReloadRoute::Rejected { reasons } if reasons.len() == 1),
            "{name}: {route:?}"
        );
    }
    // Every rejected family is named, and rejection wins over the
    // sequential-only families.
    let route = classify_sighup_reload(SighupReloadFamilies {
        generation: true,
        dataset_bindings: true,
        fib_tables: true,
        listener_auth: true,
        ..SighupReloadFamilies::default()
    });
    let SighupReloadRoute::Rejected { reasons } = route else {
        panic!("{route:?}");
    };
    assert_eq!(reasons.len(), 2, "{reasons:?}");
}

#[test]
fn route_compensates_dataset_content_and_bindings_and_rejects_auth_combinations() {
    for generation in [false, true] {
        for (datasets, dataset_bindings) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                classify_sighup_reload(SighupReloadFamilies {
                    generation,
                    datasets,
                    dataset_bindings,
                    ..SighupReloadFamilies::default()
                }),
                SighupReloadRoute::Generation,
                "generation={generation} datasets={datasets} bindings={dataset_bindings}"
            );
            for (tcp_ao, listener_auth) in [(true, false), (false, true)] {
                assert!(
                    matches!(
                        classify_sighup_reload(SighupReloadFamilies {
                            generation,
                            datasets,
                            dataset_bindings,
                            tcp_ao,
                            listener_auth,
                            ..SighupReloadFamilies::default()
                        }),
                        SighupReloadRoute::Rejected { .. }
                    ),
                    "generation={generation} datasets={datasets} bindings={dataset_bindings} tcp_ao={tcp_ao} listener_auth={listener_auth}"
                );
            }
        }
    }
}

#[test]
fn route_keeps_listener_auth_and_tcp_ao_on_the_sequential_path() {
    let route = classify_sighup_reload(SighupReloadFamilies {
        generation: true,
        listener_auth: true,
        tcp_ao: true,
        ..SighupReloadFamilies::default()
    });
    let SighupReloadRoute::Sequential { reasons } = route else {
        panic!("{route:?}");
    };
    assert_eq!(reasons.len(), 2, "{reasons:?}");
}

#[test]
fn diff_config_reports_the_sighup_route_and_listener_inventory() {
    let prior = rs(RS_TOML);
    let generation = rs(&RS_TOML.replace("hold_time = 90", "hold_time = 60"));
    let diff = diff_config(&prior, &generation);
    assert!(!diff.listener_inbound_auth_changed);
    assert_eq!(diff.sighup_route, SighupReloadRoute::Generation);
    let text = format_config_diff(&diff);
    assert!(text.contains("SIGHUP reload route: generation"), "{text}");
    let json = config_diff_json_value(&diff);
    assert_eq!(json["sighup_reload"]["route"], "generation");

    let dir = dataset_config_dir("64500\n");
    let bound = load_dir(&dir).unwrap();
    let mut unbound = bound.clone();
    unbound.policy.datasets.clear();
    unbound.policy.dataset_bindings = rustbgpd_policy::datasets::DatasetBindings::new();
    let diff = diff_config(&unbound, &bound);
    assert!(diff.policy.datasets_changed);
    assert_eq!(
        diff.sighup_route,
        SighupReloadRoute::Generation,
        "a binding change reports the generation route"
    );
    assert_eq!(
        config_diff_json_value(&diff)["sighup_reload"]["route"],
        "generation"
    );

    let md5 = rs(&RS_TOML.replace(
        "hold_time = 180",
        "hold_time = 180\nmd5_password = \"secret\"",
    ));
    let diff = diff_config(&prior, &md5);
    assert!(diff.listener_inbound_auth_changed);
    assert!(
        matches!(&diff.sighup_route, SighupReloadRoute::Sequential { reasons } if reasons.len() == 1),
        "{:?}",
        diff.sighup_route
    );

    let mixed = rs(&format!(
        "{}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"members\"\nremote_asn = 65100\n",
        RS_TOML.replace("hold_time = 90", "hold_time = 60")
    ));
    let diff = diff_config(&prior, &mixed);
    assert!(
        matches!(&diff.sighup_route, SighupReloadRoute::Rejected { reasons } if reasons == &["[[dynamic_neighbors]]".to_string()]),
        "{:?}",
        diff.sighup_route
    );
    let json = config_diff_json_value(&diff);
    assert_eq!(json["sighup_reload"]["route"], "rejected");
    assert!(
        format_config_diff(&diff)
            .contains("reload these families on their own: [[dynamic_neighbors]]")
    );

    let unchanged = diff_config(&prior, &prior);
    assert!(!format_config_diff(&unchanged).contains("SIGHUP reload route"));
}

#[test]
fn bfd_member_reload_rejects_in_place_authentication_but_keeps_owned_generation() {
    for (tcp_ao, listener_auth) in [(true, false), (false, true), (true, true)] {
        let route = classify_sighup_reload(SighupReloadFamilies {
            generation: true,
            bfd_members: true,
            tcp_ao,
            listener_auth,
            ..SighupReloadFamilies::default()
        });
        let SighupReloadRoute::Rejected { reasons } = &route else {
            panic!("BFD must not bypass generation acknowledgement: {route:?}");
        };
        assert!(
            reasons
                .iter()
                .all(|reason| reason.contains("BFD member changes"))
        );
        assert!(
            route
                .describe()
                .contains("reload these families on their own")
        );
    }
    assert_eq!(
        classify_sighup_reload(SighupReloadFamilies {
            bfd_members: true,
            ..SighupReloadFamilies::default()
        }),
        SighupReloadRoute::Generation
    );
}

#[test]
fn bfd_auth_compound_diff_reports_rejection_in_json_and_human_output() {
    let prior = rs(&format!("{RS_TOML}\n[[bfd_profiles]]\nname = \"fast\"\n"));
    let mut candidate = prior.clone();
    candidate.neighbors[0].md5_password = Some("secret".to_string());
    candidate.neighbors[0].bfd = Some(BfdConfig {
        profile: "fast".to_string(),
        enabled: true,
        strict: false,
        multihop: false,
    });
    let diff = diff_config(&prior, &candidate);
    assert!(diff.bfd_members_changed);
    assert_eq!(
        config_diff_json_value(&diff)["sighup_reload"]["route"],
        "rejected"
    );
    let text = format_config_diff(&diff);
    assert!(
        text.contains("reload these families on their own"),
        "{text}"
    );
    assert!(
        text.contains("BFD member changes with listener MD5/GTSM changes"),
        "{text}"
    );
}

#[test]
fn forwarding_state_role_changes_do_not_reconfigure_neighbors() {
    let prior = rs(RS_TOML);
    let mut candidate = prior.clone();
    candidate.fib_tables = vec![crate::test_support::basic_fib_table("dual", 1001)];
    assert_eq!(
        plan_reload_peer_actions(&prior, &candidate).unwrap().len(),
        0
    );
    assert_eq!(
        plan_reload_peer_actions(&candidate, &prior).unwrap().len(),
        0
    );
    let old = prior.resolve_neighbor(&prior.neighbors[0]).unwrap();
    let new = candidate.resolve_neighbor(&candidate.neighbors[0]).unwrap();
    assert_ne!(
        old.transport_config.local_forwarding_state,
        new.transport_config.local_forwarding_state
    );
    let mut retained = old;
    retained.transport_config.local_forwarding_state =
        Some(rustbgpd_transport::ForwardingStateSource::Live(
            std::sync::Arc::new(crate::forwarding_state::ForwardingState::new(&prior)),
        ));
    assert_eq!(resolved_session_change(&retained, &new), None);
}

#[test]
fn forwarding_state_does_not_turn_policy_impact_into_session_reshape() {
    let prior = rs(&format!(
        "{RS_TOML}\n[[dynamic_neighbors]]\nprefix = \"10.30.0.0/16\"\npeer_group = \"members\"\nremote_asn = 65030"
    ));
    let mut candidate = rs(&format!(
        "{}\n[[dynamic_neighbors]]\nprefix = \"10.30.0.0/16\"\npeer_group = \"members\"\nremote_asn = 65030",
        RS_TOML.replace("default_action = \"permit\"", "default_action = \"deny\"")
    ));
    candidate.fib_tables = vec![crate::test_support::basic_fib_table("v4", 1001)];
    let diff = diff_config(&prior, &candidate);
    assert_eq!(diff.effective_neighbor_impact.len(), 3);
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .all(|impact| impact.kind == EffectiveNeighborImpactKind::PolicyChain)
    );
    assert!(
        diff.effective_neighbor_impact
            .iter()
            .any(|impact| impact.is_dynamic_range)
    );
    assert_eq!(
        plan_reload_peer_actions(&prior, &candidate).unwrap().len(),
        0
    );
}

/// A sequential-route candidate that also changes a config-file-only
/// peer-group field is rejected by `--diff` exactly as the reload rejects
/// it, naming the group and field. The same field change alone stays on the
/// generation route, and an API-owned group field keeps the sequential route.
#[test]
fn diff_rejects_sequential_candidate_with_file_only_group_change() {
    let prior = rs(RS_TOML);
    let md5 = RS_TOML.replace(
        "hold_time = 180",
        "hold_time = 180\nmd5_password = \"secret\"",
    );
    let orf = |toml: &str| {
        toml.replace(
            "max_prefixes = 1000",
            "max_prefixes = 1000\nprefix_orf_receive = true",
        )
    };

    let diff = diff_config(&prior, &rs(&orf(&md5)));
    let SighupReloadRoute::Rejected { reasons } = &diff.sighup_route else {
        panic!("{:?}", diff.sighup_route);
    };
    assert_eq!(
        reasons,
        &[
            "peer group \"members\" prefix_orf_receive changed together with listener inbound MD5/GTSM inventory"
                .to_string()
        ]
    );
    assert!(
        format_config_diff(&diff).contains("SIGHUP reload route: rejected"),
        "{}",
        format_config_diff(&diff)
    );

    let alone = diff_config(&prior, &rs(&orf(RS_TOML)));
    assert_eq!(alone.sighup_route, SighupReloadRoute::Generation);

    let api_owned = rs(&md5.replace("hold_time = 90", "hold_time = 60"));
    assert!(matches!(
        diff_config(&prior, &api_owned).sighup_route,
        SighupReloadRoute::Sequential { .. }
    ));
}

#[test]
fn sequential_export_pairing_checks_raw_edits_even_on_different_peers() {
    let prior = rs(RS_TOML);
    let policy = RS_TOML
        .replace("hold_time = 180", "hold_time = 180\nttl_security = true")
        .replace(
            "[policy.definitions.members-out]\ndefault_action = \"permit\"",
            "[policy.definitions.members-out]\ndefault_action = \"deny\"",
        );
    let route = |toml: &str| diff_config(&prior, &rs(toml)).sighup_route;
    for field in [
        "remove_private_as = \"all\"",
        "local_ipv6_nexthop = \"2001:db8::1\"",
        "as_override = true",
    ] {
        let inherited = policy.replace("hold_time = 90", &format!("hold_time = 90\n{field}"));
        assert!(matches!(
            route(&inherited),
            SighupReloadRoute::Rejected { .. }
        ));
        let direct = policy.replace(
            "remote_asn = 65002",
            &format!("remote_asn = 65002\n{field}"),
        );
        assert!(matches!(route(&direct), SighupReloadRoute::Rejected { .. }));
        let unrelated = policy.replace(
            "remote_asn = 65004",
            &format!("remote_asn = 65004\n{field}"),
        );
        assert!(matches!(
            route(&unrelated),
            SighupReloadRoute::Rejected { .. }
        ));
    }
    let live = policy.replace("max_prefixes = 1000", "max_prefixes = 900");
    assert!(matches!(route(&live), SighupReloadRoute::Sequential { .. }));
    let import = live.replace(
        "[policy.definitions.members-in]\ndefault_action = \"permit\"",
        "[policy.definitions.members-in]\ndefault_action = \"deny\"",
    );
    let SighupReloadRoute::Rejected { reasons } = route(&import) else {
        panic!("an import change cannot precede its new limit");
    };
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("inbound prefix limits"))
    );
    let import = policy.replace(
        "[policy.definitions.members-in]\ndefault_action = \"permit\"",
        "[policy.definitions.members-in]\ndefault_action = \"deny\"",
    );
    for edit in [
        (|peer| peer.discard_path_attributes = Some([8].into())) as fn(&mut Neighbor),
        |peer| peer.accept_origin_validation_state = Some(true),
        |peer| peer.next_hop_ownership = Some(crate::config::NextHopOwnershipConfig::StrictPeer),
        |peer| peer.allow_own_as = Some(1),
    ] {
        let conflict = |toml: &str| {
            let mut next = rs(toml);
            edit(&mut next.neighbors[0]);
            sequential_policy_conflict(&prior, &next)
        };
        assert_eq!(conflict(&policy), None, "an export policy edit");
        assert_eq!(conflict(&import), Some("inbound route checks"));
    }
    // These change neither the routes received nor the routes sent.
    for edit in [
        "hold_time = 60",
        "hold_time = 90\nremote_port = 1179",
        "hold_time = 90\npassive = true",
        "hold_time = 90\nconnect_retry_time = 20",
    ] {
        let next = policy.replace("hold_time = 90", edit);
        assert!(
            matches!(route(&next), SighupReloadRoute::Sequential { .. }),
            "{edit}"
        );
    }
}

/// Only a session that a catalog or group step gives a new import policy ahead
/// of its new inbound settings blocks the reload. A record that changes both
/// rebuilds its session once.
#[test]
fn sequential_inbound_checks_follow_only_an_earlier_policy_step() {
    let prior = rs(&format!("{RS_TOML}\n[peer_groups.other]\nhold_time = 90\n"));
    let blocks = |edit: &dyn Fn(&mut Config)| {
        let mut next = prior.clone();
        edit(&mut next);
        sequential_policy_conflict(&prior, &next) == Some("inbound route checks")
    };
    let chain = || vec!["members-in".to_owned()];
    let discard = |config: &mut Config, member: usize| {
        config.neighbors[member].discard_path_attributes = Some([8].into());
    };
    let deny = |config: &mut Config| {
        let policy = config.policy.definitions.get_mut("members-in").unwrap();
        policy.default_action = "deny".into();
    };
    let group = |config: &mut Config, name: &str, edit: fn(&mut PeerGroupConfig)| {
        edit(config.peer_groups.get_mut(name).unwrap());
    };
    // One rebuild: the neighbor's own record, or one group definition.
    assert!(!blocks(&|next| {
        discard(next, 2);
        next.neighbors[2].import_policy_chain = chain();
    }));
    assert!(!blocks(&|next| {
        group(next, "members", |group| {
            group.import_policy_chain.clear();
            group.discard_path_attributes = Some([8].into());
        });
    }));
    // The policy that moves is not the one this neighbor runs.
    assert!(!blocks(&|next| {
        discard(next, 2);
        deny(next);
        group(next, "members", |group| group.import_policy_chain.clear());
        next.neighbors[0].import_policy_chain = chain();
    }));
    // The catalog or group step moves the policy of the old session.
    assert!(blocks(&|next| {
        discard(next, 0);
        deny(next);
    }));
    assert!(blocks(&|next| {
        discard(next, 0);
        group(next, "members", |group| group.import_policy_chain.clear());
    }));
    assert!(blocks(&|next| {
        deny(next);
        group(next, "members", |group| {
            group.discard_path_attributes = Some([8].into());
        });
    }));
    // A reassignment brings the new group's settings with the neighbor step.
    assert!(blocks(&|next| {
        deny(next);
        group(next, "other", |group| {
            group.discard_path_attributes = Some([8].into());
        });
        next.neighbors[0].peer_group = Some("other".into());
    }));
    // So does a neighbor that leaves: it runs until the neighbor step.
    let departing = |next: &mut Config| {
        next.neighbors.remove(2);
        next.policy
            .definitions
            .get_mut("unused")
            .unwrap()
            .default_action = "deny".into();
    };
    let mut leaver = prior.clone();
    let unused = leaver.policy.definitions["members-in"].clone();
    leaver.policy.definitions.insert("unused".into(), unused);
    leaver.neighbors[2].import_policy_chain = vec!["unused".into()];
    leaver.neighbors[2].peer_group = Some("other".into());
    for (edit, conflict) in [
        ((|_| {}) as fn(&mut PeerGroupConfig), None),
        (
            |group| group.discard_path_attributes = Some([8].into()),
            Some("inbound route checks"),
        ),
        (
            |group| group.max_prefixes = Some(9),
            Some("inbound prefix limits"),
        ),
    ] {
        let mut next = leaver.clone();
        departing(&mut next);
        group(&mut next, "other", edit);
        assert_eq!(sequential_policy_conflict(&leaver, &next), conflict);
    }
    // A shared edit may reach every neighbor.
    assert!(blocks(&|next| {
        discard(next, 2);
        next.policy.import_chain = chain();
    }));
}

/// A group policy that the neighbor's own chain or inline policy overrides is
/// not the one its session runs, whether the catalog or the group step moves it.
#[test]
fn sequential_inbound_checks_skip_an_overridden_group() {
    let prior = rs(RS_TOML);
    let discard = |config: &mut Config, member: usize| {
        config.neighbors[member].discard_path_attributes = Some([8].into());
    };
    let deny = |config: &mut Config| {
        let policy = config.policy.definitions.get_mut("members-in").unwrap();
        policy.default_action = "deny".into();
    };
    let inline = parse(
        &RS_TOML.replace(
            "remote_asn = 65002",
            "remote_asn = 65002\nimport_policy = [{ action = \"deny\", prefix = \"0.0.0.0/0\", le = 32 }]",
        ),
    )
    .unwrap()
    .neighbors[0]
        .import_policy
        .clone();
    let own_policy = |chain: bool| {
        let mut prior = prior.clone();
        if chain {
            let kept = prior.policy.definitions["members-in"].clone();
            prior.policy.definitions.insert("own".into(), kept);
            prior.neighbors[0].import_policy_chain = vec!["own".into()];
        } else {
            prior.neighbors[0].import_policy.clone_from(&inline);
        }
        prior
    };
    for prior in [own_policy(true), own_policy(false)] {
        for edit in [deny as fn(&mut Config), |next| {
            let members = next.peer_groups.get_mut("members").unwrap();
            members.import_policy_chain.clear();
        }] {
            let mut next = prior.clone();
            edit(&mut next);
            discard(&mut next, 0);
            assert_eq!(sequential_policy_conflict(&prior, &next), None);
            // The other member runs the group's policy.
            discard(&mut next, 1);
            assert_eq!(
                sequential_policy_conflict(&prior, &next),
                Some("inbound route checks")
            );
        }
    }
    // The neighbor's own setting likewise overrides that of a new group.
    let mut own_setting = prior.clone();
    let mut other = own_setting.peer_groups["members"].clone();
    other.import_policy_chain.clear();
    own_setting.peer_groups.insert("other".into(), other);
    discard(&mut own_setting, 0);
    let mut next = own_setting.clone();
    deny(&mut next);
    let other = next.peer_groups.get_mut("other").unwrap();
    other.discard_path_attributes = Some([9].into());
    next.neighbors[0].peer_group = Some("other".into());
    assert_eq!(sequential_policy_conflict(&own_setting, &next), None);
    // Spelling out a default changes nothing.
    let mut next = prior.clone();
    deny(&mut next);
    next.neighbors[0].accept_origin_validation_state = Some(false);
    next.neighbors[0].discard_path_attributes = Some([].into());
    assert_eq!(sequential_policy_conflict(&prior, &next), None);
    // Neither does an edit of a group whose only member overrides it. Accepted
    // dynamic members run the group's values, and may outlive their range.
    let mut members = prior.clone();
    members.neighbors[0].import_policy.clone_from(&inline);
    members.neighbors[0].discard_path_attributes = Some([9].into());
    members.neighbors[1].peer_group = None;
    let mut ranged = members.clone();
    let range = "[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"members\"\n";
    ranged.dynamic_neighbors = rs(&format!("{RS_TOML}\n{range}")).dynamic_neighbors;
    let mut memberless = members.clone();
    memberless.neighbors[0].peer_group = None;
    let conflict = Some("inbound route checks");
    for (prior, expected) in [(members, None), (ranged, conflict), (memberless, conflict)] {
        let mut next = prior.clone();
        deny(&mut next);
        let group = next.peer_groups.get_mut("members").unwrap();
        group.discard_path_attributes = Some([8].into());
        assert_eq!(sequential_policy_conflict(&prior, &next), expected);
    }
}

/// A reload applies a neighbor's own limit in place. A transaction rebuilds
/// every changed neighbor, whatever the field.
#[test]
fn a_transaction_counts_each_changed_neighbor_as_a_reset() {
    let prior = rs(RS_TOML);
    let mut next = prior.clone();
    next.neighbors[2].max_prefixes = Some(77);
    let mut diff = diff_config(&prior, &next);
    assert!(!diff.neighbors.changed[0].changes[0].resets_session());
    assert_eq!(diff.session_reset_entries(), 0);
    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 1);
    assert!(!diff.neighbors.changed[0].changes[0].resets_session());
}

/// A reload keeps the session of a neighbor whose edit resolves to the values
/// it runs, so the reset count leaves it out.
#[test]
fn an_edit_that_resolves_to_the_same_session_is_not_a_reset() {
    let prior = rs(RS_TOML);
    let own = |line: &str| format!("remote_asn = 65002\n{line}");
    for (edit, resets) in [
        (own("hold_time = 90"), 0),
        (own("discard_path_attributes = []"), 0),
        (own("hold_time = 30"), 1),
    ] {
        let next = rs(&RS_TOML.replace("remote_asn = 65002", &edit));
        let diff = diff_config(&prior, &next);
        assert_eq!(diff.sighup_route, SighupReloadRoute::Generation);
        assert_eq!(diff.neighbors.changed.len(), 1);
        let replaced = plan_reload_peer_actions(&prior, &next)
            .unwrap()
            .iter()
            .filter(|action| action.kind == ReloadPeerActionKind::Replace)
            .count();
        assert_eq!((diff.session_reset_entries(), replaced), (resets, resets));
    }
}

#[test]
fn effective_roundtrip_counts_only_a_real_session_change() {
    let prior = rs(RS_TOML);
    let mut next = prior.effective_redacted();
    next.neighbors[1].hold_time = Some(60);
    let mut diff = diff_config(&prior, &next);
    assert_eq!(diff.session_reset_entries(), 1);
    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 1);
    let fields = &diff.neighbors.changed;
    let pinned = fields.iter().find(|n| n.address == "10.0.0.2").unwrap();
    let hold = pinned
        .changes
        .iter()
        .find(|c| c.field == "hold_time")
        .unwrap();
    assert_eq!(serde_json::to_value(hold).unwrap()["impact"], "config_only");
    assert!(hold.render().contains("configuration only"));
}

#[test]
fn effective_roundtrip_pins_an_inherited_value_until_undo() {
    let prior = rs(RS_TOML);
    let mut pinned = prior.clone();
    pinned.neighbors[0].hold_time = Some(90);
    for (from, to) in [(&prior, &pinned), (&pinned, &prior)] {
        let mut diff = diff_config(from, to);
        diff.expect_transaction_resets();
        assert_eq!(diff.session_reset_entries(), 0);
        assert_eq!(
            classify_config_transaction_v1(&diff).supported_sections,
            [TRANSACTION_NEIGHBOR_MODIFY_SECTION]
        );
    }
    for (base, count) in [(&pinned, 1), (&prior, 2)] {
        let mut next = base.clone();
        next.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
        let mut diff = diff_config(base, &next);
        assert_eq!(diff.session_reset_entries(), count);
        diff.expect_transaction_resets();
        assert_eq!(diff.session_reset_entries(), count);
    }
}

#[test]
fn effective_roundtrip_keeps_overrides_on_the_sequential_route() {
    let mut prior = rs(RS_TOML);
    prior.neighbors[0].hold_time = Some(90);
    let mut next = prior.clone();
    next.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
    next.neighbors[2].ttl_security = Some(true);
    let diff = diff_config(&prior, &next);
    assert!(matches!(
        diff.sighup_route,
        SighupReloadRoute::Sequential { .. }
    ));
    assert_eq!(diff.session_reset_entries(), 2);
}

/// The group edit and the member that keeps the old value are in one file.
#[test]
fn a_member_pinned_against_a_group_edit_in_the_same_file_counts_its_resets() {
    let prior = rs(RS_TOML);
    let mut next = prior.clone();
    next.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
    next.neighbors[0].hold_time = Some(90);
    let mut diff = diff_config(&prior, &next);
    assert!(matches!(diff.sighup_route, SighupReloadRoute::Generation));
    assert_eq!(diff.session_reset_entries(), 1);
    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 1);

    next.neighbors[2].ttl_security = Some(true);
    let mut diff = diff_config(&prior, &next);
    assert!(matches!(
        diff.sighup_route,
        SighupReloadRoute::Sequential { .. }
    ));
    // The group step moves the pinned member to 60, its own edit back to 90.
    assert_eq!(diff.session_reset_entries(), 3);
    let text = format_config_diff(&diff);
    assert!(text.contains("10.0.0.2 resets at the group step"), "{text}");
    assert!(text.contains("session reset: group applies before member override"));
    let json = config_diff_json_value(&diff);
    let pin = &json["reload_applied"]["neighbors"]["changed"][0];
    assert_eq!(pin["address"], "10.0.0.2");
    assert_eq!(pin["changes"][0]["impact"], "session_reset");

    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 2);
    let text = format_config_diff(&diff);
    assert!(
        !text.contains("group step") && !text.contains("group applies before"),
        "{text}"
    );
    assert!(
        text.contains("hold_time: (unset) → 90  [configuration only]"),
        "{text}"
    );
    let json = config_diff_json_value(&diff);
    let pin = &json["reload_applied"]["neighbors"]["changed"][0];
    assert_eq!(pin["changes"][0]["impact"], "config_only");
}

#[test]
fn explicit_inherited_timer_beside_a_description_is_not_a_reload_reset() {
    let prior = rs(RS_TOML);
    let mut next = prior.clone();
    next.neighbors[0].hold_time = Some(90);
    next.neighbors[0].description = Some("new label".into());
    let mut diff = diff_config(&prior, &next);
    assert_eq!(diff.sighup_route, SighupReloadRoute::Generation);
    assert_eq!(diff.session_reset_entries(), 0);
    let text = format_config_diff(&diff);
    assert!(
        text.contains("hold_time: (unset) → 90  [configuration only]"),
        "{text}"
    );
    let json = config_diff_json_value(&diff);
    let changes = &json["reload_applied"]["neighbors"]["changed"][0]["changes"];
    assert_eq!(changes[0]["impact"], "hot_applied");
    assert_eq!(changes[1]["impact"], "config_only");
    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 1);
}

#[test]
fn effective_roundtrip_includes_a_bound_port_without_mixing_executors() {
    let prior = rs(&format!(
        "{RS_TOML}\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\nfamilies = [\"ipv6_unicast\"]\n"
    ));
    let mut next = prior.effective_redacted();
    let mut diff = diff_config(&prior, &next);
    let class = classify_config_transaction_v1(&diff);
    assert!(class.is_committable(), "{class:?}");
    diff.expect_transaction_resets();
    assert_eq!(diff.session_reset_entries(), 0);
    next.neighbors[0].hold_time = Some(60);
    assert!(!classify_config_transaction_v1(&diff_config(&prior, &next)).is_committable());
}

/// The static-neighbor executor refuses to add, delete or edit a neighbor with
/// inbound authentication, so its plan must not be committable.
#[test]
fn a_transaction_plan_rejects_a_neighbor_with_listener_authentication() {
    let neighbor = |auth: &str| {
        rs(&format!(
            "{RS_TOML}\n[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\n{auth}\n"
        ))
    };
    let (absent, plain) = (rs(RS_TOML), neighbor(""));
    let classify =
        |old: &Config, new: &Config| classify_config_transaction_v1(&diff_config(old, new));
    assert!(classify(&absent, &plain).is_committable());
    assert!(classify(&plain, &absent).is_committable());
    for auth in ["md5_password = \"secret\"", "ttl_security = true"] {
        let secured = neighbor(auth);
        for (old, new) in [
            (&absent, &secured),
            (&secured, &absent),
            (&plain, &secured),
            (&secured, &plain),
        ] {
            assert_eq!(
                classify(old, new).unsupported_sections,
                ["listener MD5/GTSM authentication (apply via SIGHUP reload)"]
            );
        }
    }
}

/// The reset count of a group edit follows what the reload does: a member that
/// overrides the changed field, a purely in-place edit and accepted dynamic
/// members keep their sessions. A transaction rebuilds or resets them all.
#[test]
fn group_edit_counts_the_sessions_that_reset() {
    let base = format!(
        "{}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"members\"\n",
        RS_TOML
            .replace("max_prefixes", "route_server_client = true\nmax_prefixes")
            .replace(
                "remote_asn = 65002",
                "remote_asn = 65002\nslow_peer_duration = 23\nmin_hold_time = 10",
            )
    );
    let prior = rs(&base);
    let count = |fields: &str, auth: &str| {
        let limit = format!("max_prefixes = 900\n{fields}");
        let next = rs(&base
            .replace("max_prefixes = 1000", &limit)
            .replace("remote_asn = 65004", &format!("remote_asn = 65004\n{auth}")));
        let mut diff = diff_config(&prior, &next);
        let resets = |diff: &ConfigDiff| {
            let summary = &config_diff_json_value(diff)["summary"];
            assert_eq!(
                summary["dynamic_ranges_with_resets"],
                usize::from(diff.applied_by_transaction || fields.contains("discard"))
            );
            summary["sessions_will_reset"].clone()
        };
        let reload = resets(&diff);
        if auth.is_empty() {
            assert_eq!(diff.sighup_route, SighupReloadRoute::Generation);
            let actions = plan_reload_peer_actions(&prior, &next).unwrap();
            let replaced = (actions.iter())
                .filter(|action| action.kind == ReloadPeerActionKind::Replace)
                .count();
            assert_eq!(reload, replaced, "{}", format_config_diff(&diff));
        } else {
            assert!(matches!(
                diff.sighup_route,
                SighupReloadRoute::Sequential { .. }
            ));
        }
        diff.expect_transaction_resets();
        (reload, resets(&diff))
    };
    assert_eq!(count("", ""), (0.into(), 2.into()));
    assert_eq!(count("slow_peer_duration = 73", ""), (1.into(), 2.into()));
    assert_eq!(count("min_hold_time = 30", ""), (1.into(), 2.into()));
    assert_eq!(
        count("discard_path_attributes = [8]", ""),
        (2.into(), 2.into())
    );
    // The authentication edit resets its own neighbor. On that route a group
    // edit rebuilds every static member, or none, also one that overrides the
    // changed field.
    let auth = "ttl_security = true";
    assert_eq!(count("", auth), (1.into(), 3.into()));
    assert_eq!(count("min_hold_time = 30", auth), (3.into(), 3.into()));
}

#[test]
fn a_dynamic_range_is_not_one_session() {
    let mut prior = rs(&format!(
        "{RS_TOML}\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"members\"\n"
    ));
    prior.neighbors.clear();
    let mut next = prior.clone();
    next.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
    let mut diff = diff_config(&prior, &next);
    diff.expect_transaction_resets();
    let summary = &config_diff_json_value(&diff)["summary"];
    assert_eq!(summary["sessions_will_reset"], 0);
    assert_eq!(summary["dynamic_ranges_with_resets"], 1);
    let line = plan_summary_line(&diff);
    assert!(
        line.contains("eligible sessions in 1 dynamic range"),
        "{line}"
    );
    assert!(!line.contains("1 session will reset") && !line.contains("no session resets"));
}

#[test]
fn sequential_auth_edit_can_add_or_remove_a_neighbor_with_import_limits() {
    let prior = rs(RS_TOML);
    let auth = RS_TOML.replace("hold_time = 180", "hold_time = 180\nttl_security = true");
    let with_peer = rs(&format!(
        "{auth}\n[[neighbors]]\naddress = \"10.0.0.77\"\nremote_asn = 65077\n\
         import_policy_chain = [\"members-in\"]\nmax_prefixes = 10"
    ));
    for (from, to) in [(&prior, &with_peer), (&with_peer, &prior)] {
        let route = diff_config(from, to).sighup_route;
        assert!(
            matches!(route, SighupReloadRoute::Sequential { .. }),
            "{route:?}"
        );
    }
}

#[test]
fn sequential_export_pairing_rejects_moving_stripping_from_group_to_members() {
    let deny = RS_TOML.replace(
        "[policy.definitions.members-out]\ndefault_action = \"permit\"",
        "[policy.definitions.members-out]\ndefault_action = \"deny\"",
    );
    let prior = rs(&deny.replace(
        "hold_time = 90",
        "hold_time = 90\nremove_private_as = \"all\"",
    ));
    let moved = RS_TOML.replace(
        "peer_group = \"members\"",
        "peer_group = \"members\"\nremove_private_as = \"all\"",
    );
    let sequential = moved.replace("hold_time = 180", "hold_time = 180\nttl_security = true");
    assert!(matches!(
        diff_config(&prior, &rs(&sequential)).sighup_route,
        SighupReloadRoute::Rejected { .. }
    ));
    assert_eq!(
        diff_config(&prior, &rs(&moved)).sighup_route,
        SighupReloadRoute::Generation
    );
}

#[test]
fn sequential_export_pairing_rejects_dynamic_chain_attachment_with_rs_mode() {
    let initial = format!(
        "{RS_TOML}\n[[dynamic_neighbors]]\nprefix = \"10.9.0.0/24\"\npeer_group = \"members\"\nremote_asn = 65030\n"
    );
    let auth = initial.replace("hold_time = 180", "hold_time = 180\nttl_security = true");
    let attached = auth.replace(
        "export_policy_chain = [\"members-out\"]",
        "export_policy_chain = [\"members-in\"]",
    );
    let combined = attached.replace(
        "hold_time = 90",
        "hold_time = 90\nroute_server_client = true",
    );
    let prior = rs(&initial);
    assert!(matches!(
        diff_config(&prior, &rs(&attached)).sighup_route,
        SighupReloadRoute::Sequential { .. }
    ));
    assert!(matches!(
        diff_config(&prior, &rs(&combined)).sighup_route,
        SighupReloadRoute::Rejected { .. }
    ));
}

fn check_sequential_export_edit(
    prior: &Config,
    name: &str,
    edit: fn(&mut Config),
    other: fn(&mut Config),
) {
    let mut next = prior.clone();
    edit(&mut next);
    assert_eq!(
        sequential_policy_conflict(prior, &next),
        None,
        "{name} alone"
    );
    other(&mut next);
    let expected = Some("export settings");
    assert_eq!(
        sequential_policy_conflict(prior, &next),
        expected,
        "{name} paired"
    );
    assert_eq!(
        sequential_policy_conflict(&next, prior),
        expected,
        "{name} undone"
    );
}

/// Every compared field counts on its own side of the pair, on a group and on
/// a neighbor, and so does each way a record can appear, move or go away.
#[test]
fn sequential_export_conflict_covers_every_field_and_record_change() {
    type Edit = fn(&mut Config);
    // Neighbor and PeerGroupConfig share these fields but no type.
    macro_rules! edits {
        ($($field:ident = $value:expr),* $(,)?) => {
            [$((
                stringify!($field),
                (|config| config.peer_groups.get_mut("members").unwrap().$field = $value) as Edit,
                (|config| config.neighbors[2].$field = $value) as Edit,
            )),*]
        };
    }
    let settings = edits! {
        route_server_client = Some(true),
        rs_control_communities = Some(true),
        interpret_rfc1997 = Some(false),
        route_reflector_client = Some(true),
        orr_vantage = Some("pop".into()),
        per_client_best = Some(true),
        local_ipv6_nexthop = Some("2001:db8::1".into()),
        remove_private_as = Some("all".into()),
        send_non_transitive_extended_communities = Some(true),
        role = Some(BgpRoleConfig::Provider),
        families = vec!["ipv6_unicast".into()],
        disable_ipv4_unicast = Some(true),
        link_local_next_hop = Some(true),
        prefix_orf_receive = Some(true),
        add_path = Some(toml::from_str("receive = true").unwrap()),
        llgr_stale_time = Some(60),
    };
    let policies = edits! {
        import_policy = vec![toml::from_str("action = \"deny\"").unwrap()],
        export_policy = vec![toml::from_str("action = \"deny\"").unwrap()],
        import_policy_chain = vec!["other".into()],
        export_policy_chain = vec!["other".into()],
        conditional_advertisements = vec!["backup".into()],
    };
    let set_policy: Edit = |config| {
        let definitions = &mut config.policy.definitions;
        definitions.get_mut("members-out").unwrap().default_action = "deny".into();
    };
    let set_setting: Edit = |config| {
        config.neighbors[1].remove_private_as = Some("all".into());
    };
    let check = check_sequential_export_edit;
    let prior = rs(RS_TOML);
    for (name, group, neighbor) in settings {
        check(&prior, name, group, set_policy);
        check(&prior, name, neighbor, set_policy);
    }
    for (name, group, neighbor) in policies {
        check(&prior, name, group, set_setting);
        check(&prior, name, neighbor, set_setting);
    }
    check(
        &prior,
        "remote ASN",
        |config| config.neighbors[2].remote_asn = config.neighbors[1].remote_asn,
        set_policy,
    );
    // An added or, undone, a removed record brings its own settings.
    check(
        &prior,
        "group record",
        |config| {
            let group = PeerGroupConfig {
                route_server_client: Some(true),
                ..Default::default()
            };
            config.peer_groups.insert("edge".into(), group);
        },
        set_policy,
    );
    check(
        &prior,
        "neighbor record",
        |config| {
            let mut added = config.neighbors[2].clone();
            added.address = "10.0.0.7".into();
            added.route_server_client = Some(true);
            config.neighbors.push(added);
        },
        set_policy,
    );
    // Moving to another group changes what the neighbor inherits although
    // neither its own record nor either group does.
    let mut prior = prior;
    let mut edge = prior.peer_groups["members"].clone();
    edge.route_server_client = Some(true);
    prior.peer_groups.insert("edge".into(), edge);
    check(
        &prior,
        "group move",
        |config| config.neighbors[0].peer_group = Some("edge".into()),
        set_policy,
    );
}

/// A group added on the sequential route has no running group to keep its
/// config-file-only fields in, and the outbound-limit step only updates
/// groups that already exist. Either kind of field on an added group
/// rejects the candidate; an outbound-limit change on an existing group
/// stays on the sequential route.
#[test]
fn diff_rejects_sequential_candidate_adding_group_with_file_only_fields() {
    let prior = rs(RS_TOML);
    let md5 = RS_TOML.replace(
        "hold_time = 180",
        "hold_time = 180\nmd5_password = \"secret\"",
    );
    for (field, line) in [
        ("prefix_orf_receive", "prefix_orf_receive = true"),
        (
            "max_prefixes_out_ipv4_unicast",
            "max_prefixes_out_ipv4_unicast = 100",
        ),
    ] {
        let added = rs(&format!(
            "{md5}\n[peer_groups.edge]\nhold_time = 90\n{line}\n"
        ));
        let SighupReloadRoute::Rejected { reasons } = diff_config(&prior, &added).sighup_route
        else {
            panic!("added group with {field} must be rejected");
        };
        assert_eq!(
            reasons,
            [format!(
                "peer group \"edge\" {field} changed together with listener inbound MD5/GTSM inventory"
            )]
        );
    }

    let existing = rs(&md5.replace(
        "max_prefixes = 1000",
        "max_prefixes = 1000\nmax_prefixes_out_ipv4_unicast = 100",
    ));
    assert!(matches!(
        diff_config(&prior, &existing).sighup_route,
        SighupReloadRoute::Sequential { .. }
    ));
}

/// A sequential candidate that changes only one config-file-only field, such
/// as a slow-peer knob, is rejected and the field is named. So is a group
/// `admin_down`: no sequential group step disables a member.
#[test]
fn diff_rejects_sequential_candidate_changing_only_one_file_only_field() {
    let prior = rs(RS_TOML);
    let md5 = RS_TOML.replace(
        "hold_time = 180",
        "hold_time = 180\nmd5_password = \"secret\"",
    );
    for (field, line) in [
        ("slow_peer_threshold_pct", "slow_peer_threshold_pct = 80"),
        ("slow_peer_duration", "slow_peer_duration = 30"),
        ("slow_peer_isolation", "slow_peer_isolation = true"),
        ("admin_down", "admin_down = true"),
    ] {
        let candidate = rs(&md5.replace(
            "max_prefixes = 1000",
            &format!("max_prefixes = 1000\n{line}"),
        ));
        let SighupReloadRoute::Rejected { reasons } = diff_config(&prior, &candidate).sighup_route
        else {
            panic!("{field} change must be rejected");
        };
        assert_eq!(
            reasons,
            [format!(
                "peer group \"members\" {field} changed together with listener inbound MD5/GTSM inventory"
            )]
        );
    }
}

#[test]
fn plan_hot_updates_an_admin_down_change_and_replaces_with_a_session_edit() {
    let prior = rs(RS_TOML);
    let candidate = rs(&RS_TOML.replace(
        "max_prefixes = 1000",
        "max_prefixes = 1000\nadmin_down = true\nadmin_down_reason = \"maintenance\"",
    ));
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    assert_eq!(
        action(&actions, "10.0.0.2"),
        Some(ReloadPeerActionKind::HotUpdate)
    );
    assert_eq!(
        action(&actions, "10.0.0.3"),
        Some(ReloadPeerActionKind::HotUpdate)
    );
    assert_eq!(actions.len(), 2, "{actions:?}");

    // A reason-only edit while down is still a hot (bookkeeping) update.
    let reason_only = rs(&RS_TOML.replace(
        "max_prefixes = 1000",
        "max_prefixes = 1000\nadmin_down = true\nadmin_down_reason = \"extended\"",
    ));
    let actions = plan_reload_peer_actions(&candidate, &reason_only).unwrap();
    assert_eq!(
        action(&actions, "10.0.0.2"),
        Some(ReloadPeerActionKind::HotUpdate)
    );

    // Together with a session-bound edit the peer is replaced.
    let with_reset = rs(&RS_TOML.replace("hold_time = 180", "hold_time = 120\nadmin_down = true"));
    let actions = plan_reload_peer_actions(&prior, &with_reset).unwrap();
    assert_eq!(
        action(&actions, "2001:db8::4"),
        Some(ReloadPeerActionKind::Replace)
    );

    // The sequential path classifies the raw fields the same way.
    let old = &prior.neighbors[2];
    let mut new = old.clone();
    new.admin_down = Some(true);
    assert_eq!(
        diff_neighbors(&prior.neighbors, std::slice::from_ref(&new))
            .changed
            .len(),
        1
    );
    assert!(neighbor_change_hot_applicable(old, &new));
    new.admin_down_reason = Some("maintenance".to_string());
    assert!(neighbor_change_hot_applicable(old, &new));
}

/// A BMP monitor-view edit changes only session flags the peer manager
/// switches live; no static neighbor is reshaped or hot-updated.
#[test]
fn bmp_monitor_view_changes_do_not_move_neighbor_sessions() {
    let with_monitor = |monitor: &str| {
        rs(&format!(
            "{RS_TOML}\n[bmp]\n[[bmp.collectors]]\naddress = \"192.0.2.10:5000\"\nmonitor = [{monitor}]\n"
        ))
    };
    let prior = with_monitor("\"rib_in_pre\"");
    let candidate = with_monitor("\"rib_in_pre\", \"rib_in_post\", \"rib_out_post\"");
    let diff = diff_config(&prior, &candidate);
    assert!(diff.bmp_changed);
    assert!(diff.has_reload_applied_changes());
    assert!(!diff.has_restart_required_changes());
    assert!(
        diff.bmp_changes
            .iter()
            .all(|change| change.impact == Some(ConfigFieldImpact::HotApplied)),
        "{:?}",
        diff.bmp_changes
    );
    assert!(
        diff.effective_neighbor_impact.is_empty(),
        "{:?}",
        diff.effective_neighbor_impact
    );
    assert_eq!(plan_reload_peer_actions(&prior, &candidate).unwrap(), []);
    assert_eq!(
        diff.sighup_route,
        SighupReloadRoute::Sequential {
            reasons: Vec::new()
        }
    );
}

/// BMP edits ride the generation route when a neighbor changes with them,
/// and are refused beside the sequential authentication protocols.
#[test]
fn bmp_reload_route_is_generation_with_neighbors_and_rejects_auth_combinations() {
    let bmp = |monitor: &str| {
        format!(
            "{RS_TOML}\n[bmp]\n[[bmp.collectors]]\naddress = \"192.0.2.10:5000\"\nmonitor = [{monitor}]\n"
        )
    };
    let prior = rs(&bmp("\"rib_in_pre\""));
    let candidate = rs(&bmp("\"rib_in_pre\", \"rib_out_post\"")
        .replace("remote_asn = 65003", "remote_asn = 65013"));
    let diff = diff_config(&prior, &candidate);
    assert_eq!(diff.sighup_route, SighupReloadRoute::Generation);
    assert!(diff.bmp_changed);
    assert!(
        plan_reload_peer_actions(&prior, &candidate)
            .unwrap()
            .iter()
            .any(|action| action.kind == ReloadPeerActionKind::Replace)
    );

    for (tcp_ao, listener_auth, reason) in [
        (true, false, "BMP changes with TCP-AO keyring rotation"),
        (false, true, "BMP changes with listener MD5/GTSM changes"),
    ] {
        assert_eq!(
            classify_sighup_reload(SighupReloadFamilies {
                generation: true,
                bmp: true,
                tcp_ao,
                listener_auth,
                ..SighupReloadFamilies::default()
            }),
            SighupReloadRoute::Rejected {
                reasons: vec![reason.to_string()]
            }
        );
    }
}
