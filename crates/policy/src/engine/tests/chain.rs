use super::*;
use crate::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use crate::sets::AsnSet;

fn dataset_chain(handle: &Arc<DatasetHandle>, decision: &str) -> PolicyChain {
    let name = handle.name();
    let source = format!(
        "dataset asn-set {name}
         policy p {{ term t {{ if route.origin-as in {name} {{ {decision} }} }} }}"
    );
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(handle));
    let compiled = crate::rpol::RpolFile::parse(&source)
        .unwrap()
        .compile_policy_bound("p", &[], &mut crate::sets::SetStore::new(), &bindings)
        .unwrap()
        .unwrap();
    PolicyChain::from_named(vec![NamedPolicy::from_rpol("p".into(), Arc::new(compiled))])
}

#[test]
fn groupability_fingerprint_tracks_dataset_identity_not_refresh_state() {
    let data = |asn| DatasetData::Asn(AsnSet::new([asn]));
    let handle = Arc::new(DatasetHandle::new("asns", DatasetKind::Asn, data(64512)));
    let original = dataset_chain(&handle, "reject");
    let before = original.groupability_fingerprint();
    let unchanged = |chain: PolicyChain| {
        assert_eq!(original, chain);
        assert_eq!(before, chain.groupability_fingerprint());
    };
    assert_eq!(handle.refresh(data(64513)), Some(2));
    unchanged(original.clone());
    unchanged(dataset_chain(
        &Arc::new(handle.staged(data(64514))),
        "reject",
    ));
    handle.record_error("bad record");
    unchanged(original.clone());
    handle.clear_error();
    unchanged(original.clone());

    let renamed = Arc::new(DatasetHandle::new("more", DatasetKind::Asn, data(64513)));
    for changed in [
        dataset_chain(&Arc::new(handle.retirement_copy()), "reject"),
        dataset_chain(&renamed, "reject"),
        dataset_chain(&handle, "accept"),
    ] {
        assert_ne!(original, changed);
        assert_ne!(before, changed.groupability_fingerprint());
    }
}

#[test]
fn groupability_fingerprint_work_is_independent_of_dataset_size() {
    let bytes = |size| {
        let data = DatasetData::Asn(AsnSet::new(1..=size));
        let handle = Arc::new(DatasetHandle::new("asns", DatasetKind::Asn, data));
        let chain = dataset_chain(&handle, "reject");
        FINGERPRINT_BYTES.set(0);
        let _ = chain.groupability_fingerprint();
        FINGERPRINT_BYTES.get()
    };
    let small = bytes(1);
    assert!(small > 0);
    assert_eq!(small, bytes(4096));
}

#[test]
fn warm_checkpoint_excludes_external_datasets_across_refresh() {
    let data = |asn| DatasetData::Asn(AsnSet::new([asn]));
    let handle = Arc::new(DatasetHandle::new("asns", DatasetKind::Asn, data(64512)));
    let chain = dataset_chain(&handle, "reject");
    let excluded = Err("import policy depends on an external dataset");
    assert_eq!(chain.warm_checkpoint_identity_v1(), excluded);
    assert_eq!(handle.refresh(data(64513)), Some(2));
    assert_eq!(chain.warm_checkpoint_identity_v1(), excluded);
}

// -----------------------------------------------------------------------
// RouteModifications::merge_from
// -----------------------------------------------------------------------

#[test]
fn merge_from_scalar_later_wins() {
    let mut base = RouteModifications {
        set_local_pref: Some(100),
        set_med: Some(50),
        ..Default::default()
    };
    let other = RouteModifications {
        set_local_pref: Some(200),
        // set_med: None — should not overwrite
        ..Default::default()
    };
    base.merge_from(other);
    assert_eq!(base.set_local_pref, Some(200));
    assert_eq!(base.set_med, Some(50));
}

#[test]
fn merge_from_lists_accumulate() {
    let mut base = RouteModifications {
        communities_add: vec![100],
        ..Default::default()
    };
    let other = RouteModifications {
        communities_add: vec![200],
        communities_remove: vec![300],
        ..Default::default()
    };
    base.merge_from(other);
    assert_eq!(base.communities_add, vec![100, 200]);
    assert_eq!(base.communities_remove, vec![300]);
}

#[test]
fn merge_from_later_remove_cancels_earlier_add() {
    let mut base = RouteModifications {
        communities_add: vec![100],
        ..Default::default()
    };
    let other = RouteModifications {
        communities_remove: vec![100],
        ..Default::default()
    };
    base.merge_from(other);
    assert_eq!(base.communities_add.len(), 0);
    assert_eq!(base.communities_remove, vec![100]);
}

#[test]
fn merge_from_later_add_cancels_earlier_remove() {
    let mut base = RouteModifications {
        communities_remove: vec![100],
        ..Default::default()
    };
    let other = RouteModifications {
        communities_add: vec![100],
        ..Default::default()
    };
    base.merge_from(other);
    assert_eq!(base.communities_add, vec![100]);
    assert_eq!(base.communities_remove.len(), 0);
}

#[test]
fn chain_later_remove_overrides_earlier_add() {
    let p1 = Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                communities_add: vec![100],
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Permit,
    };
    let p2 = Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                communities_remove: vec![100],
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Permit,
    };
    let chain = PolicyChain::new(vec![p1, p2]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Permit);
    assert_eq!(r.modifications.communities_add.len(), 0);
    assert_eq!(r.modifications.communities_remove, vec![100]);
}

// -----------------------------------------------------------------------
// PolicyChain
// -----------------------------------------------------------------------

fn make_permit_policy_with_lp(lp: u32) -> Policy {
    Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                set_local_pref: Some(lp),
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Permit,
    }
}

fn make_deny_all_policy() -> Policy {
    Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }
}

fn eval_chain(chain: &PolicyChain) -> PolicyResult {
    evaluate_chain(
        Some(chain),
        v4_prefix([10, 0, 0, 0], 8),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    )
}

#[test]
fn chain_empty_permits() {
    let chain = PolicyChain::new(vec![]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Permit);
    assert!(r.modifications.set_local_pref.is_none());
}

#[test]
fn chain_single_permit_passes_mods() {
    let chain = PolicyChain::new(vec![make_permit_policy_with_lp(150)]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Permit);
    assert_eq!(r.modifications.set_local_pref, Some(150));
}

#[test]
fn chain_single_deny_stops() {
    let chain = PolicyChain::new(vec![make_deny_all_policy()]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Deny);
}

#[test]
fn chain_permit_then_deny_stops() {
    let chain = PolicyChain::new(vec![
        make_permit_policy_with_lp(150),
        make_deny_all_policy(),
    ]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Deny);
}

#[test]
fn chain_two_permits_accumulate_communities() {
    let p1 = Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                communities_add: vec![100],
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Permit,
    };
    let p2 = Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                communities_add: vec![200],
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Permit,
    };
    let chain = PolicyChain::new(vec![p1, p2]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Permit);
    assert_eq!(r.modifications.communities_add, vec![100, 200]);
}

#[test]
fn chain_later_lp_wins() {
    let chain = PolicyChain::new(vec![
        make_permit_policy_with_lp(100),
        make_permit_policy_with_lp(200),
    ]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Permit);
    assert_eq!(r.modifications.set_local_pref, Some(200));
}

#[test]
fn chain_default_deny_stops_chain() {
    // First policy: default_action=deny, no matching entries
    let deny_policy = make_deny_all_policy();
    let permit_policy = make_permit_policy_with_lp(100);
    let chain = PolicyChain::new(vec![deny_policy, permit_policy]);
    let r = eval_chain(&chain);
    assert_eq!(r.action, PolicyAction::Deny);
}

#[test]
fn deny_statement_discards_modifications() {
    let mut deny = stmt(None, PolicyAction::Deny, vec![]);
    deny.modifications = RouteModifications {
        set_local_pref: Some(200),
        communities_add: vec![100],
        ..RouteModifications::default()
    };
    let policy = Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    };

    let result = eval(
        &policy,
        &ctx(
            v4_prefix([10, 0, 0, 0], 8),
            &[],
            &[],
            &[],
            "",
            0,
            RpkiValidation::NotFound,
        ),
    );

    assert_eq!(result, PolicyResult::deny());
}

#[test]
fn policy_chain_equality_is_structural_and_order_sensitive() {
    let first = make_permit_policy_with_lp(100);
    let second = make_permit_policy_with_lp(200);
    assert_eq!(
        PolicyChain::new(vec![first.clone(), second.clone()]),
        PolicyChain::new(vec![first.clone(), second.clone()])
    );
    assert_ne!(
        PolicyChain::new(vec![first.clone(), second.clone()]),
        PolicyChain::new(vec![second, first])
    );
}

#[test]
fn as_path_regex_equality_uses_configured_pattern() {
    assert_eq!(
        AsPathRegex::new("_65000_").unwrap(),
        AsPathRegex::new("_65000_").unwrap()
    );
    assert_ne!(
        AsPathRegex::new("_65000_").unwrap(),
        AsPathRegex::new("65000").unwrap()
    );
}

#[test]
fn evaluate_chain_none_returns_permit() {
    let r = evaluate_chain(
        None,
        v4_prefix([10, 0, 0, 0], 8),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    assert_eq!(r.action, PolicyAction::Permit);
}

#[test]
fn honor_tail_reads_staged_adds_only_when_they_carry_its_marker() {
    let blackhole = rustbgpd_wire::COMMUNITY_BLACKHOLE;
    let tag = 65_000 << 16 | 1;
    let staged = |community| RouteModifications {
        communities_add: vec![community],
        ..RouteModifications::default()
    };
    let (tagged, requested) = (staged(tag), staged(blackhole));
    let marker = Some(blackhole);
    assert_eq!(honor_tail_communities(&[], None, marker), None);
    assert_eq!(
        honor_tail_communities(&[], Some(&tagged), marker),
        None,
        "an unrelated staged tag allocates nothing"
    );
    assert_eq!(
        honor_tail_communities(&[blackhole], Some(&requested), marker),
        None,
        "the received communities already match"
    );
    assert_eq!(
        honor_tail_communities(&[tag], Some(&requested), marker),
        Some(vec![tag, blackhole])
    );
    assert_eq!(
        honor_tail_communities(&[blackhole], Some(&tagged), None),
        Some(vec![blackhole, tag]),
        "a tail of unknown shape reads the union"
    );
}

/// A policy that denies routes carrying `marker`, so its match is visible
/// against the permit every other path here ends in.
fn deny_marker(marker: u32) -> Policy {
    Policy {
        entries: vec![stmt(
            None,
            PolicyAction::Deny,
            vec![CommunityMatch::Standard { value: marker }],
        )],
        default_action: PolicyAction::Permit,
    }
}

/// A marker an operator policy adds reaches the built-in tail in the live
/// walk, the dry run and explain, while the same rule written by an operator
/// reads the route as received.
#[test]
fn honor_tail_matches_a_marker_an_earlier_member_added() {
    let marker = rustbgpd_wire::COMMUNITY_BLACKHOLE;
    let mut add_marker = stmt(None, PolicyAction::Permit, vec![]);
    add_marker.modifications.communities_add = vec![marker];
    let tagger = Policy {
        entries: vec![add_marker],
        default_action: PolicyAction::Permit,
    };
    let route = ctx(
        v4_prefix([192, 0, 2, 1], 32),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    for (tail, expected) in [
        (
            NamedPolicy::honor_tail(deny_marker(marker)),
            PolicyAction::Deny,
        ),
        (deny_marker(marker).into(), PolicyAction::Permit),
    ] {
        let chain = PolicyChain::from_named(vec![tagger.clone().into(), tail]);
        let compiled = chain.compiled();
        let dry_run = compiled.evaluate_recording_hits(&route, &mut compiled.zero_term_hits());
        let explained = explain::explain_chain_statements(Some(&chain), &route);
        assert_eq!(chain.evaluate(&route).action, expected);
        assert_eq!(dry_run.action, expected);
        assert_eq!(explained.action, expected);
    }
}

/// Only a tail the resolver installed counts, and only for its own marker.
#[test]
fn honors_community_ignores_operator_rules_and_other_markers() {
    let built_in = PolicyChain::from_named(vec![NamedPolicy::honor_tail(deny_marker(7))]);
    assert!(built_in.honors_community(7));
    assert!(!built_in.honors_community(8));
    let operator = PolicyChain::from_named(vec![deny_marker(7).into()]);
    assert!(!operator.honors_community(7));
}

#[test]
fn provenance_names_rpol_when_any_member_is_rpol() {
    let toml = NamedPolicy::from(make_deny_all_policy());
    let rpol = NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(crate::ir::CompiledChain::empty()),
    );
    let chain = |members| PolicyChain::from_named(members).groupability_provenance();
    assert_eq!(chain(vec![toml.clone()]), "toml_compiled_ir");
    assert_eq!(chain(vec![toml, rpol]), "rpol_compiled_ir");
}
