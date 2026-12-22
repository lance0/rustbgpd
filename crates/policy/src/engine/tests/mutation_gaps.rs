use std::sync::Arc;

use crate::ir::{
    AsPathField, CommunityAttribute, CommunityAttributes, CompiledChain, CompiledPolicy, MatchExpr,
    OptionalField, PolicySource, SetId, Term, TermAction,
};

use super::*;

fn blank_statement() -> PolicyStatement {
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Permit,
        match_community: Vec::new(),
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
        modifications: RouteModifications::default(),
    }
}

fn route_context() -> RouteContext<'static> {
    crate::engine::RouteContext {
        prefix: None,
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

fn marker_policy(value: u32) -> Policy {
    Policy {
        entries: vec![PolicyStatement {
            match_community: vec![CommunityMatch::Standard { value }],
            action: PolicyAction::Deny,
            ..blank_statement()
        }],
        default_action: PolicyAction::Deny,
    }
}

#[test]
fn honor_marker_and_reserved_names_match_exact_forms() {
    assert_eq!(honor_marker(&marker_policy(7)), Some(7));
    let two = Policy {
        entries: vec![blank_statement(), blank_statement()],
        default_action: PolicyAction::Deny,
    };
    assert_eq!(honor_marker(&two), None);
    let other = Policy {
        entries: vec![PolicyStatement {
            match_community: vec![CommunityMatch::RouteTarget {
                global: 1,
                local: 2,
            }],
            ..blank_statement()
        }],
        default_action: PolicyAction::Deny,
    };
    assert_eq!(honor_marker(&other), None);
    assert!(is_rfc8212_reserved_policy_name(
        RFC8212_MISSING_IMPORT_POLICY
    ));
    assert!(is_rfc8212_reserved_policy_name(
        RFC8212_MISSING_EXPORT_POLICY
    ));
    assert!(!is_rfc8212_reserved_policy_name("operator"));
}

#[test]
fn legacy_statement_match_boundaries_cover_numeric_and_state_fields() {
    let mut route = route_context();
    route.evpn_route_type = Some(2);
    route.validation_state = RpkiValidation::Invalid;
    route.aspa_state = rustbgpd_wire::AspaValidation::Valid;
    route.as_path_len = 2;
    route.local_pref = Some(100);
    route.med = Some(10);

    let mut statement = blank_statement();
    statement.match_evpn_route_type = Some(2);
    assert!(statement.matches(&route));
    route.evpn_route_type = Some(3);
    assert!(!statement.matches(&route));

    let mut statement = blank_statement();
    statement.match_rpki_validation = Some(RpkiValidation::Invalid);
    statement.match_aspa_validation = Some(rustbgpd_wire::AspaValidation::Valid);
    route.evpn_route_type = Some(2);
    assert!(statement.matches(&route));
    route.validation_state = RpkiValidation::Valid;
    assert!(!statement.matches(&route));

    let mut statement = blank_statement();
    statement.match_as_path_length_ge = Some(2);
    statement.match_as_path_length_le = Some(4);
    route.validation_state = RpkiValidation::Invalid;
    assert!(statement.matches(&route));
    route.as_path_len = 4;
    assert!(statement.matches(&route));
    route.as_path_len = 1;
    assert!(!statement.matches(&route));
    route.as_path_len = 5;
    assert!(!statement.matches(&route));

    let mut statement = blank_statement();
    statement.match_local_pref_ge = Some(100);
    statement.match_local_pref_le = Some(200);
    route.as_path_len = 2;
    assert!(statement.matches(&route));
    route.local_pref = Some(200);
    assert!(statement.matches(&route));
    route.local_pref = Some(99);
    assert!(!statement.matches(&route));
    route.local_pref = Some(201);
    assert!(!statement.matches(&route));

    let mut statement = blank_statement();
    statement.match_med_ge = Some(10);
    statement.match_med_le = Some(20);
    route.local_pref = Some(100);
    assert!(statement.matches(&route));
    route.med = Some(20);
    assert!(statement.matches(&route));
    route.med = Some(9);
    assert!(!statement.matches(&route));
    route.med = Some(21);
    assert!(!statement.matches(&route));
}

#[test]
fn policy_chain_next_hop_reach_and_honor_community() {
    let mut statement = blank_statement();
    statement.modifications.set_next_hop = Some(NextHopAction::Self_);
    let mut named = NamedPolicy::from(Policy {
        entries: vec![statement.clone()],
        default_action: PolicyAction::Deny,
    });
    named.name = Some("p".into());
    let chain = PolicyChain::from_named(vec![named]);
    assert_eq!(
        chain.set_next_hop_reaching(RouteFamily::Ipv4Unicast),
        Some((Some("p"), "statement 1".to_string()))
    );
    assert_eq!(
        chain.set_next_hop_self_reaching(RouteFamily::Ipv4Unicast),
        Some((Some("p"), "statement 1".to_string()))
    );

    statement.modifications.set_next_hop =
        Some(NextHopAction::Specific("192.0.2.1".parse().unwrap()));
    let mut named = NamedPolicy::from(Policy {
        entries: vec![statement.clone()],
        default_action: PolicyAction::Deny,
    });
    named.name = Some("specific".into());
    let chain = PolicyChain::from_named(vec![named]);
    assert!(
        chain
            .set_next_hop_self_reaching(RouteFamily::Ipv4Unicast)
            .is_none()
    );
    assert_eq!(
        chain.set_next_hop_reaching(RouteFamily::Ipv4Unicast),
        Some((Some("specific"), "statement 1".to_string()))
    );

    let mut evpn_statement = blank_statement();
    evpn_statement.match_evpn_route_type = Some(2);
    evpn_statement.modifications.set_next_hop = Some(NextHopAction::Self_);
    let mut evpn = NamedPolicy::from(Policy {
        entries: vec![evpn_statement],
        default_action: PolicyAction::Deny,
    });
    evpn.name = Some("evpn".into());
    let chain = PolicyChain::from_named(vec![evpn]);
    assert!(
        chain
            .set_next_hop_reaching(RouteFamily::Ipv4Unicast)
            .is_none()
    );
    assert_eq!(
        chain.set_next_hop_reaching(RouteFamily::Evpn),
        Some((Some("evpn"), "statement 1".to_string()))
    );

    let tail = NamedPolicy::honor_tail(marker_policy(7));
    assert!(tail.honor_tail);
    let chain = PolicyChain::from_named(vec![tail]);
    assert!(chain.honors_community(7));
    assert!(!chain.honors_community(8));
    let operator = NamedPolicy::from(marker_policy(7));
    let chain = PolicyChain::from_named(vec![operator]);
    assert!(!chain.honors_community(7));
}

#[test]
fn policy_chain_context_flags_provenance_and_hits() {
    let toml = PolicyChain::new(Vec::new());
    assert!(!toml.requires_as_path_asns());
    assert!(!toml.references_dataset("missing"));
    assert_eq!(toml.groupability_provenance(), "toml_compiled_ir");
    assert!(toml.installed_hit_counters().is_none());
    let _ = toml.hit_counters();
    assert!(toml.installed_hit_counters().is_some());

    let mut compiled = CompiledChain::empty();
    compiled.policies.push(CompiledPolicy {
        name: Some(Arc::from("p")),
        terms: vec![Term {
            name: None,
            guard: MatchExpr::Exists(OptionalField::AsPath(AsPathField::First)),
            action: TermAction::Permit(RouteModifications::default()),
        }],
        default_action: PolicyAction::Deny,
        source: PolicySource::Rpol,
        prepend_bound: 0,
        static_loop_iterations: 0,
    });
    let rpol =
        PolicyChain::from_named(vec![NamedPolicy::from_rpol("p".into(), Arc::new(compiled))]);
    assert!(rpol.requires_as_path_asns());
    assert_eq!(rpol.groupability_provenance(), "rpol_compiled_ir");

    let source_control = |action: TermAction| {
        let mut compiled = CompiledChain::empty();
        compiled
            .community_sets
            .push(Arc::new(crate::sets::CommunitySet::new([])));
        compiled.policies.push(CompiledPolicy {
            name: Some(Arc::from("p")),
            terms: vec![Term {
                name: None,
                guard: MatchExpr::Exists(OptionalField::Med),
                action,
            }],
            default_action: PolicyAction::Deny,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        });
        PolicyChain::from_named(vec![NamedPolicy::from_rpol("p".into(), Arc::new(compiled))])
            .modifies_source_control_communities()
    };
    assert!(source_control(TermAction::RemoveAllCommunities {
        attributes: CommunityAttributes {
            standard: true,
            extended: false,
            large: false,
        }
    }));
    assert!(!source_control(TermAction::RemoveAllCommunities {
        attributes: CommunityAttributes {
            standard: false,
            extended: true,
            large: false,
        }
    }));
    assert!(!source_control(TermAction::RemoveCommunitiesInSet {
        attribute: CommunityAttribute::Extended,
        set: crate::ir::CommunitySetRef::Set(SetId(0)),
        negate: false,
    }));
    assert!(source_control(TermAction::RemoveCommunitiesInSet {
        attribute: CommunityAttribute::Standard,
        set: crate::ir::CommunitySetRef::Set(SetId(0)),
        negate: false,
    }));
}
