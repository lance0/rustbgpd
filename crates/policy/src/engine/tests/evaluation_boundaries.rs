//! Tests for reachable branches in `engine`, `engine::explain` and the
//! public evaluation paths they share.

use std::sync::Arc;

use rustbgpd_wire::PathAttribute;

use super::super::explain::explain_chain_statements;
use super::*;

fn plain_route() -> RouteContext<'static> {
    ctx(
        v4_prefix([192, 0, 2, 0], 24),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    )
}

fn rpol_named(source: &str, name: &str) -> NamedPolicy {
    let file = crate::rpol::RpolFile::parse(source).expect("clean rpol");
    let mut store = crate::sets::SetStore::new();
    let compiled = file
        .compile_policy(name, &[], &mut store)
        .expect("policy exists");
    NamedPolicy::from_rpol(name.to_string(), Arc::new(compiled))
}

// ---------------------------------------------------------------------
// `engine` reachable branches
// ---------------------------------------------------------------------

#[test]
fn honor_marker_requires_one_single_standard_statement() {
    let standard = |value| CommunityMatch::Standard { value };
    let single = Policy {
        entries: vec![stmt(None, PolicyAction::Permit, vec![standard(1)])],
        default_action: PolicyAction::Deny,
    };
    assert_eq!(super::super::honor_marker(&single), Some(1));
    assert_eq!(
        super::super::honor_marker(&Policy {
            entries: vec![],
            default_action: PolicyAction::Deny,
        }),
        None
    );
    assert_eq!(
        super::super::honor_marker(&Policy {
            entries: vec![
                stmt(None, PolicyAction::Permit, vec![standard(1)]),
                stmt(None, PolicyAction::Permit, vec![standard(2)]),
            ],
            default_action: PolicyAction::Deny,
        }),
        None
    );
    assert_eq!(
        super::super::honor_marker(&Policy {
            entries: vec![stmt(None, PolicyAction::Permit, vec![])],
            default_action: PolicyAction::Deny,
        }),
        None
    );
    assert_eq!(
        super::super::honor_marker(&Policy {
            entries: vec![stmt(
                None,
                PolicyAction::Permit,
                vec![standard(1), standard(2)]
            )],
            default_action: PolicyAction::Deny,
        }),
        None
    );
    assert_eq!(
        super::super::honor_marker(&Policy {
            entries: vec![stmt(
                None,
                PolicyAction::Permit,
                vec![CommunityMatch::LargeCommunity {
                    global_admin: 1,
                    local_data1: 2,
                    local_data2: 3,
                }]
            )],
            default_action: PolicyAction::Deny,
        }),
        None
    );
}

#[test]
fn apply_exact_community_delta_uses_the_set_path_for_large_lists() {
    let c = |n: u16| (65001u32 << 16) | u32::from(n);
    let mut attrs = vec![PathAttribute::Communities(vec![
        c(1),
        c(2),
        c(3),
        c(4),
        c(5),
        c(6),
    ])];
    let mods = RouteModifications {
        communities_add: vec![c(5), c(6), c(7), c(8), c(9), c(9)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let communities = attrs
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::Communities(values) => Some(values.clone()),
            _ => None,
        })
        .expect("communities attribute");
    assert_eq!(
        communities,
        vec![c(1), c(2), c(3), c(4), c(5), c(6), c(7), c(8), c(9)]
    );
}

// ---------------------------------------------------------------------
// `engine::explain` reachable branches
// ---------------------------------------------------------------------

#[test]
fn explain_renders_literal_prepend_beside_a_computed_operand() {
    let member = rpol_named(
        "policy mixed { term t { prepend as 65000 1; prepend as origin 2; accept } }",
        "mixed",
    );
    let chain = PolicyChain::from_named(vec![member]);
    let mut route = plain_route();
    route.origin_asn = Some(64500);
    let trace = explain_chain_statements(Some(&chain), &route);
    assert_eq!(trace.action, PolicyAction::Permit);
    assert_eq!(
        trace.steps[0].modifications,
        vec![
            "as_path prepend 65000 x1".to_string(),
            "as_path prepend origin=64500 x2".to_string(),
        ]
    );
}

#[test]
fn explain_guard_note_marks_an_absent_as_path_field() {
    let member = rpol_named(
        "policy aspath { term t { if route.as-path.first == 64500 { accept } } }",
        "aspath",
    );
    let chain = PolicyChain::from_named(vec![member]);
    let trace = explain_chain_statements(Some(&chain), &plain_route());
    assert!(
        trace.steps[0]
            .term_traces
            .iter()
            .any(|line| line.contains("route.as-path.first=absent")),
        "{:?}",
        trace.steps[0].term_traces
    );
}
