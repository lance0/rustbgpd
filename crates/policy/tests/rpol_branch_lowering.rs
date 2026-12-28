//! Reachable lowering and registry boundaries not exercised by the main
//! `.rpol` frontend tests.

use rustbgpd_policy::engine::{PolicyAction, RouteContext};
use rustbgpd_policy::ir::CompiledChain;
use rustbgpd_policy::rpol::compile_rpol;
use rustbgpd_policy::sets::SetStore;
use rustbgpd_wire::{AspaValidation, Prefix, RpkiValidation};

fn compile(source: &str) -> CompiledChain {
    let mut store = SetStore::new();
    compile_rpol(source, &mut store)
        .unwrap_or_else(|diags| panic!("{}", diags.render("test.rpol", source, false)))
}

fn context<'a>(prefix: Option<Prefix>, communities: &'a [u32]) -> RouteContext<'a> {
    RouteContext {
        prefix,
        next_hop: None,
        extended_communities: &[],
        communities,
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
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

#[test]
fn loop_statement_continue_flushes_staged_modifications() {
    let chain = compile(
        "asn-set s { 1, 2, 3 }\n\
         policy p { term t { for a in s { add community 65000:1; continue } accept } }",
    );
    let result = chain.evaluate(&context(None, &[]));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.communities_add.len(), 3);
}

#[test]
fn flat_if_let_only_branch_nested_in_chain_lowers() {
    let chain = compile(
        "policy p {\n\
           term t {\n\
             if route.med == 1 {\n\
               if route.med == 2 { let x = 1 }\n\
               accept\n\
             } else if route.med == 3 { reject }\n\
             accept\n\
           }\n\
         }",
    );
    let mut ctx = context(None, &[]);
    ctx.med = Some(1);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
    ctx.med = Some(3);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
}

#[test]
fn chain_branches_with_empty_and_let_only_bodies_keep_fallthrough() {
    let chain = compile(
        "policy p {\n\
           term t {\n\
             if route.med == 1 { }\n\
             else if route.med == 2 { let x = 5 }\n\
             else if route.med == 3 { reject }\n\
             accept\n\
           }\n\
         }",
    );
    for (med, expected) in [
        (1, PolicyAction::Permit),
        (2, PolicyAction::Permit),
        (3, PolicyAction::Deny),
        (4, PolicyAction::Permit),
    ] {
        let mut ctx = context(None, &[]);
        ctx.med = Some(med);
        assert_eq!(chain.evaluate(&ctx).action, expected, "med={med}");
    }
}

#[test]
fn value_comparison_not_equal_checks_route_med() {
    let chain = compile("policy p { term t { if route.med + 1 != 5 { reject } accept } }");
    let mut ctx = context(None, &[]);
    assert_eq!(
        chain.evaluate(&ctx).action,
        PolicyAction::Deny,
        "absent MED defaults to zero, so 0 + 1 != 5"
    );
    ctx.med = Some(4);
    assert_eq!(
        chain.evaluate(&ctx).action,
        PolicyAction::Permit,
        "5 != 5 is false"
    );
    ctx.med = Some(5);
    assert_eq!(
        chain.evaluate(&ctx).action,
        PolicyAction::Deny,
        "6 != 5 is true"
    );
}
