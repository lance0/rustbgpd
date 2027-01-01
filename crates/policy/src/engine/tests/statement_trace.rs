//! Statement-level chain attribution (`engine::explain`).
//!
//! Two layers of coverage:
//! 1. Per-statement-kind rendering: each match-condition kind and each
//!    modification kind produces its stable `"<label> <detail>"` form.
//! 2. Agreement: over a matrix of chains × route contexts the
//!    explain-only walk must reach the same terminal action and the
//!    same deny member or chain-default Permit attribution as
//!    `evaluate_chain_with_attribution` — the
//!    same discipline that pins the RIB-side tiebreaker-explain ladder
//!    to the live comparator.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use super::super::explain::explain_chain_statements;
use super::*;

fn named(name: &str, policy: Policy) -> NamedPolicy {
    NamedPolicy {
        name: Some(name.to_string()),
        policy,
        rpol: None,
        honor_tail: false,
    }
}

fn policy(entries: Vec<PolicyStatement>, default_action: PolicyAction) -> Policy {
    Policy {
        entries,
        default_action,
    }
}

#[test]
fn no_chain_is_permit_with_no_steps() {
    let trace = explain_chain_statements(None, &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Permit);
    assert_eq!(trace.steps.len(), 0);
}

#[test]
fn empty_chain_is_permit_with_no_steps() {
    let chain = PolicyChain::default();
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Permit);
    assert_eq!(trace.steps.len(), 0);
}

fn plain_ctx(prefix: Prefix) -> RouteContext<'static> {
    RouteContext {
        prefix: Some(prefix),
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

#[test]
fn prefix_match_attributes_statement_and_renders_bounds() {
    let mut wide = stmt(
        Some(v4_entry([10, 0, 0, 0], 8)),
        PolicyAction::Permit,
        vec![],
    );
    wide.ge = Some(16);
    wide.le = Some(24);
    // A non-matching statement first, so the index is meaningful.
    let miss = stmt(
        Some(v4_entry([192, 0, 2, 0], 24)),
        PolicyAction::Deny,
        vec![],
    );
    let chain = PolicyChain::from_named(vec![named(
        "pfx",
        policy(vec![miss, wide], PolicyAction::Deny),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 1, 0, 0], 16)));
    assert_eq!(trace.action, PolicyAction::Permit);
    assert_eq!(trace.steps.len(), 1);
    let step = &trace.steps[0];
    assert_eq!(step.policy_index, 0);
    assert_eq!(step.policy_name.as_deref(), Some("pfx"));
    assert_eq!(step.statement_index, Some(1));
    assert_eq!(step.action, PolicyAction::Permit);
    assert_eq!(
        step.matched_conditions,
        vec!["prefix 10.0.0.0/8 ge 16 le 24".to_string()]
    );
    assert_eq!(step.modifications.len(), 0);
}

#[test]
fn community_match_reports_the_matched_criterion() {
    // OR-list of two criteria; the route carries only the second.
    let statement = stmt(
        None,
        PolicyAction::Permit,
        vec![
            CommunityMatch::Standard {
                value: (65001 << 16) | 0x0064,
            },
            CommunityMatch::Standard {
                value: (65001 << 16) | 0x00c8,
            },
        ],
    );
    let chain = PolicyChain::from_named(vec![named(
        "comm",
        policy(vec![statement], PolicyAction::Deny),
    )]);
    let communities = [(65001 << 16) | 0x00c8_u32];
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.communities = &communities;
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(
        trace.steps[0].matched_conditions,
        vec!["community 65001:200"]
    );
}

#[test]
fn as_path_regex_match_renders_the_configured_pattern() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_as_path = Some(AsPathRegex::new("_65010_").unwrap());
    let chain = PolicyChain::from_named(vec![named(
        "rgx",
        policy(vec![statement], PolicyAction::Permit),
    )]);
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.as_path_str = "65001 65010 65002";
    ctx.as_path_len = 3;
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, PolicyAction::Deny);
    let step = &trace.steps[0];
    assert_eq!(step.statement_index, Some(0));
    assert_eq!(step.action, PolicyAction::Deny);
    assert_eq!(step.matched_conditions, vec!["as_path ~ \"_65010_\""]);
}

#[test]
fn scalar_and_validation_conditions_render_stable_labels() {
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.match_route_type = Some(RouteType::External);
    statement.match_rpki_validation = Some(RpkiValidation::Valid);
    statement.match_as_path_length_ge = Some(2);
    statement.match_local_pref_le = Some(300);
    statement.match_med_ge = Some(0);
    statement.match_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let chain = PolicyChain::from_named(vec![named(
        "scalars",
        policy(vec![statement], PolicyAction::Deny),
    )]);
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.route_type = Some(RouteType::External);
    ctx.validation_state = RpkiValidation::Valid;
    ctx.as_path_len = 3;
    ctx.local_pref = Some(250);
    ctx.med = Some(10);
    ctx.next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(
        trace.steps[0].matched_conditions,
        vec![
            "route_type external",
            "rpki valid",
            "as_path_len >= 2",
            "local_pref <= 300",
            "med >= 0",
            "next_hop 192.0.2.1",
        ]
    );
}

#[test]
fn neighbor_set_condition_reports_the_admitting_member_kind() {
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65002],
            peer_groups: vec!["spines".to_string()],
        }
        .into(),
    );
    let chain = PolicyChain::from_named(vec![named(
        "nbr",
        policy(vec![statement], PolicyAction::Deny),
    )]);
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.peer_asn = Some(65002);
    ctx.peer_group = Some("spines");
    let trace = explain_chain_statements(Some(&chain), &ctx);
    // ASN is checked before group, mirroring NeighborSetMatch::matches.
    assert_eq!(
        trace.steps[0].matched_conditions,
        vec!["neighbor_set asn 65002"]
    );
}

#[test]
fn unconditional_statement_renders_any() {
    let chain = PolicyChain::from_named(vec![named(
        "open",
        policy(
            vec![stmt(None, PolicyAction::Permit, vec![])],
            PolicyAction::Deny,
        ),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.steps[0].matched_conditions, vec!["any"]);
}

#[test]
fn default_action_fallthrough_names_the_policy_with_no_statement() {
    let chain = PolicyChain::from_named(vec![named(
        "guard",
        policy(
            vec![stmt(
                Some(v4_entry([192, 0, 2, 0], 24)),
                PolicyAction::Permit,
                vec![],
            )],
            PolicyAction::Deny,
        ),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Deny);
    let step = &trace.steps[0];
    assert_eq!(step.policy_name.as_deref(), Some("guard"));
    assert_eq!(step.statement_index, None, "fallthrough has no statement");
    assert_eq!(step.action, PolicyAction::Deny);
    assert_eq!(step.matched_conditions.len(), 0);
    assert_eq!(step.modifications.len(), 0);
}

#[test]
fn deny_stops_the_walk_and_later_policies_get_no_step() {
    let permit_all = policy(
        vec![stmt(None, PolicyAction::Permit, vec![])],
        PolicyAction::Deny,
    );
    let deny_all = policy(
        vec![stmt(None, PolicyAction::Deny, vec![])],
        PolicyAction::Permit,
    );
    let never_reached = policy(
        vec![stmt(None, PolicyAction::Permit, vec![])],
        PolicyAction::Permit,
    );
    let chain = PolicyChain::from_named(vec![
        named("first", permit_all),
        named("blocker", deny_all),
        named("after", never_reached),
    ]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Deny);
    assert_eq!(trace.steps.len(), 2, "walk stops at the denying policy");
    assert_eq!(trace.steps[0].policy_name.as_deref(), Some("first"));
    assert_eq!(trace.steps[1].policy_name.as_deref(), Some("blocker"));
    assert_eq!(trace.steps[1].policy_index, 1);
    assert_eq!(trace.steps[1].statement_index, Some(0));
}

#[test]
fn deny_statement_never_claims_modifications() {
    // Live-path parity: a Deny terminator drops its set clauses
    // (`PolicyResult::deny()`), so the trace must not render them.
    let mut denying = stmt(None, PolicyAction::Deny, vec![]);
    denying.modifications = RouteModifications {
        set_local_pref: Some(200),
        ..Default::default()
    };
    let chain = PolicyChain::from_named(vec![named(
        "blocker",
        policy(vec![denying], PolicyAction::Permit),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Deny);
    assert_eq!(trace.steps.len(), 1);
    assert_eq!(trace.steps[0].statement_index, Some(0));
    assert!(
        trace.steps[0].modifications.is_empty(),
        "denying statement must not claim attribute edits: {:?}",
        trace.steps[0].modifications
    );
}

#[test]
fn modifications_render_before_and_after_from_pre_policy_values() {
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.modifications = RouteModifications {
        set_local_pref: Some(200),
        set_med: Some(50),
        set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(
            203, 0, 113, 9,
        )))),
        communities_add: vec![(65001 << 16) | 0x029a],
        communities_remove: vec![(65001 << 16) | 0x0064],
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 3)],
        ..RouteModifications::default()
    };
    let chain = PolicyChain::from_named(vec![named(
        "mods",
        policy(vec![statement], PolicyAction::Deny),
    )]);
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    ctx.med = Some(10);
    // local_pref is absent on the wire: the rendered "before" is the
    // RFC 4271 implicit 100, matching the engine's match semantics.
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(
        trace.steps[0].modifications,
        vec![
            "local_pref 100 -> 200",
            "med 10 -> 50",
            "next_hop 192.0.2.7 -> 203.0.113.9",
            "community + 65001:666",
            "community - 65001:100",
            "as_path prepend 65001 x3",
        ]
    );
}

#[test]
fn next_hop_self_renders_self_keyword() {
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.modifications = RouteModifications {
        set_next_hop: Some(NextHopAction::Self_),
        ..RouteModifications::default()
    };
    let chain = PolicyChain::from_named(vec![named(
        "nhs",
        policy(vec![statement], PolicyAction::Deny),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.steps[0].modifications, vec!["next_hop none -> self"]);
}

#[test]
fn multi_policy_permit_attributes_each_policy_step() {
    let lp = {
        let mut s = stmt(None, PolicyAction::Permit, vec![]);
        s.modifications = RouteModifications {
            set_local_pref: Some(200),
            ..RouteModifications::default()
        };
        policy(vec![s], PolicyAction::Deny)
    };
    let med = {
        let mut s = stmt(None, PolicyAction::Permit, vec![]);
        s.modifications = RouteModifications {
            set_med: Some(5),
            ..RouteModifications::default()
        };
        policy(vec![s], PolicyAction::Deny)
    };
    let chain = PolicyChain::from_named(vec![named("lp-bump", lp), named("med-set", med)]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Permit);
    assert_eq!(trace.steps.len(), 2);
    assert_eq!(trace.steps[0].policy_name.as_deref(), Some("lp-bump"));
    assert_eq!(trace.steps[0].modifications, vec!["local_pref 100 -> 200"]);
    assert_eq!(trace.steps[1].policy_name.as_deref(), Some("med-set"));
    assert_eq!(trace.steps[1].modifications, vec!["med 0 -> 5"]);
}

// ---------------------------------------------------------------------
// Agreement: the explain-only walk vs the live evaluator.
// ---------------------------------------------------------------------

/// Build the matrix of chains the agreement test sweeps. Names double
/// as documentation of the case.
fn agreement_chains() -> Vec<(&'static str, PolicyChain)> {
    let prefix_permit = || {
        policy(
            vec![stmt(
                Some(v4_entry([10, 0, 0, 0], 8)),
                PolicyAction::Permit,
                vec![],
            )],
            PolicyAction::Deny,
        )
    };
    let prefix_deny = || {
        policy(
            vec![stmt(
                Some(v4_entry([10, 0, 0, 0], 8)),
                PolicyAction::Deny,
                vec![],
            )],
            PolicyAction::Permit,
        )
    };
    let community_gate = || {
        policy(
            vec![stmt(
                None,
                PolicyAction::Permit,
                vec![CommunityMatch::Standard {
                    value: (65001 << 16) | 0x0064,
                }],
            )],
            PolicyAction::Deny,
        )
    };
    let regex_block = || {
        let mut s = stmt(None, PolicyAction::Deny, vec![]);
        s.match_as_path = Some(AsPathRegex::new("_65010_").unwrap());
        policy(vec![s], PolicyAction::Permit)
    };
    let lp_mod = || {
        let mut s = stmt(None, PolicyAction::Permit, vec![]);
        s.modifications = RouteModifications {
            set_local_pref: Some(200),
            communities_add: vec![(65001 << 16) | 0x029a],
            ..RouteModifications::default()
        };
        policy(vec![s], PolicyAction::Deny)
    };

    vec![
        ("empty", PolicyChain::default()),
        (
            "single_prefix_permit",
            PolicyChain::from_named(vec![named("p", prefix_permit())]),
        ),
        (
            "single_prefix_deny",
            PolicyChain::from_named(vec![named("d", prefix_deny())]),
        ),
        (
            "community_gate",
            PolicyChain::from_named(vec![named("c", community_gate())]),
        ),
        (
            "regex_block_then_mods",
            PolicyChain::from_named(vec![named("rgx", regex_block()), named("lp", lp_mod())]),
        ),
        (
            "mods_then_prefix_deny",
            PolicyChain::from_named(vec![named("lp", lp_mod()), named("d", prefix_deny())]),
        ),
        (
            "anonymous_terminal",
            PolicyChain::from_named(vec![named("lp", lp_mod()), prefix_permit().into()]),
        ),
    ]
}

/// Route contexts the agreement matrix sweeps the chains against.
fn agreement_contexts() -> Vec<(&'static str, RouteContext<'static>)> {
    const COMMUNITIES: &[u32] = &[(65001 << 16) | 0x0064];

    let inside = plain_ctx(v4_prefix([10, 2, 3, 0], 24));
    let outside = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
    let mut tagged = plain_ctx(v4_prefix([10, 9, 0, 0], 16));
    tagged.communities = COMMUNITIES;
    let mut bad_path = plain_ctx(v4_prefix([10, 5, 0, 0], 16));
    bad_path.as_path_str = "65001 65010";
    bad_path.as_path_len = 2;

    vec![
        ("inside_prefix", inside),
        ("outside_prefix", outside),
        ("community_tagged", tagged),
        ("as65010_path", bad_path),
    ]
}

/// The load-bearing pin: over the full chain × context matrix the
/// explain-only statement walk must reach the same terminal action as
/// `evaluate_chain_with_attribution`. A Deny names the decisive member;
/// a nonempty completed chain reports the default-Permit sentinel.
#[test]
fn statement_trace_agrees_with_live_evaluation_across_matrix() {
    for (chain_name, chain) in agreement_chains() {
        for (ctx_name, ctx) in agreement_contexts() {
            let (live, evaluation) =
                super::super::evaluate_chain_with_attribution(Some(&chain), &ctx);
            let trace = explain_chain_statements(Some(&chain), &ctx);
            assert_eq!(
                trace.action, live.action,
                "action diverged for chain={chain_name} ctx={ctx_name}"
            );
            assert_eq!(
                trace.action, evaluation.action,
                "attribution action diverged for chain={chain_name} ctx={ctx_name}"
            );
            match trace.steps.last() {
                Some(last) if live.action == PolicyAction::Deny => assert_eq!(
                    last.policy_name.as_deref(),
                    evaluation.matched_policy.as_deref(),
                    "decisive deny member diverged for chain={chain_name} ctx={ctx_name}"
                ),
                Some(_) => assert_eq!(
                    evaluation.matched_policy.as_deref(),
                    Some(CHAIN_DEFAULT_PERMIT_ATTRIBUTION),
                    "chain-default Permit diverged for chain={chain_name} ctx={ctx_name}"
                ),
                None => assert_eq!(
                    evaluation.matched_policy, None,
                    "live evaluator attributed an empty trace for chain={chain_name} ctx={ctx_name}"
                ),
            }
            // Every step before the terminal one must be a Permit —
            // the walk only continues past a permitting policy.
            for step in &trace.steps[..trace.steps.len().saturating_sub(1)] {
                assert_eq!(
                    step.action,
                    PolicyAction::Permit,
                    "non-terminal step was not a permit for chain={chain_name} ctx={ctx_name}"
                );
            }
        }
    }
}

/// Explain matches TOML statements with its own code, so every scalar bound
/// is compared with the live walk at the bound, beside it, and for a missing
/// `LOCAL_PREF` or MED, which read as 100 and 0.
#[test]
fn explain_agrees_with_live_at_every_scalar_bound() {
    use rustbgpd_wire::AspaValidation as Aspa;

    type Condition = fn(&mut PolicyStatement);
    type Attributes = fn(&mut RouteContext<'static>);
    let evpn: Condition = |s| s.match_evpn_route_type = Some(2);
    let rpki: Condition = |s| s.match_rpki_validation = Some(RpkiValidation::Invalid);
    let aspa: Condition = |s| s.match_aspa_validation = Some(Aspa::Valid);
    let path: Condition = |s| {
        s.match_as_path_length_ge = Some(2);
        s.match_as_path_length_le = Some(4);
    };
    let local_pref: Condition = |s| {
        s.match_local_pref_ge = Some(100);
        s.match_local_pref_le = Some(200);
    };
    let local_pref_above_default: Condition = |s| s.match_local_pref_ge = Some(101);
    let med: Condition = |s| {
        s.match_med_ge = Some(10);
        s.match_med_le = Some(20);
    };
    let med_zero: Condition = |s| s.match_med_le = Some(0);
    let cases: [(Condition, Attributes, bool); 24] = [
        (evpn, |r| r.evpn_route_type = Some(2), true),
        (evpn, |r| r.evpn_route_type = Some(3), false),
        (evpn, |_| {}, false),
        (rpki, |r| r.validation_state = RpkiValidation::Invalid, true),
        (rpki, |r| r.validation_state = RpkiValidation::Valid, false),
        (aspa, |r| r.aspa_state = Aspa::Valid, true),
        (aspa, |r| r.aspa_state = Aspa::Invalid, false),
        (path, |r| r.as_path_len = 1, false),
        (path, |r| r.as_path_len = 2, true),
        (path, |r| r.as_path_len = 4, true),
        (path, |r| r.as_path_len = 5, false),
        (local_pref, |r| r.local_pref = Some(99), false),
        (local_pref, |r| r.local_pref = Some(100), true),
        (local_pref, |r| r.local_pref = Some(200), true),
        (local_pref, |r| r.local_pref = Some(201), false),
        (local_pref, |_| {}, true),
        (local_pref_above_default, |_| {}, false),
        (med, |r| r.med = Some(9), false),
        (med, |r| r.med = Some(10), true),
        (med, |r| r.med = Some(20), true),
        (med, |r| r.med = Some(21), false),
        (med, |_| {}, false),
        (med_zero, |_| {}, true),
        (med_zero, |r| r.med = Some(1), false),
    ];
    for (condition, attributes, matches) in cases {
        let mut statement = stmt(None, PolicyAction::Permit, vec![]);
        condition(&mut statement);
        let mut route = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
        attributes(&mut route);
        let label = format!("{statement:?} on {route:?}");
        let chain = PolicyChain::new(vec![policy(vec![statement], PolicyAction::Deny)]);
        let expected = if matches {
            PolicyAction::Permit
        } else {
            PolicyAction::Deny
        };
        let explained = explain_chain_statements(Some(&chain), &route);
        assert_eq!(chain.evaluate(&route).action, expected, "live: {label}");
        assert_eq!(explained.action, expected, "explain: {label}");
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table row per TOML condition kind keeps the rendering table readable"
)]
fn unmatched_statements_report_each_toml_condition_type() {
    use rustbgpd_wire::AspaValidation as Aspa;

    const ROUTE_COMMUNITIES: &[u32] = &[(65001 << 16) | 0x00c8];
    type Configure = fn(&mut PolicyStatement);
    type Route = fn(&mut RouteContext<'static>);
    let cases: [(Configure, Route, &str); 16] = [
        (
            |s| s.prefix = Some(v4_entry([192, 0, 2, 0], 24)),
            |_| {},
            "statement 0: prefix 192.0.2.0/24 does not match route prefix 10.1.0.0/24",
        ),
        (
            |s| {
                s.prefix = Some(v4_entry([10, 0, 0, 0], 8));
                s.ge = Some(16);
                s.le = Some(24);
            },
            |r| r.prefix = Some(v4_prefix([10, 0, 0, 0], 12)),
            "statement 0: prefix 10.0.0.0/8 ge 16 le 24 does not match route prefix 10.0.0.0/12",
        ),
        (
            |s| s.match_evpn_route_type = Some(2),
            |r| r.evpn_route_type = Some(3),
            "statement 0: evpn_route_type 2 does not match route evpn_route_type 3",
        ),
        (
            |s| s.match_route_type = Some(RouteType::External),
            |r| r.route_type = Some(RouteType::Internal),
            "statement 0: route_type external does not match route route_type internal",
        ),
        (
            |s| s.match_rpki_validation = Some(RpkiValidation::Invalid),
            |_| {},
            "statement 0: rpki invalid does not match route rpki not_found",
        ),
        (
            |s| s.match_aspa_validation = Some(Aspa::Valid),
            |_| {},
            "statement 0: aspa valid does not match route aspa unknown",
        ),
        (
            |s| s.match_as_path_length_ge = Some(3),
            |r| r.as_path_len = 1,
            "statement 0: as_path_len >= 3 does not match route as_path_len 1",
        ),
        (
            |s| s.match_as_path_length_le = Some(1),
            |r| r.as_path_len = 2,
            "statement 0: as_path_len <= 1 does not match route as_path_len 2",
        ),
        (
            |s| s.match_local_pref_ge = Some(200),
            |r| r.local_pref = Some(100),
            "statement 0: local_pref >= 200 does not match route local_pref 100",
        ),
        (
            |s| s.match_local_pref_le = Some(50),
            |_| {},
            "statement 0: local_pref <= 50 does not match route local_pref absent (implicit 100)",
        ),
        (
            |s| s.match_med_ge = Some(10),
            |r| r.med = Some(5),
            "statement 0: med >= 10 does not match route med 5",
        ),
        (
            |s| s.match_med_le = Some(5),
            |r| r.med = Some(10),
            "statement 0: med <= 5 does not match route med 10",
        ),
        (
            |s| s.match_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            |r| r.next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            "statement 0: next_hop 192.0.2.1 does not match route next_hop 192.0.2.2",
        ),
        (
            |s| {
                s.match_neighbor_set = Some(
                    NeighborSetMatch {
                        addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                        remote_asns: vec![65002],
                        peer_groups: vec!["spines".to_string()],
                    }
                    .into(),
                );
            },
            |r| {
                r.peer_address = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
                r.peer_asn = Some(65001);
                r.peer_group = Some("leaf");
            },
            "statement 0: neighbor_set addresses [192.0.2.1], remote_asns [65002], \
             peer_groups [\"spines\"] does not match route peer address 10.0.0.2, asn 65001, \
             group leaf",
        ),
        (
            |s| {
                s.match_community = vec![CommunityMatch::Standard {
                    value: (65001 << 16) | 0x0064,
                }];
            },
            |r| r.communities = ROUTE_COMMUNITIES,
            "statement 0: community 65001:100 does not match route communities [65001:200]",
        ),
        (
            |s| s.match_as_path = Some(AsPathRegex::new("_64500_").unwrap()),
            |r| {
                r.as_path_str = "65101 65102";
                r.as_path_len = 2;
            },
            "statement 0: as_path ~ \"_64500_\" does not match route as_path \"65101 65102\"",
        ),
    ];
    for (configure, route, expected) in cases {
        let mut statement = stmt(None, PolicyAction::Permit, vec![]);
        configure(&mut statement);
        let mut ctx = plain_ctx(v4_prefix([10, 1, 0, 0], 24));
        route(&mut ctx);
        let chain = PolicyChain::from_named(vec![named(
            "conditions",
            policy(vec![statement], PolicyAction::Permit),
        )]);
        let trace = explain_chain_statements(Some(&chain), &ctx);
        let step = &trace.steps[0];
        assert!(step.statement_index.is_none());
        assert_eq!(step.unmatched_statements, vec![expected.to_string()]);
        assert_eq!(step.unmatched_statements_omitted, 0);
    }
}

#[test]
fn unmatched_statements_report_only_the_first_failing_condition() {
    let mut statement = stmt(
        Some(v4_entry([10, 0, 0, 0], 24)),
        PolicyAction::Permit,
        vec![],
    );
    statement.match_route_type = Some(RouteType::External);
    statement.match_med_ge = Some(100);
    let chain = PolicyChain::from_named(vec![named(
        "multi",
        policy(vec![statement], PolicyAction::Permit),
    )]);
    // Prefix and route_type match; med alone fails.
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.route_type = Some(RouteType::External);
    ctx.med = Some(50);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(
        trace.steps[0].unmatched_statements,
        vec!["statement 0: med >= 100 does not match route med 50"]
    );
}

#[test]
fn matched_statement_keeps_earlier_failed_statements_and_caps() {
    let miss = stmt(
        Some(v4_entry([192, 0, 2, 0], 24)),
        PolicyAction::Deny,
        vec![],
    );
    let hit = stmt(None, PolicyAction::Permit, vec![]);
    let chain = PolicyChain::from_named(vec![named(
        "prior",
        policy(vec![miss, hit], PolicyAction::Deny),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    let step = &trace.steps[0];
    assert_eq!(step.statement_index, Some(1));
    assert_eq!(step.matched_conditions, vec!["any"]);
    assert_eq!(
        step.unmatched_statements,
        vec!["statement 0: prefix 192.0.2.0/24 does not match route prefix 10.0.0.0/24"]
    );

    let entries: Vec<PolicyStatement> = (0..40u8)
        .map(|index| {
            stmt(
                Some(v4_entry([10, 0, index, 0], 24)),
                PolicyAction::Permit,
                vec![],
            )
        })
        .collect();
    let chain = PolicyChain::from_named(vec![named("capped", policy(entries, PolicyAction::Deny))]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([192, 0, 2, 0], 24)));
    let step = &trace.steps[0];
    assert_eq!(step.unmatched_statements.len(), 32);
    assert_eq!(step.unmatched_statements_omitted, 8);
    assert!(step.unmatched_statements[31].starts_with("statement 31: prefix 10.0.31.0/24"));
}

#[test]
fn unmatched_statement_long_values_are_cut_with_marker() {
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.match_as_path = Some(AsPathRegex::new("_64500_").unwrap());
    let chain = PolicyChain::from_named(vec![named(
        "long",
        policy(vec![statement], PolicyAction::Permit),
    )]);
    let mut as_path = String::new();
    for index in 0..80 {
        write!(&mut as_path, "{} ", 65001 + index).unwrap();
    }
    let ctx = RouteContext {
        as_path_str: &as_path,
        as_path_len: 80,
        ..plain_ctx(v4_prefix([10, 0, 0, 0], 24))
    };
    let trace = explain_chain_statements(Some(&chain), &ctx);
    let line = &trace.steps[0].unmatched_statements[0];
    assert!(line.starts_with("statement 0: as_path ~ \"_64500_\" does not match route as_path \""));
    assert!(line.contains('…'), "{line}");
    assert!(!line.contains(&as_path), "{line}");
}

/// Values past the byte limit are not printed, so they are not formatted
/// either: a route can carry thousands of communities.
#[test]
fn unmatched_community_lists_stop_formatting_at_the_byte_limit() {
    use super::super::explain::FORMATTED_COMMUNITIES;

    let route: Vec<u32> = (0..5_000).collect();
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.match_community = (100_000..105_000)
        .map(|value| CommunityMatch::Standard { value })
        .collect();
    let chain = PolicyChain::from_named(vec![named(
        "communities",
        policy(vec![statement], PolicyAction::Permit),
    )]);
    let ctx = RouteContext {
        communities: &route,
        ..plain_ctx(v4_prefix([10, 0, 0, 0], 24))
    };
    // Count one walk. An unrelated dataset publication can retry an
    // unpinned trace, even though this chain uses no datasets.
    let [frame] = crate::eval::PinnedFrame::pin_all([chain.compiled()]);
    FORMATTED_COMMUNITIES.set(0);
    let trace = crate::explain_chain_statements_pinned(Some(&chain), &ctx, Some(&frame));
    let line = &trace.steps[0].unmatched_statements[0];
    assert!(
        line.starts_with("statement 0: community [1:34464, "),
        "{line}"
    );
    assert!(line.contains("route communities [0:0, 0:1, "), "{line}");
    assert_eq!(line.matches('…').count(), 2, "{line}");
    let formatted = FORMATTED_COMMUNITIES.get();
    assert!(formatted < 64, "{formatted} values formatted");
}

/// The peer-group name is operator text of any length, like the other values.
#[test]
fn unmatched_neighbor_set_cuts_a_long_route_peer_group() {
    let group = "transit-".repeat(100);
    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65001],
            peer_groups: vec![],
        }
        .into(),
    );
    let chain = PolicyChain::from_named(vec![named(
        "peer",
        policy(vec![statement], PolicyAction::Permit),
    )]);
    let ctx = RouteContext {
        peer_group: Some(&group),
        ..plain_ctx(v4_prefix([10, 0, 0, 0], 24))
    };
    let trace = explain_chain_statements(Some(&chain), &ctx);
    let line = &trace.steps[0].unmatched_statements[0];
    let (_, shown) = line.split_once("group ").unwrap();
    assert!(shown.starts_with("transit-transit-"), "{line}");
    assert!(shown.len() <= 96 && shown.ends_with('…'), "{line}");
}

/// Statements past the 32-entry limit are counted without evaluating them
/// again. The ones past it here would match, which the walk rejects for any
/// statement that it does evaluate.
#[test]
fn omitted_statements_are_counted_without_evaluation() {
    let mut entries = vec![
        stmt(
            Some(v4_entry([10, 0, 0, 0], 24)),
            PolicyAction::Permit,
            vec![],
        );
        32
    ];
    entries.extend(vec![stmt(None, PolicyAction::Permit, vec![]); 8]);
    let (lines, omitted) = super::super::explain::render_unmatched_statements(
        &entries,
        entries.len(),
        &plain_ctx(v4_prefix([192, 0, 2, 0], 24)),
    );
    assert_eq!((lines.len(), omitted), (32, 8));
}

/// The agreement matrix over 1,000 deterministic random routes and mixed
/// TOML chains: explain reaches the real evaluator's action, attributes the
/// same terminal member, and every tried non-matching statement is reported
/// for the right index.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one deterministic random-loop fixture checks action, attribution and every tried statement together"
)]
fn statement_trace_agrees_with_live_evaluation_for_random_cases() {
    use rustbgpd_wire::{AspaValidation as Aspa, LargeCommunity};

    fn next(state: &mut u64, bound: usize) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        usize::try_from(*state % bound as u64).unwrap()
    }

    let prefixes = [
        v4_prefix([10, 0, 0, 0], 8),
        v4_prefix([10, 1, 0, 0], 16),
        v4_prefix([10, 1, 2, 0], 24),
        v4_prefix([192, 0, 2, 0], 24),
        v4_prefix([198, 51, 100, 0], 24),
    ];
    let standard = [
        (65001 << 16) | 0x0064,
        (65001 << 16) | 0x00c8,
        (65002 << 16) | 0x0064,
    ];
    let large = [
        LargeCommunity::new(65001, 1, 2),
        LargeCommunity::new(65001, 3, 4),
    ];
    let extended = [make_rt(65001, 100), make_ro(65001, 200)];
    let as_paths = ["", "65101", "65101 65010", "65101 64500 65002"];
    let neighbor_sets: [NeighborSetMatch; 2] = [
        NeighborSetMatch {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            remote_asns: vec![65101],
            peer_groups: vec!["customers".to_string()],
        },
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65010],
            peer_groups: vec!["transit".to_string()],
        },
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut seen_match = 0usize;
    let mut seen_fallthrough = 0usize;
    for case in 0..1_000 {
        let mut policies = Vec::new();
        for policy_index in 0..=next(&mut state, 3) {
            let mut entries = Vec::new();
            for _ in 0..=next(&mut state, 5) {
                let mut statement = stmt(
                    (next(&mut state, 3) != 0).then(|| prefixes[next(&mut state, prefixes.len())]),
                    if next(&mut state, 2) == 0 {
                        PolicyAction::Permit
                    } else {
                        PolicyAction::Deny
                    },
                    if next(&mut state, 3) == 0 {
                        vec![CommunityMatch::Standard {
                            value: standard[next(&mut state, standard.len())],
                        }]
                    } else {
                        vec![]
                    },
                );
                if next(&mut state, 3) == 0 {
                    statement.ge = (statement.prefix.is_some()).then_some(16);
                    statement.le = (statement.prefix.is_some()).then_some(28);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_as_path = Some(AsPathRegex::new("_64500_|^65001").unwrap());
                }
                if next(&mut state, 2) == 0 {
                    statement.match_neighbor_set = Some(
                        neighbor_sets[next(&mut state, neighbor_sets.len())]
                            .clone()
                            .into(),
                    );
                }
                if next(&mut state, 2) == 0 {
                    statement.match_route_type = Some(RouteType::External);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_evpn_route_type = Some(2);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_rpki_validation = Some(RpkiValidation::Invalid);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_aspa_validation = Some(Aspa::Valid);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_as_path_length_ge = Some(2);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_as_path_length_le = Some(3);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_local_pref_ge = Some(150);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_local_pref_le = Some(150);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_med_ge = Some(50);
                }
                if next(&mut state, 2) == 0 {
                    statement.match_med_le = Some(50);
                }
                if next(&mut state, 3) == 0 {
                    statement.match_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
                }
                entries.push(statement);
            }
            let action = if next(&mut state, 2) == 0 {
                PolicyAction::Permit
            } else {
                PolicyAction::Deny
            };
            policies.push(named(&format!("p{policy_index}"), policy(entries, action)));
        }
        let chain = PolicyChain::from_named(policies);
        let route_communities = [
            standard[next(&mut state, standard.len())],
            standard[next(&mut state, standard.len())],
        ];
        let route_large = [large[next(&mut state, large.len())]];
        let route_extended = [extended[next(&mut state, extended.len())]];
        let as_path = as_paths[next(&mut state, as_paths.len())];
        let prefix = prefixes[next(&mut state, prefixes.len())];
        let ctx = RouteContext {
            prefix: Some(prefix),
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(
                192,
                0,
                2,
                u8::try_from(next(&mut state, 2) + 1).unwrap(),
            ))),
            extended_communities: &route_extended,
            communities: &route_communities,
            large_communities: &route_large,
            as_path_str: as_path,
            as_path: None,
            as_path_len: as_path.split_whitespace().count(),
            origin_asn: None,
            validation_state: if next(&mut state, 2) == 0 {
                RpkiValidation::Valid
            } else {
                RpkiValidation::NotFound
            },
            aspa_state: if next(&mut state, 2) == 0 {
                Aspa::Valid
            } else {
                Aspa::Unknown
            },
            peer_address: Some(IpAddr::V4(Ipv4Addr::new(
                10,
                0,
                0,
                u8::try_from(next(&mut state, 3) + 1).unwrap(),
            ))),
            peer_asn: Some(if next(&mut state, 2) == 0 {
                65010
            } else {
                65101
            }),
            peer_group: Some(if next(&mut state, 2) == 0 {
                "customers"
            } else {
                "transit"
            }),
            route_type: Some(if next(&mut state, 2) == 0 {
                RouteType::External
            } else {
                RouteType::Internal
            }),
            family: None,
            evpn_route_type: (next(&mut state, 2) == 0).then_some(2),
            local_pref: (next(&mut state, 2) == 0).then_some(150),
            med: (next(&mut state, 2) == 0).then_some(50),
        };
        let live = chain.evaluate(&ctx);
        let (attributed, evaluation) =
            super::super::evaluate_chain_with_attribution(Some(&chain), &ctx);
        let trace = explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, live.action, "case {case}");
        assert_eq!(trace.action, attributed.action, "case {case}");
        match (live.action, trace.steps.last()) {
            (PolicyAction::Deny, Some(last)) => assert_eq!(
                last.policy_name.as_deref(),
                evaluation.matched_policy.as_deref(),
                "case {case}"
            ),
            (PolicyAction::Permit, Some(_)) => assert_eq!(
                evaluation.matched_policy.as_deref(),
                Some(CHAIN_DEFAULT_PERMIT_ATTRIBUTION),
                "case {case}"
            ),
            _ => assert_eq!(evaluation.matched_policy, None, "case {case}"),
        }
        for step in &trace.steps {
            let entries = &chain.policies[step.policy_index].policy.entries;
            let tried = step.statement_index.unwrap_or(entries.len());
            assert_eq!(
                step.unmatched_statements.len(),
                tried.min(32),
                "case {case} step {}",
                step.policy_index
            );
            assert_eq!(
                step.unmatched_statements_omitted,
                tried.saturating_sub(32),
                "case {case} step {}",
                step.policy_index
            );
            for (index, line) in step.unmatched_statements.iter().enumerate() {
                assert!(
                    line.starts_with(&format!("statement {index}: ")),
                    "case {case}: {line}"
                );
                assert!(
                    !entries[index].matches(&ctx),
                    "case {case}: statement {index} matched"
                );
            }
            if let Some(index) = step.statement_index {
                assert!(entries[index].matches(&ctx), "case {case}");
                seen_match += 1;
            } else {
                seen_fallthrough += 1;
            }
        }
    }
    assert!(
        seen_match > 0 && seen_fallthrough > 0,
        "random cases must exercise both matched and default-action rows: {seen_match} / {seen_fallthrough}"
    );
}

// ---------------------------------------------------------------------
// `.rpol` members (ADR-0096): per-term traces + agreement.
// ---------------------------------------------------------------------

const RPOL: &str = r"
prefix-set customers { 10.10.0.0/16 ge 24 le 28 }

policy customer-in(peer_lp: u32) {
    term rpki-guard {
        if route.rpki == invalid { reject }
    }
    term tag {
        set med 5;
    }
    term customer-routes {
        if route.prefix in customers { set local-pref peer_lp; accept }
    }
}
";

fn rpol_member(lp: u32) -> NamedPolicy {
    let file = crate::rpol::RpolFile::parse(RPOL).expect("clean rpol");
    let mut store = crate::sets::SetStore::new();
    let compiled = file
        .compile_policy("customer-in", &[lp], &mut store)
        .expect("policy exists");
    NamedPolicy::from_rpol(format!("customer-in({lp})"), std::sync::Arc::new(compiled))
}

#[test]
fn rpol_member_traces_terms_with_matched_status_and_merged_mods() {
    let chain = PolicyChain::from_named(vec![rpol_member(200)]);
    // A customer route: rpki-guard misses, tag continues, customer-routes decides.
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 10, 3, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Permit);
    assert_eq!(trace.steps.len(), 1);
    let step = &trace.steps[0];
    assert_eq!(step.policy_name.as_deref(), Some("customer-in(200)"));
    assert_eq!(step.statement_index, Some(2));
    assert_eq!(step.term_name.as_deref(), Some("customer-routes"));
    assert_eq!(step.action, PolicyAction::Permit);
    assert_eq!(
        step.matched_conditions,
        vec!["guard route.prefix in customers".to_string()]
    );
    // Continue mods merge under the deciding permit, rendered
    // before -> after against the pre-policy route.
    assert_eq!(
        step.modifications,
        vec![
            "local_pref 100 -> 200".to_string(),
            "med 0 -> 5".to_string()
        ]
    );
    assert_eq!(
        step.term_traces,
        vec![
            "term rpki-guard: route.rpki == invalid => reject [not matched]".to_string(),
            "term tag: true => set med 5; continue [matched]".to_string(),
            "term customer-routes: route.prefix in customers => set local-pref 200; accept [matched]"
                .to_string(),
        ]
    );
}

#[test]
fn export_rpol_trace_caps_non_deciding_terms_and_keeps_deciding_term() {
    let rpol_chain = |tail: &str| {
        let mut source = String::from("policy big { default-action reject\n");
        for index in 0..40 {
            let _ = writeln!(
                source,
                "term miss-{index} {{ if route.med == 999 {{ reject }} }}"
            );
        }
        source.push_str(tail);
        source.push_str("}\n");
        let compiled = crate::rpol::RpolFile::parse(&source)
            .expect("clean rpol")
            .compile_policy("big", &[], &mut crate::sets::SetStore::new())
            .expect("policy exists");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "big".to_string(),
            std::sync::Arc::new(compiled),
        )])
    };
    let ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));

    let fallthrough = rpol_chain("");
    let import = explain_chain_statements(Some(&fallthrough), &ctx);
    let import_step = &import.steps[0];
    assert_eq!(import_step.action, PolicyAction::Deny);
    assert_eq!(import_step.term_traces.len(), 40);
    assert_eq!(import_step.term_traces_omitted, 0);

    let export = crate::explain_export_chain_statements_pinned(Some(&fallthrough), &ctx, None);
    let export_step = &export.steps[0];
    assert_eq!(export_step.action, PolicyAction::Deny);
    assert_eq!(export_step.term_traces.len(), 32);
    assert_eq!(export_step.term_traces_omitted, 8);
    assert!(export_step.term_traces[0].starts_with("term miss-0:"));
    assert!(export_step.term_traces[31].starts_with("term miss-31:"));

    let deciding = rpol_chain("term decide { if route.med == 0 { reject } }\n");
    let import = explain_chain_statements(Some(&deciding), &ctx);
    assert_eq!(import.steps[0].term_traces.len(), 41);
    assert_eq!(import.steps[0].term_traces_omitted, 0);

    let export = crate::explain_export_chain_statements_pinned(Some(&deciding), &ctx, None);
    let step = &export.steps[0];
    assert_eq!(step.action, PolicyAction::Deny);
    assert_eq!(step.term_name.as_deref(), Some("decide"));
    assert_eq!(
        step.term_traces.len(),
        33,
        "32 tried terms plus the decider"
    );
    assert_eq!(step.term_traces_omitted, 8);
    assert!(step.term_traces[0].starts_with("term miss-0:"));
    assert!(step.term_traces[31].starts_with("term miss-31:"));
    assert_eq!(
        step.term_traces[32],
        "term decide: route.med >= 0 && route.med <= 0 => reject [matched]"
    );
}

#[test]
fn rpol_deny_term_stops_the_walk_and_claims_no_modifications() {
    let chain = PolicyChain::from_named(vec![rpol_member(200)]);
    let mut invalid = plain_ctx(v4_prefix([10, 10, 3, 0], 24));
    invalid.validation_state = RpkiValidation::Invalid;
    let trace = explain_chain_statements(Some(&chain), &invalid);
    assert_eq!(trace.action, PolicyAction::Deny);
    let step = &trace.steps[0];
    assert_eq!(step.statement_index, Some(0));
    assert_eq!(step.term_name.as_deref(), Some("rpki-guard"));
    assert_eq!(step.action, PolicyAction::Deny);
    assert!(step.modifications.is_empty(), "a deny contributes nothing");
    // Terms after the decider were never evaluated: one trace line.
    assert_eq!(
        step.term_traces,
        vec!["term rpki-guard: route.rpki == invalid => reject [matched]".to_string()]
    );
}

/// `evaluate_with_deny_attribution` reports the validation states the
/// deciding term's guard tests, from the evaluating walk itself: a
/// validation condition beside others still counts, and so does one under
/// `||`; a permit, a default-action deny and a term without one do not.
#[test]
fn deciding_term_reports_the_validation_states_it_tests() {
    use crate::ir::ValidationDimension::{Aspa, Rpki};
    let tests = |chain: &PolicyChain, ctx: &RouteContext<'_>| {
        let (result, _, _, tested) = chain.compiled().evaluate_with_deny_attribution(ctx);
        (result.action, tested)
    };
    let mut invalid = plain_ctx(v4_prefix([10, 10, 3, 0], 24));
    invalid.validation_state = RpkiValidation::Invalid;
    invalid.aspa_state = rustbgpd_wire::AspaValidation::Invalid;

    let mut toml = stmt(
        Some(v4_prefix([10, 10, 0, 0], 16)),
        PolicyAction::Deny,
        vec![],
    );
    toml.le = Some(24);
    toml.match_rpki_validation = Some(RpkiValidation::Invalid);
    let toml =
        PolicyChain::from_named(vec![named("rov", policy(vec![toml], PolicyAction::Permit))]);
    assert_eq!(tests(&toml, &invalid), (PolicyAction::Deny, vec![Rpki]));
    // The statement misses a valid route; the default decides.
    let valid = plain_ctx(v4_prefix([10, 10, 3, 0], 24));
    assert_eq!(tests(&toml, &valid), (PolicyAction::Permit, vec![]));
    // A default-action deny after an RPKI statement missed tests nothing.
    let mut permit_valid = stmt(None, PolicyAction::Permit, vec![]);
    permit_valid.match_rpki_validation = Some(RpkiValidation::Valid);
    let default_deny = PolicyChain::from_named(vec![named(
        "valid-only",
        policy(vec![permit_valid], PolicyAction::Deny),
    )]);
    assert_eq!(tests(&default_deny, &invalid), (PolicyAction::Deny, vec![]));

    let rpol = |source: &str| {
        let compiled = crate::rpol::RpolFile::parse(source)
            .expect("clean rpol")
            .compile_policy("p", &[], &mut crate::sets::SetStore::new())
            .expect("policy exists");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "p".to_string(),
            std::sync::Arc::new(compiled),
        )])
    };
    let either = rpol(
        "policy p { term t { if route.med == 0 || route.aspa == invalid \
         || route.rpki == invalid { reject } } }",
    );
    assert_eq!(
        tests(&either, &invalid),
        (PolicyAction::Deny, vec![Rpki, Aspa])
    );
    // The customer-in deny term tests RPKI; a valid route is decided by a
    // later term that does not.
    let chain = PolicyChain::from_named(vec![rpol_member(200)]);
    assert_eq!(tests(&chain, &invalid), (PolicyAction::Deny, vec![Rpki]));
    assert_eq!(
        tests(&chain, &plain_ctx(v4_prefix([10, 10, 3, 0], 24))),
        (PolicyAction::Permit, vec![])
    );
    let plain = rpol("policy p { term t { if route.med == 0 { reject } } }");
    assert_eq!(tests(&plain, &invalid), (PolicyAction::Deny, vec![]));
    // A term whose action fails closed names the term but no validation
    // state: the error, not a verdict, decided. (A condition never fails,
    // LAN-2790, so the failing operand sits in the action.)
    let failing = rpol(
        "policy p { term t { if route.rpki == invalid { set med route.origin-as; accept } } }",
    );
    let mut no_origin = invalid;
    no_origin.origin_asn = None;
    let (result, evaluation, term, tested) = failing
        .compiled()
        .evaluate_with_deny_attribution(&no_origin);
    assert_eq!(result.action, PolicyAction::Deny);
    assert!(
        evaluation.eval_error.is_some(),
        "the action must fail closed"
    );
    assert_eq!((term, tested), (Some("t"), vec![]));
}

#[test]
fn rpol_fallthrough_keeps_continue_mods_under_the_permit_default() {
    let chain = PolicyChain::from_named(vec![rpol_member(200)]);
    // Not a customer prefix: rpki-guard and customer-routes miss, tag
    // continues, the policy's implicit permit default decides.
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([192, 0, 2, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Permit);
    let step = &trace.steps[0];
    assert_eq!(step.statement_index, None, "fallthrough has no term");
    assert_eq!(step.term_name, None);
    assert_eq!(step.action, PolicyAction::Permit);
    assert_eq!(step.matched_conditions.len(), 0);
    assert_eq!(step.modifications, vec!["med 0 -> 5".to_string()]);
    assert_eq!(step.term_traces.len(), 3, "every term was evaluated");
    assert!(step.term_traces[2].ends_with("[not matched]"));
}

/// LAN-304 dual attribution: a call's bindings render with the calling
/// term's name AND the function-qualified binding names, and an error in a
/// call's binding names both and fails the action closed. A call takes u32
/// values, which are never missing (LAN-2794), so the test swaps the missing
/// `route.origin-as` into the compiled call to reach the rail.
#[test]
fn rpol_fn_body_error_names_function_and_calling_term() {
    use crate::ir::{TermAction, ValueExpr, ValueField};
    fn origin_for_med(expr: &mut ValueExpr) {
        match expr {
            ValueExpr::Field(field) if *field == ValueField::Med => *field = ValueField::OriginAs,
            ValueExpr::Binary { lhs, rhs, .. }
            | ValueExpr::Min(lhs, rhs)
            | ValueExpr::Max(lhs, rhs) => {
                origin_for_med(lhs);
                origin_for_med(rhs);
            }
            ValueExpr::Clamp(x, lo, hi) => {
                origin_for_med(x);
                origin_for_med(lo);
                origin_for_med(hi);
            }
            ValueExpr::Const(_)
            | ValueExpr::Community(_)
            | ValueExpr::Field(_)
            | ValueExpr::Local { .. } => {}
        }
    }
    const FN_RPOL: &str = r"
fn share(total: u32, parts: u32) -> u32 {
    let each = total / max(parts, 1)
    each
}
policy divide {
    term compute { set local-pref share(100, route.med); accept }
}
";
    let file = crate::rpol::RpolFile::parse(FN_RPOL).expect("clean rpol");
    let mut store = crate::sets::SetStore::new();
    let compiled = file
        .compile_policy("divide", &[], &mut store)
        .expect("policy exists");
    let chain_of = |compiled: crate::ir::CompiledChain| {
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "divide".to_string(),
            std::sync::Arc::new(compiled),
        )])
    };
    let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    ctx.med = Some(50);
    let trace = explain_chain_statements(Some(&chain_of(compiled.clone())), &ctx);
    assert_eq!(trace.action, PolicyAction::Permit, "100/50 = 2");
    let traces = trace.steps[0].term_traces.join("\n");
    // The calling term (compute.<n> split names) attributes the walk...
    assert!(traces.contains("term compute."), "{traces}");
    // ...and the bind names the function-qualified binding.
    assert!(traces.contains("let share.each"), "{traces}");
    let rendered = format!("{:?}", trace.steps[0]);
    assert!(rendered.contains("share(100, route.med)"), "{rendered}");

    // The call's operand has no value: the erroring bind names the
    // function-qualified binding, and the action that needs it fails closed.
    let mut missing = compiled;
    for term in &mut missing.policies[0].terms {
        if let TermAction::Bind { expr, .. } = &mut term.action {
            origin_for_med(expr);
        }
    }
    let trace = explain_chain_statements(
        Some(&chain_of(missing)),
        &plain_ctx(v4_prefix([10, 0, 0, 0], 24)),
    );
    assert_eq!(trace.action, PolicyAction::Deny, "fail closed");
    let traces = trace.steps[0].term_traces.join("\n");
    assert!(traces.contains("term compute."), "{traces}");
    assert!(traces.contains("let share.each"), "{traces}");
    assert!(
        traces.contains("`route.origin-as` has no value"),
        "{traces}"
    );
    assert!(traces.contains("fail closed => reject"), "{traces}");
}

/// Community values keep their spelling through lowering: explain renders
/// a community literal, a substituted `community` argument and a binding of
/// either as `65000:1` in a comparison and in a `let`, never as the raw
/// integer, which would not typecheck as source (LAN-2794).
#[test]
fn rpol_explain_spells_community_values() {
    const RPOL: &str = r"
policy tagged(tag: community) {
    term t {
        let mine = tag;
        let other = 65000:2;
        if mine == 65000:2 || other == mine { reject }
        accept
    }
}
";
    let file = crate::rpol::RpolFile::parse(RPOL).expect("clean rpol");
    let compiled = file
        .compile_policy_args(
            "tagged",
            &[crate::rpol::PolicyArg::Community((65000 << 16) | 1)],
            &mut crate::sets::SetStore::new(),
            &crate::datasets::DatasetBindings::new(),
            false,
        )
        .expect("policy exists")
        .expect("within the prepend cap")
        .expect("no datasets");
    let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "tagged".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    let trace = explain_chain_statements(Some(&chain), &plain_ctx(v4_prefix([10, 0, 0, 0], 24)));
    assert_eq!(trace.action, PolicyAction::Permit);
    let traces = trace.steps[0].term_traces.join("\n");
    assert!(traces.contains("let mine = 65000:1"), "{traces}");
    assert!(traces.contains("let other = 65000:2"), "{traces}");
    assert!(traces.contains("mine == 65000:2"), "{traces}");
    assert!(!traces.contains("42598400"), "{traces}");
}

/// The rpol agreement matrix: mixed TOML + rpol chains, contexts that
/// exercise deny terms, Continue accumulation, and fallthrough.
fn rpol_agreement_chains() -> Vec<(&'static str, PolicyChain)> {
    let toml_deny = || {
        named(
            "toml-deny",
            policy(
                vec![stmt(
                    Some(v4_entry([192, 0, 2, 0], 24)),
                    PolicyAction::Deny,
                    vec![],
                )],
                PolicyAction::Permit,
            ),
        )
    };
    vec![
        ("rpol_only", PolicyChain::from_named(vec![rpol_member(200)])),
        (
            "toml_then_rpol",
            PolicyChain::from_named(vec![toml_deny(), rpol_member(300)]),
        ),
        (
            "rpol_then_toml",
            PolicyChain::from_named(vec![rpol_member(200), toml_deny()]),
        ),
        (
            "tag_then_strip",
            PolicyChain::from_named(vec![seeded_member("tag"), seeded_member("strip")]),
        ),
    ]
}

/// Chain members whose scans act on what earlier members staged.
const SEEDED_RPOL: &str = r"
community-set own { 65000:1 }
policy tag { term t { add community 65000:7 } }
policy strip { term t { remove community *; accept } }
policy stage { term t { for c in route.communities { add community c } } }
policy scan { term t { remove community in own; accept } }
policy unstage { term t { for c in route.communities { remove community c } } }
policy readd { term t { for c in route.communities { add community c } } }
policy tag-continue { term t { add community 65000:1 } }
policy tag-accept { term t { add community 65000:2; accept } }
policy tag-ab { term t { add community 65000:1; add community 65000:2 } }
policy readd-a {
    term r { remove community 65000:1 }
    term a { add community 65000:1; accept }
}
policy tag-x { term t { add community 65000:3 } }
policy strip-readd-x { term t { remove community *; add community 65000:3; accept } }
policy med-a { term t { let x = route.med + 1; set med x; accept } }
policy med-b { term t { let x = route.med + 2; set med x; accept } }
policy prepend-200 { term t { prepend as 65000 200 } }
policy prepend-56 { term t { prepend as 65001 56; accept } }
policy prepend-55 { term t { prepend as 65001 55; accept } }
policy prepend-65000-twice { term t { prepend as 65000 2 } }
policy then-path-first { term t { prepend as path-first 1; accept } }
policy then-origin { term t { prepend as origin 1; accept } }
";

fn seeded_member(name: &str) -> NamedPolicy {
    let file = crate::rpol::RpolFile::parse(SEEDED_RPOL).expect("clean rpol");
    let mut store = crate::sets::SetStore::new();
    let compiled = file
        .compile_policy(name, &[], &mut store)
        .expect("policy exists");
    NamedPolicy::from_rpol(name.to_owned(), std::sync::Arc::new(compiled))
}

/// Explain walks each member from what the earlier members staged, like
/// the live walk: the scanning member's line shows the earlier addition it
/// cancelled, which is why the value is absent from the result.
#[test]
fn explain_shows_a_later_scan_cancelling_an_earlier_addition() {
    let chain = PolicyChain::from_named(vec![seeded_member("tag"), seeded_member("strip")]);
    let ctx = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
    let live = chain.compiled().evaluate(&ctx);
    assert_eq!(live.action, PolicyAction::Permit);
    assert_eq!(live.modifications.communities_add, Vec::<u32>::new());
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    assert_eq!(trace.steps[0].modifications, ["community + 65000:7"]);
    assert_eq!(
        trace.steps[1].modifications,
        ["community - 65000:7 (cancels an earlier addition)"]
    );
}

/// Explain renders logical presence: removing and re-adding an earlier
/// addition is no change, so the member renders nothing for it, in neither
/// order.
#[test]
fn explain_renders_no_change_for_a_removed_and_re_added_value() {
    let chain = PolicyChain::from_named(vec![seeded_member("tag-ab"), seeded_member("readd-a")]);
    let ctx = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
    let live = chain.compiled().evaluate(&ctx);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    assert_eq!(
        trace.steps[0].modifications,
        ["community + 65000:1", "community + 65000:2"]
    );
    assert_eq!(trace.steps[1].modifications, Vec::<String>::new());
}

/// A strip that cancels repeated earlier additions of a value the member
/// then adds back leaves the value present: no cancellation line.
#[test]
fn explain_keeps_a_value_present_when_a_strip_re_adds_it() {
    let chain = PolicyChain::from_named(vec![
        seeded_member("tag-x"),
        seeded_member("tag-x"),
        seeded_member("strip-readd-x"),
    ]);
    let ctx = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
    let live = chain.compiled().evaluate(&ctx);
    assert!(
        live.modifications
            .communities_add
            .contains(&((65_000 << 16) + 3)),
        "{:?}",
        live.modifications
    );
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    assert_eq!(trace.steps[2].modifications, Vec::<String>::new());
}

/// The delta is linear in the staged entries: 204,800 carried additions of
/// one value cancelled beside 4,096 new removals cost a bounded number of
/// probes and visits, not their product.
#[test]
fn explain_delta_is_linear_in_the_staged_entries() {
    let carried = vec![(65_000_u32 << 16) + 9; 204_800];
    let removals: Vec<u32> = (0..4096).collect();
    super::super::explain::DELTA_STEPS.with(|steps| steps.set(0));
    let delta =
        super::super::explain::presence_delta((&carried[..], &[][..]), (&[][..], &removals[..]));
    let steps = super::super::explain::DELTA_STEPS.with(std::cell::Cell::get);
    assert_eq!(delta.cancelled_adds, [(65_000 << 16) + 9]);
    assert_eq!(delta.removed, removals);
    assert!(delta.added.is_empty() && delta.cancelled_removes.is_empty());
    let entries = u64::try_from(carried.len() + removals.len()).expect("fits");
    assert!(steps <= 4 * entries, "{steps} steps for {entries} entries");

    // Distinct values on every side: each probe hits a large set, so a
    // probe that is not constant-time breaks the bound.
    let earlier: Vec<u32> = (0..8192).collect();
    let later: Vec<u32> = (4096..12_288).collect();
    super::super::explain::DELTA_STEPS.with(|steps| steps.set(0));
    let delta = super::super::explain::presence_delta(
        (&earlier[..], &later[..]),
        (&later[..], &earlier[..]),
    );
    let steps = super::super::explain::DELTA_STEPS.with(std::cell::Cell::get);
    assert_eq!(delta.cancelled_adds.len(), 4096);
    assert_eq!(delta.cancelled_removes.len(), 4096);
    let entries = 4 * 8192;
    assert!(steps <= 4 * entries, "{steps} steps for {entries} entries");
}

/// Explain seeds the next member with resolved scalar values: two members
/// that each `set med x` with a different `x` render their own updates, and
/// the last one is the live result.
#[test]
fn explain_resolves_scalars_before_seeding_the_next_member() {
    let chain = PolicyChain::from_named(vec![seeded_member("med-a"), seeded_member("med-b")]);
    let ctx = RouteContext {
        med: Some(10),
        ..plain_ctx(v4_prefix([192, 0, 2, 0], 24))
    };
    let live = chain.compiled().evaluate(&ctx);
    assert_eq!(live.modifications.set_med, Some(12));
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    assert_eq!(trace.steps[0].modifications.len(), 1);
    assert!(
        trace.steps[0].modifications[0].ends_with("= 11"),
        "{:?}",
        trace.steps[0].modifications
    );
    assert_eq!(trace.steps[1].modifications.len(), 1);
    assert!(
        trace.steps[1].modifications[0].ends_with("= 12"),
        "{:?}",
        trace.steps[1].modifications
    );
}

/// A chain assembled without the attach-time check fails closed above 255
/// prepended ASNs in the live walk, and explain agrees; one ASN fewer
/// passes in both.
#[test]
fn explain_agrees_with_live_on_the_prepend_cap() {
    let ctx = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
    // A member after the one that crosses the limit is never reached.
    let over = PolicyChain::from_named(vec![
        seeded_member("prepend-200"),
        seeded_member("prepend-56"),
        seeded_member("prepend-55"),
    ]);
    let (live, evaluation, _) = super::super::evaluate_chain_with_reject_term(Some(&over), &ctx);
    assert_eq!(live.action, PolicyAction::Deny);
    let error = evaluation.eval_error.expect("an evaluation error");
    assert_eq!(error.kind, crate::eval::EvalErrorKind::PrependLimitExceeded);
    // Attributed to the member whose prepends crossed the limit.
    assert_eq!(error.policy.as_deref(), Some("prepend-56"));
    let trace = explain_chain_statements(Some(&over), &ctx);
    assert_eq!(trace.action, PolicyAction::Deny);
    assert_eq!(trace.steps.len(), 2);
    let crossing = trace.steps.last().expect("steps");
    assert_eq!(crossing.policy_name.as_deref(), Some("prepend-56"));
    assert_eq!(crossing.action, PolicyAction::Deny);
    assert!(
        crossing
            .term_traces
            .last()
            .is_some_and(|line| line.contains("prepends reach 256 ASNs")),
        "{:?}",
        crossing.term_traces
    );
    let fits = PolicyChain::from_named(vec![
        seeded_member("prepend-200"),
        seeded_member("prepend-55"),
    ]);
    let live = fits.compiled().evaluate(&ctx);
    assert_eq!(live.action, PolicyAction::Permit);
    assert_eq!(live.modifications.prepend_len(), 255);
    let dry_run = |chain: &PolicyChain| {
        let compiled = chain.compiled();
        compiled.evaluate_recording_hits(&ctx, &mut compiled.zero_term_hits())
    };
    assert_eq!(dry_run(&fits), live);
    assert_eq!(dry_run(&over), PolicyResult::deny());
    assert_eq!(
        explain_chain_statements(Some(&fits), &ctx).action,
        PolicyAction::Permit
    );
}

/// A computed operand resolves against the path with the earlier members'
/// prepends placed, alike in the live walk, the dry run and explain, which
/// renders the operand with the value it resolved to.
#[test]
fn explain_agrees_with_live_on_sequential_operands() {
    let chain = PolicyChain::from_named(vec![
        seeded_member("prepend-65000-twice"),
        seeded_member("then-path-first"),
    ]);
    let path = rustbgpd_wire::AsPath {
        segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![64500])],
    };
    let ctx = RouteContext {
        as_path: Some(&path),
        ..plain_ctx(v4_prefix([192, 0, 2, 0], 24))
    };
    let live = chain.compiled().evaluate(&ctx);
    assert_eq!(live.modifications.prepended_asns(), [65000, 65000, 65000]);
    let compiled = chain.compiled();
    let mut hits = compiled.zero_term_hits();
    assert_eq!(compiled.evaluate_recording_hits(&ctx, &mut hits), live);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    assert_eq!(trace.steps[0].modifications, ["as_path prepend 65000 x2"]);
    assert_eq!(
        trace.steps[1].modifications,
        ["as_path prepend path-first=65000 x1"]
    );

    // A route that arrived with only an AS_SET has no origin; after the
    // earlier member's prepend, `origin` reads the prepended AS_SEQUENCE,
    // as `AsPath::origin_asn` does on the prepended path.
    let set_only = rustbgpd_wire::AsPath {
        segments: vec![rustbgpd_wire::AsPathSegment::AsSet(vec![64500, 64501])],
    };
    assert_eq!(set_only.origin_asn(), None);
    let ctx = RouteContext {
        as_path: Some(&set_only),
        ..plain_ctx(v4_prefix([192, 0, 2, 0], 24))
    };
    let chain = PolicyChain::from_named(vec![
        seeded_member("prepend-65000-twice"),
        seeded_member("then-origin"),
    ]);
    let live = chain.compiled().evaluate(&ctx);
    assert_eq!(live.action, PolicyAction::Permit);
    assert_eq!(live.modifications.prepended_asns(), [65000, 65000, 65000]);
    let mut attrs = vec![rustbgpd_wire::PathAttribute::AsPath(set_only.clone())];
    crate::apply_modifications(&mut attrs, &live.modifications);
    let rustbgpd_wire::PathAttribute::AsPath(prepended) = &attrs[0] else {
        panic!("AS_PATH kept");
    };
    assert_eq!(prepended.origin_asn(), Some(65000));
    let compiled = chain.compiled();
    let mut hits = compiled.zero_term_hits();
    assert_eq!(compiled.evaluate_recording_hits(&ctx, &mut hits), live);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    assert_eq!(
        trace.steps[1].modifications,
        ["as_path prepend origin=65000 x1"]
    );
}

/// Explain meters merges into the staged total like the live walk: a loop
/// whose per-iteration merges traverse removals carried in from earlier
/// members exhausts the fuel in both.
#[test]
fn explain_agrees_with_live_when_carried_removals_exhaust_merge_fuel() {
    let mut members: Vec<NamedPolicy> = (0..10).map(|_| seeded_member("unstage")).collect();
    members.push(seeded_member("readd"));
    let chain = PolicyChain::from_named(members);
    let communities: Vec<u32> = (0..4096u32).collect();
    let ctx = RouteContext {
        communities: &communities,
        ..plain_ctx(v4_prefix([192, 0, 2, 0], 24))
    };
    let (live, evaluation, _) = super::super::evaluate_chain_with_reject_term(Some(&chain), &ctx);
    assert_eq!(live.action, PolicyAction::Deny);
    let error = evaluation
        .eval_error
        .expect("fuel exhaustion is an evaluation error");
    assert_eq!(error.kind, crate::eval::EvalErrorKind::FuelExhausted);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    let last = trace.steps.last().expect("steps");
    assert_eq!(last.policy_name, error.policy);
    let trace_line = last.term_traces.last().expect("trace line");
    assert!(trace_line.contains("fuel exhausted"), "{trace_line}");
}

/// The same for the merges of each member's own `continue` and `accept`
/// terms: 26 members each merge an addition across 40,960 carried removals.
#[test]
fn explain_agrees_with_live_when_term_merges_exhaust_fuel() {
    let mut members: Vec<NamedPolicy> = (0..10).map(|_| seeded_member("unstage")).collect();
    for _ in 0..13 {
        members.push(seeded_member("tag-continue"));
        members.push(seeded_member("tag-accept"));
    }
    let chain = PolicyChain::from_named(members);
    let communities: Vec<u32> = (0..4096u32).collect();
    let ctx = RouteContext {
        communities: &communities,
        ..plain_ctx(v4_prefix([192, 0, 2, 0], 24))
    };
    let (live, evaluation, _) = super::super::evaluate_chain_with_reject_term(Some(&chain), &ctx);
    assert_eq!(live.action, PolicyAction::Deny);
    let error = evaluation
        .eval_error
        .expect("fuel exhaustion is an evaluation error");
    assert_eq!(error.kind, crate::eval::EvalErrorKind::FuelExhausted);
    let compiled = chain.compiled();
    let mut hits = compiled.zero_term_hits();
    assert_eq!(compiled.evaluate_recording_hits(&ctx, &mut hits), live);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    let last = trace.steps.last().expect("steps");
    assert_eq!(last.policy_name, error.policy);
}

/// Explain meters the staged additions an earlier member carried in, like
/// the live walk: a chain whose scans exhaust the fuel only through them is
/// a fail-closed evaluation error in both.
#[test]
fn explain_agrees_with_live_when_carried_additions_exhaust_fuel() {
    let mut members = vec![seeded_member("stage")];
    members.extend((0..250).map(|_| seeded_member("scan")));
    let chain = PolicyChain::from_named(members);
    let communities: Vec<u32> = (0..4096u32).collect();
    let ctx = RouteContext {
        communities: &communities,
        ..plain_ctx(v4_prefix([192, 0, 2, 0], 24))
    };
    let (live, evaluation, _) = super::super::evaluate_chain_with_reject_term(Some(&chain), &ctx);
    assert_eq!(live.action, PolicyAction::Deny);
    let error = evaluation
        .eval_error
        .expect("fuel exhaustion is an evaluation error");
    assert_eq!(error.kind, crate::eval::EvalErrorKind::FuelExhausted);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, live.action);
    let last = trace.steps.last().expect("steps");
    assert_eq!(last.policy_name, error.policy);
    let trace_line = last.term_traces.last().expect("trace line");
    assert!(
        trace_line.contains("evaluation error") && trace_line.contains("fuel exhausted"),
        "{trace_line}"
    );
}

fn rpol_agreement_contexts() -> Vec<(&'static str, RouteContext<'static>)> {
    let customer = plain_ctx(v4_prefix([10, 10, 3, 0], 24));
    let mut invalid = plain_ctx(v4_prefix([10, 10, 4, 0], 24));
    invalid.validation_state = RpkiValidation::Invalid;
    let toml_blocked = plain_ctx(v4_prefix([192, 0, 2, 0], 24));
    let fallthrough = plain_ctx(v4_prefix([203, 0, 113, 0], 24));
    vec![
        ("customer", customer),
        ("rpki_invalid", invalid),
        ("toml_blocked", toml_blocked),
        ("fallthrough", fallthrough),
    ]
}

/// The rpol extension of the agreement pin: over the rpol chain ×
/// context matrix the trace must reach the live evaluator's action and
/// deny-member / chain-default attribution, its per-policy modifications must reproduce the
/// live result's accumulated modifications (Continue-merge parity),
/// and its matched-term view must equal `evaluate_recording_hits`'
/// counted guards term by term.
#[test]
fn rpol_statement_trace_agrees_with_live_evaluation_and_recorded_hits() {
    for (chain_name, chain) in rpol_agreement_chains() {
        for (ctx_name, ctx) in rpol_agreement_contexts() {
            let (live, evaluation, reject_term) =
                super::super::evaluate_chain_with_reject_term(Some(&chain), &ctx);
            let trace = explain_chain_statements(Some(&chain), &ctx);
            assert_eq!(
                trace.action, live.action,
                "action diverged for chain={chain_name} ctx={ctx_name}"
            );
            let last = trace.steps.last().expect("non-empty chains");
            if live.action == PolicyAction::Deny {
                assert_eq!(
                    last.policy_name.as_deref(),
                    evaluation.matched_policy.as_deref(),
                    "decisive deny member diverged for chain={chain_name} ctx={ctx_name}"
                );
            } else {
                assert_eq!(
                    evaluation.matched_policy.as_deref(),
                    Some(CHAIN_DEFAULT_PERMIT_ATTRIBUTION),
                    "chain-default Permit diverged for chain={chain_name} ctx={ctx_name}"
                );
            }
            let traced_reject_term = (live.action == PolicyAction::Deny)
                .then_some(last.term_name.as_deref())
                .flatten();
            assert_eq!(
                reject_term.as_deref(),
                traced_reject_term,
                "single-walk reject term diverged for chain={chain_name} ctx={ctx_name}"
            );
            // The explain deny label's term comes from the evaluating walk
            // and names the same term the statement trace does.
            let (_, _, deny_term, _) = chain.compiled().evaluate_with_deny_attribution(&ctx);
            assert_eq!(
                deny_term, traced_reject_term,
                "explain deny term diverged for chain={chain_name} ctx={ctx_name}"
            );

            // Matched-term parity with the counting evaluator: a term
            // counted a hit iff its trace line says [matched], and
            // terms past the trace were never evaluated.
            let compiled = chain.compiled();
            let mut hits = compiled.zero_term_hits();
            let recorded = compiled.evaluate_recording_hits(&ctx, &mut hits);
            assert_eq!(recorded, live, "recording eval diverged");
            for step in &trace.steps {
                if step.term_traces.is_empty() {
                    continue; // TOML member: no per-term trace.
                }
                let policy_hits = &hits[step.policy_index];
                for (index, line) in step.term_traces.iter().enumerate() {
                    let expected = u64::from(line.ends_with("[matched]"));
                    assert_eq!(
                        policy_hits[index], expected,
                        "term hit diverged for chain={chain_name} ctx={ctx_name} \
                         policy={:?} line={line:?}",
                        step.policy_name
                    );
                }
                for (index, hit) in policy_hits.iter().enumerate().skip(step.term_traces.len()) {
                    assert_eq!(
                        *hit, 0,
                        "unevaluated term counted a hit for chain={chain_name} \
                         ctx={ctx_name} term_index={index}"
                    );
                }
                // The deciding term (when there is one) is the last
                // matched line — the matched-term invariant.
                if let Some(decider) = step.statement_index {
                    assert!(
                        step.term_traces[decider].ends_with("[matched]"),
                        "decider not matched for chain={chain_name} ctx={ctx_name}"
                    );
                    assert_eq!(
                        decider + 1,
                        step.term_traces.len(),
                        "walk continued past the decider for chain={chain_name} ctx={ctx_name}"
                    );
                }
            }
        }
    }
}

const ACTION_VIEW_RPOL: &str = r"
policy all-actions {
    term walk {
        let next = route.med + 1
        set local-pref next
        for c in route.communities {
            if c == 65000:100 { remove community c }
        }
        remove large-community 65501:*:*
        accept
    }
}

policy deny-action { term stop { reject } }
policy default-action { term miss { if route.med == 999 { reject } } }
policy permit-error { term fail { set med route.origin-as; accept } }
policy continue-error {
    term stage { set med route.origin-as }
    term allow { accept }
}
";

fn action_view_member(name: &str) -> PolicyChain {
    let file = crate::rpol::RpolFile::parse(ACTION_VIEW_RPOL).expect("clean action-view rpol");
    let mut store = crate::sets::SetStore::new();
    let mut compiled = file
        .compile_policy(name, &[], &mut store)
        .unwrap_or_else(|e| panic!("policy {name}: {e}"));
    if name == "all-actions" {
        compiled.policies[0]
            .terms
            .insert(2, nested_loop_control_term());
    }
    PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        name.to_string(),
        std::sync::Arc::new(compiled),
    )])
}

fn nested_loop_control_term() -> crate::ir::Term {
    use crate::ir::{ForEachNode, LoopSource, MatchExpr, Term, TermAction};

    let inner = ForEachNode {
        source: LoopSource::Communities,
        slot: 251,
        var: "inner".into(),
        body: vec![Term {
            name: Some("next-inner".to_string()),
            guard: MatchExpr::True,
            action: TermAction::ContinueLoop,
        }],
    };
    let outer = ForEachNode {
        source: LoopSource::Communities,
        slot: 250,
        var: "outer".into(),
        body: vec![
            Term {
                name: Some("nested".to_string()),
                guard: MatchExpr::True,
                action: TermAction::ForEach(Box::new(inner)),
            },
            Term {
                name: Some("stop-outer".to_string()),
                guard: MatchExpr::True,
                action: TermAction::Break,
            },
        ],
    };
    Term {
        name: Some("walk.nested-control".to_string()),
        guard: MatchExpr::True,
        action: TermAction::ForEach(Box::new(outer)),
    }
}

fn assert_action_view_attribution(
    case_name: &str,
    policy_name: &str,
    live: &PolicyResult,
    attribution: &PolicyEvaluation,
    reject_term: Option<&str>,
    step: &super::super::explain::StatementAttribution,
) {
    if live.action == PolicyAction::Permit {
        assert_eq!(
            attribution.matched_policy.as_deref(),
            Some(CHAIN_DEFAULT_PERMIT_ATTRIBUTION),
            "completed-chain attribution for {case_name}"
        );
    } else {
        assert_eq!(
            attribution.matched_policy.as_deref(),
            Some(policy_name),
            "denying-member attribution for {case_name}"
        );
        let expected_term = if matches!(case_name, "permit-error" | "continue-error") {
            None
        } else {
            step.term_name.as_deref()
        };
        assert_eq!(
            reject_term, expected_term,
            "reject-term attribution for {case_name}"
        );
    }
}

fn assert_action_view_coverage_positions(
    case_name: &str,
    step: &super::super::explain::StatementAttribution,
    evaluated: &[Vec<u64>],
    matched: &[Vec<u64>],
) {
    let status_lines: Vec<_> = step
        .term_traces
        .iter()
        .filter(|line| line.ends_with("[matched]") || line.ends_with("[not matched]"))
        .collect();
    for (index, (eval_count, match_count)) in evaluated[step.policy_index]
        .iter()
        .zip(&matched[step.policy_index])
        .enumerate()
    {
        let status = status_lines.get(index);
        assert_eq!(
            *eval_count,
            u64::from(status.is_some()),
            "evaluated position {index} for {case_name}"
        );
        assert_eq!(
            *match_count,
            u64::from(status.is_some_and(|line| line.ends_with("[matched]"))),
            "matched position {index} for {case_name}"
        );
    }
}

/// The action-view agreement pin sweeps every action family through the live,
/// coverage, and explain walks. It also checks the coverage grid against the
/// trace's evaluated/matched positions, including action-time error exits.
#[test]
fn action_view_walks_agree_across_action_and_error_matrix() {
    use rustbgpd_wire::LargeCommunity;

    const SCRUB: u32 = (65_000 << 16) | 0x0064;
    const KEEP: u32 = (65_001 << 16) | 1;
    let own = LargeCommunity::new(65_501, 1, 2);
    let foreign = LargeCommunity::new(64_496, 3, 4);

    let mut all_actions = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    all_actions.med = Some(7);
    all_actions.communities = Box::leak(vec![SCRUB, KEEP].into_boxed_slice());
    all_actions.large_communities = Box::leak(vec![own, foreign].into_boxed_slice());

    let mut permit_error = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    permit_error.med = Some(5);
    let mut continue_error = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    continue_error.med = Some(5);
    let mut oversized = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    oversized.med = Some(7);
    let wildcard_bound = usize::try_from(crate::eval::MAX_LARGE_COMMUNITIES_PER_ROUTE)
        .expect("wire-derived bound fits usize");
    oversized.large_communities = Box::leak(vec![own; wildcard_bound + 1].into_boxed_slice());

    let cases = vec![
        ("all-actions", all_actions, PolicyAction::Permit),
        (
            "deny-action",
            plain_ctx(v4_prefix([10, 0, 0, 0], 24)),
            PolicyAction::Deny,
        ),
        (
            "default-action",
            plain_ctx(v4_prefix([10, 0, 0, 0], 24)),
            PolicyAction::Permit,
        ),
        ("permit-error", permit_error, PolicyAction::Deny),
        ("continue-error", continue_error, PolicyAction::Deny),
        ("all-actions-oversized", oversized, PolicyAction::Deny),
    ];

    for (case_name, ctx, expected) in cases {
        let policy_name = case_name.strip_suffix("-oversized").unwrap_or(case_name);
        let chain = action_view_member(policy_name);
        let (live, attribution, reject_term) =
            super::super::evaluate_chain_with_reject_term(Some(&chain), &ctx);
        assert_eq!(live.action, expected, "live action for {case_name}");

        let compiled = chain.compiled();
        let mut evaluated = compiled.zero_term_hits();
        let mut matched = compiled.zero_term_hits();
        let dry = compiled.evaluate_recording_coverage(&ctx, &mut evaluated, &mut matched);
        assert_eq!(dry, live, "coverage walk for {case_name}");

        let trace = explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, live.action, "explain action for {case_name}");
        let step = trace.steps.last().expect("one-member chain was evaluated");
        assert_eq!(step.action, live.action, "step action for {case_name}");
        assert_action_view_attribution(
            case_name,
            policy_name,
            &live,
            &attribution,
            reject_term.as_deref(),
            step,
        );
        assert_action_view_coverage_positions(case_name, step, &evaluated, &matched);
        // Unlike the retention term, the explain deny term also names a
        // term that failed closed, as the statement trace does.
        let (_, _, deny_term, _) = compiled.evaluate_with_deny_attribution(&ctx);
        assert_eq!(
            deny_term,
            (live.action == PolicyAction::Deny)
                .then_some(step.term_name.as_deref())
                .flatten(),
            "explain deny term for {case_name}"
        );

        match case_name {
            "all-actions" => {
                assert_eq!(live.modifications.set_local_pref, Some(8));
                assert_eq!(live.modifications.communities_remove, vec![SCRUB]);
                assert_eq!(live.modifications.large_communities_remove, vec![own]);
            }
            "default-action" => assert_eq!(step.statement_index, None),
            "permit-error" | "continue-error" => assert!(
                step.term_traces
                    .iter()
                    .any(|line| line.contains("`route.origin-as` has no value")),
                "missing action-time error for {case_name}"
            ),
            "all-actions-oversized" => assert!(
                step.term_traces
                    .iter()
                    .any(|line| line.contains("wildcard-removal bound")),
                "missing wildcard bound disposition"
            ),
            "deny-action" => {}
            other => panic!("uncovered matrix case {other}"),
        }
    }
}

const NEXT_HOP_ORDER_RPOL: &str = "
policy order {
    term v6 { set next-hop 2001:db8::9; }
    term v4 { set next-hop 192.0.2.9; accept }
}
";

/// An IPv6 `set next-hop` followed by an IPv4 one, both across chain
/// members (TOML) and within one policy (rpol Continue then deciding term).
fn next_hop_order_chains() -> [(&'static str, PolicyChain); 2] {
    let set = |addr: &str| {
        let mut statement = stmt(None, PolicyAction::Permit, vec![]);
        statement.modifications.set_next_hop = Some(NextHopAction::Specific(addr.parse().unwrap()));
        statement
    };
    let toml = PolicyChain::from_named(vec![
        named("v6", policy(vec![set("2001:db8::9")], PolicyAction::Deny)),
        named("v4", policy(vec![set("192.0.2.9")], PolicyAction::Deny)),
    ]);
    let file = crate::rpol::RpolFile::parse(NEXT_HOP_ORDER_RPOL).expect("clean rpol");
    let mut store = crate::sets::SetStore::new();
    let compiled = file
        .compile_policy("order", &[], &mut store)
        .expect("policy exists");
    let rpol = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "order".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    [("toml", toml), ("rpol", rpol)]
}

/// An IPv4 `set next-hop` does not apply to an IPv6 unicast route, so it
/// must not override an earlier IPv6 one (last writer wins only among
/// applicable actions). On an IPv4 unicast route the IPv4 action is last and
/// wins; labeled-unicast and VPN routes take neither. Explain renders exactly
/// the next hop live evaluation produces.
#[test]
fn inapplicable_ipv4_next_hop_does_not_override_an_ipv6_one_live_or_in_explain() {
    let v6_prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:1::".parse().unwrap(),
        48,
    ));
    let v4_prefix = v4_prefix([10, 0, 0, 0], 8);
    // Labeled-unicast and VPN routes take no next-hop action at all.
    let routes = [
        (v6_prefix, RouteFamily::Ipv6Unicast, Some("2001:db8::9")),
        (v6_prefix, RouteFamily::Ipv6LabeledUnicast, None),
        (v6_prefix, RouteFamily::Vpnv6, None),
        (v4_prefix, RouteFamily::Ipv4Unicast, Some("192.0.2.9")),
        (v4_prefix, RouteFamily::Ipv4LabeledUnicast, None),
        (v4_prefix, RouteFamily::Vpnv4, None),
    ];
    for (chain_name, chain) in next_hop_order_chains() {
        for (prefix, family, expected) in routes {
            let mut ctx = plain_ctx(prefix);
            ctx.family = Some(family);
            let live = chain.evaluate(&ctx);
            assert_eq!(
                live.modifications.set_next_hop,
                expected.map(|addr| NextHopAction::Specific(addr.parse().unwrap())),
                "live {chain_name} {family:?}"
            );
            let rendered: Vec<String> = explain_chain_statements(Some(&chain), &ctx)
                .steps
                .iter()
                .flat_map(|step| step.modifications.iter())
                .filter(|line| line.starts_with("next_hop"))
                .cloned()
                .collect();
            assert_eq!(
                rendered.last(),
                expected
                    .map(|addr| format!("next_hop none -> {addr}"))
                    .as_ref(),
                "explain {chain_name} {family:?}: {rendered:?}"
            );
            if matches!(prefix, Prefix::V6(_)) {
                assert!(
                    rendered.iter().all(|line| !line.contains("192.0.2.9")),
                    "explain {chain_name} {family:?} shows an inapplicable next hop: {rendered:?}"
                );
            }
        }
    }
}

/// Explain and live evaluation omit every next-hop action on EVPN routes, and
/// omit `self` on RTC and BGP-LS routes while preserving an explicit IP
/// override (including when a later inapplicable `self` follows it).
#[test]
fn inapplicable_next_hop_omitted_for_evpn_rtc_and_bgpls_in_explain() {
    let make_toml = |actions: &[NextHopAction]| {
        PolicyChain::from_named(
            actions
                .iter()
                .enumerate()
                .map(|(idx, action)| {
                    let mut statement = stmt(None, PolicyAction::Permit, vec![]);
                    statement.modifications.set_next_hop = Some(action.clone());
                    named(
                        &format!("p{idx}"),
                        policy(vec![statement], PolicyAction::Deny),
                    )
                })
                .collect(),
        )
    };
    let make_rpol = |src: &str| {
        let file = crate::rpol::RpolFile::parse(src).expect("clean rpol");
        let mut store = crate::sets::SetStore::new();
        let compiled = file.compile_policy("nh", &[], &mut store).expect("policy");
        PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "nh".to_string(),
            std::sync::Arc::new(compiled),
        )])
    };
    let explain_nh = |chain: &PolicyChain, ctx: &RouteContext<'_>| -> Vec<String> {
        explain_chain_statements(Some(chain), ctx)
            .steps
            .iter()
            .flat_map(|step| step.modifications.iter())
            .filter(|line| line.starts_with("next_hop"))
            .cloned()
            .collect()
    };

    let specific = NextHopAction::Specific("192.0.2.9".parse().unwrap());
    let both_chains = [
        (
            "toml_both",
            make_toml(&[specific.clone(), NextHopAction::Self_]),
        ),
        (
            "rpol_both",
            make_rpol(
                "policy nh { term a { set next-hop 192.0.2.9 } term b { set next-hop self; accept } }",
            ),
        ),
    ];
    let self_chains = [
        ("toml_self", make_toml(&[NextHopAction::Self_])),
        (
            "rpol_self",
            make_rpol("policy nh { term a { set next-hop self; accept } }"),
        ),
    ];

    for (family, expected) in [
        (RouteFamily::Evpn, None),
        (RouteFamily::Ipv4Flowspec, None),
        (RouteFamily::Ipv6Flowspec, None),
        (RouteFamily::Vpnv4Flowspec, None),
        (RouteFamily::Vpnv6Flowspec, None),
        (RouteFamily::RtConstrain, Some("192.0.2.9")),
        (RouteFamily::BgpLs, Some("192.0.2.9")),
        (RouteFamily::BgpLsVpn, Some("192.0.2.9")),
    ] {
        let mut ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 8));
        ctx.family = Some(family);
        for (name, chain) in &both_chains {
            assert_eq!(
                chain.evaluate(&ctx).modifications.set_next_hop,
                expected.map(|_| specific.clone()),
                "live {name} {family:?}"
            );
            let rendered = explain_nh(chain, &ctx);
            assert_eq!(
                rendered.last(),
                expected
                    .map(|addr| format!("next_hop none -> {addr}"))
                    .as_ref(),
                "explain {name} {family:?}: {rendered:?}"
            );
            assert!(
                rendered.iter().all(|line| !line.contains("self")),
                "explain {name} {family:?} must omit self: {rendered:?}"
            );
        }
        for (name, chain) in &self_chains {
            assert_eq!(
                chain.evaluate(&ctx).modifications.set_next_hop,
                None,
                "live {name} {family:?}"
            );
            let rendered = explain_nh(chain, &ctx);
            assert!(
                rendered.is_empty(),
                "explain {name} {family:?}: {rendered:?}"
            );
        }
    }
}

/// Cancelling a staged Route Target or Route Origin with a different wire
/// encoding of the same logical community (2-octet vs 4-octet AS) renders one
/// cancellation line, not a cancellation plus a duplicate operation.
#[test]
fn explain_cross_encoding_ext_community_cancellation_renders_once() {
    let ctx = plain_ctx(v4_prefix([10, 0, 0, 0], 24));
    let cases = [
        (
            "policy p1 { term a { add ext-community RT:65001:1; accept } }
             policy p2 { term b { remove ext-community 0x02020000fde90001; accept } }
",
            "extended_community - RT:65001:1 (cancels an earlier addition)",
        ),
        (
            "policy p1 { term a { remove ext-community RT:65001:1; accept } }
             policy p2 { term b { add ext-community 0x02020000fde90001; accept } }
",
            "extended_community + RT:65001:1 (cancels an earlier removal)",
        ),
        (
            "policy p1 { term a { add ext-community RO:65001:1; accept } }
             policy p2 { term b { remove ext-community 0x02030000fde90001; accept } }
",
            "extended_community - RO:65001:1 (cancels an earlier addition)",
        ),
    ];
    for (src, expected) in cases {
        let file = crate::rpol::RpolFile::parse(src).expect("clean rpol");
        let mut store = crate::sets::SetStore::new();
        let c1 = file.compile_policy("p1", &[], &mut store).unwrap();
        let c2 = file.compile_policy("p2", &[], &mut store).unwrap();
        let chain = PolicyChain::from_named(vec![
            NamedPolicy::from_rpol("p1".to_string(), std::sync::Arc::new(c1)),
            NamedPolicy::from_rpol("p2".to_string(), std::sync::Arc::new(c2)),
        ]);
        let trace = explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.steps[1].modifications, vec![expected.to_string()]);
    }
}
