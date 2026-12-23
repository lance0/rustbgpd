//! The `set next-hop` reach analysis that config validation uses to refuse a
//! labeled/VPN export binding, checked branch by branch against the
//! evaluator: a guard the analysis calls exclusive must never match a route
//! of that family, and every other guard here does match one.

use std::sync::Arc;

use crate::ir::{Cmp, CompiledChain, CompiledPolicy, MatchExpr, PolicySource, Term, TermAction};

use super::*;

const LABELED: [RouteFamily; 4] = [
    RouteFamily::Ipv4LabeledUnicast,
    RouteFamily::Ipv6LabeledUnicast,
    RouteFamily::Vpnv4,
    RouteFamily::Vpnv6,
];

/// One term: `guard` sets the next hop and, as an evaluator-visible marker
/// (no next-hop action applies to these families), the MED.
fn chain(guard: MatchExpr) -> CompiledChain {
    let mut chain = CompiledChain::empty();
    chain.policies.push(CompiledPolicy {
        name: Some(Arc::from("p")),
        terms: vec![Term {
            name: Some("t".to_string()),
            guard,
            action: TermAction::Permit(RouteModifications {
                set_next_hop: Some(NextHopAction::Self_),
                set_med: Some(7),
                ..RouteModifications::default()
            }),
        }],
        default_action: PolicyAction::Permit,
        source: PolicySource::Rpol,
        prepend_bound: 0,
        static_loop_iterations: 0,
    });
    chain
}

/// Does the evaluator match `guard` for some route of `family`? A non-EVPN
/// route carries no EVPN route type; MED takes each value the guards test.
fn evaluator_matches(compiled: &CompiledChain, family: RouteFamily) -> bool {
    let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled.clone()),
    )]);
    [None, Some(0), Some(5)].into_iter().any(|med| {
        let ctx = RouteContext {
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
            family: Some(family),
            evpn_route_type: None,
            local_pref: None,
            med,
        };
        chain.evaluate(&ctx).modifications.set_med == Some(7)
    })
}

#[test]
fn reach_analysis_agrees_with_the_evaluator_per_branch() {
    use MatchExpr::{And, EvpnRouteTypeIs, EvpnRouteTypeNe, FamilyIs, FamilyNe, Not, Or, True};
    let not = |inner: MatchExpr| Not(Box::new(inner));
    let med5 = || MatchExpr::Med(Cmp::Ge(5));
    let vpnv4 = RouteFamily::Vpnv4;
    let v4u = RouteFamily::Ipv4Unicast;
    // (guard, family it is checked for, analysis must call it exclusive)
    let cases: Vec<(&str, MatchExpr, RouteFamily, bool)> = vec![
        ("true", True, vpnv4, false),
        ("not true", not(True), vpnv4, true),
        ("family == ipv4-unicast", FamilyIs(v4u), vpnv4, true),
        ("family == vpnv4", FamilyIs(vpnv4), vpnv4, false),
        ("family != vpnv4", FamilyNe(vpnv4), vpnv4, true),
        ("family != ipv4-unicast", FamilyNe(v4u), vpnv4, false),
        ("evpn-route-type == 2", EvpnRouteTypeIs(2), vpnv4, true),
        ("evpn-route-type != 2", EvpnRouteTypeNe(2), vpnv4, true),
        (
            "!(evpn-route-type == 2)",
            not(EvpnRouteTypeIs(2)),
            vpnv4,
            false,
        ),
        (
            "!(evpn-route-type != 2)",
            not(EvpnRouteTypeNe(2)),
            vpnv4,
            false,
        ),
        (
            "evpn-route-type == 2 || family == ipv4-unicast",
            Or(vec![EvpnRouteTypeIs(2), FamilyIs(v4u)]),
            vpnv4,
            true,
        ),
        (
            "family == ipv4-unicast && med",
            And(vec![FamilyIs(v4u), med5()]),
            vpnv4,
            true,
        ),
        (
            "med && family == vpnv4",
            And(vec![med5(), FamilyIs(vpnv4)]),
            vpnv4,
            false,
        ),
        (
            "family == ipv4-unicast || med",
            Or(vec![FamilyIs(v4u), med5()]),
            vpnv4,
            false,
        ),
        ("!(family == vpnv4)", not(FamilyIs(vpnv4)), vpnv4, true),
        (
            "!(family == ipv4-unicast)",
            not(FamilyIs(v4u)),
            vpnv4,
            false,
        ),
        ("!(family != ipv4-unicast)", not(FamilyNe(v4u)), vpnv4, true),
        ("!(family != vpnv4)", not(FamilyNe(vpnv4)), vpnv4, false),
        (
            "!(family == vpnv4 && med)",
            not(And(vec![FamilyIs(vpnv4), med5()])),
            vpnv4,
            false,
        ),
        (
            "!(family == vpnv4 || med)",
            not(Or(vec![FamilyIs(vpnv4), med5()])),
            vpnv4,
            true,
        ),
        (
            "!!(family == ipv4-unicast)",
            not(not(FamilyIs(v4u))),
            vpnv4,
            true,
        ),
        (
            "!!(family == vpnv4)",
            not(not(FamilyIs(vpnv4))),
            vpnv4,
            false,
        ),
        ("med alone", med5(), vpnv4, false),
    ];
    for (label, guard, family, exclusive) in cases {
        let compiled = chain(guard);
        assert_eq!(
            compiled.set_next_hop_reaching(family).is_none(),
            exclusive,
            "analysis: {label} for {family:?}"
        );
        assert_eq!(
            evaluator_matches(&compiled, family),
            !exclusive,
            "evaluator: {label} for {family:?}"
        );
    }
}

/// The EVPN route-type guards exclude every labeled and VPN family alike.
#[test]
fn evpn_route_type_guards_exclude_every_labeled_family() {
    for family in LABELED {
        for guard in [MatchExpr::EvpnRouteTypeIs(2), MatchExpr::EvpnRouteTypeNe(2)] {
            let compiled = chain(guard.clone());
            assert!(
                compiled.set_next_hop_reaching(family).is_none(),
                "{guard:?} {family:?}"
            );
            assert!(
                !evaluator_matches(&compiled, family),
                "{guard:?} {family:?}"
            );
        }
    }
}

/// EVPN route-type guards do not exclude EVPN itself, while explicit family
/// guards do; `set_next_hop_self_reaching` ignores explicit-IP terms and still
/// catches a later `self` term for RTC and BGP-LS.
#[test]
fn evpn_and_self_only_reach_analysis() {
    use MatchExpr::{EvpnRouteTypeIs, EvpnRouteTypeNe, FamilyIs, FamilyNe, True};

    for guard in [True, EvpnRouteTypeIs(2), EvpnRouteTypeNe(2)] {
        assert!(
            chain(guard.clone())
                .set_next_hop_reaching(RouteFamily::Evpn)
                .is_some(),
            "EVPN must be reached by {guard:?}"
        );
    }
    for guard in [
        FamilyIs(RouteFamily::Ipv4Unicast),
        FamilyNe(RouteFamily::Evpn),
    ] {
        assert!(
            chain(guard.clone())
                .set_next_hop_reaching(RouteFamily::Evpn)
                .is_none(),
            "EVPN must be excluded by {guard:?}"
        );
    }

    let make_term = |name: &str, action: NextHopAction| Term {
        name: Some(name.to_string()),
        guard: True,
        action: TermAction::Continue(RouteModifications {
            set_next_hop: Some(action),
            ..RouteModifications::default()
        }),
    };
    let explicit_only = CompiledChain {
        policies: vec![CompiledPolicy {
            name: Some(Arc::from("p")),
            terms: vec![make_term(
                "ip",
                NextHopAction::Specific("192.0.2.9".parse().unwrap()),
            )],
            default_action: PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        }],
        ..CompiledChain::empty()
    };
    let mixed = CompiledChain {
        policies: vec![CompiledPolicy {
            name: Some(Arc::from("p")),
            terms: vec![
                make_term("ip", NextHopAction::Specific("192.0.2.9".parse().unwrap())),
                make_term("bad_self", NextHopAction::Self_),
            ],
            default_action: PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        }],
        ..CompiledChain::empty()
    };
    for family in [
        RouteFamily::RtConstrain,
        RouteFamily::BgpLs,
        RouteFamily::BgpLsVpn,
    ] {
        assert!(explicit_only.set_next_hop_self_reaching(family).is_none());
        assert_eq!(
            mixed.set_next_hop_self_reaching(family),
            Some((Some("p"), Some("bad_self")))
        );
    }
}

/// A TOML statement has no family match, so it reaches every family unless
/// it matches an EVPN route type; the answer names the policy and statement.
#[test]
fn toml_statement_reach_names_the_policy_and_statement() {
    let chain = |action: NextHopAction, evpn_route_type: Option<u8>| {
        let mut statement = stmt(None, PolicyAction::Permit, vec![]);
        statement.match_evpn_route_type = evpn_route_type;
        statement.modifications.set_next_hop = Some(action);
        let mut named = NamedPolicy::from(Policy {
            entries: vec![stmt(None, PolicyAction::Permit, vec![]), statement],
            default_action: PolicyAction::Deny,
        });
        named.name = Some("p".to_string());
        PolicyChain::from_named(vec![named])
    };
    let v4u = RouteFamily::Ipv4Unicast;
    let second = || Some((Some("p"), "statement 2".to_string()));

    let to_self = chain(NextHopAction::Self_, None);
    assert_eq!(to_self.set_next_hop_reaching(v4u), second());
    assert_eq!(to_self.set_next_hop_self_reaching(v4u), second());

    let explicit = chain(NextHopAction::Specific("192.0.2.1".parse().unwrap()), None);
    assert_eq!(explicit.set_next_hop_reaching(v4u), second());
    assert_eq!(explicit.set_next_hop_self_reaching(v4u), None);

    let evpn_only = chain(NextHopAction::Self_, Some(2));
    assert_eq!(evpn_only.set_next_hop_reaching(v4u), None);
    assert_eq!(evpn_only.set_next_hop_reaching(RouteFamily::Evpn), second());
}

/// A next-hop action inside a loop body counts, attributed to the outer term.
#[test]
fn reach_analysis_looks_inside_loop_bodies() {
    let compiled = crate::rpol::compile_rpol(
        "policy p { term scan { for c in route.communities { set next-hop self } } }",
        &mut crate::sets::SetStore::new(),
    )
    .expect("clean rpol");
    assert_eq!(
        compiled.set_next_hop_reaching(RouteFamily::Vpnv4),
        Some((Some("p"), Some("scan")))
    );
}
