use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

#[test]
fn neighbor_set_matches_peer_address() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            remote_asns: vec![],
            peer_groups: vec![],
        }
        .into(),
    );
    let policy = Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    };

    let mut route_ctx = ctx(
        v4_prefix([192, 0, 2, 0], 24),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    route_ctx.peer_address = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Deny);

    route_ctx.peer_address = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Permit);
}

#[test]
fn neighbor_set_matches_peer_group_or_asn() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65020],
            peer_groups: vec!["ix-rs".to_string()],
        }
        .into(),
    );
    let policy = Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    };

    let mut route_ctx = ctx(
        v4_prefix([198, 51, 100, 0], 24),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    route_ctx.peer_group = Some("ix-rs");
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Deny);

    route_ctx.peer_group = None;
    route_ctx.peer_asn = Some(65020);
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Deny);

    route_ctx.peer_asn = Some(65030);
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Permit);
}

#[test]
fn route_type_match_distinguishes_local_internal_external() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_route_type = Some(RouteType::External);
    let policy = Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    };

    let mut route_ctx = ctx(
        v4_prefix([203, 0, 113, 0], 24),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    route_ctx.route_type = Some(RouteType::External);
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Deny);

    route_ctx.route_type = Some(RouteType::Internal);
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Permit);

    route_ctx.route_type = Some(RouteType::Local);
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Permit);
}

#[test]
fn local_pref_and_med_comparisons_use_rfc_implicit_defaults() {
    // RFC 4271: absent LOCAL_PREF defaults to 100, absent MED to 0.
    // The policy engine matches against those implicit values so an
    // operator's `match local-preference >= 100` reads identically
    // against eBGP-received routes (no LP on the wire) and iBGP
    // routes (LP attribute present).

    // ── LOCAL_PREF: implicit 100 should match `_ge >= 100`,
    //    `_le <= 100`, and `_ge >= 50`, but not `_ge >= 200`.
    let mut high_threshold = stmt(None, PolicyAction::Deny, vec![]);
    high_threshold.match_local_pref_ge = Some(200);
    let policy_above_default = Policy {
        entries: vec![high_threshold],
        default_action: PolicyAction::Permit,
    };
    let route_ctx_no_lp = ctx(
        v4_prefix([203, 0, 113, 0], 24),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    assert_eq!(
        eval(&policy_above_default, &route_ctx_no_lp).action,
        PolicyAction::Permit,
        "implicit LOCAL_PREF=100 must not satisfy ge=200"
    );

    let mut local_pref_ge_100 = stmt(None, PolicyAction::Deny, vec![]);
    local_pref_ge_100.match_local_pref_ge = Some(100);
    let policy_ge_100 = Policy {
        entries: vec![local_pref_ge_100],
        default_action: PolicyAction::Permit,
    };
    assert_eq!(
        eval(&policy_ge_100, &route_ctx_no_lp).action,
        PolicyAction::Deny,
        "implicit LOCAL_PREF=100 must satisfy ge=100"
    );

    let mut local_pref_ge_50 = stmt(None, PolicyAction::Deny, vec![]);
    local_pref_ge_50.match_local_pref_ge = Some(50);
    let policy_ge_50 = Policy {
        entries: vec![local_pref_ge_50],
        default_action: PolicyAction::Permit,
    };
    assert_eq!(
        eval(&policy_ge_50, &route_ctx_no_lp).action,
        PolicyAction::Deny,
        "implicit LOCAL_PREF=100 must satisfy ge=50"
    );

    let mut implicit_default_threshold = stmt(None, PolicyAction::Deny, vec![]);
    implicit_default_threshold.match_local_pref_le = Some(100);
    let policy_at_default = Policy {
        entries: vec![implicit_default_threshold],
        default_action: PolicyAction::Permit,
    };
    assert_eq!(
        eval(&policy_at_default, &route_ctx_no_lp).action,
        PolicyAction::Deny,
        "implicit LOCAL_PREF=100 must satisfy le=100"
    );

    // Explicit LOCAL_PREF overrides the implicit default.
    let mut route_ctx_lp_200 = route_ctx_no_lp;
    route_ctx_lp_200.local_pref = Some(200);
    assert_eq!(
        eval(&policy_above_default, &route_ctx_lp_200).action,
        PolicyAction::Deny,
        "explicit LOCAL_PREF=200 must satisfy ge=200"
    );

    // ── MED: implicit 0 should match `_le <= 0` and `_ge >= 0`,
    //    but not `_ge >= 50`.
    let mut med_le_0 = stmt(None, PolicyAction::Deny, vec![]);
    med_le_0.match_med_le = Some(0);
    let p_med_le_0 = Policy {
        entries: vec![med_le_0],
        default_action: PolicyAction::Permit,
    };
    assert_eq!(
        eval(&p_med_le_0, &route_ctx_no_lp).action,
        PolicyAction::Deny,
        "implicit MED=0 must satisfy le=0"
    );

    let mut med_floor_statement = stmt(None, PolicyAction::Deny, vec![]);
    med_floor_statement.match_med_ge = Some(0);
    let policy_med_floor = Policy {
        entries: vec![med_floor_statement],
        default_action: PolicyAction::Permit,
    };
    assert_eq!(
        eval(&policy_med_floor, &route_ctx_no_lp).action,
        PolicyAction::Deny,
        "implicit MED=0 must satisfy ge=0"
    );

    let mut med_ge_50 = stmt(None, PolicyAction::Deny, vec![]);
    med_ge_50.match_med_ge = Some(50);
    let p_med_ge_50 = Policy {
        entries: vec![med_ge_50],
        default_action: PolicyAction::Permit,
    };
    assert_eq!(
        eval(&p_med_ge_50, &route_ctx_no_lp).action,
        PolicyAction::Permit,
        "implicit MED=0 must not satisfy ge=50"
    );

    // Explicit MED=60 overrides the implicit default.
    let mut route_ctx_med_60 = route_ctx_no_lp;
    route_ctx_med_60.med = Some(60);
    assert_eq!(
        eval(&p_med_ge_50, &route_ctx_med_60).action,
        PolicyAction::Deny,
        "explicit MED=60 must satisfy ge=50"
    );
}

#[test]
fn next_hop_match_requires_exact_address() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_next_hop = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let policy = Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    };

    let mut route_ctx = ctx(
        v4_prefix([203, 0, 113, 0], 24),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Permit);

    route_ctx.next_hop = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Deny);

    route_ctx.next_hop = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(eval(&policy, &route_ctx).action, PolicyAction::Permit);
}

// --- requires_peer_context (update-group fingerprinting) ---

#[test]
fn requires_peer_context_true_for_toml_neighbor_set() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65020],
            peer_groups: vec![],
        }
        .into(),
    );
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    assert!(chain.requires_peer_context());
    // Second call goes through the cached (OnceLock) compiled chain.
    assert!(chain.requires_peer_context());
    assert!(!chain.requires_peer_group(), "the set names only an ASN");
}

#[test]
fn requires_peer_context_false_without_peer_set_terms() {
    let statement = stmt(
        Some(v4_prefix([192, 0, 2, 0], 24)),
        PolicyAction::Deny,
        vec![],
    );
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    assert!(!chain.requires_peer_context());
    assert!(!chain.requires_peer_context());
    assert!(!PolicyChain::default().requires_peer_context());
}

#[test]
fn requires_peer_context_for_rpol_compiled_chains() {
    use std::sync::Arc;

    use crate::rpol::RpolFile;
    use crate::sets::SetStore;

    let with_peer = r#"
policy peer-gate {
    term drop-leaf { if peer.group == "leaf" { reject } }
}
"#;
    let without_peer = r"
policy med-tag {
    term tag { if route.med >= 10 { set med 5; accept } }
}
";
    let mut store = SetStore::new();
    let compiled = RpolFile::parse(with_peer)
        .expect("clean rpol")
        .compile_policy("peer-gate", &[], &mut store)
        .expect("policy exists");
    let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "peer-gate".to_string(),
        Arc::new(compiled),
    )]);
    assert!(chain.requires_peer_context());
    assert!(chain.requires_peer_group());

    let mut store = SetStore::new();
    let compiled = RpolFile::parse(without_peer)
        .expect("clean rpol")
        .compile_policy("med-tag", &[], &mut store)
        .expect("policy exists");
    let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "med-tag".to_string(),
        Arc::new(compiled),
    )]);
    assert!(!chain.requires_peer_context());
}

#[test]
fn requires_peer_context_survives_share_and_clone() {
    let mut statement = stmt(None, PolicyAction::Deny, vec![]);
    statement.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))],
            remote_asns: vec![],
            peer_groups: vec![],
        }
        .into(),
    );
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    assert!(chain.requires_peer_context());
    // `share()` reuses the compiled IR; `clone()` recompiles fresh.
    assert!(chain.share().requires_peer_context());
    assert!(chain.clone().requires_peer_context());
}
