//! End-to-end `.rpol` frontend tests: compile → IR shape goldens,
//! evaluation through the real IR evaluator, every diagnostic path
//! (with rendering assertions), and the in-language test runner.

use std::net::Ipv4Addr;
use std::sync::Arc;

use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};

use crate::engine::{PolicyAction, RouteContext, RouteModifications};
use crate::ir::{Cmp, MatchExpr, PolicySource, SetId, TermAction};
use crate::sets::SetStore;

use super::{RpolFile, TestReport, check_rpol, compile_rpol, run_rpol_tests};

const ADR_EXAMPLE: &str = r"
prefix-set customers { 10.10.0.0/16 ge 24 le 28, 192.0.2.0/24 }
community-set tagged { 65000:100, 65000:200 }

policy bogon-filter {
    term bogons {
        if route.prefix == 0.0.0.0/8 || route.prefix == 127.0.0.0/8 { accept }
    }
    term everything-else { reject }
}

policy customer-in(peer_lp: u32) {
    term rpki-guard {
        if route.rpki == invalid { reject }
    }
    term customer-routes {
        if route.prefix in customers && route.communities has 65000:100 {
            set local-pref peer_lp;
            add community 65001:999;
            accept
        }
    }
    term bogon-guard { if apply(bogon-filter) { reject } }
}

test customer-in-accepts-tagged {
    route { prefix 10.10.1.0/24; communities [65000:100]; rpki valid }
    expect customer-in(200) == accept with local-pref 200, community 65001:999
}

test customer-in-rejects-rpki-invalid {
    route { prefix 10.10.1.0/24; communities [65000:100]; rpki invalid }
    expect customer-in(200) == reject
}

test bogons-rejected {
    route { prefix 127.0.0.0/8 }
    expect customer-in(200) == reject
}
";

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one matrix keeps every atomic source-identity rejection beside the reuse control"
)]
fn accepted_file_reuse_requires_every_source_identity_axis() {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;

    use super::{DEFAULT_MAX_GRAPH_BYTES, RpolPolicyEntry, RpolPolicySet};

    fn write_graph(dir: &Path, main: &str, leaf: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("main.rpol"), main).unwrap();
        fs::write(dir.join("leaf.rpol"), leaf).unwrap();
    }

    fn load(dir: &Path) -> Arc<RpolFile> {
        Arc::new(
            RpolFile::load(&dir.join("main.rpol"), &[], DEFAULT_MAX_GRAPH_BYTES)
                .expect("graph loads"),
        )
    }

    fn policy_set(file: Arc<RpolFile>, name: &str, params: usize, path: &str) -> RpolPolicySet {
        RpolPolicySet {
            policies: HashMap::from([(
                name.to_string(),
                RpolPolicyEntry {
                    file,
                    params,
                    path: path.to_string(),
                },
            )]),
        }
    }

    fn unit_set(file: Arc<RpolFile>, q_params: usize, q_path: &str) -> RpolPolicySet {
        RpolPolicySet {
            policies: HashMap::from([
                (
                    "p".to_string(),
                    RpolPolicyEntry {
                        file: Arc::clone(&file),
                        params: 0,
                        path: "main.rpol".to_string(),
                    },
                ),
                (
                    "q".to_string(),
                    RpolPolicyEntry {
                        file,
                        params: q_params,
                        path: q_path.to_string(),
                    },
                ),
            ]),
        }
    }

    let main = "import \"leaf.rpol\"\npolicy p { term t { accept } }\n";
    let leaf = "policy q { term t { accept } }\n";
    let dir = tempfile::tempdir().unwrap();
    write_graph(dir.path(), main, leaf);
    let prior_file = load(dir.path());
    let prior = policy_set(Arc::clone(&prior_file), "p", 0, "main.rpol");

    let same_file = load(dir.path());
    let mut same = policy_set(Arc::clone(&same_file), "p", 0, "main.rpol");
    same.reuse_unchanged_files_from(&prior);
    assert!(Arc::ptr_eq(&same.policies["p"].file, &prior_file));

    let prior_unit = unit_set(Arc::clone(&prior_file), 0, "main.rpol");
    // Two separately loaded files with identical bytes must not be merged
    // into one unit, nor may either half replace a complete prior unit.
    let mut split = unit_set(load(dir.path()), 0, "main.rpol");
    split.policies.get_mut("q").unwrap().file = load(dir.path());
    let mut joined = unit_set(load(dir.path()), 0, "main.rpol");
    joined.reuse_unchanged_files_from(&split);
    for name in ["p", "q"] {
        assert!(!Arc::ptr_eq(
            &joined.policies[name].file,
            &split.policies[name].file
        ));
    }
    split.reuse_unchanged_files_from(&prior_unit);
    for name in ["p", "q"] {
        assert!(!Arc::ptr_eq(&split.policies[name].file, &prior_file));
    }
    let exact_unit_file = load(dir.path());
    let mut exact_unit = unit_set(Arc::clone(&exact_unit_file), 0, "main.rpol");
    exact_unit.reuse_unchanged_files_from(&prior_unit);
    assert!(Arc::ptr_eq(&exact_unit.policies["p"].file, &prior_file));
    assert!(Arc::ptr_eq(&exact_unit.policies["q"].file, &prior_file));

    let partial_unit_file = load(dir.path());
    let mut partial_unit = unit_set(Arc::clone(&partial_unit_file), 1, "main.rpol");
    partial_unit.reuse_unchanged_files_from(&prior_unit);
    assert!(Arc::ptr_eq(
        &partial_unit.policies["p"].file,
        &partial_unit_file
    ));
    assert!(Arc::ptr_eq(
        &partial_unit.policies["q"].file,
        &partial_unit_file
    ));

    fs::write(
        dir.path().join("main.rpol"),
        "import \"leaf.rpol\"\npolicy p { term t { reject } }\n",
    )
    .unwrap();
    let changed_main = load(dir.path());
    let mut candidate = policy_set(Arc::clone(&changed_main), "p", 0, "main.rpol");
    candidate.reuse_unchanged_files_from(&prior);
    assert!(Arc::ptr_eq(&candidate.policies["p"].file, &changed_main));

    write_graph(dir.path(), main, "policy q { term t { reject } }\n");
    let changed_leaf = load(dir.path());
    let mut candidate = policy_set(Arc::clone(&changed_leaf), "p", 0, "main.rpol");
    candidate.reuse_unchanged_files_from(&prior);
    assert!(Arc::ptr_eq(&candidate.policies["p"].file, &changed_leaf));

    let moved = tempfile::tempdir().unwrap();
    write_graph(moved.path(), main, leaf);
    let moved_file = load(moved.path());
    let mut candidate = policy_set(Arc::clone(&moved_file), "p", 0, "main.rpol");
    candidate.reuse_unchanged_files_from(&prior);
    assert!(Arc::ptr_eq(&candidate.policies["p"].file, &moved_file));

    for (name, params, path) in [
        ("renamed", 0, "main.rpol"),
        ("p", 1, "main.rpol"),
        ("p", 0, "other.rpol"),
    ] {
        let fresh = Arc::clone(&same_file);
        let mut candidate = policy_set(Arc::clone(&fresh), name, params, path);
        candidate.reuse_unchanged_files_from(&prior);
        assert!(Arc::ptr_eq(&candidate.policies[name].file, &fresh));
    }
}

fn route_ctx(prefix: Prefix, communities: &[u32], rpki: RpkiValidation) -> RouteContext<'static> {
    RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities: Box::leak(communities.to_vec().into_boxed_slice()),
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rpki,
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

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len))
}

fn compile_ok(source: &str) -> crate::ir::CompiledChain {
    let mut store = SetStore::new();
    match compile_rpol(source, &mut store) {
        Ok(chain) => chain,
        Err(diags) => panic!("{}", diags.render("test.rpol", source, false)),
    }
}

#[test]
fn indexed_community_members_preserve_first_conflict() {
    use crate::ir::CommunityAttribute::{Extended, Large, Standard};

    // Attribute order differs from source order; duplicates and patterns
    // must retain the same first conflicting span as the original scan.
    let (file, diagnostics) = super::parser::parse(
        "community-set mixed { LC:65000:1:2, 65000:1, RT:65000:2, 65000:* }\n\
         community-set mixed { 65000:99 }\n\
         community-set standard { 65000:*, 65000:2 }\n\
         community-set extended { RO:65000:*, RT:65000:3 }\n\
         community-set empty {}",
    );
    assert_eq!(diagnostics, []);
    for name in ["mixed", "standard", "extended", "empty"] {
        let def = file.community_set(name).unwrap();
        for attribute in [Standard, Extended, Large] {
            let expected = def
                .entries
                .iter()
                .find(|member| member.node.attribute() != attribute)
                .map(|member| member.span);
            assert_eq!(
                file.other_community_member(name, attribute)
                    .map(|member| member.span),
                expected,
                "{name}: {attribute:?}"
            );
        }
    }
    assert!(file.community_set_has_rt_or_ro("mixed"));
    assert!(file.community_set_has_rt_or_ro("extended"));
    assert!(!file.community_set_has_rt_or_ro("standard"));
    assert!(!file.community_set_has_rt_or_ro("empty"));
    assert!(file.other_community_member("missing", Standard).is_none());
    assert!(!file.community_set_has_rt_or_ro("missing"));
}

#[test]
fn large_valid_source_reaches_indexed_lowering() {
    use std::fmt::Write;

    let mut source = String::new();
    for index in 0..2_000 {
        writeln!(source, "asn-set s{index} {{ 64512 }}").unwrap();
        writeln!(
            source,
            "policy p{index}(asn: u32) {{ term t {{ if asn in s{index} {{ accept }} }} }}"
        )
        .unwrap();
    }
    for index in 0..2_000 {
        writeln!(
            source,
            "policy caller{index} {{ term t {{ if apply(p{index}(64512)) {{ accept }} }} }}"
        )
        .unwrap();
    }
    let chain = compile_ok(&source);
    assert_eq!(chain.policies.len(), 2_000);
    assert_eq!(chain.asn_sets.len(), 2_000);
    for (index, policy) in chain.policies.iter().enumerate() {
        assert_eq!(
            policy.name.as_deref(),
            Some(format!("caller{index}").as_str())
        );
        assert_eq!(policy.terms.len(), 1);
        assert_eq!(policy.terms[0].guard, MatchExpr::True);
    }
}

#[test]
fn one_shot_compiles_share_literal_sets_through_caller_store() {
    let source = |policy: &str| {
        format!(
            "prefix-set prefixes {{ 192.0.2.0/24 }}\n\
             community-set communities {{ 65000:100 }}\n\
             asn-set asns {{ 64512 }}\n\
             policy {policy} {{ term allow {{ accept }} }}"
        )
    };
    let mut store = SetStore::new();
    let first = compile_rpol(&source("first"), &mut store).expect("first source compiles");
    let second = compile_rpol(&source("second"), &mut store).expect("second source compiles");

    assert!(Arc::ptr_eq(&first.prefix_sets[0], &second.prefix_sets[0]));
    assert!(Arc::ptr_eq(
        &first.community_sets[0],
        &second.community_sets[0]
    ));
    assert!(Arc::ptr_eq(&first.asn_sets[0], &second.asn_sets[0]));
}

/// `RpolFile::compile_policy{_bound}` retains the caller-owned `SetStore`
/// contract even after each file's high-fanout cache has been initialized.
///
/// Red proof: routing either public compile back through `self.tables()` makes
/// all three pointer-identity assertions red because the two files own separate
/// private tables.
#[test]
fn rpol_file_compiles_share_literal_sets_through_caller_store() {
    let source = |policy: &str| {
        format!(
            "prefix-set prefixes {{ 192.0.2.0/24 }}\n\
             community-set communities {{ 65000:100 }}\n\
             asn-set asns {{ 64512 }}\n\
             policy {policy} {{ term allow {{ accept }} }}"
        )
    };
    let first_file = RpolFile::parse(&source("first")).expect("first source parses");
    let second_file = RpolFile::parse(&source("second")).expect("second source parses");

    // Initialize both private tables first: caller-store sharing must not rely
    // on this public compile happening to win each OnceLock race.
    assert_eq!(first_file.run_tests().total, 0);
    assert_eq!(second_file.run_tests().total, 0);

    let mut store = SetStore::new();
    let first = first_file
        .compile_policy("first", &[], &mut store)
        .expect("first policy compiles");
    let second = second_file
        .compile_policy_bound(
            "second",
            &[],
            &mut store,
            &crate::datasets::DatasetBindings::new(),
        )
        .expect("second policy exists")
        .expect("second policy binds");

    assert!(Arc::ptr_eq(&first.prefix_sets[0], &second.prefix_sets[0]));
    assert!(Arc::ptr_eq(
        &first.community_sets[0],
        &second.community_sets[0]
    ));
    assert!(Arc::ptr_eq(&first.asn_sets[0], &second.asn_sets[0]));
}

fn diagnostics_of(source: &str) -> (super::Diagnostics, String) {
    let mut store = SetStore::new();
    let diags = compile_rpol(source, &mut store).expect_err("expected diagnostics");
    let rendered = diags.render("test.rpol", source, false);
    (diags, rendered)
}

#[test]
fn compiler_diagnostics_identify_the_producing_stage() {
    use super::DiagnosticCode;

    for (source, expected) in [
        ("@", DiagnosticCode::Lex),
        ("policy", DiagnosticCode::Parse),
        ("import \"missing.rpol\"", DiagnosticCode::Resolve),
        (
            "policy p { term t { if route.prefx == 1 { accept } } }",
            DiagnosticCode::Typecheck,
        ),
    ] {
        let (diagnostics, _) = diagnostics_of(source);
        assert!(
            diagnostics.0.iter().any(|diag| diag.code == expected),
            "{source}: {diagnostics:?}"
        );
        assert!(
            diagnostics
                .0
                .iter()
                .all(|diag| diag.code != DiagnosticCode::Compile),
            "{source}: an untagged diagnostic escaped"
        );
    }
}

#[test]
fn filter_errors_point_to_supported_expressions() {
    for (body, hint) in [
        ("set med 20ms", "without a unit suffix"),
        ("if route.med > 100 { reject }", ">= 101"),
        ("if route.med < 100 { reject }", "<= 99"),
        ("set med route.med-1", "route.med - 1"),
        (
            "if route.prefix.len >= 25 { reject }",
            "route.prefix in long",
        ),
        ("if route.prefix in 192.0.2.0/24 { reject }", "exact prefix"),
        (
            "if route.as-path-length == 1 { accept }",
            "route.as-path.len",
        ),
        (
            "if route.as-path in reserved { reject }",
            "if a in reserved",
        ),
        (
            "if route.communities has tags { reject }",
            "route.communities in tags",
        ),
        (
            "if route.communities has supplied { reject }",
            "route.communities in supplied",
        ),
        (
            "if route.large-communities has 64496:*:* { reject }",
            "route.large-communities in tagged",
        ),
        (
            "if route.large-communities has 64496:0:peer.asn { reject }",
            "concrete values for each peer",
        ),
    ] {
        let source = format!(
            "community-set tags {{ 64496:1 }} asn-set reserved {{ 0 }} \
             policy p(supplied: community-set) {{ term t {{ {body} }} }}"
        );
        let (diags, rendered) = diagnostics_of(&source);
        assert!(
            diags
                .0
                .iter()
                .flat_map(|d| &d.notes)
                .any(|note| note.contains(hint)),
            "{body}: {rendered}"
        );
    }
    let (_, rendered) = diagnostics_of(
        "policy p { term t { accept } } test a { route {} expect p == accept med 20 }",
    );
    assert!(rendered.contains("accept with med 20"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy p { default-action accept med 20 }");
    assert!(rendered.contains("expected `term`"), "{rendered}");
    assert!(!rendered.contains("accept with med 20"), "{rendered}");
}

#[test]
fn filter_test_failures_explain_missing_operands_and_protected_tags() {
    let report = run_rpol_tests(
        "policy pad { term t { prepend as self 1 } }
         policy scrub { term t { remove community * } }
         test no-local-as { route {} expect pad == accept }
         test scoped {
             route { communities [NO_EXPORT] }
             expect scrub == accept with removes community NO_EXPORT
         }",
    )
    .unwrap();
    let messages = report
        .failures
        .iter()
        .map(|f| f.message.as_str())
        .collect::<Vec<_>>();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("peer { local-as 64496 }")),
        "{messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("keeps well-known")),
        "{messages:?}"
    );
}

// ── compile + IR shape goldens ─────────────────────────────────────

#[test]
fn default_action_preserves_omission_and_controls_fallback() {
    let source = "policy p {
        term shape { set med 17 }
        term authorized { if route.prefix == 192.0.2.0/24 { accept } }
    }";
    let omitted = compile_ok(source);
    let explicit_accept = compile_ok(&source.replacen('{', "{ default-action accept;", 1));
    assert_eq!(omitted, explicit_accept);
    assert_eq!(
        compile_ok("policy empty {}"),
        compile_ok("policy empty { default-action accept }")
    );
    let reject = compile_ok(&source.replacen('{', "{ default-action reject", 1));
    assert_eq!(reject.policies[0].terms, omitted.policies[0].terms);
    assert_eq!(reject.policies[0].default_action, PolicyAction::Deny);

    let accepted = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);
    let result = reject.evaluate(&accepted);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(17));
    let unmatched = route_ctx(v4(198, 51, 100, 0, 24), &[], RpkiValidation::NotFound);
    assert_eq!(omitted.evaluate(&unmatched).action, PolicyAction::Permit);
    let denied = reject.evaluate(&unmatched);
    assert_eq!(denied.action, PolicyAction::Deny);
    assert!(
        denied.modifications.is_empty(),
        "fallback drops staged changes"
    );
    assert_eq!(
        compile_ok("policy empty { default-action reject }")
            .evaluate(&accepted)
            .action,
        PolicyAction::Deny
    );
}

#[test]
fn default_action_composes_with_parameters_apply_and_later_policies() {
    let source = r"
policy authorized(lp: u32) {
    default-action reject
    term match { if route.local-pref == lp { accept } }
}
policy caller {
    default-action reject;
    term match { if apply(authorized(200)) { accept } }
}
test matched {
    route { local-pref 200 }
    expect authorized(200) == accept
    expect caller == accept
}
test unmatched {
    route { local-pref 100 }
    expect authorized(200) == reject
    expect caller == reject
}
";
    let report = run_rpol_tests(source).expect("defaults compile at every use site");
    assert_eq!(report.total, 2);
    assert!(report.all_passed(), "{:?}", report.failures);

    let chain = compile_ok(
        "policy first { default-action accept term shape { set med 17 } }
         policy last { term deny { reject } }",
    );
    let ctx = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);
    let (result, attribution) = chain.evaluate_with_attribution(&ctx);
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(attribution.matched_policy.as_deref(), Some("last"));
    assert!(result.modifications.is_empty());
}

#[test]
fn default_action_has_default_explain_attribution_and_no_coverage_term() {
    let source = r"
policy p {
    default-action reject
    term authorized { if route.prefix == 192.0.2.0/24 { accept } }
}
test matched { route { prefix 192.0.2.0/24 } expect p == accept }
test unmatched { route { prefix 198.51.100.0/24 } expect p == reject }
";
    let file = RpolFile::parse(source).expect("default declaration parses");
    let (report, coverage) = file.run_tests_with_coverage();
    assert!(report.all_passed(), "{:?}", report.failures);
    assert_eq!(coverage.terms_total(), 1);
    let term = &coverage.policies[0].terms[0];
    assert_eq!(term.name, "authorized");
    assert_eq!((term.evaluated, term.matched), (2, 1));

    let chain = crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".into(),
        Arc::new(compile_ok(source)),
    )]);
    let ctx = route_ctx(v4(198, 51, 100, 0, 24), &[], RpkiValidation::NotFound);
    let trace = crate::explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, PolicyAction::Deny);
    assert_eq!(trace.steps.len(), 1);
    let step = &trace.steps[0];
    assert_eq!(step.policy_name.as_deref(), Some("p"));
    assert_eq!(step.statement_index, None);
    assert_eq!(step.term_name, None);
    assert_eq!(step.modifications.len(), 0);
}

#[test]
fn default_action_rejects_invalid_duplicate_and_misplaced_declarations() {
    for source in [
        "policy p { default-action }",
        "policy p { default-action",
        "policy p { default-action deny }",
        "policy p { default-action = reject }",
        "policy p { default-action accept default-action reject }",
        "policy p { default-action accept; default-action accept; }",
        "policy p { term t {} default-action reject }",
        "policy p { term t { default-action reject } }",
        "default-action reject policy p {}",
    ] {
        let (diagnostics, rendered) = diagnostics_of(source);
        assert!(!diagnostics.is_empty(), "{source}");
        assert!(rendered.contains("default-action"), "{rendered}");
    }

    // Recovery must progress through bad declarations and still find a later
    // independent policy. No new reserved word steals existing identifiers.
    let (file, diagnostics) = super::parser::parse(
        "policy bad { default-action deny term t { accept } }
         policy later { term t { accept } }",
    );
    assert_eq!(diagnostics.len(), 1);
    assert!(file.policies.iter().any(|p| p.name.node == "later"));
    compile_ok(
        "policy default-action(default-action: u32) {
            term default-action { if route.local-pref == default-action { accept } }
        }
        policy caller { term t { if apply(default-action(200)) { reject } } }",
    );
}

#[test]
fn adr_example_compiles_zero_param_policies_only() {
    let chain = compile_ok(ADR_EXAMPLE);
    // `customer-in` takes a parameter → template only; `bogon-filter`
    // is the sole zero-param policy in the chain.
    assert_eq!(chain.policies.len(), 1);
    let bogon = &chain.policies[0];
    assert_eq!(bogon.name.as_deref(), Some("bogon-filter"));
    assert_eq!(bogon.source, PolicySource::Rpol);
    assert_eq!(bogon.default_action, PolicyAction::Permit);
    assert_eq!(bogon.terms.len(), 2);
    assert_eq!(bogon.terms[0].name.as_deref(), Some("bogons"));
    assert!(matches!(bogon.terms[0].guard, MatchExpr::Or(_)));
    assert!(matches!(bogon.terms[0].action, TermAction::Permit(_)));
    assert_eq!(bogon.terms[1].name.as_deref(), Some("everything-else"));
    assert_eq!(bogon.terms[1].guard, MatchExpr::True);
    assert_eq!(bogon.terms[1].action, TermAction::Deny);
    // Set tables carry both defined sets even though only `customers`
    // is referenced by a zero-param policy.
    assert_eq!(chain.prefix_sets.len(), 1);
    assert_eq!(chain.community_sets.len(), 1);
}

#[test]
fn set_membership_lowers_to_indexed_sets() {
    let chain = compile_ok(
        "prefix-set customers { 10.10.0.0/16 ge 24 le 28 }
         policy p {
             term t { if route.prefix in customers { accept } }
         }",
    );
    let term = &chain.policies[0].terms[0];
    assert_eq!(term.guard, MatchExpr::PrefixInSet(SetId(0)));
    assert!(chain.prefix_sets[0].matches(v4(10, 10, 3, 0, 24)));
    assert!(!chain.prefix_sets[0].matches(v4(10, 10, 3, 0, 30)));
}

#[test]
fn prefix_set_bounds_that_cannot_match_are_rejected() {
    // A range whose derived `min..=max` is empty, or whose `ge` sits
    // below the member length, is a compile error rather than an
    // entry that silently matches nothing.
    for (entry, reason) in [
        (
            "10.0.0.0/24 ge 28 le 16",
            "le value 16 is less than prefix length 24",
        ),
        ("10.0.0.0/24 ge 28 le 26", "ge value 28 exceeds le value 26"),
        (
            "10.0.0.0/24 le 16",
            "le value 16 is less than prefix length 24",
        ),
        (
            "10.0.0.0/24 ge 16 le 28",
            "ge value 16 is less than prefix length 24",
        ),
    ] {
        let source = format!(
            "prefix-set s {{ {entry} }}
             policy p {{ term t {{ if route.prefix in s {{ accept }} }} }}"
        );
        let (_, rendered) = diagnostics_of(&source);
        assert!(
            rendered.contains(reason),
            "{entry} must be rejected, got: {rendered}"
        );
    }
    // Positive control: an ordered range compiles.
    compile_ok(
        "prefix-set s { 10.0.0.0/8 ge 16 le 24 }
         policy p { term t { if route.prefix in s { accept } } }",
    );
}

#[test]
fn u32_equality_lowers_to_ge_and_le() {
    let chain = compile_ok("policy p { term t { if route.med == 50 { reject } } }");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::And(vec![
            MatchExpr::Med(Cmp::Ge(50)),
            MatchExpr::Med(Cmp::Le(50))
        ])
    );
}

#[test]
fn term_fallthrough_encoding() {
    // A bare modification run + an if with a verdictless body + a
    // final verdict term: exercises Continue flushing and statement
    // naming.
    let chain = compile_ok(
        "policy p {
             term shape {
                 set med 10;
                 if route.local-pref >= 500 { add community 65000:1 }
             }
             term decide { accept }
         }",
    );
    let terms = &chain.policies[0].terms;
    assert_eq!(terms.len(), 3);
    assert_eq!(terms[0].name.as_deref(), Some("shape.1"));
    assert_eq!(terms[0].guard, MatchExpr::True);
    let TermAction::Continue(mods) = &terms[0].action else {
        panic!("bare mods flush as Continue, got {:?}", terms[0].action)
    };
    assert_eq!(mods.set_med, Some(10));
    assert_eq!(terms[1].name.as_deref(), Some("shape"));
    let TermAction::Continue(mods) = &terms[1].action else {
        panic!("verdictless if body is Continue, got {:?}", terms[1].action)
    };
    assert_eq!(mods.communities_add, vec![(65000 << 16) | 1]);
    assert_eq!(terms[2].name.as_deref(), Some("decide"));
    assert_eq!(
        terms[2].action,
        TermAction::Permit(RouteModifications::default())
    );

    // And the evaluator honors it: both Continue mods survive into the
    // accept.
    let ctx = RouteContext {
        local_pref: Some(600),
        ..route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound)
    };
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(10));
    assert_eq!(
        result.modifications.communities_add,
        vec![(65000 << 16) | 1]
    );

    // Below the local-pref threshold only the unconditional mod applies.
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.modifications.set_med, Some(10));
    assert_eq!(result.modifications.communities_add.len(), 0);
}

/// IR term names are anchored to the source statement they execute, and
/// each name is pinned with what its row holds. A statement that lowers to
/// more rows renumbers only its own rows, so the `if` row of a later
/// statement keeps its name (`t`). One row of the final statement owns the
/// bare name: its last row holding its own `accept` or `reject` (`v`, `w`,
/// and `q`, where the `reject` row is not the last), else its last row
/// (`z`, and `y`, a staged run that reaches the end). A staged run is named
/// after its last statement, so a modify-then-accept term stays `u` and a
/// split-off staged run could only add `u.2`. A final statement with no row
/// leaves no bare row (`x.1`). Merged strip-all removals form one row named
/// after the later statement (`f.2`, and the bare `e`), a chain's last own
/// verdict beats an earlier one and a trailing modification (`cv`), and a
/// called policy's rows are not the calling statement's verdict (`c/lib:tag`).
/// `crates/policy/tests/decision_corpus/term-names.rpol` pins the same shapes
/// in the decision corpus.
#[test]
fn term_names_are_anchored_to_source_statements() {
    let rows = |members: &str, remove: &str| -> Vec<String> {
        let chain = compile_ok(&format!(
            "community-set s {{ {members} }}
             policy p {{
                 term t {{ set med 1; {remove} in s; if route.med >= 5 {{ accept }} }}
                 term u {{ set med 2; add community 65000:2; accept }}
                 term v {{ if route.med >= 9 {{ set med 3; accept }} else {{ reject }} }}
                 term w {{ set med 4; if route.med >= 9 {{ accept }} else {{ reject }} }}
                 term q {{ set med 7; if route.med >= 9 {{ reject }} else {{ set med 8 }} }}
                 term z {{ if route.med >= 9 {{ set med 1 }} else {{ set med 2 }} }}
                 term x {{ set med 5; if route.med >= 9 {{ }} }}
                 term y {{ set med 6; add community 65000:6 }}
                 term f {{ remove community *; remove large-community *:*:*; accept }}
                 term e {{ remove community *; remove large-community *:*:* }}
                 term cv {{
                     if route.med >= 1000 {{ accept }}
                     else if route.med >= 100 {{ reject }}
                     else {{ set med 1 }}
                 }}
                 term c {{ apply lib }}
             }}
             policy lib {{
                 term bad {{ if route.med >= 1000 {{ reject }} }}
                 term tag {{ add community 65000:9 }}
             }}"
        ));
        chain.policies[0]
            .terms
            .iter()
            .map(|term| {
                let contents = super::decision_corpus::row_contents(&term.action, &chain);
                format!("{} = {contents}", term.name.as_deref().unwrap())
            })
            .collect()
    };
    let tail = [
        "u = accept with set med 2; add community 65000:2",
        "v.1 = accept with set med 3",
        "v = reject",
        "w.1 = continue with set med 4",
        "w.2.1 = accept",
        "w = reject",
        "q.1 = continue with set med 7",
        "q = reject",
        "q.2.2 = continue with set med 8",
        "z.1 = continue with set med 1",
        "z = continue with set med 2",
        "x.1 = continue with set med 5",
        "y = continue with set med 6; add community 65000:6",
        "f.2 = remove community *; remove large-community *:*:*",
        "f = accept",
        "e = remove community *; remove large-community *:*:*",
        "cv.1 = accept",
        "cv = reject",
        "cv.3 = continue with set med 1",
        "c.1/lib:#enter = let #return = 0",
        "c.2/lib:bad = reject",
        "c/lib:tag = continue with add community 65000:9",
    ];
    let head = [
        "t.1 = continue with set med 1",
        "t.2 = remove community in s",
        "t = accept",
    ];
    assert_eq!(
        rows("65000:1", "remove community"),
        [&head[..], &tail].concat()
    );
    let head = [
        "t.1 = continue with set med 1",
        "t.2.1 = remove community in s",
        "t.2.2 = remove large-community in s",
        "t = accept",
    ];
    assert_eq!(
        rows("65000:1, 65000:1:1", "remove any-community"),
        [&head[..], &tail].concat()
    );
}

/// A source term name cannot contain `.`, so no source term can take a
/// generated row name such as `tag.1`.
#[test]
fn term_names_cannot_contain_a_dot() {
    let (diags, rendered) =
        diagnostics_of("policy p { term tag.1 { accept } term tag { reject } }");
    assert!(!diags.is_empty(), "{rendered}");
}

/// A source term name cannot contain `/` either, so it cannot collide with a
/// generated call row such as `t.1/lib:x` or a flag term such as `t/empty:#enter`.
#[test]
fn term_names_cannot_contain_a_slash() {
    let (diags, rendered) =
        diagnostics_of("policy p { term tag/x { accept } term tag { reject } }");
    assert!(!diags.is_empty(), "{rendered}");
}

#[test]
fn else_lowers_to_negated_guard() {
    let chain = compile_ok(
        "policy p {
             term t {
                 if route.rpki == valid { accept } else { reject }
             }
         }",
    );
    let terms = &chain.policies[0].terms;
    assert_eq!(terms.len(), 2);
    assert_eq!(terms[0].guard, MatchExpr::RpkiIs(RpkiValidation::Valid));
    assert!(matches!(terms[0].action, TermAction::Permit(_)));
    assert_eq!(
        terms[1].guard,
        MatchExpr::Not(Box::new(MatchExpr::RpkiIs(RpkiValidation::Valid)))
    );
    assert_eq!(terms[1].action, TermAction::Deny);
}

#[test]
fn large_community_admin_wildcard_is_route_only_and_concrete_end_to_end() {
    use crate::engine::{PolicyChain, apply_modifications, explain::explain_chain_statements};
    use rustbgpd_wire::{LargeCommunity, PathAttribute};

    let own_a = LargeCommunity::new(65_501, 1, 2);
    let foreign = LargeCommunity::new(64_496, 3, 4);
    let own_b = LargeCommunity::new(65_501, 5, 6);
    let staged = LargeCommunity::new(65_501, 9, 9);
    let communities = Box::leak(vec![own_a, foreign, own_a, own_b].into_boxed_slice());
    let ctx = RouteContext {
        large_communities: communities,
        ..route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound)
    };
    let mut compiled = compile_ok(
        "policy scrub { term stage { add large-community 65501:9:9 } term remove-own { remove large-community 65501:*:*; remove large-community 65501:*:* } term allow { accept } }",
    );
    let live = compiled.evaluate(&ctx);
    assert_eq!(
        live.modifications.large_communities_remove,
        vec![own_a, own_b]
    );
    // Statement order: the scan cancels the earlier staged add it matches.
    assert_eq!(live.modifications.large_communities_add, vec![]);
    let later = compile_ok(
        "policy scrub { term remove-own { remove large-community 65501:*:* } term stage { add large-community 65501:9:9 } term allow { accept } }",
    );
    assert_eq!(
        later.evaluate(&ctx).modifications.large_communities_add,
        vec![staged]
    );
    let mut hits = compiled.zero_term_hits();
    assert_eq!(compiled.evaluate_recording_hits(&ctx, &mut hits), live);
    let at_bound = vec![own_a; 5_461];
    let at_bound_ctx = RouteContext {
        large_communities: &at_bound,
        ..ctx
    };
    assert_eq!(
        compiled.evaluate(&at_bound_ctx).action,
        PolicyAction::Permit,
        "the wire bound itself is allowed"
    );
    let oversized = vec![own_a; 5_462];
    let oversized_ctx = RouteContext {
        large_communities: &oversized,
        ..ctx
    };
    let dry = compiled.evaluate_recording_hits(&oversized_ctx, &mut hits);
    assert_eq!(dry, crate::PolicyResult::deny());
    let mut attrs = vec![PathAttribute::LargeCommunities(communities.to_vec())];
    apply_modifications(&mut attrs, &live.modifications);
    let expected = vec![PathAttribute::LargeCommunities(vec![foreign])];
    assert_eq!(attrs, expected);

    compiled.policies[0].terms.remove(0);
    assert!(!compiled.requires_peer_context());
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "scrub".to_string(),
        Arc::new(compiled),
    )]);
    assert!(chain.modifies_source_control_communities());
    let trace = explain_chain_statements(Some(&chain), &ctx);
    let traced_removals = trace.steps[0]
        .modifications
        .iter()
        .filter(|line| line.starts_with("large_community - 65501:"))
        .count();
    assert_eq!(traced_removals, 2);
    assert_eq!(chain.evaluate(&oversized_ctx), crate::PolicyResult::deny());
    let oversized_trace = explain_chain_statements(Some(&chain), &oversized_ctx);
    assert_eq!(oversized_trace.action, PolicyAction::Deny);
}

#[test]
fn large_community_wildcard_syntax_is_exact_and_removal_only() {
    for bad in [
        "add large-community 65501:*:*",
        "remove community 65501:*:*",
        "remove large-community 65501:*:1",
        "remove large-community 65501:1:*",
        "remove large-community router-asn:*:*",
        "remove large-community LC:65501:*:*",
        "remove large-community 65501 :*:*",
        "remove large-community 65501:*: *",
        "remove large-community 4294967296:*:*",
        "if route.large-communities has 65501:*:* { accept }",
    ] {
        let rendered = diagnostics_of(&format!("policy p {{ term t {{ {bad} }} }}")).1;
        assert!(!rendered.is_empty(), "unsupported shape compiled: {bad}");
    }
}

#[test]
fn large_community_wildcard_prepays_the_full_wire_scan() {
    let wildcard = "remove large-community 65501:*:*;";
    let source = |n| format!("policy p {{ term t {{ {} accept }} }}", wildcard.repeat(n));
    compile_ok(&source(183));
    let (_, rendered) = diagnostics_of(&source(184));
    assert!(rendered.contains("exceeds the worst-case evaluation budget"));

    let guarded = "set med 2; set local-pref 100; set med 3; remove large-community 65501:*:*;";
    let conditional = |n| {
        format!(
            "policy p {{ term t {{ if route.med == 1 && route.local-pref == 100 {{ {} accept }} reject }} }}",
            guarded.repeat(n)
        )
    };
    compile_ok(&conditional(181));
    let (_, rendered) = diagnostics_of(&conditional(182));
    assert!(rendered.contains("exceeds the worst-case evaluation budget"));

    let nested = |n| {
        format!(
            "asn-set one {{ 1 }} fn bump(x: u32) -> u32 {{ x }} policy p {{ term t {{ for a in one {{ let c = 1; if route.med == 1 && route.local-pref == 100 {{ remove community c; add community c; set med bump(2); {} accept }} }} reject }} }}",
            guarded.repeat(n)
        )
    };
    compile_ok(&nested(180));
    let (_, rendered) = diagnostics_of(&nested(181));
    assert!(rendered.contains("exceeds the worst-case evaluation budget"));
}

/// Fixture entries for `n` values of one community kind (`communities`,
/// `large-communities` or `ext-communities`), numbered from `base`.
fn community_fixture(field: &str, base: u32, n: u32) -> String {
    let values: Vec<String> = (base..base + n)
        .map(|i| match field {
            "communities" => format!("65000:{i}"),
            "large-communities" => format!("65000:{i}:1"),
            _ => format!("RT:65000:{i}"),
        })
        .collect();
    format!("{field} [{}]", values.join(", "))
}

const STRIP_MANY: &str = "policy strip {
    term too-many {
        if route.communities.len + route.large-communities.len + route.ext-communities.len >= 100 {
            remove community *; remove large-community *:*:*; remove ext-community *
        }
    }
    term rest { accept }
}
";

/// The NLNOG many-communities practice at its exact boundary: each kind's
/// count compares at 99/100/101, and the summed form strips all three kinds
/// at 100 and 101 but leaves a 99-value route untouched.
#[test]
fn community_counts_compare_and_strip_at_exact_boundaries() {
    use std::fmt::Write as _;

    let mut source = String::from(STRIP_MANY);
    for (field, gate) in [
        ("communities", "std"),
        ("large-communities", "large"),
        ("ext-communities", "ext"),
    ] {
        let _ = writeln!(
            source,
            "policy {gate} {{ term t {{ if route.{field}.len >= 100 {{ reject }} }} term rest {{ accept }} }}"
        );
        for (n, verdict) in [(99, "accept"), (100, "reject"), (101, "reject")] {
            let _ = writeln!(
                source,
                "test {gate}-{n} {{ route {{ {} }} expect {gate} == {verdict} }}",
                community_fixture(field, 1, n)
            );
        }
    }
    for (std, large, ext) in [(33, 33, 33), (34, 33, 33), (34, 34, 33)] {
        let route = format!(
            "{}; {}; {}",
            community_fixture("communities", 1, std),
            community_fixture("large-communities", 1, large),
            community_fixture("ext-communities", 1, ext)
        );
        let expectation = if std + large + ext >= 100 {
            "with only removes community *, removes large-community *:*:*, removes ext-community *"
        } else {
            "with not removed community 65000:1, not removed large-community 65000:1:1, \
             not removed ext-community RT:65000:1"
        };
        let _ = writeln!(
            source,
            "test sum-{} {{ route {{ {route} }} expect strip == accept {expectation} }}",
            std + large + ext
        );
    }
    assert_eq!(failures_of(&source), Vec::<String>::new());

    // The boundary is real: shifting the threshold by one fails exactly the
    // edge cases.
    let shifted = source.replace(".len >= 100 {", ".len >= 101 {").replace(
        "route.ext-communities.len >= 100",
        "route.ext-communities.len >= 101",
    );
    let failures = failures_of(&shifted);
    assert_eq!(failures.len(), 4, "{failures:?}");
    for name in ["std-100", "large-100", "ext-100", "sum-100"] {
        assert!(
            failures
                .iter()
                .any(|failure| failure.starts_with(&format!("{name}:"))),
            "{name} not caught: {failures:?}"
        );
    }
}

/// Strip-all stages concrete removals from the arrived route and cancels
/// the earlier staged adds (statement order), a later add of an arrived
/// value cancels its removal (same term or a later chain member),
/// an empty list is a no-op, the scan fails closed above each wire bound,
/// and nothing reads peer context.
#[test]
fn strip_all_communities_are_route_only_concrete_and_bounded() {
    use crate::engine::{PolicyChain, apply_modifications, explain::explain_chain_statements};
    use crate::ir::CommunityAttribute;
    use rustbgpd_wire::{ExtendedCommunity, LargeCommunity, PathAttribute};

    let standard: &'static [u32] = Box::leak(vec![0xFDE8_0001, 0xFDE8_0002, 0xFDE8_0001].into());
    let large: &'static [LargeCommunity] =
        Box::leak(vec![LargeCommunity::new(65_000, 1, 1)].into_boxed_slice());
    let ext: &'static [ExtendedCommunity] =
        Box::leak(vec![ExtendedCommunity::new(0x0002_FDE8_0000_0009)].into_boxed_slice());
    let ctx = RouteContext {
        large_communities: large,
        extended_communities: ext,
        ..route_ctx(v4(10, 0, 0, 0, 24), standard, RpkiValidation::NotFound)
    };
    let compiled = compile_ok(
        "policy strip {
            term early { add community 65000:9 }
            term s { remove community *; remove large-community *:*:*; remove ext-community *; add community 65000:2 }
            term allow { accept }
        }",
    );
    let live = compiled.evaluate(&ctx);
    assert_eq!(live.modifications.communities_remove, vec![0xFDE8_0001]);
    assert_eq!(live.modifications.communities_add, vec![0xFDE8_0002]);
    assert_eq!(live.modifications.large_communities_remove, large.to_vec());
    assert_eq!(live.modifications.extended_communities_remove, ext.to_vec());
    let mut hits = compiled.zero_term_hits();
    assert_eq!(compiled.evaluate_recording_hits(&ctx, &mut hits), live);
    let mut attrs = vec![
        PathAttribute::Communities(standard.to_vec()),
        PathAttribute::LargeCommunities(large.to_vec()),
    ];
    apply_modifications(&mut attrs, &live.modifications);
    assert_eq!(attrs, vec![PathAttribute::Communities(vec![0xFDE8_0002])]);

    // An empty route stages nothing.
    let empty = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let only_strip = compile_ok(
        "policy strip { term s { remove community *; remove large-community *:*:*; remove ext-community *; accept } }",
    );
    let result = only_strip.evaluate(&empty);
    assert_eq!(result.action, PolicyAction::Permit);
    assert!(
        result.modifications.is_empty(),
        "{:?}",
        result.modifications
    );

    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "strip".to_string(),
        Arc::new(only_strip.clone()),
    )]);

    // Route-only, and a source-control change only for the RFC 7947 kinds.
    assert!(!compiled.requires_peer_context());
    assert!(!only_strip.requires_peer_context());
    assert!(chain.modifies_source_control_communities());
    let ext_only = compile_ok("policy p { term s { remove ext-community *; accept } }");
    assert!(!ext_only.requires_peer_context());
    assert!(
        !PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::new(ext_only),
        )])
        .modifies_source_control_communities()
    );
    let counts = compile_ok(
        "policy p { term t { if route.communities.len + route.large-communities.len + route.ext-communities.len >= 100 { reject } } }",
    );
    assert!(!counts.requires_peer_context());
    assert_eq!(
        CommunityAttribute::Large.remove_all_str(),
        "remove large-community *:*:*"
    );
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert!(
        trace.steps[0]
            .modifications
            .iter()
            .any(|line| line.starts_with("large_community - 65000:1:1")),
        "{:?}",
        trace.steps[0].modifications
    );
}

/// Each strip-all form fails the route closed above its attribute's wire
/// bound, on every evaluation walk, and scans at the bound.
#[test]
fn strip_all_fails_closed_above_each_wire_bound() {
    use crate::engine::{PolicyChain, explain::explain_chain_statements};
    use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};

    let empty = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let only_strip = compile_ok(
        "policy strip { term s { remove community *; remove large-community *:*:*; remove ext-community *; accept } }",
    );
    // Each attribute's wire bound: at the bound the scan runs, above it the
    // route fails closed on every walk.
    let at_std = vec![1u32; 16_383];
    let over_std = vec![1u32; 16_384];
    let at_ext = vec![ExtendedCommunity::new(0x0002_0001_0000_0001); 8_191];
    let over_ext = vec![ExtendedCommunity::new(0x0002_0001_0000_0001); 8_192];
    let at_large = vec![LargeCommunity::new(1, 1, 1); 5_461];
    let over_large = vec![LargeCommunity::new(1, 1, 1); 5_462];
    let cases: [(RouteContext<'_>, bool); 6] = [
        (
            RouteContext {
                communities: &at_std,
                ..empty
            },
            true,
        ),
        (
            RouteContext {
                communities: &over_std,
                ..empty
            },
            false,
        ),
        (
            RouteContext {
                extended_communities: &at_ext,
                ..empty
            },
            true,
        ),
        (
            RouteContext {
                extended_communities: &over_ext,
                ..empty
            },
            false,
        ),
        (
            RouteContext {
                large_communities: &at_large,
                ..empty
            },
            true,
        ),
        (
            RouteContext {
                large_communities: &over_large,
                ..empty
            },
            false,
        ),
    ];
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "strip".to_string(),
        Arc::new(only_strip.clone()),
    )]);
    for (case, permitted) in &cases {
        let expected = if *permitted {
            PolicyAction::Permit
        } else {
            PolicyAction::Deny
        };
        assert_eq!(only_strip.evaluate(case).action, expected);
        let mut hits = only_strip.zero_term_hits();
        assert_eq!(
            only_strip.evaluate_recording_hits(case, &mut hits).action,
            expected
        );
        assert_eq!(
            explain_chain_statements(Some(&chain), case).action,
            expected
        );
    }
}

/// A later chain member's `add` of an arrived value survives an earlier
/// strip-all, through the daemon's chain merge.
#[test]
fn strip_all_then_later_member_add_survives_in_chain() {
    let source = format!(
        "{STRIP_MANY}policy tag {{ term t {{ add community 65000:7; accept }} }}
test chained {{
    route {{ {} }}
    expect chain [strip, tag] == accept with community 65000:7, not removed community 65000:7,
        removes community 65000:6
}}",
        community_fixture("communities", 1, 100)
    );
    assert_eq!(failures_of(&source), Vec::<String>::new());
}

/// Adjacent strip-all forms lower to one action, so the guard of the
/// summed many-communities term evaluates once per route rather than once
/// per removed attribute. A staged modification between them keeps source
/// order instead.
#[test]
fn strip_all_forms_share_one_guarded_action() {
    use crate::ir::{CommunityAttributes, TermAction};

    let compiled = compile_ok(STRIP_MANY);
    let terms = &compiled.policies[0].terms;
    assert_eq!(terms.len(), 2, "{terms:#?}");
    assert_eq!(
        terms[0].action,
        TermAction::RemoveAllCommunities {
            attributes: CommunityAttributes {
                standard: true,
                extended: true,
                large: true,
            },
        }
    );
    assert!(matches!(terms[0].guard, MatchExpr::ValueCmp(_)));

    let split = compile_ok(
        "policy p { term t { remove community *; add community 65000:1; remove ext-community *; accept } }",
    );
    let actions: Vec<_> = split.policies[0].terms.iter().map(|t| &t.action).collect();
    assert_eq!(actions.len(), 4, "{actions:#?}");
    assert!(matches!(
        actions[0],
        TermAction::RemoveAllCommunities { attributes } if attributes.standard && !attributes.extended
    ));
    assert!(matches!(actions[1], TermAction::Continue(_)));
    assert!(matches!(
        actions[2],
        TermAction::RemoveAllCommunities { attributes } if attributes.extended && !attributes.standard
    ));
}

/// `removes ext-community *` uses the runtime's logical RT/RO identity: a
/// fixture `RT:65000:1` is removed by the IPv4-administrator encoding of the
/// same Route Target, at run time and in the assertion.
#[test]
fn removes_ext_wildcard_uses_route_target_identity() {
    let tests = "
test same-rt-other-encoding {
    route { ext-communities [RT:65000:1] }
    expect scrub == accept with only removes ext-community *
}
";
    let policy = "policy scrub { term t { remove ext-community RT:0.0.253.232:1; accept } }";
    assert_eq!(
        failures_of(&format!("{policy}{tests}")),
        Vec::<String>::new()
    );
    let other = "policy scrub { term t { remove ext-community RT:0.0.253.232:2; accept } }";
    let failures = failures_of(&format!("{other}{tests}"));
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("to be removed"), "{failures:?}");
}

/// Standard communities in the RFC 1997 well-known range, by name where
/// `.rpol` has one: `NOPEER`, `ACCEPT_OWN`, `LLGR_STALE` and `NO_LLGR`
/// numerically, with both ends of the range (`GRACEFUL_SHUTDOWN` is
/// `65535:0`).
const WELL_KNOWN_FIXTURE: &str = "NO_EXPORT, NO_ADVERTISE, NO_EXPORT_SUBCONFED, BLACKHOLE, \
     GRACEFUL_SHUTDOWN, 65535:65284, 65535:1, 65535:6, 65535:7, 65535:65535";

/// `remove community *` keeps every well-known standard community, so the
/// replace idiom `remove community *; add community X` cannot strip
/// `NO_EXPORT`; an explicit removal, including the loop form, still strips
/// one. Values just below the range are ordinary communities and are
/// scrubbed.
#[test]
fn strip_all_keeps_well_known_communities_unless_named() {
    use std::fmt::Write as _;

    let policies = "
policy replace { term t { remove community *; add community 65000:1; accept } }
policy scrub { term t { remove community *; accept } }
policy scrub-and-no-export { term t { remove community *; remove community NO_EXPORT; accept } }
policy empty { term t { for c in route.communities { remove community c } accept } }
";
    let mut source = format!(
        "{policies}
test replace-keeps-no-export {{
    route {{ communities [NO_EXPORT, 65000:9] }}
    expect replace == accept with only community 65000:1, removes community 65000:9,
        not removed community NO_EXPORT
}}
test explicit-removal-strips {{
    route {{ communities [NO_EXPORT, NO_ADVERTISE, 65000:9] }}
    expect scrub-and-no-export == accept with removes community NO_EXPORT,
        not removed community NO_ADVERTISE, removes community *
}}
test loop-removes-everything {{
    route {{ communities [NO_EXPORT, GRACEFUL_SHUTDOWN, 65000:9] }}
    expect empty == accept with only removes community NO_EXPORT,
        removes community GRACEFUL_SHUTDOWN, removes community 65000:9
}}
test edges-are-ordinary {{
    route {{ communities [65534:65535, 0:0, {WELL_KNOWN_FIXTURE}] }}
    expect scrub == accept with only removes community 65534:65535, removes community 0:0
}}
"
    );
    for (i, value) in WELL_KNOWN_FIXTURE.split(", ").enumerate() {
        let _ = writeln!(
            source,
            "test keeps-{i} {{ route {{ communities [{value}, 65000:9] }} \
             expect scrub == accept with only removes community *, not removed community {value} }}"
        );
    }
    assert_eq!(failures_of(&source), Vec::<String>::new());

    // Live evaluation and apply: the replace idiom leaves NO_EXPORT on the
    // route, and the explicit form takes it off.
    let ctx = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[rustbgpd_wire::COMMUNITY_NO_EXPORT, 0xFDE8_0009],
        RpkiValidation::NotFound,
    );
    let applied = |name: &str| {
        let policy = policies
            .lines()
            .find(|line| line.starts_with(&format!("policy {name} ")))
            .expect("policy source");
        let result = compile_ok(policy).evaluate(&ctx);
        assert_eq!(result.action, PolicyAction::Permit);
        let mut attrs = vec![rustbgpd_wire::PathAttribute::Communities(
            ctx.communities.to_vec(),
        )];
        crate::engine::apply_modifications(&mut attrs, &result.modifications);
        attrs
    };
    assert_eq!(
        applied("replace"),
        vec![rustbgpd_wire::PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_EXPORT,
            0xFDE8_0001
        ])]
    );
    assert_eq!(applied("scrub-and-no-export"), Vec::new());
}

/// `removes community *` asserts the scrub's own contract: a fixture that
/// carries only well-known values has nothing for it to remove, and an
/// unasserted explicit removal of one still fails `with only`.
#[test]
fn removes_standard_wildcard_assertion_skips_well_known_values() {
    let source = "
policy scrub { term t { remove community *; accept } }
policy scrub-and-no-export { term t { remove community *; remove community NO_EXPORT; accept } }
test only-well-known {
    route { communities [NO_EXPORT] }
    expect scrub == accept with removes community *
}
test unasserted-explicit {
    route { communities [NO_EXPORT, 65000:9] }
    expect scrub-and-no-export == accept with only removes community *
}
";
    let failures = failures_of(source);
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(
        failures[0].starts_with("only-well-known:") && failures[0].contains("carries no community"),
        "{failures:?}"
    );
    assert!(
        failures[1].starts_with("unasserted-explicit:"),
        "{failures:?}"
    );
}

/// Large and extended communities have no well-known class: their strip-all
/// forms remove values whose administrator is 65535 like any other.
#[test]
fn large_and_ext_strip_all_have_no_well_known_exemption() {
    let source = "
policy scrub { term t { remove large-community *:*:*; remove ext-community *; accept } }
test all-gone {
    route { large-communities [65535:65281:0, 4294967295:4294967295:4294967295, 65000:1:1];
            ext-communities [RT:65535:65281, RT:65000:1] }
    expect scrub == accept with only removes large-community *:*:*, removes ext-community *,
        removes large-community 65535:65281:0, removes ext-community RT:65535:65281
}
";
    assert_eq!(failures_of(source), Vec::<String>::new());
}

#[test]
fn strip_all_and_count_syntax_is_exact() {
    for bad in [
        "add community *",
        "add ext-community *",
        "add large-community *:*:*",
        "remove large-community *",
        "remove community *:*:*",
        "remove ext-community *:*:*",
        "remove community * *",
        "if route.communities has * { accept }",
        "if route.communities.len has 65000:1 { accept }",
        "if route.communities.len in s { accept }",
        "if route.prefix.len >= 1 { accept }",
        "if route.communities.count >= 1 { accept }",
        "if route.communities.len >= 10.0.0.0/8 { accept }",
        "for c in route.communities.len { accept }",
    ] {
        let rendered = diagnostics_of(&format!(
            "community-set s {{ 65000:1 }} policy p {{ term t {{ {bad} }} }}"
        ))
        .1;
        assert!(!rendered.is_empty(), "unsupported shape compiled: {bad}");
    }
    let (_, rendered) = diagnostics_of("policy p { term t { remove large-community * } }");
    assert!(rendered.contains("`*:*:*`"), "{rendered}");
    let (_, rendered) = diagnostics_of("policy p { term t { add community * } }");
    assert!(
        rendered.contains("wildcards are removal-only"),
        "{rendered}"
    );
    for good in [
        "if route.communities.len == 0 { accept }",
        "if route.ext-communities.len != 3 { accept }",
        "if route.large-communities.len <= 5 { accept }",
        "let n = route.communities.len; if n >= 2 { accept }",
        "if max(route.communities.len, route.ext-communities.len) >= 2 { accept }",
        "set med route.communities.len; accept",
    ] {
        compile_ok(&format!("policy p {{ term t {{ {good} }} }}"));
    }
}

#[test]
fn strip_all_prepays_each_attribute_wire_scan() {
    for (action, fits) in [
        ("remove community *;", 61),
        ("remove ext-community *;", 122),
        ("remove large-community *:*:*;", 183),
    ] {
        let source = |n| format!("policy p {{ term t {{ {} accept }} }}", action.repeat(n));
        compile_ok(&source(fits));
        let (_, rendered) = diagnostics_of(&source(fits + 1));
        assert!(
            rendered.contains("exceeds the worst-case evaluation budget"),
            "{action} x {}: {rendered}",
            fits + 1
        );
    }
}

#[test]
fn strip_all_formats_round_trip() {
    let source = "policy strip { term t { if route.communities.len+route.ext-communities.len>=100 { remove community *; remove large-community *:*:*; remove ext-community * } } term rest { accept } }\n";
    let formatted = super::format_rpol(source).expect("formats");
    assert!(formatted.contains("remove community *;"), "{formatted}");
    assert!(
        formatted.contains("remove large-community *:*:*;"),
        "{formatted}"
    );
    assert!(
        formatted.contains("route.communities.len + route.ext-communities.len >= 100"),
        "{formatted}"
    );
    assert_eq!(
        super::format_rpol(&formatted).expect("idempotent"),
        formatted
    );
    compile_rpol(&formatted, &mut SetStore::new()).expect("formatted output compiles");
}

#[test]
fn apply_inlines_the_target_decision() {
    let chain = compile_ok(
        "policy inner {
             term a { if route.med <= 5 { accept } }
             term b { reject }
         }
         policy outer {
             term guard { if apply(inner) { reject } }
         }",
    );
    let outer = chain
        .policies
        .iter()
        .find(|p| p.name.as_deref() == Some("outer"))
        .expect("outer compiled");
    // inner accepts iff med <= 5 (default-permit arm is unreachable
    // behind the unconditional reject), so outer rejects exactly then.
    let low_med = RouteContext {
        med: Some(3),
        ..route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound)
    };
    let high_med = RouteContext {
        med: Some(50),
        ..route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound)
    };
    let single = crate::ir::CompiledChain {
        policies: vec![outer.clone()],
        ..chain.clone()
    };
    assert_eq!(single.evaluate(&low_med).action, PolicyAction::Deny);
    assert_eq!(single.evaluate(&high_med).action, PolicyAction::Permit);
}

#[test]
fn end_to_end_adr_example_evaluation() {
    let chain = compile_ok(ADR_EXAMPLE);
    // Evaluate `customer-in(200)` by instantiating through a test-run
    // equivalent: reuse run_rpol_tests which does exactly that.
    let report = run_rpol_tests(ADR_EXAMPLE).expect("compiles");
    assert_eq!(report.total, 3);
    assert!(
        report.all_passed(),
        "in-language tests failed: {:?}",
        report.failures
    );
    // The zero-param bogon-filter is directly evaluable too.
    let bogon_route = route_ctx(v4(127, 0, 0, 0, 8), &[], RpkiValidation::NotFound);
    assert_eq!(chain.evaluate(&bogon_route).action, PolicyAction::Permit);
    let normal = route_ctx(v4(8, 8, 8, 0, 24), &[], RpkiValidation::NotFound);
    assert_eq!(chain.evaluate(&normal).action, PolicyAction::Deny);
}

mod as_path_sets {
    use super::*;

    fn policy(members: &str) -> String {
        format!(
            "as-path-set transit {{ {members} }}
                 policy p {{ term t {{ if route.as-path in transit {{ reject }} }} }}"
        )
    }

    #[test]
    fn recovery_stops_at_contextual_set_declarations() {
        let source = "asn-set bad { nope } as-path-set paths { \"_64500_\" } \
            dataset asn-set members policy p { term t { if route.as-path in paths \
            && route.origin-as in members { reject } } }";
        let (diags, rendered) = diagnostics_of(source);
        assert_eq!(diags.len(), 1, "{rendered}");
        assert!(!rendered.contains("unknown"), "{rendered}");
    }

    #[test]
    fn independent_pattern_scopes_match_inline_including_comments_and_captures() {
        let patterns = [
            "(?P<hop>^64500_)",
            "(?P<hop>_64501$)",
            "(?x) ^64502$ # trailing comment",
            "_64503_",
        ];
        let members = patterns.map(|p| format!("\"{p}\"")).join(", ");
        let compiled = compile_ok(&policy(&members));
        let inline = patterns.map(|p| crate::AsPathRegex::new(p).unwrap());
        assert!(compiled.requires_as_path_string());
        assert!(!compiled.requires_as_path_asns());
        let empty = compile_ok(&policy(""));
        for (path, matched) in [
            ("64500 65500", true),
            ("65500 64501", true),
            ("64502", true),
            ("64504 {64503 64505}", true),
            ("64504 {64505 64503}", true),
            ("64504 164503", false),
            ("64502 64505", false),
            ("", false),
        ] {
            let ctx = RouteContext {
                as_path_str: path,
                ..route_ctx(v4(10, 0, 0, 0, 8), &[], RpkiValidation::NotFound)
            };
            assert_eq!(
                compiled.evaluate(&ctx).action == PolicyAction::Deny,
                matched,
                "{path}"
            );
            assert_eq!(inline.iter().any(|r| r.is_match(path)), matched);
            assert_eq!(empty.evaluate(&ctx).action, PolicyAction::Permit);
        }
    }

    #[test]
    fn splicing_preserves_aliases_and_checkpoint_identity_includes_members() {
        let mut store = SetStore::new();
        let first = compile_rpol(&policy(r#""_64500_", "^64500""#), &mut store).unwrap();
        let second = compile_rpol(&policy(r#""^64500", "_64500_", "^64500""#), &mut store).unwrap();
        assert!(Arc::ptr_eq(&first.as_path_sets[0], &second.as_path_sets[0]));
        let wrap = |c| {
            crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                "p".into(),
                Arc::new(c),
            )])
        };
        let key = |c| wrap(c).warm_checkpoint_identity_v1().unwrap();
        assert_eq!(key(first.clone()), key(second));
        assert_ne!(key(first), key(compile_ok(&policy(r#""_64501_""#))));
        let source = r#"
            as-path-set never { "^999$" }
            as-path-set a { "_64500_", "^64500" }
            as-path-set b { "^64500", "_64500_" }
            policy p {
                term one { if route.as-path in a && peer.asn == 1 { reject } }
                term two { if route.as-path in b { add community 65000:1; accept } }
                term rest { reject }
            }"#;
        let chain = wrap(compile_ok(source));
        let tables = chain.compiled();
        assert_eq!(
            tables.as_path_set_names,
            [Some("a".into()), Some("b".into())]
        );
        assert!(Arc::ptr_eq(
            &tables.as_path_sets[0],
            &tables.as_path_sets[1]
        ));
        assert!(chain.requires_as_path_string());
        assert!(chain.modifies_source_control_communities());
        assert!(!chain.modifies_extended_communities());
        let ctx = RouteContext {
            as_path_str: "64500 1",
            ..route_ctx(v4(10, 0, 0, 0, 8), &[], RpkiValidation::NotFound)
        };
        let result = chain.compiled().evaluate(&ctx);
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(result.modifications.communities_add, [(65000 << 16) | 1]);
        let trace = crate::explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, result.action);
        assert!(
            trace.steps[0].matched_conditions[0]
                .contains(r#"route.as-path in b [matches "^64500"]"#)
        );
    }

    #[test]
    fn contextual_names_format_coverage_and_unused_lint() {
        let source = r#"as-path-set as-path-set{"^64500$","_64501_",}
            as-path-set unused {}
            policy as-path-set {term t{if route.as-path in as-path-set {reject}}}
            test hit {route {as-path "64500"} expect as-path-set == reject}
            test miss {route {as-path "64502"} expect as-path-set == accept}"#;
        let formatted = super::super::format_rpol(source).unwrap();
        assert_eq!(super::super::format_rpol(&formatted).unwrap(), formatted);
        assert_eq!(compile_ok(&formatted), compile_ok(source));
        let file = RpolFile::parse(&formatted).unwrap();
        let (report, coverage) = file.run_tests_with_coverage();
        assert!(report.all_passed(), "{:?}", report.failures);
        let term = &coverage.policies[0].terms[0];
        assert_eq!((term.evaluated, term.matched), (2, 1));
        let lints = file.lints();
        assert_eq!(lints.len(), 1, "{lints:?}");
        assert!(lints[0].message.contains("unused"));
    }

    #[test]
    fn invalid_members_point_to_their_own_literals_and_names_cannot_shadow_sets() {
        let source = policy(r#""[", "ok", "(""#);
        let diags = diagnostics_of(&source).0;
        let bad: Vec<_> = diags
            .0
            .iter()
            .map(|d| &source[d.labels[0].0.range()])
            .collect();
        assert_eq!(bad, [r#""[""#, r#""(""#]);
        for (source, reason) in [
            ("as-path-set x {} as-path-set x {}", "duplicate as-path-set"),
            ("asn-set x {} as-path-set x {}", "collides"),
            ("dataset asn-set x as-path-set x {}", "collides"),
            (
                "as-path-set x {} policy p(x: asn-set) { term t { accept } }",
                "has the name",
            ),
            (
                "asn-set x {} policy p { term t { if route.as-path in x { accept } } }",
                "unknown as-path-set",
            ),
            ("as-path-set x { 64500 }", "quoted AS-path regex"),
        ] {
            let (_, text) = diagnostics_of(source);
            assert!(text.contains(reason), "{text}");
        }
    }

    #[test]
    fn member_and_source_limits_precede_dedup_and_compiled_size_is_bounded() {
        let repeated = |n| policy(&vec![r#""x""#; n].join(","));
        let bytes = |n: usize| policy(&format!("\"(?x)#{}\"", "x".repeat(n - 5)));
        for allowed in [repeated(512), bytes(65536)] {
            assert_eq!(compile_ok(&allowed).as_path_sets[0].patterns().len(), 1);
        }
        for refused in [repeated(513), bytes(65537)] {
            assert!(diagnostics_of(&refused).1.contains("exceeds the limit"));
        }
        let big = (0..512)
            .map(|n| format!(r#""^{n} [0-9]{{500}}$""#))
            .collect::<Vec<_>>()
            .join(",");
        let (diags, _) = diagnostics_of(&policy(&big));
        assert_eq!(diags.len(), 1);
        assert!(
            diags.0[0]
                .message
                .contains("combined as-path-set `transit`")
        );
    }
}

#[test]
fn as_path_and_peer_predicates_lower_and_evaluate() {
    let chain = compile_ok(
        r#"policy p {
             term long-paths { if route.as-path.len >= 3 && route.as-path contains 65001 { reject } }
             term from-leaf { if peer.group == "leaf" && route.as-path matches "^65010" { reject } }
             term rest { accept }
         }"#,
    );
    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let long = RouteContext {
        as_path_str: "65005 65001 65002",
        as_path: None,
        as_path_len: 3,
        origin_asn: None,
        ..base
    };
    assert_eq!(chain.evaluate(&long).action, PolicyAction::Deny);
    let leaf = RouteContext {
        as_path_str: "65010 65011",
        as_path: None,
        as_path_len: 2,
        origin_asn: None,
        peer_group: Some("leaf"),
        ..base
    };
    assert_eq!(chain.evaluate(&leaf).action, PolicyAction::Deny);
    assert_eq!(chain.evaluate(&base).action, PolicyAction::Permit);
}

#[test]
fn modification_actions_lower_to_route_modifications() {
    let chain = compile_ok(
        "policy p {
             term t {
                 set next-hop self;
                 remove community NO_EXPORT;
                 add large-community 65000:1:2;
                 add ext-community RT:65001:100;
                 prepend as 65001 3;
                 accept
             }
         }",
    );
    let TermAction::Permit(mods) = &chain.policies[0].terms[0].action else {
        panic!("expected permit")
    };
    assert_eq!(mods.set_next_hop, Some(crate::engine::NextHopAction::Self_));
    assert_eq!(
        mods.communities_remove,
        vec![rustbgpd_wire::COMMUNITY_NO_EXPORT]
    );
    assert_eq!(mods.large_communities_add.len(), 1);
    assert_eq!(mods.as_path_prepend, [crate::AsPathPrepend::asn(65001, 3)]);
    // RT:65001:100 with a 2-octet ASN admin → type 0x00, subtype 0x02.
    let ec = mods.extended_communities_add[0];
    assert_eq!(ec.type_byte(), 0x00);
    assert_eq!(ec.route_target(), Some((65001, 100)));
}

#[test]
fn inapplicable_same_term_next_hop_keeps_ipv6_rewrite() {
    let actions = "set next-hop 2001:db8::9; set next-hop 192.0.2.9; accept";
    for body in [
        actions.to_owned(),
        format!("if route.family == ipv6-unicast {{ {actions} }}"),
    ] {
        let failures = failures_of(&format!(
            "policy p {{ term t {{ {body} }} }}
             test v6 {{ route {{ prefix 2001:db8:1::/48; family ipv6-unicast }}
                       expect p == accept with next-hop 2001:db8::9 }}"
        ));
        assert!(failures.is_empty(), "{body}: {failures:?}");
    }
    let failures = failures_of(&format!(
        "policy p {{ term t {{ {actions} }} }}
         test v4 {{ route {{ prefix 192.0.2.0/24; family ipv4-unicast }}
                   expect p == accept with next-hop 192.0.2.9 }}"
    ));
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn ipv6_next_hop_fallback_counts_the_guard_on_each_iteration() {
    let source = |n| {
        let branch = "if exists route.med { set next-hop 2001:db8::9; set next-hop 192.0.2.9 }\n";
        format!(
            "policy p {{ term t {{ for c in route.communities {{ {} }} accept }} }}",
            branch.repeat(n)
        )
    };
    // Each pair costs six steps: two writes, two MED tests, And and FamilyIs.
    compile_ok(&source(40));
    let (_, rendered) = diagnostics_of(&source(41));
    assert!(rendered.contains("exceeds the worst-case evaluation budget"));
}

#[test]
fn ipv6_next_hop_fallback_counts_in_branch_expansion() {
    let source = |n| {
        let branch = "if exists route.med { set next-hop self; set next-hop 192.0.2.9 }";
        let branches = vec![branch; n].join(" else ");
        format!("policy p {{ term t {{ {branches} accept }} }}")
    };
    compile_ok(&source(222));
    let (_, rendered) = diagnostics_of(&source(223));
    assert!(rendered.contains("expands past 100000 IR nodes"));
}

#[test]
fn ipv6_next_hop_fallback_does_not_expand_family_reachability() {
    use crate::engine::RouteFamily::{BgpLs, Evpn, Ipv6Unicast, RtConstrain};
    for flat in [false, true] {
        let chain = |actions: &str| {
            let body = if flat {
                format!("if route.as-path.len >= 1 {{ {actions} }}")
            } else {
                actions.to_owned()
            };
            compile_ok(&format!("policy p {{ term t {{ {body} }} }}"))
        };
        for address in ["192.0.2.9", "2001:db8::9"] {
            let permit = chain(&format!(
                "set next-hop self; set next-hop {address}; accept"
            ));
            for family in [RtConstrain, BgpLs] {
                assert!(permit.set_next_hop_self_reaching(family).is_none());
            }
            assert_eq!(
                permit.set_next_hop_self_reaching(Ipv6Unicast).is_some(),
                address == "192.0.2.9"
            );
            let reject = chain(&format!(
                "set next-hop self; set next-hop {address}; reject"
            ));
            assert!(reject.set_next_hop_reaching(Evpn).is_none());
        }
    }
}

#[test]
fn set_next_hop_refuses_unspecified_and_multicast() {
    for addr in ["0.0.0.0", "::", "224.0.0.5", "ff02::1"] {
        let (_, rendered) = diagnostics_of(&format!(
            "policy p {{ term t {{ set next-hop {addr}; accept }} }}"
        ));
        assert!(
            rendered.contains(&format!("invalid `set next-hop {addr}`")),
            "{rendered}"
        );
    }
    for addr in ["192.0.2.1", "2001:db8::1", "fe80::1", "169.254.0.1"] {
        let chain = compile_ok(&format!(
            "policy p {{ term t {{ set next-hop {addr}; accept }} }}"
        ));
        let TermAction::Permit(mods) = &chain.policies[0].terms[0].action else {
            panic!("expected permit")
        };
        assert_eq!(
            mods.set_next_hop,
            Some(crate::engine::NextHopAction::Specific(
                addr.parse().unwrap()
            ))
        );
    }
}

#[test]
fn route_community_actions_lower_to_exact_rfc_bytes() {
    // Red proof: changing `.rpol` lowering to select type from only the numeric
    // global value makes the dotted-IPv4 rows type 0x02; forcing type 0x00,
    // swapping either subtype, or delegating only add/remove breaks this exact
    // byte matrix and its add/remove parity.
    let chain = compile_ok(
        "policy p {
             term t {
                 add ext-community RT:65001:100;
                 add ext-community RO:65001:200;
                 add ext-community RT:100000:100;
                 add ext-community RO:100000:200;
                 add ext-community RT:192.0.2.1:100;
                 add ext-community RO:192.0.2.1:200;
                 add ext-community RT:65535:70000;
                 accept
             }
         }",
    );
    let removing = compile_ok(
        "policy p {
             term t {
                 remove ext-community RT:65001:100;
                 remove ext-community RO:65001:200;
                 remove ext-community RT:100000:100;
                 remove ext-community RO:100000:200;
                 remove ext-community RT:192.0.2.1:100;
                 remove ext-community RO:192.0.2.1:200;
                 remove ext-community RT:65535:70000;
                 accept
             }
         }",
    );
    let TermAction::Permit(mods) = &chain.policies[0].terms[0].action else {
        panic!("expected permit")
    };
    let expected = vec![
        0x0002_FDE9_0000_0064,
        0x0003_FDE9_0000_00C8,
        0x0202_0001_86A0_0064,
        0x0203_0001_86A0_00C8,
        0x0102_C000_0201_0064,
        0x0103_C000_0201_00C8,
        0x0002_FFFF_0001_1170,
    ];
    let added: Vec<u64> = mods
        .extended_communities_add
        .iter()
        .map(|community| community.as_u64())
        .collect();
    let TermAction::Permit(removing) = &removing.policies[0].terms[0].action else {
        panic!("expected permit")
    };
    let removed: Vec<u64> = removing
        .extended_communities_remove
        .iter()
        .map(|community| community.as_u64())
        .collect();
    assert_eq!(added, expected);
    assert_eq!(removed, expected);
}

// ── diagnostics (every error path asserts its rendering) ──────────

#[test]
fn unknown_set_suggests_and_renders() {
    let (diags, rendered) = diagnostics_of(
        "prefix-set customers { 10.0.0.0/8 }
         policy p { term t { if route.prefix in custmers { accept } } }",
    );
    assert_eq!(diags.len(), 1);
    assert!(
        rendered.contains("unknown prefix-set `custmers`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("no prefix-set with this name"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `customers`?"), "{rendered}");
}

#[test]
fn unknown_policy_in_apply_suggests() {
    let (_, rendered) = diagnostics_of(
        "policy bogon-filter { term t { reject } }
         policy p { term t { if apply(bogon-fitler) { reject } } }",
    );
    assert!(
        rendered.contains("unknown policy `bogon-fitler`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("did you mean `bogon-filter`?"),
        "{rendered}"
    );
}

#[test]
fn suggestions_label_the_definition_site() {
    // LAN-328: the did-you-mean note carries a label at the
    // candidate's definition, so the rendering names its file:line.
    let (_, rendered) = diagnostics_of(
        "prefix-set customers { 10.0.0.0/8 }
         policy p { term t { if route.prefix in custmers { accept } } }",
    );
    assert!(rendered.contains("did you mean `customers`?"), "{rendered}");
    assert!(
        rendered.contains("`customers` is defined here"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of(
        "policy bogon-filter { term t { reject } }
         policy p { term t { if apply(bogon-fitler) { reject } } }",
    );
    assert!(
        rendered.contains("`bogon-filter` is defined here"),
        "{rendered}"
    );
}

#[test]
fn unknown_community_set_suggests() {
    let (_, rendered) = diagnostics_of(
        "community-set scrub-tags { 65000:1 }
         policy p { term t { if route.communities in scrub-tagz { reject } } }",
    );
    assert!(
        rendered.contains("unknown community-set `scrub-tagz`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("did you mean `scrub-tags`?"),
        "{rendered}"
    );
    assert!(
        rendered.contains("`scrub-tags` is defined here"),
        "{rendered}"
    );
}

#[test]
fn as_set_in_as_path_contains_points_to_loop() {
    let (_, rendered) = diagnostics_of(
        "asn-set bogon-asns { 64512, 65535 }
         policy p { term t { if route.as-path contains bogon-asns { reject } accept } }",
    );
    assert!(rendered.contains("`contains` takes one AS"), "{rendered}");
    let loop_text = "for asn in route.as-path { if asn in bogon-asns { reject } }";
    assert!(rendered.contains(loop_text), "{rendered}");
    compile_ok(&format!(
        "asn-set bogon-asns {{ 64512, 65535 }}
         policy p {{ term t {{ {loop_text} accept }} }}"
    ));
}

#[test]
fn unknown_asn_set_suggests() {
    let (_, rendered) = diagnostics_of(
        "asn-set peers { 64500 }
         policy p { term t { if route.origin-as in peerz { accept } } }",
    );
    assert!(rendered.contains("unknown asn-set `peerz`"), "{rendered}");
    assert!(rendered.contains("did you mean `peers`?"), "{rendered}");
    assert!(rendered.contains("`peers` is defined here"), "{rendered}");
}

#[test]
fn unknown_fn_suggestion_labels_the_definition() {
    let (_, rendered) = diagnostics_of(
        "fn shift(a: u32) -> u32 { a + 1 }
         policy p { term t { if shitf(1) >= 2 { reject } } }",
    );
    assert!(rendered.contains("did you mean `shift`?"), "{rendered}");
    assert!(rendered.contains("`shift` is defined here"), "{rendered}");
}

#[test]
fn unknown_dataset_reference_suggests() {
    // A typo'd `in` probe near a declared dataset suggests the
    // dataset (LAN-328) — right-kind datasets are valid probe targets.
    let (_, rendered) = diagnostics_of(
        "dataset prefix-set bogons
         policy p { term t { if route.prefix in bogonz { reject } } }",
    );
    assert!(
        rendered.contains("unknown prefix-set `bogonz`"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `bogons`?"), "{rendered}");
    assert!(rendered.contains("`bogons` is defined here"), "{rendered}");

    // Same for a test block's dataset override.
    let (_, rendered) = diagnostics_of(
        "dataset asn-set flappers
         policy p { term t { if route.origin-as in flappers { accept } } }
         test t { dataset flapperz { 64500 } route { prefix 10.0.0.0/8 } expect p == accept }",
    );
    assert!(
        rendered.contains("unknown dataset `flapperz`"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `flappers`?"), "{rendered}");
    assert!(
        rendered.contains("`flappers` is defined here"),
        "{rendered}"
    );
}

#[test]
fn unknown_expect_policy_suggests() {
    let (_, rendered) = diagnostics_of(
        "policy guard { term t { reject } }
         test t { route { prefix 10.0.0.0/8 } expect gaurd == reject }",
    );
    assert!(rendered.contains("unknown policy `gaurd`"), "{rendered}");
    assert!(rendered.contains("did you mean `guard`?"), "{rendered}");
    assert!(rendered.contains("`guard` is defined here"), "{rendered}");
}

#[test]
fn no_suggestion_when_nothing_is_close() {
    let (_, rendered) = diagnostics_of(
        "prefix-set customers { 10.0.0.0/8 }
         policy p { term t { if route.prefix in zzz { accept } } }",
    );
    assert!(rendered.contains("unknown prefix-set `zzz`"), "{rendered}");
    assert!(!rendered.contains("did you mean"), "{rendered}");

    let (_, rendered) = diagnostics_of(
        "policy bogon-filter { term t { reject } }
         policy p { term t { if apply(zzz) { reject } } }",
    );
    assert!(rendered.contains("unknown policy `zzz`"), "{rendered}");
    assert!(!rendered.contains("did you mean"), "{rendered}");
}

#[test]
fn exact_match_of_another_kind_names_it() {
    // An exact name match in a different kind is a wrong reference,
    // not a typo (LAN-328): say what the name is instead of
    // suggesting a spelling fix.
    let (_, rendered) = diagnostics_of(
        "asn-set bogons { 64500 }
         policy p { term t { if route.prefix in bogons { reject } } }",
    );
    assert!(
        rendered.contains("`bogons` is an asn-set; `route.prefix in` needs a prefix-set"),
        "{rendered}"
    );
    assert!(rendered.contains("`bogons` is defined here"), "{rendered}");
    assert!(!rendered.contains("did you mean"), "{rendered}");

    let (_, rendered) = diagnostics_of(
        "asn-set bogons { 64500 }
         policy p { term t { if apply(bogons) { reject } } }",
    );
    assert!(
        rendered.contains("`bogons` is an asn-set, not a policy"),
        "{rendered}"
    );
    assert!(rendered.contains("`bogons` is defined here"), "{rendered}");

    let (_, rendered) = diagnostics_of(
        "asn-set bogons { 64500 }
         policy p { term t { if bogons(1) >= 2 { reject } } }",
    );
    assert!(
        rendered.contains("`bogons` is an asn-set, not a function"),
        "{rendered}"
    );
}

#[test]
fn unknown_field_suggests() {
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.local-perf >= 100 { accept } } }");
    assert!(
        rendered.contains("unknown field `route.local-perf`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("did you mean `route.local-pref`?"),
        "{rendered}"
    );
}

#[test]
fn type_mismatches_render() {
    let (_, rendered) = diagnostics_of("policy p { term t { if route.next-hop == 5 { accept } } }");
    assert!(rendered.contains("type mismatch"), "{rendered}");
    assert!(rendered.contains("expected an IP address"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy p { term t { if route.rpki >= valid { accept } } }");
    assert!(
        rendered.contains("supports only `==` and `!=`"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of("policy p { term t { if route.rpki == vaild { accept } } }");
    assert!(
        rendered.contains("not a valid `route.rpki` value"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `valid`?"), "{rendered}");

    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.communities == 65000:1 { accept } } }");
    assert!(
        rendered.contains("cannot be compared directly"),
        "{rendered}"
    );
    assert!(rendered.contains("use `has <community>`"), "{rendered}");
}

#[test]
fn community_kind_mismatches_render() {
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.communities has 65000:1:2 { accept } } }");
    assert!(rendered.contains("community kind mismatch"), "{rendered}");
    assert!(rendered.contains("large-community literal"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy p { term t { add community RT:65001:1; accept } }");
    assert!(rendered.contains("community kind mismatch"), "{rendered}");
    assert!(
        rendered.contains("use `add/remove ext-community`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("action with an extended-community literal"),
        "{rendered}"
    );
    assert!(
        rendered.contains("this is an extended-community literal"),
        "{rendered}"
    );

    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.communities has RT:65001:1 { accept } } }");
    assert!(
        rendered.contains("but this is an extended-community literal"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of(
        "policy p { term t { accept } }
         test t { route { communities [RT:65001:1] } expect p == accept }",
    );
    assert!(
        rendered.contains(
            "expected a standard-community literal in this list, found an extended-community literal"
        ),
        "{rendered}"
    );
}

#[test]
fn apply_recursion_is_rejected() {
    let (_, rendered) = diagnostics_of(
        "policy a { term t { if apply(b) { reject } } }
         policy b { term t { if apply(a) { reject } } }",
    );
    assert!(
        rendered.contains("`apply` cycle: a -> b -> a"),
        "{rendered}"
    );
    assert!(rendered.contains("must form a DAG"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy a { term t { if apply(a) { reject } } }");
    assert!(rendered.contains("`apply` cycle: a -> a"), "{rendered}");
}

#[test]
fn arity_mismatch_is_rejected() {
    let (_, rendered) = diagnostics_of(
        "policy takes-one(lp: u32) { term t { accept } }
         policy p { term t { if apply(takes-one) { reject } } }",
    );
    assert!(
        rendered.contains("takes 1 argument but 0 were supplied"),
        "{rendered}"
    );
    assert!(rendered.contains("policy defined here"), "{rendered}");
}

#[test]
fn duplicate_names_are_rejected() {
    let (_, rendered) = diagnostics_of(
        "policy p { term t { accept } }
         policy p { term t { reject } }",
    );
    assert!(rendered.contains("duplicate policy `p`"), "{rendered}");
    assert!(rendered.contains("first definition is here"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy q { term t { accept } term t { reject } }");
    assert!(rendered.contains("duplicate term `t`"), "{rendered}");
}

#[test]
fn unknown_parameter_suggests() {
    let (_, rendered) =
        diagnostics_of("policy p(peer_lp: u32) { term t { set local-pref peer_pl; accept } }");
    assert!(
        rendered.contains("unknown parameter or binding `peer_pl`"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `peer_lp`?"), "{rendered}");
}

#[test]
fn unreachable_statements_are_rejected() {
    let (_, rendered) = diagnostics_of("policy p { term t { accept set med 5 } }");
    assert!(rendered.contains("unreachable statement"), "{rendered}");
    assert!(rendered.contains("already decided here"), "{rendered}");

    let (_, rendered) =
        diagnostics_of("policy p { term t { accept if route.med == 1 { reject } } }");
    assert!(rendered.contains("unreachable statement"), "{rendered}");
}

#[test]
fn bad_regex_is_rejected_at_compile_time() {
    let (_, rendered) =
        diagnostics_of(r#"policy p { term t { if route.as-path matches "[65001" { reject } } }"#);
    assert!(rendered.contains("regex does not compile"), "{rendered}");
}

#[test]
fn parse_errors_render_with_expected_token() {
    let (_, rendered) = diagnostics_of("policy p { term t { if route.rpki == { accept } } }");
    assert!(
        rendered.contains("expected a comparison operand"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of("policy p { accept }");
    assert!(rendered.contains("expected `term`"), "{rendered}");
}

#[test]
fn multiple_errors_reported_together() {
    let (diags, rendered) = diagnostics_of(
        "policy p { term t { if route.rpki == vaild { accept } } }
         policy q { term t { if route.prefix in nowhere { reject } } }",
    );
    assert!(diags.len() >= 2, "{rendered}");
    assert!(rendered.contains("vaild"), "{rendered}");
    assert!(rendered.contains("nowhere"), "{rendered}");
}

// ── in-language test runner ────────────────────────────────────────

#[test]
fn failing_tests_are_reported_with_reasons() {
    let source = r"
policy p {
    term t { if route.med <= 5 { set local-pref 300; accept } }
    term rest { reject }
}

test wrong-verdict {
    route { prefix 10.0.0.0/24; med 100 }
    expect p == accept
}

test wrong-attribute {
    route { prefix 10.0.0.0/24; med 3 }
    expect p == accept with local-pref 999
}

test passing {
    route { prefix 10.0.0.0/24; med 3 }
    expect p == accept with local-pref 300
}
";
    let report = run_rpol_tests(source).expect("compiles");
    assert_eq!(report.total, 3);
    assert_eq!(report.passed(), 1);
    assert_eq!(report.failures.len(), 2);
    let by_name: std::collections::HashMap<&str, &str> = report
        .failures
        .iter()
        .map(|f| (f.name.as_str(), f.message.as_str()))
        .collect();
    assert!(by_name["wrong-verdict"].contains("expected accept, got reject"));
    assert!(by_name["wrong-attribute"].contains("expected local-pref 999, got 300"));
}

#[test]
fn tests_use_peer_fixture_and_parameters() {
    let source = r#"
policy per-peer(lp: u32) {
    term from-leaf {
        if peer.group == "leaf" && peer.asn == 65010 {
            set local-pref lp;
            accept
        }
    }
    term rest { reject }
}

test leaf-peer-matches {
    route { prefix 10.0.0.0/24 }
    peer { address 192.0.2.1; asn 65010; group "leaf" }
    expect per-peer(500) == accept with local-pref 500
}

test other-peer-rejected {
    route { prefix 10.0.0.0/24 }
    peer { asn 65099 }
    expect per-peer(500) == reject
}
"#;
    let report = run_rpol_tests(source).expect("compiles");
    assert!(report.all_passed(), "{:?}", report.failures);
}

#[test]
fn check_rpol_shapes() {
    // Clean file, passing tests.
    let report = check_rpol(ADR_EXAMPLE);
    assert!(report.is_ok());
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.tests.as_ref().map(TestReport::passed), Some(3));

    // Diagnostics: no tests run.
    let report = check_rpol("policy p { term t { if route.zzz == 1 { accept } } }");
    assert!(!report.is_ok());
    assert!(!report.diagnostics.is_empty());
    assert!(report.tests.is_none());

    // Clean compile, failing test.
    let report = check_rpol(
        "policy p { term t { reject } }
         test should-fail {
             route { prefix 10.0.0.0/24 }
             expect p == accept
         }",
    );
    assert!(!report.is_ok());
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.tests.as_ref().map(|t| t.failures.len()), Some(1));
}

// ── LAN-184: recursion-depth guard ──────────────────────────────────

/// The deterministic stack bound the depth-guard tests enforce: the
/// tokio worker-thread default (2 MiB) — the smallest stack the daemon
/// compiles policies on (SIGHUP reload, gRPC policy check). Explicit
/// `stack_size` so the bound never depends on `RUST_MIN_STACK` or
/// scheduler/layout luck. The measured worst case (128-level
/// expression nesting, debug build) is ~7.4 KiB per level across the
/// `expr → and_expr → unary_expr` parse cycle ≈ 946 KiB — under half
/// this budget; keep non-recursive parse branches hoisted out of that
/// cycle (see `Parser::ident_condition`) so it stays there.
const SMALL_STACK: usize = 2 * 1024 * 1024;

/// Run `check_rpol` on `src` in a small-stack thread so an unguarded
/// (or frame-bloated) recursive front overflows fast and
/// deterministically instead of depending on the host's default stack
/// size.
fn check_on_small_stack(src: String) -> super::CheckReport {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(move || check_rpol(&src))
        .expect("spawn")
        .join()
        .expect("policy compilation must never crash the thread")
}

/// LAN-303 regression guard for the boundary the depth-*error* tests
/// above cannot reach: **legal** maximum-depth shapes must compile AND
/// evaluate inside [`SMALL_STACK`] — every recursive pass runs (parse,
/// typecheck, constant folding, lowering, evaluation, and the drop
/// glue of both the AST and the compiled IR), where the diagnostic
/// tests stop at the parser. A compile-legal configuration must never
/// be able to overflow a daemon worker thread.
#[test]
fn legal_max_depth_shapes_compile_and_evaluate_on_small_stack() {
    // Exercise the depth limit separately for unary and binary trees,
    // nested parentheses, constant folding, and nested loops.
    let bangs = format!(
        "policy p {{ term t {{ if {}route.med == 0 {{ reject }} accept }} }}",
        "!".repeat(128),
    );
    let ands = format!(
        "policy p {{ term t {{ if route.med == 0{} {{ reject }} accept }} }}",
        " && route.med == 0".repeat(128),
    );
    let parens = format!(
        "policy p {{ term t {{ if {}route.med == 0{} {{ reject }} accept }} }}",
        "(".repeat(128),
        ")".repeat(128),
    );
    let arith = format!(
        "policy p {{ term t {{ if route.med == 0{} {{ reject }} accept }} }}",
        " + 1 - 1".repeat(64),
    );
    let loops = "
        asn-set s { 1, 2 }
        policy p { term t {
            for a in s { for b in s { for c in s { for d in s {
                if a == 2 && b == 2 && c == 2 && d == 2 { add community 65009:9 }
            } } } }
            accept
        } }"
    .to_string();
    for (name, src) in [
        ("bangs", bangs),
        ("ands", ands),
        ("parens", parens),
        ("arith", arith),
        ("loops", loops),
    ] {
        let verdict = std::thread::Builder::new()
            .stack_size(SMALL_STACK)
            .spawn(move || {
                let chain = compile_ok(&src);
                let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
                let action = chain.evaluate(&ctx).action;
                drop(chain); // deep IR drop glue, still on this stack
                action
            })
            .expect("spawn")
            .join()
            .unwrap_or_else(|_| panic!("legal-depth `{name}` shape crashed the small stack"));
        // med defaults to 0: `route.med == 0` matches, so every shape
        // but the loop one rejects (bangs: 128 negations = even).
        let expect = if name == "loops" {
            PolicyAction::Permit
        } else {
            PolicyAction::Deny
        };
        assert_eq!(verdict, expect, "{name}");
    }
}

#[test]
fn deep_paren_nesting_is_a_diagnostic_not_a_stack_overflow() {
    // 100k nested parens: config-triggered daemon crash before the
    // parser depth guard (rpol files arrive via SIGHUP overlay).
    let src = format!(
        "policy p {{ term t {{ if {}route.med == 0{} {{ accept }} }} }}",
        "(".repeat(100_000),
        ")".repeat(100_000),
    );
    let report = check_on_small_stack(src);
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("nesting exceeds"),
        "want a depth diagnostic, got: {rendered:.300}"
    );
}

#[test]
fn deep_bang_and_operator_chains_are_diagnostics_too() {
    // `!` recursion in the parser.
    let src = format!(
        "policy p {{ term t {{ if {}route.med == 0 {{ accept }} }} }}",
        "!".repeat(100_000),
    );
    let report = check_on_small_stack(src);
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("nesting exceeds"),
        "want a depth diagnostic, got: {rendered:.300}"
    );

    // Chained binary ops build a left-leaning AST whose depth the
    // downstream recursive passes (typeck, lower, Drop) consume.
    let src = format!(
        "policy p {{ term t {{ if route.med == 0{} {{ accept }} }} }}",
        " && route.med == 0".repeat(100_000),
    );
    let report = check_on_small_stack(src);
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("nesting exceeds"),
        "want a depth diagnostic, got: {rendered:.300}"
    );
}

#[test]
fn reasonable_nesting_stays_clean() {
    // 64 levels of parens + a 100-term `&&` chain: well within the cap.
    let src = format!(
        "policy p {{ term t {{ if {}route.med == 0{}{} {{ accept }} }} }}",
        "(".repeat(64),
        ")".repeat(64),
        " && route.local-pref >= 1".repeat(100),
    );
    let report = check_on_small_stack(src);
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
}

// ── LAN-290: apply-DAG expansion/depth bounds ───────────────────────

/// `p0` plus `levels` policies each guarding on `apply` of the
/// previous one, `applies_per_level` times (`||`-joined).
fn apply_chain(levels: u32, applies_per_level: u32) -> String {
    use std::fmt::Write;

    let mut src = String::from("policy p0 { term t { if route.med == 0 { accept } } }\n");
    for i in 1..=levels {
        let guard = (0..applies_per_level)
            .map(|_| format!("apply(p{})", i - 1))
            .collect::<Vec<_>>()
            .join(" || ");
        writeln!(
            src,
            "policy p{i} {{ term t {{ if {guard} {{ accept }} }} }}"
        )
        .expect("string io");
    }
    src
}

#[test]
fn exponential_apply_dag_is_a_diagnostic_not_an_explosion() {
    // p_{i+1} applies p_i four times: unbounded lowering would
    // multiply the inlined predicate ~8× per level (each apply inlines
    // the target's predicate, which itself embeds each guard twice).
    let report = check_on_small_stack(apply_chain(40, 4));
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("expands past"),
        "want an expansion diagnostic, got: {rendered:.300}"
    );
    // Poisoning: one root-cause diagnostic, not one per dependent.
    assert_eq!(report.diagnostics.0.len(), 1, "{rendered:.500}");
}

#[test]
fn deep_apply_chain_is_a_depth_diagnostic() {
    // A linear apply chain past MAX_APPLY_DEPTH: a legal DAG, but the
    // lowering recursion (and the inlined guard tree) would nest one
    // more level per policy.
    let report = check_on_small_stack(apply_chain(10, 1));
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("nests policies more than"),
        "want a depth diagnostic, got: {rendered:.300}"
    );
    assert_eq!(report.diagnostics.0.len(), 1, "{rendered:.500}");
}

#[test]
fn reasonable_apply_composition_stays_clean_and_evaluates_flat() {
    // A max-depth-legal linear chain compiles and evaluates on a small
    // stack: `apply` is inlined at lower time (no runtime recursion
    // into applied policies), so evaluation walks a statically bounded
    // guard tree.
    let src = apply_chain(8, 1);
    let report = check_on_small_stack(src.clone());
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || {
            let mut store = SetStore::new();
            let chain = compile_rpol(&src, &mut store).expect("within bounds");
            assert_eq!(chain.evaluate(&absent_ctx()).action, PolicyAction::Permit);
        })
        .expect("spawn")
        .join()
        .expect("bounded compile + flat evaluation must not overflow");
}

#[test]
fn extended_literals_round_trip_on_wire_and_match_the_same_octets() {
    use rustbgpd_wire::attribute::{decode_path_attributes, encode_path_attributes};

    for (literal, raw) in [
        ("LB:65000:125000000", 0x4004_fde8_4cee_6b28_u64),
        ("LB:0:0", 0x4004_0000_0000_0000),
        // Halfway between consecutive binary32 values: round to even in both directions.
        ("LB:1:16777217", 0x4004_0001_4b80_0000),
        ("LB:1:16777219", 0x4004_0001_4b80_0002),
        ("LB:65535:18446744073709551615", 0x4004_ffff_5f80_0000),
        ("COLOR:100", 0x030b_0000_0000_0064),
        ("COLOR:4294967295", 0x030b_0000_ffff_ffff),
        ("0x8899AAbbCCddEEff", 0x8899_aabb_ccdd_eeff),
    ] {
        let source = format!(
            "policy p {{ term hit {{ if route.ext-communities has {literal} {{ remove ext-community {literal}; accept }} }} term miss {{ add ext-community {literal}; accept }} }}"
        );
        let chain = compile_ok(&source);
        let mut attrs = vec![];
        crate::engine::apply_modifications(
            &mut attrs,
            &chain.evaluate(&absent_ctx()).modifications,
        );
        let mut bytes = vec![];
        encode_path_attributes(&attrs, &mut bytes, true, false).unwrap();
        assert_eq!(&bytes[3..], &raw.to_be_bytes(), "{literal}");
        let mut decoded = decode_path_attributes(&bytes, true, &[]).unwrap();
        assert_eq!(decoded, attrs);
        let hit = chain.evaluate(&RouteContext {
            extended_communities: decoded[0].extended_communities().unwrap(),
            ..absent_ctx()
        });
        crate::engine::apply_modifications(&mut decoded, &hit.modifications);
        assert!(decoded.is_empty(), "{literal}");
    }
}

#[test]
fn extended_literals_reject_overflow_wrong_lengths_and_patterns() {
    for (text, reason) in [
        ("LB:65536:1", "AS_TRANS (23456)"),
        ("LB:1:18446744073709551616", "u64"),
        ("COLOR:4294967296", "u32"),
        ("0x0123456789abcde", "16 hex digits"),
        ("0x0123456789abcdef0", "16 hex digits"),
    ] {
        let (_, message) = diagnostics_of(&format!("community-set s {{ {text} }}"));
        assert!(message.contains(reason), "{message}");
    }
    for text in [
        "LB:1:*",
        "LB:1:-1",
        "LB:1:1.5",
        "COLOR:*",
        "0x0123456789abcdefz",
        "EXT:0123456789abcdef",
    ] {
        diagnostics_of(&format!("community-set s {{ {text} }}"));
    }
}

#[test]
fn extended_literals_fmt_and_explain_keep_exact_guards() {
    let source = "community-set tags{COLOR:100,LB:65000:16777217}\n\
        policy p{term t{if route.ext-communities in tags && route.ext-communities has COLOR:100 && route.ext-communities has 0x02020000fde80001 {accept}}term rest{reject}}";
    let formatted = super::format_rpol(source).unwrap();
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
    let hex = formatted
        .replace("COLOR:100", "0x030b000000000064")
        .replace("LB:65000:16777217", "0x4004fde84b800000");
    let compiled = compile_ok(source);
    assert_eq!(compiled, compile_ok(&formatted));
    assert_eq!(compiled, compile_ok(&super::format_rpol(&hex).unwrap()));
    let chain = crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".into(),
        Arc::new(compiled),
    )]);
    let values =
        [0x030b_0000_0000_0064, 0x0202_0000_fde8_0001].map(rustbgpd_wire::ExtendedCommunity::new);
    let trace = crate::explain_chain_statements(
        Some(&chain),
        &RouteContext {
            extended_communities: &values,
            ..absent_ctx()
        },
    );
    assert_eq!(trace.action, PolicyAction::Permit);
    let terms = trace.steps[0].term_traces.join("\n");
    for guard in ["has 0x030b000000000064", "has 0x02020000fde80001"] {
        assert!(terms.contains(guard), "{terms}");
    }
}

#[test]
fn extended_literals_scrub_only_selected_values() {
    let source = r"
community-set remove-tags { RT:65000:*, LB:1:0, COLOR:100 }
community-set allow { 0x0002fde800000001 }
policy scrub { term t { remove ext-community in remove-tags; remove community *; accept } }
policy keep { term t { remove ext-community not in allow; accept } }
test exact {
    route { ext-communities [LB:1:0, 0x0004000100000000, COLOR:100, 0x030b000100000064, RT:65000:1, RT:65001:1] }
    expect scrub == accept with only removes ext-community LB:1:0, removes ext-community COLOR:100,
        removes ext-community RT:65000:1, not removed ext-community 0x0004000100000000,
        not removed ext-community 0x030b000100000064
    expect keep == accept with only removes ext-community RT:65001:1
}";
    let report = run_rpol_tests(source).expect("compiles");
    assert!(report.all_passed(), "{:?}", report.failures);
}

// ── RFC 8097 origin-validation-state well-known names (OV_*) ──────

#[test]
fn ov_names_match_add_remove_and_evaluate() {
    use rustbgpd_wire::ExtendedCommunity;

    let chain = compile_ok(
        r"policy ov {
             term drop-invalid { if route.ext-communities has OV_INVALID { reject } }
             term tag {
                 add ext-community OV_VALID;
                 remove ext-community OV_NOT_FOUND;
                 accept
             }
         }",
    );
    let TermAction::Permit(mods) = &chain.policies[0].terms[1].action else {
        panic!("expected permit")
    };
    assert_eq!(
        mods.extended_communities_add,
        vec![ExtendedCommunity::ORIGIN_VALIDATION_VALID]
    );
    assert_eq!(
        mods.extended_communities_remove,
        vec![ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND]
    );

    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let invalid_ecs = [ExtendedCommunity::ORIGIN_VALIDATION_INVALID];
    assert_eq!(
        chain
            .evaluate(&RouteContext {
                extended_communities: &invalid_ecs,
                ..base
            })
            .action,
        PolicyAction::Deny
    );
    // Exact raw-value match: a different OV state does not trip it.
    let valid_ecs = [ExtendedCommunity::ORIGIN_VALIDATION_VALID];
    assert_eq!(
        chain
            .evaluate(&RouteContext {
                extended_communities: &valid_ecs,
                ..base
            })
            .action,
        PolicyAction::Permit
    );
}

#[test]
fn ov_names_in_test_fixtures_and_with_assertions() {
    // End-to-end tag-on-import + match through the in-language runner:
    // one policy tags, a second matches what the first added.
    let source = r"
policy tag-ov { term tag { add ext-community OV_INVALID; accept } }
policy drop-ov-invalid {
    term drop { if route.ext-communities has OV_INVALID { reject } }
    term rest { accept }
}

test tagging-asserts-the-added-ov-state {
    route { prefix 10.0.0.0/24 }
    expect tag-ov == accept with ext-community OV_INVALID
}

test tagged-route-is-dropped-on-rematch {
    route { prefix 10.0.0.0/24; ext-communities [OV_INVALID] }
    expect drop-ov-invalid == reject
}

test untagged-route-passes {
    route { prefix 10.0.0.0/24; ext-communities [OV_VALID, RT:65001:100] }
    expect drop-ov-invalid == accept
}
";
    let report = run_rpol_tests(source).expect("compiles");
    assert!(report.all_passed(), "{:?}", report.failures);
}

#[test]
fn address_membership_matches_only_host_lengths_and_preserves_address_family() {
    for field in ["route.next-hop", "peer.address"] {
        for (member, address, matches) in [
            ("10.0.0.0/8 le 32", "10.1.2.3", true),
            ("10.0.0.0/8", "10.0.0.0", false),
            ("10.0.0.0/8 le 31", "10.1.2.3", false),
            ("10.1.2.3/32", "10.1.2.3", true),
            ("10.0.0.0/8 le 32", "11.1.2.3", false),
            ("10.0.0.0/8 le 32", "::ffff:10.1.2.3", false),
            ("::ffff:0:0/96 ge 128", "::ffff:10.1.2.3", true),
            ("2001:db8::/32 ge 64 le 128", "2001:db8::12", true),
            ("2001:db8::/32 le 127", "2001:db8::12", false),
            ("fe80::/10 le 128", "fe80::2", true),
            ("::/0 le 128", "10.1.2.3", false),
            ("0.0.0.0/0 le 32", "2001:db8::1", false),
        ] {
            let chain = compile_ok(&format!(
                "prefix-set hosts {{ {member} }} policy p {{ term t {{ if {field} in hosts {{ reject }} }} }}"
            ));
            let mut ctx = absent_ctx();
            if field == "peer.address" {
                ctx.peer_address = Some(address.parse().unwrap());
            } else {
                ctx.next_hop = Some(address.parse().unwrap());
            }
            assert_eq!(
                chain.evaluate(&ctx).action == PolicyAction::Deny,
                matches,
                "{field}: {address} in {member}"
            );
        }
        let (_, text) = diagnostics_of(&format!(
            "asn-set bad {{ 123 }} policy p {{ term t {{ if {field} in bad {{ reject }} }} }}"
        ));
        assert!(
            text.contains(&format!("`{field} in` needs a prefix-set")),
            "{text}"
        );
    }
}

#[test]
fn address_membership_explains_counts_and_negates_an_absent_operand() {
    use crate::engine::explain::explain_chain_statements;
    let source = "prefix-set clients { 192.0.2.0/24 le 32 }
        policy p { term block { if peer.address in clients && !(route.next-hop in clients) { reject } } }";
    let formatted = super::format_rpol(source).unwrap();
    let compiled = compile_ok(&formatted);
    let mut ctx = absent_ctx();
    ctx.prefix = Some(v4(192, 0, 2, 0, 24));
    assert_eq!(compiled.evaluate(&ctx).action, PolicyAction::Permit);
    ctx.peer_address = Some("192.0.2.9".parse().unwrap());
    let mut hits = compiled.zero_term_hits();
    assert_eq!(
        compiled.evaluate_recording_hits(&ctx, &mut hits).action,
        PolicyAction::Deny
    );
    assert_eq!(hits, vec![vec![1]]);
    let chain = crate::engine::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".into(),
        Arc::new(compiled),
    )]);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    let guard = &trace.steps[0].matched_conditions[0];
    for part in [
        "peer.address in clients",
        "peer.address=192.0.2.9",
        "route.next-hop in clients",
        "route.next-hop=absent",
    ] {
        assert!(guard.contains(part), "{guard}");
    }
    ctx.next_hop = ctx.peer_address;
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
}

#[test]
fn address_membership_tracks_the_same_surviving_peer_reads_as_equality() {
    for guard in ["peer.address in hosts", "peer.address == 192.0.2.1"] {
        let file = RpolFile::parse(&format!(
            "prefix-set hosts {{ 192.0.2.1/32 }}
            asn-set known {{ 64500 }}
            policy unused {{ term t {{ if {guard} {{ reject }} }} }}
            policy plain {{ term t {{ if route.next-hop in hosts {{ reject }} }} }}
            policy folded(n: u32) {{ term t {{ if n in known || {guard} {{ reject }} }} }}"
        ))
        .unwrap();
        let mut store = SetStore::new();
        let mut reads = |name, args: &[u32]| {
            file.compile_policy(name, args, &mut store)
                .unwrap()
                .requires_peer_context()
        };
        assert!(!reads("plain", &[]));
        assert!(reads("unused", &[]));
        // The parameter probe folds, not the enclosing OR. Both reads
        // still exist in the compiled guard, even on a short circuit.
        assert!(reads("folded", &[64500]));
        assert!(reads("folded", &[64501]));
    }
}

#[test]
fn link_local_peer_address_literals_are_not_unscoped_selectors() {
    for op in ["==", "!="] {
        let (_, rendered) = diagnostics_of(&format!(
            "policy p {{ term t {{ if peer.address {op} febf::1 {{ accept }} }} }}"
        ));
        for text in ["febf::1", "peer_groups", "remote_asns"] {
            assert!(rendered.contains(text), "{rendered}");
        }
    }
}

#[test]
fn link_local_peer_address_arguments_inherit_the_comparison_constraint() {
    let source = "
        policy checkPeer(addr: ip) { term t { if peer.address == addr { accept } } }
        policy forward(addr: ip) { term t { apply checkPeer(addr); accept } }
        policy edge { term t { apply forward(fe80::1); accept } }
    ";
    let (_, rendered) = diagnostics_of(source);
    assert!(
        rendered.contains("peer_groups") && rendered.contains("remote_asns"),
        "{rendered}"
    );

    // The very same parameter is legal when it is only a next hop.
    compile_rpol(
        &source.replace("peer.address", "route.next-hop"),
        &mut SetStore::new(),
    )
    .unwrap();
}

// ── strict next-hop (`route.next-hop == peer.address`) ────────────

#[test]
fn strict_next_hop_lowers_and_evaluates_both_ways() {
    let chain = compile_ok(
        "policy strict-nh {
             term ok { if route.next-hop == peer.address { accept } }
             term rest { reject }
         }",
    );
    assert_eq!(chain.policies[0].terms[0].guard, MatchExpr::NextHopEqPeer);
    assert!(
        chain.requires_peer_context(),
        "strict next-hop reads peer identity — must disqualify grouping"
    );

    let peer = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let matching = RouteContext {
        next_hop: Some(peer),
        peer_address: Some(peer),
        ..base
    };
    assert_eq!(chain.evaluate(&matching).action, PolicyAction::Permit);
    let mismatched = RouteContext {
        next_hop: Some(std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        peer_address: Some(peer),
        ..base
    };
    assert_eq!(chain.evaluate(&mismatched).action, PolicyAction::Deny);
    // Unknown next-hop never matches (both sides must be known).
    let unknown = RouteContext {
        next_hop: None,
        peer_address: Some(peer),
        ..base
    };
    assert_eq!(chain.evaluate(&unknown).action, PolicyAction::Deny);
}

#[test]
fn strict_next_hop_negated_form() {
    let chain = compile_ok(
        "policy not-self {
             term reroute { if route.next-hop != peer.address { reject } }
             term rest { accept }
         }",
    );
    // `!=` lowers to a dedicated Ne node (not `Not(NextHopEqPeer)`) so
    // that an absent next-hop matches neither `==` nor `!=` (LAN-209).
    assert_eq!(chain.policies[0].terms[0].guard, MatchExpr::NextHopNePeer);
    assert!(
        chain.requires_peer_context(),
        "strict next-hop `!=` still reads peer identity"
    );
    let peer = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let matching = RouteContext {
        next_hop: Some(peer),
        peer_address: Some(peer),
        ..base
    };
    assert_eq!(chain.evaluate(&matching).action, PolicyAction::Permit);
    let mismatched = RouteContext {
        next_hop: Some(std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        peer_address: Some(peer),
        ..base
    };
    assert_eq!(chain.evaluate(&mismatched).action, PolicyAction::Deny);
    // LAN-209: an absent next-hop must NOT match `!=` — the `reroute`
    // term must not fire, so the route falls through to `accept`.
    let absent = RouteContext {
        next_hop: None,
        peer_address: Some(peer),
        ..base
    };
    assert_eq!(
        chain.evaluate(&absent).action,
        PolicyAction::Permit,
        "absent next-hop must not match `route.next-hop != peer.address`"
    );
}

#[test]
fn next_hop_ne_literal_absent_does_not_match() {
    // LAN-209: `route.next-hop != <ip>` must never match when the
    // next-hop attribute is absent (mirroring `==`), rather than
    // matching via `Not(NextHopEq)`.
    let chain = compile_ok(
        "policy drop-non-blackhole {
             term reject-others { if route.next-hop != 192.0.2.1 { reject } }
             term rest { accept }
         }",
    );
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::NextHopNe(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    // Present and differing → matches → reject.
    let differing = RouteContext {
        next_hop: Some(std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        next_hop: Some(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    let absent = RouteContext {
        next_hop: None,
        ..base
    };
    assert_eq!(
        chain.evaluate(&absent).action,
        PolicyAction::Permit,
        "absent next-hop must not match `route.next-hop != <ip>`"
    );
}

#[test]
fn strict_next_hop_rejects_other_field_comparisons() {
    // The one legal field-vs-field pair is next-hop vs peer.address.
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.next-hop == peer.asn { accept } } }");
    assert!(
        rendered.contains("only `peer.address` is allowed here"),
        "{rendered}"
    );
    // Field references are not valid operands for other fields.
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.local-pref == peer.address { accept } } }");
    assert!(rendered.contains("field reference"), "{rendered}");
    // And peer.address still only compares against an IP literal.
    let (_, rendered) =
        diagnostics_of("policy p { term t { if peer.address == route.next-hop { accept } } }");
    assert!(rendered.contains("field reference"), "{rendered}");
}

#[test]
fn evpn_route_type_enforces_supported_range() {
    // Supported types compile; fixture inputs still retain their u8 range.
    for t in 1..=6 {
        compile_ok(&format!(
            "policy p {{ term t {{ if route.evpn-route-type == {t} {{ accept }} }} }}"
        ));
    }
    // 0 and 7-255 can never match a real route and are rejected
    // as dead policies rather than silently never firing.
    for t in [0u32, 7, 255, 256] {
        let (_, rendered) = diagnostics_of(&format!(
            "policy p {{ term t {{ if route.evpn-route-type == {t} {{ accept }} }} }}"
        ));
        assert!(
            rendered.contains("out of range"),
            "evpn-route-type {t} must be rejected, got: {rendered}"
        );
    }
}

/// A route context with every optional attribute absent — the shape a
/// BGP-LS / RTC / non-EVPN NLRI presents to a policy.
fn absent_ctx() -> RouteContext<'static> {
    RouteContext {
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

/// Compile `if route.<expr> { reject }` guarded by `everything-else:
/// accept`, so a matching guard yields `Deny` and a non-matching one
/// falls through to `Permit`.
fn reject_if(guard: &str) -> crate::ir::CompiledChain {
    compile_ok(&format!(
        "policy guard {{ term t {{ if {guard} {{ reject }} }} term rest {{ accept }} }}"
    ))
}

/// LAN-209 class guard: for EVERY structurally-absent route attribute
/// that supports `==`/`!=`, an absent attribute must match **neither**
/// operator (mirroring the next-hop fix). This fails loudly if any
/// field's `!=` ever lowers back to `Not(<X>Eq)` (which matches on
/// absent) — a future comparable field cannot silently reintroduce the
/// bug without tripping this table.
///
/// `local-pref`/`med` are deliberately excluded: they carry RFC 4271
/// implicit defaults (100/0), so their "absent" is a real value that
/// legitimately compares — they are not part of the absent-`!=` class.
#[test]
fn absent_route_attribute_matches_neither_eq_nor_ne() {
    // (field expression, a literal it compares against)
    let fields = [
        ("route.next-hop", "192.0.2.1"),
        ("route.prefix", "10.0.0.0/24"),
        ("route.route-type", "external"),
        ("route.evpn-route-type", "3"),
        ("route.family", "evpn"),
        ("peer.address", "192.0.2.1"),
        ("peer.asn", "65010"),
        ("peer.group", "\"leaf\""),
        ("route.origin-as", "64500"),
    ];
    let absent = absent_ctx();
    for (field, literal) in fields {
        for op in ["==", "!="] {
            let chain = reject_if(&format!("{field} {op} {literal}"));
            assert_eq!(
                chain.evaluate(&absent).action,
                PolicyAction::Permit,
                "absent `{field}` must not match `{field} {op} {literal}`"
            );
        }
        let negated = reject_if(&format!("!({field} == {literal})"));
        let (result, evaluation) = negated.evaluate_with_attribution(&absent);
        assert_eq!(result.action, PolicyAction::Deny, "explicit ! for {field}");
        assert!(
            evaluation.eval_error.is_none(),
            "Boolean negation is a match"
        );
    }
}

#[test]
fn evpn_route_type_ne_absent_does_not_match() {
    // A non-EVPN route (absent evpn-route-type) must match neither `==`
    // nor `!=` — `Not(EvpnRouteTypeIs)` used to match every such route.
    let chain = reject_if("route.evpn-route-type != 3");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::EvpnRouteTypeNe(3)
    );
    let base = absent_ctx();
    // Present and differing → matches → reject.
    let differing = RouteContext {
        evpn_route_type: Some(2),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        evpn_route_type: Some(3),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "absent evpn-route-type must not match `!= 3`"
    );
}

#[test]
fn prefix_ne_absent_does_not_match() {
    // A prefixless route (BGP-LS / RTC NLRIs) must match neither `==`
    // nor `!=` — `Not(PrefixEq)` used to match every prefixless route.
    let chain = reject_if("route.prefix != 10.0.0.0/24");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::PrefixNe {
            prefix: v4(10, 0, 0, 0, 24),
            ge: None,
            le: None,
        }
    );
    let base = absent_ctx();
    // Present and differing → matches → reject.
    let differing = RouteContext {
        prefix: Some(v4(198, 51, 100, 0, 24)),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        prefix: Some(v4(10, 0, 0, 0, 24)),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "absent prefix must not match `!= 10.0.0.0/24`"
    );
}

#[test]
fn route_type_ne_absent_does_not_match() {
    // A route with no source class must match neither `==` nor `!=` —
    // `Not(RouteTypeIs)` used to match when the route-type was absent.
    let chain = reject_if("route.route-type != external");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::RouteTypeNe(crate::engine::RouteType::External)
    );
    let base = absent_ctx();
    // Present and differing → matches → reject.
    let differing = RouteContext {
        route_type: Some(crate::engine::RouteType::Local),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        route_type: Some(crate::engine::RouteType::External),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "absent route-type must not match `!= external`"
    );
}

#[test]
fn peer_address_ne_absent_does_not_match() {
    // A route evaluated without peer identity must match neither `==`
    // nor `!=` — `Not(NeighborIn)` used to match when the peer address
    // was absent (LAN-895).
    let chain = reject_if("peer.address != 192.0.2.1");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::NeighborNe(
            crate::engine::NeighborSetMatch {
                addresses: vec!["192.0.2.1".parse().unwrap()],
                ..Default::default()
            }
            .into()
        )
    );
    let base = absent_ctx();
    // Present and differing → matches → reject.
    let differing = RouteContext {
        peer_address: Some("198.51.100.7".parse().unwrap()),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        peer_address: Some("192.0.2.1".parse().unwrap()),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "absent peer address must not match `peer.address != 192.0.2.1`"
    );
}

#[test]
fn peer_asn_ne_absent_does_not_match() {
    // An unknown peer ASN must match neither `==` nor `!=` —
    // `Not(NeighborIn)` used to match when it was absent (LAN-895).
    let chain = reject_if("peer.asn != 65010");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::NeighborNe(
            crate::engine::NeighborSetMatch {
                remote_asns: vec![65010],
                ..Default::default()
            }
            .into()
        )
    );
    let base = absent_ctx();
    // Present and differing → matches → reject.
    let differing = RouteContext {
        peer_asn: Some(65020),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        peer_asn: Some(65010),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "absent peer ASN must not match `peer.asn != 65010`"
    );
}

#[test]
fn peer_group_ne_absent_does_not_match() {
    // An ungrouped peer (peer_group None — the routine live case) must
    // match neither `==` nor `!=` — `Not(NeighborIn)` used to match
    // every ungrouped peer (LAN-895).
    let chain = reject_if(r#"peer.group != "leaf""#);
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::NeighborNe(
            crate::engine::NeighborSetMatch {
                peer_groups: vec!["leaf".to_string()],
                ..Default::default()
            }
            .into()
        )
    );
    let base = absent_ctx();
    // Present and differing → matches → reject.
    let differing = RouteContext {
        peer_group: Some("spine"),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    // Present and equal → no match → accept.
    let equal = RouteContext {
        peer_group: Some("leaf"),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    // Absent → must NOT match → accept (this was the bug).
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "ungrouped peer must not match `peer.group != \"leaf\"`"
    );
}

#[test]
fn peer_ne_still_requires_peer_context() {
    // The dedicated Ne node reads peer identity exactly like
    // `NeighborIn`, so it must keep disqualifying peers from
    // update-group sharing.
    for guard in [
        "peer.address != 192.0.2.1",
        "peer.asn != 65010",
        r#"peer.group != "leaf""#,
    ] {
        let chain = reject_if(guard);
        assert!(
            chain.requires_peer_context(),
            "`{guard}` must require peer context"
        );
    }
}

// ── asn-sets and origin-as predicates (LAN-249) ────────────────────

const ASN_SET_EXAMPLE: &str = r"
asn-set customers { 64500, 64501, 64502, 64500 }

policy origin-filter {
    term customer-origins {
        if route.origin-as in customers { accept }
    }
    term rest { reject }
}

policy peer-filter {
    term customer-peers {
        if peer.asn in customers { accept }
    }
    term rest { reject }
}

policy exact-origin {
    term hit { if route.origin-as == 64500 { accept } }
    term not-hit { if route.origin-as != 64500 { reject } }
}
";

#[test]
fn asn_set_lowers_to_indexed_set() {
    let chain = compile_ok(ASN_SET_EXAMPLE);
    assert_eq!(chain.asn_sets.len(), 1);
    // Duplicates canonicalized away; members sorted.
    assert_eq!(chain.asn_sets[0].asns(), &[64500, 64501, 64502]);
    assert_eq!(chain.asn_set_names, vec![Some("customers".to_string())]);
    let origin_filter = &chain.policies[0];
    assert_eq!(
        origin_filter.terms[0].guard,
        MatchExpr::OriginAsInSet(SetId(0))
    );
    let peer_filter = &chain.policies[1];
    assert_eq!(peer_filter.terms[0].guard, MatchExpr::PeerAsInSet(SetId(0)));
    let exact = &chain.policies[2];
    assert_eq!(exact.terms[0].guard, MatchExpr::OriginAsEq(64500));
    assert_eq!(exact.terms[1].guard, MatchExpr::OriginAsNe(64500));
    // peer.asn membership reads peer identity; origin-as does not.
    assert!(chain.requires_peer_context());
}

/// Absent origin (empty or AS_SET-only path) matches neither `in` nor
/// `==` nor `!=` — three-valued, mirroring the other absent-attribute
/// predicates.
#[test]
fn origin_as_predicates_evaluate_three_valued() {
    let chain = compile_ok(ASN_SET_EXAMPLE);
    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let eval = |policy: usize, ctx: &RouteContext<'_>| {
        let single = crate::ir::CompiledChain {
            policies: vec![chain.policies[policy].clone()],
            ..chain.clone()
        };
        single.evaluate(ctx).action
    };

    // origin-filter: member accepts, non-member rejects, absent rejects.
    let member = RouteContext {
        origin_asn: Some(64501),
        ..base
    };
    let non_member = RouteContext {
        origin_asn: Some(65000),
        ..base
    };
    assert_eq!(eval(0, &member), PolicyAction::Permit);
    assert_eq!(eval(0, &non_member), PolicyAction::Deny);
    assert_eq!(
        eval(0, &base),
        PolicyAction::Deny,
        "absent origin: no match"
    );

    // peer-filter: same probe against peer.asn.
    let peer_member = RouteContext {
        peer_asn: Some(64502),
        ..base
    };
    let peer_non_member = RouteContext {
        peer_asn: Some(65000),
        ..base
    };
    assert_eq!(eval(1, &peer_member), PolicyAction::Permit);
    assert_eq!(eval(1, &peer_non_member), PolicyAction::Deny);
    assert_eq!(eval(1, &base), PolicyAction::Deny, "unknown peer ASN");

    // exact-origin: == hits only 64500; != hits any other present
    // origin; an absent origin matches neither and falls through to
    // the default permit.
    let exact_hit = RouteContext {
        origin_asn: Some(64500),
        ..base
    };
    let exact_other = RouteContext {
        origin_asn: Some(64501),
        ..base
    };
    assert_eq!(eval(2, &exact_hit), PolicyAction::Permit);
    assert_eq!(eval(2, &exact_other), PolicyAction::Deny, "`!=` rejects");
    assert_eq!(
        eval(2, &base),
        PolicyAction::Permit,
        "absent origin matches neither == nor != and falls through"
    );
}

#[test]
fn asn_set_diagnostics() {
    // Unknown set name suggests the near-miss.
    let (_, rendered) = diagnostics_of(
        "asn-set customers { 64500 }
         policy p { term t { if route.origin-as in customer { accept } } }",
    );
    assert!(rendered.contains("unknown asn-set"), "{rendered}");
    assert!(rendered.contains("did you mean `customers`?"), "{rendered}");

    // Wrong set kind gets a targeted note.
    let (_, rendered) = diagnostics_of(
        "prefix-set nets { 10.0.0.0/8 }
         policy p { term t { if peer.asn in nets { accept } } }",
    );
    assert!(
        rendered.contains("`nets` is a prefix-set; ASN membership needs an asn-set"),
        "{rendered}"
    );

    // LAN-2794: an ASN orders against an integer (private-range checks),
    // but not against a runtime u32 value.
    compile_ok(
        "policy p { term t { if route.origin-as >= 64512 && route.origin-as <= 65534 { accept } } }",
    );
    let (_, rendered) = diagnostics_of(
        "policy p { term t { let m = route.med; if route.origin-as >= m { accept } } }",
    );
    assert!(
        rendered.contains("an ASN compared with a u32 value"),
        "{rendered}"
    );

    // Out-of-range ASN literals are rejected at parse.
    let (_, rendered) = diagnostics_of("asn-set wide { 5000000000 }");
    assert!(rendered.contains("does not fit in u32"), "{rendered}");

    // Duplicate set names are rejected.
    let (_, rendered) = diagnostics_of("asn-set a { 1 }\nasn-set a { 2 }");
    assert!(rendered.contains("duplicate asn-set `a`"), "{rendered}");

    // `in` on a field with no set kind names all three.
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.med in something { accept } } }");
    assert!(rendered.contains("asn-sets"), "{rendered}");
}

// ── route.family (LAN-295) ──────────────────────────────────────────

/// Every supported family spelling lowers to its typed IR value and
/// evaluates strictly: `==` matches exactly its own family and nothing
/// else (families are typed knowledge — never classified from the
/// context's prefix).
#[test]
fn family_eq_pins_every_supported_family() {
    use crate::engine::RouteFamily;

    let families = [
        ("ipv4-unicast", RouteFamily::Ipv4Unicast),
        ("ipv6-unicast", RouteFamily::Ipv6Unicast),
        ("ipv4-labeled-unicast", RouteFamily::Ipv4LabeledUnicast),
        ("ipv6-labeled-unicast", RouteFamily::Ipv6LabeledUnicast),
        ("vpnv4", RouteFamily::Vpnv4),
        ("vpnv6", RouteFamily::Vpnv6),
        ("ipv4-flowspec", RouteFamily::Ipv4Flowspec),
        ("ipv6-flowspec", RouteFamily::Ipv6Flowspec),
        ("vpnv4-flowspec", RouteFamily::Vpnv4Flowspec),
        ("vpnv6-flowspec", RouteFamily::Vpnv6Flowspec),
        ("evpn", RouteFamily::Evpn),
        ("rtc", RouteFamily::RtConstrain),
        ("bgp-ls", RouteFamily::BgpLs),
        ("bgp-ls-vpn", RouteFamily::BgpLsVpn),
    ];
    let base = absent_ctx();
    for (spelling, family) in families {
        let chain = reject_if(&format!("route.family == {spelling}"));
        assert_eq!(
            chain.policies[0].terms[0].guard,
            MatchExpr::FamilyIs(family),
            "`{spelling}` lowers to its typed value"
        );
        for (other_spelling, other) in families {
            let ctx = RouteContext {
                family: Some(other),
                ..base
            };
            let expect = if other == family {
                PolicyAction::Deny
            } else {
                PolicyAction::Permit
            };
            assert_eq!(
                chain.evaluate(&ctx).action,
                expect,
                "family {other_spelling} vs `route.family == {spelling}`"
            );
        }
    }
}

#[test]
fn family_vpn_flowspec_maps_both_wire_families() {
    use crate::engine::RouteFamily;
    use rustbgpd_wire::{Afi, Safi};

    assert_eq!(
        RouteFamily::from_afi_safi(Afi::Ipv4, Safi::FlowSpecVpn),
        Some(RouteFamily::Vpnv4Flowspec)
    );
    assert_eq!(
        RouteFamily::from_afi_safi(Afi::Ipv6, Safi::FlowSpecVpn),
        Some(RouteFamily::Vpnv6Flowspec)
    );
    assert_eq!(RouteFamily::Vpnv4Flowspec.as_str(), "vpnv4-flowspec");
    assert_eq!(RouteFamily::Vpnv6Flowspec.as_str(), "vpnv6-flowspec");
    assert!(!RouteFamily::Vpnv4Flowspec.carries_labels());
    assert!(!RouteFamily::Vpnv6Flowspec.carries_labels());
}

#[test]
fn family_ne_absent_does_not_match() {
    // A context without typed family knowledge must match neither `==`
    // nor `!=` (the LAN-209 absent class).
    let chain = reject_if("route.family != evpn");
    assert_eq!(
        chain.policies[0].terms[0].guard,
        MatchExpr::FamilyNe(crate::engine::RouteFamily::Evpn)
    );
    let base = absent_ctx();
    let differing = RouteContext {
        family: Some(crate::engine::RouteFamily::Ipv4Unicast),
        ..base
    };
    assert_eq!(chain.evaluate(&differing).action, PolicyAction::Deny);
    let equal = RouteContext {
        family: Some(crate::engine::RouteFamily::Evpn),
        ..base
    };
    assert_eq!(chain.evaluate(&equal).action, PolicyAction::Permit);
    assert_eq!(
        chain.evaluate(&base).action,
        PolicyAction::Permit,
        "absent family must not match `!= evpn`"
    );
}

/// The honest-context rule (ADR-0077): the family is typed knowledge,
/// never inferred from prefix shape. A context carrying an IPv4 prefix
/// but no typed family matches no family predicate; one carrying an
/// IPv4 prefix with typed FlowSpec-v6 knowledge matches `ipv6-flowspec`
/// (families whose policy prefix is a v4 destination component still
/// classify by their typed family, not the prefix).
#[test]
fn family_is_never_classified_from_prefix_shape() {
    use crate::engine::RouteFamily;

    let v4_prefix_no_family = RouteContext {
        prefix: Some(v4(10, 0, 0, 0, 24)),
        ..absent_ctx()
    };
    for guard in ["route.family == ipv4-unicast", "route.family != evpn"] {
        let chain = reject_if(guard);
        assert_eq!(
            chain.evaluate(&v4_prefix_no_family).action,
            PolicyAction::Permit,
            "a v4 prefix without typed family knowledge must not match `{guard}`"
        );
    }

    let v4_prefix_v6_flowspec = RouteContext {
        prefix: Some(v4(10, 0, 0, 0, 24)),
        family: Some(RouteFamily::Ipv6Flowspec),
        ..absent_ctx()
    };
    let chain = reject_if("route.family == ipv6-flowspec");
    assert_eq!(
        chain.evaluate(&v4_prefix_v6_flowspec).action,
        PolicyAction::Deny,
        "typed family wins regardless of the policy prefix's shape"
    );
    let chain = reject_if("route.family == ipv4-unicast");
    assert_eq!(
        chain.evaluate(&v4_prefix_v6_flowspec).action,
        PolicyAction::Permit,
        "the v4 prefix must not classify the route as ipv4-unicast"
    );
}

/// Family predicates are route-context-only: they never disqualify a
/// peer from update-group sharing the way peer-dependent predicates do
/// (`requires_peer_context` drives the update-group fingerprint).
#[test]
fn family_predicates_do_not_require_peer_context() {
    let family_chain = compile_ok(
        "policy fam {
            term v4-only { if route.family != ipv4-unicast { reject } }
            term rest { accept }
        }",
    );
    assert!(!family_chain.requires_peer_context());

    // Control: a genuinely peer-dependent chain still trips the flag.
    let peer_chain = compile_ok(
        "policy peered {
            term nh { if route.next-hop == peer.address { reject } }
            term rest { accept }
        }",
    );
    assert!(peer_chain.requires_peer_context());
}

#[test]
fn family_rejects_ordering_unknown_member_and_wrong_type() {
    let (diags, rendered) =
        diagnostics_of("policy p { term t { if route.family >= ipv4-unicast { accept } } }");
    assert_eq!(diags.len(), 1, "{rendered}");
    assert!(
        rendered.contains("supports only `==` and `!=`"),
        "{rendered}"
    );

    // ASN literals are u32 — no 16-bit truncation, out-of-range rejected.
    let (_, rendered) = diagnostics_of("asn-set wide { 5000000000 }");
    assert!(rendered.contains("does not fit in u32"), "{rendered}");

    // Duplicate set names are rejected.
    let (_, rendered) = diagnostics_of("asn-set a { 1 }\nasn-set a { 2 }");
    assert!(rendered.contains("duplicate asn-set `a`"), "{rendered}");

    // `in` on a field with no set kind names all three.
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.med in something { accept } } }");
    assert!(rendered.contains("asn-sets"), "{rendered}");
}

/// 4-byte ASNs are first-class set members and comparison operands.
#[test]
fn four_byte_asns_compile_and_match() {
    let chain = compile_ok(
        "asn-set wide { 4200000001, 64500 }
         policy p {
             term hit { if route.origin-as in wide { accept } }
             term rest { reject }
         }",
    );
    let base = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let wide = RouteContext {
        origin_asn: Some(4_200_000_001),
        ..base
    };
    assert_eq!(chain.evaluate(&wide).action, PolicyAction::Permit);
    assert_eq!(chain.evaluate(&base).action, PolicyAction::Deny);
}

/// The in-language test runner derives the fixture origin from the
/// `as-path` string exactly like `AsPath::origin_asn` on the typed
/// path: last ASN of the rightmost non-empty `AS_SEQUENCE`; `AS_SET`
/// members (`{...}`) never contribute; empty/AS_SET-only paths have
/// no origin and match nothing.
#[test]
fn fixture_origin_derives_from_as_path_string() {
    let source = r#"
asn-set customers { 64500, 64501 }

policy origin-filter {
    term customer-origins {
        if route.origin-as in customers { accept }
    }
    term rest { reject }
}

test sequence-origin-matches {
    route { prefix 10.0.0.0/24; as-path "65010 64500" }
    expect origin-filter == accept
}

test aggregated-path-uses-sequence-tail {
    route { prefix 10.0.0.0/24; as-path "64501 {64999 65000}" }
    expect origin-filter == accept
}

test as-set-only-path-has-no-origin {
    route { prefix 10.0.0.0/24; as-path "{64500 64501}" }
    expect origin-filter == reject
}

test empty-path-has-no-origin {
    route { prefix 10.0.0.0/24 }
    expect origin-filter == reject
}

test non-member-origin-rejected {
    route { prefix 10.0.0.0/24; as-path "64500 65010" }
    expect origin-filter == reject
}
"#;
    let report = run_rpol_tests(source).expect("compiles");
    assert_eq!(report.total, 5);
    assert!(
        report.failures.is_empty(),
        "unexpected failures: {:?}",
        report.failures
    );
    let (diags, rendered) =
        diagnostics_of("policy p { term t { if route.family == ipv4-unicats { accept } } }");
    assert_eq!(diags.len(), 1, "{rendered}");
    assert!(
        rendered.contains("did you mean `ipv4-unicast`?"),
        "{rendered}"
    );

    let (diags, rendered) =
        diagnostics_of("policy p { term t { if route.family == 42 { accept } } }");
    assert_eq!(diags.len(), 1, "{rendered}");
    assert!(rendered.contains("type mismatch"), "{rendered}");
}

/// The in-language test runner: `family` is an explicit fixture field;
/// an omitted fixture family is absent (matches neither `==` nor `!=`)
/// even when the fixture carries a prefix.
#[test]
fn family_in_test_fixtures() {
    let source = r"
policy evpn-only {
    term fam { if route.family != evpn { reject } }
    term rest { accept }
}

test evpn-family-accepted {
    route { family evpn }
    expect evpn-only == accept
}

test other-family-rejected {
    route { family vpnv4 }
    expect evpn-only == reject
}

test no-family-is-absent-not-prefix-classified {
    route { prefix 10.0.0.0/24 }
    expect evpn-only == accept
}
";
    let report = run_rpol_tests(source).expect("compiles");
    assert_eq!(report.total, 3);
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

#[test]
fn family_fixture_rejects_unknown_member() {
    let (diags, rendered) = diagnostics_of(
        "policy p { term t { accept } }
         test t { route { family evnp } expect p == accept }",
    );
    assert_eq!(diags.len(), 1, "{rendered}");
    assert!(rendered.contains("did you mean `evpn`?"), "{rendered}");
}

// ── computed prepend operands (LAN-296) ────────────────────────────

/// A context with just the fields the prepend operands read.
fn prepend_ctx(peer_asn: Option<u32>, origin_asn: Option<u32>) -> RouteContext<'static> {
    RouteContext {
        origin_asn,
        peer_asn,
        ..route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound)
    }
}

/// The mods a single-policy chain's first term action carries.
fn first_term_mods(chain: &crate::ir::CompiledChain) -> &RouteModifications {
    match &chain.policies[0].terms[0].action {
        TermAction::Permit(mods) | TermAction::Continue(mods) => mods,
        _ => panic!("expected a modifying term"),
    }
}

#[test]
fn computed_prepend_operands_lower_to_computed_slot() {
    use crate::engine::PrependAs;
    for (source_operand, expected) in [
        ("self", PrependAs::LocalAs),
        ("peer", PrependAs::PeerAs),
        ("origin", PrependAs::OriginAs),
        ("path-first", PrependAs::PathFirst),
    ] {
        let chain = compile_ok(&format!(
            "policy p {{ term t {{ prepend as {source_operand} 3; accept }} }}"
        ));
        let mods = first_term_mods(&chain);
        assert_eq!(
            mods.as_path_prepend,
            [crate::AsPathPrepend {
                asn: crate::PrependAsn::Computed(expected),
                count: 3
            }],
            "operand {source_operand}"
        );
    }
}

/// The literal and parameter forms lower to the literal slot. A parameter
/// cannot be named `origin` or `path-first`, so those names always mean
/// their operands, in the typechecker and in lowering alike.
#[test]
fn fixed_prepend_forms_unchanged() {
    let chain = compile_ok("policy p { term t { prepend as 65001 3; accept } }");
    let mods = first_term_mods(&chain);
    assert_eq!(mods.as_path_prepend, [crate::AsPathPrepend::asn(65001, 3)]);

    let mut store = SetStore::new();
    let file = super::RpolFile::parse("policy p(asn: u32) { term t { prepend as asn 2; accept } }")
        .expect("compiles");
    let chain = file
        .compile_policy("p", &[64999], &mut store)
        .expect("policy exists");
    assert_eq!(
        first_term_mods(&chain).as_path_prepend,
        [crate::AsPathPrepend::asn(64999, 2)]
    );

    for name in ["origin", "path-first"] {
        let (_, rendered) = diagnostics_of(&format!(
            "policy p({name}: u32) {{ term t {{ prepend as {name} 2; accept }} }}"
        ));
        assert!(
            rendered.contains(&format!(
                "parameter `{name}` has the name of the `prepend as {name}` operand"
            )),
            "{rendered}"
        );
    }
}

#[test]
fn prepend_literal_as_zero_is_rejected_per_rfc7607() {
    let (_, rendered) = diagnostics_of("policy p { term t { prepend as 0 3; accept } }");
    assert!(
        rendered.contains("AS 0 cannot be prepended (RFC 7607)"),
        "{rendered}"
    );
    assert!(rendered.contains("ASN cannot be 0"), "{rendered}");
}

fn path_first_ctx(segments: Vec<rustbgpd_wire::AsPathSegment>) -> RouteContext<'static> {
    let path = Box::leak(Box::new(rustbgpd_wire::AsPath { segments }));
    RouteContext {
        as_path: Some(path),
        ..prepend_ctx(None, None)
    }
}

#[test]
fn path_fields_compare_compute_and_explain_the_arrived_path() {
    use rustbgpd_wire::AsPathSegment::{AsSequence, AsSet};
    let source = "asn-set edge { 64500 } asn-set hops { 3 }
        policy p { term ok { if route.as-path.first in edge && route.as-path.unique-len in hops {
            set med route.as-path.first - 64000 + route.as-path.unique-len; accept
        } } term rest { reject } }";
    let formatted = super::format_rpol(source).unwrap();
    let compiled = compile_ok(&formatted);
    assert!(compiled.requires_as_path_asns());
    assert!(!compiled.requires_as_path_string());
    assert!(!compiled.requires_peer_context());
    let ctx = path_first_ctx(vec![
        AsSequence(vec![64500, 64500, 64501]),
        AsSet(vec![1, 2, 3]),
        AsSequence(vec![64500]),
    ]);
    let mut hits = compiled.zero_term_hits();
    let result = compiled.evaluate_recording_hits(&ctx, &mut hits);
    assert_eq!(result.modifications.set_med, Some(503));
    assert_eq!(hits, vec![vec![1, 0]]);
    let chain = crate::engine::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".into(),
        Arc::new(compiled),
    )]);
    let trace = crate::engine::explain::explain_chain_statements(Some(&chain), &ctx);
    let guard = &trace.steps[0].matched_conditions[0];
    for text in [
        "route.as-path.first in edge",
        "route.as-path.first=64500",
        "route.as-path.unique-len=3",
    ] {
        assert!(guard.contains(text), "{guard}");
    }
    assert_eq!(
        chain
            .evaluate(&path_first_ctx(vec![
                AsSet(vec![64500]),
                AsSequence(vec![64500, 64501])
            ]))
            .action,
        PolicyAction::Deny
    );
}

#[test]
fn path_fields_missing_and_empty_are_distinct() {
    use rustbgpd_wire::AsPathSegment::{AsSequence, AsSet};
    let empty = path_first_ctx(vec![]);
    let missing = absent_ctx();
    for field in ["route.as-path.first", "route.as-path.unique-len"] {
        for guard in [
            format!("{field} != 5"),
            format!("{field} >= 0"),
            format!("exists {field}"),
            format!("route.med <= {field} + 1"),
        ] {
            let chain = reject_if(&guard);
            assert!(chain.requires_as_path_asns(), "{guard}");
            assert_eq!(
                chain.evaluate(&missing).action,
                PolicyAction::Permit,
                "{guard}"
            );
        }
        for action in [
            format!("set med {field}"),
            format!("let bound = {field} + 1; set med bound"),
        ] {
            let chain = compile_ok(&format!("policy p {{ term t {{ {action}; accept }} }}"));
            assert!(chain.requires_as_path_asns());
            assert_eq!(chain.evaluate(&missing).action, PolicyAction::Deny);
        }
        let (_, text) = diagnostics_of(&format!(
            "prefix-set p {{ 10.0.0.0/8 }} policy bad {{ term t {{ if {field} in p {{ reject }} }} }}"
        ));
        assert!(text.contains("asn-set"), "{text}");
    }
    let unequal = reject_if("route.as-path.first != 7");
    for (asn, expected) in [(7, PolicyAction::Permit), (8, PolicyAction::Deny)] {
        let ctx = path_first_ctx(vec![AsSequence(vec![asn])]);
        assert_eq!(unequal.evaluate(&ctx).action, expected);
    }
    let first = reject_if("exists route.as-path.first || route.as-path.first != 7");
    for ctx in [
        empty,
        path_first_ctx(vec![AsSequence(vec![0])]),
        path_first_ctx(vec![AsSet(vec![1]), AsSequence(vec![8])]),
    ] {
        assert_eq!(first.evaluate(&ctx).action, PolicyAction::Permit);
    }
    assert_eq!(
        reject_if("route.as-path.unique-len == 0")
            .evaluate(&path_first_ctx(vec![]))
            .action,
        PolicyAction::Deny
    );
}

#[test]
fn path_fields_see_the_canonical_path_after_confederation_removal() {
    use rustbgpd_wire::{PathAttribute, attribute::decode_path_attributes};
    // A legacy path of two AS_TRANS placeholders and an AS4_PATH
    // with a leading confederation sequence followed by two equal ASNs.
    let attrs = decode_path_attributes(
        &[
            0x40, 2, 6, 2, 2, 0x5b, 0xa0, 0x5b, 0xa0, 0xc0, 17, 16, 3, 1, 0, 0, 0xfd, 0xea, 2, 2,
            0, 1, 0, 1, 0, 1, 0, 1,
        ],
        false,
        &[],
    )
    .unwrap();
    let [PathAttribute::AsPath(path)] = attrs.as_slice() else {
        panic!("{attrs:?}")
    };
    let ctx = RouteContext {
        as_path: Some(path),
        ..absent_ctx()
    };
    assert_eq!(
        reject_if("route.as-path.first == 65537 && route.as-path.unique-len == 1")
            .evaluate(&ctx)
            .action,
        PolicyAction::Deny
    );
}

#[test]
fn path_fields_count_distinct_sequence_asns_across_blocks() {
    use rustbgpd_wire::AsPathSegment::{AsSequence, AsSet};
    let chain = compile_ok("policy p { term t { set med route.as-path.unique-len; accept } }");
    for len in [1, 32, 33, 1023, 1024, 1025, 3073] {
        let values = (0..len).map(|i| 1 + i * 37 % 923).collect::<Vec<u32>>();
        let expected = values
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len();
        let ctx = path_first_ctx(vec![
            AsSequence(values),
            AsSet(vec![1, 2]),
            AsSet(vec![2, 3]),
        ]);
        assert_eq!(
            chain.evaluate(&ctx).modifications.set_med,
            Some(u32::try_from(expected + 2).unwrap())
        );
    }
}

#[test]
fn prepend_path_first_uses_only_a_valid_leading_sequence() {
    use rustbgpd_wire::AsPathSegment::{AsSequence, AsSet};
    let chain = compile_ok("policy p { term t { prepend as path-first 2; accept } }");
    for (segments, expected) in [
        (vec![AsSequence(vec![64500])], Some(64500)),
        (vec![AsSequence(vec![64501, 64500])], Some(64501)),
        (vec![], None),
        (vec![AsSequence(vec![]), AsSequence(vec![64500])], None),
        (vec![AsSet(vec![64501]), AsSequence(vec![64500])], None),
        (vec![AsSequence(vec![0, 64500])], None),
    ] {
        let result = chain.evaluate(&path_first_ctx(segments));
        assert_eq!(
            result.action,
            expected.map_or(PolicyAction::Deny, |_| PolicyAction::Permit)
        );
        assert_eq!(
            result.modifications.as_path_prepend,
            expected
                .map(|asn| crate::AsPathPrepend::asn(asn, 2))
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(
        chain.evaluate(&prepend_ctx(None, None)).action,
        PolicyAction::Deny
    );
    assert!(chain.requires_as_path_asns());
    assert!(!chain.requires_peer_context());
}

#[test]
fn path_first_failure_discards_earlier_staged_modifications() {
    use rustbgpd_wire::AsPathSegment::AsSet;
    let chain = compile_ok(
        "policy p {
            term staged { set local-pref 200 }
            term path { prepend as path-first 1; accept }
        }",
    );
    for ctx in [
        prepend_ctx(None, None),
        path_first_ctx(vec![AsSet(vec![64500])]),
    ] {
        let result = chain.evaluate(&ctx);
        assert_eq!(result.action, PolicyAction::Deny);
        assert!(result.modifications.is_empty());
    }
}

#[test]
fn prepend_peer_resolves_to_peer_asn_on_import_eval() {
    let chain = compile_ok("policy p { term t { prepend as peer 3; accept } }");
    let result = chain.evaluate(&prepend_ctx(Some(65010), None));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.as_path_prepend,
        [crate::AsPathPrepend::asn(65010, 3)]
    );
}

#[test]
fn prepend_origin_resolves_to_origin_asn() {
    let chain = compile_ok("policy p { term t { prepend as origin 2; accept } }");
    let result = chain.evaluate(&prepend_ctx(None, Some(64500)));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.as_path_prepend,
        [crate::AsPathPrepend::asn(64500, 2)]
    );
}

#[test]
fn prepend_self_resolves_from_chain_local_asn() {
    let mut chain = compile_ok("policy p { term t { prepend as self 4; accept } }");
    chain.local_asn = Some(64512);
    let result = chain.evaluate(&prepend_ctx(None, None));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.as_path_prepend,
        [crate::AsPathPrepend::asn(64512, 4)]
    );
}

/// Missing context fails the route CLOSED (uniform Deny) — and never
/// prepends ASN 0. Covers all three operands, plus a zero context
/// value (RFC 7607: AS 0 must never reach the wire).
#[test]
fn computed_prepend_missing_context_fails_closed() {
    let cases: [(&str, RouteContext<'static>); 4] = [
        ("peer", prepend_ctx(None, Some(64500))),
        ("origin", prepend_ctx(Some(65010), None)),
        ("self", prepend_ctx(Some(65010), Some(64500))),
        // Zero peer ASN counts as unknown.
        ("peer", prepend_ctx(Some(0), Some(64500))),
    ];
    for (operand, ctx) in cases {
        let chain = compile_ok(&format!(
            "policy p {{ term t {{ prepend as {operand} 3; accept }} }}"
        ));
        // No local_asn stamped: the `self` case is the missing case.
        let result = chain.evaluate(&ctx);
        assert_eq!(result.action, PolicyAction::Deny, "operand {operand}");
        assert!(
            result.modifications.is_empty(),
            "fail closed discards staged modifications ({operand})"
        );
    }
}

/// A Continue term's failing computed operand also denies (the action
/// executes when the term matches, even without a verdict).
#[test]
fn computed_prepend_failure_in_continue_term_denies() {
    let chain = compile_ok(
        "policy p {
            term tag { prepend as origin 1 }
            term rest { accept }
        }",
    );
    let result = chain.evaluate(&prepend_ctx(None, None));
    assert_eq!(result.action, PolicyAction::Deny);
    // With an origin present the same chain permits.
    let result = chain.evaluate(&prepend_ctx(None, Some(64500)));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.as_path_prepend,
        [crate::AsPathPrepend::asn(64500, 1)]
    );
}

/// `prepend as peer` is peer-dependent for update-group
/// fingerprinting; `self` and `origin` are not (they must never
/// disqualify grouping).
#[test]
fn computed_prepend_peer_context_flags() {
    let peer_chain = compile_ok("policy p { term t { prepend as peer 3; accept } }");
    assert!(peer_chain.requires_peer_context());
    assert!(peer_chain.peer_prepend_action().is_some());

    for operand in ["self", "origin", "path-first"] {
        let chain = compile_ok(&format!(
            "policy p {{ term t {{ prepend as {operand} 3; accept }} }}"
        ));
        assert!(!chain.requires_peer_context(), "operand {operand}");
        assert!(chain.peer_prepend_action().is_none(), "operand {operand}");
    }
    // Literal prepends never flag either.
    let literal = compile_ok("policy p { term t { prepend as 65001 3; accept } }");
    assert!(!literal.requires_peer_context());
}

/// Literal and computed prepends accumulate across terms in statement
/// order, each later one to the left, the computed one resolved in place.
#[test]
fn computed_and_literal_prepends_accumulate_in_order() {
    let chain = compile_ok(
        "policy p {
            term tag { prepend as origin 2 }
            term decide { prepend as 65001 1; accept }
        }",
    );
    let result = chain.evaluate(&prepend_ctx(None, Some(64500)));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.prepended_asns(), [65001, 64500, 64500]);

    let chain = compile_ok(
        "policy p {
            term tag { prepend as 65001 1 }
            term decide { prepend as origin 2; accept }
        }",
    );
    let result = chain.evaluate(&prepend_ctx(None, Some(64500)));
    assert_eq!(result.modifications.prepended_asns(), [64500, 64500, 65001]);
}

/// `evaluate_recording_hits` (the `rbgp policy test` backend) applies
/// the same resolution and fail-closed rules as the live walk.
#[test]
fn recording_hits_resolves_and_fails_closed_like_live_eval() {
    let chain = compile_ok("policy p { term t { prepend as peer 3; accept } }");
    for ctx in [prepend_ctx(Some(65010), None), prepend_ctx(None, None)] {
        let mut hits = chain.zero_term_hits();
        let recorded = chain.evaluate_recording_hits(&ctx, &mut hits);
        let live = chain.evaluate(&ctx);
        assert_eq!(recorded, live);
        assert_eq!(hits, vec![vec![1]], "matched term still counts");
    }
}

/// The non-recording pinned walk (`ComparePolicy`) decides exactly as the
/// recording walk (`rbgp policy test`), including fail-closed operands.
#[test]
fn pinned_walk_decides_like_the_recording_walk() {
    let chain = compile_ok(
        "prefix-set c { 10.10.0.0/16 le 32 }
         policy p {
             term a { if route.prefix in c { add community 65000:1; } }
             term b { prepend as peer 3; accept }
         }",
    );
    let [frame] = crate::PinnedFrame::pin_all([&chain]);
    for ctx in [
        prepend_ctx(Some(65010), None),
        prepend_ctx(None, None),
        route_ctx(v4(10, 10, 1, 0, 24), &[], RpkiValidation::NotFound),
    ] {
        let mut hits = chain.zero_term_hits();
        assert_eq!(
            chain.evaluate_pinned(&ctx, &frame),
            chain.evaluate_recording_hits(&ctx, &mut hits)
        );
    }
}

/// Explain traces render the source-level operand — and agree with
/// the live verdict, including the fail-closed case.
#[test]
fn computed_prepend_explain_renders_operand_and_agrees() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;

    let mut compiled = compile_ok("policy p { term t { prepend as peer 3; accept } }");
    compiled.local_asn = Some(64512);
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);

    // Resolvable: permit, with the operand rendered in both the static
    // term line and the resolved before→after modification line.
    let ctx = prepend_ctx(Some(65010), None);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, chain.evaluate(&ctx).action);
    assert_eq!(trace.action, PolicyAction::Permit);
    let step = &trace.steps[0];
    assert!(
        step.term_traces
            .iter()
            .any(|line| line.contains("prepend as peer 3")),
        "term trace renders the source operand: {:?}",
        step.term_traces
    );
    assert!(
        step.modifications
            .iter()
            .any(|line| line.contains("as_path prepend peer=65010 x3")),
        "modifications render operand + resolved value: {:?}",
        step.modifications
    );

    // Unresolvable: fail-closed deny, rendered in the trace and in
    // agreement with the live walk.
    let ctx = prepend_ctx(None, None);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, chain.evaluate(&ctx).action);
    assert_eq!(trace.action, PolicyAction::Deny);
    let step = &trace.steps[0];
    assert!(
        step.term_traces
            .iter()
            .any(|line| line.contains("prepend as peer unresolvable")
                && line.contains("fail closed")),
        "failure is explainable: {:?}",
        step.term_traces
    );
    assert!(step.modifications.is_empty(), "a deny contributes no mods");

    let compiled = compile_ok("policy p { term t { prepend as path-first 2; accept } }");
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    let trace = explain_chain_statements(
        Some(&chain),
        &path_first_ctx(vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![
            64501, 64500,
        ])]),
    );
    assert!(
        trace.steps[0]
            .term_traces
            .iter()
            .any(|line| { line.contains("prepend as path-first 2") })
    );
}

/// In-language `test` fixtures cover all three operands: `peer { asn }`
/// backs `peer`, the as-path fixture backs `origin`, and the new
/// `peer { local-as }` field backs `self`.
#[test]
fn in_language_tests_cover_computed_operands() {
    let source = r#"
policy peer-pad { term t { prepend as peer 3; accept } }
policy origin-pad { term t { prepend as origin 2; accept } }
policy self-pad { term t { prepend as self 4; accept } }

test peer-operand {
    route { prefix 10.0.0.0/24 }
    peer { asn 65010 }
    expect peer-pad == accept with prepend as 65010 3
}

test origin-operand {
    route { prefix 10.0.0.0/24; as-path "65010 64500" }
    expect origin-pad == accept with prepend as 64500 2
}

test self-operand {
    route { prefix 10.0.0.0/24 }
    peer { asn 65010; local-as 64512 }
    expect self-pad == accept with prepend as 64512 4
}

test missing-origin-fails-closed {
    route { prefix 10.0.0.0/24; as-path "{64500 64501}" }
    expect origin-pad == error absent-prepend-operand
}

test missing-peer-fails-closed {
    route { prefix 10.0.0.0/24 }
    expect peer-pad == error absent-prepend-operand
}

test missing-local-as-fails-closed {
    route { prefix 10.0.0.0/24 }
    peer { asn 65010 }
    expect self-pad == error absent-prepend-operand
}
"#;
    let report = run_rpol_tests(source).expect("compiles");
    assert_eq!(report.total, 6);
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

// ── LAN-299: typed arithmetic, value comparisons, eval-error rails ──

/// `set med 25 + 25` must compile to *exactly* what `set med 50`
/// compiles to (constant folding at lower time, checked ops), so the
/// evaluator, memoization, diffing, and every downstream consumer see
/// identical `RouteModifications`.
#[test]
fn constant_arithmetic_actions_fold_to_literals() {
    let folded =
        compile_ok("policy p { term t { set med 25 + 25; set local-pref 2 * 100; accept } }");
    let literal = compile_ok("policy p { term t { set med 50; set local-pref 200; accept } }");
    assert_eq!(
        folded, literal,
        "constant arithmetic folds to the literal form"
    );
    let mods = first_term_mods(&folded);
    assert_eq!(mods.set_med, Some(50));
    assert_eq!(mods.set_local_pref, Some(200));
    assert!(mods.set_med_computed.is_none() && mods.set_local_pref_computed.is_none());

    // Builtins fold too, including through parameter substitution.
    let chain = compile_ok(
        "policy q(n: u32) { term t { set med min(n * 2, 400); accept } }
         policy p { term t { if apply(q(50)) { accept } } }",
    );
    // q(50) is instantiated inside apply as a predicate — instantiate
    // it directly to observe the folded mods.
    let mut store = SetStore::new();
    let file =
        super::RpolFile::parse("policy q(n: u32) { term t { set med min(n * 2, 400); accept } }")
            .expect("clean");
    let inst = file
        .compile_policy("q", &[300], &mut store)
        .expect("exists");
    assert_eq!(
        first_term_mods(&inst).set_med,
        Some(400),
        "min(600, 400) folds"
    );
    drop(chain);
}

/// Kebab-case maximal munch is permanent (ADR-0103 Decision 2.1):
/// `route.med - 1` is subtraction, `route.med-1` is one identifier and
/// therefore an unknown-field error suggesting `med`.
#[test]
fn subtraction_requires_whitespace_around_minus() {
    let chain = reject_if("route.med - 1 >= 9");
    let med10 = RouteContext {
        med: Some(10),
        ..absent_ctx()
    };
    assert_eq!(chain.evaluate(&med10).action, PolicyAction::Deny, "9 >= 9");
    let med5 = RouteContext {
        med: Some(5),
        ..absent_ctx()
    };
    assert_eq!(chain.evaluate(&med5).action, PolicyAction::Permit, "4 < 9");

    let (_, rendered) = diagnostics_of("policy p { term t { if route.med-1 >= 9 { reject } } }");
    assert!(
        rendered.contains("unknown field `route.med-1`"),
        "maximal munch keeps `med-1` one identifier: {rendered}"
    );
    assert!(rendered.contains("did you mean `route.med`?"), "{rendered}");
}

/// The ADR guard example: arithmetic on both sides of a comparison,
/// with fields as operands (`route.as-path.len * 10 >= route.med`).
#[test]
fn value_comparisons_evaluate_both_sides() {
    let chain = reject_if("route.as-path.len * 10 >= route.med");
    let mut ctx = absent_ctx();
    ctx.as_path_len = 3;
    ctx.med = Some(30);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny, "30 >= 30");
    ctx.med = Some(31);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit, "30 < 31");

    // Precedence: `*` binds tighter than `+`, both tighter than the
    // comparison; parentheses group within value positions (a guard
    // may not *start* with a value parenthesis — `(` at guard start
    // opens a boolean group).
    let chain = reject_if("route.med + 2 * 3 == 16");
    let mut ctx = absent_ctx();
    ctx.med = Some(10);
    assert_eq!(
        chain.evaluate(&ctx).action,
        PolicyAction::Deny,
        "10 + 6 == 16"
    );
    let chain = reject_if("route.med == (2 + 4) * 2");
    ctx.med = Some(12);
    assert_eq!(
        chain.evaluate(&ctx).action,
        PolicyAction::Deny,
        "12 == 6 * 2"
    );
    let chain = reject_if("route.med * (route.med - 2) == 8");
    ctx.med = Some(4);
    assert_eq!(
        chain.evaluate(&ctx).action,
        PolicyAction::Deny,
        "4 * 2 == 8"
    );
}

/// Computed `set` values resolve per route at action execution; the
/// evaluation result carries only the literal field (the LAN-296
/// prepend discipline).
#[test]
fn computed_set_values_resolve_per_route() {
    let chain = compile_ok(
        "policy p { term t { set med route.med + 50; set local-pref min(route.local-pref * 2, 250); accept } }",
    );
    let mods = first_term_mods(&chain);
    assert!(mods.set_med.is_none() && mods.set_med_computed.is_some());
    let mut ctx = absent_ctx();
    ctx.med = Some(7);
    ctx.local_pref = Some(100);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(57));
    assert_eq!(result.modifications.set_local_pref, Some(200));
    assert!(
        result.modifications.set_med_computed.is_none()
            && result.modifications.set_local_pref_computed.is_none(),
        "downstream consumers only ever see literal values"
    );
    // Absent med/local-pref use the documented implicit defaults
    // (0 / 100), consistent with comparisons.
    let result = chain.evaluate(&absent_ctx());
    assert_eq!(result.modifications.set_med, Some(50));
    assert_eq!(result.modifications.set_local_pref, Some(200));
}

/// The eval-error rail end to end on the counting path: uniform Deny,
/// staged modifications (an earlier Continue term's) discarded, the
/// per-chain error counter incremented, hit counters untouched by the
/// error itself. Since LAN-2790 only an action can fail, so the error
/// comes from a computed `set` value.
#[test]
fn eval_error_denies_discards_mods_and_counts() {
    use crate::eval::PolicyHitCounters;

    let chain = compile_ok(
        "policy p {
            term tag { set local-pref 200 }
            term guard { set med route.origin-as; accept }
            term rest { accept }
         }",
    );
    let counters = PolicyHitCounters::for_chain(&chain);

    // Normal route: Continue mods merge under the eventual accept.
    let mut ctx = absent_ctx();
    ctx.origin_asn = Some(64500);
    let result = chain.evaluate_counting(&ctx, &counters);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_local_pref, Some(200));
    assert_eq!(counters.eval_errors(), 0);

    // A route without an origin AS: the `set` cannot be computed, an
    // evaluation error → uniform Deny, staged Continue mods discarded,
    // counter bumped.
    ctx.origin_asn = None;
    let result = chain.evaluate_counting(&ctx, &counters);
    assert_eq!(result.action, PolicyAction::Deny);
    assert!(result.modifications.is_empty(), "staged mods discarded");
    assert_eq!(counters.eval_errors(), 1);
    assert_eq!(counters.evals(), 2);
    // LAN-301: the counters retain the last error with blame context
    // for the stats surface.
    let last = counters.last_error().expect("last error retained");
    assert_eq!(
        last.kind,
        crate::eval::EvalErrorKind::AbsentField(crate::ir::ValueField::OriginAs)
    );
    assert_eq!(last.policy.as_deref(), Some("p"));
    assert_eq!(last.term.as_deref(), Some("guard"));
    assert_eq!(last.to_string(), "absent-operand in policy p term guard");

    // The recording walk (dry runs) agrees on the verdict.
    let mut hits = chain.zero_term_hits();
    let recorded = chain.evaluate_recording_hits(&ctx, &mut hits);
    assert_eq!(recorded.action, PolicyAction::Deny);
    assert!(recorded.modifications.is_empty());
    // Dry runs never move the live error counter.
    assert_eq!(counters.eval_errors(), 1);
}

/// A missing value without a documented default (origin-as on an
/// AS_SET-only path, unknown peer.asn) makes a comparison false in every
/// form (LAN-2790): computed, parenthesized and binding forms agree with
/// the plain comparison, and none of them is an evaluation error.
#[test]
fn absent_operand_is_a_non_match_in_every_form() {
    use PolicyAction::{Deny, Permit};

    // Verdicts are ordered: absent, present/equal, present/different.
    let cases = [
        ("FIELD == 64500", [Permit, Deny, Permit]),
        ("FIELD != 64500", [Permit, Permit, Deny]),
        ("!(FIELD == 64500)", [Deny, Permit, Deny]),
        ("(FIELD == 64500)", [Permit, Deny, Permit]),
        ("FIELD == (64500)", [Permit, Deny, Permit]),
        ("!(FIELD == (64500))", [Deny, Permit, Deny]),
        // LAN-2794: ASNs order against integers (no arithmetic on ASNs).
        ("FIELD >= 64500", [Permit, Deny, Deny]),
        ("FIELD <= 64500", [Permit, Deny, Permit]),
        ("!(FIELD >= 64501)", [Deny, Deny, Permit]),
    ];
    for field in [
        crate::ir::ValueField::OriginAs,
        crate::ir::ValueField::PeerAsn,
    ] {
        for (template, actions) in cases {
            let guard = template.replace("FIELD", field.as_str());
            let chain = reject_if(&guard);
            for (index, value) in [None, Some(64500), Some(64501)].into_iter().enumerate() {
                let ctx = RouteContext {
                    origin_asn: value,
                    peer_asn: value,
                    ..absent_ctx()
                };
                let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
                assert_eq!(result.action, actions[index], "{guard}, field={value:?}");
                assert_eq!(evaluation.eval_error, None, "{guard}, field={value:?}");
            }
        }
    }
}

/// min/max/clamp evaluate per route; a data-dependent inverted clamp is
/// `min(max(x, lo), hi)` and never fails (LAN-2791).
#[test]
fn builtin_edges_evaluate_and_inverted_clamp_is_min_of_max() {
    let chain = compile_ok("policy p { term t { set med clamp(route.med, 10, 20); accept } }");
    for (med, expected) in [(5u32, 10u32), (15, 15), (25, 20), (10, 10), (20, 20)] {
        let mut ctx = absent_ctx();
        ctx.med = Some(med);
        assert_eq!(
            chain.evaluate(&ctx).modifications.set_med,
            Some(expected),
            "clamp({med}, 10, 20)"
        );
    }
    // LAN-2791: a parameter-dependent inversion is `min(max(x, lo), hi)`,
    // so it yields `hi` instead of failing the route.
    let mut store = SetStore::new();
    let file = super::RpolFile::parse(
        "policy q(lo: u32, hi: u32) { term t { set med clamp(route.med, lo, hi); accept } }",
    )
    .expect("clean");
    let inverted = file
        .compile_policy("q", &[20, 10], &mut store)
        .expect("exists");
    let result = inverted.evaluate(&absent_ctx());
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(10));
}

/// Statically invalid constant expressions are compile errors at the
/// failing subexpression's span, not per-route runtime errors.
#[test]
fn constant_folding_diagnostics_carry_spans() {
    let src = "policy p { term t { set med 4294967295 + 1; accept } }";
    let (diags, rendered) = diagnostics_of(src);
    assert!(
        rendered.contains("this constant expression is invalid: arithmetic overflow"),
        "{rendered}"
    );
    let (span, _) = diags.0[0].labels[0];
    assert_eq!(
        &src[span.range()],
        "4294967295 + 1",
        "span pins the expression"
    );

    let (_, rendered) = diagnostics_of("policy p { term t { set med 1 / 0; accept } }");
    assert!(rendered.contains("division by zero"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy p { term t { set med clamp(5, 10, 2); accept } }");
    assert!(
        rendered.contains("clamp bounds are inverted: lo (10) > hi (2)"),
        "{rendered}"
    );

    // The error reports at the smallest failing subexpression, once.
    let src = "policy p { term t { if route.med >= (4294967295 + 1) * 2 { reject } } }";
    let (diags, rendered) = diagnostics_of(src);
    assert_eq!(
        diags.len(),
        1,
        "one diagnostic, at the inner overflow: {rendered}"
    );
    let (span, _) = diags.0[0].labels[0];
    assert_eq!(&src[span.range()], "4294967295 + 1");
}

/// Builtin misuse diagnostics: unknown names get did-you-mean, wrong
/// arity says what was expected, non-u32 fields are rejected as
/// operands.
#[test]
fn value_expression_type_diagnostics() {
    let (_, rendered) = diagnostics_of("policy p { term t { set med mim(1, 2); accept } }");
    assert!(
        rendered.contains("unknown function or builtin `mim`"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `min`?"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy p { term t { set med min(1); accept } }");
    assert!(
        rendered.contains("`min` takes 2 arguments but 1 was supplied"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of("policy p { term t { if route.rpki + 1 >= 2 { reject } } }");
    assert!(
        rendered.contains("`route.rpki` is not a u32 field"),
        "{rendered}"
    );

    let (_, rendered) =
        diagnostics_of("policy p { term t { set med route.med + peer_lp; accept } }");
    assert!(
        rendered.contains("unknown parameter or binding `peer_lp`"),
        "{rendered}"
    );
}

#[test]
fn mixed_precedence_counts_the_full_left_subtree() {
    for (n, accepted) in [(127, true), (128, false)] {
        let products = " * 1".repeat(n);
        let clauses = " && route.med == 0".repeat(n);
        let nested = " + 1".repeat(n - 1);
        let bangs = "!".repeat(n);
        for body in [
            format!("set med 1{products} + 1"),
            format!("if route.med == 0{clauses} || route.med == 1 {{ accept }}"),
            format!("set med (1{nested}) + 1 + 1"),
            format!("if {bangs}route.med == 0 + 1 {{ accept }}"),
            format!("if {bangs}route.med == (0 + 1) {{ accept }}"),
            format!("if {bangs}route.med == min(1, 2) {{ accept }}"),
            format!("if {bangs}route.med + 1 == 2 {{ accept }}"),
            format!("if {bangs}min(1, 2) == 0 + 1 {{ accept }}"),
            format!("let n = 1; if {bangs}n == 0 + 1 {{ accept }}"),
            format!("let n = 1; if {bangs}n + 1 == 0 {{ accept }}"),
        ] {
            let source = format!("policy p {{ term t {{ {body} }} }}");
            let result = RpolFile::parse(&source);
            if accepted {
                result.expect("depth 128");
            } else {
                let Err(report) = result else {
                    panic!("accepted depth 129: {body}")
                };
                assert!(format!("{report:?}").contains("expression nesting exceeds"));
            }
        }
    }
}

/// Arithmetic chains count toward the expression-depth budget like
/// `&&`/`||` chains: a pathological operator run is a diagnostic, not
/// a lowering/evaluation hazard.
#[test]
fn deep_arithmetic_chains_are_depth_diagnostics() {
    let ones = " + 1".repeat(200);
    let report = check_on_small_stack(format!(
        "policy p {{ term t {{ set med 1{ones}; accept }} }}"
    ));
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("expression nesting exceeds"),
        "want the depth diagnostic, got: {rendered:.300}"
    );
}

/// `peer.asn` as a value-expression operand reads peer identity and
/// must disqualify update-group sharing; route-field arithmetic must
/// not (grouping stays unaffected).
#[test]
fn peer_asn_operand_registers_peer_context() {
    let peer_guard = reject_if("peer.asn >= 100");
    assert!(peer_guard.requires_peer_context());

    let route_only = reject_if("route.med * 2 >= route.as-path.len + 10");
    assert!(!route_only.requires_peer_context());

    let peer_action = compile_ok("policy p { term t { set med peer.asn; accept } }");
    assert!(
        peer_action.requires_peer_context(),
        "computed set value reading peer.asn"
    );

    let route_action = compile_ok("policy p { term t { set med route.med + 1; accept } }");
    assert!(!route_action.requires_peer_context());
}

/// Action evaluation errors render in explain traces in place of a
/// verdict, in agreement with the live walk (ADR-0103 Decision 6.4). A
/// condition never fails (LAN-2790); its explain trace agrees too.
#[test]
fn eval_error_explain_renders_and_agrees() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;

    let guard = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compile_ok(
            "policy p { term no-origin { if route.origin-as >= 1 { reject } } term rest { accept } }",
        )),
    )]);
    let mut ctx = absent_ctx();
    ctx.med = Some(u32::MAX);
    let trace = explain_chain_statements(Some(&guard), &ctx);
    assert_eq!(trace.action, guard.evaluate(&ctx).action);
    assert_eq!(trace.action, PolicyAction::Permit, "the condition is false");
    assert!(
        trace.steps[0]
            .term_traces
            .iter()
            .any(|line| line.contains("route.origin-as >= 1") && line.contains("[not matched]")),
        "{:?}",
        trace.steps[0].term_traces
    );

    let compiled = compile_ok(
        "policy p { term no-origin { set med route.origin-as; accept } term rest { accept } }",
    );
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);

    let ctx = absent_ctx();
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, chain.evaluate(&ctx).action);
    assert_eq!(trace.action, PolicyAction::Deny);
    let step = &trace.steps[0];
    assert_eq!(step.term_name.as_deref(), Some("no-origin"));
    assert!(
        step.term_traces.iter().any(|line| line
            .contains("term no-origin: evaluation error: `route.origin-as` has no value")
            && line.contains("fail closed")),
        "error renders in place of a verdict: {:?}",
        step.term_traces
    );
    assert_eq!(step.modifications.len(), 0);

    // Computed set values render in source form in the action lines.
    let compiled = compile_ok("policy p { term t { set med route.med + 50; accept } }");
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    let mut ctx = absent_ctx();
    ctx.med = Some(7);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    let step = &trace.steps[0];
    assert!(
        step.term_traces
            .iter()
            .any(|line| line.contains("set med route.med + 50")),
        "{:?}",
        step.term_traces
    );
    assert!(
        step.modifications
            .iter()
            .any(|line| line.contains("med 7 -> route.med + 50 = 57")),
        "{:?}",
        step.modifications
    );
}

/// A literal `set` after a computed one replaces it in the compiled
/// chain, so runtime evaluation (which `TestPolicy` also runs) and explain
/// report the literal.
#[test]
fn literal_set_after_computed_set_wins_in_evaluate_and_explain() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;
    let compiled = compile_ok(
        "policy p { term t { set med route.med + 5; set med 10; \
         set local-pref route.local-pref * 2; set local-pref 200; accept } }",
    );
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    let mut ctx = absent_ctx();
    ctx.med = Some(100);
    ctx.local_pref = Some(150);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(10));
    assert_eq!(result.modifications.set_local_pref, Some(200));

    let trace = explain_chain_statements(Some(&chain), &ctx);
    let mods = &trace.steps[0].modifications;
    assert!(
        mods.iter().any(|line| line.contains("med 100 -> 10")),
        "{mods:?}"
    );
    assert!(
        mods.iter()
            .any(|line| line.contains("local_pref 150 -> 200")),
        "{mods:?}"
    );
    assert!(
        !mods.iter().any(|line| line.contains("route.med + 5")),
        "{mods:?}"
    );
}

/// In-language `test` fixtures exercise the boundary arithmetic and
/// the deny-on-error contract end to end through `rbgp policy check`.
#[test]
fn in_language_tests_cover_arithmetic_boundaries() {
    let source = r#"
policy saturating { term t { set med route.med + 1; set local-pref route.local-pref - 200; accept } }
policy halves { term t { set med route.med / 2; accept } }
policy bounded-divisor(d: u32) { term t { set med route.med % max(d, 1); accept } }
policy absent-origin { term t { set med route.origin-as; accept } }
policy folded-parity(bump: u32) { term t { set med 25 + 25; set local-pref bump * 2; accept } }
policy builtin-edges {
    term t { set med max(min(route.med, 400), 100); accept }
}

test overflow-saturates {
    route { med 4294967295; local-pref 100 }
    expect saturating == accept with med 4294967295, local-pref 0
}

test no-overflow-accepts {
    route { med 5 }
    expect saturating == accept with med 6, local-pref 0
}

test constant-divisor-divides {
    route { med 5 }
    expect halves == accept with med 2
}

test bounded-zero-divisor-is-one {
    route { med 7 }
    expect bounded-divisor(0) == accept with med 0
}

test absent-origin-denies {
    route { as-path "{64500 64501}" }
    expect absent-origin == error absent-operand
}

test present-origin-accepts {
    route { as-path "65010 64500" }
    expect absent-origin == accept
}

test folded-constants-match-literals {
    route { }
    expect folded-parity(100) == accept with med 50, local-pref 200
}

test builtin-clamps-low {
    route { med 5 }
    expect builtin-edges == accept with med 100
}

test builtin-clamps-high {
    route { med 900 }
    expect builtin-edges == accept with med 400
}

test builtin-passes-middle {
    route { med 250 }
    expect builtin-edges == accept with med 250
}
"#;
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert_eq!(report.total, 10);
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

/// LAN-2791: `+ - *` saturate at 0 and `u32::MAX` in every value position
/// (comparison, `let`, `set`), so arithmetic never decides an error. A
/// subtraction inside a guard now matches values below the subtrahend.
#[test]
fn arithmetic_saturates_in_every_position() {
    let source = r"
policy guard-sub { term t { if route.med - 100 <= 5 { reject } } term rest { accept } }
policy let-add { term t { let x = route.med + 10; set local-pref x; accept } }
policy set-mul { term t { set med route.med * 2; accept } }

test guard-subtraction-floors-at-zero {
    route { med 4 }
    expect guard-sub == reject
}

test guard-subtraction-ordinary {
    route { med 200 }
    expect guard-sub == accept
}

test let-ceiling {
    route { med 4294967290 }
    expect let-add == accept with local-pref 4294967295
}

test set-ceiling {
    route { med 3000000000 }
    expect set-mul == accept with med 4294967295
}
";
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert_eq!(report.total, 4);
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

/// Explain shows the saturated value of a computed `set` (LAN-2791).
#[test]
fn explain_renders_the_saturated_value() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;

    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compile_ok(
            "policy p { term t { set med route.med - 10; accept } }",
        )),
    )]);
    let mut ctx = absent_ctx();
    ctx.med = Some(4);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, chain.evaluate(&ctx).action);
    assert_eq!(chain.evaluate(&ctx).modifications.set_med, Some(0));
    assert!(
        trace.steps[0]
            .modifications
            .iter()
            .any(|line| line.contains("med 4 -> route.med - 10 = 0")),
        "{:?}",
        trace.steps[0].modifications
    );
}

/// LAN-2791: a divisor must be a non-zero constant or `max(e, k)` with a
/// constant `k >= 1`, so division never fails at runtime; literal-only
/// overflow stays a compile error, while an expression with a parameter
/// folds with saturation, so no argument value decides whether a policy
/// loads.
#[test]
fn divisors_cannot_be_zero_and_parameters_fold_saturating() {
    for bad in [
        "set med route.med / route.local-pref",
        "set med route.med % route.med",
        "set med route.med / 0",
        "set med route.med / max(route.local-pref, 0)",
        "set med route.med / min(route.local-pref, 1)",
    ] {
        let (_, rendered) = diagnostics_of(&format!("policy p {{ term t {{ {bad}; accept }} }}"));
        assert!(rendered.contains("can be zero"), "{bad}: {rendered}");
    }
    for source in [
        "policy p(d: u32) { term t { set med route.med / d; accept } }",
        "policy p { term t { let d = route.local-pref; set med route.med / d; accept } }",
        "fn f(x: u32) -> u32 { x } policy p { term t { set med route.med % f(route.local-pref); accept } }",
    ] {
        let (_, rendered) = diagnostics_of(source);
        assert!(rendered.contains("can be zero"), "{source}: {rendered}");
    }
    for good in [
        "set med route.med / 3",
        "set med route.med % 2",
        "set med route.med / max(route.local-pref, 1)",
        "set med route.med / max(4, route.local-pref)",
    ] {
        compile_ok(&format!("policy p {{ term t {{ {good}; accept }} }}"));
    }

    let (_, rendered) = diagnostics_of("policy p { term t { set med 4294967295 + 1; accept } }");
    assert!(rendered.contains("arithmetic overflow"), "{rendered}");
    let (_, rendered) = diagnostics_of("policy p { term t { set med 5 - 10; accept } }");
    assert!(rendered.contains("arithmetic underflow"), "{rendered}");

    let mut store = SetStore::new();
    let file = super::RpolFile::parse(
        "policy q(bump: u32) { term t { set med bump + 1; set local-pref bump - 5; accept } }",
    )
    .expect("clean");
    for (bump, med, local_pref) in [(u32::MAX, u32::MAX, u32::MAX - 5), (2, 3, 0)] {
        let chain = file
            .compile_policy("q", &[bump], &mut store)
            .expect("loads");
        let result = chain.evaluate(&absent_ctx());
        assert_eq!(result.action, PolicyAction::Permit, "bump {bump}");
        assert_eq!(result.modifications.set_med, Some(med), "bump {bump}");
        assert_eq!(
            result.modifications.set_local_pref,
            Some(local_pref),
            "bump {bump}"
        );
    }
}

// ── LAN-301: `expect ... == error [KIND]` and eval-error observability ──

/// The bare and kind-pinned `error` expectation forms pass on the
/// rails they pin, and the kind mismatch renders both kinds.
#[test]
fn error_expectation_pins_the_fail_closed_rail() {
    let source = r"
policy failing { term t { set med route.origin-as; accept } }

test any-error-passes {
    route { }
    expect failing == error
}

test kind-pinned-passes {
    route { }
    expect failing == error absent-operand
}
";
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

/// A clean verdict is not an error (and vice versa): `== error` fails
/// on a clean reject, `== reject` fails on an erroring evaluation with
/// the error (kind, policy, term) rendered, and a kind-pinned `error`
/// fails on a different kind.
#[test]
fn error_expectation_mismatches_render_the_divergence() {
    let source = r"
policy clean-reject { term t { reject } }
policy failing { term t { set med route.origin-as; accept } }

test clean-reject-is-not-an-error {
    route { }
    expect clean-reject == error
}

test error-is-not-a-clean-reject {
    route { }
    expect failing == reject
}

test wrong-kind-fails {
    route { }
    expect failing == error divide-by-zero
}
";
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert_eq!(report.total, 3);
    assert_eq!(report.failures.len(), 3, "{:?}", report.failures);
    let by_name = |name: &str| {
        report
            .failures
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("{name} should fail"))
            .message
            .clone()
    };
    assert!(
        by_name("clean-reject-is-not-an-error")
            .contains("expected an evaluation error, got reject"),
        "{:?}",
        report.failures
    );
    let msg = by_name("error-is-not-a-clean-reject");
    assert!(
        msg.contains(
            "expected reject, got evaluation error: absent-operand in policy failing term t"
        ),
        "{msg}"
    );
    assert!(
        msg.contains("use `== error absent-operand`"),
        "steers to the pinning form: {msg}"
    );
    let msg = by_name("wrong-kind-fails");
    assert!(
        msg.contains("expected error divide-by-zero, got error absent-operand"),
        "{msg}"
    );
}

/// An unknown error kind after `== error` is a compile diagnostic with
/// a closest-label suggestion, and `with` assertions cannot follow
/// `== error` (an error discards all modifications).
#[test]
fn error_expectation_grammar_diagnostics() {
    let (_, rendered) = diagnostics_of(
        "policy p { term t { reject } }
         test t { route { } expect p == error divide-by-zeroo }",
    );
    assert!(
        rendered.contains("`divide-by-zeroo` is not an evaluation-error kind"),
        "{rendered}"
    );
    assert!(
        rendered.contains("did you mean `divide-by-zero`?"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of(
        "policy p { term t { reject } }
         test t { route { } expect p == error with med 5 }",
    );
    assert!(
        rendered.contains("`with` assertions cannot follow `== error`"),
        "{rendered}"
    );
}

#[test]
fn retired_arithmetic_error_expectations_have_a_migration_hint() {
    for kind in ["overflow", "underflow", "clamp-inverted"] {
        let (_, rendered) = diagnostics_of(&format!(
            "policy p {{ term t {{ set med route.med + 1; accept }} }}
             test t {{ route {{ med 4294967295 }} expect p == error {kind} }}"
        ));
        assert!(
            rendered.contains(&format!("`{kind}` is a retired evaluation-error kind")),
            "{rendered}"
        );
        assert!(rendered.contains("arithmetic now saturates"), "{rendered}");
        assert!(
            rendered.contains("expect the resulting verdict and modifications"),
            "{rendered}"
        );
    }
}

mod reserved_community_bindings {
    use super::diagnostics_of;

    // Existing literals and RFC-assigned names reserved before literal support.
    const NAMES: &[&str] = &[
        "NO_EXPORT",
        "NO_ADVERTISE",
        "NO_EXPORT_SUBCONFED",
        "BLACKHOLE",
        "GRACEFUL_SHUTDOWN",
        "OV_VALID",
        "OV_NOT_FOUND",
        "OV_INVALID",
        "NOPEER",
        "ACCEPT_OWN",
        "LLGR_STALE",
        "NO_LLGR",
        "STANDBY_PE",
    ];

    fn rejects(template: &str, kind: &str) {
        for name in NAMES {
            let (_, rendered) = diagnostics_of(&template.replace("NAME", name));
            assert!(
                rendered.contains(&format!(
                    "{kind} `{name}` has the name of a well-known community"
                )),
                "{name}: {rendered}"
            );
            assert!(rendered.contains("rename"), "{rendered}");
        }
    }

    #[test]
    fn policy_let() {
        rejects(
            "policy p { term t { let NAME = 1; set med NAME; accept } }",
            "binding",
        );
    }

    #[test]
    fn loop_variable() {
        rejects(
            "policy p { term t { for NAME in route.communities { remove community NAME } accept } }",
            "binding",
        );
    }

    #[test]
    fn function_parameter() {
        rejects(
            "fn f(NAME: u32) -> u32 { NAME } policy p { term t { set med f(1); accept } }",
            "parameter",
        );
    }

    #[test]
    fn function_let() {
        rejects(
            "fn f(x: u32) -> u32 { let NAME = x; NAME }
             policy p { term t { set med f(1); accept } }",
            "binding",
        );
    }

    #[test]
    fn policy_parameter_and_sets_share_the_reservation() {
        rejects(
            "policy p(NAME: u32) { term t { set med NAME; accept } }",
            "parameter",
        );
        for (kind, entry) in [
            ("community-set", "65000:1"),
            ("prefix-set", "192.0.2.0/24"),
            ("asn-set", "65000"),
        ] {
            rejects(&format!("{kind} NAME {{ {entry} }}"), kind);
        }
        rejects("dataset community-set NAME", "dataset");
    }

    #[test]
    fn other_names_and_existing_literals_still_work() {
        let source = r"
fn value(LOCAL: u32) -> u32 { let ACCEPT_OWN_COUNT = LOCAL; ACCEPT_OWN_COUNT }
policy p(NO_EXPORT_COUNT: u32) {
    term t {
        let no_export = NO_EXPORT_COUNT;
        for VALUE in route.communities { remove community VALUE }
        set med value(no_export);
        add community NO_EXPORT;
        accept
    }
}
test allowed {
    route { communities [65000:1] }
    expect p(7) == accept with med 7, removes community 65000:1, community NO_EXPORT
}
";
        let report = super::run_rpol_tests(source).expect("non-reserved names compile");
        assert!(report.all_passed(), "{:?}", report.failures);
        // Reserving an identifier does not implement its community literal.
        let (_, rendered) =
            diagnostics_of("policy p { term t { add community ACCEPT_OWN; accept } }");
        assert!(rendered.contains("ACCEPT_OWN"), "{rendered}");
    }
}

/// `error` stays contextual: a policy (or set) named `error` keeps
/// compiling and keeps being referencable from expects.
#[test]
fn policy_named_error_still_works() {
    let source = r"
policy error { term t { accept } }

test error-policy-accepts {
    route { }
    expect error == accept
}
";
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

/// The attribution surface carries the evaluation error (LAN-301):
/// `eval_error` is `Some` with kind/policy/term on the error rail and
/// `None` on a clean deny — the discriminator the test runner and the
/// metrics sites read.
#[test]
fn evaluation_carries_eval_error_on_the_error_rail_only() {
    let chain = compile_ok(
        "policy p {
            term guard { set med route.origin-as; accept }
            term rest { reject }
         }",
    );
    let mut ctx = absent_ctx();
    let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
    assert_eq!(result.action, PolicyAction::Deny);
    let error = evaluation.eval_error.expect("error rail carries blame");
    assert_eq!(
        error.kind,
        crate::eval::EvalErrorKind::AbsentField(crate::ir::ValueField::OriginAs)
    );
    assert_eq!(error.policy.as_deref(), Some("p"));
    assert_eq!(error.term.as_deref(), Some("guard"));

    ctx.origin_asn = Some(64500);
    let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(evaluation.eval_error, None);

    // Clean deny (guard non-match falls to the reject term): no error.
    let clean = compile_ok("policy p { term t { reject } }");
    let (result, evaluation) = clean.evaluate_with_attribution(&absent_ctx());
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(evaluation.eval_error, None);
}

// ── `let` bindings (LAN-302) ───────────────────────────────────────

/// The issue's surface example: term-body `let`s lower to Bind terms
/// with sequential slots, are readable in guards (including as the
/// LEFT side of a comparison) and in `set` value expressions, and the
/// policy evaluates them per route.
#[test]
fn let_bindings_lower_to_bind_terms_and_evaluate() {
    let chain = compile_ok(
        "policy p {
            term score {
                let origin = route.origin-as
                let penalty = route.as-path.len * 10
                if penalty >= route.med { reject }
                if origin == 64500 { set med penalty; accept }
            }
            term rest { accept }
         }",
    );

    // IR shape: two Bind terms, slots 0 and 1, guarded by True.
    let terms = &chain.policies[0].terms;
    let binds: Vec<(u8, &str)> = terms
        .iter()
        .filter_map(|term| match &term.action {
            TermAction::Bind { slot, name, .. } => Some((*slot, &**name)),
            _ => None,
        })
        .collect();
    assert_eq!(binds, vec![(0, "origin"), (1, "penalty")]);

    // Route: origin 64500, path len 2 → penalty 20, med 100 → accept
    // with med 20 (a binding read inside a body's set expression).
    let mut ctx = absent_ctx();
    ctx.as_path_len = 2;
    ctx.origin_asn = Some(64500);
    ctx.med = Some(100);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(20));

    // Route: med 5 → penalty 20 >= 5 → reject.
    ctx.med = Some(5);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
}

/// Deterministic shadowing: a `let` may shadow a parameter and an
/// outer binding; the innermost declaration wins in value positions,
/// and initializers read the scope *before* their own declaration.
#[test]
fn let_shadows_parameters_and_outer_bindings() {
    let mut store = SetStore::new();
    let file = super::RpolFile::parse(
        "policy p(x: u32) {
            term t {
                let x = x + 1
                let x = x * 2
                if route.med >= 1 { let x = x + 100; set med x; set local-pref x }
                accept
            }
         }",
    )
    .expect("compiles");
    let chain = file.compile_policy("p", &[10], &mut store).expect("policy");
    let mut ctx = absent_ctx();
    ctx.med = Some(1);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    // param 10 → +1 = 11 → *2 = 22 → body +100 = 122.
    assert_eq!(result.modifications.set_med, Some(122));
    assert_eq!(result.modifications.set_local_pref, Some(122));
}

/// Shadowing a contextual identifier is position-typed (the #764
/// `origin` precedent): `let origin` wins in value positions while
/// `prepend as origin` keeps its computed-operand meaning.
#[test]
fn let_origin_shadows_only_value_positions() {
    let chain = compile_ok(
        "policy p {
            term t {
                let origin = 7
                set med origin
                prepend as origin 2
                accept
            }
         }",
    );
    let mut ctx = absent_ctx();
    ctx.origin_asn = Some(64496);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.set_med,
        Some(7),
        "value position: the binding"
    );
    assert_eq!(
        result.modifications.as_path_prepend,
        [crate::AsPathPrepend::asn(64496, 2)],
        "operand position: the route's origin AS"
    );
}

/// Branch visibility: a `let` inside an `if` (or `else`) body is not
/// visible outside it — afterwards in the term, or in the other branch.
#[test]
fn branch_locals_are_scoped_to_their_body() {
    let (_, rendered) = diagnostics_of(
        "policy p { term t { if route.med >= 10 { let x = 1; set med x } set local-pref x; accept } }",
    );
    assert!(
        rendered.contains("unknown parameter or binding `x`"),
        "{rendered}"
    );

    let (_, rendered) = diagnostics_of(
        "policy p { term t { if route.med >= 10 { let x = 1 } else { set med x } accept } }",
    );
    assert!(
        rendered.contains("unknown parameter or binding `x`"),
        "{rendered}"
    );

    // And bindings never cross terms.
    let (_, rendered) =
        diagnostics_of("policy p { term a { let x = 1 } term b { set med x; accept } }");
    assert!(
        rendered.contains("unknown parameter or binding `x`"),
        "{rendered}"
    );
}

/// Definite assignment: use before definition is a compile error at
/// the use's span, not a runtime zero.
#[test]
fn use_before_definition_is_a_compile_error() {
    let (diags, rendered) = diagnostics_of("policy p { term t { set med y; let y = 5; accept } }");
    assert!(
        rendered.contains("unknown parameter or binding `y`"),
        "{rendered}"
    );
    assert_ne!(diags.0.len(), 0);
}

/// The `MAX_LOCALS` boundary: 64 bindings in one scope compile; the
/// 65th is rejected with a span. A term scope plus a full body scope
/// (64 + 64 = the whole frame) still compiles and evaluates.
#[test]
fn slot_exhaustion_at_the_limit_boundary() {
    let lets = |n: usize| -> String {
        (0..n).fold(String::new(), |mut src, i| {
            use std::fmt::Write as _;
            let _ = write!(src, "let v{i} = {i}; ");
            src
        })
    };

    let ok = format!(
        "policy p {{ term t {{ {} set med v63; accept }} }}",
        lets(64)
    );
    let chain = compile_ok(&ok);
    let result = chain.evaluate(&absent_ctx());
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(63));

    let over = format!("policy p {{ term t {{ {} accept }} }}", lets(65));
    let mut store = SetStore::new();
    let diags = compile_rpol(&over, &mut store).expect_err("65th binding rejected");
    let rendered = diags.render("test.rpol", &over, false);
    assert!(
        rendered.contains("more than 64 `let` bindings in one scope"),
        "{rendered}"
    );
    // Exactly one diagnostic: the cap fires once, at the 65th.
    assert_eq!(diags.0.len(), 1, "{rendered}");

    // Both nesting levels full: 64 term-scope + 64 body-scope bindings
    // fit the 128-slot frame exactly.
    let full = format!(
        "policy p {{ term t {{ {} if route.med >= 0 {{ {} set med b63 }} set local-pref v63; accept }} }}",
        lets(64),
        (0..64).fold(String::new(), |mut src, i| {
            use std::fmt::Write as _;
            let _ = write!(src, "let b{i} = v63 + {i}; ");
            src
        }),
    );
    let chain = compile_ok(&full);
    let result = chain.evaluate(&absent_ctx());
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(63 + 63));
    assert_eq!(result.modifications.set_local_pref, Some(63));
}

/// Initializers ride the LAN-299 eval-error rails: a checked-arithmetic
/// failure (or absent operand) in a `let` initializer is the same
/// uniform Deny — staged modifications discarded, error counter
/// bumped — whether or not the binding is ever read.
#[test]
fn initializer_errors_deny_and_discard_staged_mods() {
    use crate::eval::PolicyHitCounters;

    let chain = compile_ok(
        "policy p {
            term t {
                set local-pref 500
                let x = route.origin-as
                set med x
                accept
            }
         }",
    );
    let counters = PolicyHitCounters::for_chain(&chain);

    // origin 64600: x = 64600, everything applies.
    let mut ctx = absent_ctx();
    ctx.origin_asn = Some(64_600);
    let result = chain.evaluate_counting(&ctx, &counters);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_local_pref, Some(500));
    assert_eq!(result.modifications.set_med, Some(64_600));
    assert_eq!(counters.eval_errors(), 0);

    // No origin AS: the initializer has no value, so `x` carries that
    // state and `set med x` needs a value → uniform Deny, the staged
    // local-pref discarded, counter bumped.
    ctx.origin_asn = None;
    let result = chain.evaluate_counting(&ctx, &counters);
    assert_eq!(result.action, PolicyAction::Deny);
    assert!(result.modifications.is_empty(), "staged mods discarded");
    assert_eq!(counters.eval_errors(), 1);

    // The recording walk (dry runs) agrees.
    let mut hits = chain.zero_term_hits();
    let recorded = chain.evaluate_recording_hits(&ctx, &mut hits);
    assert_eq!(recorded.action, PolicyAction::Deny);
    assert!(recorded.modifications.is_empty());

    // A binding no action uses never denies (LAN-2790): it carries the
    // missing state, and only an action that needs the value fails.
    let chain = compile_ok(
        "policy p { term t { let unused = route.origin-as; accept } term rest { accept } }",
    );
    let ctx = absent_ctx(); // no origin → absent operand
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
}

/// A `let` executes at its statement position: a decision *before* it
/// short-circuits the walk and the initializer never runs.
#[test]
fn let_after_a_decision_never_evaluates() {
    let chain = compile_ok(
        "policy p {
            term t {
                if route.med >= 100 { accept }
                let x = route.origin-as
                if x == 1 { reject }
                accept
            }
         }",
    );
    // med 200, absent origin: decided before the let → no error.
    let mut ctx = absent_ctx();
    ctx.med = Some(200);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
    // med 5, absent origin: the let runs, `x` has no value, and the
    // condition on it is false (LAN-2790) → the trailing accept.
    ctx.med = Some(5);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
    // An action that needs the value denies; skipped, it never runs.
    let chain = compile_ok(
        "policy p { term t { if route.med >= 10 { let x = route.origin-as; set med x } accept } }",
    );
    let mut ctx = absent_ctx();
    ctx.med = Some(5);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
    ctx.med = Some(20);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
}

/// The staged-mutation pin from the issue: reads always observe the
/// ORIGINAL route — `set med 500` stages, and a following
/// `let x = route.med` still sees the pre-staging MED. Read-back is
/// out of scope (it breaks memoization; needs its own ADR).
#[test]
fn reads_see_the_original_route_never_staged_writes() {
    let chain = compile_ok(
        "policy p {
            term t {
                set med 500
                let x = route.med
                if x >= 500 { reject }
                set local-pref x
                accept
            }
         }",
    );
    let mut ctx = absent_ctx();
    ctx.med = Some(7);
    let result = chain.evaluate(&ctx);
    // If reads observed staged writes, x would be 500 and the route
    // would have been rejected.
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(500));
    assert_eq!(
        result.modifications.set_local_pref,
        Some(7),
        "x = original med"
    );
}

/// Reload determinism (ADR-0103 Decision 5): compiling the same source
/// twice yields structurally identical chains — term split, slot
/// assignment, everything the live-impact planner diffs.
#[test]
fn identical_source_compiles_to_identical_ir() {
    let source = "policy p {
        term t {
            let a = route.med + 1
            if route.as-path.len >= 2 { let b = a * 2; set med b }
            if route.as-path.len <= 1 { let c = a + 3; set med c }
            set local-pref a
            accept
        }
     }";
    assert_eq!(compile_ok(source), compile_ok(source));
}

/// Parity: factoring a repeated subexpression through a `let`
/// evaluates identically to the fully inlined form, across verdicts
/// and modifications.
#[test]
fn let_parity_with_inlined_form() {
    let with_let = compile_ok(
        "policy p {
            term t {
                let penalty = route.as-path.len * 10
                if penalty >= route.med { reject }
                if penalty <= 20 { set med penalty; accept }
            }
            term rest { accept }
         }",
    );
    let inlined = compile_ok(
        "policy p {
            term t {
                if route.as-path.len * 10 >= route.med { reject }
                if route.as-path.len * 10 <= 20 { set med route.as-path.len * 10; accept }
            }
            term rest { accept }
         }",
    );
    for len in [0usize, 1, 2, 3, 9] {
        for med in [0u32, 5, 20, 21, 100] {
            let mut ctx = absent_ctx();
            ctx.as_path_len = len;
            ctx.med = Some(med);
            assert_eq!(
                with_let.evaluate(&ctx),
                inlined.evaluate(&ctx),
                "len {len} med {med}"
            );
        }
    }
}

/// `apply` targets may not declare bindings this slice: the target
/// inlines as a pure predicate with no term walk to execute Bind
/// terms in (LAN-304 `fn` is the composition vehicle).
#[test]
fn apply_of_a_let_policy_is_rejected() {
    let (_, rendered) = diagnostics_of(
        "policy uses-let { term t { let x = 1; if route.med >= x { accept } } term rest { reject } }
         policy outer { term t { if apply(uses-let) { accept } } }",
    );
    assert!(
        rendered.contains("cannot `apply` policy `uses-let`: it declares `let` bindings"),
        "{rendered}"
    );
    assert!(rendered.contains("first `let` is here"), "{rendered}");
}

/// Bindings are runtime values: compile-time-constant positions
/// (prepend arguments, `apply` args, `contains`) reject them with a
/// dedicated diagnostic, not "unknown parameter".
#[test]
fn let_in_const_position_is_rejected() {
    let (_, rendered) =
        diagnostics_of("policy p { term t { let x = 3; prepend as 65001 x; accept } }");
    assert!(rendered.contains("`x` is a `let` binding"), "{rendered}");

    let (_, rendered) = diagnostics_of("policy p { term t { let x = 3; prepend as x 2; accept } }");
    assert!(rendered.contains("`x` is a `let` binding"), "{rendered}");
    assert!(rendered.contains("literal or parameter"), "{rendered}");

    // Enum positions are position-typed: the member spelling wins and
    // a non-member binding name is a type error, never a u32 read.
    let (_, rendered) =
        diagnostics_of("policy p { term t { let x = 1; if route.rpki == x { reject } accept } }");
    assert!(
        rendered.contains("`x` is a u32 `let` binding; `route.rpki` is an enum field"),
        "{rendered}"
    );
}

/// A binding read on the RIGHT of a plain u32-field comparison lowers
/// to the checked value-comparison node, which treats a missing operand
/// as false, like every form (LAN-2790).
#[test]
fn cmp_against_a_binding_lowers_to_value_cmp() {
    let chain = compile_ok(
        "policy p { term t { let x = 64500; if route.origin-as == x { reject } } term rest { accept } }",
    );
    // The guard is a ValueCmp, not an OriginAsEq scalar node.
    assert!(
        chain.policies[0].terms.iter().any(|term| matches!(
            &term.guard,
            crate::ir::MatchExpr::ValueCmp(node)
                if matches!(node.rhs, crate::ir::ValueExpr::Local { slot: 0, .. })
        )),
        "expected a ValueCmp guard reading slot 0"
    );
    // Present origin: matches → reject.
    let mut ctx = absent_ctx();
    ctx.origin_asn = Some(64500);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
    // Absent origin: false, like the never-match scalar node.
    assert_eq!(chain.evaluate(&absent_ctx()).action, PolicyAction::Permit);
}

/// `peer.asn` in a `let` initializer reads peer identity — the chain
/// must disqualify update-group sharing even if the value is unused.
/// Bindings over route fields alone never do.
#[test]
fn peer_asn_initializer_registers_peer_context() {
    let peer = compile_ok("policy p { term t { let a = peer.asn; accept } }");
    assert!(peer.requires_peer_context());

    let route_only = compile_ok("policy p { term t { let a = route.med + 1; set med a; accept } }");
    assert!(!route_only.requires_peer_context());
}

/// Explain traces render Bind terms in source form, resolve binding
/// reads in modification lines, and agree with the live verdict —
/// including on initializer errors.
#[test]
fn let_explain_renders_and_agrees() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;

    let compiled = compile_ok(
        "policy p {
            term t {
                let x = route.med + 1
                set med x
                accept
            }
         }",
    );
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    let mut ctx = absent_ctx();
    ctx.med = Some(7);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, chain.evaluate(&ctx).action);
    assert_eq!(trace.action, PolicyAction::Permit);
    let step = &trace.steps[0];
    assert!(
        step.term_traces
            .iter()
            .any(|line| line.contains("let x = route.med + 1")),
        "{:?}",
        step.term_traces
    );
    assert!(
        step.modifications
            .iter()
            .any(|line| line.contains("med 7 -> x = 8")),
        "{:?}",
        step.modifications
    );

    // An erroring initializer renders the error in place of a verdict
    // and the trace verdict agrees with the live Deny.
    let compiled =
        compile_ok("policy p { term t { let x = route.origin-as; accept } term rest { accept } }");
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        std::sync::Arc::new(compiled),
    )]);
    let ctx = absent_ctx();
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(trace.action, chain.evaluate(&ctx).action);
    // An initializer that cannot be computed binds the missing state; no
    // action needs it, so the route is accepted (LAN-2790) and the trace
    // says why the binding has no value.
    assert_eq!(trace.action, PolicyAction::Permit);
    assert!(
        trace.steps[0]
            .term_traces
            .iter()
            .any(|line| line.contains("`x` has no value (`route.origin-as` has no value")),
        "{:?}",
        trace.steps[0].term_traces
    );
}

/// `let` is contextual, not reserved (ADR-0103 Decision 2.2): sets and
/// parameters named `let` keep working.
#[test]
fn let_is_not_a_reserved_word() {
    let chain = compile_ok(
        "asn-set let { 64500 }
         policy p(let: u32) {
            term t { if route.med >= let { reject } }
            term o { if route.origin-as in let { reject } }
            term rest { accept }
         }",
    );
    // Zero-parameter chain skips the parameterized policy; the file
    // still typechecks and the set named `let` interned.
    assert_eq!(chain.asn_set_names[0].as_deref(), Some("let"));
}

/// In-language `test` fixtures exercise let-heavy policies end to end
/// through `rbgp policy check`.
#[test]
fn in_language_tests_cover_let_bindings() {
    let source = r#"
policy dampen {
    term score {
        let penalty = route.as-path.len * 10
        if penalty >= route.med { reject }
        set med penalty
        accept
    }
}
policy shadow(base: u32) {
    term t {
        let base = base + 1
        if route.med >= 1 { let base = base * 2; set local-pref base; accept }
        set local-pref base
        accept
    }
}
policy eager-error {
    term t { let x = route.origin-as; set med x; accept }
    term rest { accept }
}

test dampen-rejects-long-paths {
    route { as-path "65001 65002 65003"; med 25 }
    expect dampen == reject
}

test dampen-scores-short-paths {
    route { as-path "65001 65002"; med 100 }
    expect dampen == accept with med 20
}

test shadow-inner-binding-wins {
    route { med 5 }
    expect shadow(10) == accept with local-pref 22
}

test shadow-outer-binding-on-fallthrough {
    route { }
    expect shadow(10) == accept with local-pref 11
}

test absent-origin-initializer-denies {
    route { as-path "{64500 64501}" }
    expect eager-error == error absent-operand
}
"#;
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert_eq!(report.total, 5);
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

// ── bounded loops (LAN-303) ────────────────────────────────────────

/// A context with a typed `AS_PATH`: one `AS_SEQUENCE` plus an
/// optional trailing `AS_SET`, leaked like the other test contexts.
fn as_path_ctx(seq: &[u32], set: &[u32], communities: &[u32]) -> RouteContext<'static> {
    use rustbgpd_wire::{AsPath, AsPathSegment};
    let mut segments = Vec::new();
    if !seq.is_empty() {
        segments.push(AsPathSegment::AsSequence(seq.to_vec()));
    }
    if !set.is_empty() {
        segments.push(AsPathSegment::AsSet(set.to_vec()));
    }
    let path: &'static AsPath = Box::leak(Box::new(AsPath { segments }));
    RouteContext {
        as_path: Some(path),
        ..route_ctx(v4(10, 0, 0, 0, 24), communities, RpkiValidation::NotFound)
    }
}

const STD_65000_100: u32 = (65000 << 16) | 0x64;
const STD_65000_200: u32 = (65000 << 16) | 0xC8;
const STD_65001_1: u32 = (65001 << 16) | 0x1;

#[test]
fn loop_over_communities_guards_membership() {
    // Route-server shape: reject any route carrying a scrub-set
    // community, via per-element membership.
    let chain = compile_ok(
        "community-set scrub { 65000:100, 65000:200 }
         policy p { term t { for c in route.communities { if c in scrub { reject } } accept } }",
    );
    let tagged = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[STD_65001_1, STD_65000_200],
        RpkiValidation::NotFound,
    );
    assert_eq!(chain.evaluate(&tagged).action, PolicyAction::Deny);
    let clean = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[STD_65001_1],
        RpkiValidation::NotFound,
    );
    assert_eq!(chain.evaluate(&clean).action, PolicyAction::Permit);
}

#[test]
fn loop_scrub_removes_each_matching_community() {
    // The scrub loop proper: `remove community <loop-var>` stages the
    // matched value per iteration.
    let chain = compile_ok(
        "community-set scrub { 65000:100, 65000:200 }
         policy p { term t { for c in route.communities { if c in scrub { remove community c } } accept } }",
    );
    let ctx = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[STD_65000_100, STD_65001_1, STD_65000_200],
        RpkiValidation::NotFound,
    );
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.communities_remove,
        vec![STD_65000_100, STD_65000_200],
        "each matched community staged, in iteration order"
    );
}

#[test]
fn loop_var_compares_against_community_literal() {
    // A standard community literal is a u32 in value position.
    let chain = compile_ok(
        "policy p { term t { for c in route.communities { if c == 65000:100 { reject } } accept } }",
    );
    let hit = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[STD_65000_100],
        RpkiValidation::NotFound,
    );
    assert_eq!(chain.evaluate(&hit).action, PolicyAction::Deny);
    let miss = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[STD_65000_200],
        RpkiValidation::NotFound,
    );
    assert_eq!(chain.evaluate(&miss).action, PolicyAction::Permit);
}

#[test]
fn as_path_iteration_wire_order_with_duplicates_and_sets() {
    // Every ASN in wire order: prepend duplicates preserved, AS_SET
    // members yielded individually. Observed via a per-iteration
    // community add (list adds accumulate per execution).
    let chain = compile_ok(
        "policy p { term t { for asn in route.as-path { add community 65009:9 } accept } }",
    );
    let ctx = as_path_ctx(&[65001, 65001, 65002], &[64500, 64501], &[]);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.communities_add.len(),
        5,
        "3 sequence ASNs (duplicate prepend kept) + 2 AS_SET members"
    );
    // An absent typed path iterates zero times.
    let no_path = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    assert_eq!(
        chain.evaluate(&no_path).modifications.communities_add.len(),
        0
    );
}

#[test]
fn as_path_loop_asn_set_guard() {
    let chain = compile_ok(
        "asn-set bogons { 64512, 65535 }
         policy p { term t { for asn in route.as-path { if asn in bogons { reject } } accept } }",
    );
    assert_eq!(
        chain
            .evaluate(&as_path_ctx(&[65001, 64512], &[], &[]))
            .action,
        PolicyAction::Deny
    );
    assert_eq!(
        chain
            .evaluate(&as_path_ctx(&[65001, 65002], &[], &[]))
            .action,
        PolicyAction::Permit
    );
}

#[test]
fn set_iteration_is_canonical_order_and_deterministic() {
    // Reversed insertion order interns to the same canonical set, so
    // the compiled chains are equal and iteration order (observed via
    // per-iteration adds) is the sorted member order.
    let a = compile_ok(
        "asn-set s { 65003, 65001, 65002 }
         policy p { term t { for asn in s { add community 65009:9 } accept } }",
    );
    let b = compile_ok(
        "asn-set s { 65002, 65001, 65003, 65001 }
         policy p { term t { for asn in s { add community 65009:9 } accept } }",
    );
    assert_eq!(a, b, "reversed/duplicated insertion compiles identically");
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    assert_eq!(a.evaluate(&ctx).modifications.communities_add.len(), 3);
    // Iteration order: prove via a value comparison that fires only on
    // the *first* element being the smallest member.
    let first_probe = compile_ok(
        "asn-set s { 65003, 65001, 65002 }
         policy p { term t { for asn in s { if asn == 65001 { reject } break } accept } }",
    );
    assert_eq!(
        first_probe.evaluate(&ctx).action,
        PolicyAction::Deny,
        "canonical (sorted) order iterates 65001 first"
    );
}

#[test]
fn break_exits_innermost_loop_only() {
    // Inner loop breaks on its first iteration; the outer loop still
    // runs every iteration. 3 outer × (1 inner add) + 3 outer adds.
    let chain = compile_ok(
        "asn-set outer { 1, 2, 3 }
         asn-set inner { 10, 20 }
         policy p { term t {
             for a in outer {
                 for b in inner { add community 65009:1; break }
                 add community 65009:2
             }
             accept
         } }",
    );
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.communities_add.len(),
        6,
        "3 inner first-iteration adds + 3 outer adds — break is loop-local"
    );
}

#[test]
fn continue_skips_to_next_iteration() {
    let chain = compile_ok(
        "asn-set s { 1, 2, 3, 4 }
         policy p { term t {
             for a in s {
                 if a <= 2 { continue }
                 add community 65009:9
             }
             accept
         } }",
    );
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let result = chain.evaluate(&ctx);
    assert_eq!(
        result.modifications.communities_add.len(),
        2,
        "elements 1 and 2 skipped by continue"
    );
}

#[test]
fn loop_var_scoping_and_shadowing() {
    // The loop var shadows an outer `let`; a body `let` shadows the
    // loop var; the outer binding is intact after the loop.
    let chain = compile_ok(
        "asn-set s { 7 }
         policy p { term t {
             let x = 100;
             for x in s {
                 let x = x;
                 if x == 7 { add community 65009:8 }
             }
             set med x;
             accept
         } }",
    );
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.communities_add.len(),
        1,
        "body let read the loop var (7) and shadowed it"
    );
    assert_eq!(
        result.modifications.set_med,
        Some(100),
        "outer binding unshadowed after the loop"
    );
}

#[test]
fn staged_add_never_extends_its_own_iteration() {
    // Reads see the arrived route (staged mods are not read back), so
    // a loop adding communities while iterating them runs exactly once
    // per *arrived* community — pinned against self-extension.
    let chain = compile_ok(
        "policy p { term t { for c in route.communities { add community 65009:9 } accept } }",
    );
    let ctx = route_ctx(
        v4(10, 0, 0, 0, 24),
        &[STD_65000_100, STD_65000_200],
        RpkiValidation::NotFound,
    );
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(
        result.modifications.communities_add.len(),
        2,
        "exactly one add per arrived community — no self-extension"
    );
}

#[test]
fn verdict_mid_loop_terminates_policy_with_staged_mods() {
    // `accept` inside the loop decides the policy at that iteration;
    // earlier iterations' staged modifications merge under it, and
    // later terms never run.
    let chain = compile_ok(
        "asn-set s { 1, 2, 3 }
         policy p {
             term t {
                 for a in s {
                     add community 65009:9;
                     if a == 2 { set med 42; accept }
                 }
             }
             term never { set local-pref 999; accept }
         }",
    );
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let result = chain.evaluate(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(42));
    assert_eq!(
        result.modifications.communities_add.len(),
        2,
        "iterations 1 and 2 staged adds; iteration 3 never ran"
    );
    assert_eq!(
        result.modifications.set_local_pref, None,
        "later term never ran"
    );
}

#[test]
fn fuel_accounting_is_exact() {
    // Consumed fuel == loop iterations, nothing else: straight-line
    // code pays zero; nested loops pay per entered iteration.
    let flat = compile_ok(
        "asn-set s { 1, 2, 3, 4, 5 }
         policy p { term t { for a in s { if a == 0 { break } } accept } }",
    );
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let (result, consumed) = flat.evaluate_measuring_fuel(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(consumed, 5, "one fuel step per iteration, exactly");

    let nested = compile_ok(
        "asn-set outer { 1, 2, 3 }
         asn-set inner { 10, 20 }
         policy p { term t { for a in outer { for b in inner { if b == 0 { break } } } accept } }",
    );
    let (_, consumed) = nested.evaluate_measuring_fuel(&ctx);
    assert_eq!(
        consumed,
        3 + 3 * 2,
        "outer iterations + entered inner iterations"
    );

    let loop_free = compile_ok("policy p { term t { if route.med <= 100 { set med 5 } accept } }");
    let (_, consumed) = loop_free.evaluate_measuring_fuel(&ctx);
    assert_eq!(consumed, 0, "loop-free walks never touch fuel");
}

#[test]
fn oversized_community_list_caps_then_errors_closed() {
    use crate::eval::PolicyHitCounters;
    // A peer-supplied route with more communities than the per-loop
    // cap (possible with RFC 8654 extended messages): the 4097th
    // element is an evaluation error — uniform Deny + counter, never
    // silent truncation.
    let chain = compile_ok(
        "policy p { term t { for c in route.communities { if c == 1:1 { reject } } accept } }",
    );
    let many: Vec<u32> = (0..5000u32).collect();
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &many, RpkiValidation::NotFound);
    let counters = PolicyHitCounters::for_chain(&chain);
    let result = chain.evaluate_counting(&ctx, &counters);
    assert_eq!(
        result.action,
        PolicyAction::Deny,
        "cap-then-error fails closed"
    );
    assert_eq!(counters.eval_errors(), 1);

    // Exactly at the cap: completes cleanly (no elements remain).
    let exact: Vec<u32> = (0..4096u32).collect();
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &exact, RpkiValidation::NotFound);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
}

#[test]
fn oversized_as_path_caps_then_errors_closed() {
    let chain = compile_ok(
        "policy p { term t { for asn in route.as-path { if asn == 0 { reject } } accept } }",
    );
    let long: Vec<u32> = (1..=5000u32).collect();
    let ctx = as_path_ctx(&long, &[], &[]);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
    let realistic: Vec<u32> = (1..=500u32).collect();
    assert_eq!(
        chain.evaluate(&as_path_ctx(&realistic, &[], &[])).action,
        PolicyAction::Permit
    );
}

#[test]
fn fuel_exhausts_across_a_chain_of_loops() {
    use crate::eval::PolicyHitCounters;
    // Each policy's loop fits its own compile-time budget, but the
    // chain compounds at runtime: 300 policies × 4096 iterations >
    // MAX_EVAL_COST — the fuel rail denies with a counter.
    use std::fmt::Write as _;
    let mut source = String::new();
    for i in 0..300 {
        let _ = writeln!(
            source,
            "policy p{i} {{ term t {{ for c in route.communities {{ if c == 1:1 {{ reject }} }} accept }} }}"
        );
    }
    let chain = compile_ok(&source);
    let exact: Vec<u32> = (0..4096u32).collect();
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &exact, RpkiValidation::NotFound);
    let counters = PolicyHitCounters::for_chain(&chain);
    let result = chain.evaluate_counting(&ctx, &counters);
    assert_eq!(
        result.action,
        PolicyAction::Deny,
        "fuel exhaustion fails closed"
    );
    assert_eq!(counters.eval_errors(), 1);
    let (_, consumed) = chain.evaluate_measuring_fuel(&ctx);
    assert_eq!(
        consumed,
        crate::eval::MAX_EVAL_COST,
        "every fuel step spent"
    );
}

#[test]
fn nested_loops_at_the_cap_compile_and_run_deeper_is_rejected() {
    let four = "
        asn-set s { 1, 2 }
        policy p { term t {
            for a in s { for b in s { for c in s { for d in s {
                add community 65009:9
            } } } }
            accept
        } }";
    let chain = compile_ok(four);
    let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    let result = chain.evaluate(&ctx);
    assert_eq!(
        result.modifications.communities_add.len(),
        16,
        "2^4 innermost executions at the nesting cap"
    );

    let five = "
        asn-set s { 1, 2 }
        policy p { term t {
            for a in s { for b in s { for c in s { for d in s { for e in s {
                add community 65009:9
            } } } } }
            accept
        } }";
    let (_, rendered) = diagnostics_of(five);
    assert!(
        rendered.contains("loops nest more than 4 deep"),
        "{rendered}"
    );
}

#[test]
fn nested_attribute_loops_exceed_the_evaluation_budget() {
    // 4096 × 4096 body steps: rejected at compile time by the cost DP,
    // not metered per route.
    let (_, rendered) = diagnostics_of(
        "policy p { term t {
            for a in route.as-path { for c in route.communities { if c == 1:1 { reject } } }
            accept
        } }",
    );
    assert!(
        rendered.contains("exceeds the worst-case evaluation budget"),
        "{rendered}"
    );
}

#[test]
fn only_finite_u32_sources_iterate() {
    for (source, expect) in [
        ("route.large-communities", "not iterable"),
        ("route.ext-communities", "not iterable"),
        ("route.local-pref", "not iterable"),
        ("peer.asn", "not iterable"),
        ("route.as-path.len", "not iterable"),
    ] {
        let (_, rendered) = diagnostics_of(&format!(
            "policy p {{ term t {{ for x in {source} {{ if x == 1 {{ reject }} }} accept }} }}"
        ));
        assert!(rendered.contains(expect), "{source}: {rendered}");
    }
    // Set kinds that are not u32-valued.
    let (_, rendered) = diagnostics_of(
        "prefix-set nets { 10.0.0.0/8 }
         policy p { term t { for x in nets { if x == 1 { reject } } accept } }",
    );
    assert!(rendered.contains("not an iterable set"), "{rendered}");
    let (_, rendered) = diagnostics_of(
        "community-set cs { 65000:100 }
         policy p { term t { for x in cs { if x == 1 { reject } } accept } }",
    );
    assert!(rendered.contains("iterate route.communities"), "{rendered}");
    let (_, rendered) = diagnostics_of(
        "policy p { term t { for x in no-such-set { if x == 1 { reject } } accept } }",
    );
    assert!(rendered.contains("not an iterable set"), "{rendered}");
}

#[test]
fn oversized_asn_set_source_is_rejected_at_compile_time() {
    let members: Vec<String> = (1..=4097u32).map(|n| n.to_string()).collect();
    let source = format!(
        "asn-set big {{ {} }}
         policy p {{ term t {{ for a in big {{ if a == 1 {{ reject }} }} accept }} }}",
        members.join(", ")
    );
    let (_, rendered) = diagnostics_of(&source);
    assert!(rendered.contains("set too large to iterate"), "{rendered}");
}

#[test]
fn break_and_continue_outside_a_loop_are_rejected() {
    let (_, rendered) = diagnostics_of("policy p { term t { break; accept } }");
    assert!(rendered.contains("`break` outside a loop"), "{rendered}");
    let (_, rendered) =
        diagnostics_of("policy p { term t { if route.med <= 5 { continue } accept } }");
    assert!(rendered.contains("`continue` outside a loop"), "{rendered}");
}

#[test]
fn apply_target_with_loop_is_rejected() {
    let (_, rendered) = diagnostics_of(
        "policy looper { term t { for c in route.communities { if c == 1:1 { reject } } } }
         policy p { term t { if apply(looper) { reject } accept } }",
    );
    assert!(
        rendered.contains("cannot `apply` policy `looper`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("`apply` targets cannot use `for`"),
        "{rendered}"
    );
}

#[test]
fn parameter_membership_folds_at_compile_time() {
    // `p in <asn-set>` with a parameter folds to a constant truth
    // value at instantiation.
    let source = "
        asn-set bogons { 64512 }
        policy guard(asn: u32) { term t { if asn in bogons { reject } accept } }
        test bogon-param { route { } expect guard(64512) == reject }
        test clean-param { route { } expect guard(65001) == accept }";
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

#[test]
fn in_language_tests_exercise_loops() {
    let source = r#"
community-set scrub { 65000:100 }
asn-set bogons { 64512 }

policy strip-scrub {
    term walk {
        for c in route.communities {
            if c in scrub { remove community c }
        }
        accept
    }
}

policy bogon-path-guard {
    term walk {
        for asn in route.as-path {
            if asn in bogons { reject }
        }
        accept
    }
}

test scrub-removes-tagged {
    route { communities [65000:100, 65001:1] }
    expect strip-scrub == accept
}

test bogon-as-anywhere-rejects {
    route { as-path "65001 64512 65002" }
    expect bogon-path-guard == reject
}

test bogon-in-as-set-rejects {
    route { as-path "65001 {64512 64513}" }
    expect bogon-path-guard == reject
}

test clean-path-accepts {
    route { as-path "65001 65002" }
    expect bogon-path-guard == accept
}
"#;
    let report = run_rpol_tests(source).expect("compiles cleanly");
    assert_eq!(report.total, 4);
    assert!(report.all_passed(), "failures: {:?}", report.failures);
}

#[test]
fn explain_renders_loop_summary_not_iterations() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;
    use std::sync::Arc;

    let chain_ir = compile_ok(
        "asn-set bogons { 64512 }
         policy p { term guard { for asn in route.as-path { if asn in bogons { reject } } accept } }",
    );
    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(chain_ir),
    )]);
    let ctx = as_path_ctx(&[65001, 65002, 64512], &[], &[]);
    let trace = explain_chain_statements(Some(&chain), &ctx);
    assert_eq!(
        trace.action,
        PolicyAction::Deny,
        "trace agrees with the live verdict"
    );
    let step = &trace.steps[0];
    let loop_line = step
        .term_traces
        .iter()
        .find(|line| line.contains("loop"))
        .expect("loop summary line present");
    assert!(
        loop_line.contains("reject at iteration 3 of 3"),
        "summary names the deciding iteration: {loop_line}"
    );
    assert!(
        step.term_traces.len() <= 3,
        "bounded output — a summary, not per-iteration lines: {:?}",
        step.term_traces
    );

    // No verdict: the loop completes and the trace says so.
    let clean = as_path_ctx(&[65001, 65002], &[], &[]);
    let trace = explain_chain_statements(Some(&chain), &clean);
    assert_eq!(trace.action, PolicyAction::Permit);
    let loop_line = trace.steps[0]
        .term_traces
        .iter()
        .find(|line| line.contains("loop"))
        .expect("loop summary line present");
    assert!(
        loop_line.contains("completed after 2 iteration(s), no verdict"),
        "{loop_line}"
    );
}

#[test]
fn loop_requires_flags_reach_through_bodies() {
    // as-path iteration sets requires_as_path_asns; a peer read inside
    // a loop body still disqualifies update-group sharing.
    let chain = compile_ok(
        "policy p { term t { for asn in route.as-path { if asn == 1 { reject } } accept } }",
    );
    assert!(chain.requires_as_path_asns());
    assert!(!chain.requires_peer_context());
    let peer_in_body = compile_ok(
        "asn-set s { 1 }
         policy p { term t { for a in s { if peer.asn == 64512 { reject } } accept } }",
    );
    assert!(peer_in_body.requires_peer_context());
    assert!(!peer_in_body.requires_as_path_asns());
    let loop_free = compile_ok("policy p { term t { if route.med <= 5 { reject } accept } }");
    assert!(!loop_free.requires_as_path_asns());
}

#[test]
fn dry_run_recording_hits_agrees_with_live_loop_walk() {
    let chain = compile_ok(
        "community-set scrub { 65000:100 }
         policy p { term walk { for c in route.communities { if c in scrub { reject } } accept } }",
    );
    for communities in [vec![STD_65000_100], vec![STD_65001_1], vec![]] {
        let ctx = route_ctx(v4(10, 0, 0, 0, 24), &communities, RpkiValidation::NotFound);
        let mut hits = chain.zero_term_hits();
        let recorded = chain.evaluate_recording_hits(&ctx, &mut hits);
        let live = chain.evaluate(&ctx);
        assert_eq!(recorded, live, "communities {communities:?}");
    }
}

// ── LAN-304: pure user-defined functions ────────────────────────────

/// The headline shape: a factored penalty computation, called with
/// route fields as arguments.
const FN_EXAMPLE: &str = "
fn penalty(len: u32, weight: u32) -> u32 {
    let base = len * weight
    min(base, 1000)
}

policy p {
    term t { if penalty(route.as-path.len, 10) >= route.med { reject } }
    term rest { accept }
}
";

/// The same policy with the function body written inline — the parity
/// oracle.
const FN_EXAMPLE_INLINE: &str = "
policy p {
    term t { if min(route.as-path.len * 10, 1000) >= route.med { reject } }
    term rest { accept }
}
";

fn ctx_with_path_and_med(as_path_len: usize, med: Option<u32>) -> RouteContext<'static> {
    let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    ctx.as_path_len = as_path_len;
    ctx.med = med;
    ctx
}

#[test]
fn fn_calls_compile_and_evaluate() {
    let chain = compile_ok(FN_EXAMPLE);
    // penalty(3, 10) = 30 >= med 20 -> reject.
    assert_eq!(
        chain.evaluate(&ctx_with_path_and_med(3, Some(20))).action,
        PolicyAction::Deny
    );
    // penalty(3, 10) = 30 < med 50 -> falls through to accept.
    assert_eq!(
        chain.evaluate(&ctx_with_path_and_med(3, Some(50))).action,
        PolicyAction::Permit
    );
    // The min clamp: penalty(200, 10) = min(2000, 1000) = 1000 < 2000.
    assert_eq!(
        chain
            .evaluate(&ctx_with_path_and_med(200, Some(2000)))
            .action,
        PolicyAction::Permit
    );
}

/// Calling `penalty(a, b)` behaves — verdicts, modifications, and
/// runtime fuel — exactly like writing the body inline (the call is
/// sugar for a scope of lets; both shapes are loop-free, so both
/// consume zero fuel).
#[test]
fn fn_inlined_parity_with_manual_body() {
    let called = compile_ok(FN_EXAMPLE);
    let inline = compile_ok(FN_EXAMPLE_INLINE);
    for (len, med) in [(0, None), (3, Some(20)), (3, Some(50)), (200, Some(2000))] {
        let ctx = ctx_with_path_and_med(len, med);
        let (lhs, lhs_fuel) = called.evaluate_measuring_fuel(&ctx);
        let (rhs, rhs_fuel) = inline.evaluate_measuring_fuel(&ctx);
        assert_eq!(lhs.action, rhs.action, "len={len} med={med:?}");
        assert_eq!(
            lhs.modifications, rhs.modifications,
            "len={len} med={med:?}"
        );
        assert_eq!(lhs_fuel, 0, "loop-free walks pay zero fuel");
        assert_eq!(rhs_fuel, 0);
    }
}

/// Functions work in every value position: `set` values, `let`
/// initializers, and nested calls as arguments.
#[test]
fn fn_calls_in_set_values_and_nested_calls() {
    let chain = compile_ok(
        "
        fn double(x: u32) -> u32 { x * 2 }
        fn pad(x: u32, amount: u32) -> u32 { x + amount }
        policy p {
            term t {
                let bumped = pad(double(route.med), 7)
                set med bumped;
                set local-pref double(double(5));
                accept
            }
        }
        ",
    );
    let result = chain.evaluate(&ctx_with_path_and_med(0, Some(10)));
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_med, Some(27), "pad(double(10), 7)");
    // Constant arguments fold through the inlined body's checked
    // arithmetic at compile time or evaluate identically at runtime.
    assert_eq!(result.modifications.set_local_pref, Some(20));
}

#[test]
fn fn_declaration_diagnostics() {
    // Arity mismatch, with the definition labelled.
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32, b: u32) -> u32 { a + b }
         policy p { term t { if f(1) >= 2 { reject } } }",
    );
    assert!(
        rendered.contains("takes 2 arguments but 1 was supplied"),
        "{rendered}"
    );

    // Unknown function, suggesting across builtins and fns.
    let (_, rendered) = diagnostics_of(
        "fn shift(a: u32) -> u32 { a + 1 }
         policy p { term t { if shitf(1) >= 2 { reject } } }",
    );
    assert!(
        rendered.contains("unknown function or builtin"),
        "{rendered}"
    );
    assert!(rendered.contains("did you mean `shift`?"), "{rendered}");

    // Duplicate function names.
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32) -> u32 { a }
         fn f(b: u32) -> u32 { b }
         policy p { term t { accept } }",
    );
    assert!(rendered.contains("duplicate fn `f`"), "{rendered}");

    // Builtin shadowing is rejected.
    let (_, rendered) = diagnostics_of(
        "fn min(a: u32) -> u32 { a }
         policy p { term t { accept } }",
    );
    assert!(rendered.contains("shadows the builtin"), "{rendered}");

    // Calling a policy for a value points at apply().
    let (_, rendered) = diagnostics_of(
        "policy helper { term t { reject } }
         policy p { term t { if helper(1) >= 2 { reject } } }",
    );
    assert!(rendered.contains("is a policy"), "{rendered}");
    assert!(rendered.contains("apply"), "{rendered}");
}

/// A duplicate `fn` whose bodies call a shared function must not
/// underflow the cost-pass Kahn accounting. The duplicate name is
/// diagnosed, but the cost pass still runs: `edges`/`defs` key by name
/// (one entry), so seeding `pending`/`dependents` per `file.fns` entry
/// would push the reverse-edge twice while `pending` counted once, and
/// the shared callee's completion would decrement past zero.
#[test]
fn duplicate_fn_calling_shared_does_not_underflow() {
    let (_, rendered) = diagnostics_of(
        "fn base(x: u32) -> u32 { x + 1 }
         fn dup(x: u32) -> u32 { base(x) }
         fn dup(x: u32) -> u32 { base(x) }
         policy p { term t { if dup(route.med) >= 1 { reject } accept } }",
    );
    assert!(rendered.contains("duplicate fn `dup`"), "{rendered}");
}

/// The apply-bounds pass has the same Kahn shape over policies: a
/// duplicate `policy` that applies a shared policy must not underflow
/// it either (mirror of `duplicate_fn_calling_shared_does_not_underflow`).
#[test]
fn duplicate_policy_applying_shared_does_not_underflow() {
    let (_, rendered) = diagnostics_of(
        "policy base { term t { reject } }
         policy dup { term t { if apply(base) { reject } accept } }
         policy dup { term t { if apply(base) { reject } accept } }",
    );
    assert!(rendered.contains("duplicate policy `dup`"), "{rendered}");
}

/// Functions get their own namespace: a set and a policy may share a
/// function's name — every reference position is disjoint.
#[test]
fn fn_namespace_coexists_with_sets_and_policies() {
    let chain = compile_ok(
        "
        asn-set scale { 64512 }
        policy scale(threshold: u32) { term t { reject } }
        fn scale(x: u32) -> u32 { x * 100 }
        policy p {
            term t {
                if scale(route.med) >= 1000 && route.origin-as in scale { reject }
                accept
            }
        }
        ",
    );
    let mut ctx = ctx_with_path_and_med(0, Some(50));
    ctx.origin_asn = Some(64512);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
    ctx.med = Some(5);
    assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
}

/// Purity by construction: bodies read no context fields — inputs
/// arrive as parameters.
#[test]
fn fn_purity_rejects_field_reads() {
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32) -> u32 { a + route.med }
         policy p { term t { if f(1) >= 2 { reject } } }",
    );
    assert!(rendered.contains("closed over nothing"), "{rendered}");
    assert!(
        rendered.contains("pass the field as an argument"),
        "{rendered}"
    );
}

/// Bodies are expression-shaped: verdicts/actions/loops get a typed
/// diagnostic, not a generic parse error.
#[test]
fn fn_body_rejects_statements() {
    for body in ["accept", "reject", "set med 5", "for a in s { break }"] {
        let src = format!(
            "asn-set s {{ 1 }} fn f(a: u32) -> u32 {{ {body} }} policy p {{ term t {{ accept }} }}"
        );
        let (_, rendered) = diagnostics_of(&src);
        assert!(
            rendered.contains("cannot execute statements"),
            "body {body:?}: {rendered}"
        );
    }
}

#[test]
fn fn_recursion_cycle_named() {
    // Direct recursion.
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32) -> u32 { f(a) }
         policy p { term t { accept } }",
    );
    assert!(
        rendered.contains("function call cycle: f -> f"),
        "{rendered}"
    );

    // Mutual recursion names the full cycle.
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32) -> u32 { g(a) }
         fn g(a: u32) -> u32 { f(a) }
         policy p { term t { accept } }",
    );
    assert!(rendered.contains("function call cycle"), "{rendered}");
    assert!(
        rendered.contains('f') && rendered.contains('g'),
        "{rendered}"
    );
}

/// A linear chain of `levels` functions, `f1` calling `f2` … calling
/// `f<levels>`, with a policy calling `f1`.
fn fn_chain(levels: u32) -> String {
    use std::fmt::Write;

    let mut src = String::new();
    for i in 1..levels {
        writeln!(src, "fn f{i}(x: u32) -> u32 {{ f{}(x) + 1 }}", i + 1).expect("string io");
    }
    writeln!(src, "fn f{levels}(x: u32) -> u32 {{ x + 1 }}").expect("string io");
    writeln!(
        src,
        "policy p {{ term t {{ if f1(route.med) >= 1000 {{ reject }} accept }} }}"
    )
    .expect("string io");
    src
}

#[test]
fn contextual_names_can_start_a_function_result() {
    for name in ["let", "for"] {
        let source = format!(
            "fn {name}({name}: u32) -> u32 {{ {name} }}\n\
             fn wrapper(x: u32) -> u32 {{ let y = x; {name}(y) }}\n\
             policy p {{ term t {{ set med wrapper(42); accept }} }}\n\
             test identity {{ route {{}} expect p == accept with med 42 }}"
        );
        let file = RpolFile::parse(&source).unwrap();
        assert!(file.run_tests().all_passed(), "{name}");
    }
}

#[test]
fn fn_call_depth_8_ok_9_rejected() {
    let chain = compile_ok(&fn_chain(8));
    // med 0 (default): f1(0) = 8 < 1000 -> accept.
    assert_eq!(
        chain.evaluate(&ctx_with_path_and_med(0, None)).action,
        PolicyAction::Permit
    );
    assert_eq!(
        chain.evaluate(&ctx_with_path_and_med(0, Some(995))).action,
        PolicyAction::Deny,
        "995 + 8 >= 1000"
    );

    let (diags, rendered) = diagnostics_of(&fn_chain(9));
    assert!(
        rendered.contains("function call chain nests more than 8 deep"),
        "{rendered}"
    );
    // Poisoning: one root cause, one diagnostic.
    assert_eq!(diags.0.len(), 1, "{rendered}");
}

/// A function whose inlined body consumes `62` frame slots per call
/// site (1 parameter + 60 body lets + 1 result), for the frame-budget
/// tests: 4 statement-level calls fit the 256-slot frame exactly; one
/// more binding tips it over.
fn wide_fn() -> String {
    use std::fmt::Write;

    let mut src = String::from("fn wide(x: u32) -> u32 {\n");
    writeln!(src, "    let l1 = x + 1").expect("string io");
    for i in 2..=60 {
        writeln!(src, "    let l{i} = l{} + 1", i - 1).expect("string io");
    }
    src.push_str("    l60\n}\n");
    src
}

#[test]
fn fn_slot_exhaustion_via_call_chain() {
    // 4 × 62 = 248 slots, plus 8 explicit lets = 256: exactly the
    // frame. Compiles AND evaluates — pinning that the typecheck
    // accounting and the lowerer's allocator agree at the boundary
    // (the lowerer asserts on overflow; the DP must reject first).
    let boundary = format!(
        "{}policy p {{ term t {{
            if wide(1) >= 0 {{ set med 1 }}
            if wide(2) >= 0 {{ set med 2 }}
            if wide(3) >= 0 {{ set med 3 }}
            if wide(4) >= 0 {{ set med 4 }}
            let a1 = 1
            let a2 = 1
            let a3 = 1
            let a4 = 1
            let a5 = 1
            let a6 = 1
            let a7 = 1
            let a8 = 1
            if a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 >= 8 {{ reject }}
            accept
        }} }}",
        wide_fn()
    );
    let chain = compile_ok(&boundary);
    assert_eq!(
        chain.evaluate(&ctx_with_path_and_med(0, None)).action,
        PolicyAction::Deny
    );

    // One more binding: 257 slots -> compile error with the term span.
    let over = boundary.replace("let a8 = 1", "let a8 = 1\n            let a9 = 1");
    let (_, rendered) = diagnostics_of(&over);
    assert!(
        rendered.contains("binding slots after function inlining"),
        "{rendered}"
    );
}

/// The expansion bomb: a moderately sized body multiplied through a
/// legal-depth call tree exceeds the inlined-node budget and is
/// rejected at compile time — never lowered.
#[test]
fn fn_expansion_bomb_rejected() {
    use std::fmt::Write;

    // f1: ~100 arithmetic steps. f2..f8 each call the previous level
    // three times: 3^7 ≈ 2187 × the base body ≫ 100k nodes, at legal
    // call depth 8.
    let mut src = String::from("fn f1(x: u32) -> u32 { x");
    for _ in 0..100 {
        src.push_str(" + 1");
    }
    src.push_str(" }\n");
    for i in 2..=8 {
        writeln!(
            src,
            "fn f{i}(x: u32) -> u32 {{ f{p}(x) + f{p}(x) + f{p}(x) }}",
            p = i - 1
        )
        .expect("string io");
    }
    src.push_str("policy p { term t { if f8(route.med) >= 1 { reject } accept } }\n");
    let report = check_on_small_stack(src);
    let rendered = format!("{:?}", report.diagnostics);
    assert!(
        rendered.contains("expands past"),
        "want an expansion diagnostic, got: {rendered:.300}"
    );
}

/// An ASN is no function argument (LAN-2794): functions take u32 values,
/// so a call never has a missing argument and is total — its arithmetic
/// saturates and its divisors are non-zero constants (LAN-2791).
#[test]
fn fn_call_rejects_an_asn_argument() {
    for source in [
        "fn share(total: u32, parts: u32) -> u32 { total / max(parts, 1) }
         policy p { term t { set local-pref share(100, route.origin-as); accept } }",
        "fn share(total: u32, parts: u32) -> u32 { total / max(parts, 1) }
         policy p { term t { if share(100, peer.asn) >= 1 { reject } accept } }",
    ] {
        let (_, rendered) = diagnostics_of(source);
        assert!(
            rendered.contains("`share` takes u32 values, but this is an ASN"),
            "{rendered}"
        );
    }
}

/// `requires_peer_context` is a property of the CALL SITE's arguments —
/// functions are closed over nothing, so a route-only call never
/// disqualifies update-group sharing and a `peer.asn` argument counts
/// exactly like a bare `peer.asn` operand.
#[test]
fn fn_peer_argument_sets_requires_peer_context() {
    let route_only = compile_ok(
        "fn f(a: u32) -> u32 { a + 1 }
         policy p { term t { if f(route.med) >= 10 { reject } accept } }",
    );
    assert!(!route_only.requires_peer_context());

    // An ASN is no function argument (LAN-2794), so a call never reads
    // peer identity; `peer.asn` itself still does.
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32) -> u32 { a + 1 }
         policy p { term t { if f(peer.asn) >= 64512 { reject } accept } }",
    );
    assert!(
        rendered.contains("`f` takes u32 values, but this is an ASN"),
        "{rendered}"
    );
    let peer = compile_ok("policy p { term t { if peer.asn >= 64512 { reject } accept } }");
    assert!(peer.requires_peer_context());
}

/// Explain renders the call site source-level: the result slot is
/// named by the rendered call expression.
#[test]
fn fn_explain_renders_call_source_level() {
    let chain = compile_ok(FN_EXAMPLE);
    let terms = &chain.policies[0].terms;
    // The source term `t` lowers to bind terms named `t.<n>` and the
    // guard term holding the verdict, which keeps the bare name — term
    // identity stays a function of the source.
    let guard_term = terms
        .iter()
        .find(|term| matches!(term.guard, MatchExpr::ValueCmp(_)))
        .expect("the comparison term");
    assert_eq!(guard_term.name.as_deref(), Some("t"));
    assert!(
        terms
            .iter()
            .filter(|term| matches!(term.action, TermAction::Bind { .. }))
            .all(|term| term.name.as_deref().unwrap_or("").starts_with("t.")),
        "{terms:?}"
    );
    let rendered = crate::engine::explain::render_expr(&guard_term.guard, &chain);
    assert_eq!(rendered, "penalty(route.as-path.len, 10) >= route.med");
    // The hoisted binds carry qualified fn.binding names.
    let bind_names: Vec<&str> = terms
        .iter()
        .filter_map(|term| match &term.action {
            TermAction::Bind { name, .. } => Some(&**name),
            _ => None,
        })
        .collect();
    assert_eq!(
        bind_names,
        [
            "penalty.len",
            "penalty.weight",
            "penalty.base",
            "penalty(route.as-path.len, 10)"
        ]
    );
}

/// A rendered call keeps exactly the parentheses its value depends on.
#[test]
fn fn_explain_keeps_only_the_parentheses_an_argument_needs() {
    for (argument, rendered) in [
        ("1 + (2 * route.med)", "1 + 2 * route.med"),
        ("(1 + route.med) * 3", "(1 + route.med) * 3"),
        ("(2 * route.med) * 4", "2 * route.med * 4"),
        ("2 * (route.med / 4)", "2 * (route.med / 4)"),
        ("9 - (route.med - 2)", "9 - (route.med - 2)"),
        ("(9 - route.med) - 2", "9 - route.med - 2"),
        ("clamp(route.med, 1, 3)", "clamp(route.med, 1, 3)"),
    ] {
        let chain = compile_ok(&format!(
            "fn larger(x: u32, y: u32) -> u32 {{ max(x, y) }}
             policy p {{ term t {{ if larger({argument}, 1) >= 5 {{ reject }} }} }}"
        ));
        let guards: Vec<String> = chain.policies[0]
            .terms
            .iter()
            .map(|term| crate::engine::explain::render_expr(&term.guard, &chain))
            .collect();
        let expected = format!("larger({rendered}, 1) >= 5");
        assert!(guards.contains(&expected), "{expected}: {guards:?}");
    }
}

/// Per-term hit counters survive inlining: the body dissolves into
/// `t.<n>` terms of the calling source term, so the counter grid stays
/// a function of the source and every walk counts the term once per
/// evaluated guard.
#[test]
fn fn_counters_stay_term_shaped() {
    let chain = compile_ok(FN_EXAMPLE);
    let hits = crate::eval::PolicyHitCounters::for_chain(&chain);
    let _ = chain.evaluate_counting(&ctx_with_path_and_med(3, Some(50)), &hits);
    let snapshot = hits.snapshot();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(
        snapshot[0].len(),
        chain.policies[0].terms.len(),
        "one counter row per IR term"
    );
    // The unconditional binds and the fallthrough term all matched.
    assert_eq!(hits.evals(), 1);
    assert!(snapshot[0].iter().sum::<u64>() >= 4, "{snapshot:?}");
}

/// Calls in loop-body guards re-bind their slots per iteration; fuel
/// is charged per iteration only (calls are straight-line code).
#[test]
fn fn_calls_inside_loop_bodies() {
    let chain = compile_ok(
        "
        asn-set candidates { 64512, 64513, 64514 }
        fn shifted(value: u32, bump: u32) -> u32 { value + bump }
        policy p {
            term t {
                for a in candidates {
                    if a >= 64514 && shifted(route.med, 1) >= 1 { reject }
                }
                accept
            }
        }
        ",
    );
    let ctx = ctx_with_path_and_med(0, None);
    let (result, fuel) = chain.evaluate_measuring_fuel(&ctx);
    // The third member is 64514, and 0 + 1 >= 1. (A loop variable is an
    // ASN, which takes no arithmetic, LAN-2794.)
    assert_eq!(result.action, PolicyAction::Deny);
    assert_eq!(fuel, 3, "one fuel step per iteration, none for the calls");
}

/// In-language tests exercise fn-using policies through the same
/// compile + evaluate pipeline.
#[test]
fn fn_in_language_test_fixture() {
    let report = check_rpol(
        "
        fn penalty(len: u32, weight: u32) -> u32 {
            let base = len * weight
            min(base, 1000)
        }
        policy p {
            term t { if penalty(route.as-path.len, 10) >= route.med { reject } }
            term rest { accept }
        }
        test penalty-rejects-long-paths {
            route { prefix 10.0.0.0/24; as-path \"65001 65002 65003\"; med 20 }
            expect p == reject
        }
        test penalty-passes-short-paths {
            route { prefix 10.0.0.0/24; as-path \"65001\"; med 20 }
            expect p == accept
        }
        ",
    );
    assert!(report.is_ok(), "{report:?}");
}

/// `apply` targets cannot call functions — a call is sugar for `let`
/// binds, which a pure inlined predicate cannot execute (the LAN-302
/// rule extended).
#[test]
fn fn_apply_target_with_calls_rejected() {
    let (_, rendered) = diagnostics_of(
        "fn f(a: u32) -> u32 { a + 1 }
         policy helper { term t { if f(route.med) >= 10 { reject } } term rest { accept } }
         policy p { term t { if apply(helper) { accept } } }",
    );
    assert!(rendered.contains("it calls functions"), "{rendered}");
    assert!(rendered.contains("first call is here"), "{rendered}");
}

/// Legal-depth stack shape for functions (the #777 discipline): a
/// max-depth call chain wrapped in deep expressions compiles AND
/// evaluates on the small stack — every recursive pass runs.
#[test]
fn fn_legal_call_depth_on_small_stack() {
    // Depth-8 call chain where every body carries a deep-ish
    // arithmetic chain, called from a 60-deep expression.
    let mut src = String::new();
    {
        use std::fmt::Write;
        writeln!(src, "fn f8(x: u32) -> u32 {{ x{} }}", " + 1".repeat(60)).expect("string io");
        for i in (1..8).rev() {
            writeln!(src, "fn f{i}(x: u32) -> u32 {{ f{}(x) + 1 }}", i + 1).expect("string io");
        }
        writeln!(
            src,
            "policy p {{ term t {{ if f1(route.med){} >= 100000 {{ reject }} accept }} }}",
            " + 1".repeat(60),
        )
        .expect("string io");
    }
    let verdict = std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(move || {
            let chain = compile_ok(&src);
            let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
            let action = chain.evaluate(&ctx).action;
            drop(chain);
            action
        })
        .expect("spawn")
        .join()
        .expect("legal-depth fn chain crashed the small stack");
    // med 0: f1(0) = 60 + 7 = 67; 67 + 60 = 127 < 100000 -> accept.
    assert_eq!(verdict, PolicyAction::Permit);
}

// ─────────────────────────────────────────────────────────────────────
// External datasets (LAN-305, ADR-0103 Decisions 8.5 / 9)
// ─────────────────────────────────────────────────────────────────────

mod datasets {
    use std::sync::Arc;

    use rustbgpd_wire::RpkiValidation;

    use crate::datasets::{
        DatasetBindings, DatasetData, DatasetHandle, DatasetKind, MAX_UNIT_DATASETS,
    };
    use crate::engine::{CommunityMatch, PolicyAction};
    use crate::sets::{AsnSet, CommunitySet, PrefixSet, PrefixSetEntry, SetStore};

    use super::super::{RpolFile, compile_rpol, parse_dataset_text, run_rpol_tests};
    use super::{route_ctx, v4};

    const DATASET_POLICY: &str = r"
dataset asn-set customers
dataset prefix-set bogons
dataset community-set scrub-tags

policy origin-guard {
    term customers { if route.origin-as in customers { accept } }
    term rest { reject }
}

policy bogon-guard {
    term bogons { if route.prefix in bogons { reject } }
}

policy tag-guard {
    term tagged { if route.communities in scrub-tags { reject } }
}

policy peer-guard {
    term peers { if peer.asn in customers { accept } }
    term rest { reject }
}
";

    fn asn_handle(name: &str, asns: &[u32]) -> Arc<DatasetHandle> {
        Arc::new(DatasetHandle::new(
            name,
            DatasetKind::Asn,
            DatasetData::Asn(AsnSet::new(asns.iter().copied())),
        ))
    }

    fn bindings_for(handles: &[Arc<DatasetHandle>]) -> DatasetBindings {
        let mut bindings = DatasetBindings::new();
        for handle in handles {
            bindings.insert(Arc::clone(handle));
        }
        bindings
    }

    fn full_bindings() -> (Arc<DatasetHandle>, DatasetBindings) {
        let customers = asn_handle("customers", &[64500]);
        let bogons = Arc::new(DatasetHandle::new(
            "bogons",
            DatasetKind::Prefix,
            DatasetData::Prefix(PrefixSet::new([PrefixSetEntry {
                prefix: v4(127, 0, 0, 0, 8),
                ge: Some(8),
                le: Some(32),
            }])),
        ));
        let tags = Arc::new(DatasetHandle::new(
            "scrub-tags",
            DatasetKind::Community,
            DatasetData::Community(CommunitySet::new([CommunityMatch::Standard {
                value: (65000 << 16) | 0x29A,
            }])),
        ));
        let bindings = bindings_for(&[Arc::clone(&customers), bogons, tags]);
        (customers, bindings)
    }

    /// First read sees the ASN in the left set. A complete publication
    /// then moves it to the right set. Only a torn walk can accept.
    #[test]
    fn dataset_publication_between_pins_restarts_the_entire_walk() {
        let file = RpolFile::parse(
            "dataset asn-set left
             dataset asn-set right
             policy both {
                term match-both { if route.origin-as in left && route.origin-as in right { accept } }
                term rest { reject }
             }",
        )
        .unwrap();
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.origin_asn = Some(64500);
        for walk in ["live", "dry-run", "explain"] {
            let handles = [asn_handle("left", &[64500]), asn_handle("right", &[64500])];
            let chain = file
                .compile_policy_bound("both", &[], &mut SetStore::new(), &bindings_for(&handles))
                .unwrap()
                .unwrap();
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
            let first = Arc::clone(&chain.datasets[0].handle);
            let second = Arc::clone(&chain.datasets[1].handle);
            let data = |asn| DatasetData::Asn(AsnSet::new([asn]));
            second.refresh(data(64501)).unwrap();
            let policy = crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                "both".to_owned(),
                Arc::new(chain),
            )]);
            let ir = policy.compiled();
            crate::datasets::AFTER_DATASET_PIN.set(Some(Box::new(move || {
                drop(DatasetHandle::refresh_batch([
                    (first, data(64501)),
                    (second, data(64500)),
                ]));
            })));
            let action = match walk {
                "live" => policy.evaluate(&ctx).action,
                "dry-run" => {
                    let [frame] = crate::PinnedFrame::pin_all([ir]);
                    ir.evaluate_pinned(&ctx, &frame).action
                }
                _ => crate::explain_chain_statements(Some(&policy), &ctx).action,
            };
            assert_eq!(action, PolicyAction::Deny, "{walk}");
            assert!(crate::datasets::AFTER_DATASET_PIN.take().is_none());
            assert_eq!(policy.evaluate(&ctx).action, PolicyAction::Deny);
        }
    }

    /// Each member pins its own table in the trace. The first accepts on the
    /// old contents, and the second would accept on the new ones.
    #[test]
    fn explain_restarts_when_a_publication_lands_between_members() {
        let left = asn_handle("left", &[64500]);
        let right = asn_handle("right", &[]);
        let bindings = bindings_for(&[Arc::clone(&left), Arc::clone(&right)]);
        let member = |set: &str| {
            let source = format!(
                "dataset asn-set {set}
                 policy p {{ term one {{ if route.origin-as in {set} {{ accept }} }} term rest {{ reject }} }}"
            );
            let chain = RpolFile::parse(&source)
                .unwrap()
                .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
                .unwrap()
                .unwrap();
            crate::NamedPolicy::from_rpol(set.to_owned(), Arc::new(chain))
        };
        let policy = crate::PolicyChain::from_named(vec![member("left"), member("right")]);
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.origin_asn = Some(64500);
        // Publish on the second member's pin, after the first has decided.
        crate::datasets::AFTER_DATASET_PIN.set(Some(Box::new(move || {
            crate::datasets::AFTER_DATASET_PIN.set(Some(Box::new(move || {
                drop(DatasetHandle::refresh_batch([
                    (left, DatasetData::Asn(AsnSet::new([]))),
                    (right, DatasetData::Asn(AsnSet::new([64500]))),
                ]));
            })));
        })));
        let action = crate::explain_chain_statements(Some(&policy), &ctx).action;
        assert_eq!(action, PolicyAction::Deny);
        assert!(crate::datasets::AFTER_DATASET_PIN.take().is_none());
    }

    #[test]
    fn dry_run_retries_both_frames_when_only_one_handle_is_shared() {
        retry_frames(false);
    }

    #[test]
    fn export_retries_all_frames_across_an_inactive_predicate() {
        retry_frames(true);
    }

    fn retry_frames(export: bool) {
        let left = asn_handle("left", &[64500]);
        let right = asn_handle("right", &[64501]);
        let bindings = bindings_for(&[Arc::clone(&left), Arc::clone(&right)]);
        let compile = |source| {
            RpolFile::parse(source)
                .unwrap()
                .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
                .unwrap()
                .unwrap()
        };
        let installed = compile(
            "dataset asn-set left
             policy p { term one { if route.origin-as in left { accept } } term rest { reject } }",
        );
        let candidate = compile(
            "dataset asn-set left
             dataset asn-set right
             policy p {
                term both { if route.origin-as in left && route.origin-as in right { accept } }
                term rest { reject }
             }",
        );
        // Publish on the second pin, after the installed frame is complete.
        // Reusing its old left alongside the new right would permit 64500.
        crate::datasets::AFTER_DATASET_PIN.set(Some(Box::new(move || {
            crate::datasets::AFTER_DATASET_PIN.set(Some(Box::new(move || {
                drop(DatasetHandle::refresh_batch([
                    (left, DatasetData::Asn(AsnSet::new([64501]))),
                    (right, DatasetData::Asn(AsnSet::new([64500]))),
                ]));
            })));
        })));
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.origin_asn = Some(64500);
        if export {
            let frames = crate::PinnedFrame::pin_group(
                &[Some(&installed), None, Some(&candidate)].into_iter(),
            );
            assert!(crate::datasets::AFTER_DATASET_PIN.take().is_none());
            let hits = crate::PolicyHitCounters::for_chain(&installed);
            assert_eq!(
                frames[0]
                    .evaluate_with_attribution(&installed, &ctx, Some(&hits))
                    .0
                    .action,
                PolicyAction::Deny
            );
            assert_eq!(hits.evals(), 1);
            assert_eq!(
                frames[2]
                    .evaluate_with_attribution(&candidate, &ctx, None)
                    .0
                    .action,
                PolicyAction::Deny
            );
            return;
        }
        let [before, after] = crate::PinnedFrame::pin_all([&installed, &candidate]);
        assert_eq!(
            candidate.evaluate_pinned(&ctx, &after).action,
            PolicyAction::Deny
        );
        assert_eq!(
            installed.evaluate_pinned(&ctx, &before).action,
            PolicyAction::Deny
        );
    }

    #[test]
    fn path_fields_dataset_swap_is_not_bounded_by_the_origin_as() {
        let handle = asn_handle("edge", &[64500]);
        let bindings = bindings_for(&[Arc::clone(&handle)]);
        let ctx = super::path_first_ctx(vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![
            64500, 64501,
        ])]);
        for (field, value) in [("first", 64500), ("unique-len", 2)] {
            let source = format!(
                "dataset asn-set edge policy p {{ term t {{ if route.as-path.{field} in edge {{ reject }} }} }}"
            );
            let file = RpolFile::parse(&source).unwrap();
            let chain = file
                .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
                .unwrap()
                .unwrap();
            assert!(!chain.dataset_probed_by_route_keys_only(&handle));
            assert!(chain.requires_as_path_asns());
            handle.refresh(DatasetData::Asn(AsnSet::new([value])));
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
            handle.refresh(DatasetData::Asn(AsnSet::new([64501])));
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
        }
    }

    #[test]
    fn address_membership_dataset_changes_are_not_bounded_by_nlri() {
        let (_, bindings) = full_bindings();
        let handle = bindings.get("bogons").unwrap();
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.next_hop = Some("127.0.0.1".parse().unwrap());
        ctx.peer_address = Some("127.0.0.2".parse().unwrap());
        for field in ["route.next-hop", "peer.address"] {
            let file = RpolFile::parse(&format!("dataset prefix-set bogons policy p {{ term t {{ if {field} in bogons {{ reject }} }} }}")).unwrap();
            let chain = file
                .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
                .unwrap()
                .unwrap();
            assert_eq!(chain.requires_peer_context(), field == "peer.address");
            assert!(!chain.dataset_probed_by_route_keys_only(handle));
            let original = parse_dataset_text("127.0.0.0/8 le 32\n", DatasetKind::Prefix).unwrap();
            handle.refresh(original);
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
            handle.refresh(DatasetData::Prefix(PrefixSet::new([])));
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
        }
    }

    #[test]
    fn dataset_probes_evaluate_like_sets() {
        let file = RpolFile::parse(DATASET_POLICY).expect("clean rpol");
        let (_, bindings) = full_bindings();
        let mut store = SetStore::new();

        // ASN probe.
        let chain = file
            .compile_policy_bound("origin-guard", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");
        let mut hit = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        hit.origin_asn = Some(64500);
        assert_eq!(chain.evaluate(&hit).action, PolicyAction::Permit);
        let mut miss = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        miss.origin_asn = Some(64999);
        assert_eq!(chain.evaluate(&miss).action, PolicyAction::Deny);

        // Prefix probe.
        let chain = file
            .compile_policy_bound("bogon-guard", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");
        let bogon = route_ctx(v4(127, 1, 0, 0, 16), &[], RpkiValidation::NotFound);
        assert_eq!(chain.evaluate(&bogon).action, PolicyAction::Deny);
        let clean = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        assert_eq!(chain.evaluate(&clean).action, PolicyAction::Permit);

        // Community probe.
        let chain = file
            .compile_policy_bound("tag-guard", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");
        let tagged = route_ctx(
            v4(10, 0, 0, 0, 24),
            &[(65000 << 16) | 0x29A],
            RpkiValidation::NotFound,
        );
        assert_eq!(chain.evaluate(&tagged).action, PolicyAction::Deny);

        // Peer-ASN probe counts toward peer context (update-group
        // disqualification), route-only probes do not.
        let peer_chain = file
            .compile_policy_bound("peer-guard", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");
        assert!(peer_chain.requires_peer_context());
        assert!(!chain.requires_peer_context());
    }

    /// Peer-ASN, path-binding ASN, community-binding, and community-parameter
    /// dataset probes decide membership against the pinned dataset: a member
    /// takes the guarded branch, a nonmember does not.
    #[test]
    fn binding_parameter_and_peer_dataset_probes_decide_membership() {
        let report = run_rpol_tests(
            r#"
dataset asn-set peers
dataset community-set tags

policy peer-guard {
    term t { if peer.asn in peers { accept } }
    term rest { reject }
}

policy path-asn-guard {
    term t { for asn in route.as-path { if asn in peers { accept } } }
    term rest { reject }
}

policy community-binding-guard {
    term t { for tag in route.communities { if tag in tags { reject } } }
    term rest { accept }
}

policy community-constant-guard(tag: community) {
    term t { if tag in tags { reject } }
    term rest { accept }
}

test peer-member {
    dataset peers { 64500 }
    route { prefix 192.0.2.0/24 }
    peer { asn 64500 }
    expect peer-guard == accept
}

test peer-nonmember {
    dataset peers { 64500 }
    route { prefix 192.0.2.0/24 }
    peer { asn 64501 }
    expect peer-guard == reject
}

test path-binding-member {
    dataset peers { 64500 }
    route { prefix 192.0.2.0/24; as-path "64501 64500" }
    expect path-asn-guard == accept
}

test path-binding-nonmember {
    dataset peers { 64500 }
    route { prefix 192.0.2.0/24; as-path "64501 64502" }
    expect path-asn-guard == reject
}

test community-binding-member {
    dataset tags { 65000:1 }
    route { prefix 192.0.2.0/24; communities [65000:1] }
    expect community-binding-guard == reject
}

test community-binding-nonmember {
    dataset tags { 65000:1 }
    route { prefix 192.0.2.0/24; communities [65000:2] }
    expect community-binding-guard == accept
}

test community-constant-member {
    dataset tags { 65000:1 }
    route { prefix 192.0.2.0/24 }
    expect community-constant-guard(65000:1) == reject
}

test community-constant-nonmember {
    dataset tags { 65000:1 }
    route { prefix 192.0.2.0/24 }
    expect community-constant-guard(65000:2) == accept
}
"#,
        )
        .expect("compiles");
        assert_eq!(report.total, 8);
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    /// The Decision 8.5 core: a content swap is visible to the
    /// installed chain at its next walk WITHOUT recompiling or
    /// replacing it, and chain identity (the #775 skip / live-impact
    /// diff input) is untouched by the swap.
    #[test]
    fn content_swap_reaches_installed_chains_without_recompile() {
        let file = RpolFile::parse(DATASET_POLICY).expect("clean rpol");
        let (customers, bindings) = full_bindings();
        let mut store = SetStore::new();
        let chain = file
            .compile_policy_bound("origin-guard", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");

        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.origin_asn = Some(64999);
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);

        let before_swap = chain.clone();
        let mut retiring = chain.clone();
        retiring.datasets[0].handle = Arc::new(customers.retirement_copy());
        assert_ne!(
            chain, retiring,
            "retiring readers cannot share a live table"
        );
        customers
            .refresh(DatasetData::Asn(AsnSet::new([64500, 64999])))
            .expect("content changed");
        // Same chain instance, new verdict: the swap reached it.
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
        assert_eq!(retiring.evaluate(&ctx).action, PolicyAction::Deny);
        let mut later = chain.clone();
        later.datasets[0].handle = Arc::new(customers.retirement_copy());
        assert_ne!(retiring, later, "different retirements read different data");
        assert_eq!(later.evaluate(&ctx).action, PolicyAction::Permit);
        // …and identity is stable: content is data, not program
        // (ADR-0103 Decision 5.3).
        assert_eq!(chain, before_swap);
        assert!(chain.references_dataset("customers"));
        assert!(!chain.references_dataset("bogons"));
    }

    /// The source is fixed when a handle is created: loading a file again
    /// never changes chain identity, while a chain that can read other
    /// contents beside the live handle never compares equal to it. A rebound
    /// chain with the same rules keeps counting; any other change does not.
    #[test]
    fn chain_identity_follows_the_dataset_source() {
        let file = RpolFile::parse(DATASET_POLICY).expect("clean rpol");
        let chain = |policy: &str, handle: &Arc<DatasetHandle>| {
            let (_, mut bindings) = full_bindings();
            bindings.insert(Arc::clone(handle));
            let body = file
                .compile_policy_bound(policy, &[], &mut SetStore::new(), &bindings)
                .expect("policy exists")
                .expect("bindings complete");
            crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                policy.to_string(),
                Arc::new(body),
            )])
        };
        let other = || DatasetData::Asn(AsnSet::new([64999]));
        let live = asn_handle("customers", &[64500]);
        let installed = chain("origin-guard", &live);
        let hits = installed.hit_counters().id();
        let keeps = |mut next: crate::PolicyChain| {
            next.continue_counters(&installed);
            next.hit_counters().id() == hits
        };

        let again = asn_handle("customers", &[64999]);
        let staged = Arc::new(live.staged(other()));
        assert_eq!(installed, chain("origin-guard", &again));
        assert_eq!(installed, chain("origin-guard", &staged));

        let next = Arc::new(live.successor(other()));
        assert_eq!((next.pin().generation, live.pin().generation), (2, 1));
        let retiring = Arc::new(live.retirement_copy());
        for apart in [&next, &retiring, &Arc::new(live.successor(other()))] {
            assert_ne!(installed, chain("origin-guard", apart));
        }
        assert_ne!(
            chain("origin-guard", &next),
            chain("origin-guard", &retiring)
        );
        // A later file load is staged against the running handle.
        assert_eq!(
            chain("origin-guard", &next),
            chain("origin-guard", &Arc::new(next.staged(other())))
        );

        assert!(keeps(chain("origin-guard", &next)));
        assert!(
            !keeps(chain("origin-guard", &again)),
            "a reinstall starts anew"
        );
        assert!(
            !keeps(chain("peer-guard", &next)),
            "another policy starts anew"
        );
    }

    /// A swap of a handle is bounded by route keys only while every probe
    /// of it reads `route.prefix` or `route.origin-as`; a peer-ASN or
    /// community probe of the same handle is not.
    #[test]
    fn only_route_key_probes_bound_a_dataset_swap() {
        let file = RpolFile::parse(DATASET_POLICY).expect("clean rpol");
        let (customers, bindings) = full_bindings();
        let bogons = Arc::clone(bindings.get("bogons").expect("bound"));
        let tags = Arc::clone(bindings.get("scrub-tags").expect("bound"));
        let mut store = SetStore::new();
        let mut compile = |name: &str| {
            file.compile_policy_bound(name, &[], &mut store, &bindings)
                .expect("policy exists")
                .expect("bindings complete")
        };
        let origin = compile("origin-guard");
        let peer = compile("peer-guard");
        assert!(origin.dataset_probed_by_route_keys_only(&customers));
        assert!(compile("bogon-guard").dataset_probed_by_route_keys_only(&bogons));
        assert!(!peer.dataset_probed_by_route_keys_only(&customers));
        assert!(!compile("tag-guard").dataset_probed_by_route_keys_only(&tags));
        // A chain that never probes the handle cannot change with it.
        assert!(peer.dataset_probed_by_route_keys_only(&bogons));
    }

    /// Torn-generation proof at the walk level: one evaluation pins
    /// each dataset once, so a guard set of `in D` / `!(in D)` terms
    /// resolves consistently even while another thread swaps the
    /// snapshot in a tight loop. A torn read would deny (both terms
    /// miss); a pinned walk always permits through exactly one term.
    #[test]
    fn walk_pins_one_generation_under_concurrent_swaps() {
        let file = RpolFile::parse(
            r"
dataset asn-set flappers

policy pinned {
    term member { if route.origin-as in flappers { accept } }
    term nonmember { if !(route.origin-as in flappers) { accept } }
    term unreachable { reject }
}
",
        )
        .expect("clean rpol");
        let handle = asn_handle("flappers", &[64500]);
        let bindings = bindings_for(&[Arc::clone(&handle)]);
        let mut store = SetStore::new();
        let chain = file
            .compile_policy_bound("pinned", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");

        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut member = false;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    member = !member;
                    let asns: &[u32] = if member { &[64500] } else { &[] };
                    handle.refresh(DatasetData::Asn(AsnSet::new(asns.iter().copied())));
                }
            });
            let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
            ctx.origin_asn = Some(64500);
            for _ in 0..50_000 {
                assert_eq!(
                    chain.evaluate(&ctx).action,
                    PolicyAction::Permit,
                    "a walk observed two generations of one dataset"
                );
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    #[test]
    fn missing_or_wrong_kind_binding_is_a_compile_error() {
        let file = RpolFile::parse(DATASET_POLICY).expect("clean rpol");
        let mut store = SetStore::new();
        // No bindings at all.
        let missing = file
            .compile_policy_bound("origin-guard", &[], &mut store, &DatasetBindings::new())
            .expect("policy exists")
            .expect_err("unbound dataset");
        assert_eq!(missing.0, vec!["customers".to_string()]);
        // A binding of the wrong kind is as good as missing.
        let wrong = Arc::new(DatasetHandle::new(
            "customers",
            DatasetKind::Prefix,
            DatasetData::Prefix(PrefixSet::new([])),
        ));
        let missing = file
            .compile_policy_bound("origin-guard", &[], &mut store, &bindings_for(&[wrong]))
            .expect("policy exists")
            .expect_err("kind mismatch");
        assert_eq!(missing.0, vec!["customers".to_string()]);
        // Inline compilation cannot bind datasets: zero-param policies
        // probing one are a diagnostic.
        let err = compile_rpol(DATASET_POLICY, &mut SetStore::new())
            .expect_err("inline compile has no bindings");
        assert!(
            err.0[0].message.contains("cannot bind dataset"),
            "{}",
            err.0[0].message
        );
    }

    #[test]
    fn diagnostics_cover_dataset_misuse() {
        let cases: &[(&str, &str)] = &[
            // Wrong kind in a probe position.
            (
                "dataset prefix-set nets\npolicy p { term t { if route.origin-as in nets { accept } } }",
                "prefix-set dataset but this probe needs a asn-set",
            ),
            // Namespace collision with a source-defined set.
            (
                "asn-set customers { 64500 }\ndataset asn-set customers\npolicy p { term t { reject } }",
                "collides with the asn-set of the same name",
            ),
            // Duplicate declaration.
            (
                "dataset asn-set d\ndataset asn-set d\npolicy p { term t { reject } }",
                "duplicate dataset `d`",
            ),
            // Datasets are probe-only.
            (
                "dataset asn-set d\npolicy p { term t { for asn in d { reject } } }",
                "datasets are probe-only",
            ),
            // Bindings cannot probe prefix datasets.
            (
                "dataset prefix-set nets\npolicy p { term t { for c in route.communities { if c in nets { reject } } } }",
                "cannot probe prefixes",
            ),
            // Test override must name a declared dataset.
            (
                "dataset asn-set d\npolicy p { term t { reject } }\ntest t { dataset nope { 1 } route { prefix 10.0.0.0/8 } expect p == reject }",
                "unknown dataset `nope`",
            ),
            // Test override member kind must match.
            (
                "dataset asn-set d\npolicy p { term t { reject } }\ntest t { dataset d { 10.0.0.0/8 } route { prefix 10.0.0.0/8 } expect p == reject }",
                "member kind mismatch",
            ),
        ];
        for (source, needle) in cases {
            let err = RpolFile::parse(source).expect_err("should not typecheck");
            let rendered = format!("{err:?}");
            assert!(rendered.contains(needle), "{needle:?} not in {rendered}");
        }
    }

    #[test]
    fn unit_dataset_budget_is_enforced() {
        use std::fmt::Write as _;
        let mut source = String::new();
        for index in 0..=MAX_UNIT_DATASETS {
            let _ = writeln!(source, "dataset asn-set d{index}");
        }
        source.push_str("policy p { term t { reject } }\n");
        let err = RpolFile::parse(&source).expect_err("over budget");
        assert!(format!("{err:?}").contains("dataset budget exceeded"));
    }

    /// In-language tests provide dataset content with per-test
    /// `dataset` overrides; a test probing an un-overridden dataset
    /// fails with a message naming it.
    #[test]
    fn test_blocks_override_dataset_content() {
        let report = run_rpol_tests(
            r#"
dataset asn-set customers

policy origin-guard {
    term customers { if route.origin-as in customers { accept } }
    term rest { reject }
}

test member-accepted {
    dataset customers { 64500, 64501 }
    route { prefix 10.0.0.0/24; as-path "64777 64500" }
    expect origin-guard == accept
}

test nonmember-rejected {
    dataset customers { 64501 }
    route { prefix 10.0.0.0/24; as-path "64777 64500" }
    expect origin-guard == reject
}

test missing-override-fails {
    route { prefix 10.0.0.0/24; as-path "64777 64500" }
    expect origin-guard == accept
}
"#,
        )
        .expect("compiles");
        assert_eq!(report.total, 3);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].name, "missing-override-fails");
        assert!(
            report.failures[0]
                .message
                .contains("no `dataset { ... }` override"),
            "{}",
            report.failures[0].message
        );
    }

    /// The file format: one entry per line, `#` comments, whitespace
    /// tolerant, same literal grammar as source sets, errors carry
    /// line numbers.
    #[test]
    fn dataset_file_format_parses_and_reports_lines() {
        let asn = parse_dataset_text(
            "# customer ASNs\n 64500 \n64501 # trailing comment\n\n64502\n",
            DatasetKind::Asn,
        )
        .expect("clean asn file");
        assert_eq!(asn.records(), 3);

        let prefixes = parse_dataset_text(
            "10.0.0.0/8 ge 24 le 28\n192.0.2.0/24\n2001:db8::/32 ge 48\n",
            DatasetKind::Prefix,
        )
        .expect("clean prefix file");
        assert_eq!(prefixes.records(), 3);

        let communities = parse_dataset_text(
            "65000:100\n65000:1:2\nRT:65001:7\nNO_EXPORT\n",
            DatasetKind::Community,
        )
        .expect("clean community file");
        assert_eq!(communities.records(), 4);

        // Errors carry 1-based line numbers.
        let err = parse_dataset_text("64500\nnot-an-asn\n", DatasetKind::Asn).expect_err("bad");
        assert!(err.starts_with("line 2:"), "{err}");
        // One entry per line — a second entry is an error, not a
        // silent merge.
        let err = parse_dataset_text("64500 64501\n", DatasetKind::Asn).expect_err("two");
        assert!(err.contains("one entry per line"), "{err}");
        // Wrong-kind content fails parse (this is what keeps a
        // mis-pointed path from silently probing garbage).
        assert!(parse_dataset_text("10.0.0.0/8\n", DatasetKind::Asn).is_err());
        // Same bound rules as source sets: a range that cannot match
        // is a load error, not a silent no-match.
        let err = parse_dataset_text("10.0.0.0/24 le 16\n", DatasetKind::Prefix).expect_err("dead");
        assert!(
            err.contains("le value 16 is less than prefix length 24"),
            "{err}"
        );
    }

    /// Explain names the dataset and the pinned generation without
    /// dumping content.
    #[test]
    fn explain_names_dataset_and_generation() {
        use crate::engine::{NamedPolicy, PolicyChain};

        let file = RpolFile::parse(DATASET_POLICY).expect("clean rpol");
        let (customers, bindings) = full_bindings();
        let mut store = SetStore::new();
        let compiled = file
            .compile_policy_bound("origin-guard", &[], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");
        let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
            "origin-guard".to_string(),
            Arc::new(compiled),
        )]);
        // Move to generation 7 to pin the rendered number.
        for extra in 0..6u32 {
            customers
                .refresh(DatasetData::Asn(AsnSet::new([64500, 64600 + extra])))
                .expect("content changed");
        }
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.origin_asn = Some(64500);
        let trace = crate::explain_chain_statements(Some(&chain), &ctx);
        let lines = trace.steps[0].term_traces.join("\n");
        assert!(
            lines.contains("route.origin-as in customers [dataset asn-set customers, gen 7]"),
            "{lines}"
        );
        assert!(!lines.contains("64500"), "content leaked: {lines}");
    }

    /// Datasets declared in imported modules are usable by importers
    /// (declarations merge like set definitions).
    #[test]
    fn imported_module_datasets_merge() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("lib.rpol"), "dataset asn-set customers\n")
            .expect("write lib");
        std::fs::write(
            dir.path().join("main.rpol"),
            "import \"lib.rpol\"\npolicy p { term t { if route.origin-as in customers { accept } } term r { reject } }\n",
        )
        .expect("write main");
        let file = RpolFile::load(
            &dir.path().join("main.rpol"),
            &[],
            crate::rpol::DEFAULT_MAX_GRAPH_BYTES,
        )
        .expect("loads");
        assert_eq!(
            file.dataset_decls().collect::<Vec<_>>(),
            vec![("customers", DatasetKind::Asn)]
        );
        let handle = asn_handle("customers", &[64500]);
        let mut store = SetStore::new();
        let chain = file
            .compile_policy_bound("p", &[], &mut store, &bindings_for(&[handle]))
            .expect("policy exists")
            .expect("bindings complete");
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        ctx.origin_asn = Some(64500);
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
    }

    /// Binding and parameter probes stay runtime probes (content is
    /// external — a parameter probe must see swaps too).
    #[test]
    fn binding_and_parameter_probes_track_swaps() {
        let file = RpolFile::parse(
            r"
dataset asn-set customers

policy scrub(target: u32) {
    term param-probe { if target in customers { accept } }
    term binding-probe {
        for asn in route.as-path {
            if asn in customers { accept }
        }
    }
    term rest { reject }
}
",
        )
        .expect("clean rpol");
        let handle = asn_handle("customers", &[]);
        let bindings = bindings_for(&[Arc::clone(&handle)]);
        let mut store = SetStore::new();
        let chain = file
            .compile_policy_bound("scrub", &[64500], &mut store, &bindings)
            .expect("policy exists")
            .expect("bindings complete");
        let ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
        handle
            .refresh(DatasetData::Asn(AsnSet::new([64500])))
            .expect("content changed");
        // The parameter probe fires post-swap without any recompile.
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);
    }
}

// ─────────────────────────────────────────────────────────────────────
// Test coverage + static lints (LAN-323)
// ─────────────────────────────────────────────────────────────────────

mod coverage {
    use super::super::{
        BranchCoverage, CoverageReport, LintKind, PolicyTestStatus, RpolFile, TermCoverage,
    };

    fn coverage_of(source: &str) -> CoverageReport {
        let file = RpolFile::parse(source).expect("clean rpol");
        let (tests, cov) = file.run_tests_with_coverage();
        assert!(
            tests.all_passed(),
            "fixture tests must pass: {:?}",
            tests.failures
        );
        cov
    }

    #[test]
    fn ipv6_next_hop_fallback_is_not_a_source_condition() {
        let writes = "set next-hop 2001:db8::9; set next-hop 192.0.2.9; accept";
        let cov = coverage_of(&format!(
            "policy p {{ term t {{ {writes} }} }}
             policy caller {{ term t {{ apply p; accept }} }}
             policy choose {{ term t {{
                 if route.med == 1 {{ {writes} }}
                 else if route.med == 2 {{ accept }} else {{ reject }}
             }} }}
             test v4 {{
                 route {{ prefix 192.0.2.0/24; family ipv4-unicast; med 1 }}
                 expect p == accept with next-hop 192.0.2.9
                 expect caller == accept with next-hop 192.0.2.9
                 expect choose == accept with next-hop 192.0.2.9
             }}"
        ));
        assert_eq!(term(&cov, "p", "t").matched, 2);
        let branches = &term(&cov, "choose", "t").branches;
        assert_eq!(branches[0].matched, 1);
        assert_eq!(branches[1].matched, 0);
    }

    #[test]
    fn optional_field_negation_includes_ip_parameters() {
        for field in ["route.next-hop", "peer.address"] {
            for ip in ["192.0.2.1", "2001:db8::1"] {
                let report = coverage_of(&format!(
                    "policy p(addr: ip) {{ term t {{ if !({field} == addr) {{ accept }} reject }} }}\n\
                     test absent {{ route {{}} expect p({ip}) == accept }}"
                ));
                assert!(
                    report
                        .lints
                        .iter()
                        .any(|lint| lint.kind == LintKind::OptionalFieldNegation),
                    "{field} {ip}"
                );
            }
        }
    }

    #[test]
    fn optional_field_negation_covers_optional_fields_and_nested_guards() {
        let conditions = [
            "route.prefix == 192.0.2.0/24",
            "route.origin-as == 64500",
            "route.next-hop == 192.0.2.1",
            "route.route-type == external",
            "route.evpn-route-type == 2",
            "route.family == ipv4-unicast",
            "peer.address == 192.0.2.1",
            "peer.asn == 64500",
            "peer.group == \"leaf\"",
        ];
        for condition in conditions {
            let source = format!(
                "policy p {{ term t {{ for asn in route.as-path {{ if route.med == 0 && !({condition}) {{ accept }} }} }} }}"
            );
            let cov = coverage_of(&source);
            let lints: Vec<_> = cov
                .lints
                .iter()
                .filter(|lint| lint.kind == LintKind::OptionalFieldNegation)
                .collect();
            assert_eq!(lints.len(), 1, "{condition}: {:?}", cov.lints);
            // Parentheses have no AST node; the range ends at the comparison.
            assert_eq!(&source[lints[0].span.range()], format!("!({condition}"));
            // `exists` is suggested only for a field it can test.
            let field = condition.split_whitespace().next().unwrap();
            let advice = if matches!(field, "route.origin-as" | "route.next-hop" | "peer.asn") {
                format!("test `exists {field}` explicitly")
            } else {
                "test the absent case explicitly".to_string()
            };
            assert!(
                lints[0].message.ends_with(&advice),
                "{condition}: {}",
                lints[0].message
            );
        }
    }

    #[test]
    fn optional_field_negation_leaves_defaults_and_other_comparisons_alone() {
        for condition in [
            "!(route.local-pref == 100)",
            "!(route.med == 0)",
            "!(route.as-path.len == 0)",
            "!(route.rpki == valid)",
            "!(route.aspa == valid)",
            "peer.group != \"leaf\"",
            "!(peer.asn != 64500)",
            "!(route.next-hop == peer.address)",
        ] {
            let source = format!("policy p {{ term t {{ if {condition} {{ accept }} }} }}");
            assert!(
                !coverage_of(&source)
                    .lints
                    .iter()
                    .any(|lint| lint.kind == LintKind::OptionalFieldNegation),
                "{condition}"
            );
        }
    }

    /// The `optional-field-negation` messages for one term body.
    fn negation_messages(body: &str) -> Vec<String> {
        let source = format!(
            "asn-set bogons {{ 64496 }}\n\
             policy p {{ term t {{ {body} accept }} }}\n\
             test absent {{ route {{ med 0 }} expect p == accept }}"
        );
        coverage_of(&source)
            .lints
            .into_iter()
            .filter(|lint| lint.kind == LintKind::OptionalFieldNegation)
            .map(|lint| lint.message)
            .collect()
    }

    /// Since LAN-2790 a comparison or probe on a missing value is false in
    /// every form, so a negated binding, binding probe or computed
    /// comparison matches a route without the value, like the plain
    /// equality, and the lint flags each of them.
    #[test]
    fn optional_field_negation_flags_bindings_probes_and_computed_comparisons() {
        let exists = "test `exists route.origin-as` explicitly";
        for (body, message) in [
            (
                "let target = 64500; if !(route.origin-as == target) { accept }",
                format!("negated equality matches when route.origin-as is absent; use != to require its presence, or {exists}"),
            ),
            (
                "let target = 64500; if !(peer.asn == target) { accept }",
                "negated equality matches when peer.asn is absent; use != to require its presence, or test `exists peer.asn` explicitly".to_string(),
            ),
            (
                "if !(peer.asn <= 64512) { accept }",
                "negated comparison matches when peer.asn is absent; test `exists peer.asn` explicitly".to_string(),
            ),
            (
                "if !(route.origin-as >= 64512) { accept }",
                format!("negated comparison matches when route.origin-as is absent; {exists}"),
            ),
            (
                "let o = route.origin-as; if !(o == 64500) { accept }",
                format!("negated equality matches when route.origin-as is absent; use != to require its presence, or {exists}"),
            ),
            (
                "let o = route.origin-as; if !(o in bogons) { accept }",
                format!("negated membership test matches when route.origin-as is absent; {exists}"),
            ),
            (
                "let o = route.origin-as; if !(peer.asn == o) { accept }",
                format!("negated equality matches when route.origin-as is absent; use != to require its presence, or {exists}"),
            ),
            (
                "let o = route.origin-as; let p = o; if !(p <= 9) { accept }",
                format!("negated comparison matches when route.origin-as is absent; {exists}"),
            ),
            (
                "let o = route.origin-as; if route.med == 0 { if !(o == 1) { accept } }",
                format!("negated equality matches when route.origin-as is absent; use != to require its presence, or {exists}"),
            ),
        ] {
            assert_eq!(negation_messages(body), [message], "{body}");
        }
        // `exists` is suggested only for a field it can test.
        assert_eq!(
            negation_messages("if !(route.prefix == 192.0.2.0/24) { accept }"),
            [
                "negated equality matches when route.prefix is absent; use != to require its presence, or test the absent case explicitly"
            ],
        );
    }

    /// User-defined functions are not automatically strict in their arguments:
    /// a call whose return expression ignores a potentially missing argument
    /// (directly, through a `let`, or through a nested call) is not flagged by
    /// `optional-field-negation`, whereas one that depends on the argument and
    /// strict builtins (`min`/`max`/`clamp`) still are.
    #[test]
    fn optional_field_negation_follows_user_fn_return_dependencies() {
        let messages_for = |defs: &str, body: &str| -> Vec<String> {
            let source = format!(
                "{defs}\n\
                 policy p {{ term t {{ {body} accept }} }}\n\
                 test absent {{ route {{ med 0 }} expect p == accept }}"
            );
            coverage_of(&source)
                .lints
                .into_iter()
                .filter(|lint| lint.kind == LintKind::OptionalFieldNegation)
                .map(|lint| lint.message)
                .collect()
        };
        let defs = "\
            fn fixed(x: u32) -> u32 { 0 }\n\
            fn fixed_with_unused_let(x: u32) -> u32 { let unused = x + 1; 0 }\n\
            fn shadowed(x: u32) -> u32 { let x = 0; x }\n\
            fn outer_fixed(x: u32) -> u32 { fixed(x) }\n\
            fn keep_second(a: u32, b: u32) -> u32 { b }\n\
            fn id(x: u32) -> u32 { x }\n\
            fn via_let(x: u32) -> u32 { let y = x + 1; y }\n\
            fn outer_id(x: u32) -> u32 { id(x) }";

        // Functions whose return expression does not depend on the missing arg:
        // neither direct calls nor `let`-bound calls should lint.
        for body in [
            "if !(fixed(route.as-path.unique-len) == 0) { reject }",
            "let v = fixed(route.as-path.unique-len); if !(v == 0) { reject }",
            "let u = route.as-path.unique-len; if !(fixed(u) == 0) { reject }",
            "if !(fixed_with_unused_let(route.as-path.unique-len) == 0) { reject }",
            "let v = fixed_with_unused_let(route.as-path.unique-len); if !(v == 0) { reject }",
            "if !(shadowed(route.as-path.unique-len) == 0) { reject }",
            "let v = shadowed(route.as-path.unique-len); if !(v == 0) { reject }",
            "if !(outer_fixed(route.as-path.unique-len) == 0) { reject }",
            "let v = outer_fixed(route.as-path.unique-len); if !(v == 0) { reject }",
            "if !(keep_second(route.as-path.unique-len, 0) == 0) { reject }",
        ] {
            assert_eq!(
                messages_for(defs, body),
                Vec::<String>::new(),
                "must not lint when return ignores missing arg: {body}"
            );
        }

        // Functions whose return expression depends on the missing arg, plus
        // strict builtins, must lint.
        let expected = "negated equality matches when route.as-path.unique-len is absent; \
                        use != to require its presence, or test `exists route.as-path.unique-len` explicitly";
        for body in [
            "if !(id(route.as-path.unique-len) == 0) { accept }",
            "if !(id(id(route.as-path.unique-len)) == 0) { accept }",
            "let v = id(route.as-path.unique-len); if !(v == 0) { accept }",
            "let v = id(id(route.as-path.unique-len)); if !(v == 0) { accept }",
            "let u = route.as-path.unique-len; if !(id(u) == 0) { accept }",
            "if !(via_let(route.as-path.unique-len) == 0) { accept }",
            "let v = via_let(route.as-path.unique-len); if !(v == 0) { accept }",
            "if !(outer_id(route.as-path.unique-len) == 0) { accept }",
            "let v = outer_id(route.as-path.unique-len); if !(v == 0) { accept }",
            "if !(keep_second(0, route.as-path.unique-len) == 0) { accept }",
            "if !(min(route.as-path.unique-len, 100) == 0) { accept }",
            "let v = min(route.as-path.unique-len, 100); if !(v == 0) { accept }",
        ] {
            assert_eq!(
                messages_for(defs, body),
                [expected],
                "must lint when return depends on missing field: {body}"
            );
        }
    }

    /// An origin AS or peer ASN compared against a binding, with any
    /// operator, or against a parameter is false when the field is absent,
    /// so its negation is flagged. `route.med` and `route.local-pref` read
    /// their defaults and are not.
    #[test]
    fn optional_field_negation_flags_every_operator_against_an_identifier() {
        for field in ["route.origin-as", "peer.asn"] {
            let exists = format!("test `exists {field}` explicitly");
            for op in ["==", "!=", ">=", "<="] {
                let message = if op == "==" {
                    format!(
                        "negated equality matches when {field} is absent; use != to require its presence, or {exists}"
                    )
                } else {
                    format!("negated comparison matches when {field} is absent; {exists}")
                };
                let body = format!("let target = 64500; if !({field} {op} target) {{ accept }}");
                assert_eq!(
                    negation_messages(&body),
                    std::slice::from_ref(&message),
                    "{body}"
                );
                if matches!(op, "==" | "!=") {
                    let source = format!(
                        "policy p(target: u32) {{ term t {{ if !({field} {op} target) {{ accept }} accept }} }}\n\
                         test absent {{ route {{ med 0 }} expect p(64500) == accept }}"
                    );
                    let messages: Vec<String> = coverage_of(&source)
                        .lints
                        .into_iter()
                        .filter(|lint| lint.kind == LintKind::OptionalFieldNegation)
                        .map(|lint| lint.message)
                        .collect();
                    assert_eq!(messages, [message], "parameter: {field} {op}");
                }
            }
        }
        for body in [
            "let floor = 100; if !(route.local-pref >= floor) { accept }",
            "let cap = 50; if !(route.med <= cap) { accept }",
        ] {
            assert_eq!(negation_messages(body), Vec::<String>::new(), "{body}");
        }
    }

    /// A binding stops counting as missing once a later `let` shadows it
    /// with a present value, inside a `for` over a loop variable of the
    /// same name, and outside the body that declared it.
    #[test]
    fn optional_field_negation_follows_binding_scope() {
        for body in [
            "let o = route.origin-as; let o = 5; if !(o == 1) { accept }",
            "let o = route.origin-as; for o in route.communities { if !(o == 0:1) { accept } }",
            "let o = 5; if route.med == 5 { let o = route.origin-as; set med o; accept } if !(o == 1) { accept }",
            "let o = route.med; if !(o == 0) { accept }",
        ] {
            assert_eq!(negation_messages(body), Vec::<String>::new(), "{body}");
        }
    }

    fn term<'a>(cov: &'a CoverageReport, policy: &str, name: &str) -> &'a TermCoverage {
        cov.policies
            .iter()
            .find(|p| p.name == policy)
            .expect("policy present")
            .terms
            .iter()
            .find(|t| t.name == name)
            .expect("term present")
    }

    /// The three per-term facts: matched, evaluated-but-never-matched,
    /// and never-evaluated (earlier terms always decided) — plus the
    /// headline exercised count and the unconditional-term rule
    /// (matched whenever reached).
    #[test]
    fn attributes_evaluated_and_matched_per_term() {
        let cov = coverage_of(
            "
policy p {
    term a { if route.local-pref >= 500 { reject } }
    term b { if route.med <= 10 { accept } }
    term c { reject }
}

test hits-b {
    route { prefix 10.0.0.0/24; med 5 }
    expect p == accept
}

test falls-to-c {
    route { prefix 10.0.0.0/24; med 50 }
    expect p == reject
}
",
        );
        // Walk 1 decides at b; walk 2 falls through to c.
        assert_eq!(
            term(&cov, "p", "a"),
            &TermCoverage {
                name: "a".into(),
                evaluated: 2,
                matched: 0,
                branches: vec![],
            }
        );
        assert_eq!(
            term(&cov, "p", "b"),
            &TermCoverage {
                name: "b".into(),
                evaluated: 2,
                matched: 1,
                branches: vec![],
            }
        );
        // Unconditional c matches whenever reached.
        assert_eq!(
            term(&cov, "p", "c"),
            &TermCoverage {
                name: "c".into(),
                evaluated: 1,
                matched: 1,
                branches: vec![],
            }
        );
        assert_eq!(cov.terms_total(), 3);
        assert_eq!(cov.terms_exercised(), 3);
        assert!((cov.percent() - (100.0)).abs() < f64::EPSILON);
        assert_eq!(cov.terms_matched(), 2);
        assert!((cov.matched_percent() - (2.0 / 3.0 * 100.0)).abs() < f64::EPSILON);
    }

    /// Exercising only branch 1 of a three-branch deciding chain reports
    /// branches 2 and 3 as unexercised (`evaluated: 0, matched: 0`), named
    /// consistently with explain (`t.1`, `t.2`, `t`), while flat `if` and
    /// `if`/`else` terms report no `branches`.
    #[test]
    fn else_if_chain_reports_per_branch_coverage_and_flat_if_omits_branches() {
        let cov = coverage_of(
            "
policy chain {
    term t {
        if route.med >= 100 { set local-pref 10; accept }
        else if route.med >= 50 { set local-pref 20; accept }
        else { reject }
    }
}
policy flat {
    term one { if route.med >= 100 { accept } }
    term two { if route.med >= 50 { accept } else { reject } }
}
test branch1_only {
    route { med 120 }
    expect chain == accept
    expect flat == accept
}
",
        );
        assert_eq!(
            term(&cov, "chain", "t"),
            &TermCoverage {
                name: "t".into(),
                evaluated: 1,
                matched: 1,
                branches: vec![
                    BranchCoverage {
                        name: "t.1".into(),
                        evaluated: 1,
                        matched: 1,
                    },
                    BranchCoverage {
                        name: "t.2".into(),
                        evaluated: 0,
                        matched: 0,
                    },
                    BranchCoverage {
                        name: "t".into(),
                        evaluated: 0,
                        matched: 0,
                    },
                ],
            }
        );
        assert_eq!(term(&cov, "flat", "one").branches, []);
        assert_eq!(term(&cov, "flat", "two").branches, []);

        // Adding tests that hit branches 2 and 3 updates each branch's counts
        // independently in explain order.
        let cov_all = coverage_of(
            "
policy chain {
    term t {
        if route.med >= 100 { set local-pref 10; accept }
        else if route.med >= 50 { set local-pref 20; accept }
        else { reject }
    }
}
test b1 { route { med 120 } expect chain == accept }
test b2 { route { med 60 } expect chain == accept }
test b3 { route { med 10 } expect chain == reject }
",
        );
        assert_eq!(
            term(&cov_all, "chain", "t").branches,
            vec![
                BranchCoverage {
                    name: "t.1".into(),
                    evaluated: 3,
                    matched: 1,
                },
                BranchCoverage {
                    name: "t.2".into(),
                    evaluated: 2,
                    matched: 1,
                },
                BranchCoverage {
                    name: "t".into(),
                    evaluated: 1,
                    matched: 1,
                },
            ]
        );
    }

    /// An unparameterized policy no test reaches still lists each chain
    /// branch in IR order with zero counts, flat `if` terms keep an empty
    /// branch list, and parameterized policies list none because their
    /// branch layout depends on call arguments.
    #[test]
    fn untested_chains_list_zero_branch_skeleton() {
        let cov = coverage_of(
            "
policy chain {
    term t {
        if route.med >= 100 { accept }
        else if route.med >= 50 { accept }
        else { reject }
    }
}
policy flat { term one { if route.med >= 100 { accept } } }
policy nested {
    term n {
        if route.med >= 100 {
            if route.local-pref >= 200 { accept }
            else { set local-pref 150 }
        }
    }
}
policy parameterized(s: prefix-set) {
    term t {
        if route.prefix in s { accept }
        else if route.med >= 1 { reject }
    }
}
",
        );
        assert_eq!(
            term(&cov, "chain", "t").branches,
            vec![
                BranchCoverage {
                    name: "t.1".into(),
                    evaluated: 0,
                    matched: 0,
                },
                BranchCoverage {
                    name: "t.2".into(),
                    evaluated: 0,
                    matched: 0,
                },
                BranchCoverage {
                    name: "t".into(),
                    evaluated: 0,
                    matched: 0,
                },
            ]
        );
        assert_eq!(term(&cov, "flat", "one").branches, []);
        assert_eq!(
            term(&cov, "nested", "n").branches,
            vec![
                BranchCoverage {
                    name: "n".into(),
                    evaluated: 0,
                    matched: 0,
                },
                BranchCoverage {
                    name: "n.2".into(),
                    evaluated: 0,
                    matched: 0,
                },
            ]
        );
        assert!(
            term(&cov, "parameterized", "t").branches.is_empty(),
            "parameterized policies need call arguments for branch names"
        );
    }

    /// Non-deciding chains evaluate later branches' guards on fallthrough
    /// (recording `evaluated > 0, matched == 0`), and nested `if` / called
    /// policies with chains attribute each branch independently.
    #[test]
    fn modifying_chain_nested_if_and_called_policy_report_branch_counts() {
        let cov = coverage_of(
            "
policy helper {
    term classify {
        if route.med >= 100 { set local-pref 10; accept }
        else if route.med >= 50 { set local-pref 20; accept }
        else { reject }
    }
}
policy p {
    term tag {
        if route.med >= 100 { add community 65000:1 }
        else if route.med >= 50 { add community 65000:2 }
        else { add community 65000:3 }
    }
    term nested {
        if route.med >= 100 {
            if route.local-pref >= 200 { accept }
            else { set local-pref 150 }
        }
    }
    term call_helper { apply helper }
}
test first_only {
    route { med 120; local-pref 100 }
    expect p == accept
}
",
        );
        assert_eq!(
            term(&cov, "p", "tag").branches,
            vec![
                BranchCoverage {
                    name: "tag.1".into(),
                    evaluated: 1,
                    matched: 1,
                },
                BranchCoverage {
                    name: "tag.2".into(),
                    evaluated: 1,
                    matched: 0,
                },
                BranchCoverage {
                    name: "tag".into(),
                    evaluated: 1,
                    matched: 0,
                },
            ]
        );
        assert_eq!(
            term(&cov, "p", "nested").branches,
            vec![
                BranchCoverage {
                    name: "nested".into(),
                    evaluated: 1,
                    matched: 0,
                },
                BranchCoverage {
                    name: "nested.2".into(),
                    evaluated: 1,
                    matched: 1,
                },
            ]
        );
        assert_eq!(
            term(&cov, "helper", "classify").branches,
            vec![
                BranchCoverage {
                    name: "classify.1".into(),
                    evaluated: 1,
                    matched: 1,
                },
                BranchCoverage {
                    name: "classify.2".into(),
                    evaluated: 0,
                    matched: 0,
                },
                BranchCoverage {
                    name: "classify".into(),
                    evaluated: 0,
                    matched: 0,
                },
            ]
        );
    }

    /// Guard function calls emit hoisted `Bind` rows, and chain terms can also
    /// carry sibling statements or branch-local `let` bindings; none of those
    /// auxiliary rows appear as phantom branches.
    #[test]
    fn guard_calls_sibling_statements_and_branch_lets_emit_no_phantom_branches() {
        let cov = coverage_of(
            "
fn per(x: u32) -> u32 { 10 / max(x, 1) }
policy p {
    term guard_call {
        if route.local-pref >= 500 { set med 1 }
        else if per(route.med) == 5 { set med 2 }
    }
    term nested_call {
        if route.local-pref >= 900 {
            if per(route.med) == 5 { set med 3 }
        }
    }
    term with_sibling {
        set med 10
        if route.local-pref >= 500 { accept }
        else if route.local-pref >= 200 { set med 20; accept }
        else { reject }
    }
}
policy with_let {
    term t {
        if route.med >= 100 {
            let bumped = route.med + 1
            set local-pref bumped
            accept
        } else if route.med >= 50 {
            accept
        } else {
            reject
        }
    }
}
test skipped_and_hit {
    route { local-pref 600; med 0 }
    expect p == accept
}
test let_hit {
    route { med 120 }
    expect with_let == accept
}
",
        );
        let br = |name: &str, evaluated, matched| BranchCoverage {
            name: name.into(),
            evaluated,
            matched,
        };
        assert_eq!(
            term(&cov, "p", "guard_call").branches,
            vec![br("guard_call.1", 1, 1), br("guard_call", 1, 0)]
        );
        assert_eq!(
            term(&cov, "p", "nested_call").branches,
            vec![br("nested_call", 1, 0)]
        );
        assert_eq!(
            term(&cov, "p", "with_sibling").branches,
            vec![
                br("with_sibling.2.1", 1, 1),
                br("with_sibling.2.2", 0, 0),
                br("with_sibling", 0, 0),
            ]
        );
        assert_eq!(
            term(&cov, "with_let", "t").branches,
            vec![br("t.2", 1, 1), br("t.3", 0, 0), br("t", 0, 0)]
        );
    }

    #[test]
    fn differently_shaped_set_instantiations_do_not_falsely_credit_unhit_branch() {
        // `std_only` lowers `remove any-community in s` to 1 row, so branch 2
        // sits at `t.3`; `std_and_large` lowers it to 2 rows, placing branch 1's
        // `accept` at `t.3` and shifting branch 2 to `t.4`. Hitting only branch 1
        // across both instantiations (direct and via `apply`) must never credit
        // branch 2.
        let cov = coverage_of(
            "
community-set std_only { 65000:1 }
community-set std_and_large { 65000:1, 65000:1:1 }
policy p(s: community-set) {
    term t {
        if route.med == 1 {
            remove any-community in s
            accept
        } else if route.med == 2 {
            reject
        } else {
            reject
        }
    }
}
policy caller {
    term c {
        apply p(std_only)
        apply p(std_and_large)
    }
}
test direct_std {
    route { med 1 }
    expect p(std_only) == accept
}
test direct_both {
    route { med 1 }
    expect p(std_and_large) == accept
}
test via_apply {
    route { med 1 }
    expect caller == accept
}
",
        );
        let branches = &term(&cov, "p", "t").branches;
        assert_eq!(
            branches.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(),
            vec!["t.1", "t.3", "t"],
            "branch names come from the real instantiations: {branches:?}"
        );
        assert_eq!(
            branches.len(),
            3,
            "only the three source branches: {branches:?}"
        );
        assert_eq!(
            (branches[0].evaluated, branches[0].matched),
            (3, 3),
            "branch 1 hit in all three walks: {branches:?}"
        );
        assert_eq!(
            (branches[1].evaluated, branches[1].matched),
            (0, 0),
            "branch 2 never evaluated or matched despite shifted row layout: {branches:?}"
        );
        assert_eq!(
            (branches[2].evaluated, branches[2].matched),
            (0, 0),
            "else branch never evaluated or matched: {branches:?}"
        );

        // Hitting branch 2 under the shifted instantiation merges into the
        // same second source branch rather than duplicating it.
        let cov_hit = coverage_of(
            "
community-set std_only { 65000:1 }
community-set std_and_large { 65000:1, 65000:1:1 }
policy p(s: community-set) {
    term t {
        if route.med == 1 {
            remove any-community in s
            accept
        } else if route.med == 2 {
            reject
        } else {
            reject
        }
    }
}
test hit_b1 {
    route { med 1 }
    expect p(std_only) == accept
}
test hit_b2_shifted {
    route { med 2 }
    expect p(std_and_large) == reject
}
",
        );
        let branches = &term(&cov_hit, "p", "t").branches;
        assert_eq!(
            branches.len(),
            3,
            "merged by source branch identity: {branches:?}"
        );
        assert_eq!((branches[0].evaluated, branches[0].matched), (2, 1));
        assert_eq!((branches[1].evaluated, branches[1].matched), (1, 1));
        assert_eq!((branches[2].evaluated, branches[2].matched), (0, 0));
    }

    #[test]
    fn for_loop_body_branches_are_not_reported() {
        let cov = coverage_of(
            "
policy p {
    term t {
        for a in route.as-path {
            if a == 1 { accept }
            else if a == 2 { reject }
        }
    }
}
test hit {
    route { as-path \"1\" }
    expect p == accept
}
",
        );
        let t = term(&cov, "p", "t");
        assert_eq!((t.evaluated, t.matched), (1, 1));
        assert!(
            t.branches.is_empty(),
            "loop-body branches are unnamed in IR/explain and omitted from per-branch coverage"
        );
    }

    /// A term earlier walks always decide past is never evaluated, and
    /// parameterized instantiations aggregate into one policy entry.
    #[test]
    fn never_evaluated_terms_and_instantiations_aggregate() {
        let cov = coverage_of(
            "
policy pin(lp: u32) {
    term probe { if route.med == lp { accept } }
    term fallthrough { accept }
    term never { reject }
}

test med-200 {
    route { prefix 10.0.0.0/24; med 200 }
    expect pin(200) == accept
    expect pin(300) == accept
}
",
        );
        // pin(200): probe matches and decides. pin(300): probe misses,
        // fallthrough decides. `never` sits behind an unconditional
        // accept in both instantiations.
        assert_eq!(term(&cov, "pin", "probe").evaluated, 2);
        assert_eq!(term(&cov, "pin", "probe").matched, 1);
        assert_eq!(term(&cov, "pin", "fallthrough").evaluated, 1);
        assert_eq!(term(&cov, "pin", "fallthrough").matched, 1);
        assert_eq!(term(&cov, "pin", "never").evaluated, 0);
        assert_eq!(cov.terms_exercised(), 2);
        assert_eq!(cov.terms_total(), 3);
        assert_eq!(cov.terms_matched(), 2);
        assert!((cov.matched_percent() - (2.0 / 3.0 * 100.0)).abs() < f64::EPSILON);
        // ... and the unreachable-term lint agrees about `never`.
        assert!(
            cov.lints
                .iter()
                .any(|l| l.kind == LintKind::UnreachableTerm && l.message.contains("term never")),
            "{:?}",
            cov.lints
        );
    }

    #[test]
    fn deciding_else_credits_the_source_term_and_call() {
        let cov = coverage_of(
            "policy p { term t { if route.med >= 100 { accept } else if route.med >= 50 { accept } else { reject } } }
             policy caller { term c { apply p } }
             test low { route { med 10 } expect p == reject expect caller == reject }",
        );
        let t = term(&cov, "p", "t");
        assert_eq!(t.branches[2].matched, 2);
        assert_eq!((t.evaluated, t.matched), (2, 2));
        assert_eq!(cov.terms_matched(), cov.terms_total());
    }

    #[test]
    fn matched_coverage_counts_source_terms_not_branches() {
        let cov = coverage_of(
            "policy p {
                term split { if route.med == 1 { accept } else { reject } }
            }
            test t { route { med 1 } expect p == accept }",
        );
        assert_eq!(cov.terms_total(), 1);
        assert_eq!(cov.terms_matched(), 1);
        assert!((cov.matched_percent() - (100.0)).abs() < f64::EPSILON);
    }

    #[test]
    fn matched_coverage_empty_and_untested_units() {
        let empty = coverage_of("policy p {}");
        assert_eq!(empty.terms_total(), 0);
        assert_eq!(empty.terms_matched(), 0);
        assert!((empty.percent() - (100.0)).abs() < f64::EPSILON);
        assert!((empty.matched_percent() - (100.0)).abs() < f64::EPSILON);

        let untested = coverage_of("policy p { term t { accept } }");
        assert_eq!(untested.terms_total(), 1);
        assert_eq!(untested.terms_matched(), 0);
        assert!((untested.matched_percent() - (0.0)).abs() < f64::EPSILON);
    }

    /// `apply` targets are exercised as inlined predicates — reported
    /// as apply-only (no term attribution), never as untested; a policy
    /// nothing references is untested and lint-flagged.
    #[test]
    fn apply_only_and_untested_statuses() {
        let cov = coverage_of(
            "
policy helper {
    term inner { if route.med == 1 { accept } }
    term rest { reject }
}

policy outer {
    term probe { if apply(helper) { accept } }
}

policy orphan {
    term x { reject }
}

test t {
    route { prefix 10.0.0.0/24; med 1 }
    expect outer == accept
}
",
        );
        let status = |name: &str| {
            cov.policies
                .iter()
                .find(|p| p.name == name)
                .expect("policy present")
                .status
        };
        assert_eq!(status("outer"), PolicyTestStatus::Tested);
        assert_eq!(status("helper"), PolicyTestStatus::ApplyOnly);
        assert_eq!(status("orphan"), PolicyTestStatus::Untested);
        // Term-level facts through apply are not attributable: helper's
        // terms stay unexercised in the headline count.
        assert_eq!(term(&cov, "helper", "inner").evaluated, 0);
        assert_eq!(cov.terms_total(), 4);
        assert_eq!(cov.terms_exercised(), 1);
        assert_eq!(cov.terms_matched(), 1);
        assert!((cov.matched_percent() - (25.0)).abs() < f64::EPSILON);
        // Unreferenced-policy flags only the orphan — helper is
        // applied, outer is tested.
        let unreferenced: Vec<&str> = cov
            .lints
            .iter()
            .filter(|l| l.kind == LintKind::UnreferencedPolicy)
            .map(|l| l.message.as_str())
            .collect();
        assert_eq!(unreferenced.len(), 1, "{unreferenced:?}");
        assert!(unreferenced[0].contains("policy orphan"));
    }

    /// Unused sets, datasets, and fns are flagged; referenced ones are
    /// not (including fn-to-fn calls).
    #[test]
    fn path_fields_count_as_set_uses_and_warn_on_negation() {
        let cov = coverage_of(
            "asn-set edges { 64500 } policy p { term t { if !(route.as-path.first in edges) { reject } } }",
        );
        assert!(!cov.lints.iter().any(|l| l.kind == LintKind::UnusedSet));
        assert!(
            cov.lints
                .iter()
                .any(|l| l.kind == LintKind::OptionalFieldNegation)
        );
    }

    #[test]
    fn address_membership_counts_for_lints() {
        let cov = coverage_of("prefix-set clients { 192.0.2.0/24 le 32 }
            prefix-set hops { 2001:db8::/32 le 128 }
            policy p { term t { if peer.address in clients && !(route.next-hop in hops) { reject } } }");
        assert!(!cov.lints.iter().any(|l| l.kind == LintKind::UnusedSet));
        assert!(
            cov.lints
                .iter()
                .any(|l| l.kind == LintKind::OptionalFieldNegation)
        );
    }

    #[test]
    fn forwarding_a_scalar_does_not_use_a_set_of_the_same_name() {
        for (declaration, kind) in [
            ("asn-set n { 64500 }", LintKind::UnusedSet),
            ("dataset asn-set n", LintKind::UnusedDataset),
        ] {
            for call in ["apply q(n)", "if apply(q(n)) { accept }"] {
                let report = coverage_of(&format!(
                    "{declaration}\n\
                     policy q(x: u32) {{ term t {{ if route.med == x {{ accept }} }} }}\n\
                     policy p(n: u32) {{ term t {{ {call} }} }}"
                ));
                assert!(report.lints.iter().any(|lint| lint.kind == kind), "{call}");
            }
        }
        let report = coverage_of(
            "asn-set n { 64500 }\n\
             policy q(s: asn-set) { term t { if peer.asn in s { accept } } }\n\
             policy p { term t { apply q(n) } }",
        );
        assert!(
            !report
                .lints
                .iter()
                .any(|lint| lint.kind == LintKind::UnusedSet)
        );
    }

    #[test]
    fn unused_definition_lints() {
        let cov = coverage_of(
            "
prefix-set used-set { 10.0.0.0/8 le 32 }
prefix-set dead-set { 192.0.2.0/24 }
asn-set loop-set { 64512 }
dataset asn-set dead-data

fn helper(x: u32) -> u32 { x + 1 }
fn wrapper(x: u32) -> u32 { helper(x) * 2 }
fn dead-fn(x: u32) -> u32 { x }

policy p {
    term t {
        if route.prefix in used-set {
            set med wrapper(1);
            accept
        }
    }
    term l {
        for asn in loop-set {
            if asn in loop-set { reject }
        }
    }
}
",
        );
        let lints: Vec<(LintKind, &str)> = cov
            .lints
            .iter()
            .map(|l| (l.kind, l.message.as_str()))
            .collect();
        assert!(
            lints
                .iter()
                .any(|(k, m)| *k == LintKind::UnusedSet && m.contains("dead-set")),
            "{lints:?}"
        );
        assert!(
            lints
                .iter()
                .any(|(k, m)| *k == LintKind::UnusedDataset && m.contains("dead-data")),
            "{lints:?}"
        );
        assert!(
            lints
                .iter()
                .any(|(k, m)| *k == LintKind::UnusedFn && m.contains("dead-fn")),
            "{lints:?}"
        );
        // Everything referenced stays off the list: used-set (guard),
        // loop-set (for-source + binding probe), wrapper (action
        // value), helper (called by wrapper).
        assert!(
            !lints.iter().any(|(_, m)| m.contains("used-set")),
            "{lints:?}"
        );
        assert!(
            !lints.iter().any(|(_, m)| m.contains("loop-set")),
            "{lints:?}"
        );
        assert!(
            !lints.iter().any(|(_, m)| m.contains("fn wrapper")),
            "{lints:?}"
        );
        assert!(
            !lints.iter().any(|(_, m)| m.contains("fn helper")),
            "{lints:?}"
        );
    }

    /// Every lint kind is located at the flagged definition's name, with
    /// no tests needed, and the coverage pass reports the same list.
    #[test]
    fn lints_locate_the_flagged_name_without_tests() {
        let source = "prefix-set dead-set { 10.0.0.0/8 }
dataset prefix-set dead-data
fn dead-fn(x: u32) -> u32 { x }
policy p { term a { accept } term b { reject } }
";
        let file = RpolFile::parse(source).expect("clean rpol");
        let located: Vec<(&str, &str)> = file
            .lints()
            .iter()
            .map(|lint| (lint.kind.label(), &source[lint.span.range()]))
            .collect();
        assert_eq!(
            located,
            [
                ("unused-set", "dead-set"),
                ("unused-dataset", "dead-data"),
                ("unused-fn", "dead-fn"),
                ("unreachable-term", "b"),
                ("unreferenced-policy", "p"),
            ]
        );
        assert_eq!(file.lints(), file.run_tests_with_coverage().1.lints);
        for kind in LintKind::ALL {
            assert_eq!(LintKind::from_label(kind.label()), Some(kind));
        }
        assert_eq!(LintKind::from_label("unused"), None);
    }

    /// The unreachable-term lint covers exactly the static cases: a
    /// bare terminal action, an `if`/`else` with both branches
    /// terminal, and a constant guard that folds true (#768 folding).
    /// Runtime guards stay conservatively reachable.
    #[test]
    fn unreachable_term_lint_constant_cases() {
        let unreachable = |source: &str| -> Vec<String> {
            coverage_of(source)
                .lints
                .iter()
                .filter(|l| l.kind == LintKind::UnreachableTerm)
                .map(|l| l.message.clone())
                .collect()
        };
        // Bare terminal action.
        let found = unreachable("policy p { term all { accept } term dead { reject } }");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("term dead") && found[0].contains("term all"));
        // Both branches terminal — decides regardless of the guard.
        let found = unreachable(
            "policy p {
                term split { if route.med == 1 { accept } else { reject } }
                term dead { reject }
            }",
        );
        assert_eq!(found.len(), 1, "{found:?}");
        // Constant guard folding true with a terminal branch.
        let found = unreachable(
            "policy p {
                term folded { if min(4, 2) >= 1 { accept } }
                term dead { reject }
            }",
        );
        assert_eq!(found.len(), 1, "{found:?}");
        // A runtime guard without an else decides nothing statically.
        let found = unreachable(
            "policy p {
                term maybe { if route.med == 1 { accept } }
                term reachable { reject }
            }",
        );
        assert!(found.is_empty(), "{found:?}");
    }

    /// Coverage never changes test outcomes: the report from
    /// `run_tests_with_coverage` equals `run_tests`' — including for a
    /// failing suite (which still gets attributed).
    #[test]
    fn coverage_run_preserves_test_outcomes() {
        let source = "
policy p {
    term a { if route.med <= 10 { accept } }
    term b { reject }
}

test passes {
    route { prefix 10.0.0.0/24; med 5 }
    expect p == accept
}

test fails {
    route { prefix 10.0.0.0/24; med 50 }
    expect p == accept
}
";
        let file = RpolFile::parse(source).expect("clean rpol");
        let plain = file.run_tests();
        let (with_cov, cov) = file.run_tests_with_coverage();
        assert_eq!(plain, with_cov);
        assert_eq!(with_cov.failures.len(), 1);
        // The failing walk still counted: both walks evaluated `a`.
        assert_eq!(
            cov.policies
                .iter()
                .find(|p| p.name == "p")
                .expect("policy present")
                .terms[0]
                .evaluated,
            2
        );
    }
}

#[test]
fn chain_node_budget_compile_rpol_composition() {
    use std::fmt::Write as _;
    let mut body = String::new();
    for i in 0..3333 {
        writeln!(body, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
    }
    let mut source = String::new();
    for i in 0..100 {
        writeln!(source, "policy p{i} {{ {body} }}").unwrap();
    }
    // 100 * (1 policy + 3333 * (term + guard + action)) = 1,000,000.
    let chain = compile_ok(&source);
    assert_eq!(chain.policies.len(), 100);
    drop(chain);
    source.push_str("policy one-over {}\n");
    let Err(error) = compile_rpol(&source, &mut SetStore::new()) else {
        panic!("oversized composed chain must fail");
    };
    assert!(format!("{error:?}").contains("MAX_CHAIN_NODES"));
    assert_eq!(error.0[0].code, super::DiagnosticCode::Lower);
    // A file registry does not compose its unused definitions into a chain.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.rpol");
    std::fs::write(&path, &source).unwrap();
    let file = RpolFile::load(&path, &[], super::modules::DEFAULT_MAX_GRAPH_BYTES).unwrap();
    let selected = file
        .compile_policy("p0", &[], &mut SetStore::new())
        .unwrap();
    assert_eq!(selected.policies.len(), 1);
}

#[test]
fn chain_node_budget_excludes_shared_set_contents_and_unused_policies() {
    use std::fmt::Write as _;
    let mut source = String::from("asn-set shared { ");
    for asn in 1..=100_001 {
        write!(source, "{asn},").unwrap();
    }
    source.push_str(
        "}\npolicy template(x: u32) { term t { if route.origin-as in shared { accept } } }\n",
    );
    // Templates are not chain members merely because the registry contains them.
    for i in 0..20 {
        writeln!(
            source,
            "policy p{i} {{ term t {{ if apply(template(1)) {{ accept }} }} }}"
        )
        .unwrap();
    }
    let chain = compile_ok(&source);
    assert_eq!(chain.policies.len(), 20);
    assert_eq!(chain.asn_sets.len(), 1);
}

/// Loop sources and loop-body guards carry their own set ids. Splicing a
/// member into a daemon chain must remap them with the guards, or a body
/// probes another member's set (or indexes past the merged tables).
#[test]
fn chain_splice_remaps_loop_set_ids() {
    let other = compile_ok(
        "community-set other { 65000:9 }\n\
         policy pa { term t { if route.communities in other { reject } } }",
    );
    let scrub = compile_ok(
        "community-set unused { 65000:9 }\n\
         community-set scrub { 65000:1 }\n\
         asn-set bogons { 64512 }\n\
         policy pb {\n\
           term s { for c in route.communities { if c in scrub { remove community c } } }\n\
           term b { for asn in bogons { if asn == 64512 { add community 65000:2 } } }\n\
           term l { for c in route.communities { let x = c; if x in scrub { add community 65000:3 } } }\n\
         }",
    );
    let scrubbed = (65000 << 16) | 1;
    let ctx = route_ctx(v4(10, 0, 0, 0, 8), &[scrubbed], RpkiValidation::NotFound);
    for members in [
        vec![("pb", scrub.clone())],
        vec![("pa", other), ("pb", scrub)],
    ] {
        let chain = crate::PolicyChain::from_named(
            members
                .into_iter()
                .map(|(name, compiled)| {
                    crate::NamedPolicy::from_rpol(name.into(), Arc::new(compiled))
                })
                .collect(),
        );
        let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
        assert_eq!(evaluation.eval_error, None);
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(result.modifications.communities_remove, vec![scrubbed]);
        assert_eq!(
            result.modifications.communities_add,
            vec![(65000 << 16) | 2, (65000 << 16) | 3]
        );
    }
}

// ── test assertions: removals, absence, chains, strict fixtures ────

fn failures_of(source: &str) -> Vec<String> {
    run_rpol_tests(source)
        .unwrap_or_else(|diags| panic!("{}", diags.render("test.rpol", source, false)))
        .failures
        .into_iter()
        .map(|failure| format!("{}: {}", failure.name, failure.message))
        .collect()
}

const SCRUB_TESTS: &str = r"
test scrubbed {
    route { communities [65000:1, 65000:7]; large-communities [65000:1:2, 65001:1:2]; ext-communities [RT:65000:9] }
    expect scrub == accept with removes community 65000:1, removes large-community 65000:1:2,
        removes ext-community RT:65000:9, without community 65000:1, without local-pref,
        without med, without next-hop, without prepend
}
";

#[test]
fn removes_and_without_assertions_pin_a_scrub() {
    let scrub = "policy scrub {
        term s { remove community 65000:1; remove large-community 65000:*:*; remove ext-community RT:65000:9 }
        term rest { accept }
    }";
    assert_eq!(
        failures_of(&format!("{scrub}{SCRUB_TESTS}")),
        Vec::<String>::new()
    );

    // Deleting the scrub term is the regression these assertions exist
    // to catch: `expect scrub == accept` alone still passes.
    let unscrubbed = "policy scrub { term rest { accept } }";
    let failures = failures_of(&format!("{unscrubbed}{SCRUB_TESTS}"));
    assert_eq!(failures.len(), 1, "{failures:?}");
    for expected in [
        "expected community 65000:1 to be removed",
        "expected community 65000:1:2 to be removed",
        "expected community RT:65000:9 to be removed",
    ] {
        assert!(failures[0].contains(expected), "{failures:?}");
    }
    let plain = "test plain { route { communities [65000:1] } expect scrub == accept }";
    assert_eq!(
        failures_of(&format!("{unscrubbed}\n{plain}")),
        Vec::<String>::new()
    );
}

#[test]
fn without_assertions_fail_on_an_unwanted_modification() {
    let source = r"
policy customer-lp {
    term customer { if route.communities has 65000:100 { set local-pref 200; add community 65000:200 } }
    term rest { set med 5; set next-hop self; prepend as 65000 2; accept }
}
test non-customer-keeps-default-lp {
    route { communities [65000:999] }
    expect customer-lp == accept with without local-pref, without community 65000:200
}
test everything-is-set {
    route { communities [65000:100] }
    expect customer-lp == accept with without local-pref, without med, without next-hop,
        without prepend, without community 65000:200
}
";
    let failures = failures_of(source);
    assert_eq!(failures.len(), 1, "{failures:?}");
    for expected in [
        "everything-is-set: customer-lp: expected no local-pref change, got 200",
        "expected no med change, got 5",
        "expected no next-hop change, got self",
        "expected no prepend change, got \"65000 65000\"",
        "expected community 65000:200 not to be added",
    ] {
        assert!(failures[0].contains(expected), "{failures:?}");
    }
}

const CHAIN_POLICIES: &str = r"
community-set scrub { 65000:5 }
policy tag { term t { add community 65000:5; set local-pref 120; accept } }
policy strip {
    term s { for c in route.communities { if c in scrub { remove community c } } }
    term lp { set local-pref 150 }
    term rest { accept }
}
policy client(lp: u32) {
    term bogon { if route.prefix == 10.0.0.0/8 { reject } }
    term ok { set local-pref lp; accept }
}
";

#[test]
fn chain_expect_runs_the_daemon_chain_merge() {
    let source = format!(
        "{CHAIN_POLICIES}{}",
        r"
test later-remove-cancels-earlier-add {
    route { prefix 192.0.2.0/24; communities [65000:5] }
    expect chain [tag, strip] == accept with removes community 65000:5,
        without community 65000:5, local-pref 150
    expect chain [strip, tag] == accept with community 65000:5, local-pref 120
    expect chain [tag, client(300)] == accept with community 65000:5, local-pref 300
    expect chain [tag] == accept with community 65000:5
}
test a-reject-ends-the-chain {
    route { prefix 10.0.0.0/8 }
    expect chain [client(300), tag] == reject
}
test chain-is-contextual { route { prefix 192.0.2.0/24 } expect chain == accept }
policy chain { term t { accept } }
"
    );
    assert_eq!(failures_of(&source), Vec::<String>::new());

    // Cancellation is order-sensitive: asserting the reversed outcome
    // for `[tag, strip]` must fail on both lists.
    let wrong = format!(
        "{CHAIN_POLICIES}{}",
        r"
test wrong-merge {
    route { prefix 192.0.2.0/24; communities [65000:5] }
    expect chain [tag, strip] == accept with community 65000:5, without community 65000:5
    expect chain [strip, tag] == accept with removes community 65000:5
}
"
    );
    let failures = failures_of(&wrong);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].contains("chain [tag, strip]: expected community 65000:5 to be added"),
        "{failures:?}"
    );
    assert!(
        failures[0].contains("chain [strip, tag]: expected community 65000:5 to be removed"),
        "{failures:?}"
    );
}

#[test]
fn chain_expect_attributes_coverage_per_member_and_checks_calls() {
    let source = format!(
        "{CHAIN_POLICIES}{}",
        r"
test only-the-chain {
    route { prefix 10.0.0.0/8 }
    expect chain [client(300), tag] == reject
}
"
    );
    let file = RpolFile::parse(&source).expect("parses");
    let (report, coverage) = file.run_tests_with_coverage();
    assert!(report.all_passed(), "{:?}", report.failures);
    let facts = |policy: &str| {
        let entry = coverage
            .policies
            .iter()
            .find(|entry| entry.name == policy)
            .expect("policy in report");
        entry
            .terms
            .iter()
            .map(|term| (term.name.clone(), term.evaluated, term.matched))
            .collect::<Vec<_>>()
    };
    // The reject in `client` ends the walk: `tag` counts as tested but
    // its term was never evaluated.
    assert_eq!(
        facts("client"),
        vec![("bogon".into(), 1, 1), ("ok".into(), 0, 0)]
    );
    assert_eq!(facts("tag"), vec![("t".into(), 0, 0)]);

    let (_, rendered) = diagnostics_of(&format!(
        "{CHAIN_POLICIES}test t {{ route {{ prefix 192.0.2.0/24 }} expect chain [tag, nope, client] == accept }}"
    ));
    assert!(rendered.contains("unknown policy `nope`"), "{rendered}");
    assert!(
        rendered.contains("policy `client` takes 1 argument but 0 were supplied"),
        "{rendered}"
    );
    let (_, rendered) = diagnostics_of(&format!(
        "{CHAIN_POLICIES}test t {{ route {{ prefix 192.0.2.0/24 }} expect chain [] == accept }}"
    ));
    assert!(rendered.contains("empty chain"), "{rendered}");
}

#[test]
fn removes_and_without_reject_malformed_assertions() {
    for (assertion, message) in [
        ("removes local-pref", "after `removes`"),
        ("without", "after `without`"),
        ("without as-path", "after `without`"),
        ("removes community", "a community literal"),
    ] {
        let source = format!(
            "policy p {{ term t {{ accept }} }}\ntest t {{ route {{ prefix 192.0.2.0/24 }} expect p == accept with {assertion} }}"
        );
        let (_, rendered) = diagnostics_of(&source);
        assert!(rendered.contains(message), "{assertion}: {rendered}");
    }
}

#[test]
fn fixture_as_path_is_strict_and_located() {
    for (path, column_text, message) in [
        ("hello world", "h", "unexpected `h`"),
        ("64501,64500", ",", "unexpected `,` after ASN `64501`"),
        ("64501 {64502", "{", "unclosed `{`"),
        ("64501 64502}", "}", "`}` without a matching `{`"),
        ("64501 {}", "{}", "empty AS_SET"),
        ("{64501 {64502}}", "{", "AS_SETs do not nest"),
        ("4294967296", "4294967296", "exceeds 4294967295"),
        ("64501 AS64502", "A", "unexpected `A`"),
        ("64500{64501}", "{", "unexpected `{` after ASN `64500`"),
        ("{64501}64502", "6", "unexpected `6` after `}`"),
        ("{64501}{64502}", "{", "unexpected `{` after `}`"),
    ] {
        let source = format!(
            "policy p {{ term t {{ accept }} }}\ntest t {{ route {{ as-path \"{path}\" }} expect p == accept }}"
        );
        let mut store = SetStore::new();
        let diags = compile_rpol(&source, &mut store).expect_err(path);
        let [diag] = diags.0.as_slice() else {
            panic!("{path}: expected one diagnostic, got {:?}", diags.0);
        };
        assert!(diag.message.contains(message), "{path}: {}", diag.message);
        assert_eq!(&source[diag.labels[0].0.range()], column_text, "{path}");
    }
}

#[test]
fn fixture_as_path_matches_live_rendering_length_and_origin() {
    let source = r#"
policy len-cap { term long { if route.as-path.len >= 3 { reject } } term rest { accept } }
policy canonical { term t { if route.as-path matches "^64500 \\{64501 64502\\}$" { accept } } term rest { reject } }
policy origin { term t { if route.origin-as == 64500 { accept } } term rest { reject } }
test as-set-counts-once {
    route { as-path "64500 {64501 64502}" }
    expect len-cap == accept
}
test sequence-counts-each {
    route { as-path "64500 64501 64502" }
    expect len-cap == reject
}
test regex-sees-the-canonical-string {
    route { as-path "  64500   {64501  64502}  " }
    expect canonical == accept
}
test set-only-path-has-no-origin {
    route { as-path "{64500}" }
    expect origin == reject
}
test origin-is-the-last-sequence-asn {
    route { as-path "64501 64500 {64502}" }
    expect origin == accept
}
"#;
    assert_eq!(failures_of(source), Vec::<String>::new());
}

#[test]
fn new_test_syntax_formats_and_round_trips() {
    let source = format!(
        "{CHAIN_POLICIES}test t{{route{{prefix 192.0.2.0/24;communities [65000:5]}}\n\
         expect chain[tag,client(300)]==accept with removes community 65000:5,without med,without prepend}}"
    );
    let formatted = super::format_rpol(&source).expect("formats");
    assert!(
        formatted.contains(
            "    expect chain [tag, client(300)] == accept with removes community 65000:5, without med, without prepend\n"
        ),
        "{formatted}"
    );
    assert_eq!(
        super::format_rpol(&formatted).expect("idempotent"),
        formatted
    );
    let mut store = SetStore::new();
    compile_rpol(&formatted, &mut store).expect("formatted output compiles");
}

#[test]
fn wildcard_removes_requires_every_matching_fixture_value() {
    let tests = r"
test scrubbed {
    route { large-communities [65000:1:2, 65000:3:4, 65001:5:6] }
    expect scrub == accept with only removes large-community 65000:*:*,
        not removed large-community 65001:5:6
}
";
    let policy = "policy scrub { term t { remove large-community 65000:*:*; accept } }";
    assert_eq!(
        failures_of(&format!("{policy}{tests}")),
        Vec::<String>::new()
    );
    for broken in [
        "policy scrub { term t { accept } }",
        "policy scrub { term t { remove large-community 65000:1:2; accept } }",
    ] {
        let failures = failures_of(&format!("{broken}{tests}"));
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("to be removed"), "{failures:?}");
    }
    let empty = format!(
        "{policy}test empty {{ route {{ }} expect scrub == accept with removes large-community 65000:*:* }}"
    );
    assert!(failures_of(&empty)[0].contains("no fixture communities match"));
}

#[test]
fn not_removed_requires_a_fixture_value_and_rejects_overmatching_scrubs() {
    for (kind, literal, field) in [
        ("community", "65001:5", "communities"),
        ("large-community", "65001:5:6", "large-communities"),
        ("ext-community", "RT:65001:5", "ext-communities"),
        ("ext-community", "OV_VALID", "ext-communities"),
    ] {
        let tests = format!(
            "test retained {{ route {{ {field} [{literal}] }} expect scrub == accept with not removed {kind} {literal} }}"
        );
        let clean = "policy scrub { term t { accept } }";
        assert_eq!(
            failures_of(&format!("{clean}{tests}")),
            Vec::<String>::new()
        );
        let broken =
            format!("policy scrub {{ term t {{ remove {kind} {literal}; accept }} }}{tests}");
        assert!(failures_of(&broken)[0].contains("not to be removed"));
        let absent = format!(
            "{clean}test absent {{ route {{ }} expect scrub == accept with not removed {kind} {literal} }}"
        );
        assert!(failures_of(&absent)[0].contains("absent from the fixture"));
    }
}

#[test]
fn raw_rt_removal_assertions_recognize_equivalent_typed_removal() {
    for (typed, raw) in [
        ("RT:65000:1", "0x02020000fde80001"),
        ("RO:65000:1", "0x02030000fde80001"),
    ] {
        for fixture in [typed, raw] {
            let case = |action: &str, assertion: &str| {
                failures_of(&format!(
                    "policy p {{ term t {{ {action} accept }} }}
                 test t {{ route {{ ext-communities [{fixture}] }}
                 expect p == accept with {assertion} ext-community {raw} }}"
                ))
            };
            let remove = format!("remove ext-community {typed};");
            let failures = case(&remove, "not removed");
            assert_eq!(failures.len(), 1);
            assert!(failures[0].contains("not to be removed"), "{failures:?}");
            assert_eq!(case(&remove, "only removes"), Vec::<String>::new());
            assert_eq!(case("", "not removed"), Vec::<String>::new());
        }
    }
}

#[test]
fn extended_community_removal_assertions_use_logical_rt_ro_identity() {
    for kind in ["RT", "RO"] {
        for (fixture, removal) in [
            ("65000:1", "0.0.253.232:1"),
            ("0.0.253.232:1", "65000:1"),
            ("65536:1", "0.1.0.0:1"),
            ("0.1.0.0:1", "65536:1"),
        ] {
            let policy = format!(
                "policy p {{ term t {{ remove ext-community {kind}:{removal}; accept }} }}"
            );
            let route = format!("route {{ ext-communities [{kind}:{fixture}] }}");
            let removed = format!(
                "{policy} test t {{ {route} expect p == accept with not removed ext-community {kind}:{fixture} }}"
            );
            let failures = failures_of(&removed);
            assert_eq!(failures.len(), 1, "{removed}: {failures:?}");
            assert!(failures[0].contains("not to be removed"));
            let exact = format!(
                "{policy} test t {{ {route} expect p == accept with only removes ext-community {kind}:{fixture} }}"
            );
            assert_eq!(failures_of(&exact), Vec::<String>::new());
            let retained = format!(
                "policy p {{ term t {{ accept }} }} test t {{ {route} expect p == accept with not removed ext-community {kind}:{removal} }}"
            );
            assert_eq!(failures_of(&retained), Vec::<String>::new());
        }
    }
    for (fixture, removal) in [
        ("OV_VALID", "OV_INVALID"),
        ("RT:65000:1", "RO:65000:1"),
        ("RO:65000:1", "RT:65000:1"),
    ] {
        let retained = format!(
            "policy p {{ term t {{ remove ext-community {removal}; accept }} }}
             test t {{ route {{ ext-communities [{fixture}] }}
             expect p == accept with not removed ext-community {fixture} }}"
        );
        assert_eq!(failures_of(&retained), Vec::<String>::new());
    }
}

#[test]
fn with_only_rejects_every_unlisted_modification_kind() {
    let tests = "test exact { route { } expect p == accept with only local-pref 200 }";
    assert_eq!(
        failures_of(&format!(
            "policy p {{ term t {{ set local-pref 200; accept }} }}{tests}"
        )),
        Vec::<String>::new()
    );
    for extra in [
        "set med 5",
        "set next-hop self",
        "prepend as 65000 2",
        "add community 65000:1",
        "remove community 65000:1",
        "add large-community 65000:1:2",
        "remove large-community 65000:1:2",
        "add ext-community RT:65000:1",
        "remove ext-community RT:65000:1",
    ] {
        let broken =
            format!("policy p {{ term t {{ set local-pref 200; {extra}; accept }} }}{tests}");
        let failures = failures_of(&broken);
        assert_eq!(failures.len(), 1, "{extra}: {failures:?}");
        assert!(
            failures[0].contains("unexpected modifications"),
            "{extra}: {failures:?}"
        );
        assert_eq!(
            failures_of(&broken.replace("with only", "with")),
            Vec::<String>::new()
        );
    }
    // Negative assertions do not authorize otherwise unlisted changes.
    let unexpected = "policy p { term t { remove community 65000:1; accept } }
        test exact { route { } expect p == accept with only without community 65000:1 }";
    assert!(failures_of(unexpected)[0].contains("unexpected modifications"));
}

#[test]
fn exact_assertions_compile_and_format_without_ordering_community_sets() {
    let source = r"
policy p { term t {
    set local-pref 200; set med 5; set next-hop self; prepend as 65000 2
    add community 65000:1; add community 65000:2; remove community 65000:3
    remove large-community 65000:*:*; add large-community 65000:1:2
    add ext-community RT:65000:1; remove ext-community OV_VALID; accept
} }
test exact { route { large-communities [65000:3:4, 65000:5:6, 65001:7:8] }
    expect p == accept with only community 65000:2, community 65000:1,
        removes community 65000:3, local-pref 200, med 5, next-hop self,
        prepend as 65000 2, large-community 65000:1:2,
        removes large-community 65000:*:*, ext-community RT:65000:1,
        removes ext-community OV_VALID, not removed large-community 65001:7:8
}
";
    assert_eq!(failures_of(source), Vec::<String>::new());
    let formatted = super::format_rpol(source).expect("new assertions format");
    assert!(formatted.contains("with only community"), "{formatted}");
    assert!(
        formatted.contains("removes large-community 65000:*:*"),
        "{formatted}"
    );
    assert!(
        formatted.contains("not removed large-community 65001:7:8"),
        "{formatted}"
    );
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
    compile_rpol(&formatted, &mut SetStore::new()).expect("formatted output compiles");
    assert_eq!(failures_of(&formatted), Vec::<String>::new());
}

#[test]
fn additional_test_assertions_reject_malformed_forms() {
    for assertion in [
        "removes community 65000:*:*",
        "removes ext-community 65000:*:*",
        "removes large-community 4294967296:*:*",
        "without large-community 65000:*:*",
        "not removed",
        "not added community 65000:1",
        "not removed med 5",
        "only",
    ] {
        let source = format!(
            "policy p {{ term t {{ accept }} }} test t {{ route {{ }} expect p == accept with {assertion} }}"
        );
        assert!(run_rpol_tests(&source).is_err(), "accepted {assertion}");
    }
}

/// A chain expectation charges the daemon's chain node budget per member, so
/// repeating an individually valid policy cannot build a chain the daemon
/// would refuse (or exhaust memory before evaluation fuel applies).
#[test]
fn chain_expect_charges_the_chain_node_budget() {
    use std::fmt::Write as _;
    let mut source = String::from("policy big {\n");
    for value in 0..20_000 {
        let _ = writeln!(
            source,
            "    term t{value} {{ if route.med == {value} {{ reject }} }}"
        );
    }
    source.push_str("}\n");
    let fits =
        format!("{source}test t {{ route {{ med 20001 }} expect chain [big, big] == accept }}");
    assert_eq!(failures_of(&fits), Vec::<String>::new());
    let members = ["big"; 12].join(", ");
    let failures = failures_of(&format!(
        "{source}test t {{ route {{ med 20001 }} expect chain [{members}] == accept }}"
    ));
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].contains("chain member big: compiled policy chain exceeds MAX_CHAIN_NODES"),
        "{failures:?}"
    );
}

/// Chain-expectation members retain only the set and regex entries they
/// reference, so retained memory follows the chain node budget rather than
/// members × file tables (many repeats of a small member over large set
/// tables; many distinct parameterized regex calls). The assembled chain is
/// the one the full per-member tables would have produced.
#[test]
fn chain_expect_members_retain_only_referenced_tables() {
    use std::fmt::Write as _;

    use crate::compile::compile_chain;
    use crate::datasets::DatasetBindings;
    use crate::engine::{NamedPolicy, PolicyChain};

    const SETS: usize = 500;
    const MEMBERS: usize = 200;
    let mut source = String::new();
    for index in 0..SETS {
        let _ = writeln!(source, "asn-set s{index} {{ {} }}", index + 1);
    }
    source.push_str(
        "policy e { term t { accept } }
         policy q { term t { if route.origin-as in s7 { reject } } }
         policy p(a: u32) { term t { if route.as-path contains a { reject } } }
         test t { route { }\n",
    );
    let repeats = ["e"; MEMBERS].join(", ");
    let calls = (1..=MEMBERS)
        .map(|asn| format!("p({asn})"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(source, "expect chain [{repeats}, q] == accept");
    let _ = writeln!(source, "expect chain [{calls}, q, p(1)] == accept }}");
    assert_eq!(failures_of(&source), Vec::<String>::new());

    let (file, _) = super::front(&source).expect("compiles");
    let mut store = SetStore::new();
    let mut lowerer = super::lower::Lowerer::new(&file, &mut store);
    let bindings = DatasetBindings::new();
    for expect in &file.tests[0].expects {
        let (chain, members) =
            super::testing::assemble_chain(expect, &mut lowerer, &mut store, &bindings)
                .expect("within budget");
        let retained: usize = members
            .iter()
            .map(|member| {
                member.prefix_sets.len()
                    + member.community_sets.len()
                    + member.asn_sets.len()
                    + member.as_path_regexes.len()
                    + member.prefix_set_names.len()
                    + member.community_set_names.len()
                    + member.asn_set_names.len()
            })
            .sum();
        // Each member references at most one set (and its name) or regex.
        assert!(
            retained <= 2 * members.len(),
            "{retained} table entries for {} members",
            members.len()
        );

        let reference: Vec<NamedPolicy> = expect
            .calls
            .iter()
            .map(|call| {
                let args: Vec<super::CallArg> =
                    call.args.iter().map(|arg| arg.node.clone()).collect();
                let full = lowerer.instantiate_chain(
                    &call.policy.node,
                    &super::testing::policy_args(&args),
                    &mut store,
                    &bindings,
                );
                assert_eq!(full.asn_sets.len(), SETS);
                NamedPolicy::from_rpol(
                    super::testing::render_call(&call.policy.node, &args),
                    Arc::new(full),
                )
            })
            .collect();
        assert_eq!(
            chain,
            compile_chain(&PolicyChain::from_named(reference), &mut store)
        );
    }
}

// ─── `else if` chains and nested `if` ───────────────────────────────

fn med_lp_ctx(med: Option<u32>, local_pref: Option<u32>) -> RouteContext<'static> {
    let mut ctx = route_ctx(v4(10, 0, 0, 0, 24), &[], RpkiValidation::NotFound);
    ctx.med = med;
    ctx.local_pref = local_pref;
    ctx
}

/// An `else if` chain is one term in the source and first-match IR terms
/// in the compiled form. Every branch here decides, so first-match alone
/// keeps the walk from reaching a later term after an earlier branch
/// matched: each branch is guarded by its own guard only, and the `else` is
/// unconditional. Explain names them `t.1`, `t.2` and, for the `else`, `t`.
#[test]
fn else_if_chain_lowers_to_first_match_terms() {
    use crate::engine::PolicyChain;
    use crate::engine::explain::explain_chain_statements;

    let compiled = compile_ok(
        "policy p {
             term t {
                 if route.med >= 100 { set local-pref 10; accept }
                 else if route.med >= 50 { set local-pref 20; accept }
                 else { reject }
             }
         }",
    );
    let terms = &compiled.policies[0].terms;
    let names: Vec<_> = terms.iter().map(|term| term.name.as_deref()).collect();
    assert_eq!(names, [Some("t.1"), Some("t.2"), Some("t")]);
    for term in &terms[..2] {
        assert!(
            !matches!(term.guard, MatchExpr::And(_) | MatchExpr::Not(_)),
            "a deciding earlier branch adds no negation: {:?}",
            term.guard
        );
    }
    assert_eq!(terms[2].guard, MatchExpr::True);
    assert_eq!(terms[2].action, TermAction::Deny);

    let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )]);
    for (med, action, local_pref, term) in [
        (120, PolicyAction::Permit, Some(10), "t.1"),
        (60, PolicyAction::Permit, Some(20), "t.2"),
        (10, PolicyAction::Deny, None, "t"),
    ] {
        let ctx = med_lp_ctx(Some(med), None);
        let result = chain.evaluate(&ctx);
        assert_eq!(result.action, action, "med {med}");
        assert_eq!(result.modifications.set_local_pref, local_pref, "med {med}");
        let trace = explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, action);
        assert_eq!(
            trace.steps[0].term_name.as_deref(),
            Some(term),
            "med {med}: explain names the deciding branch's IR term"
        );
    }
}

/// Exactly one branch of a chain runs, even when no branch decides: the
/// shape that one term per branch cannot express without hand-written
/// negations. Red proof: dropping the negated earlier guards from a
/// branch's path runs both modifying branches for `med 120`.
#[test]
fn else_if_chain_runs_exactly_one_modifying_branch() {
    let chain = compile_ok(
        "policy p {
             term tag {
                 if route.med >= 100 { add community 65000:1 }
                 else if route.med >= 50 { add community 65000:2 }
                 else { add community 65000:3 }
             }
             term done { accept }
         }",
    );
    for (med, community) in [(120, 0xFDE8_0001), (60, 0xFDE8_0002), (10, 0xFDE8_0003)] {
        let result = chain.evaluate(&med_lp_ctx(Some(med), None));
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(
            result.modifications.communities_add,
            [community],
            "med {med}: only the first matching branch runs"
        );
    }
}

/// A nested `if` runs only where every enclosing guard holds, in an
/// `if` body and in an `else` body. Red proof: lowering a nested branch
/// without its enclosing path condition accepts the second and fourth
/// routes.
#[test]
fn nested_if_conjoins_the_enclosing_path() {
    let chain = compile_ok(
        "policy p {
             default-action reject
             term t {
                 if route.med >= 10 {
                     if route.local-pref >= 200 { accept }
                 } else {
                     set med 1
                     if route.local-pref >= 300 { accept }
                 }
             }
         }",
    );
    for (med, local_pref, action) in [
        (20, 250, PolicyAction::Permit),
        (5, 250, PolicyAction::Deny),
        (20, 100, PolicyAction::Deny),
        (20, 350, PolicyAction::Permit),
        (5, 350, PolicyAction::Permit),
    ] {
        let result = chain.evaluate(&med_lp_ctx(Some(med), Some(local_pref)));
        assert_eq!(result.action, action, "med {med}, local-pref {local_pref}");
    }
    let result = chain.evaluate(&med_lp_ctx(Some(5), Some(350)));
    assert_eq!(
        result.modifications.set_med,
        Some(1),
        "the else body's modification precedes its nested accept"
    );
}

/// A comparison on a missing origin AS is false in a nested guard and in
/// an `else if` guard alike, so neither branch decides the route.
#[test]
fn branch_guard_on_a_missing_operand_is_false() {
    let chain = compile_ok(
        "prefix-set ours { 10.0.0.0/8 le 32 }
         policy p {
             default-action reject
             term t {
                 if route.prefix in ours {
                     if route.origin-as == 64500 { accept }
                 } else if route.origin-as == 64501 {
                     accept
                 }
             }
         }",
    );
    let mut outside = med_lp_ctx(None, None);
    outside.prefix = Some(v4(192, 0, 2, 0, 24));
    let inside = med_lp_ctx(None, None);
    // Outside the set the else-if guard is reached; inside it, the nested
    // guard is.
    for ctx in [&outside, &inside] {
        let result = chain.evaluate(ctx);
        assert_eq!(result.action, PolicyAction::Deny);
    }
    let chain = compile_ok(
        "prefix-set ours { 10.0.0.0/8 le 32 }
         policy p {
             term t {
                 if route.prefix in ours {
                     if route.origin-as == 64500 { reject }
                 }
             }
         }",
    );
    for ctx in [&outside, &inside] {
        assert_eq!(chain.evaluate(ctx).action, PolicyAction::Permit);
    }
}

fn nested_ifs(depth: usize) -> String {
    let mut body = "accept".to_string();
    for level in (0..depth).rev() {
        body = format!("if route.med >= {level} {{ {body} }}");
    }
    format!("policy p {{ term t {{ {body} }} }}")
}

/// `if` nests up to four levels, like loops; an `else if` chain of any
/// length is one level. The legal four-level nest compiles, evaluates,
/// and drops on the explicit 2 MiB worker stack.
#[test]
fn if_nesting_is_capped_at_four_levels() {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(|| {
            let chain = compile_ok(&nested_ifs(4));
            let terms = &chain.policies[0].terms;
            assert_eq!(terms.len(), 1);
            assert!(matches!(terms[0].action, TermAction::Permit(_)));
            let result = chain.evaluate(&med_lp_ctx(Some(3), None));
            assert_eq!(result.action, PolicyAction::Permit);
        })
        .expect("spawn")
        .join()
        .expect("max-depth if nesting crashed the 2 MiB stack");

    let (diags, rendered) = diagnostics_of(&nested_ifs(5));
    assert_eq!(diags.len(), 1, "{rendered}");
    assert!(
        rendered.contains("`if` statements nest more than 4 deep"),
        "{rendered}"
    );
    // Conditions never fail, so that is no reason to avoid `&&`.
    assert!(rendered.contains("or split the term"), "{rendered}");
    assert!(!rendered.contains("fail closed"), "{rendered}");

    let chain: String = (0..20)
        .map(|n| format!("if route.med == {n} {{ set local-pref {n} }}"))
        .collect::<Vec<_>>()
        .join(" else ");
    let source = format!("policy p {{ term t {{ if route.med >= 1000 {{ {chain} }} }} }}");
    compile_ok(&source);
}

/// Every lowered term re-evaluates its whole path guard, and the cost
/// model charges it. A chain of modify-only branches carries every earlier
/// guard's negation into each later branch, so its compiled size grows
/// with the square of the chain (199 links fit the 100,000-node budget).
/// A chain of deciding branches carries no negations, so it grows
/// linearly (12,499 links fit). Red proofs: charging each branch only its
/// own guard admits the 250-link modify-only chain, and keeping the
/// negations of deciding branches rejects the 5,000-link deciding chain.
#[test]
fn else_if_chain_cost_charges_every_reevaluated_guard() {
    let chain = |links: u32, body: &str| {
        let body: String = (0..links)
            .map(|n| body.replace("{n}", &n.to_string()))
            .collect::<Vec<_>>()
            .join(" else ");
        format!("policy p {{ term t {{ {body} }} }}")
    };
    let modify = "if route.med == {n} { set local-pref {n} }";
    compile_ok(&chain(150, modify));
    let (_, rendered) = diagnostics_of(&chain(250, modify));
    assert!(rendered.contains("IR nodes"), "{rendered}");
    let deciding = "if route.med == {n} { set local-pref {n}; accept }";
    compile_ok(&chain(5_000, deciding));
    let (_, rendered) = diagnostics_of(&chain(13_000, deciding));
    assert!(rendered.contains("IR nodes"), "{rendered}");
}

/// The cost model charges the unconditional `True` guard an empty path
/// lowers to. Here both branches decide, so the `else` path carries no
/// condition, and each binding-valued `add community` stands alone as its
/// own `True`-guarded term: the two `route.med >= n` guards (4 nodes each,
/// widest), the `let` and N community terms make 9 + N nodes against the
/// 100,000-node budget. Red proof: charging the empty path 0 admits any N.
#[test]
fn else_after_deciding_branches_charges_its_unconditional_terms() {
    let policy = |terms: usize| {
        format!(
            "policy p {{ term t {{ if route.med >= 1 {{ reject }} \
             else if route.med >= 2 {{ accept }} \
             else {{ let c = 1\n{} }} }} }}",
            "add community c\n".repeat(terms)
        )
    };
    compile_ok(&policy(99_991));
    let (_, rendered) = diagnostics_of(&policy(99_992));
    assert!(rendered.contains("IR nodes"), "{rendered}");
}

/// A flat `if` whose body only binds still emits a placeholder term that
/// gates its `else`, and the model charges it. Each statement here lowers
/// to three terms under the one-node outer guard: the bind and the
/// placeholder (3 nodes each: `And` of two guards) and the `else` (4: the
/// inner guard negated). That is 10 nodes per statement, so 10,000
/// statements fill the 100,000-node budget exactly. Red proof: without
/// the placeholder charge the model counts 9 per statement and admits
/// 10,001.
#[test]
fn nested_let_only_if_charges_its_else_placeholder() {
    let policy = |statements: usize| {
        let statement = "if route.communities has 65000:1 { \
                         if route.communities has 65000:2 { let x = 1 } else { set med 5 } }\n";
        format!(
            "policy p {{ term t {{\n{} }} }}",
            statement.repeat(statements)
        )
    };
    compile_ok(&policy(10_000));
    let (_, rendered) = diagnostics_of(&policy(10_001));
    assert!(rendered.contains("IR nodes"), "{rendered}");
}

/// A compact function graph can inline to billions of binds. The budget
/// check rejects it without recording one arm per inlined term: here each
/// of six function levels calls the next 40 times, so `set med` would
/// hoist about 8 billion binds. The evaluation budget fires first, since
/// the inlined body's value cost grows with its binds. Red proof: with
/// the uncapped expansion, the test aborts on the allocation.
#[test]
fn inlined_bind_counts_reject_without_expanding_each_term() {
    use std::fmt::Write as _;
    let mut source = String::from("fn f0(x: u32) -> u32 { x }\n");
    for level in 1..=6 {
        let calls = vec![format!("f{}(x)", level - 1); 40].join(" + ");
        writeln!(source, "fn f{level}(x: u32) -> u32 {{ {calls} }}").unwrap();
    }
    for body in [
        "set med f6(route.med)",
        "if route.med >= 1 { set med f6(route.med) }",
    ] {
        let source = format!("{source}policy p {{ term t {{ {body} }} }}\n");
        let (_, rendered) = diagnostics_of(&source);
        assert!(
            rendered.contains("evaluation budget") || rendered.contains("IR nodes"),
            "{rendered}"
        );
    }
}

/// Long runs of own-line comments between a branch's `}` and its `else`
/// keep every comment and the chain's indent, and format idempotently.
#[test]
fn long_comment_runs_between_else_if_branches_format_stably() {
    use std::fmt::Write as _;
    const RUN: usize = 10_000;
    let run = |indent: &str| {
        (0..RUN).fold(String::new(), |mut out, n| {
            writeln!(out, "{indent}# note {n}").unwrap();
            out
        })
    };
    let link = |n: u32, indent: &str| {
        format!("{indent}else if route.med >= {n} {{\n{indent}    set med {n}\n{indent}}}\n")
    };
    let source = format!(
        "policy p {{ term t {{\nif route.med >= 1 {{ set med 1 }}\n{}{}{}{}{}else {{ set med 9 }} }} }}\n",
        run(""),
        link(2, ""),
        run(""),
        link(3, ""),
        run("")
    );
    let pad = "        ";
    let expected = format!(
        "policy p {{\n    term t {{\n{pad}if route.med >= 1 {{\n{pad}    set med 1\n{pad}}}\n{}{}{}{}{}{pad}else {{\n{pad}    set med 9\n{pad}}}\n    }}\n}}\n",
        run(pad),
        link(2, pad),
        run(pad),
        link(3, pad),
        run(pad)
    );
    let formatted = super::format_rpol(&source).expect("formats");
    let head = formatted.len().min(600);
    assert!(
        formatted == expected,
        "unexpected layout:\n{}",
        &formatted[..head]
    );
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
    assert_eq!(compile_ok(&source), compile_ok(&formatted));
}

/// Bindings follow the nesting: an enclosing body's `let` is visible in
/// a nested body, a nested body's `let` is not visible after it, and
/// sibling branches reuse slots.
#[test]
fn nested_if_bodies_scope_their_bindings() {
    let chain = compile_ok(
        "policy p {
             term t {
                 if route.med >= 10 {
                     let base = route.med + 1
                     if route.local-pref >= 200 {
                         let bump = base * 2
                         set med bump
                     } else if route.local-pref >= 100 {
                         set med base
                     }
                     accept
                 }
             }
         }",
    );
    for (local_pref, med) in [(250, Some(22)), (150, Some(11)), (50, None)] {
        let result = chain.evaluate(&med_lp_ctx(Some(10), Some(local_pref)));
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(result.modifications.set_med, med, "local-pref {local_pref}");
    }

    let (_, rendered) = diagnostics_of(
        "policy p {
             term t {
                 if route.med >= 10 {
                     if route.local-pref >= 200 { let inner = 1 }
                     set med inner
                 }
             }
         }",
    );
    assert!(rendered.contains("inner"), "{rendered}");
}

/// Statements after a verdict in a branch are unreachable, a nested
/// `if` included, and a loop is not allowed in an `if` body.
#[test]
fn nested_if_bodies_reject_unreachable_statements_and_loops() {
    let (_, rendered) = diagnostics_of(
        "policy p { term t { if route.med >= 1 { accept if route.med >= 2 { reject } } } }",
    );
    assert!(rendered.contains("unreachable statement"), "{rendered}");
    let (_, rendered) = diagnostics_of(
        "policy p { term t { if route.med >= 1 { for c in route.communities { break } } } }",
    );
    assert!(
        rendered.contains("`for` is not allowed in an `if` body"),
        "{rendered}"
    );
}

/// Constant-folded guards make branches unreachable: a branch whose guard
/// is always false, and everything after a branch whose guard is always
/// true. A chain whose every branch decides makes later terms
/// unreachable.
#[test]
fn unreachable_branches_and_deciding_chains_are_flagged() {
    use super::LintKind;

    let file = RpolFile::parse(
        "policy p {
             term a {
                 if min(1, 2) >= 2 { set med 1 }
                 else if route.med >= 5 { set med 2 }
                 else { set med 3 }
             }
             term b {
                 if min(4, 2) >= 1 { set med 4 }
                 else if route.med >= 5 { reject }
                 else { accept }
             }
             term c {
                 if route.med >= 5 { accept }
                 else if route.med >= 1 { reject }
                 else { accept }
             }
             term d { accept }
         }
         test t { route { prefix 10.0.0.0/8 } expect p == accept }",
    )
    .expect("parses");
    let lints = file.lints();
    let branches: Vec<_> = lints
        .iter()
        .filter(|lint| lint.kind == LintKind::UnreachableBranch)
        .collect();
    assert_eq!(branches.len(), 3, "{lints:?}");
    assert!(
        lints
            .iter()
            .any(|lint| lint.kind == LintKind::UnreachableTerm && lint.message.contains("term d")),
        "{lints:?}"
    );
    assert_eq!(
        LintKind::from_label("unreachable-branch"),
        Some(LintKind::UnreachableBranch)
    );
}

#[test]
fn formatting_separates_apply_statements_but_not_predicates() {
    for first in ["set med 1", "apply a"] {
        let source = format!(
            "policy a {{ term t {{ accept }} }} policy p {{ term t {{ {first} apply a }} \
             term u {{ if apply(a) {{ accept }} }} }}"
        );
        let output = super::format_rpol(&source).unwrap();
        assert!(
            output.contains(&format!("{first}\n        apply a\n")),
            "{output}"
        );
        assert!(output.contains("if apply(a)"), "{output}");
        assert_eq!(super::format_rpol(&output).unwrap(), output);
    }
}

/// The formatter keeps `else if` and `else` on the closing brace's line,
/// expands a chain's bodies, indents nested ones, and its output
/// compiles to the same IR.
#[test]
fn else_if_and_nested_if_format_canonically() {
    let source = "policy p { term t { if route.med >= 100 { set local-pref 10 \
                  if route.local-pref >= 5 { accept } } else if route.med >= 50 { reject } \
                  else { set med 1 } } }";
    let formatted = super::format_rpol(source).expect("formats");
    assert_eq!(
        formatted,
        "policy p {
    term t {
        if route.med >= 100 {
            set local-pref 10
            if route.local-pref >= 5 { accept }
        } else if route.med >= 50 {
            reject
        } else {
            set med 1
        }
    }
}
"
    );
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
    assert_eq!(compile_ok(source), compile_ok(&formatted));
}

/// A branch that can fall through keeps its negation in every later term,
/// and the path is one flat `And`, conditions in source order: a term whose
/// first condition misses costs one evaluation however long the chain.
#[test]
fn modify_only_chain_paths_are_flat_and_in_source_order() {
    let compiled = compile_ok(
        "policy p {
             term t {
                 if route.med >= 30 { set local-pref 1 }
                 else if route.med >= 20 { set local-pref 2 }
                 else if route.med >= 10 { set local-pref 3 }
                 else { set local-pref 4 }
             }
         }",
    );
    let terms = &compiled.policies[0].terms;
    assert_eq!(terms.len(), 4);
    let guards: Vec<_> = terms.iter().map(|term| &term.guard).collect();
    let ge = |n| MatchExpr::Med(Cmp::Ge(n));
    let not = |expr: MatchExpr| MatchExpr::Not(Box::new(expr));
    assert_eq!(*guards[0], ge(30));
    assert_eq!(*guards[1], MatchExpr::And(vec![not(ge(30)), ge(20)]));
    assert_eq!(
        *guards[2],
        MatchExpr::And(vec![not(ge(30)), not(ge(20)), ge(10)])
    );
    assert_eq!(
        *guards[3],
        MatchExpr::And(vec![not(ge(30)), not(ge(20)), not(ge(10))])
    );
    for guard in &guards {
        if let MatchExpr::And(children) = guard {
            assert!(
                children
                    .iter()
                    .all(|child| !matches!(child, MatchExpr::And(_))),
                "the path is flat: {guard:?}"
            );
        }
    }
}

/// A deciding branch whose guard reads a missing value is false
/// (LAN-2790), so the walk reaches the next branch, which decides.
#[test]
fn deciding_branch_with_a_missing_operand_falls_to_the_next_branch() {
    let chain = compile_ok(
        "policy p {
             term t {
                 if route.origin-as == 64500 { accept }
                 else if route.med >= 0 { set local-pref 7; accept }
             }
         }",
    );
    let ctx = med_lp_ctx(Some(5), None);
    let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(evaluation.eval_error, None);
    assert_eq!(result.modifications.set_local_pref, Some(7));
}

/// An `else if` guard's function call evaluates only where the walk reaches
/// the branch. A modify-only first branch that matches skips it; reached,
/// the call decides the branch like any value. The same holds for a guard
/// nested inside an enclosing branch. (A call is total: its arithmetic
/// saturates and its arguments are u32 values that are never missing,
/// LAN-2791 and LAN-2794.)
#[test]
fn skipped_else_if_guard_never_runs_its_function_call() {
    let chain = compile_ok(
        "fn per(x: u32) -> u32 { 10 / max(x, 1) }
         policy p {
             term t {
                 if route.local-pref >= 500 { set med 1 }
                 else if per(route.med) == 5 { set med 2 }
             }
             term nested {
                 if route.local-pref >= 900 {
                     if per(route.med) == 5 { set med 3 }
                 }
             }
         }",
    );
    let skipped = med_lp_ctx(Some(0), Some(600));
    let (result, evaluation) = chain.evaluate_with_attribution(&skipped);
    assert_eq!(
        result.action,
        PolicyAction::Permit,
        "{:?}",
        evaluation.eval_error
    );
    assert!(evaluation.eval_error.is_none());
    assert_eq!(result.modifications.set_med, Some(1));

    let reached = med_lp_ctx(Some(0), Some(100));
    let (result, evaluation) = chain.evaluate_with_attribution(&reached);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(evaluation.eval_error, None);
    assert_eq!(
        result.modifications.set_med, None,
        "10 / max(0, 1) is 10, not 5"
    );

    let nested = med_lp_ctx(Some(0), Some(950));
    let (result, evaluation) = chain.evaluate_with_attribution(&nested);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(evaluation.eval_error, None);
    assert_eq!(
        result.modifications.set_med,
        Some(1),
        "the first term's set, not the nested branch's"
    );
}

/// A comment between branches keeps the chain one statement at the chain's
/// indent, and the layout is stable.
#[test]
fn comments_between_else_if_branches_format_stably() {
    let source = "policy p { term t {\n  if route.med >= 1 { set med 1 } # c1\n  \
                  else if route.med >= 2 { set med 2 }\n  else # c2\n  \
                  if route.med >= 3 { set med 3 } } }\n";
    let formatted = super::format_rpol(source).expect("formats");
    assert_eq!(
        formatted,
        "policy p {
    term t {
        if route.med >= 1 {
            set med 1
        } # c1
        else if route.med >= 2 {
            set med 2
        } else # c2
        if route.med >= 3 {
            set med 3
        }
    }
}
"
    );
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
    assert_eq!(compile_ok(source), compile_ok(&formatted));
}

// ─────────────────────────────────────────────────────────────────────
// Community patterns in sets: `*`, `a..b`, `PRIVATE_AS`
// ─────────────────────────────────────────────────────────────────────

mod community_patterns {
    use std::fmt::Write as _;

    use super::super::{format_rpol, parse_dataset_text, run_rpol_tests};
    use super::{compile_ok, diagnostics_of, route_ctx, v4};
    use crate::datasets::{DatasetData, DatasetKind};
    use crate::engine::{CommunityMatch, PolicyAction};
    use crate::sets::{CommunityField, CommunityPattern};
    use rustbgpd_wire::RpkiValidation;

    const SETS: &str = r"
community-set std {
    64496:*, *:666, 64497:100..199, PRIVATE_AS:7, 64498:PRIVATE_AS, 64499:1
}
community-set large {
    64496:*:*, 64497:1:*, 64498:1..9:*, PRIVATE_AS:*:*, *:7:*,
    65536:4294967294..4294967295:*, LC:65537:*:0..4294967295
}
community-set ext {
    RT:64496:*, RT:*:666, RO:64497:10..20, RT:PRIVATE_AS:1, RT:192.0.2.1:*
}

policy std-in { term t { if route.communities in std { accept } } term rest { reject } }
policy large-in {
    term t { if route.large-communities in large { accept } }
    term rest { reject }
}
policy ext-in { term t { if route.ext-communities in ext { accept } } term rest { reject } }
";

    /// One `test` block per `(policy, fixture field, value, verdict)`.
    fn cases(cases: &[(&str, &str, &str, bool)]) -> String {
        let mut source = SETS.to_string();
        for (index, (policy, field, value, accept)) in cases.iter().enumerate() {
            let verdict = if *accept { "accept" } else { "reject" };
            writeln!(
                source,
                "test case-{index} {{ route {{ prefix 192.0.2.0/24; {field} [{value}] }} \
                 expect {policy} == {verdict} }}"
            )
            .unwrap();
        }
        source
    }

    fn run_cases(table: &[(&str, &str, &str, bool)]) {
        let report = run_rpol_tests(&cases(table)).expect("compiles");
        assert_eq!(report.total, table.len());
        let failed: Vec<String> = report
            .failures
            .iter()
            .map(|failure| {
                let index: usize = failure.name["case-".len()..].parse().unwrap();
                format!("{:?}: {}", table[index], failure.message)
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    #[test]
    fn standard_patterns_match_at_every_boundary() {
        let c = |value, accept| ("std-in", "communities", value, accept);
        run_cases(&[
            // `64496:*`: the whole low half, nothing beside it.
            c("64496:0", true),
            c("64496:65535", true),
            c("64495:65535", false),
            c("64500:0", false),
            // `*:666`: any ASN half.
            c("0:666", true),
            c("65535:666", true),
            c("1:665", false),
            c("1:667", false),
            // `64497:100..199`: inclusive ends.
            c("64497:99", false),
            c("64497:100", true),
            c("64497:199", true),
            c("64497:200", false),
            // `PRIVATE_AS:7`: 64512..=65534 only.
            c("64511:7", false),
            c("64512:7", true),
            c("65534:7", true),
            c("65535:7", false),
            c("64512:8", false),
            // `64498:PRIVATE_AS` in the low half.
            c("64498:64511", false),
            c("64498:64512", true),
            c("64498:65534", true),
            c("64498:65535", false),
            // The exact member next to the patterns.
            c("64499:1", true),
            c("64499:2", false),
        ]);
    }

    #[test]
    fn large_patterns_match_at_every_boundary() {
        let c = |value, accept| ("large-in", "large-communities", value, accept);
        run_cases(&[
            c("64496:0:0", true),
            c("64496:4294967295:4294967295", true),
            // `64497:1:*`
            c("64497:1:0", true),
            c("64497:1:4294967295", true),
            c("64497:0:1", false),
            c("64497:2:1", false),
            // `64498:1..9:*`
            c("64498:0:1", false),
            c("64498:1:1", true),
            c("64498:9:1", true),
            c("64498:10:1", false),
            // `PRIVATE_AS:*:*`: both private ranges of a 32-bit field.
            c("64511:0:0", false),
            c("64512:0:0", true),
            c("65534:0:0", true),
            c("65535:0:0", false),
            c("4199999999:0:0", false),
            c("4200000000:0:0", true),
            c("4294967294:0:0", true),
            c("4294967295:0:0", false),
            // `*:7:*`: unbucketed.
            c("1:7:1", true),
            c("1:8:1", false),
            // A 32-bit range ending at u32::MAX.
            c("65536:4294967293:0", false),
            c("65536:4294967294:0", true),
            c("65536:4294967295:0", true),
            // A full-range local part written as a range.
            c("65537:5:4294967295", true),
            c("65538:5:4294967295", false),
        ]);
    }

    #[test]
    fn extended_patterns_match_route_targets_and_origins() {
        let c = |value, accept| ("ext-in", "ext-communities", value, accept);
        run_cases(&[
            c("RT:64496:0", true),
            c("RT:64496:4294967295", true),
            c("RO:64496:5", false),
            // `RT:*:666`, across 2-octet and 4-octet ASN encodings.
            c("RT:1:666", true),
            c("RT:200000:666", true),
            c("RT:1:667", false),
            c("RO:1:666", false),
            // `RO:64497:10..20`
            c("RO:64497:9", false),
            c("RO:64497:10", true),
            c("RO:64497:20", true),
            c("RO:64497:21", false),
            c("RT:64497:15", false),
            // `RT:PRIVATE_AS:1`
            c("RT:64511:1", false),
            c("RT:64512:1", true),
            c("RT:65534:1", true),
            c("RT:65535:1", false),
            c("RT:4200000000:1", true),
            c("RT:4294967295:1", false),
            // An IPv4 global administrator.
            c("RT:192.0.2.1:7", true),
            c("RT:192.0.2.2:7", false),
        ]);
    }

    /// A mixed set matches through any kind, and an exact-only member
    /// list beside patterns of other kinds keeps matching exactly.
    #[test]
    fn mixed_sets_match_any_kind() {
        let source = r"
community-set mixed { 65000:1, 64496:*, 64497:1:*, RT:64498:*, 65001:2:3 }
policy p { term t { if route.any-community in mixed { reject } } term rest { accept } }
test exact-standard { route { prefix 192.0.2.0/24; communities [65000:1] } expect p == reject }
test std-pattern { route { prefix 192.0.2.0/24; communities [64496:9] } expect p == reject }
test large-pattern {
    route { prefix 192.0.2.0/24; large-communities [64497:1:9] }
    expect p == reject
}
test ext-pattern { route { prefix 192.0.2.0/24; ext-communities [RT:64498:9] } expect p == reject }
test exact-large {
    route { prefix 192.0.2.0/24; large-communities [65001:2:3] }
    expect p == reject
}
test miss {
    route {
        prefix 192.0.2.0/24; communities [65000:2]; large-communities [64497:2:9, 65001:2:4]
        ext-communities [RT:64499:9, RO:64498:9]
    }
    expect p == accept
}
";
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, 6);
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    /// The binding forms probe the standard patterns: the RPL
    /// `delete community in` port, and a parameter folded at compile time.
    #[test]
    fn binding_and_parameter_probes_use_standard_patterns() {
        let source = r"
community-set scrub { 64496:*, 64497:100..199 }
policy delete-in {
    term t { for c in route.communities { if c in scrub { remove community c } } accept }
}
policy by-param(x: community) { term t { if x in scrub { reject } } term rest { accept } }
test scrubbed {
    route { prefix 192.0.2.0/24; communities [64496:1, 64497:150, 64497:200, NO_EXPORT] }
    expect delete-in == accept with only removes community 64496:1,
        removes community 64497:150, not removed community 64497:200,
        not removed community NO_EXPORT
}
test param-hit { route { prefix 192.0.2.0/24 } expect by-param(64497:100) == reject }
test param-miss { route { prefix 192.0.2.0/24 } expect by-param(64498:200) == accept }
";
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, 3);
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    #[test]
    fn invalid_patterns_are_rejected_with_their_reason() {
        for (source, reason) in [
            ("community-set s { 64496:200..100 }", "is empty"),
            ("community-set s { 64496:5..4:* }", "is empty"),
            ("community-set s { RT:64496:9..1 }", "is empty"),
            ("community-set s { 65536:* }", "exceeds 65535"),
            ("community-set s { 64496:1..65536 }", "exceeds 65535"),
            ("community-set s { *:65536 }", "exceeds 65535"),
            ("community-set s { 4294967296:*:* }", "does not fit in u32"),
            (
                "community-set s { 1:4294967295..4294967296:* }",
                "does not fit in u32",
            ),
            ("community-set s { RT:4294967296:* }", "does not fit in u32"),
            // RFC 4360: a 4-octet-AS or IPv4 global carries a 2-octet local,
            // as for the exact literal.
            (
                "community-set s { RT:4200000000:70000..70000 }",
                "exceeds 65535 for a 4-octet-AS global admin",
            ),
            (
                "community-set s { RO:65536..70000:70000..4294967295 }",
                "exceeds 65535 for a 4-octet-AS global admin",
            ),
            (
                "community-set s { RT:192.0.2.1:70000..70000 }",
                "exceeds 65535 for an IPv4 global admin",
            ),
            (
                "community-set s { RT:192.0.2.1:70000..80000 }",
                "exceeds 65535 for an IPv4 global admin",
            ),
        ] {
            let (_, rendered) = diagnostics_of(source);
            assert!(rendered.contains(reason), "{source}: {rendered}");
        }
        // A global that admits a 2-octet ASN, or a local that reaches
        // 65535, can still match.
        compile_ok(
            "community-set s { RT:*:70000, RT:PRIVATE_AS:70000, RT:4200000000:1..70000, \
             RT:192.0.2.1:*, RT:64496:70000..70000 } \
             policy p { term t { if route.ext-communities in s { reject } } }",
        );
    }

    /// Standard patterns under one ASN cost one bucket each, not two.
    #[test]
    fn standard_ranges_under_one_asn_count_once() {
        let ranges = |n: u32| {
            (0..n)
                .map(|i| format!("65000:{}..{}", 2 * i, 2 * i + 1))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let policy = "policy p { term t { if route.communities in s { reject } } }";
        compile_ok(&format!("community-set s {{ {} }} {policy}", ranges(64)));
        let (_, rendered) =
            diagnostics_of(&format!("community-set s {{ {} }} {policy}", ranges(65)));
        assert!(
            rendered.contains("compared against 65 patterns"),
            "{rendered}"
        );
    }

    /// Patterns match values; they are not values. Every value position
    /// rejects them with the same explanation.
    #[test]
    fn patterns_are_rejected_outside_set_members() {
        for body in [
            "add community 64496:*",
            "add large-community 64496:1:*",
            "add ext-community RT:64496:*",
            "remove community 64496:*",
            "remove community 64496:1..9",
            "remove ext-community RT:*:1",
            "if route.communities has 64496:* { accept }",
        ] {
            let (_, rendered) = diagnostics_of(&format!("policy p {{ term t {{ {body} }} }}"));
            assert!(
                rendered.contains("is not a community value") && rendered.contains("community-set"),
                "{body}: {rendered}"
            );
        }
        let (_, rendered) = diagnostics_of(
            "policy p { term t { accept } } \
             test t { route { prefix 192.0.2.0/24; communities [64496:*] } expect p == accept }",
        );
        assert!(rendered.contains("is not a community value"), "{rendered}");
    }

    #[test]
    fn pattern_scan_bound_is_enforced_for_source_and_test_datasets() {
        let members = |n: u32| {
            (0..n)
                .map(|i| format!("64496:{i}:*"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let set = |n| {
            format!(
                "community-set s {{ {} }} \
                 policy p {{ term t {{ if route.large-communities in s {{ reject }} }} }}",
                members(n)
            )
        };
        compile_ok(&set(64));
        let (_, rendered) = diagnostics_of(&set(65));
        assert!(rendered.contains("has too many patterns"), "{rendered}");

        let dataset = |n| {
            format!(
                "dataset community-set tags \
                 policy p {{ term t {{ if route.communities in tags {{ reject }} }} }} \
                 test t {{ dataset tags {{ {} }} route {{ prefix 192.0.2.0/24 }} expect p == accept }}",
                members(n)
            )
        };
        assert!(run_rpol_tests(&dataset(64)).expect("compiles").all_passed());
        let (_, rendered) = diagnostics_of(&dataset(65));
        assert!(rendered.contains("has too many patterns"), "{rendered}");
    }

    #[test]
    fn test_block_datasets_accept_patterns() {
        let source = r"
dataset community-set tags
policy p { term t { if route.any-community in tags { reject } } term rest { accept } }
test hit {
    dataset tags { 65000:*, 64496:1..9:* }
    route { prefix 192.0.2.0/24; large-communities [64496:9:1] }
    expect p == reject
}
test miss {
    dataset tags { 65000:*, 64496:1..9:* }
    route { prefix 192.0.2.0/24; communities [65001:1]; large-communities [64496:10:1] }
    expect p == accept
}
";
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, 2);
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    #[test]
    fn dataset_files_parse_patterns_and_report_bad_lines() {
        let text =
            "# tags\n65000:*\n*:666   # any ASN\n64496:1..9:*\nRT:64497:*\nPRIVATE_AS:*\n65001:1\n";
        let DatasetData::Community(set) =
            parse_dataset_text(text, DatasetKind::Community).expect("valid snapshot")
        else {
            panic!("community data");
        };
        assert_eq!((set.criteria().len(), set.patterns().len()), (1, 5));
        assert!(set.contains_standard((65_000 << 16) | 9));
        assert!(set.contains_standard((1 << 16) + 666));
        assert!(set.contains_standard((64_512 << 16) | 2));
        assert!(set.contains_standard((65_001 << 16) | 1));
        assert!(!set.contains_standard((64_499 << 16) | 2));

        let err = parse_dataset_text("65000:1\n65000:9..1\n", DatasetKind::Community)
            .expect_err("empty range");
        assert!(
            err.starts_with("line 2: invalid community pattern"),
            "{err}"
        );
        let err = parse_dataset_text("65000:* 65001:*\n", DatasetKind::Community)
            .expect_err("two entries");
        assert!(err.contains("one entry per line"), "{err}");

        let lines = |n: u32| {
            (0..n)
                .map(|i| format!("64496:{i}:*"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let crowded = lines(65);
        let err = parse_dataset_text(&crowded, DatasetKind::Community).expect_err("bound");
        assert!(err.contains("compared against 65 patterns"), "{err}");
        let fits = lines(64);
        parse_dataset_text(&fits, DatasetKind::Community).expect("at the bound");
    }

    /// The SIGHUP path: a snapshot file with patterns loads, a changed
    /// file swaps the installed chain's verdict, and a bad file keeps
    /// the prior snapshot.
    #[test]
    fn dataset_reload_swaps_pattern_snapshots() {
        use std::sync::Arc;

        use crate::datasets::{DatasetBindings, DatasetHandle, load_dataset_file_captured};
        use crate::sets::SetStore;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tags.list");
        let load = |text: &str| {
            std::fs::write(&path, text).unwrap();
            load_dataset_file_captured(&path, DatasetKind::Community).map(|(data, _)| data)
        };
        let handle = Arc::new(DatasetHandle::new(
            "tags",
            DatasetKind::Community,
            load("64496:*\n").expect("loads"),
        ));
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::clone(&handle));
        let file = super::super::RpolFile::parse(
            "dataset community-set tags \
             policy p { term t { if route.communities in tags { reject } } term rest { accept } }",
        )
        .expect("clean");
        let chain = file
            .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
            .expect("policy")
            .expect("bound");
        let ctx = route_ctx(
            v4(192, 0, 2, 0, 24),
            &[(64_497 << 16) + 150],
            RpkiValidation::NotFound,
        );
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit);

        handle
            .refresh(load("64496:*\n64497:100..199\n").expect("loads"))
            .expect("content changed");
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);

        let (reason, _) = load("64497:199..100\n").expect_err("empty range");
        assert!(
            reason.contains("line 1: invalid community pattern"),
            "{reason}"
        );
        assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Deny);
    }

    /// `fmt` keeps a pattern token whole, the result is idempotent, and
    /// explain names the kind the set's members belong to.
    /// Patterns are part of a set's identity: chains that differ only in
    /// a pattern are unequal and have different warm-checkpoint identities,
    /// while an exact-only set keeps the identity text it had before.
    #[test]
    fn patterns_take_part_in_set_identity() {
        let chain = |members: &str| {
            crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                "p".into(),
                std::sync::Arc::new(compile_ok(&format!(
                    "community-set s {{ {members} }} \
                     policy p {{ term t {{ if route.communities in s {{ reject }} }} }}"
                ))),
            )])
        };
        let identity = |members: &str| chain(members).warm_checkpoint_identity_v1().unwrap();
        assert_ne!(identity("65000:1, 64496:*"), identity("65000:1, 64497:*"));
        assert_ne!(
            compile_ok(
                "community-set s { 64496:* } policy p { term t { if route.communities in s { reject } } }"
            ),
            compile_ok(
                "community-set s { 64496:1..9 } policy p { term t { if route.communities in s { reject } } }"
            ),
        );
        let exact = String::from_utf8(identity("65000:1")).unwrap();
        assert!(!exact.contains("patterns"), "{exact}");
    }

    #[test]
    fn fmt_and_explain_render_patterns() {
        let source = "community-set   lc{64496:1..9:*,PRIVATE_AS:*:*}\n\
                      community-set std {64496:*, *:666, RT:64497:*}\n\
                      policy p{term t{if route.large-communities in lc {reject}}}\n";
        let formatted = format_rpol(source).expect("formats");
        assert!(
            formatted.contains("community-set lc { 64496:1..9:*, PRIVATE_AS:*:* }"),
            "{formatted}"
        );
        assert!(
            formatted.contains("community-set std { 64496:*, *:666, RT:64497:* }"),
            "{formatted}"
        );
        assert_eq!(format_rpol(&formatted).expect("reformats"), formatted);

        let chain = crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
            "p".into(),
            std::sync::Arc::new(compile_ok(source)),
        )]);
        let lc = [rustbgpd_wire::LargeCommunity::new(64_496, 9, 1)];
        let ctx = crate::RouteContext {
            large_communities: &lc,
            ..route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound)
        };
        let trace = crate::explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, PolicyAction::Deny);
        assert!(
            trace.steps[0]
                .term_traces
                .iter()
                .any(|line| line.contains("route.large-communities in lc")),
            "{:?}",
            trace.steps[0].term_traces
        );
    }

    /// Lowered members: patterns keep their fields, all-exact spellings
    /// lower to the exact variants, and `*` spans the field's width.
    #[test]
    fn patterns_lower_to_their_fields() {
        let chain = compile_ok(
            "community-set s { 64496:*, 64496:5..5, LC:64496:*:*, RT:PRIVATE_AS:1..9 } \
             policy p { term t { if route.any-community in s { reject } } }",
        );
        let set = &chain.community_sets[0];
        assert_eq!(
            set.criteria(),
            [CommunityMatch::Standard {
                value: (64_496 << 16) | 5
            }]
        );
        let any32 = CommunityField::Range {
            lo: 0,
            hi: u32::MAX,
        };
        assert_eq!(
            set.patterns(),
            [
                CommunityPattern::Standard {
                    asn: CommunityField::exact(64_496),
                    value: CommunityField::Range { lo: 0, hi: 0xFFFF },
                },
                CommunityPattern::Large {
                    global_admin: CommunityField::exact(64_496),
                    local_data1: any32,
                    local_data2: any32,
                },
                CommunityPattern::RouteTarget {
                    global: CommunityField::PrivateAs,
                    local: CommunityField::Range { lo: 1, hi: 9 },
                },
            ]
        );
    }

    /// Pattern-set guards in an `else if` chain keep first-match semantics:
    /// a later branch runs only where every earlier pattern guard missed,
    /// including through a nested `if` and the negation a modify-only
    /// branch carries forward.
    #[test]
    fn pattern_guards_in_else_if_chains_keep_first_match() {
        let source = r"
community-set exact { 64496:1 }
community-set pats { 64496:*, 64497:100..199 }
community-set priv { PRIVATE_AS:* }

policy p {
    term t {
        if route.communities in exact { set local-pref 300 }
        else if route.communities in pats {
            if route.communities in priv { set local-pref 250 } else { set local-pref 200 }
        }
        else if route.communities in priv { reject }
        else { set local-pref 100 }
        accept
    }
}

test exact-wins { route { prefix 192.0.2.0/24; communities [64496:1] } expect p == accept with local-pref 300 }
test pattern { route { prefix 192.0.2.0/24; communities [64496:7] } expect p == accept with local-pref 200 }
test range { route { prefix 192.0.2.0/24; communities [64497:150] } expect p == accept with local-pref 200 }
test nested { route { prefix 192.0.2.0/24; communities [64497:150, 64600:1] } expect p == accept with local-pref 250 }
test private-only { route { prefix 192.0.2.0/24; communities [64600:1] } expect p == reject }
test range-edge { route { prefix 192.0.2.0/24; communities [64497:200] } expect p == accept with local-pref 100 }
";
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, 6);
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
    }

    /// A pattern-set `in` guard costs what a literal-set guard costs in the
    /// size model: a modify-only chain of either kind fits the budget at the
    /// same length and is rejected one link later.
    #[test]
    fn pattern_set_guards_cost_like_literal_sets_in_chains() {
        let chain = |set: &str, links: usize| {
            let body = (0..links)
                .map(|n| format!("if route.communities in {set} {{ set med {n} }}"))
                .collect::<Vec<_>>()
                .join(" else ");
            format!(
                "community-set lit {{ 64496:1 }}\n\
                 community-set pat {{ 64496:*, 64497:100..199, PRIVATE_AS:* }}\n\
                 policy p {{ term t {{ {body} }} }}\n\
                 policy q {{ term t {{ if route.communities in lit {{ accept }} \
                 if route.communities in pat {{ accept }} }} }}\n"
            )
        };
        let fits = |set: &str, links: usize| {
            let mut store = crate::sets::SetStore::new();
            super::super::compile_rpol(&chain(set, links), &mut store).is_ok()
        };
        let longest = (1..2_000).take_while(|&n| fits("lit", n)).last().unwrap();
        assert!(longest > 100, "{longest}");
        assert!(fits("pat", longest));
        assert!(!fits("pat", longest + 1));
        let (_, rendered) = diagnostics_of(&chain("pat", longest + 1));
        assert!(rendered.contains("IR nodes"), "{rendered}");
        compile_ok(&chain("pat", longest));
    }
}

// ─────────────────────────────────────────────────────────────────────
// `remove <kind> in SET` / `remove <kind> not in SET`
// ─────────────────────────────────────────────────────────────────────

mod remove_in_set {
    use std::sync::Arc;

    use rustbgpd_wire::{LargeCommunity, RpkiValidation};

    use super::super::{format_rpol, run_rpol_tests};
    use super::{compile_ok, diagnostics_of, route_ctx, v4};
    use crate::engine::PolicyAction;

    fn assert_passes(source: &str, tests: usize) {
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, tests);
        assert!(report.all_passed(), "{:#?}", report.failures);
    }

    #[test]
    fn standard_in_and_not_in_remove_members_and_non_members() {
        assert_passes(
            r"
community-set scrub { 64496:*, 65000:1, 64497:100..199 }
community-set allow { 65000:*, 64497:100..199 }
policy scrub-in { term t { remove community in scrub; accept } }
policy allow-only { term t { remove community not in allow; accept } }
test in-removes-exact-and-pattern-members {
    route { prefix 192.0.2.0/24; communities [64496:5, 65000:1, 65000:2, 64497:150, 64497:200] }
    expect scrub-in == accept with only removes community 64496:5,
        removes community 65000:1, removes community 64497:150,
        not removed community 65000:2, not removed community 64497:200
}
test not-in-removes-the-rest {
    route { prefix 192.0.2.0/24; communities [65000:7, 64497:100, 64497:99, 64496:5] }
    expect allow-only == accept with only removes community 64497:99,
        removes community 64496:5, not removed community 65000:7,
        not removed community 64497:100
}
test nothing-to-remove {
    route { prefix 192.0.2.0/24; communities [65001:1] }
    expect scrub-in == accept with only not removed community 65001:1
}
",
            3,
        );
    }

    /// RFC 1997 well-known communities: `in` removes one only when the set
    /// names it as an exact member — a pattern never names one — and
    /// `not in` never removes one, so an allow-list scrub keeps `NO_EXPORT`.
    #[test]
    fn well_known_communities_need_an_exact_member() {
        assert_passes(
            r"
community-set any { *:* }
community-set well-known-half { 65535:* }
community-set named { NO_EXPORT, 65535:65283 }
community-set allow { 65000:* }
community-set allow-named { 65000:*, NO_EXPORT }
policy any-in { term t { remove community in any; accept } }
policy half-in { term t { remove community in well-known-half; accept } }
policy named-in { term t { remove community in named; accept } }
policy allow-only { term t { remove community not in allow; accept } }
policy allow-named-only { term t { remove community not in allow-named; accept } }
test star-pattern-keeps-well-known {
    route { prefix 192.0.2.0/24; communities [65000:1, NO_EXPORT, BLACKHOLE] }
    expect any-in == accept with only removes community 65000:1,
        not removed community NO_EXPORT, not removed community BLACKHOLE
}
test well-known-pattern-names-none {
    route { prefix 192.0.2.0/24; communities [NO_EXPORT, 65535:1] }
    expect half-in == accept with only not removed community NO_EXPORT,
        not removed community 65535:1
}
test exact-members-name-them {
    route { prefix 192.0.2.0/24; communities [NO_EXPORT, NO_ADVERTISE, NO_EXPORT_SUBCONFED] }
    expect named-in == accept with only removes community NO_EXPORT,
        removes community NO_EXPORT_SUBCONFED, not removed community NO_ADVERTISE
}
test not-in-never-strips-well-known {
    route { prefix 192.0.2.0/24; communities [64496:1, NO_EXPORT, GRACEFUL_SHUTDOWN, 65000:1] }
    expect allow-only == accept with only removes community 64496:1,
        not removed community NO_EXPORT, not removed community GRACEFUL_SHUTDOWN,
        not removed community 65000:1
}
test not-in-with-a-named-well-known {
    route { prefix 192.0.2.0/24; communities [NO_EXPORT, BLACKHOLE, 64496:1] }
    expect allow-named-only == accept with only removes community 64496:1,
        not removed community NO_EXPORT, not removed community BLACKHOLE
}
",
            5,
        );
    }

    #[test]
    fn large_in_and_not_in() {
        assert_passes(
            r"
community-set lc { 64496:1:*, 64497:*:*, 65000:1:1 }
policy lc-in { term t { remove large-community in lc; accept } }
policy lc-not-in { term t { remove large-community not in lc; accept } }
test scan-in {
    route { prefix 192.0.2.0/24; large-communities [64496:1:9, 64496:2:9, 64497:5:5, 65000:1:1, 65000:1:2] }
    expect lc-in == accept with only removes large-community 64496:1:9,
        removes large-community 64497:5:5, removes large-community 65000:1:1,
        not removed large-community 64496:2:9, not removed large-community 65000:1:2
}
test scan-not-in {
    route { prefix 192.0.2.0/24; large-communities [64496:1:9, 64496:2:9, 64497:5:5, 4294967295:0:0] }
    expect lc-not-in == accept with only removes large-community 64496:2:9,
        removes large-community 4294967295:0:0, not removed large-community 64496:1:9,
        not removed large-community 64497:5:5
}
",
            2,
        );
    }

    #[test]
    fn extended_in_and_not_in() {
        assert_passes(
            r"
community-set ext { RT:64496:*, RO:64497:5, OV_INVALID }
policy ext-in { term t { remove ext-community in ext; accept } }
policy ext-not-in { term t { remove ext-community not in ext; accept } }
test scan-in {
    route { prefix 192.0.2.0/24; ext-communities [RT:64496:9, RT:64497:5, RO:64497:5, OV_INVALID, OV_VALID] }
    expect ext-in == accept with only removes ext-community RT:64496:9,
        removes ext-community RO:64497:5, removes ext-community OV_INVALID,
        not removed ext-community RT:64497:5, not removed ext-community OV_VALID
}
test scan-not-in {
    route {
        prefix 192.0.2.0/24
        ext-communities [RT:64496:9, RT:64497:5, RT:200000:7, RO:192.0.2.1:3, OV_INVALID, OV_VALID]
    }
    expect ext-not-in == accept with only removes ext-community RT:64497:5,
        removes ext-community RT:200000:7, removes ext-community RO:192.0.2.1:3,
        not removed ext-community RT:64496:9, not removed ext-community OV_INVALID,
        not removed ext-community OV_VALID
}
",
            2,
        );
    }

    /// Guarded and composed: the scan runs in an `if` body, after a literal
    /// removal of the same value (deduplicated), and in a chain.
    #[test]
    fn composes_with_guards_literals_and_chains() {
        assert_passes(
            r"
community-set scrub { 64496:* }
policy guarded {
    term t {
        if route.communities has 65000:1 { remove community 64496:1; remove community in scrub }
    }
    term rest { accept }
}
policy tail { term t { remove large-community not in lc; accept } }
community-set lc { 65000:*:* }
test guard-holds {
    route { prefix 192.0.2.0/24; communities [65000:1, 64496:1, 64496:2] }
    expect guarded == accept with only removes community 64496:1, removes community 64496:2
}
test guard-fails {
    route { prefix 192.0.2.0/24; communities [64496:1] }
    expect guarded == accept with only not removed community 64496:1
}
test chained {
    route { prefix 192.0.2.0/24; communities [65000:1, 64496:1, 64496:2]; large-communities [65000:1:1, 64496:1:1] }
    expect chain [guarded, tail] == accept with only removes community 64496:1, removes community 64496:2,
        removes large-community 64496:1:1, not removed large-community 65000:1:1
}
",
            3,
        );
    }

    /// Each arrived value is staged once, duplicates and prior staging
    /// included, and a route over the wire bound fails closed — the same
    /// in live evaluation and explain.
    #[test]
    fn stages_each_value_once_and_fails_closed_over_the_bound() {
        use crate::engine::{PolicyChain, explain::explain_chain_statements};

        let compiled = compile_ok(
            "community-set scrub { 64496:* } community-set lc { 64496:*:* } \
             policy p { term t { remove community 64496:1; remove community in scrub; \
             remove large-community not in lc; accept } }",
        );
        let communities = [(64_496 << 16) + 1, (64_496 << 16) + 2, (64_496 << 16) + 2];
        let large = [LargeCommunity::new(1, 1, 1), LargeCommunity::new(1, 1, 1)];
        let ctx = crate::RouteContext {
            large_communities: &large,
            ..route_ctx(v4(192, 0, 2, 0, 24), &communities, RpkiValidation::NotFound)
        };
        let result = compiled.evaluate(&ctx);
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(
            result.modifications.communities_remove,
            [(64_496 << 16) + 1, (64_496 << 16) + 2]
        );
        assert_eq!(
            result.modifications.large_communities_remove,
            [LargeCommunity::new(1, 1, 1)]
        );

        let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
            "p".into(),
            Arc::new(compiled.clone()),
        )]);
        let trace = explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, PolicyAction::Permit);
        assert!(
            trace.steps[0]
                .term_traces
                .iter()
                .any(|line| line.contains("=> remove community in scrub [matched]"))
                && trace.steps[0]
                    .term_traces
                    .iter()
                    .any(|line| line.contains("=> remove large-community not in lc [matched]")),
            "{:?}",
            trace.steps[0].term_traces
        );

        let bound = usize::try_from(crate::eval::MAX_COMMUNITIES_PER_ROUTE).unwrap();
        let at_bound = vec![65_000 << 16; bound];
        let ok = route_ctx(v4(192, 0, 2, 0, 24), &at_bound, RpkiValidation::NotFound);
        assert_eq!(compiled.evaluate(&ok).action, PolicyAction::Permit);
        let over = vec![65_000 << 16; bound + 1];
        let over_ctx = route_ctx(v4(192, 0, 2, 0, 24), &over, RpkiValidation::NotFound);
        assert_eq!(compiled.evaluate(&over_ctx), crate::PolicyResult::deny());
        let trace = explain_chain_statements(Some(&chain), &over_ctx);
        assert_eq!(trace.action, PolicyAction::Deny);
        assert!(
            trace.steps[0]
                .term_traces
                .iter()
                .any(|line| line.contains("exceeds the `remove community in scrub` bound")),
            "{:?}",
            trace.steps[0].term_traces
        );
    }

    /// The scan pre-pays one step per arrived value of the kind, like the
    /// strip-all form: the per-route budget admits as many scans as it
    /// admits `remove community *`.
    #[test]
    fn prepays_the_wire_bound_like_strip_all() {
        let count = |body: &str| {
            (1..100)
                .find(|&n| {
                    let source = format!(
                        "community-set s {{ 64496:* }} policy p {{ term t {{ {} accept }} }}",
                        body.repeat(n)
                    );
                    super::super::compile_rpol(&source, &mut crate::sets::SetStore::new()).is_err()
                })
                .unwrap()
        };
        let scans = count("remove community in s;");
        assert_eq!(scans, count("remove community *;"));
        assert_eq!(scans, count("remove community not in s;"));
        assert!(scans < 100);
        let (_, rendered) = diagnostics_of(&format!(
            "community-set s {{ 64496:* }} policy p {{ term t {{ {} accept }} }}",
            "remove community in s;".repeat(scans)
        ));
        assert!(rendered.contains("exceeds the worst-case evaluation budget"));
    }

    #[test]
    fn invalid_forms_are_rejected() {
        for (source, reason) in [
            (
                "community-set s { 64496:* } policy p { term t { add community in s } }",
                "`add community in` is not an action",
            ),
            (
                "community-set s { 64496:* } policy p { term t { add large-community not in s } }",
                "`add large-community not in` is not an action",
            ),
            (
                "community-set scrub { 64496:* } policy p { term t { remove community in scrubb } }",
                "unknown community-set `scrubb`",
            ),
            (
                "prefix-set s { 10.0.0.0/8 } policy p { term t { remove community in s } }",
                "unknown community-set `s`",
            ),
            (
                "community-set s { 64496:* } policy p { term t { remove large-community in s } }",
                "has a standard-community member, but `remove large-community in` reads only large-community values",
            ),
            (
                "community-set s { 64496:1:1 } policy p { term t { remove ext-community not in s } }",
                "has a large-community member, but `remove ext-community not in` reads only extended-community values",
            ),
            (
                "community-set s { OV_INVALID } policy p { term t { remove ext-community not in s } }",
                "has no route-target or route-origin members",
            ),
            (
                "community-set s { 64496:* } policy p { term t { remove community in } }",
                "a community-set name",
            ),
        ] {
            let (_, rendered) = diagnostics_of(source);
            assert!(rendered.contains(reason), "{source}:\n{rendered}");
        }
        // `not` stays a usable binding name.
        compile_ok(
            "policy p { term t { for not in route.communities { remove community not } accept } }",
        );
    }

    /// The set is a reference for the unused-set lint, fmt keeps the form,
    /// and the formatted source compiles to the same IR.
    #[test]
    fn lints_and_fmt_see_the_reference() {
        let source = "community-set allow {65000:*}\n\
                      policy p{term t{remove community not in allow;remove large-community in lc;accept}}\n\
                      community-set lc {64496:*:*}\n";
        let report = super::super::check_rpol(source);
        assert!(report.is_ok(), "{:?}", report.diagnostics);
        let lints = super::super::RpolFile::parse(source).unwrap().lints();
        assert!(
            !lints
                .iter()
                .any(|lint| lint.message.contains("never referenced")),
            "{lints:?}"
        );
        let formatted = format_rpol(source).expect("formats");
        assert!(
            formatted
                .contains("remove community not in allow;\n        remove large-community in lc;"),
            "{formatted}"
        );
        assert_eq!(format_rpol(&formatted).unwrap(), formatted);
        assert_eq!(compile_ok(source), compile_ok(&formatted));
    }

    /// Splicing policies from separately compiled files into one chain
    /// remaps the action's set id into the merged table.
    #[test]
    fn splicing_remaps_the_set() {
        let first = compile_ok(
            "community-set a { 64496:* } community-set b { 64497:* } \
             policy p { term t { if route.communities in b { accept } } term r { accept } }",
        );
        let second = compile_ok(
            "community-set c { 64498:* } policy q { term t { remove community in c; accept } }",
        );
        let spliced = crate::compile::splice_compiled(&[(None, &first, 0), (None, &second, 0)]);
        let communities = [(64_496 << 16) + 1, (64_498 << 16) + 1];
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &communities, RpkiValidation::NotFound);
        assert_eq!(
            spliced.evaluate(&ctx).modifications.communities_remove,
            [(64_498 << 16) + 1]
        );
    }

    /// `remove ext-community not in` considers only route targets and route
    /// origins, in every encoding; encapsulation, color, EVPN, link
    /// bandwidth and origin-validation values survive an allow-list scrub.
    /// `in` removes whatever the set names, the OV state included.
    #[test]
    fn ext_not_in_scrubs_only_route_targets_and_origins() {
        use rustbgpd_wire::ExtendedCommunity;

        let rt_member = (0x02u64 << 48) | (65_000 << 32) | 1; // RT:65000:1
        let rt_other = (0x02u64 << 48) | (64_496 << 32) | 1; // RT:64496:1
        let rt_ipv4 = (0x0102u64 << 48) | (0xC000_0201 << 16) | 7; // RT:192.0.2.1:7
        let ro_four_octet = (0x0203u64 << 48) | (200_000 << 16) | 9; // RO:200000:9
        let rt_non_transitive = (0x4002u64 << 48) | (64_497 << 32) | 2; // RT, type 0x40
        let encap_vxlan = (0x03u64 << 56) | (0x0c << 48) | 8; // RFC 9012 tunnel type 8
        let color = (0x03u64 << 56) | (0x0b << 48) | 0x64; // color 100
        let router_mac = (0x06u64 << 56) | (0x03 << 48) | 0x0000_0102_0304_0506;
        let es_import = (0x06u64 << 56) | (0x02 << 48) | 0x0000_0a0b_0c0d_0e0f;
        let link_bw = (0x40u64 << 56) | (0x04 << 48) | (65_000 << 32) | 0x4b98_9680;
        let opaque = (0x83u64 << 56) | (0x01 << 48) | 0xdead;
        let ov_valid = ExtendedCommunity::ORIGIN_VALIDATION_VALID.as_u64();
        let route: Vec<ExtendedCommunity> = [
            rt_member,
            rt_other,
            rt_ipv4,
            ro_four_octet,
            rt_non_transitive,
            encap_vxlan,
            color,
            router_mac,
            es_import,
            link_bw,
            opaque,
            ov_valid,
        ]
        .into_iter()
        .map(ExtendedCommunity::new)
        .collect();
        let removed = |source: &str| -> Vec<u64> {
            let ctx = crate::RouteContext {
                extended_communities: &route,
                ..route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound)
            };
            let result = compile_ok(source).evaluate(&ctx);
            assert_eq!(result.action, PolicyAction::Permit);
            result
                .modifications
                .extended_communities_remove
                .iter()
                .map(|ec| ec.as_u64())
                .collect()
        };
        assert_eq!(
            removed(
                "community-set rts { RT:65000:* } \
                 policy p { term t { remove ext-community not in rts; accept } }"
            ),
            [rt_other, rt_ipv4, ro_four_octet, rt_non_transitive]
        );
        assert_eq!(
            removed(
                "community-set kill { RT:64496:*, OV_VALID } \
                 policy p { term t { remove ext-community in kill; accept } }"
            ),
            [rt_other, ov_valid]
        );
    }

    /// A scan inside an `else if` branch runs only when that branch is
    /// taken.
    #[test]
    fn scans_run_inside_else_if_branches() {
        assert_passes(
            r"
community-set scrub { 64496:* }
community-set lc { 65000:*:* }
policy p {
    term t {
        if route.communities has 65000:1 { reject }
        else if route.communities has 65000:2 { remove community in scrub }
        else { remove large-community not in lc }
    }
    term rest { accept }
}
test else-if-branch {
    route { prefix 192.0.2.0/24; communities [65000:2, 64496:7]; large-communities [64496:1:1] }
    expect p == accept with only removes community 64496:7,
        not removed large-community 64496:1:1
}
test else-branch {
    route { prefix 192.0.2.0/24; communities [64496:7]; large-communities [64496:1:1, 65000:1:1] }
    expect p == accept with only removes large-community 64496:1:1,
        not removed community 64496:7, not removed large-community 65000:1:1
}
",
            2,
        );
    }

    /// The new action stays inside the existing IR layout. The ordered
    /// prepend list (a `Vec` in place of two optional pairs) is 16 bytes of
    /// it.
    #[test]
    fn ir_layout_is_unchanged() {
        use std::mem::size_of;
        assert_eq!(size_of::<crate::ir::TermAction>(), 232);
        assert_eq!(size_of::<crate::ir::Term>(), 288);
        assert_eq!(size_of::<crate::ir::MatchExpr>(), 32);
    }
}

// ─────────────────────────────────────────────────────────────────────
// LAN-2790: a condition never fails
// ─────────────────────────────────────────────────────────────────────

mod condition_truth {
    use std::sync::Arc;

    use super::super::{format_rpol, run_rpol_tests};
    use super::{absent_ctx, compile_ok, diagnostics_of, reject_if};
    use crate::engine::explain::explain_chain_statements;
    use crate::engine::{PolicyAction, PolicyChain, RouteContext};
    use crate::eval::EvalErrorKind;

    fn chain_of(source: &str) -> PolicyChain {
        PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::new(compile_ok(source)),
        )])
    }

    /// An `AS_SET`-only route: no origin AS, no peer ASN, no MED or `LOCAL_PREF`.
    fn set_only() -> RouteContext<'static> {
        RouteContext {
            prefix: Some(super::v4(198, 51, 100, 0, 24)),
            as_path_str: "{64500 64501}",
            as_path_len: 1,
            ..absent_ctx()
        }
    }

    /// The verdict, with explain agreeing with live evaluation on both the
    /// action and the error: explain renders exactly the live error, and
    /// no error when the live walk raised none.
    fn verdict(
        chain: &PolicyChain,
        ctx: &RouteContext<'_>,
    ) -> (PolicyAction, Option<EvalErrorKind>) {
        let (result, evaluation) = chain.compiled().evaluate_with_attribution(ctx);
        let trace = explain_chain_statements(Some(chain), ctx);
        assert_eq!(
            trace.action, result.action,
            "explain agrees with live evaluation"
        );
        let kind = evaluation.eval_error.map(|error| error.kind);
        let errors: Vec<&String> = trace
            .steps
            .iter()
            .flat_map(|step| step.term_traces.iter().chain(&step.matched_conditions))
            .filter(|line| line.contains("evaluation error"))
            .collect();
        match kind {
            Some(kind) => assert!(
                errors.len() == 1 && errors[0].contains(&kind.to_string()),
                "explain renders the live error {kind}: {errors:?}"
            ),
            None => assert!(errors.is_empty(), "explain renders no error: {errors:?}"),
        }
        (result.action, kind)
    }

    /// A missing or uncomputable operand never decides a conjunction or a
    /// disjunction, whichever side it is on and whatever decides the other
    /// side: a regex, a prefix-set probe, a plain comparison, `exists`.
    #[test]
    fn missing_operands_never_decide_and_or_in_either_order() {
        // Saturating arithmetic, non-zero divisors and a total `clamp`
        // (LAN-2791) leave missing values as the only operands that
        // cannot be computed.
        let failing = [
            "route.origin-as == 1",
            "route.origin-as == (1)",
            "route.origin-as >= 0",
            "peer.asn == 1",
            "peer.asn <= 4294967295",
            "route.origin-as != 1",
            "peer.asn != 0",
            "peer.asn >= 0",
        ];
        let falsy = [
            "route.as-path matches \"^65000\"",
            "route.prefix in customers",
            "route.local-pref >= 500",
            "exists route.origin-as",
        ];
        let mut ctx = set_only();
        ctx.med = Some(5);
        for fail in failing {
            for other in falsy {
                for guard in [format!("{fail} && {other}"), format!("{other} && {fail}")] {
                    let chain = chain_of(&format!(
                        "prefix-set customers {{ 192.0.2.0/24 }} \
                         policy p {{ term t {{ if {guard} {{ reject }} }} term rest {{ accept }} }}"
                    ));
                    assert_eq!(
                        verdict(&chain, &ctx),
                        (PolicyAction::Permit, None),
                        "{guard}"
                    );
                }
                // `||` with a true side is true, whichever side fails.
                for guard in [
                    format!("{fail} || !({other})"),
                    format!("!({other}) || {fail}"),
                ] {
                    let chain = chain_of(&format!(
                        "prefix-set customers {{ 192.0.2.0/24 }} \
                         policy p {{ term t {{ if {guard} {{ reject }} }} term rest {{ accept }} }}"
                    ));
                    assert_eq!(verdict(&chain, &ctx), (PolicyAction::Deny, None), "{guard}");
                }
            }
            // Alone, the comparison is false; negated, true.
            let chain = chain_of(&format!(
                "policy p {{ term t {{ if {fail} {{ reject }} }} term rest {{ accept }} }}"
            ));
            assert_eq!(
                verdict(&chain, &ctx),
                (PolicyAction::Permit, None),
                "{fail}"
            );
            let chain = chain_of(&format!(
                "policy p {{ term t {{ if !({fail}) {{ reject }} }} term rest {{ accept }} }}"
            ));
            assert_eq!(
                verdict(&chain, &ctx),
                (PolicyAction::Deny, None),
                "!({fail})"
            );
        }
    }

    /// The forms of one comparison agree on a route without an origin AS:
    /// plain, parenthesized, computed, a `let` on the right, a `let` holding
    /// the missing value, and a nested `if` — none denies the route.
    #[test]
    fn every_form_of_a_comparison_agrees_on_a_missing_value() {
        let forms = [
            "if route.origin-as == 64500 { reject }",
            "if (route.origin-as == 64500) { reject }",
            "if route.origin-as == (64500) { reject }",
            "if route.origin-as >= 64500 && route.origin-as <= 64500 { reject }",
            "let x = 64500; if route.origin-as == x { reject }",
            "let o = route.origin-as; if o == 64500 { reject }",
            "let o = route.origin-as; let p = o; if p >= 1 { reject }",
            "if route.as-path.len >= 1 { if route.origin-as == 64500 { reject } }",
            "if route.origin-as == 64500 { reject } else if route.med >= 1 { reject }",
        ];
        for form in forms {
            let chain = chain_of(&format!("policy p {{ term t {{ {form} accept }} }}"));
            assert_eq!(
                verdict(&chain, &set_only()),
                (PolicyAction::Permit, None),
                "{form}"
            );
            // A present origin still decides.
            let ctx = RouteContext {
                origin_asn: Some(64500),
                med: Some(1),
                ..set_only()
            };
            assert_eq!(verdict(&chain, &ctx).0, PolicyAction::Deny, "{form}");
        }
    }

    /// Binding probes (`x in set`) on a binding without a value are false.
    #[test]
    fn binding_probes_on_a_missing_value_are_false() {
        // An ASN binding probes only asn-sets (LAN-2794); a community
        // binding comes from `route.communities` and is never missing.
        for probe in ["o in peers", "!(o in peers)"] {
            let chain = chain_of(&format!(
                "asn-set peers {{ 64500 }} \
                 policy p {{ term t {{ let o = route.origin-as; if {probe} {{ reject }} accept }} }}"
            ));
            let expected = if probe.starts_with('!') {
                PolicyAction::Deny
            } else {
                PolicyAction::Permit
            };
            assert_eq!(verdict(&chain, &set_only()), (expected, None), "{probe}");
        }
    }

    /// Actions keep the deny: a value an action needs and cannot compute
    /// fails the route closed, with the error kind that made it missing.
    #[test]
    fn actions_that_need_a_missing_value_still_deny() {
        use crate::ir::ValueField::{OriginAs, PeerAsn};
        // ASNs take no arithmetic and are no community (LAN-2794), so an
        // action meets a missing value as a whole ASN.
        let cases: [(&str, EvalErrorKind); 5] = [
            (
                "set med route.origin-as; accept",
                EvalErrorKind::AbsentField(OriginAs),
            ),
            (
                "let o = route.origin-as; set med o; accept",
                EvalErrorKind::AbsentField(OriginAs),
            ),
            (
                "set local-pref peer.asn; accept",
                EvalErrorKind::AbsentField(PeerAsn),
            ),
            (
                "let a = peer.asn; let b = a; set local-pref b; accept",
                EvalErrorKind::AbsentField(PeerAsn),
            ),
            (
                "prepend as origin 1; accept",
                EvalErrorKind::AbsentPrependOperand(crate::engine::PrependAs::OriginAs),
            ),
        ];
        for (body, kind) in cases {
            let chain = chain_of(&format!("policy p {{ term t {{ {body} }} }}"));
            assert_eq!(
                verdict(&chain, &set_only()),
                (PolicyAction::Deny, Some(kind)),
                "{body}"
            );
        }
        // A skipped action never runs.
        let chain = chain_of(
            "policy p { term t { let o = route.origin-as; if exists route.origin-as { set med o } accept } }",
        );
        assert_eq!(verdict(&chain, &set_only()), (PolicyAction::Permit, None));
    }

    /// `exists` tells a missing value from a present one for every optional
    /// field, `route.med` and `route.local-pref` included (their comparisons
    /// read the defaults). Each field is tested on a route where only it is
    /// present, so a probe of the wrong field cannot pass.
    #[test]
    fn exists_tests_each_optional_field() {
        let fields = [
            "route.origin-as",
            "peer.asn",
            "route.med",
            "route.local-pref",
            "route.next-hop",
        ];
        let only = |field: &str| {
            let mut ctx = set_only();
            match field {
                "route.origin-as" => ctx.origin_asn = Some(64500),
                "peer.asn" => ctx.peer_asn = Some(64501),
                "route.med" => ctx.med = Some(0),
                "route.local-pref" => ctx.local_pref = Some(100),
                _ => ctx.next_hop = Some("192.0.2.1".parse().unwrap()),
            }
            ctx
        };
        for probed in fields {
            let chain = chain_of(&format!(
                "policy p {{ term t {{ if exists {probed} {{ reject }} }} term rest {{ accept }} }}"
            ));
            assert_eq!(
                verdict(&chain, &set_only()),
                (PolicyAction::Permit, None),
                "{probed}"
            );
            for present in fields {
                let expected = if present == probed {
                    PolicyAction::Deny
                } else {
                    PolicyAction::Permit
                };
                assert_eq!(
                    verdict(&chain, &only(present)),
                    (expected, None),
                    "exists {probed} on a route with only {present}"
                );
            }
        }
        let peer = compile_ok("policy p { term t { if exists peer.asn { reject } } }");
        assert!(
            peer.requires_peer_context(),
            "exists peer.asn reads the peer"
        );
        let route = compile_ok("policy p { term t { if exists route.med { reject } } }");
        assert!(!route.requires_peer_context());
    }

    #[test]
    fn exists_rejects_unsupported_fields_and_stays_contextual() {
        let (_, rendered) =
            diagnostics_of("policy p { term t { if exists route.prefix { reject } } }");
        assert!(
            rendered.contains("`exists` does not support `route.prefix`"),
            "{rendered}"
        );
        assert!(
            rendered.contains("presence tests support only: route.origin-as, peer.asn"),
            "{rendered}"
        );
        // A binding or parameter named `exists` keeps working.
        compile_ok("policy p(exists: u32) { term t { if exists >= 1 { reject } } }");
        compile_ok("policy p { term t { let exists = 3; set med exists; accept } }");
        // `fmt` keeps the form and is idempotent.
        let source =
            "policy p {term t {if !exists route.origin-as||route.origin-as>=1 {reject}}}\n";
        let formatted = format_rpol(source).expect("formats");
        assert!(
            formatted.contains("!exists route.origin-as || route.origin-as >= 1"),
            "{formatted}"
        );
        assert_eq!(format_rpol(&formatted).expect("reformats"), formatted);
    }

    /// The docs example: reject a route when the value cannot be told.
    #[test]
    fn rejecting_when_a_value_is_missing() {
        let example = r#"
policy block-64500 {
    term no-origin { if !exists route.origin-as { reject } }
    term blocked { if route.origin-as == 64500 { reject } }
    term rest { accept }
}
test as-set-only-is-rejected {
    route { prefix 192.0.2.0/24; as-path "{64500 64501}" }
    expect block-64500 == reject
}
test blocked-is-rejected {
    route { prefix 192.0.2.0/24; as-path "65010 64500" }
    expect block-64500 == reject
}
test others-are-accepted {
    route { prefix 192.0.2.0/24; as-path "65010 64501" }
    expect block-64500 == accept
}
"#;
        let report = run_rpol_tests(example).expect("compiles");
        assert_eq!(report.total, 3);
        assert!(report.all_passed(), "{:?}", report.failures);
        // The presence test is load-bearing: without it the missing origin
        // decides nothing and the route reaches `accept`.
        let without = r#"
policy block-64500 {
    term blocked { if route.origin-as == 64500 { reject } }
    term rest { accept }
}
test as-set-only-is-accepted {
    route { prefix 192.0.2.0/24; as-path "{64500 64501}" }
    expect block-64500 == accept
}
"#;
        let report = run_rpol_tests(without).expect("compiles");
        assert_eq!(report.total, 1);
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    /// Inside a `for` body a binding or guard on a missing value behaves the
    /// same: the condition is false on every iteration, and an action that
    /// needs the value denies with its kind (the loop error rail).
    #[test]
    fn loop_bodies_follow_the_same_rule() {
        use crate::ir::ValueField::OriginAs;
        let communities = [(65_000 << 16) | 1, (65_000 << 16) | 2];
        let ctx = RouteContext {
            communities: &communities,
            ..set_only()
        };
        for body in [
            "let o = route.origin-as; if o == 1 { reject }",
            "if route.origin-as >= 1 { reject }",
            "let o = route.origin-as; if o in peers { reject }",
        ] {
            let chain = chain_of(&format!(
                "asn-set peers {{ 1 }} \
                 policy p {{ term t {{ for c in route.communities {{ {body} }} accept }} }}"
            ));
            assert_eq!(
                verdict(&chain, &ctx),
                (PolicyAction::Permit, None),
                "{body}"
            );
        }
        let chain = chain_of(
            "policy p { term t { for c in route.communities { let o = route.origin-as; set med o } accept } }",
        );
        assert_eq!(
            verdict(&chain, &ctx),
            (
                PolicyAction::Deny,
                Some(EvalErrorKind::AbsentField(OriginAs))
            )
        );
    }

    /// Cost pin: `exists` is one cheapest-tier IR node, the rule adds no IR
    /// node, and the typechecker's evaluation-cost DP charges `exists` one
    /// step like `has`: the longest loop-body conjunction within the
    /// per-route budget is the same for both.
    #[test]
    fn cost_model_is_unchanged() {
        use crate::ir::{MatchExpr, OptionalField};
        assert_eq!(MatchExpr::Exists(OptionalField::Med).cost_class(), 0);
        let chain = reject_if("route.med + 0 == 1 && route.med >= 1");
        let guard = &chain.policies[0].terms[0].guard;
        let MatchExpr::And(children) = guard else {
            panic!("one And of two leaves: {guard:?}");
        };
        assert_eq!(children.len(), 2, "no node added: {guard:?}");
        let chain = reject_if("exists route.med");
        assert_eq!(
            chain.policies[0].terms[0].guard,
            MatchExpr::Exists(OptionalField::Med)
        );

        let source = |leaf: &str, n: usize| {
            let guard = vec![leaf; n].join(" && ");
            format!(
                "policy p {{ term t {{ for c in route.communities {{ if {guard} {{ set med 1 }} }} accept }} }}"
            )
        };
        let longest = |leaf: &str| {
            (1..1_000)
                .take_while(|&n| {
                    super::super::compile_rpol(&source(leaf, n), &mut crate::sets::SetStore::new())
                        .is_ok()
                })
                .last()
                .expect("one leaf fits")
        };
        let has = longest("route.communities has 65000:1");
        let (_, rendered) = diagnostics_of(&source("route.communities has 65000:1", has + 1));
        assert!(
            rendered.contains("exceeds the worst-case evaluation budget"),
            "the evaluation budget binds: {rendered}"
        );
        assert_eq!(longest("exists route.med"), has);
    }
}

// ─── typed policy parameters ────────────────────────────────────────

const TYPED_SOURCE: &str = "
prefix-set cust-65001 { 10.10.0.0/16 le 24 }
prefix-set cust-65002 { 10.20.0.0/16 le 24 }
community-set blocked { 65000:666 }
asn-set origins-65001 { 65001 }

policy customer-in(lp: u32, pfx: prefix-set, block: community-set, origins: asn-set,
                   tag: community, nh: ip) {
    default-action reject
    term blocked { if route.communities in block { reject } }
    term ours {
        if route.prefix in pfx && route.origin-as in origins {
            set local-pref lp
            add community tag
            set next-hop nh
            accept
        }
    }
}

policy tagged-only(tag: community) {
    default-action reject
    term t { if route.communities has tag { accept } }
}

policy from-peer(addr: ip) {
    default-action reject
    term t { if peer.address == addr && route.next-hop != addr { accept } }
}

policy pad(n: u32) {
    term t { prepend as 65000 n; accept }
}
";

fn typed_ctx(prefix: Prefix, communities: &[u32], origin: u32) -> RouteContext<'static> {
    let mut ctx = route_ctx(prefix, communities, RpkiValidation::NotFound);
    ctx.origin_asn = Some(origin);
    ctx
}

fn compile_call(file: &RpolFile, name: &str, args: &[super::CallArg]) -> crate::ir::CompiledChain {
    let args = file.resolve_call(name, args).expect("arguments resolve");
    file.compile_policy_args(
        name,
        &args,
        &mut SetStore::new(),
        &crate::datasets::DatasetBindings::new(),
        false,
    )
    .expect("policy exists")
    .expect("within the prepend cap")
    .expect("no datasets")
}

/// Every parameter type binds at instantiation: the set arguments select
/// sets, the community and address arguments are constants, and two
/// argument lists instantiate two independent policies from one template.
#[test]
fn typed_parameters_bind_sets_communities_and_addresses() {
    use super::CallArg;

    let file = RpolFile::parse(TYPED_SOURCE).expect("parses");
    let args = |prefixes: &str| {
        vec![
            CallArg::Int(200),
            CallArg::Name(prefixes.to_string()),
            CallArg::Name("blocked".to_string()),
            CallArg::Name("origins-65001".to_string()),
            CallArg::Community((65000 << 16) | 0x64),
            CallArg::Ip("192.0.2.1".parse().unwrap()),
        ]
    };
    let first = compile_call(&file, "customer-in", &args("cust-65001"));
    let second = compile_call(&file, "customer-in", &args("cust-65002"));
    let in_first = typed_ctx(v4(10, 10, 1, 0, 24), &[], 65001);
    let in_second = typed_ctx(v4(10, 20, 1, 0, 24), &[], 65001);

    let result = first.evaluate(&in_first);
    assert_eq!(result.action, PolicyAction::Permit);
    assert_eq!(result.modifications.set_local_pref, Some(200));
    assert_eq!(result.modifications.communities_add, [(65000 << 16) | 0x64]);
    assert_eq!(
        result.modifications.set_next_hop,
        Some(crate::engine::NextHopAction::Specific(
            "192.0.2.1".parse().unwrap()
        ))
    );
    assert_eq!(first.evaluate(&in_second).action, PolicyAction::Deny);
    assert_eq!(second.evaluate(&in_second).action, PolicyAction::Permit);
    // Explain renders the set the argument bound.
    let chain = crate::engine::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
        "customer-in".to_string(),
        Arc::new(second.clone()),
    )]);
    let trace = crate::engine::explain::explain_chain_statements(Some(&chain), &in_second);
    let rendered = format!("{:?}", trace.steps);
    assert!(rendered.contains("cust-65002"), "{rendered}");
    assert!(!rendered.contains("pfx"), "{rendered}");
    assert_eq!(second.evaluate(&in_first).action, PolicyAction::Deny);
    // The community-set and asn-set arguments.
    let blocked = typed_ctx(v4(10, 10, 1, 0, 24), &[(65000 << 16) | 0x29A], 65001);
    assert_eq!(first.evaluate(&blocked).action, PolicyAction::Deny);
    let other_origin = typed_ctx(v4(10, 10, 1, 0, 24), &[], 65009);
    assert_eq!(first.evaluate(&other_origin).action, PolicyAction::Deny);

    // `has <community>`.
    let tagged = compile_call(
        &file,
        "tagged-only",
        &[CallArg::Community((65000 << 16) | 0x7)],
    );
    assert_eq!(
        tagged
            .evaluate(&typed_ctx(v4(10, 0, 0, 0, 8), &[(65000 << 16) | 0x7], 1))
            .action,
        PolicyAction::Permit
    );
    assert_eq!(
        tagged
            .evaluate(&typed_ctx(v4(10, 0, 0, 0, 8), &[(65000 << 16) | 0x8], 1))
            .action,
        PolicyAction::Deny
    );

    // `ip` in comparisons.
    let from = compile_call(
        &file,
        "from-peer",
        &[CallArg::Ip("192.0.2.9".parse().unwrap())],
    );
    let mut ctx = typed_ctx(v4(10, 0, 0, 0, 8), &[], 1);
    ctx.peer_address = Some("192.0.2.9".parse().unwrap());
    ctx.next_hop = Some("192.0.2.10".parse().unwrap());
    assert_eq!(from.evaluate(&ctx).action, PolicyAction::Permit);
    ctx.peer_address = Some("192.0.2.8".parse().unwrap());
    assert_eq!(from.evaluate(&ctx).action, PolicyAction::Deny);
}

/// A `prepend` count may be a `u32` parameter. Its argument is range-checked
/// where the policy is instantiated, as a literal count is at typecheck.
#[test]
fn prepend_count_parameter_is_range_checked_at_instantiation() {
    use super::CallArg;

    let file = RpolFile::parse(TYPED_SOURCE).expect("parses");
    let chain = compile_call(&file, "pad", &[CallArg::Int(3)]);
    let result = chain.evaluate(&typed_ctx(v4(10, 0, 0, 0, 8), &[], 1));
    assert_eq!(
        result.modifications.as_path_prepend,
        [crate::AsPathPrepend::asn(65000, 3)]
    );
    for bad in [0, 256] {
        let error = file
            .resolve_call("pad", &[CallArg::Int(bad)])
            .expect_err("out-of-range count");
        assert!(error.contains("prepend count"), "{error}");
        assert!(error.contains("1-255"), "{error}");
    }
    let (_, rendered) = diagnostics_of(&format!(
        "{TYPED_SOURCE}\ntest t {{ route {{ prefix 10.0.0.0/8 }} expect pad(300) == accept }}"
    ));
    assert!(
        rendered.contains("prepend count 300 out of range"),
        "{rendered}"
    );
}

/// Attach-time checks: arity, each argument's type, an unknown set, a set
/// of the wrong kind, and an unusable `set next-hop` address.
#[test]
fn typed_call_resolution_rejects_mismatches() {
    use super::CallArg;

    let file = RpolFile::parse(TYPED_SOURCE).expect("parses");
    let good = |index: usize, arg: CallArg| {
        let mut args = vec![
            CallArg::Int(200),
            CallArg::Name("cust-65001".to_string()),
            CallArg::Name("blocked".to_string()),
            CallArg::Name("origins-65001".to_string()),
            CallArg::Community(1),
            CallArg::Ip("192.0.2.1".parse().unwrap()),
        ];
        args[index] = arg;
        file.resolve_call("customer-in", &args)
    };
    assert!(good(0, CallArg::Int(200)).is_ok());
    for (index, arg, needle) in [
        (0, CallArg::Name("cust-65001".to_string()), "is not a u32"),
        (
            1,
            CallArg::Name("nope".to_string()),
            "unknown prefix-set `nope`",
        ),
        (
            1,
            CallArg::Name("blocked".to_string()),
            "unknown prefix-set `blocked`",
        ),
        (1, CallArg::Int(5), "is not a prefix-set"),
        (
            2,
            CallArg::Name("cust-65001".to_string()),
            "unknown community-set",
        ),
        (3, CallArg::Community(1), "is not an asn-set"),
        (4, CallArg::Int(1), "is not a community"),
        (
            5,
            CallArg::Ip("224.0.0.1".parse().unwrap()),
            "invalid next hop 224.0.0.1",
        ),
        (5, CallArg::Name("x".to_string()), "is not an ip"),
    ] {
        let error = good(index, arg.clone()).expect_err("mismatch rejected");
        assert!(error.contains(needle), "{arg:?}: {error}");
    }
    let error = file
        .resolve_call("customer-in", &[CallArg::Int(1)])
        .expect_err("arity");
    assert!(error.contains("takes 6 parameter(s), 1 given"), "{error}");
}

/// Check-time errors: a typed parameter in a position of another type, a set
/// parameter in the wrong probe, a set parameter as a loop source, a
/// parameter named like a set, and an `expect` argument of the wrong type.
#[test]
fn typed_parameter_misuse_is_a_compile_error() {
    for (source, needle) in [
        (
            "prefix-set s { 10.0.0.0/8 } policy p(x: prefix-set) { term t { set med x } }",
            "parameter `x` is a prefix-set, but this position needs a u32 value",
        ),
        (
            "policy p(x: prefix-set) { term t { if route.communities in x { accept } } }",
            "but this probe needs `community-set`",
        ),
        (
            "policy p(x: asn-set) { term t { for a in x { break } } }",
            "a set parameter is not a loop source",
        ),
        (
            "prefix-set s { 10.0.0.0/8 } policy p(s: prefix-set) { term t { accept } }",
            "parameter `s` has the name of a prefix-set",
        ),
        (
            "policy p(x: u32) { term t { set next-hop x } }",
            "parameter `x` is a u32, but this position needs an `ip` parameter",
        ),
        (
            "policy p(x: u32) { term t { if route.communities has x { accept } } }",
            "parameter `x` is a u32, but this position needs a `community` parameter",
        ),
        (
            "policy p(x: ip) { term t { if route.med == x { accept } } }",
            "parameter `x`",
        ),
        (
            "policy p(x: ip) { term t { add community x } }",
            "parameter `x` is an ip, but this position needs a community",
        ),
        (
            "policy p(x: community) { term t { if route.large-communities has x { accept } } }",
            "cannot be probed with a `community` parameter",
        ),
        (
            "prefix-set s { 10.0.0.0/8 }
             policy p(x: prefix-set) { term t { if route.prefix in x { accept } } }
             test t { route { prefix 10.0.0.0/8 } expect p(65000:1) == accept }",
            "is not a prefix-set",
        ),
        (
            "policy p(x: prefix-set) { term t { if route.prefix in x { accept } } }
             test t { route { prefix 10.0.0.0/8 } expect p(missing) == accept }",
            "unknown prefix-set `missing`",
        ),
    ] {
        let (_, rendered) = diagnostics_of(source);
        assert!(rendered.contains(needle), "{source}\n{rendered}");
    }
}

/// `apply` passes a caller's typed parameter through, or a set name, and
/// type-checks both against the target; the in-language test runner
/// instantiates typed policies from `expect` arguments.
#[test]
fn typed_parameters_flow_through_apply_and_tests() {
    let source = "
prefix-set ours { 10.0.0.0/8 le 24 }
prefix-set theirs { 192.0.2.0/24 }

policy member(s: prefix-set) {
    default-action reject
    term t { if route.prefix in s { accept } }
}

policy wrap(s: prefix-set, tag: community) {
    term t { if apply(member(s)) { add community tag; accept } }
}

policy fixed {
    term t { if apply(member(theirs)) { reject } }
}

test wraps-ours {
    route { prefix 10.1.0.0/16 }
    expect wrap(ours, 65000:5) == accept with community 65000:5
    expect wrap(theirs, 65000:5) == accept
    expect member(theirs) == reject
}

test fixed-rejects-theirs {
    route { prefix 192.0.2.0/24 }
    expect fixed == reject
}
";
    let file = RpolFile::parse(source).expect("parses");
    let report = file.run_tests();
    assert!(report.all_passed(), "{report:?}");
    assert_eq!(report.total, 2);
    // Sets used only as arguments are uses, not unused sets.
    assert!(
        !file
            .lints()
            .iter()
            .any(|lint| lint.kind == super::LintKind::UnusedSet),
        "{:?}",
        file.lints()
    );
    let (_, rendered) = diagnostics_of(
        "policy member(s: prefix-set) { term t { if route.prefix in s { accept } } }
         policy wrap(tag: community) { term t { if apply(member(tag)) { accept } } }",
    );
    assert!(
        rendered.contains("parameter `tag` is a community, but `s` takes a prefix-set"),
        "{rendered}"
    );
}

/// The configured-chain call form: integers, names, communities and
/// addresses.
#[test]
fn call_form_arguments_parse_by_shape() {
    use super::{CallArg, parse_call_args};

    let (base, args) = parse_call_args(
        "customer-in(200, cust-65001, 65000:100, 192.0.2.1, 2001:db8::1, NO_EXPORT)",
    )
    .expect("parses");
    assert_eq!(base, "customer-in");
    assert_eq!(
        args,
        [
            CallArg::Int(200),
            CallArg::Name("cust-65001".to_string()),
            CallArg::Community((65000 << 16) | 0x64),
            CallArg::Ip("192.0.2.1".parse().unwrap()),
            CallArg::Ip("2001:db8::1".parse().unwrap()),
            CallArg::Community(0xFFFF_FF01),
        ]
    );
    for bad in ["p(4294967296)", "p(70000:1)", "p(@x)"] {
        assert!(parse_call_args(bad).is_err(), "{bad}");
    }
}

/// Typed parameter lists and arguments format canonically.
#[test]
fn typed_parameters_format_canonically() {
    let source = "policy p( lp:u32,s :prefix-set , t: community,a:ip ) { term t { accept } }
test x { route { prefix 10.0.0.0/8 } expect p(1,s,65000:1,192.0.2.1) == accept }";
    let formatted = super::format_rpol(source).expect("formats");
    assert!(
        formatted.starts_with("policy p(lp: u32, s: prefix-set, t: community, a: ip) {"),
        "{formatted}"
    );
    assert!(
        formatted.contains("expect p(1, s, 65000:1, 192.0.2.1) == accept"),
        "{formatted}"
    );
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
}

/// Typed parameters combine with `else if` chains, nested `if` and
/// community patterns: a `community-set` parameter binds a set with
/// pattern members, and parameters inside `else if` and nested bodies
/// substitute and range-check like top-level ones.
#[test]
fn typed_parameters_bind_pattern_sets_inside_else_if_chains() {
    const GOOD: &str = "exact, pats, 300, 65000:9, 2, 192.0.2.9";
    let source = |edge_args: &str| {
        format!(
            r"
community-set pats {{ 64496:*, 64497:100..199, PRIVATE_AS:666 }}
community-set exact {{ 64496:1 }}

policy tiers(top: community-set, rest: community-set, lp: u32, tag: community, n: u32, nh: ip) {{
    term t {{
        if route.communities in top {{ set local-pref lp }}
        else if route.communities in rest {{
            if route.med >= 10 {{ prepend as 65000 n }} else {{ add community tag }}
            set next-hop nh
        }}
        else {{ reject }}
        accept
    }}
}}

test exact-first {{
    route {{ prefix 192.0.2.0/24; communities [64496:1] }}
    expect tiers({GOOD}) == accept with local-pref 300
}}
test range-member {{
    route {{ prefix 192.0.2.0/24; communities [64497:150] }}
    expect tiers({GOOD}) == accept with community 65000:9
}}
test private-pattern-nested {{
    route {{ prefix 192.0.2.0/24; communities [64600:666]; med 20 }}
    expect tiers({GOOD}) == accept with prepend as 65000 2
}}
test range-edge {{
    route {{ prefix 192.0.2.0/24; communities [64497:200] }}
    expect tiers({edge_args}) == reject
}}
"
        )
    };
    let report = super::run_rpol_tests(&source(GOOD)).expect("compiles");
    assert_eq!(report.total, 4);
    assert!(report.failures.is_empty(), "{:#?}", report.failures);

    // A nested `prepend` count and `set next-hop` operand are still
    // range-checked at instantiation.
    for (args, needle) in [
        (
            "exact, pats, 300, 65000:9, 0, 192.0.2.9",
            "prepend count 0 out of range",
        ),
        (
            "exact, pats, 300, 65000:9, 2, 0.0.0.0",
            "invalid next hop 0.0.0.0",
        ),
    ] {
        let (_, rendered) = diagnostics_of(&source(args));
        assert!(rendered.contains(needle), "{needle}: {rendered}");
    }

    // A pattern is a set member, not a `community` argument, in a test
    // `expect` and in a configured chain reference.
    let file = RpolFile::parse(&source(GOOD)).expect("parses");
    for bad in ["65000:*", "PRIVATE_AS"] {
        let args = format!("exact, pats, 300, {bad}, 2, 192.0.2.9");
        let (diags, rendered) = diagnostics_of(&source(&args));
        assert!(!diags.is_empty(), "{bad}: {rendered}");
        let reference = format!("tiers({args})");
        let resolved = super::parse_call_args(&reference)
            .and_then(|(name, args)| file.resolve_call(name, &args).map(|_| ()));
        assert!(resolved.is_err(), "{bad}");
    }
}

// ─── typed parameters: one name resolution ─────────────────────────

/// Every reviewed source that put a parameter name to a second meaning:
/// the rejection, then the policy around the shape that still compiles.
mod typed_parameter_names {
    use super::super::{CallArg, RpolFile, check_rpol, parse_call_args, run_rpol_tests};
    use super::{SetStore, diagnostics_of};
    use crate::rpol::typeck::{ASPA_MEMBERS, FAMILY_MEMBERS, ROUTE_TYPE_MEMBERS, RPKI_MEMBERS};

    fn passes(source: &str, total: usize) {
        let report = run_rpol_tests(source).unwrap_or_else(|d| panic!("{d:?}"));
        assert_eq!(report.total, total);
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
    }

    /// An enum value cannot name a parameter. Before the reservation, an
    /// `ip` parameter named like the compared member typechecked as the
    /// member and panicked in lowering.
    #[test]
    fn enum_values_are_reserved_parameter_names() {
        for (field, members) in [
            ("rpki", RPKI_MEMBERS),
            ("aspa", ASPA_MEMBERS),
            ("route-type", ROUTE_TYPE_MEMBERS),
            ("family", FAMILY_MEMBERS),
        ] {
            for member in members {
                for ty in ["ip", "u32", "community", "prefix-set"] {
                    let source = format!(
                        "policy p({member}: {ty}) {{ term t {{ if route.{field} == {member} {{ accept }} }} }}"
                    );
                    let (_, rendered) = diagnostics_of(&source);
                    assert!(
                        rendered
                            .contains(&format!("parameter `{member}` has the name of a `route.")),
                        "{source}: {rendered}"
                    );
                }
            }
        }
        // The member itself still compares.
        passes(
            "policy p(a: ip) { term t { if route.rpki == valid && route.next-hop == a { accept } } \
             term rest { reject } }
             test v { route { prefix 192.0.2.0/24; rpki valid; next-hop 192.0.2.1 } \
                 expect p(192.0.2.1) == accept }
             test n { route { prefix 192.0.2.0/24; rpki valid; next-hop 192.0.2.2 } \
                 expect p(192.0.2.1) == reject }",
            2,
        );
    }

    /// `origin` and `path-first` always mean their `prepend as` operands:
    /// a `community` parameter of that name once lowered as an ASN
    /// (65000:100 prepended as 4259840100).
    #[test]
    fn prepend_operand_names_are_reserved() {
        for name in ["origin", "path-first"] {
            for ty in ["community", "u32", "ip"] {
                let (_, rendered) = diagnostics_of(&format!(
                    "policy p({name}: {ty}) {{ term t {{ prepend as {name} 1; accept }} }}"
                ));
                assert!(
                    rendered.contains(&format!(
                        "parameter `{name}` has the name of the `prepend as {name}` operand"
                    )),
                    "{name}: {rendered}"
                );
            }
        }
    }

    /// A well-known community name cannot name a parameter or a set: as an
    /// argument it is always that community. `NO_EXPORT` forwards as the
    /// community through a parameter, and as a literal.
    #[test]
    fn well_known_names_are_reserved_and_forward_as_communities() {
        let (_, rendered) = diagnostics_of(
            "policy p(NO_EXPORT: community) { term t { if route.communities has NO_EXPORT { accept } } }",
        );
        assert!(
            rendered.contains("parameter `NO_EXPORT` has the name of a well-known community"),
            "{rendered}"
        );
        for kind in ["community-set", "prefix-set", "asn-set"] {
            let entry = match kind {
                "community-set" => "65000:1",
                "prefix-set" => "192.0.2.0/24",
                _ => "65000",
            };
            let (_, rendered) = diagnostics_of(&format!("{kind} BLACKHOLE {{ {entry} }}"));
            assert!(
                rendered.contains(&format!(
                    "{kind} `BLACKHOLE` has the name of a well-known community"
                )),
                "{rendered}"
            );
        }
        let (_, rendered) = diagnostics_of("dataset community-set GRACEFUL_SHUTDOWN");
        assert!(
            rendered.contains("dataset `GRACEFUL_SHUTDOWN` has the name of a well-known community"),
            "{rendered}"
        );
        passes(
            "policy inner(t: community) { term x { if route.communities has t { accept } } term rest { reject } }
             policy forward(t: community) { term x { if apply(inner(t)) { accept } } term rest { reject } }
             policy literal { term x { if apply(inner(NO_EXPORT)) { accept } } term rest { reject } }
             test forwarded { route { prefix 192.0.2.0/24; communities [NO_EXPORT] } expect forward(NO_EXPORT) == accept }
             test forwarded-other { route { prefix 192.0.2.0/24; communities [65000:1] } expect forward(NO_EXPORT) == reject }
             test literal-arg { route { prefix 192.0.2.0/24; communities [NO_EXPORT] } expect literal == accept }
             test literal-other { route { prefix 192.0.2.0/24; communities [65000:1] } expect literal == reject }",
            4,
        );
        // An extended well-known community is not a `community` argument.
        let (_, rendered) = diagnostics_of(
            "policy p(t: community) { term x { if route.communities has t { accept } } }
             test x { route { prefix 192.0.2.0/24 } expect p(OV_VALID) == accept }",
        );
        assert!(
            rendered.contains("`OV_VALID` is an extended community"),
            "{rendered}"
        );
    }

    /// Only the alias list is a literal: any other all-caps name is a
    /// parameter, in `has` and in `add community`.
    #[test]
    fn all_caps_parameter_names_resolve_as_parameters() {
        passes(
            "policy p(TAG: community) { term t { if route.communities has TAG { accept } } term rest { reject } }
             policy q(TAG: community) { term t { add community TAG; accept } }
             test hit { route { prefix 192.0.2.0/24; communities [65000:7] } expect p(65000:7) == accept }
             test miss { route { prefix 192.0.2.0/24; communities [65000:8] } expect p(65000:7) == reject }
             test added { route { prefix 192.0.2.0/24 } expect q(65000:7) == accept with community 65000:7 }",
            3,
        );
    }

    /// A `let` shadows an outer parameter of any type at `add community`,
    /// as it does in value positions.
    #[test]
    fn let_shadows_typed_parameters_in_community_actions() {
        passes(
            "policy c(x: community) { term t { let x = 7; add community x; accept } }
             policy i(x: ip) { term t { let x = 65000; add community x; set med x; accept } }
             test community { route { prefix 192.0.2.0/24 } expect c(65000:1) == accept with community 0:7 }
             test ip { route { prefix 192.0.2.0/24 } expect i(192.0.2.1) == accept with community 0:65000, med 65000 }",
            2,
        );
    }

    /// The `&[u32]` compile APIs check their arguments like a chain
    /// reference: no silent prepend count of 1 for 300, and an error, not
    /// a panic, for a parameter of another type.
    #[test]
    fn u32_compile_apis_check_arguments() {
        let file = RpolFile::parse("policy cnt(n: u32) { term t { prepend as 65000 n; accept } }")
            .expect("clean");
        let error = file
            .compile_policy("cnt", &[300], &mut SetStore::new())
            .unwrap_err();
        assert!(error.contains("prepend count 300 out of range"), "{error}");
        assert!(
            file.compile_policy("cnt", &[3], &mut SetStore::new())
                .is_ok()
        );
        let error = file
            .compile_policy("cnt", &[], &mut SetStore::new())
            .unwrap_err();
        assert!(error.contains("takes 1 parameter(s), 0 given"), "{error}");
        let error = file
            .compile_policy("missing", &[], &mut SetStore::new())
            .unwrap_err();
        assert!(error.contains("is not defined"), "{error}");

        let typed = RpolFile::parse(
            "prefix-set cust { 192.0.2.0/24 } policy ps(s: prefix-set) { term t { if route.prefix in s { accept } } }",
        )
        .expect("clean");
        let error = typed
            .compile_policy("ps", &[5], &mut SetStore::new())
            .unwrap_err();
        assert!(error.contains("is not a prefix-set"), "{error}");
    }

    /// A parameter passed on through `apply` is checked against the uses
    /// it reaches there: the prepend count, the prepend ASN and the next
    /// hop.
    #[test]
    fn apply_arguments_inherit_value_ranges() {
        let source = |args: &str| {
            format!(
                "policy inner(n: u32, a: u32, h: ip) {{ term t {{ prepend as a n; set next-hop h; accept }} }}
                 policy outer(m: u32, b: u32, g: ip) {{ term t {{ if apply(inner(m, b, g)) {{ accept }} }} }}
                 test x {{ route {{ prefix 192.0.2.0/24 }} expect outer({args}) == accept }}"
            )
        };
        assert_eq!(check_rpol(&source("3, 65001, 192.0.2.1")).diagnostics.0, []);
        for (args, needle) in [
            ("300, 65001, 192.0.2.1", "prepend count 300 out of range"),
            ("3, 0, 192.0.2.1", "AS 0 cannot be prepended (RFC 7607)"),
            ("3, 65001, 224.0.0.1", "invalid next hop 224.0.0.1"),
        ] {
            let (_, rendered) = diagnostics_of(&source(args));
            assert!(rendered.contains(needle), "{args}: {rendered}");
        }
    }

    /// A parameter used as a `prepend` ASN rejects AS 0 in a test `expect`
    /// and through `resolve_call`, before any chain is built.
    #[test]
    fn prepend_asn_parameter_rejects_as_zero() {
        let policy = "policy p(a: u32) { term t { prepend as a 1; accept } }";
        let (_, rendered) = diagnostics_of(&format!(
            "{policy} test x {{ route {{ prefix 192.0.2.0/24 }} expect p(0) == accept }}"
        ));
        assert!(
            rendered.contains("AS 0 cannot be prepended (RFC 7607) for parameter `a`"),
            "{rendered}"
        );
        let file = RpolFile::parse(policy).expect("clean");
        let error = file.resolve_call("p", &[CallArg::Int(0)]).unwrap_err();
        assert!(error.contains("AS 0 cannot be prepended"), "{error}");
        assert!(file.resolve_call("p", &[CallArg::Int(65001)]).is_ok());
    }

    /// Call-form arguments read exactly as the language does, so a set
    /// name may start with `_`.
    #[test]
    fn call_form_arguments_follow_the_language_lexer() {
        assert_eq!(
            parse_call_args("p(_cust, NO_EXPORT, 65000:1, 2001:db8::1, 7)").unwrap(),
            (
                "p",
                vec![
                    CallArg::Name("_cust".to_string()),
                    CallArg::Community(0xFFFF_FF01),
                    CallArg::Community((65000 << 16) | 1),
                    CallArg::Ip("2001:db8::1".parse().unwrap()),
                    CallArg::Int(7),
                ]
            )
        );
        for bad in ["p(a b)", "p(65000:*)", "p(OV_VALID)", "p(-x)"] {
            assert!(parse_call_args(bad).is_err(), "{bad}");
        }
        let source = "prefix-set _cust { 192.0.2.0/24 }
                      policy p(s: prefix-set) { term t { if route.prefix in s { accept } } term rest { reject } }
                      test x { route { prefix 192.0.2.0/24 } expect p(_cust) == accept }";
        passes(source, 1);
        let file = RpolFile::parse(source).expect("clean");
        let (name, args) = parse_call_args("p(_cust)").unwrap();
        assert!(file.resolve_call(name, &args).is_ok());
    }

    /// The set-argument diagnostic uses the right article.
    #[test]
    fn unknown_set_argument_names_its_kind() {
        let file = RpolFile::parse(
            "policy p(a: asn-set) { term t { if route.origin-as in a { accept } } }",
        )
        .expect("clean");
        let error = file
            .resolve_call("p", &[CallArg::Name("nope".to_string())])
            .unwrap_err();
        assert!(
            error.contains("(name an asn-set or an asn-set dataset)"),
            "{error}"
        );
    }
}

// ─── typed parameters: round-2 regressions ─────────────────────────

mod typed_parameter_round_two {
    use super::super::run_rpol_tests;
    use super::diagnostics_of;

    fn passes(source: &str, total: usize) {
        let report = run_rpol_tests(source).unwrap_or_else(|d| panic!("{d:?}"));
        assert_eq!(report.total, total);
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
    }

    /// A set argument keeps the kind of its parameter: a `community-set`
    /// parameter probes the community-set, for a binding and for a
    /// `community` parameter, and an `asn-set` parameter the asn-set. (Sets
    /// of different kinds can no longer share a name, LAN-2803, and a u32
    /// value probes no community-set, LAN-2794.)
    #[test]
    fn set_arguments_keep_their_parameter_kind() {
        passes(
            "asn-set origins { 65000 }
             community-set tags { 65000:1 }
             policy binding(s: community-set) {
                 term t { for c in route.communities { if c in s { reject } } }
             }
             policy constant(s: community-set, x: community) {
                 term t { if x in s { reject } }
             }
             policy asn(s: asn-set, x: u32) {
                 term t { if x in s { reject } }
             }
             test community-binding {
                 route { prefix 192.0.2.0/24; communities [65000:1] }
                 expect binding(tags) == reject
             }
             test asn-value-binding {
                 route { prefix 192.0.2.0/24; communities [0:65000] }
                 expect binding(tags) == accept
             }
             test community-constant {
                 route { prefix 192.0.2.0/24 }
                 expect constant(tags, 65000:1) == reject
             }
             test asn-value-constant {
                 route { prefix 192.0.2.0/24 }
                 expect constant(tags, 0:65000) == accept
             }
             test asn-kind {
                 route { prefix 192.0.2.0/24 }
                 expect asn(origins, 65000) == reject
             }",
            5,
        );
    }

    /// A `u32` parameter in `add`/`remove community` is the community with
    /// that value.
    #[test]
    fn u32_parameters_add_and_remove_communities() {
        passes(
            "policy plus(x: u32) { term t { add community x; accept } }
             policy minus(x: u32) { term t { remove community x; accept } }
             test added { route { prefix 192.0.2.0/24 } expect plus(7) == accept with community 0:7 }
             test removed {
                 route { prefix 192.0.2.0/24; communities [0:7, 0:8] }
                 expect minus(7) == accept with removes community 0:7, not removed community 0:8
             }",
            2,
        );
    }

    /// A `community-set` parameter stands for its argument in `remove
    /// community in` / `not in`, as in every other set position.
    #[test]
    fn set_parameters_in_remove_by_membership() {
        passes(
            "community-set scrub { 65000:* }
             community-set keep { 64496:1 }
             policy strip(s: community-set) { term t { remove community in s; accept } }
             policy only(s: community-set) { term t { remove community not in s; accept } }
             test strip-scrub {
                 route { prefix 192.0.2.0/24; communities [65000:1, 64496:1] }
                 expect strip(scrub) == accept with removes community 65000:1,
                     not removed community 64496:1
             }
             test keep-only {
                 route { prefix 192.0.2.0/24; communities [65000:1, 64496:1] }
                 expect only(keep) == accept with removes community 65000:1,
                     not removed community 64496:1
             }",
            2,
        );
        // The parameter must be a community-set, and a reserved name is no
        // set: `NO_EXPORT` here is an unknown community-set.
        let (_, rendered) =
            diagnostics_of("policy p(s: prefix-set) { term t { remove community in s; accept } }");
        assert!(
            rendered
                .contains("parameter `s` is a prefix-set, but this probe needs `community-set`"),
            "{rendered}"
        );
        // A dataset can be the set of a removal, through an argument or
        // passed on through `apply`; its members are known only at runtime.
        for expect in [
            "strip(live) == accept with removes community 65000:1, not removed community 64496:1",
            "outer(live) == accept",
        ] {
            let source = format!(
                "dataset community-set live
                 policy strip(s: community-set) {{ term t {{ remove community in s; accept }} }}
                 policy outer(z: community-set) {{ term t {{ if apply(strip(z)) {{ accept }} }} }}
                 test x {{
                     dataset live {{ 65000:1 }}
                     route {{ prefix 192.0.2.0/24; communities [65000:1, 64496:1] }}
                     expect {expect}
                 }}"
            );
            let report = run_rpol_tests(&source).expect("compiles");
            assert!(report.all_passed(), "{expect}: {:#?}", report.failures);
        }
        let (_, rendered) =
            diagnostics_of("policy p { term t { remove community in NO_EXPORT; accept } }");
        assert!(rendered.contains("NO_EXPORT"), "{rendered}");
        let (_, rendered) = diagnostics_of(
            "policy p(BLACKHOLE: community-set) { term t { remove community in BLACKHOLE; accept } }",
        );
        assert!(
            rendered.contains("parameter `BLACKHOLE` has the name of a well-known community"),
            "{rendered}"
        );
    }

    /// The value-use analysis behind argument checks stays shallow over a
    /// long `apply` chain: validating a literal argument on a small stack
    /// reports the depth error instead of overflowing.
    #[test]
    fn deep_apply_chain_checks_arguments_on_a_small_stack() {
        use std::fmt::Write as _;
        const DEPTH: usize = 5_000;
        let mut source = String::new();
        for level in 0..DEPTH {
            writeln!(
                source,
                "policy p{level} {{ term t {{ if apply(p{}) {{ accept }} }} }}",
                level + 1
            )
            .unwrap();
        }
        writeln!(source, "policy p{DEPTH} {{ term t {{ accept }} }}").unwrap();
        source.push_str(
            "policy w(n: u32) { term t { prepend as 65000 n; if apply(p0) { accept } } }
             test x { route { prefix 192.0.2.0/24 } expect w(1) == accept }\n",
        );
        let rendered = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || diagnostics_of(&source).1)
            .unwrap()
            .join()
            .expect("validation finishes on a 1 MiB stack");
        assert!(
            rendered.contains("composition depth limit"),
            "{}",
            &rendered[..rendered.len().min(400)]
        );
    }
}

// ─── typed parameters: round-3 regressions ─────────────────────────

mod typed_parameter_round_three {
    use super::super::{CallArg, RpolFile, check_rpol};
    use super::diagnostics_of;

    /// The check diagnostics of `source`, rendered (empty when clean).
    fn check(source: &str) -> String {
        let report = check_rpol(source);
        report
            .diagnostics
            .0
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    const SETS: &str = "community-set std { 65000:1 }
                        community-set big { 65000:1:1 }
                        community-set rt { RT:65000:1 }
                        community-set ov { OV_VALID }
                        community-set mixed { 65000:1, 65000:1:1, RT:65000:1 }";

    /// A removal set reached through a parameter gets the member checks a
    /// named set gets, for every kind and both forms, directly and
    /// forwarded through `apply`. Before, `remove large-community not in s`
    /// with `s` bound to a standard-only set stripped every large
    /// community, while naming that set directly was rejected.
    #[test]
    fn parameter_removal_sets_get_the_named_set_checks() {
        let mut compared = 0;
        for kind in ["community", "large-community", "ext-community"] {
            for form in ["in", "not in"] {
                for set in ["std", "big", "rt", "ov", "mixed"] {
                    let direct = check(&format!(
                        "{SETS}\npolicy p {{ term t {{ remove {kind} {form} {set}; accept }} }}"
                    ))
                    .is_empty();
                    let body = format!("remove {kind} {form} s; accept");
                    let template = format!(
                        "{SETS}
                         policy p(s: community-set) {{ term t {{ {body} }} }}
                         policy outer(z: community-set) {{ term t {{ if apply(p(z)) {{ accept }} }} }}"
                    );
                    for call in [format!("p({set})"), format!("outer({set})")] {
                        let source = format!(
                            "{template}
                             test x {{ route {{ prefix 192.0.2.0/24 }} expect {call} == accept }}"
                        );
                        let rendered = check(&source);
                        assert_eq!(
                            rendered.is_empty(),
                            direct,
                            "remove {kind} {form}: {call} vs naming `{set}`: {rendered}"
                        );
                        compared += 1;
                    }
                    let file = RpolFile::parse(&template).expect("the template checks clean");
                    assert_eq!(
                        file.resolve_call("p", &[CallArg::Name(set.to_string())])
                            .is_ok(),
                        direct,
                        "remove {kind} {form}: resolve_call p({set})"
                    );
                }
            }
        }
        assert_eq!(compared, 60);
        let (_, rendered) = diagnostics_of(&format!(
            "{SETS}
             policy p(s: community-set) {{ term t {{ remove large-community not in s; accept }} }}
             test x {{ route {{ prefix 192.0.2.0/24 }} expect p(std) == accept }}"
        ));
        assert!(
            rendered.contains(
                "has a standard-community member, but `remove large-community not in` reads only \
                 large-community values"
            ),
            "{rendered}"
        );
    }

    /// A well-known community name cannot reach a position that would
    /// read it as a community alias before the caller's scope: no
    /// parameter can take one, in any type. (Copilot review, first round,
    /// "resolve community aliases after checking caller scope".)
    #[test]
    fn caller_scope_never_holds_an_alias_name() {
        for alias in [
            "NO_EXPORT",
            "NO_ADVERTISE",
            "NO_EXPORT_SUBCONFED",
            "BLACKHOLE",
            "GRACEFUL_SHUTDOWN",
            "OV_VALID",
            "OV_NOT_FOUND",
            "OV_INVALID",
        ] {
            for ty in [
                "community",
                "u32",
                "community-set",
                "prefix-set",
                "asn-set",
                "ip",
            ] {
                let (_, rendered) = diagnostics_of(&format!(
                    "policy inner(t: {ty}) {{ term t {{ accept }} }}
                     policy outer({alias}: {ty}) {{ term t {{ if apply(inner({alias})) {{ accept }} }} }}"
                ));
                assert!(
                    rendered.contains(&format!(
                        "parameter `{alias}` has the name of a well-known community"
                    )),
                    "{alias}: {ty}: {rendered}"
                );
            }
        }
    }
}

mod done {
    use super::*;
    use crate::{NamedPolicy, PolicyChain, explain_chain_statements};

    const PROGRAM: &str = "
        policy leaf(n: u32) {
            default-action reject
            term finish { if route.med == n { set med route.origin-as; done } }
            term back { accept }
        }
        policy middle { term m { add community 65000:1; apply leaf(7); reject } }
        policy outer { term o { set local-pref 300; apply middle; reject } }
        policy flat {
            term o { set local-pref 300; add community 65000:1 }
            term finish { if route.med == 7 { set med route.origin-as; accept } }
            term rest { reject }
        }
        policy veto { term guard { reject } }
        test finish {
            route { prefix 192.0.2.0/24; med 7; as-path \"64500\" }
            expect outer == accept with only local-pref 300, community 65000:1, med 64500
            expect flat == accept with only local-pref 300, community 65000:1, med 64500
            expect chain [outer, veto] == reject
        }";

    fn chain(file: &RpolFile, names: &[&str]) -> PolicyChain {
        let mut store = SetStore::new();
        PolicyChain::from_named(
            names
                .iter()
                .map(|name| {
                    let compiled = file.compile_policy(name, &[], &mut store).unwrap();
                    NamedPolicy::from_rpol((*name).into(), Arc::new(compiled))
                })
                .collect(),
        )
    }

    #[test]
    fn nested_done_matches_handwritten_member_in_every_walk() {
        let file = RpolFile::parse(PROGRAM).unwrap();
        let (report, coverage) = file.run_tests_with_coverage();
        assert!(report.all_passed(), "{:?}", report.failures);
        let leaf = coverage.policies.iter().find(|p| p.name == "leaf").unwrap();
        assert_eq!(leaf.terms[0].matched, 2);
        assert_eq!(leaf.terms[1].evaluated, 0);
        for veto in [false, true] {
            let nested = chain(&file, if veto { &["outer", "veto"] } else { &["outer"] });
            let flat = chain(&file, if veto { &["flat", "veto"] } else { &["flat"] });
            for (med, origin_asn) in [(7, Some(64500)), (8, None), (7, None)] {
                let ctx = RouteContext {
                    med: Some(med),
                    origin_asn,
                    ..absent_ctx()
                };
                let (expected, fuel) = flat.compiled().evaluate_measuring_fuel(&ctx);
                let ir = nested.compiled();
                assert_eq!(ir.evaluate_measuring_fuel(&ctx), (expected.clone(), fuel));
                assert_eq!(nested.evaluate(&ctx), expected);
                let (result, attribution) = nested.evaluate_with_attribution(&ctx);
                assert_eq!(result, expected);
                assert_eq!(
                    attribution.eval_error.is_some(),
                    med == 7 && origin_asn.is_none()
                );
                assert_eq!(ir.evaluate_with_deny_attribution(&ctx).0, expected);
                let [frame] = crate::PinnedFrame::pin_all([ir]);
                assert_eq!(ir.evaluate_pinned(&ctx, &frame), expected);
                let mut hits = ir.zero_term_hits();
                assert_eq!(ir.evaluate_recording_hits(&ctx, &mut hits), expected);
                assert_eq!(
                    ir.evaluate_recording_coverage(
                        &ctx,
                        &mut ir.zero_term_hits(),
                        &mut ir.zero_term_hits()
                    ),
                    expected
                );
                let trace = explain_chain_statements(Some(&nested), &ctx);
                assert_eq!(trace.action, expected.action);
                if origin_asn.is_some() {
                    let step = &trace.steps[0];
                    assert!(
                        step.term_name
                            .as_ref()
                            .unwrap()
                            .ends_with("/leaf(7):finish")
                    );
                    assert!(
                        step.term_traces
                            .iter()
                            .any(|line| line.contains("done [matched]"))
                    );
                    assert_eq!(trace.steps.len(), 1 + usize::from(veto));
                }
            }
        }
    }

    #[test]
    fn done_leaves_both_callee_and_caller_loops_with_staged_writes() {
        let file = RpolFile::parse(
            "
            asn-set pair { 1, 2 }
            policy child { term scan { for a in pair {
                if a == 2 { set med a; done }
                set local-pref 99
            } reject } }
            policy parent { term scan { for b in pair { apply child; reject } reject } }
            policy flat { term scan { for b in pair { for a in pair {
                if a == 2 { set med a; accept }
                set local-pref 99
            } reject } reject } }",
        )
        .unwrap();
        let parent = chain(&file, &["parent"]);
        let ctx = absent_ctx();
        let (result, fuel) = parent.compiled().evaluate_measuring_fuel(&ctx);
        assert_eq!(fuel, 3);
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(result.modifications.set_local_pref, Some(99));
        assert_eq!(result.modifications.set_med, Some(2));
        assert_eq!(
            chain(&file, &["flat"])
                .compiled()
                .evaluate_measuring_fuel(&ctx),
            (result.clone(), fuel)
        );
        assert_eq!(
            parent
                .compiled()
                .evaluate_recording_hits(&ctx, &mut parent.compiled().zero_term_hits()),
            result
        );
        let trace = explain_chain_statements(Some(&parent), &ctx);
        assert_eq!(trace.action, result.action);
        assert!(
            trace.steps[0]
                .term_traces
                .iter()
                .any(|line| line.contains("loop done at iteration 1"))
        );
    }

    #[test]
    fn done_is_contextual_and_terminal_but_never_a_predicate_result() {
        let source = "policy done(done: u32) { term done { set med done done } }
            policy use-it { term t { apply done(42) reject } }";
        let formatted = super::super::format_rpol(source).unwrap();
        assert!(formatted.contains("set med done\n"), "{formatted}");
        assert!(formatted.contains("apply done(42)"), "{formatted}");
        assert_eq!(super::super::format_rpol(&formatted).unwrap(), formatted);
        assert_eq!(compile_ok(source), compile_ok(&formatted));
        for body in [
            "done; reject",
            "if route.med == 7 { done; accept }",
            "for c in route.communities { done; break }",
        ] {
            let (_, error) = diagnostics_of(&format!("policy p {{ term t {{ {body} }} }}"));
            assert!(error.contains("unreachable"), "{error}");
        }
        let (_, error) = diagnostics_of(
            "policy target { term t { if route.med == 1 { done } } }
            policy p { term t { if apply(target) { accept } } }",
        );
        assert!(
            error.contains("contains `done`") && error.contains("use `accept`"),
            "{error}"
        );
        let file = RpolFile::parse("policy p { term t { done } term never { reject } }").unwrap();
        assert!(
            file.run_tests_with_coverage()
                .1
                .lints
                .iter()
                .any(|l| l.kind == super::super::LintKind::UnreachableTerm
                    && l.message.contains("never"))
        );
    }
}

// ─── `apply p(args)` as a statement ────────────────────────────────

mod callable_policies {
    use super::super::run_rpol_tests;
    use super::diagnostics_of;

    fn passes(source: &str, total: usize) {
        let report = run_rpol_tests(source).unwrap_or_else(|d| panic!("{d:?}"));
        assert_eq!(report.total, total, "test count");
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
    }

    /// A callee `reject` denies, its `accept` returns so the caller's
    /// later statements and terms run, and fall-through applies its
    /// `default-action`.
    #[test]
    fn callee_verdicts_reject_return_and_fall_through() {
        passes(
            "policy guard {
                 term bad { if route.med >= 100 { reject } }
                 term good { if route.med >= 50 { set local-pref 300; accept } }
                 term tag { add community 65000:1 }
             }
             policy strict {
                 default-action reject
                 term ok { if route.med <= 10 { accept } }
             }
             policy caller {
                 term t { apply guard; set med 7 }
                 term rest { add community 65000:2; accept }
             }
             policy strict-caller { term t { apply strict; accept } }
             test denied { route { prefix 192.0.2.0/24; med 150 } expect caller == reject }
             test returned {
                 route { prefix 192.0.2.0/24; med 60 }
                 expect caller == accept with local-pref 300, med 7, community 65000:2,
                     without community 65000:1
             }
             test fell-through {
                 route { prefix 192.0.2.0/24; med 20 }
                 expect caller == accept with med 7, community 65000:1, community 65000:2
             }
             test default-reject { route { prefix 192.0.2.0/24; med 20 } expect strict-caller == reject }
             test default-pass { route { prefix 192.0.2.0/24; med 5 } expect strict-caller == accept }",
            5,
        );
    }

    /// Both `apply` forms check arguments against typed parameters alike: a
    /// standard community, an asn-set and the caller's own parameters pass;
    /// a large community, a community-set or a loop's ASN binding does not.
    #[test]
    fn both_apply_forms_check_typed_arguments_alike() {
        let lib = "asn-set peers { 64500 }
            community-set marks { 65000:9 }
            policy lib(c: community, s: asn-set, n: u32) {
                term t { if route.origin-as in s { set med n; add community c } }
            }";
        let compile = |source: &str| {
            super::super::compile_rpol(source, &mut crate::sets::SetStore::new())
                .map(|_| ())
                .map_err(|d| d.0.into_iter().map(|d| d.message).collect::<Vec<_>>())
        };
        for (args, ok) in [
            ("65000:1, peers, 5", true),
            ("c, s, 5", true),
            ("65000:1:1, peers, 5", false),
            ("65000:1, marks, 5", false),
            ("x, peers, 5", false),
        ] {
            let statement = compile(&format!(
                "{lib}\npolicy caller(c: community, s: asn-set) {{ term t {{ for x in peers {{ apply lib({args}) }} accept }} }}"
            ));
            let predicate = compile(&format!(
                "{lib}\npolicy caller(c: community, s: asn-set) {{ term t {{ for x in peers {{ if apply(lib({args})) {{ accept }} }} }} }}"
            ));
            assert_eq!(statement.is_ok(), ok, "{args}: {statement:?}");
            assert_eq!(statement, predicate, "{args}");
        }
    }

    /// Prepends keep statement order across a call boundary: each later
    /// prepend goes to the left, whether the caller's or the callee's, and
    /// a computed operand takes its place in the sequence.
    #[test]
    fn prepends_accumulate_in_statement_order_across_a_call() {
        passes(
            r#"policy lib(n: u32) { term t { prepend as 65002 n; accept } term never { prepend as 65009 1 } }
             policy wrap { term t { prepend as 65001 1; apply lib(2); prepend as 65003 1; accept } }
             policy by-peer { term t { prepend as peer 1 } }
             policy computed { term t { prepend as 65000 1; apply by-peer; prepend as 65004 1; accept } }
             test order {
                 route { prefix 192.0.2.0/24; as-path "65010" }
                 expect wrap == accept with only prepend "65003 65002 65002 65001"
             }
             test computed-operand {
                 route { prefix 192.0.2.0/24; as-path "65010" }
                 peer { asn 65010 }
                 expect computed == accept with only prepend "65004 65010 65000"
             }"#,
            2,
        );
    }

    /// The static prepend cap counts a call's callee with the call's
    /// arguments: at compile time for literal arguments (a forwarded
    /// parameter counts 1), and again at instantiation with the argument.
    #[test]
    fn the_prepend_cap_counts_called_policies() {
        let lib = "policy big(n: u32) { term t { prepend as 65000 n } }";
        let compiles = |policy: &str| {
            super::super::compile_rpol(
                &format!("{lib}\n{policy}"),
                &mut crate::sets::SetStore::new(),
            )
            .is_ok()
        };
        assert!(compiles(
            "policy at { term t { apply big(200); apply big(55); accept } }"
        ));
        let (_, rendered) = diagnostics_of(&format!(
            "{lib}\npolicy over {{ term t {{ apply big(200); apply big(56); accept }} }}"
        ));
        assert!(
            rendered.contains("policy `over` can prepend 256 ASNs to one route; at most 255 fit"),
            "{rendered}"
        );
        let file = super::super::RpolFile::parse(&format!(
            "{lib}\npolicy fwd(m: u32) {{ term t {{ apply big(m); apply big(200); accept }} }}"
        ))
        .expect("compiles: m counts 1");
        let mut store = crate::sets::SetStore::new();
        assert!(file.compile_policy("fwd", &[55], &mut store).is_ok());
        let error = file
            .compile_policy("fwd", &[56], &mut store)
            .expect_err("256 ASNs");
        assert!(
            error.contains("policy \"fwd\" can prepend 256 ASNs to one route; at most 255 fit"),
            "{error}"
        );
    }

    /// Community operations keep statement order across a call boundary:
    /// whichever of the caller's and the callee's operations on a value
    /// runs later wins, whether the callee returns or falls through.
    #[test]
    fn community_statement_order_spans_the_call() {
        passes(
            "policy scrub { term t { remove community 65000:1; accept } }
             policy tag { term t { add community 65000:1 } }
             policy add-then-call { term t { add community 65000:1; apply scrub; accept } }
             policy call-then-add { term t { apply scrub; add community 65000:1; accept } }
             policy remove-then-call { term t { remove community 65000:1; apply tag; accept } }
             test callee-removes-later {
                 route { prefix 192.0.2.0/24 }
                 expect add-then-call == accept with without community 65000:1
             }
             test caller-adds-later {
                 route { prefix 192.0.2.0/24; communities [65000:1] }
                 expect call-then-add == accept with community 65000:1
             }
             test fall-through-adds-later {
                 route { prefix 192.0.2.0/24; communities [65000:1] }
                 expect remove-then-call == accept with community 65000:1
             }",
            3,
        );
    }

    /// Callee writes reach the outcome, a later caller write overrides
    /// them, and every condition reads the route as received.
    #[test]
    fn callee_writes_stage_and_conditions_read_the_original_route() {
        passes(
            "policy setter { term t { set med 500; set local-pref 200 } }
             policy caller {
                 term t {
                     apply setter
                     if route.med >= 400 { set local-pref 999 }
                     set med 42
                     accept
                 }
             }
             test original-med {
                 route { prefix 192.0.2.0/24; med 10 }
                 expect caller == accept with med 42, local-pref 200
             }",
            1,
        );
    }

    /// A returning callee term's guard reads a binding whose slot a later
    /// callee term reuses; a later `reject` must still fire for a route
    /// that does not return, across terms and across sibling `if` scopes.
    #[test]
    fn a_later_binding_cannot_flip_an_earlier_return() {
        passes(
            "policy lib {
                 term first { let x = route.med + 1; if x >= 100 { accept } }
                 term second { let y = 1000; if y >= 1 { set local-pref 5 } }
                 term siblings {
                     if route.local-pref >= 1 { let a = route.med; if a >= 200 { accept } }
                     else { let b = 7; set med b }
                 }
                 term last { if route.med <= 50 { reject } }
             }
             policy caller { term t { apply lib; accept } }
             test returns { route { prefix 192.0.2.0/24; med 150 } expect caller == accept }
             test rejects { route { prefix 192.0.2.0/24; med 20 } expect caller == reject }",
            2,
        );
    }

    /// Nested calls, a call inside an `else if` branch, an `accept` inside
    /// a callee loop, and a call inside a caller loop.
    #[test]
    fn nested_calls_branches_and_loops() {
        passes(
            "community-set marks { 65000:9 }
             policy inner { term t { if route.med >= 10 { set local-pref 10; accept } } term u { set local-pref 1 } }
             policy middle { term t { apply inner; add community 65000:5 } }
             policy finder {
                 term t { for c in route.communities { if c in marks { set med 99; accept } } }
                 term none { set med 1 }
             }
             policy branchy {
                 term t {
                     if route.med >= 1000 { reject }
                     else if route.med >= 10 { apply inner }
                     else if route.med >= 5 { set local-pref 55 }
                     accept
                 }
             }
             policy looper {
                 term t { for c in route.communities { apply tagger } accept }
             }
             policy tagger { term t { add community 65000:7 } }
             test nested { route { prefix 192.0.2.0/24; med 20 } expect middle == accept with local-pref 10, community 65000:5 }
             test found {
                 route { prefix 192.0.2.0/24; communities [65000:9] }
                 expect finder == accept with med 99
             }
             test not-found { route { prefix 192.0.2.0/24; communities [65000:8] } expect finder == accept with med 1 }
             test branch-returned {
                 route { prefix 192.0.2.0/24; med 20 }
                 expect branchy == accept with local-pref 10
             }
             test loop-call {
                 route { prefix 192.0.2.0/24; communities [65000:1, 65000:2] }
                 expect looper == accept with community 65000:7
             }",
            5,
        );
    }

    /// Cycles through statement calls, and through a statement call and a
    /// predicate, are rejected; a policy with an `apply` statement is not
    /// a predicate target; `apply(...)` in statement position is a
    /// condition, not a call.
    #[test]
    fn composition_rules() {
        let (_, rendered) =
            diagnostics_of("policy a { term t { apply b } } policy b { term t { apply a } }");
        assert!(rendered.contains("`apply` cycle"), "{rendered}");
        let (_, rendered) = diagnostics_of(
            "policy a { term t { apply b } } policy b { term t { if apply(a) { accept } } }",
        );
        assert!(rendered.contains("`apply` cycle"), "{rendered}");
        let (_, rendered) = diagnostics_of(
            "policy lib { term t { accept } } policy runs { term t { apply lib } }
             policy test-it { term t { if apply(runs) { accept } } }",
        );
        assert!(rendered.contains("it runs another policy"), "{rendered}");
        let (_, rendered) =
            diagnostics_of("policy lib { term t { accept } } policy p { term t { apply(lib) } }");
        assert!(
            rendered.contains("is a condition, not a statement"),
            "{rendered}"
        );
    }
}

mod callable_policies_bounds {
    use std::fmt::Write as _;

    use super::super::{RpolFile, run_rpol_tests};
    use super::{SetStore, compile_ok, diagnostics_of};

    /// Statement calls nest under the same depth cap as `apply(...)`.
    #[test]
    fn call_chains_share_the_depth_cap() {
        let chain = |links: usize| {
            let mut source = String::from("policy p0 { term t { set med 1 } }\n");
            for level in 1..=links {
                writeln!(
                    source,
                    "policy p{level} {{ term t {{ apply p{} }} }}",
                    level - 1
                )
                .unwrap();
            }
            source
        };
        compile_ok(&chain(8));
        let (_, rendered) = diagnostics_of(&chain(9));
        assert!(rendered.contains("nests policies more than"), "{rendered}");
    }

    /// A callee's bindings take frame slots above the caller's live ones
    /// and the return flag. The callee here needs 240 slots (four nested
    /// scopes of 60), so with the flag a caller fits 15 live bindings of
    /// its own in the 256-slot frame, and not 16.
    #[test]
    fn call_frames_count_against_the_caller_frame() {
        let lets = |prefix: &str, count: usize| {
            (0..count).fold(String::new(), |mut out, n| {
                writeln!(out, "let {prefix}{n} = {n}").unwrap();
                out
            })
        };
        let mut body = String::from("set med 1");
        for level in 0..4 {
            body = format!(
                "if route.med >= {level} {{ {} {body} }}",
                lets(&format!("l{level}v"), 60)
            );
        }
        let source = |live: usize| {
            format!(
                "policy lib {{ term t {{ {body} }} }}
                 policy caller {{ term t {{ {} apply lib; accept }} }}",
                lets("c", live)
            )
        };
        compile_ok(&source(15));
        let (_, rendered) = diagnostics_of(&source(16));
        assert!(rendered.contains("needs 257 binding slots"), "{rendered}");
    }

    /// A callee reading `peer.*` makes its caller's chain need peer
    /// context, which takes the caller's peers out of update-group
    /// sharing.
    #[test]
    fn peer_context_propagates_through_a_call() {
        let file = RpolFile::parse(
            "policy by-peer { term t { if peer.asn == 65001 { set med 5 } } }
             policy caller { term t { apply by-peer; accept } }
             policy plain { term t { set med 5; accept } }",
        )
        .expect("clean");
        let caller = file
            .compile_policy("caller", &[], &mut SetStore::new())
            .unwrap();
        let plain = file
            .compile_policy("plain", &[], &mut SetStore::new())
            .unwrap();
        assert!(caller.requires_peer_context());
        assert!(!plain.requires_peer_context());
    }

    /// A parameterized callee is instantiated per call site, and an
    /// argument it uses as a prepend count is range-checked at the call.
    #[test]
    fn parameterized_callees_instantiate_per_call() {
        let report = run_rpol_tests(
            "policy tag(c: community, n: u32) { term t { add community c; prepend as 65000 n } }
             policy caller(m: u32) {
                 term t { apply tag(65000:1, 2); apply tag(65000:2, m); accept }
             }
             test both {
                 route { prefix 192.0.2.0/24 }
                 expect caller(3) == accept with community 65000:1, community 65000:2,
                     prepend as 65000 5
             }",
        )
        .unwrap_or_else(|d| panic!("{d:?}"));
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        let (_, rendered) = diagnostics_of(
            "policy tag(n: u32) { term t { prepend as 65000 n } }
             policy caller(m: u32) { term t { apply tag(m); accept } }
             test x { route { prefix 192.0.2.0/24 } expect caller(300) == accept }",
        );
        assert!(
            rendered.contains("prepend count 300 out of range"),
            "{rendered}"
        );
    }
}

/// `apply` statements format canonically and idempotently, in term, `if`
/// and loop bodies.
#[test]
fn call_statements_format_canonically() {
    let source = "policy lib(n: u32) { term t { set med n } }
policy p { term t { apply   lib( 5 ) ;if route.med >= 1 { apply lib(2) } for c in route.communities { apply lib(3) } accept } }";
    let formatted = super::format_rpol(source).expect("formats");
    assert!(formatted.contains("        apply lib(5);\n"), "{formatted}");
    assert!(
        formatted.contains("if route.med >= 1 { apply lib(2) }"),
        "{formatted}"
    );
    assert_eq!(super::format_rpol(&formatted).unwrap(), formatted);
    assert_eq!(compile_ok(source), compile_ok(&formatted));
}

mod callable_policies_naming {
    use std::sync::Arc;

    use rustbgpd_wire::RpkiValidation;

    use super::super::RpolFile;
    use super::{SetStore, compile_ok, route_ctx, v4};
    use crate::engine::PolicyAction;

    const SOURCE: &str = "policy lib {
        term bad { if route.med >= 100 { reject } }
        term good { if route.med >= 50 { set local-pref 300; accept } }
        term tag { add community 65000:1 }
    }
    policy strict { default-action reject term ok { if route.med <= 10 { accept } } }
    policy middle { term t { apply lib; set med 2 } }
    policy caller { term t { apply lib; apply strict; accept } }
    policy outer { term o { apply middle; accept } }
    policy wrapper(n: u32) { term w { apply tagger(n); accept } }
    policy tagger(m: u32) { term s { set med m } }
    test hit { route { prefix 192.0.2.0/24; med 60 } expect caller == reject }
    test nested { route { prefix 192.0.2.0/24; med 20 } expect outer == accept }";

    fn names(policy: &str) -> Vec<String> {
        let chain = compile_ok(SOURCE);
        chain
            .policies
            .iter()
            .find(|p| p.name.as_deref() == Some(policy))
            .unwrap()
            .terms
            .iter()
            .map(|t| t.name.clone().unwrap_or_default())
            .collect()
    }

    /// Inlined terms are named under the call statement,
    /// `<term>.<statement>.<k>/<call>:<callee-term>`, with the flag's own
    /// terms as `:#enter`, `:#return` and `:#default`, and nested calls
    /// compose.
    #[test]
    fn inlined_terms_are_named_under_the_call() {
        assert_eq!(
            names("caller"),
            [
                "t.1.1/lib:#enter",
                "t.1.2/lib:bad",
                "t.1.3/lib:good",
                "t.1.4/lib:good:#return",
                "t.1.5/lib:tag",
                "t.2.1/strict:#enter",
                "t.2.2/strict:ok",
                "t.2.3/strict:ok:#return",
                "t.2.4/strict:#default",
                "t",
            ]
        );
        assert_eq!(
            names("outer"),
            [
                "o.1.1/middle:#enter",
                "o.1.2/middle:t.1.1/lib:#enter",
                "o.1.3/middle:t.1.2/lib:bad",
                "o.1.4/middle:t.1.3/lib:good",
                "o.1.5/middle:t.1.4/lib:good:#return",
                "o.1.6/middle:t.1.5/lib:tag",
                "o.1.7/middle:t",
                "o",
            ]
        );
    }

    /// Explain names the deciding inlined term under its call.
    #[test]
    fn explain_names_inlined_terms() {
        let file = RpolFile::parse(SOURCE).expect("clean");
        let compiled = file
            .compile_policy("caller", &[], &mut SetStore::new())
            .unwrap();
        let chain = crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
            "caller".into(),
            Arc::new(compiled),
        )]);
        let mut ctx = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);
        ctx.med = Some(150);
        let trace = crate::explain_chain_statements(Some(&chain), &ctx);
        assert_eq!(trace.action, PolicyAction::Deny);
        let names: Vec<_> = trace
            .steps
            .iter()
            .filter_map(|s| s.term_name.clone())
            .collect();
        assert!(names.iter().any(|n| n == "t.1.2/lib:bad"), "{names:?}");
        // The return flag is bookkeeping: no trace line binds it.
        let lines: Vec<&String> = trace.steps.iter().flat_map(|s| &s.term_traces).collect();
        assert_ne!(lines.len(), 0);
        assert!(
            !lines.iter().any(|line| line.contains("let #return")),
            "{lines:#?}"
        );
    }

    /// In-language coverage credits the called policy's source terms.
    #[test]
    fn coverage_credits_the_callee_terms() {
        let file = RpolFile::parse(SOURCE).expect("clean");
        let (report, coverage) = file.run_tests_with_coverage();
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        let lib = coverage.policies.iter().find(|p| p.name == "lib").unwrap();
        let term = |name: &str| {
            let term = lib.terms.iter().find(|t| t.name == name).unwrap();
            (term.evaluated, term.matched)
        };
        // Both routes reach `bad` and `good`; only `hit` (MED 60) matches
        // `good` and returns there, so only `nested` (MED 20, through
        // `middle`) reaches the unconditional `tag`.
        assert_eq!(term("bad"), (2, 0), "{lib:#?}");
        assert_eq!(term("good"), (2, 1), "{lib:#?}");
        assert_eq!(term("tag"), (1, 1), "{lib:#?}");
    }
}

/// A policy that holds an `apply` statement, at any depth, cannot be an
/// `apply(...)` target: a predicate must not have side effects, and the
/// called policy's writes would be one.
#[test]
fn a_policy_with_an_apply_statement_is_not_a_predicate_target() {
    for body in [
        "apply lib",
        "if route.med >= 1 { apply lib }",
        "for c in route.communities { apply lib }",
    ] {
        let (diags, rendered) = diagnostics_of(&format!(
            "policy lib {{ term t {{ set med 1 }} }}
             policy runs {{ term t {{ {body} }} }}
             policy asks {{ term t {{ if apply(runs) {{ accept }} }} }}"
        ));
        // A loop is a predicate-target error of its own as well.
        let calls = diags
            .0
            .iter()
            .filter(|d| d.message.contains("it runs another policy"))
            .count();
        assert_eq!(calls, 1, "{body}: {rendered}");
        assert!(
            rendered.contains("cannot `apply(...)` policy `runs`: it runs another policy"),
            "{body}: {rendered}"
        );
        assert!(
            rendered.contains("first `apply` statement is here"),
            "{body}: {rendered}"
        );
    }
    // The called policy itself stays a valid predicate target.
    compile_ok(
        "policy lib { term t { if route.med >= 5 { accept } } term r { reject } }
         policy runs { term t { apply lib } }
         policy asks { term t { if apply(lib) { accept } } }",
    );
}

mod callable_policies_lowering {
    use super::super::run_rpol_tests;

    fn passes(source: &str, total: usize) {
        let report = run_rpol_tests(source).unwrap_or_else(|d| panic!("{d:?}"));
        assert_eq!(report.total, total, "test count");
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
    }

    /// An `accept` inside a callee loop leaves the loop at once: no later
    /// body term of that iteration and no later iteration runs.
    #[test]
    fn a_return_inside_a_loop_leaves_the_loop() {
        passes(
            "community-set marks { 65000:9 }
             asn-set few { 1 }
             policy finder {
                 term t {
                     for c in route.communities {
                         for x in few { if c in marks { set med 99; accept } }
                         if c in marks { set med 98; accept }
                         set med 5
                     }
                 }
                 term none { set med 1 }
             }
             policy flat-finder {
                 term t { for c in route.communities { if c in marks { set med 98; accept } set med 5 } }
             }
             policy caller { term t { apply finder; accept } }
             policy flat-caller { term t { apply flat-finder; accept } }
             test flat-return {
                 route { prefix 192.0.2.0/24; communities [65000:9, 65000:1] }
                 expect flat-caller == accept with med 98
             }
             test first-iteration {
                 route { prefix 192.0.2.0/24; communities [65000:9, 65000:1] }
                 expect caller == accept with med 99
             }
             test no-mark {
                 route { prefix 192.0.2.0/24; communities [65000:1] }
                 expect caller == accept with med 1
             }",
            3,
        );
    }

    /// A callee's bindings sit above the caller's live bindings: a caller
    /// `let` read after the call keeps its value.
    #[test]
    fn callee_bindings_do_not_clobber_the_caller() {
        passes(
            "policy lib { term t { let y = 99; set local-pref y } }
             policy caller { term t { let x = 5; apply lib; set med x; accept } }
             test kept {
                 route { prefix 192.0.2.0/24 }
                 expect caller == accept with med 5, local-pref 99
             }",
            1,
        );
    }

    /// The size budget charges every call site the callee's nodes, plus
    /// the call-site path and the flag check on each inlined term, plus the
    /// entry, return and fall-through terms. The longest caller that fits
    /// is pinned for a deciding, a returning, a nested and a parameterized
    /// callee.
    #[test]
    fn call_sites_charge_the_inlined_size() {
        let longest = |callee: &str, call: &str| {
            let fits = |calls: usize| {
                let body = vec![call; calls].join("; ");
                diagnostics_of_ok(&format!(
                    "{callee}\npolicy caller {{ term t {{ {body}; accept }} }}"
                ))
            };
            let (mut lo, mut hi) = (1usize, 20_000usize);
            assert!(fits(lo), "{callee}: one call fits");
            assert!(!fits(hi), "{callee}: {hi} calls do not fit");
            while hi - lo > 1 {
                let mid = usize::midpoint(lo, hi);
                if fits(mid) { lo = mid } else { hi = mid }
            }
            lo
        };
        let deciding = "policy lib { term a { if route.med >= 9 { reject } } term b { if route.med >= 5 { accept } } }";
        let nested = "policy lib { term a { if route.med >= 9 { reject } } term b { if route.med >= 5 { accept } } }
                      policy mid { term m { apply lib; set med 1 } }";
        let typed =
            "policy lib(n: u32) { term a { if route.med >= n { reject } } term b { set med n } }";
        let looped = "community-set marks { 65000:9 }
                      policy lib { term a { for c in route.communities { if c in marks { accept } } } }";
        let got = [
            longest(deciding, "apply lib"),
            longest(nested, "apply mid"),
            longest(typed, "apply lib(3)"),
            longest(looped, "apply lib"),
        ];
        assert_eq!(got, EXPECTED_LONGEST, "pinned call-site size charges");
    }

    /// The longest caller per callee shape in [`call_sites_charge_the_inlined_size`].
    /// With 100,000 nodes: the deciding callee costs 28 nodes a call (its
    /// two 4-node guards, then five terms at 4 nodes each: the two callee
    /// terms, one return, the entry and the fall-through), so 3,571 calls
    /// fit with the caller's own `accept`. A nested call is charged for every
    /// term it emits, and a callee returning from inside a loop for the flag
    /// terms its loop gains, run up to the loop bound.
    const EXPECTED_LONGEST: [usize; 4] = [3571, 1538, 4761, 10];

    fn diagnostics_of_ok(source: &str) -> bool {
        let mut store = crate::sets::SetStore::new();
        super::super::compile_rpol(source, &mut store).is_ok()
    }
}

mod callable_policies_review_one {
    use super::super::{RpolFile, run_rpol_tests};
    use super::{SetStore, compile_ok, diagnostics_of};

    fn passes(source: &str, total: usize) {
        let report = run_rpol_tests(source).unwrap_or_else(|d| panic!("{d:?}"));
        assert_eq!(report.total, total, "test count");
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
    }

    fn coverage_of(report: &super::super::CoverageReport, policy: &str, term: &str) -> (u64, u64) {
        let policy = report.policies.iter().find(|p| p.name == policy).unwrap();
        let term = policy.terms.iter().find(|t| t.name == term).unwrap();
        (term.evaluated, term.matched)
    }

    /// A callee with 10,000 modify-only terms is attributed in linear
    /// probes, not a fresh scan of the callee's terms per inlined term.
    #[test]
    fn call_attribution_lookups_stay_linear_in_callee_terms() {
        use std::fmt::Write as _;
        const TERMS: usize = 10_000;
        let mut source = String::from("policy lib {\n");
        for k in 0..TERMS {
            writeln!(source, "term t{k} {{ set med {} }}", k % 100).unwrap();
        }
        source.push_str(
            "}\npolicy caller { term t { apply lib; accept } }\n\
             test one { route { prefix 192.0.2.0/24 } expect caller == accept }\n",
        );
        let file = RpolFile::parse(&source).expect("clean rpol");
        super::super::coverage::reset_credit_term_probes();
        let (report, cov) = file.run_tests_with_coverage();
        assert!(report.all_passed(), "{:?}", report.failures);
        let lib = cov
            .policies
            .iter()
            .find(|policy| policy.name == "lib")
            .unwrap();
        assert_eq!(lib.status.label(), "tested");
        assert_eq!(lib.terms.len(), TERMS);
        assert!(
            lib.terms
                .iter()
                .all(|term| term.evaluated == 1 && term.matched == 1),
            "every callee term must be credited by the walk"
        );
        let probes = super::super::coverage::credit_term_probes();
        assert!(
            probes >= TERMS,
            "every inlined term needs at least one name lookup ({probes})"
        );
        assert!(
            probes <= 2 * cov.terms_total(),
            "attribution probes {probes} for {} source terms",
            cov.terms_total()
        );
    }

    /// A call whose callee emits no term of its own still names the
    /// caller's term, so the caller keeps its coverage.
    #[test]
    fn a_lone_call_keeps_the_caller_attribution() {
        let source = "policy empty { }
            policy caller { term t { apply empty } term u { if route.med >= 5 { accept } } }
            test x { route { prefix 192.0.2.0/24; med 9 } expect caller == accept }";
        let file = RpolFile::parse(source).expect("clean");
        let (report, coverage) = file.run_tests_with_coverage();
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        assert_eq!(coverage_of(&coverage, "caller", "t"), (1, 1));
        assert_eq!(coverage_of(&coverage, "caller", "u"), (1, 1));
        let chain = compile_ok(source);
        let caller = chain
            .policies
            .iter()
            .find(|p| p.name.as_deref() == Some("caller"))
            .unwrap();
        assert_eq!(
            caller.terms[0].name.as_deref(),
            Some("t/empty:#enter"),
            "{:?}",
            caller
                .terms
                .iter()
                .map(|t| t.name.clone())
                .collect::<Vec<_>>()
        );
    }

    /// Callee terms named like the flag's own terms keep their coverage:
    /// the flag terms use a name no source term can take.
    #[test]
    fn callee_terms_named_enter_and_default_keep_their_coverage() {
        let source =
            "policy lib { term enter { set med 1 } term default { if route.med >= 5 { accept } } }
            policy caller { term t { apply lib; accept } }
            test x { route { prefix 192.0.2.0/24; med 9 } expect caller == accept }";
        let file = RpolFile::parse(source).expect("clean");
        let (report, coverage) = file.run_tests_with_coverage();
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        assert_eq!(coverage_of(&coverage, "lib", "enter"), (1, 1));
        assert_eq!(coverage_of(&coverage, "lib", "default"), (1, 1));
    }

    /// After the callee returns, its later terms are not reached, and
    /// a binding behind only the flag check is unconditional.
    #[test]
    fn coverage_stops_at_a_return() {
        let source = "policy lib {
                term a { if route.med >= 5 { accept } }
                term never { set med 5 }
                term guarded { if route.med >= 1 { set local-pref 1 } }
            }
            policy binds { term b { let x = 1; set med x } term c { if route.med >= 100 { reject } } }
            policy caller { term t { apply lib; apply binds; accept } }
            test returns { route { prefix 192.0.2.0/24; med 9 } expect caller == accept }
            test falls { route { prefix 192.0.2.0/24; med 2 } expect caller == accept }";
        let file = RpolFile::parse(source).expect("clean");
        let (report, coverage) = file.run_tests_with_coverage();
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        // `a` is reached by both routes and matched by one.
        assert_eq!(coverage_of(&coverage, "lib", "a"), (2, 1));
        // `never` and `guarded` run only when `a` did not return.
        assert_eq!(coverage_of(&coverage, "lib", "never"), (1, 1));
        assert_eq!(coverage_of(&coverage, "lib", "guarded"), (1, 1));
        // `b` is unconditional; `c` is reached twice and never matches.
        assert_eq!(coverage_of(&coverage, "binds", "b"), (2, 2));
        assert_eq!(coverage_of(&coverage, "binds", "c"), (2, 0));
    }

    /// Each call specializes the callee, so matching is decided per call:
    /// a guard that folds to `true` for one argument matches even when
    /// another call's specialization keeps it conditional and misses.
    #[test]
    fn coverage_decides_matching_per_call() {
        let source = "asn-set one { 1 }
            policy lib(n: u32) { term a { if n in one { set med 1 } } }
            policy caller { term t { apply lib(1); apply lib(2); accept } }
            test both { route { prefix 192.0.2.0/24 } expect caller == accept with med 1 }";
        let file = RpolFile::parse(source).expect("clean");
        let (report, coverage) = file.run_tests_with_coverage();
        assert_eq!(report.total, 1);
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        assert_eq!(coverage_of(&coverage, "lib", "a"), (1, 1));
    }

    /// A return from inside a callee loop leaves a `#return` marker after
    /// the loop, so the callee's later terms are not reached after it.
    #[test]
    fn coverage_stops_at_a_return_inside_a_loop() {
        let source = "community-set marks { 65000:9 }
            policy lib {
                term a { for c in route.communities { if c in marks { set local-pref 7; accept } } }
                term never { set med 5 }
            }
            policy caller { term t { apply lib; accept } }
            test returns {
                route { prefix 192.0.2.0/24; communities [65000:9] }
                expect caller == accept with local-pref 7, without med
            }";
        let file = RpolFile::parse(source).expect("clean");
        let (report, coverage) = file.run_tests_with_coverage();
        assert_eq!(report.total, 1);
        assert!(report.failures.is_empty(), "{:#?}", report.failures);
        assert_eq!(coverage_of(&coverage, "lib", "a"), (1, 1));
        assert_eq!(coverage_of(&coverage, "lib", "never"), (0, 0));
    }

    /// The flag is cleared on every call: two calls in sequence, a call
    /// in each branch of a loop body, and a flag slot an earlier term's
    /// binding left non-zero.
    #[test]
    fn the_flag_is_cleared_on_every_call() {
        passes(
            "community-set marks { 65000:9 }
             policy lib(n: u32) { term a { if route.med >= n { accept } } term b { add community 65000:5 } }
             policy twice { term t { apply lib(10); apply lib(50); accept } }
             policy looped {
                 term t {
                     for c in route.communities {
                         if c in marks { apply lib(10) } else { apply lib(50) }
                     }
                     accept
                 }
             }
             policy stale { term s { let z = 7; set local-pref z } term t { apply lib(50); accept } }
             test sequence {
                 route { prefix 192.0.2.0/24; med 20 }
                 expect twice == accept with community 65000:5
             }
             test loop-branches {
                 route { prefix 192.0.2.0/24; med 20; communities [65000:9, 65000:1] }
                 expect looped == accept with community 65000:5
             }
             test stale-slot {
                 route { prefix 192.0.2.0/24; med 20 }
                 expect stale == accept with local-pref 7, community 65000:5
             }",
            3,
        );
    }

    /// A `let` named like a parameter cannot be a call argument: the
    /// binding would win, and a binding is not a compile-time value.
    #[test]
    fn a_shadowing_let_cannot_be_an_argument() {
        for call in ["apply lib(n); accept", "if apply(lib(n)) { accept }"] {
            let (_, rendered) = diagnostics_of(&format!(
                "policy lib(n: u32) {{ default-action reject term t {{ if route.med == n {{ accept }} }} }}
                 policy caller(n: u32) {{ term t {{ let n = 7; {call} }} }}"
            ));
            assert!(
                rendered.contains("`n` is a `let` binding"),
                "{call}: {rendered}"
            );
        }
        let _ = SetStore::new();
    }
}

mod callable_policies_nested_cost {
    use std::cell::Cell;
    use std::fmt::Write as _;

    use super::super::compile_rpol;
    use super::{SetStore, compile_ok};
    use crate::ir::{CompiledChain, MatchExpr, Term};

    /// Guard nodes of policy `name`, value operands included, at every
    /// loop depth.
    fn guard_nodes(chain: &CompiledChain, name: &str) -> u64 {
        let n = Cell::new(0u64);
        let policy = chain
            .policies
            .iter()
            .find(|p| p.name.as_deref() == Some(name))
            .unwrap();
        for term in &policy.terms {
            term.any_term(&|t: &Term| {
                t.guard.any_node(&|g| {
                    n.set(n.get() + 1);
                    if let MatchExpr::ValueCmp(node) = g {
                        node.lhs.any_node(&|_| {
                            n.set(n.get() + 1);
                            false
                        });
                        node.rhs.any_node(&|_| {
                            n.set(n.get() + 1);
                            false
                        });
                    }
                    false
                });
                false
            });
        }
        n.get()
    }

    /// `levels` policies, each calling the next under a `guard`-conjunct
    /// condition, over a callee of `inner` modify-only terms; `top` calls
    /// the chain once, or once per route community.
    fn nested(levels: usize, guard: usize, inner: usize, looped: bool) -> String {
        let mut s = String::from("policy p0 {\n");
        for k in 0..inner {
            writeln!(
                s,
                "term t{k} {{ if route.med == {k} {{ set local-pref {k} }} }}"
            )
            .unwrap();
        }
        s.push_str("}\n");
        let condition = (0..guard)
            .map(|k| format!("route.local-pref != {}", 100_000 + k))
            .collect::<Vec<_>>()
            .join(" && ");
        for level in 1..=levels {
            writeln!(
                s,
                "policy p{level} {{ term t {{ if {condition} {{ apply p{} }} }} }}",
                level - 1
            )
            .unwrap();
        }
        if looped {
            writeln!(
                s,
                "policy top {{ term t {{ for c in route.communities {{ apply p{levels} }} accept }} }}"
            )
            .unwrap();
        } else {
            writeln!(s, "policy top {{ term t {{ apply p{levels}; accept }} }}").unwrap();
        }
        s
    }

    fn compiles(source: &str) -> bool {
        compile_rpol(source, &mut SetStore::new()).is_ok()
    }

    /// The largest inner callee the chain accepts.
    fn largest_accepted(levels: usize, guard: usize, looped: bool) -> usize {
        let (mut lo, mut hi) = (0usize, 2_000usize);
        while hi - lo > 1 {
            let mid = usize::midpoint(lo, hi);
            if compiles(&nested(levels, guard, mid, looped)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Every IR term a nested call emits carries every enclosing call-site
    /// path and flag check, and the size budget charges them all: at the
    /// largest accepted callee, the lowered guards stay within the
    /// 100,000-node budget. Counting a nested call as one term let a
    /// three-level chain compile to several times the budget.
    #[test]
    fn nested_calls_stay_within_the_size_budget() {
        for (levels, guard) in [(1, 20), (3, 20), (7, 20)] {
            let inner = largest_accepted(levels, guard, false);
            assert!(inner > 0, "levels={levels}: something fits");
            let chain = compile_ok(&nested(levels, guard, inner, false));
            let nodes = guard_nodes(&chain, "top");
            assert!(
                nodes <= 100_000,
                "levels={levels} guard={guard} inner={inner}: {nodes} guard nodes"
            );
        }
    }

    /// A return inside a loop over a one-entry set lowers to the same flag
    /// terms as any loop return, so the budget charges them by where the
    /// `accept` sits, not by the loop's iteration bound: at the largest
    /// accepted caller, the lowered guards stay within 100,000 nodes.
    #[test]
    fn a_return_in_a_singleton_loop_is_charged() {
        let body = (0..10)
            .map(|k| format!("if x == {} {{ accept }}", 64_500 + k))
            .collect::<Vec<_>>()
            .join(" ");
        let callee = format!(
            "asn-set one {{ 64500 }}\npolicy lib {{ term a {{ for x in one {{ {body} }} }} }}"
        );
        let source = |calls: usize| {
            format!(
                "{callee}\npolicy top {{ term t {{ {}; accept }} }}",
                vec!["apply lib"; calls].join("; ")
            )
        };
        let (mut lo, mut hi) = (1usize, 20_000usize);
        assert!(compiles(&source(lo)), "one call fits");
        assert!(!compiles(&source(hi)), "{hi} calls do not fit");
        while hi - lo > 1 {
            let mid = usize::midpoint(lo, hi);
            if compiles(&source(mid)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let nodes = guard_nodes(&compile_ok(&source(lo)), "top");
        assert!(nodes <= 100_000, "{lo} calls: {nodes} guard nodes");
    }

    /// Inside a loop the same terms run once per iteration (up to 4,096),
    /// and the evaluation budget charges that: at the largest accepted
    /// callee, guard nodes × 4,096 stay within 1,000,000 steps.
    #[test]
    fn nested_calls_in_a_loop_stay_within_the_step_budget() {
        for (levels, guard) in [(1, 2), (3, 2), (3, 8)] {
            let inner = largest_accepted(levels, guard, true);
            if inner == 0 {
                continue;
            }
            let chain = compile_ok(&nested(levels, guard, inner, true));
            let steps = guard_nodes(&chain, "top") * 4_096;
            assert!(
                steps <= 1_000_000,
                "levels={levels} guard={guard} inner={inner}: {steps} steps"
            );
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// LAN-2803: one set namespace across kinds
// ─────────────────────────────────────────────────────────────────────

/// An asn-set and a community-set may not share a name: `c in shared`
/// cannot tell which to probe, and lowering used to take the asn-set, so a
/// route carrying `65000:1` passed and one carrying `0:65000` was rejected.
/// The collision is a compile error naming both definitions, for a loop
/// binding, a `let` binding of a constant and a prefix-set alike.
#[test]
fn sets_of_every_kind_share_one_namespace() {
    for source in [
        "asn-set shared { 65000 } community-set shared { 65000:1 } \
         policy p { term t { for c in route.communities { if c in shared { reject } } accept } }",
        "community-set shared { 65000:1 } asn-set shared { 65000 } \
         policy p { term t { let x = 65000; if x in shared { reject } accept } }",
        "prefix-set shared { 192.0.2.0/24 } asn-set shared { 65000 } \
         policy p { term t { if route.origin-as in shared { reject } accept } }",
    ] {
        let (_, rendered) = diagnostics_of(source);
        assert!(
            rendered.contains("collides with the"),
            "{source}: {rendered}"
        );
        assert!(rendered.contains("of the same name"), "{rendered}");
        assert!(rendered.contains("defined here"), "names both: {rendered}");
        assert_eq!(
            rendered.matches("collides with the").count(),
            1,
            "{rendered}"
        );
    }
    // Distinct names compile; a same-kind duplicate keeps its own error.
    compile_ok(
        "asn-set origins { 65000 } community-set tags { 65000:1 } \
         policy p { term t { for c in route.communities { if c in tags { reject } } accept } }",
    );
    let (_, rendered) =
        diagnostics_of("asn-set a { 1 } asn-set a { 2 } policy p { term t { accept } }");
    assert!(rendered.contains("duplicate asn-set `a`"), "{rendered}");
}

// ─────────────────────────────────────────────────────────────────────
// LAN-2794: community kinds
// ─────────────────────────────────────────────────────────────────────

mod community_kinds {
    use super::super::{format_rpol, run_rpol_tests};
    use super::{compile_ok, diagnostics_of};
    use crate::ir::{CommunityAttribute, DatasetId, DatasetProbe, MatchExpr};

    fn passes(source: &str, total: usize) {
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, total, "{source}");
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    /// A kind-specific probe reads only its own kind. A named set member of
    /// another kind is a compile error pointing at `route.any-community`;
    /// before, `route.large-communities in tags` with `tags { 65000:1 }`
    /// matched a route's standard community 65000:1.
    #[test]
    fn kind_specific_probes_reject_members_of_another_kind() {
        for (probe, set, member) in [
            ("route.large-communities", "65000:1", "standard"),
            ("route.communities", "65000:1:1", "large"),
            ("route.ext-communities", "65000:1", "standard"),
            ("route.communities", "RT:65000:1", "extended"),
        ] {
            let (_, rendered) = diagnostics_of(&format!(
                "community-set tags {{ {set} }} \
                 policy p {{ term t {{ if {probe} in tags {{ reject }} accept }} }}"
            ));
            assert!(
                rendered.contains(&format!("has a {member} member"))
                    || rendered.contains(&format!("has an {member} member")),
                "{probe} in {{ {set} }}: {rendered}"
            );
            assert!(
                rendered.contains("route.any-community in tags"),
                "{rendered}"
            );
        }
        for (probe, set) in [
            ("route.communities", "65000:1, 64496:*"),
            ("route.large-communities", "65000:1:1, 64496:*:*"),
            ("route.ext-communities", "RT:65000:1, RO:64496:*"),
            ("route.any-community", "65000:1, 65000:1:1, RT:65000:1"),
        ] {
            compile_ok(&format!(
                "community-set tags {{ {set} }} \
                 policy p {{ term t {{ if {probe} in tags {{ reject }} accept }} }}"
            ));
        }
    }

    /// Datasets and set parameters are known only at runtime, so a
    /// kind-specific probe filters by kind there: a standard member never
    /// matches a large-community probe, and `route.any-community` matches
    /// each kind against its own members.
    #[test]
    fn datasets_and_parameters_filter_by_kind_at_runtime() {
        passes(
            r"
dataset community-set tags
community-set mixed { 65000:1, 65000:1:1 }
policy large { term t { if route.large-communities in tags { reject } } term rest { accept } }
policy any { term t { if route.any-community in tags { reject } } term rest { accept } }
policy by-param(s: community-set) {
    term t { if route.large-communities in s { reject } } term rest { accept }
}
test standard-member-misses-the-large-probe {
    dataset tags { 65000:1 }
    route { prefix 192.0.2.0/24; communities [65000:1] }
    expect large == accept
}
test large-member-hits-the-large-probe {
    dataset tags { 65000:1:1 }
    route { prefix 192.0.2.0/24; large-communities [65000:1:1] }
    expect large == reject
}
test any-reads-every-kind {
    dataset tags { 65000:1 }
    route { prefix 192.0.2.0/24; communities [65000:1] }
    expect any == reject
}
test parameter-filters-by-kind {
    route { prefix 192.0.2.0/24; communities [65000:1] }
    expect by-param(mixed) == accept
}
test parameter-hits-its-kind {
    route { prefix 192.0.2.0/24; large-communities [65000:1:1] }
    expect by-param(mixed) == reject
}
",
            5,
        );
        // A kind-filtered dataset probe scans the route's list of its kind:
        // the community tier, like the named-set and any-kind probes.
        for probe in [
            DatasetProbe::Community,
            DatasetProbe::CommunityKind(CommunityAttribute::Large),
        ] {
            let id = DatasetId(0);
            assert_eq!(MatchExpr::InDataset { probe, id }.cost_class(), 3);
        }
    }

    /// The ticket's repros: an AS-path loop variable is an ASN and a
    /// `route.communities` loop variable a community, so neither probes the
    /// other's set or takes the other's action, and a `let` keeps its
    /// initializer's type. Before, ASN 64500 matched the community 0:64500.
    #[test]
    fn values_probe_and_act_on_their_own_kind() {
        let sets = "asn-set origins { 64500 } community-set tags { 0:64500 }";
        for (body, message) in [
            (
                "for a in route.as-path { if a in tags { reject } }",
                "`a` is an ASN, but `tags` is a community-set",
            ),
            (
                "for a in route.as-path { remove community a }",
                "`a` is an ASN, not a community",
            ),
            (
                "for c in route.communities { if c in origins { reject } }",
                "`c` is a community, but `origins` is an asn-set",
            ),
            (
                "let o = route.origin-as; if o in tags { reject }",
                "`o` is an ASN, but `tags` is a community-set",
            ),
            (
                "let m = route.med; if m in tags { reject }",
                "`m` is a u32 value, but `tags` is a community-set",
            ),
            (
                "let o = route.origin-as; let p = o + 1; set med p",
                "arithmetic takes u32 values, but this is an ASN",
            ),
            (
                "for c in route.communities { if c + 1 == 2 { reject } }",
                "arithmetic takes u32 values, but this is a community",
            ),
            (
                "for c in route.communities { set med c }",
                "`set` takes a u32 value or an ASN, but this is a community",
            ),
        ] {
            let (_, rendered) = diagnostics_of(&format!(
                "{sets} policy p {{ term t {{ {body}; accept }} }}"
            ));
            assert!(rendered.contains(message), "{body}: {rendered}");
        }
        passes(
            r#"
asn-set origins { 64500 }
community-set tags { 0:64500 }
policy p {
    term asns { for a in route.as-path { if a in origins { set med 1 } } }
    term communities { for c in route.communities { if c in tags { remove community c } } }
    term whole { if route.origin-as == 64500 { set local-pref route.origin-as } }
    term rest { accept }
}
test kinds-stay-apart {
    route { prefix 192.0.2.0/24; as-path "65010 64500"; communities [0:64500] }
    expect p == accept with med 1, local-pref 64500, removes community 0:64500
}
test digits-never-cross {
    route { prefix 192.0.2.0/24; as-path "65010 64501"; communities [0:64500] }
    expect p == accept with without med, removes community 0:64500
}
"#,
            2,
        );
    }

    /// An ASN orders against an integer literal or u32 parameter, the only
    /// spelling of a private-range check now that ASNs take no arithmetic;
    /// two ASNs compare by `==`/`!=`, and an ASN never meets a runtime u32
    /// or a community.
    #[test]
    fn asns_order_against_constants_only() {
        passes(
            r#"
policy private(lo: u32) {
    term t { if route.origin-as >= lo && route.origin-as <= 65534 { reject } }
    term rest { accept }
}
policy same { term t { let a = peer.asn; if route.origin-as == a { reject } } term rest { accept } }
test below { route { prefix 192.0.2.0/24; as-path "64511" } expect private(64512) == accept }
test low-edge { route { prefix 192.0.2.0/24; as-path "64512" } expect private(64512) == reject }
test high-edge { route { prefix 192.0.2.0/24; as-path "65534" } expect private(64512) == reject }
test above { route { prefix 192.0.2.0/24; as-path "65535" } expect private(64512) == accept }
test no-origin { route { prefix 192.0.2.0/24 } expect private(64512) == accept }
"#,
            5,
        );
        for (guard, message) in [
            (
                "let m = route.med; if route.origin-as >= m { reject }",
                "an ASN compared with a u32 value",
            ),
            (
                "if route.origin-as + 0 >= 64512 { reject }",
                "arithmetic takes u32 values, but this is an ASN",
            ),
            (
                "let a = route.origin-as; if peer.asn >= a { reject }",
                "two ASNs compare with `==` and `!=` only",
            ),
            (
                "for c in route.communities { if c >= 65000:1 { reject } }",
                "communities compare with `==` and `!=` only",
            ),
            (
                "for c in route.communities { let o = route.origin-as; if c == o { reject } }",
                "an ASN and a community never compare equal",
            ),
        ] {
            let (_, rendered) =
                diagnostics_of(&format!("policy p {{ term t {{ {guard}; accept }} }}"));
            assert!(rendered.contains(message), "{guard}: {rendered}");
        }
        // A constant u32 still stands for a community in an action.
        compile_ok(
            "policy p(x: u32) { term t { let c = 1; add community c; remove community x; accept } }",
        );
    }

    /// `remove any-community in S` removes the members of every kind; the
    /// kind-specific removals reject a member of another kind, and
    /// `any-community` takes no value, wildcard or `not in` set.
    #[test]
    fn any_community_removes_a_mixed_set() {
        passes(
            r"
community-set twins { 65000:666, 65000:666:0, RT:65000:666 }
policy scrub { term t { remove any-community in twins; accept } }
test removes-every-kind {
    route {
        prefix 192.0.2.0/24
        communities [65000:666, 65000:1]
        large-communities [65000:666:0]
        ext-communities [RT:65000:666]
    }
    expect scrub == accept with only removes community 65000:666,
        removes large-community 65000:666:0, removes ext-community RT:65000:666,
        not removed community 65000:1
}
policy tag-then-scrub {
    term t { add large-community 65000:666:0; add community 65000:2; remove any-community in twins; accept }
}
test scrub-cancels-earlier-additions-of-every-kind {
    route { prefix 192.0.2.0/24 }
    expect tag-then-scrub == accept with only community 65000:2
}
",
            2,
        );
        let (_, rendered) = diagnostics_of(
            "community-set twins { 65000:666, 65000:666:0 } \
             policy p { term t { remove community in twins; accept } }",
        );
        assert!(
            rendered.contains("has a large-community member")
                && rendered.contains("write `remove any-community in twins`"),
            "{rendered}"
        );
        // An allow-list is per kind: `any-community` would reverse it.
        let (_, rendered) = diagnostics_of(
            "community-set twins { 65000:666, 65000:666:0 } \
             policy p { term t { remove community not in twins; accept } }",
        );
        assert!(
            rendered.contains("split `twins` by kind and keep `remove community not in`"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("write `remove any-community in twins`"),
            "{rendered}"
        );
        for bad in [
            "remove any-community not in twins",
            "add any-community in twins",
            "remove any-community 65000:666",
            "remove any-community *",
        ] {
            let (_, rendered) = diagnostics_of(&format!(
                "community-set twins {{ 65000:666, 65000:666:0 }} \
                 policy p {{ term t {{ {bad}; accept }} }}"
            ));
            assert!(!rendered.is_empty(), "{bad}");
        }
        let source = "community-set twins {65000:666,65000:666:0}\npolicy p {term t {if route.any-community in twins {remove any-community in twins} accept}}\n";
        let formatted = format_rpol(source).expect("formats");
        assert!(
            formatted.contains("if route.any-community in twins")
                && formatted.contains("remove any-community in twins"),
            "{formatted}"
        );
        assert_eq!(format_rpol(&formatted).expect("reformats"), formatted);
    }

    /// A standard community literal is a community wherever it appears, so
    /// it never meets an ASN, an integer or arithmetic; before, it was a raw
    /// u32 there and `a == 0:64500` matched ASN 64500. Every repro is
    /// checked before the assertion, so a red proof lists each one that
    /// compiles.
    #[test]
    fn community_literals_are_communities() {
        let policy = |body: &str| {
            format!(
                "asn-set origins {{ 64500 }} community-set tags {{ 0:64500 }} \
                 policy p {{ term t {{ {body}; accept }} }}"
            )
        };
        let crossings: Vec<_> = [
            (
                policy("for a in route.as-path { if a == 0:64500 { reject } }"),
                "an ASN compared with a community",
            ),
            (
                policy("let x = 0:64500; if x in origins { reject }"),
                "`x` is a community, but `origins` is an asn-set",
            ),
            (
                policy("let x = 0:64500; for a in route.as-path { if a == x { reject } }"),
                "an ASN compared with a community",
            ),
            (
                policy("set med 65000:1 + 1"),
                "arithmetic takes u32 values, but this is a community",
            ),
            (
                policy("for c in route.communities { if c == 4259840001 { reject } }"),
                "a community compared with a u32 value",
            ),
            (
                policy("if route.origin-as == (0:64500) { reject }"),
                "an ASN compared with a community",
            ),
            (
                "fn tag(x: u32) -> u32 { 65000:1 } \
                 policy p { term t { set med tag(1); accept } }"
                    .to_string(),
                "a function body takes u32 values, but this is a community",
            ),
        ]
        .into_iter()
        .filter(|(source, message)| {
            crate::rpol::compile_rpol(source, &mut crate::sets::SetStore::new())
                .err()
                .is_none_or(|diags| !diags.render("test.rpol", source, false).contains(message))
        })
        .collect();
        assert!(
            crossings.is_empty(),
            "these are not rejected: {crossings:#?}"
        );
        // A `let` keeps the literal's type: it probes and matches as one.
        passes(
            r"
community-set tags { 65000:1 }
policy p {
    term t {
        let x = 65000:1;
        if x in tags { add community 65000:2 }
        for c in route.communities { if c == x { remove community c } }
        accept
    }
}
test literal-binding-is-a-community {
    route { prefix 192.0.2.0/24; communities [65000:1, 65000:3] }
    expect p == accept with community 65000:2, removes community 65000:1,
        not removed community 65000:3
}
",
            1,
        );
    }

    /// A `community` parameter is a community value: it binds, compares with
    /// another community and acts, and never meets a number or an ASN.
    #[test]
    fn community_parameters_are_community_values() {
        passes(
            r"
policy scrub(tag: community) {
    term t {
        let mine = tag;
        for c in route.communities { if c == tag { remove community c } }
        if mine == 65000:1 { set local-pref 50 }
        accept
    }
}
test removes-the-tag {
    route { prefix 192.0.2.0/24; communities [65000:1, 65000:2] }
    expect scrub(65000:1) == accept with local-pref 50, removes community 65000:1,
        not removed community 65000:2
}
test other-tag {
    route { prefix 192.0.2.0/24; communities [65000:1] }
    expect scrub(65000:9) == accept with without local-pref, not removed community 65000:1
}
",
            2,
        );
        for (body, message) in [
            (
                "set med tag",
                "`set` takes a u32 value or an ASN, but this is a community",
            ),
            (
                "let x = tag + 1; set med x",
                "arithmetic takes u32 values, but this is a community",
            ),
            (
                "for a in route.as-path { if a == tag { reject } }",
                "an ASN compared with a community",
            ),
            (
                "if route.origin-as == tag { reject }",
                "parameter `tag` is a community",
            ),
        ] {
            let (_, rendered) = diagnostics_of(&format!(
                "policy p(tag: community) {{ term t {{ {body}; accept }} }}"
            ));
            assert!(rendered.contains(message), "{body}: {rendered}");
        }
    }

    /// `route.any-community in s` and `remove any-community in s` take a
    /// `community-set` parameter, like the per-kind forms.
    #[test]
    fn any_community_takes_a_set_parameter() {
        passes(
            r"
community-set twins { 65000:666, 65000:666:0 }
policy p(s: community-set) {
    term t { if route.any-community in s { reject } }
    term rest { accept }
}
policy scrub(s: community-set) { term t { remove any-community in s; accept } }
test large-twin {
    route { prefix 192.0.2.0/24; large-communities [65000:666:0] }
    expect p(twins) == reject
}
test neither {
    route { prefix 192.0.2.0/24; communities [65000:1] }
    expect p(twins) == accept
}
test scrub-both {
    route { prefix 192.0.2.0/24; communities [65000:666]; large-communities [65000:666:0] }
    expect scrub(twins) == accept with removes community 65000:666,
        removes large-community 65000:666:0
}
",
            3,
        );
    }

    /// `remove any-community in S` lowers to one guarded term per kind, each
    /// re-evaluating the guard, and the compiled-size budget counts all
    /// three. Under the same inlined guard, a single-kind removal fits the
    /// 100,000-node budget and the three-kind removal does not (the guard
    /// alone reaches the budget at about 195 terms; three copies at about
    /// 115). Red proof: counting it as one term admits both.
    #[test]
    fn guarded_any_community_removal_counts_every_kind() {
        let policy = |removal: &str| {
            use std::fmt::Write as _;
            let mut terms = String::new();
            for i in 0..150 {
                writeln!(terms, "term t{i} {{ if route.med >= {i} {{ accept }} }}").unwrap();
            }
            format!(
                "community-set stds {{ 65000:666 }}\n\
                 community-set twins {{ 65000:666, 65000:666:0, RT:65000:666 }}\n\
                 policy big {{\n{terms}}}\n\
                 policy p {{ term t {{ if apply(big) {{ {removal} }} }} }}"
            )
        };
        compile_ok(&policy("remove community in stds"));
        let (_, rendered) = diagnostics_of(&policy("remove any-community in twins"));
        assert!(rendered.contains("IR nodes"), "{rendered}");
    }
}

// ─────────────────────────────────────────────────────────────────────
// Community actions apply in statement order
// ─────────────────────────────────────────────────────────────────────

mod statement_order {
    use super::super::run_rpol_tests;
    use super::{compile_ok, route_ctx, v4};
    use rustbgpd_wire::RpkiValidation;

    fn assert_passes(source: &str, tests: usize) {
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, tests);
        assert!(report.all_passed(), "{:#?}", report.failures);
    }

    /// Within a term the later operation on a value wins, for every kind,
    /// with extended communities compared by their decoded identity: an
    /// IPv4-admin and a 2-octet-AS route target with the same administrator
    /// value are one community.
    #[test]
    fn the_later_operation_wins_within_a_term() {
        assert_passes(
            r"
policy add-then-remove {
    term t {
        add community 65000:1; remove community 65000:1
        add large-community 65000:1:1; remove large-community 65000:1:1
        add ext-community RT:65000:1; remove ext-community RT:65000:1
        add ext-community RT:0.0.253.232:2; remove ext-community RT:65000:2
        accept
    }
}
policy remove-then-add {
    term t {
        remove community 65000:1; add community 65000:1
        remove large-community 65000:1:1; add large-community 65000:1:1
        remove ext-community RT:65000:1; add ext-community RT:65000:1
        remove ext-community RT:0.0.253.232:2; add ext-community RT:65000:2
        accept
    }
}
test add-then-remove {
    route { prefix 192.0.2.0/24; communities [65000:1]; large-communities [65000:1:1]
        ext-communities [RT:65000:1, RT:65000:2] }
    expect add-then-remove == accept with only removes community 65000:1,
        removes large-community 65000:1:1, removes ext-community RT:65000:1,
        removes ext-community RT:65000:2
}
test remove-then-add {
    route { prefix 192.0.2.0/24 }
    expect remove-then-add == accept with only community 65000:1,
        large-community 65000:1:1, ext-community RT:65000:1, ext-community RT:65000:2
}
",
            2,
        );
    }

    /// Across terms and across chain members, a scan cancels the earlier
    /// staged additions it selects, while a later addition stays. The
    /// well-known range survives `remove community *` even when just added.
    #[test]
    fn scans_cancel_earlier_additions_across_terms_and_chain_members() {
        assert_passes(
            r"
community-set own { 65000:* }
community-set allow { 65001:* }
policy tag { term t { add community 65000:7; add community 65001:7; add community NO_EXPORT } }
policy tag-large { term t { add large-community 65000:1:1; add large-community 64496:1:1 } }
policy tag-ext { term t { add ext-community RT:65000:1 } }
policy strip { term t { remove community *; accept } }
policy strip-large-own { term t { remove large-community 65000:*:*; accept } }
policy strip-ext { term t { remove ext-community *; accept } }
policy scrub-own { term t { remove community in own; accept } }
policy keep-allowed { term t { remove community not in allow; accept } }
policy strip-then-tag {
    term s { remove community * }
    term t { add community 65000:7; accept }
}
test strip-cancels-an-earlier-member {
    route { prefix 192.0.2.0/24 }
    expect chain [tag, strip] == accept with only community NO_EXPORT,
        without community 65000:7, without community 65001:7
}
test in-set-cancels-what-it-selects {
    route { prefix 192.0.2.0/24 }
    expect chain [tag, scrub-own] == accept with only community 65001:7,
        community NO_EXPORT, without community 65000:7
}
test not-in-cancels-the-rest-but-not-well-known {
    route { prefix 192.0.2.0/24 }
    expect chain [tag, keep-allowed] == accept with only community 65001:7,
        community NO_EXPORT
}
test admin-wildcard-cancels-its-administrator {
    route { prefix 192.0.2.0/24 }
    expect chain [tag-large, strip-large-own] == accept with only
        large-community 64496:1:1
}
test ext-strip-cancels {
    route { prefix 192.0.2.0/24 }
    expect chain [tag-ext, strip-ext] == accept with only without ext-community RT:65000:1
}
test a-later-addition-stays {
    route { prefix 192.0.2.0/24; communities [65000:7] }
    expect strip-then-tag == accept with only community 65000:7
}
",
            6,
        );
    }

    /// A later chain member's literal removal of an earlier member's
    /// addition, and the reverse, follow the same rule. This holds through
    /// the later-wins chain merge alone; the scan tests above are the ones
    /// that need each member seeded with the earlier members' staging.
    #[test]
    fn chain_members_merge_literal_operations_later_wins() {
        assert_passes(
            r"
policy add-it { term t { add community 65000:1 } }
policy remove-it { term t { remove community 65000:1 } }
test add-then-remove {
    route { prefix 192.0.2.0/24 }
    expect chain [add-it, remove-it] == accept with only removes community 65000:1
}
test remove-then-add {
    route { prefix 192.0.2.0/24 }
    expect chain [remove-it, add-it] == accept with only community 65000:1
}
",
            2,
        );
    }

    /// The extended and large scans cancel the earlier staged adds they
    /// select, and only those: `in` by set membership, `not in` over route
    /// targets and route origins only, and the large strip-all form.
    #[test]
    fn extended_and_large_scans_cancel_what_they_select() {
        assert_passes(
            r"
community-set ext { RT:64496:* }
community-set big { 65000:*:* }
policy tag-ext { term t { add ext-community RT:64496:1; add ext-community RT:65000:1; add ext-community OV_VALID } }
policy tag-large { term t { add large-community 65000:1:1; add large-community 64496:1:1 } }
policy scrub-ext { term t { remove ext-community in ext; accept } }
policy keep-ext { term t { remove ext-community not in ext; accept } }
policy scrub-big { term t { remove large-community in big; accept } }
policy strip-large { term t { remove large-community *:*:*; accept } }
test ext-in-cancels-what-it-selects {
    route { prefix 192.0.2.0/24 }
    expect chain [tag-ext, scrub-ext] == accept with only ext-community RT:65000:1,
        ext-community OV_VALID, without ext-community RT:64496:1
}
test ext-not-in-keeps-staged-non-rt-ro {
    route { prefix 192.0.2.0/24 }
    expect chain [tag-ext, keep-ext] == accept with only ext-community RT:64496:1,
        ext-community OV_VALID, without ext-community RT:65000:1
}
test large-in-cancels-what-it-selects {
    route { prefix 192.0.2.0/24 }
    expect chain [tag-large, scrub-big] == accept with only large-community 64496:1:1,
        without large-community 65000:1:1
}
test large-strip-all-cancels {
    route { prefix 192.0.2.0/24 }
    expect chain [tag-large, strip-large] == accept with only
        without large-community 65000:1:1, without large-community 64496:1:1
}
",
            4,
        );
    }

    /// The coverage walk behind the live-RIB dry run and the installed-vs-
    /// candidate diff seeds each chain member like the live walk, so a later
    /// member's scan cancels an earlier member's add there too.
    #[test]
    fn the_coverage_walk_seeds_chain_members_like_the_live_walk() {
        let chain = compile_ok(
            "policy tag { term t { add community 65000:7 } } \
             policy strip { term t { remove community *; accept } }",
        );
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);
        let live = chain.evaluate(&ctx);
        assert_eq!(live.action, crate::PolicyAction::Permit);
        assert!(
            live.modifications.communities_add.is_empty(),
            "the strip cancels the earlier member's add: {:?}",
            live.modifications
        );
        let mut hits = chain.zero_term_hits();
        assert_eq!(chain.evaluate_recording_hits(&ctx, &mut hits), live);
    }

    /// A scan pays one fuel step per staged add it visits: those adds have
    /// no compile-time bound, so repeated scans over many staged adds hit the
    /// evaluation budget and fail closed instead of running unmetered.
    #[test]
    fn scans_pay_fuel_for_the_staged_adds_they_visit() {
        use crate::eval::{MAX_EVAL_COST, PolicyHitCounters};
        use std::fmt::Write as _;
        let stage = "community-set own { 65000:1 } \
             policy stage { term t { for c in route.communities { add community c } } }";
        let route: Vec<u32> = (0..4096u32).collect();
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &route, RpkiValidation::NotFound);

        // Exact accounting: 4096 loop iterations, then one scan over the
        // 4096 staged adds it keeps.
        let one = compile_ok(&format!(
            "{stage} policy scan {{ term t {{ remove community in own; accept }} }}"
        ));
        let (result, consumed) = one.evaluate_measuring_fuel(&ctx);
        assert_eq!(result.action, crate::PolicyAction::Permit);
        assert_eq!(result.modifications.communities_add.len(), 4096);
        assert_eq!(consumed, 4096 + 4096);

        // 250 scans over the same 4096 staged adds exceed the budget.
        let mut source = stage.to_owned();
        for i in 0..250 {
            let _ = write!(
                source,
                " policy scan{i} {{ term t {{ remove community in own; accept }} }}"
            );
        }
        let many = compile_ok(&source);
        let counters = PolicyHitCounters::for_chain(&many);
        assert_eq!(
            many.evaluate_counting(&ctx, &counters).action,
            crate::PolicyAction::Deny,
            "scan fuel exhaustion fails closed"
        );
        assert_eq!(counters.eval_errors(), 1);
        let mut hits = many.zero_term_hits();
        assert_eq!(
            many.evaluate_recording_hits(&ctx, &mut hits),
            crate::PolicyResult::deny(),
            "the dry run is metered identically"
        );
        let (_, consumed) = many.evaluate_measuring_fuel(&ctx);
        assert!(consumed <= MAX_EVAL_COST);
    }

    /// A scan also pays for the staged removals of its kind it dedups its
    /// own against: loops append removals without deduplication, so chain
    /// members can carry hundreds of thousands of them into later scans.
    #[test]
    fn scans_pay_fuel_for_carried_staged_removals() {
        use crate::eval::PolicyHitCounters;
        use std::fmt::Write as _;
        let unstage = |i: usize| {
            format!(
                " policy unstage{i} {{ term t {{ for c in route.communities {{ remove community c }} }} }}"
            )
        };
        let route: Vec<u32> = (0..4096u32).collect();
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &route, RpkiValidation::NotFound);

        // Exact accounting: 4096 loop iterations, then one scan over the
        // 4096 staged removals.
        let one = compile_ok(&format!(
            "community-set own {{ 65000:1 }}{} policy scan {{ term t {{ remove community in own; accept }} }}",
            unstage(0)
        ));
        let (result, consumed) = one.evaluate_measuring_fuel(&ctx);
        assert_eq!(result.action, crate::PolicyAction::Permit);
        assert_eq!(result.modifications.communities_remove.len(), 4096);
        assert_eq!(consumed, 4096 + 4096);

        // 50 loops stage 204,800 removals; four scans over them exceed the
        // budget, though the loops alone spend about a fifth of it.
        let mut source = "community-set own { 65000:1 }".to_owned();
        for i in 0..50 {
            source.push_str(&unstage(i));
        }
        for i in 0..4 {
            let _ = write!(
                source,
                " policy scan{i} {{ term t {{ remove community in own; accept }} }}"
            );
        }
        let many = compile_ok(&source);
        let counters = PolicyHitCounters::for_chain(&many);
        assert_eq!(
            many.evaluate_counting(&ctx, &counters).action,
            crate::PolicyAction::Deny,
            "scan fuel exhaustion fails closed"
        );
        assert_eq!(counters.eval_errors(), 1);
    }

    /// Merging an addition into the staged modifications cancels a staged
    /// removal of the same value, a pass over the staged removals. That pass
    /// pays fuel per entry: chain members carry removals forward and a loop
    /// merges once per iteration, so the work would otherwise grow with
    /// iterations times carried entries.
    #[test]
    fn merges_pay_fuel_for_the_staged_entries_they_traverse() {
        use crate::eval::PolicyHitCounters;
        let unstage = |i: usize| {
            format!(
                " policy unstage{i} {{ term t {{ for c in route.communities {{ remove community c }} }} }}"
            )
        };
        let route: Vec<u32> = (0..4096u32).collect();
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &route, RpkiValidation::NotFound);

        // Exact accounting: 4096 loop iterations, then one literal addition
        // merged across the 4096 staged removals.
        let one = compile_ok(&format!(
            "{} policy tag {{ term t {{ add community 65000:1 }} }}",
            unstage(0)
        ));
        let (result, consumed) = one.evaluate_measuring_fuel(&ctx);
        assert_eq!(result.action, crate::PolicyAction::Permit);
        assert_eq!(consumed, 4096 + 4096);

        // Ten loops carry 40,960 removals into a loop that adds each route
        // community back: each iteration's merge traverses them.
        let mut source = String::new();
        for i in 0..10 {
            source.push_str(&unstage(i));
        }
        source.push_str(
            " policy readd { term t { for c in route.communities { add community c } } }",
        );
        let many = compile_ok(&source);
        let counters = PolicyHitCounters::for_chain(&many);
        assert_eq!(
            many.evaluate_counting(&ctx, &counters).action,
            crate::PolicyAction::Deny,
            "merge fuel exhaustion fails closed"
        );
        assert_eq!(counters.eval_errors(), 1);
        let mut hits = many.zero_term_hits();
        assert_eq!(
            many.evaluate_recording_hits(&ctx, &mut hits),
            crate::PolicyResult::deny(),
            "the dry run is metered identically"
        );
    }

    /// Fifty members carry 204,800 additions into a loop that removes a
    /// value none of them added: each iteration's merge still traverses the
    /// carried additions to look for one to cancel, so the loop exhausts the
    /// fuel instead of doing about 839 million unmetered comparisons.
    #[test]
    fn merges_pay_fuel_for_carried_additions_a_loop_traverses() {
        use crate::eval::PolicyHitCounters;
        use std::fmt::Write as _;
        let route: Vec<u32> = (0..4096u32).collect();
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &route, RpkiValidation::NotFound);
        let mut source = String::new();
        for i in 0..50 {
            let _ = write!(
                source,
                " policy stage{i} {{ term t {{ for c in route.communities {{ add community c }} }} }}"
            );
        }
        source.push_str(
            " policy absent { term t { for c in route.communities { remove community 65000:9 } } }",
        );
        let carried = compile_ok(&source);
        let counters = PolicyHitCounters::for_chain(&carried);
        assert_eq!(
            carried.evaluate_counting(&ctx, &counters).action,
            crate::PolicyAction::Deny,
            "merge fuel exhaustion fails closed"
        );
        assert_eq!(counters.eval_errors(), 1);
    }

    /// Conditions read the route as received: a later term's guard does not
    /// see an earlier term's addition.
    #[test]
    fn conditions_read_the_received_route() {
        let compiled = compile_ok(
            "policy p { term t { add community 65000:1 } \
             term u { if route.communities has 65000:1 { reject } } term r { accept } }",
        );
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);
        let result = compiled.evaluate(&ctx);
        assert_eq!(result.action, crate::PolicyAction::Permit);
        assert_eq!(result.modifications.communities_add, [(65_000 << 16) + 1]);
    }
}

// ─────────────────────────────────────────────────────────────────────
// Prepends accumulate in statement order, at most 255 ASNs per route
// ─────────────────────────────────────────────────────────────────────

mod ordered_prepends {
    use super::super::{RpolFile, run_rpol_tests};
    use super::{SetStore, compile_ok, diagnostics_of, failures_of};

    fn assert_passes(source: &str, tests: usize) {
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, tests);
        assert!(report.all_passed(), "{:#?}", report.failures);
    }

    /// IOS-XR's documented example: `prepend as-path 2.5 3` then
    /// `prepend as-path 666.5 2` places `666.5 666.5 2.5 2.5 2.5`, each
    /// later prepend to the left, within a term, across terms and across
    /// chain members; computed operands take their place in the sequence.
    #[test]
    fn prepends_accumulate_in_statement_order() {
        assert_passes(
            r#"
policy within-a-term { term t { prepend as 131077 3; prepend as 43646981 2; accept } }
policy across-terms {
    term first { prepend as 131077 3 }
    term second { prepend as 43646981 2; accept }
}
policy first-member { term t { prepend as 131077 3 } }
policy second-member { term t { prepend as 43646981 2 } }
policy peer-then-literal { term t { prepend as peer 1; prepend as 65000 2; accept } }
test within-a-term {
    route { prefix 192.0.2.0/24; as-path "65010" }
    expect within-a-term == accept with only prepend "666.5 666.5 2.5 2.5 2.5"
}
test across-terms {
    route { prefix 192.0.2.0/24; as-path "65010" }
    expect across-terms == accept with only prepend "666.5 666.5 2.5 2.5 2.5"
}
test across-chain-members {
    route { prefix 192.0.2.0/24; as-path "65010" }
    expect chain [first-member, second-member] == accept
        with only prepend "43646981 43646981 131077 131077 131077"
}
test computed-operand-in-sequence {
    route { prefix 192.0.2.0/24; as-path "65010" }
    peer { asn 65010 }
    expect peer-then-literal == accept with only prepend "65000 65000 65010"
}
"#,
            4,
        );
    }

    /// The upgrade note's example: a default 1x prepend and a per-peer 3x
    /// override in separate members add up to 4; the `if`/`else` rewrite
    /// applies exactly one.
    #[test]
    fn a_default_prepend_and_an_override_add_up() {
        assert_passes(
            r#"
policy default-prepend { term t { prepend as 65000 1 } }
policy peer-override { term t { if peer.asn == 64500 { prepend as 65000 3 } } }
policy peer-prepend {
    term t { if peer.asn == 64500 { prepend as 65000 3 } else { prepend as 65000 1 } }
}
test override-adds-up {
    route { prefix 192.0.2.0/24 }
    peer { asn 64500 }
    expect chain [default-prepend, peer-override] == accept
        with only prepend "65000 65000 65000 65000"
}
test rewrite-applies-one {
    route { prefix 192.0.2.0/24 }
    peer { asn 64500 }
    expect peer-prepend == accept with only prepend as 65000 3
}
test rewrite-default {
    route { prefix 192.0.2.0/24 }
    peer { asn 64501 }
    expect peer-prepend == accept with only prepend as 65000 1
}
"#,
            3,
        );
    }

    /// `with prepend as A N` pins the whole sequence, so it fails once a
    /// second prepend adds to it.
    #[test]
    fn the_count_form_fails_on_an_extra_prepend() {
        let failures = failures_of(
            r#"
policy first { term t { prepend as 65000 3 } }
policy second { term t { prepend as 65001 2 } }
test only-the-first {
    route { prefix 192.0.2.0/24; as-path "65010" }
    expect chain [first, second] == accept with prepend as 65000 3
}
"#,
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0]
                .contains(r#"expected prepend as 65000 3, got "65001 65001 65000 65000 65000""#),
            "{failures:?}"
        );
    }

    /// The assertion string takes asplain or asdot ASNs, 1 to 255 of them,
    /// none of them 0.
    #[test]
    fn the_sequence_assertion_rejects_malformed_strings() {
        let policy = "policy p { term t { prepend as 65000 1; accept } }\n";
        for (string, reason) in [
            ("\"\"", "no ASNs"),
            ("\"65000 0\"", "AS 0 cannot be prepended"),
            ("\"65000 x\"", "`x` is not an ASN"),
            ("\"65536.1\"", "`65536.1` is not an ASN"),
        ] {
            let source = format!(
                "{policy}test t {{ route {{ prefix 192.0.2.0/24 }} expect p == accept with prepend {string} }}"
            );
            let (_, rendered) = diagnostics_of(&source);
            assert!(rendered.contains(reason), "{string}: {rendered}");
        }
        let long = vec!["65000"; 256].join(" ");
        let source = format!(
            "{policy}test t {{ route {{ prefix 192.0.2.0/24 }} expect p == accept with prepend \"{long}\" }}"
        );
        let (_, rendered) = diagnostics_of(&source);
        assert!(
            rendered.contains("256 ASNs; a route takes at most 255"),
            "{rendered}"
        );
    }

    /// The typechecker bound: 255 fits, 256 does not, whether in one
    /// prepend, across terms, across `if` branches that fall through or
    /// through a loop's iteration bound; any prepend in a loop over a route
    /// attribute exceeds it. An `accept` ends a path, so branches and terms
    /// that each prepend and accept count one at a time, as IXP route-server
    /// receive policies are generated.
    #[test]
    fn the_static_cap_is_255_at_compile_time() {
        let fits = [
            "policy p { term t { prepend as 65000 255; accept } }",
            "policy p { term a { prepend as 65000 200 } term b { prepend as 65001 55; accept } }",
            "asn-set three { 1, 2, 3 }
             policy p { term t { for a in three { prepend as 65000 85 } accept } }",
            "policy p { term t {
                 if route.med == 1 { prepend as 65000 255; accept }
                 else { prepend as 65001 255; accept }
             } }",
            "policy p {
                 term a { if route.med == 1 { prepend as 65000 255; accept } }
                 term b { if route.med == 2 { prepend as 65001 255; accept } }
                 term c { prepend as 65002 255; accept }
             }",
            "policy p { term a { prepend as 65000 100 } term b { if route.med == 1 { prepend as 65001 155; accept } } }",
        ];
        for source in fits {
            compile_ok(source);
        }
        let exceeds = [
            (
                "policy p { term a { prepend as 65000 200 } term b { prepend as 65001 56; accept } }",
                256,
            ),
            (
                "policy p { term t {
                     if route.med == 1 { prepend as 65000 200 } else { prepend as 65001 56 }
                     accept
                 } }",
                256,
            ),
            (
                "asn-set three { 1, 2, 3 }
                 policy p { term t { for a in three { prepend as 65000 86 } accept } }",
                258,
            ),
            (
                "policy p { term t { for c in route.communities { prepend as 65000 1 } accept } }",
                4096,
            ),
            (
                "policy p { term a { prepend as 65000 100 } term b { if route.med == 1 { prepend as 65001 156; accept } } }",
                256,
            ),
        ];
        for (source, bound) in exceeds {
            let (_, rendered) = diagnostics_of(source);
            assert!(
                rendered.contains(&format!(
                    "policy `p` can prepend {bound} ASNs to one route; at most 255 fit"
                )),
                "{rendered}"
            );
        }
    }

    /// The bound is the typechecker's walk, computed once at lowering, so a
    /// statement that makes lowering flush staged prepends into a term of
    /// their own (a scan, a nested `if`, a wildcard removal) does not count
    /// them against a later term: each shape fits 255 on every path, at
    /// typecheck, instantiation and in a test chain.
    #[test]
    fn lowering_flushes_do_not_inflate_the_bound() {
        let flushes = [
            "remove community in scrub",
            "remove community *",
            "remove large-community 65000:*:*",
            "if route.med == 1 { set med 5 }",
        ];
        for flush in flushes {
            let source = format!(
                "community-set scrub {{ 65000:1 }}
policy p {{
    term a {{ if peer.asn == 64500 {{
        prepend as 65000 200
        {flush}
        accept
    }} }}
    term b {{ prepend as 65001 200; accept }}
}}
test takes-b {{
    route {{ prefix 192.0.2.0/24 }}
    peer {{ asn 64501 }}
    expect chain [p] == accept with prepend as 65001 200
}}
"
            );
            assert_passes(&source, 1);
            let file = RpolFile::parse(&source).expect("typechecks");
            let compiled = file.compile_policy("p", &[], &mut SetStore::new());
            assert!(compiled.is_ok(), "{flush}: {:?}", compiled.err());
        }
        // Branches that each prepend, flush and accept, one at a time.
        let source = "policy p { term t {
            if route.med == 1 { prepend as 65000 200; remove community *; accept }
            else { prepend as 65001 200; remove community *; accept }
        } }";
        let file = RpolFile::parse(source).expect("typechecks");
        assert!(file.compile_policy("p", &[], &mut SetStore::new()).is_ok());
    }

    /// `with prepend as ASN COUNT` takes a count of 1 to 255, checked when
    /// the file parses, so a huge count is a diagnostic, not an allocation.
    #[test]
    fn the_count_assertion_takes_1_to_255() {
        let policy = "policy p { term t { prepend as 65000 255; accept } }\n";
        let test = |count: &str| {
            format!(
                "{policy}test t {{ route {{ prefix 192.0.2.0/24 }} expect p == accept with prepend as 65000 {count} }}"
            )
        };
        assert_passes(&test("255"), 1);
        for count in ["0", "256", "4200000000"] {
            let (_, rendered) = diagnostics_of(&test(count));
            assert!(
                rendered.contains(&format!("prepend count {count} out of range")),
                "{count}: {rendered}"
            );
        }
    }

    /// A computed operand reads the path as it stands when its prepend
    /// runs: `path-first` sees the latest earlier prepend, and `origin` of a
    /// route that arrived without an ASN sees the first, within a policy and
    /// across chain members.
    #[test]
    fn computed_operands_resolve_in_statement_order() {
        assert_passes(
            r#"
policy within { term t { prepend as 65000 2; prepend as path-first 1; accept } }
policy origin-within { term t { prepend as 65000 1; prepend as origin 1; accept } }
policy first { term t { prepend as 65000 2 } }
policy then-path-first { term t { prepend as path-first 1; accept } }
policy then-origin { term t { prepend as origin 1; accept } }
test path-first-within {
    route { prefix 192.0.2.0/24; as-path "64500" }
    expect within == accept with only prepend "65000 65000 65000"
}
test origin-of-an-empty-path-within {
    route { prefix 192.0.2.0/24 }
    expect origin-within == accept with only prepend "65000 65000"
}
test path-first-across-members {
    route { prefix 192.0.2.0/24; as-path "64500" }
    expect chain [first, then-path-first] == accept with only prepend "65000 65000 65000"
}
test origin-of-an-empty-path-across-members {
    route { prefix 192.0.2.0/24 }
    expect chain [first, then-origin] == accept with only prepend "65000 65000 65000"
}
test origin-of-a-path-is-unchanged {
    route { prefix 192.0.2.0/24; as-path "64500" }
    expect chain [first, then-origin] == accept with only prepend "64500 65000 65000"
}
test origin-of-an-as-set-only-path-within {
    route { prefix 192.0.2.0/24; as-path "{64500 64501}" }
    expect origin-within == accept with only prepend "65000 65000"
}
test origin-of-an-as-set-only-path-across-members {
    route { prefix 192.0.2.0/24; as-path "{64500 64501}" }
    expect chain [first, then-origin] == accept with only prepend "65000 65000 65000"
}
test origin-of-an-as-set-only-path-alone-fails-closed {
    route { prefix 192.0.2.0/24; as-path "{64500 64501}" }
    expect then-origin == error absent-prepend-operand
}
"#,
            8,
        );
    }

    /// A parameter count counts 1 at compile time and its argument at
    /// instantiation.
    #[test]
    fn instantiation_rechecks_a_parameter_count() {
        let file = RpolFile::parse(
            "policy p(n: u32) { term t { prepend as 65000 n; prepend as 65001 200; accept } }",
        )
        .expect("compiles: n counts 1");
        let mut store = SetStore::new();
        assert!(file.compile_policy("p", &[55], &mut store).is_ok());
        let error = file
            .compile_policy("p", &[56], &mut store)
            .expect_err("256 ASNs");
        assert!(
            error.contains("policy \"p\" can prepend 256 ASNs to one route; at most 255 fit"),
            "{error}"
        );
    }

    /// A chain adds its members' bounds when it is assembled, as the daemon
    /// attaches it.
    #[test]
    fn a_chain_adds_its_members_bounds() {
        let failures = failures_of(
            r"
policy a { term t { prepend as 65000 200 } }
policy b { term t { prepend as 65001 55 } }
policy c { term t { prepend as 65001 56 } }
test fits {
    route { prefix 192.0.2.0/24 }
    expect chain [a, b] == accept
}
test exceeds {
    route { prefix 192.0.2.0/24 }
    expect chain [a, c] == accept
}
",
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains("the chain can prepend 256 ASNs to one route; at most 255 fit"),
            "{failures:?}"
        );
    }

    /// A chain composed without the attach check (via `splice_compiled`,
    /// bypassing `ChainNodeBudget`) fails a route closed above 255 prepended
    /// ASNs, on the evaluation-error rail, in the live walk and the dry run
    /// alike.
    #[test]
    fn the_runtime_cap_fails_closed() {
        let file = super::super::RpolFile::parse(
            "policy a { term t { prepend as 65000 200 } }
             policy b { term t { prepend as 65001 56; accept } }",
        )
        .unwrap();
        let mut store = super::SetStore::new();
        let a = file.compile_policy("a", &[], &mut store).unwrap();
        let b = file.compile_policy("b", &[], &mut store).unwrap();
        let chain = crate::compile::splice_compiled(&[
            (Some(std::sync::Arc::from("a")), &a, 0),
            (Some(std::sync::Arc::from("b")), &b, 0),
        ]);
        let ctx = super::route_ctx(
            super::v4(192, 0, 2, 0, 24),
            &[],
            rustbgpd_wire::RpkiValidation::NotFound,
        );
        let (result, evaluation) = chain.evaluate_with_attribution(&ctx);
        assert_eq!(result.action, crate::PolicyAction::Deny);
        assert_eq!(
            evaluation.eval_error.map(|error| error.kind),
            Some(crate::EvalErrorKind::PrependLimitExceeded)
        );
        let mut hits = chain.zero_term_hits();
        assert_eq!(
            chain.evaluate_recording_hits(&ctx, &mut hits),
            crate::PolicyResult::deny()
        );
        let fits = compile_ok(
            "policy a { term t { prepend as 65000 200 } }
             policy b { term t { prepend as 65001 55; accept } }",
        );
        assert_eq!(fits.evaluate(&ctx).modifications.prepend_len(), 255);
    }
}

/// `remove <kind> in|not in D` over a community dataset: the scan reads
/// the walk's pinned snapshot, filtered by kind at runtime, so an empty or
/// other-kind snapshot under `not in` removes every value of the kind.
mod remove_in_dataset {
    use std::sync::Arc;

    use rustbgpd_wire::RpkiValidation;

    use super::super::{RpolFile, run_rpol_tests};
    use super::{route_ctx, v4};
    use crate::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use crate::engine::{CommunityMatch, PolicyAction};
    use crate::sets::{CommunitySet, SetStore};

    fn assert_passes(source: &str, tests: usize) {
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, tests);
        assert!(report.all_passed(), "{:#?}", report.failures);
    }

    const POLICIES: &str = r"
dataset community-set scrub
dataset community-set allow
policy scrub-in { term t { remove community in scrub; accept } }
policy allow-only { term t { remove community not in allow; accept } }
policy large-allow { term t { remove large-community not in allow; accept } }
policy ext-allow { term t { remove ext-community not in allow; accept } }
policy any-scrub { term t { remove any-community in scrub; accept } }
asn-set once { 1 }
policy loop-scrub { term t { for x in once { remove community in scrub } accept } }
";

    #[test]
    fn in_and_not_in_follow_the_snapshot_with_the_exemptions() {
        let source = format!(
            "{POLICIES}
test in-removes-members-and-named-well-known {{
    dataset scrub {{ 64496:*, 65000:1, NO_EXPORT }}
    route {{ prefix 192.0.2.0/24; communities [64496:5, 65000:1, 65000:2, NO_EXPORT, NO_ADVERTISE] }}
    expect scrub-in == accept with only removes community 64496:5,
        removes community 65000:1, removes community NO_EXPORT,
        not removed community 65000:2, not removed community NO_ADVERTISE
}}
test not-in-removes-the-rest-but-never-well-known {{
    dataset allow {{ 65000:*, NO_EXPORT }}
    route {{ prefix 192.0.2.0/24; communities [65000:7, 64496:5, NO_EXPORT, NO_ADVERTISE] }}
    expect allow-only == accept with only removes community 64496:5,
        not removed community 65000:7, not removed community NO_EXPORT,
        not removed community NO_ADVERTISE
}}
test large-not-in {{
    dataset allow {{ 65000:*:* }}
    route {{ prefix 192.0.2.0/24; large-communities [65000:1:1, 64496:1:1] }}
    expect large-allow == accept with only removes large-community 64496:1:1,
        not removed large-community 65000:1:1
}}
test ext-not-in-touches-only-route-targets-and-origins {{
    dataset allow {{ RT:65000:* }}
    route {{ prefix 192.0.2.0/24; ext-communities [RT:65000:1, RT:65001:1, RO:65001:2, OV_INVALID] }}
    expect ext-allow == accept with only removes ext-community RT:65001:1,
        removes ext-community RO:65001:2, not removed ext-community RT:65000:1,
        not removed ext-community OV_INVALID
}}
test any-community-in-scans-every-kind {{
    dataset scrub {{ 65000:1, 65000:1:1, RT:65000:1 }}
    route {{
        prefix 192.0.2.0/24; communities [65000:1, 65000:2]
        large-communities [65000:1:1]; ext-communities [RT:65000:1, RT:65000:2]
    }}
    expect any-scrub == accept with only removes community 65000:1,
        removes large-community 65000:1:1, removes ext-community RT:65000:1,
        not removed community 65000:2, not removed ext-community RT:65000:2
}}
test scan-in-a-loop-body {{
    dataset scrub {{ 65000:1 }}
    route {{ prefix 192.0.2.0/24; communities [65000:1, 65000:2] }}
    expect loop-scrub == accept with only removes community 65000:1,
        not removed community 65000:2
}}
"
        );
        assert_passes(&source, 6);
    }

    /// An empty snapshot, or one with no member of the action's kind, has
    /// no compile-time guard: `in` removes nothing and `not in` removes
    /// every value of the kind, apart from the well-known standard values
    /// and the extended communities that are not route targets or origins.
    #[test]
    fn empty_and_other_kind_snapshots_follow_the_literal_rule() {
        let source = format!(
            "{POLICIES}
test empty-in-removes-nothing {{
    dataset scrub {{ }}
    route {{ prefix 192.0.2.0/24; communities [65000:1] }}
    expect scrub-in == accept with only not removed community 65000:1
}}
test empty-not-in-removes-every-value {{
    dataset allow {{ }}
    route {{ prefix 192.0.2.0/24; communities [65000:7, 64496:5, NO_EXPORT] }}
    expect allow-only == accept with only removes community 65000:7,
        removes community 64496:5, not removed community NO_EXPORT
}}
test other-kind-not-in-removes-every-value {{
    dataset allow {{ 65000:1:1 }}
    route {{ prefix 192.0.2.0/24; communities [65000:7] }}
    expect allow-only == accept with only removes community 65000:7
}}
test ext-not-in-without-route-targets-keeps-other-types {{
    dataset allow {{ 65000:1 }}
    route {{ prefix 192.0.2.0/24; ext-communities [RT:65000:1, RO:65001:2, OV_INVALID] }}
    expect ext-allow == accept with only removes ext-community RT:65000:1,
        removes ext-community RO:65001:2, not removed ext-community OV_INVALID
}}
"
        );
        assert_passes(&source, 4);
    }

    fn tags_handle(values: &[u32]) -> Arc<DatasetHandle> {
        Arc::new(DatasetHandle::new(
            "tags",
            DatasetKind::Community,
            community_data(values),
        ))
    }

    fn community_data(values: &[u32]) -> DatasetData {
        DatasetData::Community(CommunitySet::new(
            values
                .iter()
                .map(|&value| CommunityMatch::Standard { value }),
        ))
    }

    const BOUND: &str = r"
dataset community-set tags
prefix-set docs { 192.0.2.0/24 }
policy scrub { term t { remove community in tags; accept } }
policy keep { term t { remove community not in tags; accept } }
asn-set once { 1 }
policy looped { term t { for x in once { remove community in tags } accept } }
policy guarded { term t { if route.prefix in docs { remove community in tags } } term rest { accept } }
";

    fn compile(name: &str, tags: &Arc<DatasetHandle>) -> crate::ir::CompiledChain {
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::clone(tags));
        RpolFile::parse(BOUND)
            .expect("clean")
            .compile_policy_bound(name, &[], &mut SetStore::new(), &bindings)
            .expect("policy exists")
            .expect("bindings complete")
    }

    /// An action-only reference pins the dataset, makes the chain reference
    /// it, and keeps a swap from being scoped to route keys; a content swap
    /// reaches the installed chain without recompiling it.
    #[test]
    fn action_only_reference_pins_and_follows_a_content_swap() {
        let tags = tags_handle(&[(65_000 << 16) | 1]);
        let chain = compile("scrub", &tags);
        assert!(chain.references_dataset("tags"));
        assert!(
            RpolFile::parse(BOUND)
                .expect("clean")
                .lints()
                .iter()
                .all(|lint| !lint.message.contains("dataset tags")),
            "an action-only dataset is referenced"
        );
        assert!(
            !chain.dataset_probed_by_route_keys_only(&tags),
            "a removal reads the route's communities, not its prefix or origin"
        );
        let before = chain.clone();
        let communities = [(65_000 << 16) | 1, (65_000 << 16) | 2];
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &communities, RpkiValidation::NotFound);
        assert_eq!(
            chain.evaluate(&ctx).modifications.communities_remove,
            [(65_000 << 16) | 1]
        );

        tags.refresh(community_data(&[(65_000 << 16) | 2]))
            .expect("content changed");
        assert_eq!(
            chain.evaluate(&ctx).modifications.communities_remove,
            [(65_000 << 16) | 2]
        );
        assert_eq!(chain, before, "content is data, not program");

        // `not in` against a snapshot emptied by a refresh strips every value.
        let keep = compile("keep", &tags);
        tags.refresh(community_data(&[])).expect("content changed");
        assert_eq!(
            keep.evaluate(&ctx).modifications.communities_remove,
            communities
        );

        // A guard-only route-key probe of another set leaves the action's
        // dataset unscoped too.
        assert!(!compile("guarded", &tags).dataset_probed_by_route_keys_only(&tags));
    }

    /// A removal whose dataset slot is not pinned fails closed on the
    /// evaluation-error rail in the live, coverage, loop-body and explain
    /// walks.
    #[test]
    fn unpinned_dataset_removal_fails_closed_in_every_walk() {
        use crate::engine::{PolicyChain, explain::explain_chain_statements};
        use crate::eval::{EvalErrorKind, PolicyHitCounters};

        let tags = tags_handle(&[(65_000 << 16) | 1]);
        let communities = [(64_496 << 16) | 9, (65_000 << 16) | 1];
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &communities, RpkiValidation::NotFound);
        for name in ["scrub", "looped"] {
            let mut chain = compile(name, &tags);
            assert_eq!(chain.evaluate(&ctx).action, PolicyAction::Permit, "{name}");
            chain.datasets.clear();

            let counters = PolicyHitCounters::for_chain(&chain);
            assert_eq!(
                chain.evaluate_counting(&ctx, &counters),
                crate::PolicyResult::deny(),
                "{name}: live"
            );
            assert_eq!(
                counters.last_error().map(|error| error.kind),
                Some(EvalErrorKind::DatasetUnpinned),
                "{name}"
            );
            let mut hits = chain.zero_term_hits();
            assert_eq!(
                chain.evaluate_recording_hits(&ctx, &mut hits),
                crate::PolicyResult::deny(),
                "{name}: coverage"
            );
            let named = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                name.into(),
                Arc::new(chain),
            )]);
            let trace = explain_chain_statements(Some(&named), &ctx);
            assert_eq!(trace.action, PolicyAction::Deny, "{name}: explain");
        }
    }

    /// Only a community dataset can be the set of a removal.
    #[test]
    fn a_dataset_of_another_kind_is_rejected() {
        let (_, rendered) = super::diagnostics_of(
            "dataset asn-set origins policy p { term t { remove community in origins; accept } }",
        );
        assert!(
            rendered.contains(
                "takes a community-set or community dataset; `origins` is an asn-set dataset"
            ),
            "{rendered}"
        );
    }

    /// The chain's per-evaluation dataset bound counts a dataset that only
    /// a removal reads: 16 probed by one member plus one removed by another
    /// is 17, one more than an evaluation pins.
    #[test]
    fn chain_dataset_bound_counts_an_action_only_dataset() {
        use std::fmt::Write as _;

        use crate::compile::ChainNodeBudget;
        use crate::datasets::MAX_UNIT_DATASETS;

        let names: Vec<String> = (0..=MAX_UNIT_DATASETS).map(|i| format!("d{i}")).collect();
        let mut bindings = DatasetBindings::new();
        for name in &names {
            bindings.insert(Arc::new(DatasetHandle::new(
                name.as_str(),
                DatasetKind::Community,
                community_data(&[1]),
            )));
        }
        let (probed, removed) = names.split_at(MAX_UNIT_DATASETS);
        let mut probing = String::new();
        for name in probed {
            let _ = writeln!(probing, "dataset community-set {name}");
        }
        let guard = probed
            .iter()
            .map(|name| format!("route.communities in {name}"))
            .collect::<Vec<_>>()
            .join(" || ");
        let _ = writeln!(
            probing,
            "policy a {{ term t {{ if {guard} {{ reject }} }} }}"
        );
        let removing = format!(
            "dataset community-set {0}\npolicy b {{ term t {{ remove community in {0}; accept }} }}",
            removed[0]
        );
        let member = |source: &str, name: &str| {
            let chain = RpolFile::parse(source)
                .expect("clean")
                .compile_policy_bound(name, &[], &mut SetStore::new(), &bindings)
                .expect("policy exists")
                .expect("bindings complete");
            crate::NamedPolicy::from_rpol(name.into(), Arc::new(chain))
        };
        let (a, b) = (member(&probing, "a"), member(&removing, "b"));
        let mut budget = ChainNodeBudget::default();
        budget.add_named(&a, &mut SetStore::new()).expect("16 fit");
        let error = budget
            .add_named(&b, &mut SetStore::new())
            .expect_err("the 17th dataset is read by an action");
        assert!(error.contains("references 17 datasets"), "{error}");
    }

    /// Splicing a named policy into a chain keeps the slot of a dataset
    /// that only an action reads.
    #[test]
    fn splicing_keeps_an_action_only_dataset() {
        use crate::engine::PolicyChain;

        let tags = tags_handle(&[(65_000 << 16) | 1]);
        let chain = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
            "scrub".into(),
            Arc::new(compile("scrub", &tags)),
        )]);
        let compiled = chain.compiled();
        assert!(compiled.references_dataset("tags"));
        let communities = [(65_000 << 16) | 1];
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &communities, RpkiValidation::NotFound);
        let result = compiled.evaluate(&ctx);
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(result.modifications.communities_remove, communities);
    }
}

/// ASN ranges (`a..b`) and `PRIVATE_AS` in asn-sets, ASN datasets and
/// test-block dataset overrides.
mod asn_ranges {
    use std::fmt::Write as _;

    use super::super::{format_rpol, parse_dataset_text, run_rpol_tests};
    use super::{compile_ok, diagnostics_of};
    use crate::datasets::{DatasetData, DatasetKind};

    const SETS: &str = r"
asn-set invalid { 0, 23456, 64496..64511, PRIVATE_AS, 65535..65551, 4294967295 }
asn-set private { PRIVATE_AS }
asn-set everything { 0..4294967295 }

policy origin-in { term t { if route.origin-as in invalid { reject } } term rest { accept } }
policy peer-in { term t { if peer.asn in invalid { reject } } term rest { accept } }
policy private-in { term t { if route.origin-as in private { reject } } term rest { accept } }
policy any-in { term t { if route.origin-as in everything { reject } } term rest { accept } }
policy path-in {
    term t { for asn in route.as-path { if asn in invalid { reject } } accept }
}
policy const-in(candidate: u32) {
    term t { if candidate in invalid { reject } }
    term rest { accept }
}
policy set-param(s: asn-set) { term t { if route.origin-as in s { reject } } term rest { accept } }
";

    /// One `test` per `(policy call, fixture, rejected)`.
    fn run_cases(table: &[(&str, String, bool)]) {
        let mut source = SETS.to_string();
        for (index, (call, fixture, reject)) in table.iter().enumerate() {
            let verdict = if *reject { "reject" } else { "accept" };
            writeln!(
                source,
                "test case-{index} {{ route {{ prefix 192.0.2.0/24; {fixture} }} \
                 expect {call} == {verdict} }}"
            )
            .unwrap();
        }
        let report = run_rpol_tests(&source).expect("compiles");
        assert_eq!(report.total, table.len());
        let failed: Vec<String> = report
            .failures
            .iter()
            .map(|failure| {
                let index: usize = failure.name["case-".len()..].parse().unwrap();
                format!("{:?}: {}", table[index], failure.message)
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    fn origin(asn: u32) -> String {
        format!("as-path \"3333 {asn}\"")
    }

    #[test]
    fn ranges_and_private_as_match_at_every_boundary() {
        let mut table = Vec::new();
        for (asn, reject) in [
            (0, true),
            (1, false),
            (23455, false),
            (23456, true),
            (23457, false),
            (64495, false),
            (64496, true),
            (64511, true),
            // PRIVATE_AS, 16-bit half (RFC 6996).
            (64512, true),
            (65534, true),
            // The RFC 7300 last 16-bit ASN, then the RFC 5398 documentation block.
            (65535, true),
            (65536, true),
            (65551, true),
            (65552, false),
            (4_199_999_999, false),
            // PRIVATE_AS, 32-bit half (RFC 6996).
            (4_200_000_000, true),
            (4_294_967_294, true),
            // The RFC 7300 last 32-bit ASN, an exact member here.
            (4_294_967_295, true),
        ] {
            table.push(("origin-in", origin(asn), reject));
            table.push((
                "peer-in",
                format!("as-path \"3333\" }} peer {{ asn {asn}"),
                reject,
            ));
            table.push(("path-in", format!("as-path \"{asn} 3333\""), reject));
        }
        run_cases(&table);
    }

    #[test]
    fn private_as_is_exactly_the_rfc_6996_ranges() {
        let table: Vec<_> = [
            (64_511, false),
            (64_512, true),
            (65_534, true),
            (65_535, false),
            (4_199_999_999, false),
            (4_200_000_000, true),
            (4_294_967_294, true),
            (4_294_967_295, false),
        ]
        .into_iter()
        .map(|(asn, reject)| ("private-in", origin(asn), reject))
        .collect();
        run_cases(&table);
    }

    #[test]
    fn full_range_constant_and_set_parameter_probes() {
        let table = vec![
            ("any-in", origin(0), true),
            ("any-in", origin(4_294_967_295), true),
            ("const-in(64512)", origin(1), true),
            ("const-in(4200000000)", origin(1), true),
            ("const-in(3333)", origin(1), false),
            ("set-param(private)", origin(4_200_000_001), true),
            ("set-param(private)", origin(64_500), false),
        ];
        run_cases(&table);
    }

    #[test]
    fn invalid_ranges_are_rejected_with_their_reason() {
        for (source, reason) in [
            ("asn-set s { 200..100 }", "is empty"),
            ("asn-set s { 4294967295..0 }", "is empty"),
            ("asn-set s { 1..4294967296 }", "does not fit in u32"),
            (
                "asn-set s { 4294967296..4294967297 }",
                "does not fit in u32",
            ),
            ("asn-set s { 1 .. 2 }", "expected"),
            ("asn-set s { PRIVATE_ASX }", "expected"),
            ("asn-set s { private_as }", "expected"),
        ] {
            let (_, rendered) = diagnostics_of(source);
            assert!(rendered.contains(reason), "{source}: {rendered}");
        }
        // A one-value range is the exact member.
        let chain = compile_ok(
            "asn-set s { 5..5, 7 } policy p { term t { if route.origin-as in s { reject } } }",
        );
        assert_eq!(chain.asn_sets[0].asns(), &[5, 7]);
        assert_eq!(chain.asn_sets[0].ranges(), &[] as &[(u32, u32)]);
    }

    /// A set with ranges has no compile-time member list to iterate, so
    /// `for` over it is a compile error; probing it is fine.
    #[test]
    fn ranged_sets_are_not_iterable() {
        for set in ["64512..65534", "PRIVATE_AS", "1, 2..3"] {
            let (_, rendered) = diagnostics_of(&format!(
                "asn-set s {{ {set} }}
                 policy p {{ term t {{ for a in s {{ if a == 1 {{ reject }} }} accept }} }}"
            ));
            assert!(
                rendered.contains("asn-set `s` holds ranges and is not iterable"),
                "{set}: {rendered}"
            );
        }
        compile_ok(
            "asn-set s { 1, 2, 3 }
             policy p { term t { for a in s { if a == 1 { reject } } accept } }",
        );
    }

    #[test]
    fn ranges_canonicalize_for_set_identity() {
        let chain = compile_ok(
            "asn-set a { 1..3, 10, 4294967290..4294967295 }
             asn-set b { 4294967295, 2..3, 1..2, 10, 4294967290..4294967294, 2 }
             policy p { term t { if route.origin-as in a || route.origin-as in b { reject } } }",
        );
        assert_eq!(chain.asn_sets[0], chain.asn_sets[1]);
        assert_eq!(chain.asn_sets[0].asns(), &[10]);
        assert_eq!(
            chain.asn_sets[0].ranges(),
            &[(1, 3), (4_294_967_290, 4_294_967_295)]
        );
        let chain = compile_ok(
            "asn-set p { PRIVATE_AS, 64512 }
             policy q { term t { if route.origin-as in p { reject } } }",
        );
        assert!(
            chain.asn_sets[0].asns().is_empty(),
            "covered member dropped"
        );
        assert_eq!(
            chain.asn_sets[0].ranges(),
            &[(64_512, 65_534), (4_200_000_000, 4_294_967_294)]
        );
    }

    #[test]
    fn dataset_files_and_test_overrides_accept_ranges() {
        let text = "# invalid\n0\n64496..64511\nPRIVATE_AS   # RFC 6996\n4294967295\n";
        let data = parse_dataset_text(text, DatasetKind::Asn).expect("valid");
        let DatasetData::Asn(set) = &data else {
            panic!("asn data");
        };
        for (asn, member) in [
            (0, true),
            (64_495, false),
            (64_496, true),
            (65_534, true),
            (65_535, false),
            (4_200_000_000, true),
            (4_294_967_295, true),
        ] {
            assert_eq!(set.contains(asn), member, "{asn}");
        }
        // 64496..64511 and 64512..65534 touch and merge, and 4294967295
        // joins 4200000000..4294967294: one exact member, two ranges.
        assert_eq!(data.records(), 3);
        let err = parse_dataset_text("1\n9..1\n", DatasetKind::Asn).expect_err("empty");
        assert!(err.starts_with("line 2: invalid ASN range"), "{err}");
        let err = parse_dataset_text("1..2 3\n", DatasetKind::Asn).expect_err("two entries");
        assert!(err.contains("one entry per line"), "{err}");
        parse_dataset_text("1..2\n", DatasetKind::Community).expect_err("community file");

        let source = r#"
dataset asn-set bogons
policy p { term t { if route.origin-as in bogons { reject } } term rest { accept } }
test hit {
    dataset bogons { 64496..64511, PRIVATE_AS }
    route { prefix 192.0.2.0/24; as-path "4200000000" }
    expect p == reject
}
test miss {
    dataset bogons { 64496..64511, PRIVATE_AS }
    route { prefix 192.0.2.0/24; as-path "4294967295" }
    expect p == accept
}
"#;
        let report = run_rpol_tests(source).expect("compiles");
        assert_eq!(report.total, 2);
        assert!(report.all_passed(), "{:?}", report.failures);
    }

    #[test]
    fn route_key_refresh_scoping_sees_range_changes() {
        let old = parse_dataset_text("64512..65534\n", DatasetKind::Asn).unwrap();
        let new = parse_dataset_text("64512..65000\n", DatasetKind::Asn).unwrap();
        let prefix = super::v4(192, 0, 2, 0, 24);
        assert!(old.route_key_verdict_differs(&new, prefix, Some(65_001)));
        assert!(!old.route_key_verdict_differs(&new, prefix, Some(64_600)));
        assert!(!old.route_key_verdict_differs(&new, prefix, Some(1)));
    }

    #[test]
    fn fmt_keeps_ranges_and_private_as() {
        let source = "asn-set s { 64496..64511, PRIVATE_AS, 7 }\n";
        assert_eq!(format_rpol(source).unwrap(), source);
    }

    /// Ranges are part of the warm-checkpoint identity: two sets that differ
    /// only in their ranges answer differently, so they must not share an
    /// identity. An exact-only set keeps the bytes it had before ranges.
    #[test]
    fn ranges_take_part_in_the_checkpoint_identity() {
        use sha2::{Digest, Sha256};

        let identity = |members: &str| {
            crate::PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                "p".into(),
                std::sync::Arc::new(compile_ok(&format!(
                    "asn-set s {{ {members} }} \
                     policy p {{ term t {{ if route.origin-as in s {{ reject }} }} }}"
                ))),
            )])
            .warm_checkpoint_identity_v1()
            .unwrap()
        };
        // Pinned from the encoding before ranges existed.
        let exact = identity("64500, 64501");
        assert_eq!(
            Sha256::digest(&exact)
                .iter()
                .fold(String::new(), |mut hex, byte| {
                    let _ = write!(hex, "{byte:02x}");
                    hex
                }),
            "7d0bddd3507d0001244532c2e2a4415fd0bc3da02d4b606cb0ed042a769dfb4f",
            "{}",
            String::from_utf8_lossy(&exact)
        );
        assert_ne!(identity("100..200"), identity("300..400"));
        assert_ne!(identity("7, 100..200"), identity("7, 100..201"));
        assert_ne!(identity("PRIVATE_AS"), identity("64512..65534"));
        assert_eq!(
            identity("PRIVATE_AS"),
            identity("64512..65534, 4200000000..4294967294"),
            "PRIVATE_AS is its canonical ranges"
        );
    }
}

// ─── one family list: the enum, the language members, the wire ────

/// The language's family members, the `RouteFamily` enum and the wire
/// crate's one configured-family list must stay in step. `family_value`
/// ends in a catch-all that turns any unknown member into BGP-LS VPN, so
/// a member whose branch goes missing lowers to the wrong family instead
/// of failing; this pins every member to itself.
#[test]
fn family_value_round_trips_every_language_member() {
    use crate::rpol::typeck::FAMILY_MEMBERS;
    for member in FAMILY_MEMBERS {
        assert_eq!(
            crate::rpol::lower::family_value(member).as_str(),
            *member,
            "family member {member} must lower to itself"
        );
    }
}

/// Every pair the wire crate configures must resolve to a policy family:
/// a pair added to `CONFIGURED_FAMILIES` without a `RouteFamily` variant
/// would silently evaluate no policy for its routes.
#[test]
fn route_family_covers_every_configured_wire_family() {
    for &(_, afi, safi) in rustbgpd_wire::CONFIGURED_FAMILIES {
        assert!(
            crate::engine::RouteFamily::from_afi_safi(afi, safi).is_some(),
            "CONFIGURED_FAMILIES pair ({afi:?}, {safi:?}) has no RouteFamily"
        );
    }
}

mod chain_static_loop_fuel {
    use std::fmt::Write as _;
    use std::sync::Arc;

    use super::{RpolFile, SetStore, compile_rpol, route_ctx, run_rpol_tests, v4};
    use crate::compile::{ChainNodeBudget, compile_chain};
    use crate::engine::{NamedPolicy, PolicyAction, PolicyChain};
    use crate::eval::{EvalErrorKind, MAX_EVAL_COST};
    use rustbgpd_wire::RpkiValidation;

    fn asn_set_source(name: &str, count: u32) -> String {
        let mut out = format!("asn-set {name} {{ ");
        for asn in 1..=count {
            if asn > 1 {
                out.push_str(", ");
            }
            write!(out, "{asn}").unwrap();
        }
        out.push_str(" }\n");
        out
    }

    /// Exact boundary proof: a chain at `static_loop_iterations == MAX_EVAL_COST`
    /// is accepted by `ChainNodeBudget` and succeeds at runtime consuming
    /// exactly `MAX_EVAL_COST` fuel; one extra static iteration (`MAX_EVAL_COST + 1`)
    /// is refused by `ChainNodeBudget` and exhausts fuel if run unbudgeted.
    #[test]
    fn exact_limit_runs_and_one_over_is_refused() {
        let mut source = String::from("asn-set deny_asns { 65501 }\nasn-set one { 1 }\n");
        source.push_str(&asn_set_source("s4000", 4000));
        source.push_str("policy p50 {\n");
        for i in 0..50 {
            writeln!(
                source,
                "  term t{i} {{ for a in s4000 {{ if a in deny_asns {{ reject }} }} }}"
            )
            .unwrap();
        }
        source.push_str("}\npolicy p1 {\n");
        source.push_str("  term t0 { for a in one { if a in deny_asns { reject } } }\n");
        source.push_str("}\n");

        let file = RpolFile::parse(&source).expect("compiles");
        let mut store = SetStore::new();
        let p50 = Arc::new(file.compile_policy("p50", &[], &mut store).expect("p50"));
        let p1 = Arc::new(file.compile_policy("p1", &[], &mut store).expect("p1"));
        assert_eq!(p50.policies[0].static_loop_iterations, 200_000);
        assert_eq!(p1.policies[0].static_loop_iterations, 1);

        let named_p50 = NamedPolicy::from_rpol("p50".to_string(), Arc::clone(&p50));
        let named_p1 = NamedPolicy::from_rpol("p1".to_string(), Arc::clone(&p1));

        // 5 * 200_000 = 1_000_000 == MAX_EVAL_COST: budget accepts AND runtime runs clean.
        let mut budget = ChainNodeBudget::default();
        let exact_members = vec![named_p50.clone(); 5];
        for member in &exact_members {
            budget.add_named(member, &mut store).unwrap();
        }
        let exact_chain =
            compile_chain(&PolicyChain::from_named(exact_members.clone()), &mut store);
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);
        let (result, consumed) = exact_chain.evaluate_measuring_fuel(&ctx);
        assert_eq!(result.action, PolicyAction::Permit);
        assert_eq!(consumed, MAX_EVAL_COST);

        // +1 static loop iteration (1_000_001): budget refuses, and unbudgeted run exhausts fuel.
        let err = budget.add_named(&named_p1, &mut store).unwrap_err();
        assert!(err.contains("MAX_EVAL_COST"), "{err}");

        let mut over_members = exact_members;
        over_members.push(named_p1);
        let over_chain = compile_chain(&PolicyChain::from_named(over_members), &mut store);
        let (over_result, attr) = over_chain.evaluate_with_attribution(&ctx);
        assert_eq!(over_result.action, PolicyAction::Deny);
        assert_eq!(
            attr.eval_error.map(|e| e.kind),
            Some(EvalErrorKind::FuelExhausted)
        );
    }

    /// Static loop accounting matches runtime fuel across nested named-set
    /// loops, deduplicated asn-sets, `apply` calls (both sequential and inside
    /// a loop), mutually exclusive `if`/`else` branches, and ignores
    /// data-dependent route-attribute loops.
    #[test]
    fn nested_apply_dedup_if_else_and_route_attribute_loops() {
        let source = r"
asn-set deny_asns { 65501 }
asn-set dup { 1, 1, 2 }
asn-set s5 { 1, 2, 3, 4, 5 }
asn-set s10 { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }
asn-set s20 { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 }

policy helper10 {
    term t { for a in s10 { if a in deny_asns { reject } } }
}

policy helper20 {
    term t { for a in s20 { if a in deny_asns { reject } } }
}

policy nested {
    term t {
        for a in s10 {
            for b in s20 {
                if b in deny_asns { reject }
            }
        }
    }
}

policy dedup {
    term t { for a in dup { if a in deny_asns { reject } } }
}

policy apply_and_loop {
    term t {
        apply helper10
        apply helper10
        for a in s5 {
            apply helper10
        }
    }
}

policy branches {
    term t {
        if route.med == 1 {
            apply helper10
        } else {
            apply helper20
        }
    }
}

policy route_attr_only {
    term t {
        for c in route.communities {
            for a in s10 {
                if a in deny_asns { reject }
            }
        }
        for a in route.as-path {
            if a in deny_asns { reject }
        }
    }
}
";
        let file = RpolFile::parse(source).expect("compiles");
        let mut store = SetStore::new();
        let ctx = route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::NotFound);

        let mut check = |name: &str, expected_static: u64, expected_runtime: u64| {
            let compiled = file.compile_policy(name, &[], &mut store).unwrap();
            assert_eq!(
                compiled.policies[0].static_loop_iterations, expected_static,
                "{name} static"
            );
            let (result, consumed) = compiled.evaluate_measuring_fuel(&ctx);
            assert_eq!(result.action, PolicyAction::Permit, "{name} verdict");
            assert_eq!(consumed, expected_runtime, "{name} runtime fuel");
        };

        // Nested: 10 outer back-edges + 10 * 20 inner back-edges = 210.
        check("nested", 210, 210);
        // Deduplicated asn-set {1, 1, 2} iterates 2 elements.
        check("dedup", 2, 2);
        // Two sequential apply helper10 (20) + s5 loop * (1 + 10) (55) = 75.
        check("apply_and_loop", 75, 75);
        // Mutually exclusive if/else: max(10, 20) = 20 (on med=None, else runs -> 20).
        check("branches", 20, 20);
        // Route-attribute loops (even containing a named-set loop) count 0 statically.
        check("route_attr_only", 0, 0);
    }

    /// `test` blocks (`expect chain`) and `compile_rpol` (`zero_param_chain`)
    /// enforce the same cumulative static loop-iteration budget.
    #[test]
    fn test_runner_expect_chain_and_compile_rpol_enforce_budget() {
        let mut source = String::from("asn-set deny_asns { 65501 }\n");
        source.push_str(&asn_set_source("s4096", 4096));
        source.push_str("policy p {\n");
        for i in 0..81 {
            writeln!(
                source,
                "  term t{i} {{ for a in s4096 {{ if a in deny_asns {{ reject }} }} }}"
            )
            .unwrap();
        }
        source.push_str(
            "}\n\
             test over {\n\
               route { prefix 192.0.2.0/24 }\n\
               expect chain [p, p, p, p] == accept\n\
             }\n",
        );

        let report = run_rpol_tests(&source).expect("file parses");
        assert_eq!(report.total, 1);
        assert_eq!(report.failures.len(), 1);
        assert!(
            report.failures[0].message.contains("MAX_EVAL_COST"),
            "{}",
            report.failures[0].message
        );

        // Four distinct zero-param policies in one `compile_rpol` unit exceed MAX_EVAL_COST.
        let mut multi = String::from("asn-set deny_asns { 65501 }\n");
        multi.push_str(&asn_set_source("s4096", 4096));
        for p in 0..4 {
            writeln!(multi, "policy p{p} {{").unwrap();
            for i in 0..81 {
                writeln!(
                    multi,
                    "  term t{i} {{ for a in s4096 {{ if a in deny_asns {{ reject }} }} }}"
                )
                .unwrap();
            }
            multi.push_str("}\n");
        }
        let err = compile_rpol(&multi, &mut SetStore::new())
            .expect_err("zero-param chain over MAX_EVAL_COST must fail");
        let rendered = err.render("multi.rpol", &multi, false);
        assert!(rendered.contains("MAX_EVAL_COST"), "{rendered}");
    }
}

#[test]
fn route_type_local_matches_only_local_routes() {
    use crate::engine::RouteType;

    let chain = reject_if("route.route-type == local");
    for (route_type, expected) in [
        (Some(RouteType::Local), PolicyAction::Deny),
        (Some(RouteType::Internal), PolicyAction::Permit),
        (Some(RouteType::External), PolicyAction::Permit),
        (None, PolicyAction::Permit),
    ] {
        let mut ctx = route_ctx(v4(10, 0, 0, 0, 8), &[], RpkiValidation::NotFound);
        ctx.route_type = route_type;
        assert_eq!(chain.evaluate(&ctx).action, expected, "{route_type:?}");
    }
}

/// An empty branch that matches still skips the `else`.
#[test]
fn an_empty_branch_keeps_its_else_from_running() {
    let chain =
        compile_ok("policy p { term t { if route.local-pref >= 200 { } else { reject } accept } }");
    for (local_pref, expected) in [(200, PolicyAction::Permit), (199, PolicyAction::Deny)] {
        let ctx = med_lp_ctx(None, Some(local_pref));
        assert_eq!(chain.evaluate(&ctx).action, expected, "{local_pref}");
    }
}

/// A computed comparison with a missing operand is false, so one ahead of
/// the invalid check leaves an invalid route either rejected early or
/// rejected by the check. An action that fails there denies the route too.
/// One that can accept the route keeps the posture unknown.
#[test]
fn posture_sees_past_a_computed_comparison() {
    use crate::ir::{ValidationDimension, ValidationDisposition};

    for (state, dimension) in [
        ("route.rpki", ValidationDimension::Rpki),
        ("route.aspa", ValidationDimension::Aspa),
    ] {
        let posture = |terms: &str| {
            compile_ok(&format!("policy p {{ {terms} term rest {{ accept }} }}"))
                .invalid_validation_disposition(dimension, &mut 0, 100_000)
        };
        let check = format!("term check {{ if {state} == invalid {{ reject }} }}");
        for computed in [
            "route.communities.len >= 100",
            "route.origin-as >= 64512",
            "route.med + 1 >= 10",
        ] {
            for guard in [
                computed.to_string(),
                format!("!({computed})"),
                format!("{computed} && route.local-pref >= 200"),
                format!("{computed} || route.local-pref >= 200"),
            ] {
                assert_eq!(
                    posture(&format!("term first {{ if {guard} {{ reject }} }} {check}")),
                    ValidationDisposition::Enforced,
                    "{state}: reject if {guard}"
                );
                assert_eq!(
                    posture(&format!("term first {{ if {guard} {{ accept }} }} {check}")),
                    ValidationDisposition::Unknown,
                    "{state}: accept if {guard}"
                );
            }
            for (guard, expected) in [
                (
                    format!("{computed} || {state} == invalid"),
                    ValidationDisposition::Enforced,
                ),
                (
                    format!("{computed} && {state} == invalid"),
                    ValidationDisposition::Unknown,
                ),
            ] {
                assert_eq!(
                    posture(&format!("term check {{ if {guard} {{ reject }} }}")),
                    expected,
                    "{state}: only check is {guard}"
                );
            }
            assert_eq!(
                posture(&format!(
                    "term first {{ if {computed} {{ set med route.origin-as }} }} {check}"
                )),
                ValidationDisposition::Enforced,
                "{state}: action can fail behind {computed}"
            );
        }
    }
}

/// A loop or an action that can fail may reject an invalid route early, but
/// only an `accept` or `done` can let it out ahead of the check. As in a
/// configured chain, a source with several policies is a chain in source
/// order: `accept` continues with the next member.
#[test]
fn posture_sees_past_what_cannot_accept_the_route() {
    use crate::ir::{ValidationDimension, ValidationDisposition};

    let decls = "asn-set bad { 64512 }\ncommunity-set tags { 65000:1 }\n";
    for (state, dimension) in [
        ("route.rpki", ValidationDimension::Rpki),
        ("route.aspa", ValidationDimension::Aspa),
    ] {
        let posture = |policies: &str| {
            compile_ok(&format!("{decls}{policies}"))
                .invalid_validation_disposition(dimension, &mut 0, 100_000)
        };
        let check = format!("term check {{ if {state} == invalid {{ reject }} }}");
        for first in [
            "for asn in route.as-path { if route.as-path.len >= 33 { break } if asn in bad { reject } }",
            "for asn in route.as-path { if asn in bad { reject } else { continue } }",
            "for asn in route.as-path { reject }",
            "for c in route.communities { if c in tags { remove community c } }",
            "for asn in bad { for c in route.communities { if c == 65000:1 { reject } } }",
            "let m = route.med + 1; if m >= 10 { reject }",
            "set med route.origin-as",
            "remove large-community 65000:*:*",
            "remove community *",
            "remove community in tags",
        ] {
            assert_eq!(
                posture(&format!("policy p {{ term first {{ {first} }} {check} }}")),
                ValidationDisposition::Enforced,
                "{state}: {first}"
            );
            // Without the check nothing denies every invalid route.
            assert_eq!(
                posture(&format!("policy p {{ term first {{ {first} }} }}")),
                ValidationDisposition::Unknown,
                "{state}: only {first}"
            );
        }
        for first in [
            "for asn in route.as-path { if asn in bad { accept } }",
            "for asn in route.as-path { if asn in bad { done } }",
            "for asn in bad { for c in route.communities { if c == 65000:1 { accept } } }",
            "for asn in route.as-path { if asn in bad { reject } accept }",
            "for asn in route.as-path { if asn in bad { break } accept }",
            "if route.communities in tags { accept }",
        ] {
            let accepts = format!("policy p {{ term first {{ {first} }} {check} }}");
            assert_eq!(
                posture(&accepts),
                ValidationDisposition::Unknown,
                "{state}: {first}"
            );
            // A later member still sees a route the first one accepts, and a
            // member after the check never sees an invalid one.
            for chain in [
                format!("{accepts} policy q {{ {check} }}"),
                format!("policy q {{ {check} }} {accepts}"),
            ] {
                assert_eq!(posture(&chain), ValidationDisposition::Enforced, "{chain}");
            }
        }
        // The loop may not run at all, or may stop before the element that
        // would be rejected, so a check only inside it proves nothing.
        for body in [
            format!("if {state} == invalid {{ reject }}"),
            format!("if asn in bad {{ break }} if {state} == invalid {{ reject }}"),
        ] {
            assert_eq!(
                posture(&format!(
                    "policy p {{ term only {{ for asn in route.as-path {{ {body} }} }} }}"
                )),
                ValidationDisposition::Unknown,
                "{state}: {body}"
            );
        }
    }
}

/// Random chains from every statement form the posture walk knows, against
/// random invalid routes: no route may be permitted where the walk says
/// enforced, or denied where it says unenforced.
#[expect(
    clippy::too_many_lines,
    reason = "the program generator is only used by this test"
)]
#[test]
fn posture_agrees_with_evaluation_on_random_chains() {
    use crate::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use crate::ir::{ValidationDimension, ValidationDisposition};
    use rustbgpd_wire::{AsPath, AsPathSegment, AspaValidation, LargeCommunity};
    use std::fmt::Write as _;

    /// `SplitMix64`.
    struct Random(u64);
    impl Random {
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            usize::try_from((z ^ (z >> 31)) % bound as u64).unwrap()
        }
        fn pick<T: Copy>(&mut self, from: &[T]) -> T {
            from[self.below(from.len())]
        }
    }

    fn guard(random: &mut Random, depth: usize) -> String {
        if depth > 0 && random.below(3) == 0 {
            let left = guard(random, depth - 1);
            let right = guard(random, depth - 1);
            return match random.below(3) {
                0 => format!("({left} && {right})"),
                1 => format!("({left} || {right})"),
                _ => format!("!({left})"),
            };
        }
        random
            .pick(&[
                "route.rpki == invalid",
                "route.rpki == invalid",
                "route.rpki != valid",
                "route.rpki == not-found",
                "route.aspa == invalid",
                "route.aspa == invalid",
                "route.aspa != unknown",
                "route.med >= 5",
                "route.origin-as in bad",
                "route.origin-as >= 3",
                "route.as-path.len >= 3",
                "route.communities in tags",
                "route.communities has 65000:2",
                "route.prefix in members",
                "route.origin-as in origins",
            ])
            .to_owned()
    }

    /// The statements of one body. An `if` body cannot hold a `for`.
    fn body(random: &mut Random, depth: usize, in_loop: bool, in_if: bool) -> String {
        let mut out = String::new();
        for _ in 0..=random.below(3) {
            match random.below(match (depth, in_if) {
                (0, _) => 9,
                (_, true) => 13,
                _ => 17,
            }) {
                0..=2 => {
                    let verdicts: &[&str] = if in_loop {
                        &["reject", "reject", "accept", "done", "break", "continue"]
                    } else {
                        &["reject", "reject", "accept", "done"]
                    };
                    // A deciding statement ends its body.
                    out.push_str(random.pick(verdicts));
                    return out;
                }
                3..=8 => out.push_str(random.pick(&[
                    "set local-pref 200; ",
                    "set med route.origin-as; ",
                    "prepend as path-first 1; ",
                    "add community 65000:2; ",
                    "remove large-community 65000:*:*; ",
                    "remove community *; ",
                    "remove community in tags; ",
                    "remove community not in tags; ",
                    "let m = route.origin-as; if m == 2 { reject } ",
                ])),
                9..=12 => {
                    let _ = write!(
                        out,
                        "if {} {{ {} }} ",
                        guard(random, 1),
                        body(random, depth - 1, in_loop, true)
                    );
                    if random.below(3) == 0 {
                        let _ = write!(
                            out,
                            "else {{ {} }} ",
                            body(random, depth - 1, in_loop, true)
                        );
                    }
                }
                _ => {
                    let form = random.below(3);
                    let inner = body(random, depth - 1, true, form == 0);
                    let _ = match form {
                        0 => write!(
                            out,
                            "for a in route.as-path {{ if a in bad {{ {inner} }} }} "
                        ),
                        1 => write!(
                            out,
                            "for c in route.communities {{ if c in tags {{ remove community c }} {inner} }} "
                        ),
                        _ => write!(out, "for a in bad {{ {inner} }} "),
                    };
                }
            }
        }
        out
    }

    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::new(DatasetHandle::new(
        "origins",
        DatasetKind::Asn,
        DatasetData::Asn(crate::sets::AsnSet::new([1, 4])),
    )));
    let chains: usize = std::env::var("POSTURE_CHAINS").map_or(4_000, |n| n.parse().unwrap());
    let mut random = Random(0x5EED);
    let (mut compiled, mut enforced, mut enforced_with_loop, mut unenforced) = (0, 0, 0, 0);
    for _ in 0..chains {
        let mut source = String::from(
            "asn-set bad { 2, 3 }\ncommunity-set tags { 65000:1 }\n\
             prefix-set members { 192.0.2.0/24 }\ndataset asn-set origins\n",
        );
        let members = 1 + random.below(3);
        for member in 0..members {
            let default =
                random.pick(&["", "", "default-action accept ", "default-action reject "]);
            let _ = write!(source, "policy p{member} {{ {default}");
            for term in 0..=random.below(3) {
                let _ = write!(
                    source,
                    "term t{term} {{ {} }} ",
                    body(&mut random, 3, false, false)
                );
            }
            source.push_str("}\n");
        }
        let Ok(file) = RpolFile::parse(&source) else {
            continue;
        };
        let mut store = SetStore::new();
        let chain = crate::PolicyChain::from_named(
            (0..members)
                .map(|member| {
                    let name = format!("p{member}");
                    let policy = file
                        .compile_policy_bound(&name, &[], &mut store, &bindings)
                        .unwrap()
                        .unwrap();
                    crate::NamedPolicy::from_rpol(name, Arc::new(policy))
                })
                .collect(),
        );
        compiled += 1;
        for dimension in [ValidationDimension::Rpki, ValidationDimension::Aspa] {
            let action = match chain
                .compiled()
                .invalid_validation_disposition(dimension, &mut 0, 100_000)
            {
                ValidationDisposition::Enforced => {
                    enforced += 1;
                    enforced_with_loop += usize::from(source.contains("for "));
                    PolicyAction::Deny
                }
                ValidationDisposition::Unenforced => {
                    unenforced += 1;
                    PolicyAction::Permit
                }
                ValidationDisposition::Unknown => continue,
            };
            for _ in 0..40 {
                let asns: Vec<u32> = (0..random.below(5))
                    .map(|_| random.pick(&[1, 2, 3, 4]))
                    .collect();
                let path = AsPath {
                    segments: vec![AsPathSegment::AsSequence(asns.clone())],
                };
                let communities: Vec<u32> = (0..random.below(3))
                    .map(|_| (65000 << 16) | random.pick(&[1, 2, 3]))
                    .collect();
                let mut route = RouteContext {
                    prefix: Some(v4(random.pick(&[192, 198]), 0, 2, 0, 24)),
                    communities: &communities,
                    large_communities: &[LargeCommunity::new(65000, 1, 1)],
                    as_path: Some(&path),
                    as_path_len: asns.len(),
                    origin_asn: asns.last().copied(),
                    validation_state: random.pick(&[
                        RpkiValidation::Valid,
                        RpkiValidation::Invalid,
                        RpkiValidation::NotFound,
                    ]),
                    aspa_state: random.pick(&[
                        AspaValidation::Valid,
                        AspaValidation::Invalid,
                        AspaValidation::Unknown,
                    ]),
                    med: random.pick(&[None, Some(1), Some(9)]),
                    ..route_ctx(v4(192, 0, 2, 0, 24), &[], RpkiValidation::Invalid)
                };
                match dimension {
                    ValidationDimension::Rpki => route.validation_state = RpkiValidation::Invalid,
                    ValidationDimension::Aspa => route.aspa_state = AspaValidation::Invalid,
                }
                assert_eq!(
                    chain.evaluate(&route).action,
                    action,
                    "{dimension:?}\n{source}{route:?}"
                );
            }
        }
    }
    eprintln!(
        "{chains} chains, {compiled} compiled, {enforced} enforced \
         ({enforced_with_loop} with a loop), {unenforced} unenforced"
    );
    assert!(compiled * 3 > chains, "{compiled} of {chains} compiled");
    assert!(enforced_with_loop > 20 && unenforced > 20);
}
