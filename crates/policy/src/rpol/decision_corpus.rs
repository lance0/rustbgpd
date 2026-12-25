//! The pinned `.rpol` decision corpus: every operator-facing program in
//! the tree, run against its own in-language test fixtures and a fixed
//! route matrix, with the verdict and the exact staged modifications
//! committed in `decision_corpus.golden`.
//!
//! Programs are the tracked `.rpol` files (with their imports) and the
//! ```` ```rpol ```` blocks of tracked Markdown files; Markdown blocks are
//! named by a content hash, so adding one elsewhere renames nothing.
//! `crates/policy/tests/decision_corpus/` holds small programs that give
//! every construct at least one case. The golden also records the
//! programs and policies that produce no case (and why), and a
//! per-construct count of the cases that executed it (a guard counts when
//! its term is evaluated, an action when its term matches); a construct no
//! case executes fails the test. Programs are identified by their
//! entrypoint and resolved imports. An evaluation error is recorded with
//! its outcome, which must be a deny with no modifications, and extended
//! communities carry their exact wire value. The golden also pins every
//! row each instantiation lowers to: its name (the name explain, test term
//! hits and policy stats show), its position, and its action with the
//! values, bindings and loop body it holds, though not its guard. A
//! lowering change that renames, reorders or refills a row fails like a
//! decision change, and two rows with one name fail outright.
//!
//! [`CONSTRUCTS`] is the exhaustive construct list: the name functions
//! below match every AST and IR enum they meet without a wildcard, and
//! destructure the AST structs and `RouteModifications` without a rest
//! pattern, so a new variant or field does not compile until it is named.
//! Parser sugar that desugars into an existing variant, or a new variant
//! mapped to an existing name, needs review to catch. The v1 construct
//! inventory in `docs/reference/v1-stable-surface.json` classifies every
//! name, and `scripts/check-v1-stable-surface.py` checks the two agree.
//!
//! A change to `decision_corpus.golden` is a behaviour change; justify it
//! in the PR. After an intentional change, rewrite the golden with
//! `RPOL_DECISION_GOLDEN_BLESS=1 cargo test -p rustbgpd-policy --lib
//! corpus_decisions_are_pinned` and review every changed line.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::ast::{
    ActionStmt, AsnSetDef, CallArg, CallStmt, CmpOp, CommunityArg, CommunityKind, CommunityLit,
    CommunitySetDef, DatasetDecl, DatasetEntryAst, ElseBody, ExpectCall, ExpectDef, ExpectVerdict,
    Expr, FieldPath, FnDef, FnLet, ForSource, ForStmt, IfBranch, IfStmt, NextHopArg, ParamType,
    PeerField, PolicyDef, PrefixEntryAst, PrefixSetDef, PrependAsArg, Rhs, RouteField, ScalarAttr,
    SourceFile, Stmt, TermDef, TestDatasetDef, TestDef, U32Arg, ValueExprAst, WithAssertion,
};
use super::diag::Spanned;
use super::testing::{Fixture, override_data, render_expect};
use super::typeck::{Field, resolve_field};
use super::{RpolFile, lower};
use crate::datasets::{DatasetBindings, DatasetHandle, DatasetKind};
use crate::engine::{
    CommunityMatch, NextHopAction, PolicyAction, PrependAs, RouteFamily, RouteModifications,
};
use crate::ir::{
    ArithOp, CommunityAttribute, CommunitySetRef, CompiledChain, DatasetProbe, LoopSource,
    MatchExpr, Term, TermAction, ValueExpr,
};
use crate::sets::{
    AsnMember, CommunityField, CommunityMember, CommunityPattern, SetStore, prefix_entry_matches,
};
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};

/// The curated programs that give every construct a case.
const CURATED: &str = "crates/policy/tests/decision_corpus/";

/// The fixed route matrix every zero-parameter policy runs against. It
/// is parsed by the in-language fixture parser, so the fields mean what
/// they mean in a `test` block.
const MATRIX: &str = r#"
policy corpus-matrix { term t { accept } }
test m01-v4-transit {
    route {
        prefix 192.0.2.0/24; next-hop 198.51.100.1; as-path "64500 64501 64502"
        communities [65000:100, 64500:1]; local-pref 100; med 50
        rpki valid; aspa valid; family ipv4-unicast; route-type external
    }
    peer { address 198.51.100.1; asn 64500; group "transit"; local-as 65000 }
    expect corpus-matrix == accept
}
test m02-v4-invalid-long {
    route {
        prefix 10.0.0.0/8; next-hop 198.51.100.9
        as-path "64496 64496 64496 64497 64498 64499 64500 64501 64502 64503 64504 64505"
        communities [65000:666, 65535:666, 64512:7]; med 1000
        rpki invalid; aspa invalid; family ipv4-unicast; route-type external
    }
    peer { address 198.51.100.9; asn 64496; group "peers"; local-as 65000 }
    expect corpus-matrix == accept
}
test m03-v6-tagged {
    route {
        prefix 2001:db8:100::/48; next-hop 2001:db8::1; as-path "64510 64511"
        communities [NO_EXPORT, 65000:200, 65001:999]
        large-communities [65000:1:2, 64510:0:1, 4200000000:7:7]
        ext-communities [RT:65000:1, RO:64510:5, OV_INVALID]
        local-pref 150; rpki not-found; aspa unknown; family ipv6-unicast; route-type external
    }
    peer { address 2001:db8::1; asn 64510; group "customers"; local-as 65000 }
    expect corpus-matrix == accept
}
test m04-bare {
    route { prefix 203.0.113.0/24 }
    expect corpus-matrix == accept
}
test m05-internal {
    route {
        prefix 203.0.113.128/25; next-hop 192.0.2.10; local-pref 300; med 0
        communities [65000:1, GRACEFUL_SHUTDOWN]; rpki valid; family ipv4-unicast
        route-type internal
    }
    peer { address 192.0.2.10; asn 65000; group "ibgp"; local-as 65000 }
    expect corpus-matrix == accept
}
test m06-local-as-set {
    route {
        prefix 198.51.100.0/24; as-path "64500 {64501 64502}"
        communities [BLACKHOLE, 64512:1, 65534:65535]
        large-communities [65000:0:0, 65000:1000:5]
        ext-communities [RT:192.0.2.1:7, OV_VALID]
        route-type local; family ipv4-unicast
    }
    peer { address 198.51.100.2; asn 4200000001; local-as 65000 }
    expect corpus-matrix == accept
}
test m07-default {
    route {
        prefix 0.0.0.0/0; next-hop 198.51.100.1; as-path "64500"; rpki not-found
        family ipv4-unicast; route-type external
    }
    peer { address 198.51.100.1; asn 64500; local-as 65000 }
    expect corpus-matrix == accept
}
test m08-host-routes {
    route {
        prefix 192.0.2.1/32; next-hop 198.51.100.7; as-path "64501 64500"
        communities [65000:100, 65000:200, 65000:300]; med 4294967295
        local-pref 4294967295; family ipv4-unicast; route-type external
    }
    peer { address 198.51.100.7; asn 64501; group "transit"; local-as 65000 }
    expect corpus-matrix == accept
}
test m09-evpn {
    route {
        prefix 192.0.2.0/24; family evpn; evpn-route-type 2
        ext-communities [RT:65000:100]; route-type internal
    }
    peer { address 192.0.2.20; asn 65000; group "rr-clients"; local-as 65000 }
    expect corpus-matrix == accept
}
test m10-v6-bogon {
    route {
        prefix 2001:db8::/32; next-hop 2001:db8::2; as-path "64512 64513"
        communities [65000:666]; large-communities [64512:666:0]
        rpki invalid; aspa valid; family ipv6-unicast; route-type external
    }
    peer { address 2001:db8::2; asn 64512; group "peers"; local-as 65000 }
    expect corpus-matrix == accept
}
"#;

#[derive(Default)]
struct Corpus {
    cases: Vec<String>,
    skipped: Vec<String>,
    counts: BTreeMap<&'static str, usize>,
    /// The IR term names each instantiation lowers to: the names explain,
    /// test term hits and policy stats show, pinned like decisions.
    names: BTreeMap<String, String>,
}

/// One program of the corpus.
struct Program {
    id: String,
    text: String,
    /// The file, for `.rpol` files (import resolution).
    path: Option<PathBuf>,
}

/// A short, stable content name for a block or raw-string program.
fn content_id(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(text.as_bytes());
    format!("{:016x}", u64::from_be_bytes(hash[..8].try_into().unwrap()))
}

impl Corpus {
    /// Record every row of every member of `chain` under `key`: its name and
    /// what it holds, so a rename and a moved action both show.
    /// Each row records its 1-based position, so the emission order is
    /// pinned too. A name repeated within one policy fails: it would make
    /// two stats rows indistinguishable.
    fn record_names(&mut self, key: &str, chain: &CompiledChain) {
        for policy in &chain.policies {
            let member = policy.name.as_deref().unwrap_or("-");
            let mut names = std::collections::HashSet::new();
            for (position, term) in policy.terms.iter().enumerate() {
                let name = term.name.as_deref().unwrap_or("-");
                assert!(
                    names.insert(name),
                    "{key}: policy {member} lowers two rows named {name}"
                );
                self.names.insert(
                    format!("{key} | row {member} {name}"),
                    format!("#{} {}", position + 1, row_contents(&term.action, chain)),
                );
            }
        }
    }

    /// Credit one case to every construct its evaluation of `ctx` reached:
    /// the guards and value nodes the evaluator visited, the actions of the
    /// terms (and loop-body terms) that executed, policy default fallbacks
    /// only when the fallback ran, declarations/set members only when probed
    /// or matched, and test-block grammar only for the executed `test` +
    /// `expect` case.
    #[expect(
        clippy::too_many_lines,
        reason = "one walk credits IR and AST constructs together from the same trace"
    )]
    fn count(
        &mut self,
        chain: &CompiledChain,
        policies: &[&PolicyDef],
        file: &RpolFile,
        ctx: &crate::RouteContext<'_>,
        test_case: Option<(&TestDef, &ExpectDef)>,
    ) {
        let mut evaluated = chain.zero_term_hits();
        let mut matched = chain.zero_term_hits();
        crate::eval::CORPUS_TRACE
            .with(|trace| *trace.borrow_mut() = Some(crate::eval::CorpusTrace::default()));
        let _ = chain.evaluate_recording_coverage(ctx, &mut evaluated, &mut matched);
        let trace = crate::eval::CORPUS_TRACE
            .with(|trace| trace.borrow_mut().take())
            .unwrap_or_default();
        let mut seen = Seen::new();
        let test_datasets: &[TestDatasetDef] = test_case.map_or(&[], |(test, _)| &test.datasets);
        let decls = FileDecls::new(&file.file);
        let eval_ctx = EvalCreditCtx {
            chain,
            decls: &decls,
            ctx,
            trace: &trace,
            test_datasets,
        };
        let mut matched_source_terms: Vec<std::collections::BTreeSet<&str>> = Vec::new();
        let mut loop_body_exec: Vec<std::collections::BTreeMap<&str, ExecutedLoopActions>> =
            Vec::new();
        let mut executed_fns: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for (index, policy) in chain.policies.iter().enumerate() {
            let mut source_terms = std::collections::BTreeSet::new();
            let mut term_loops: std::collections::BTreeMap<&str, ExecutedLoopActions> =
                std::collections::BTreeMap::new();
            for (term_index, term) in policy.terms.iter().enumerate() {
                visited_guards(&term.guard, &eval_ctx, &mut seen);
                if matched[index][term_index] > 0 {
                    ir_action(term, &eval_ctx, &mut seen);
                    record_executed_fn(&term.action, &mut executed_fns);
                    if let Some(name) = &term.name {
                        let source_term = name.split(['.', '/']).next().unwrap_or(name);
                        source_terms.insert(source_term);
                        if let TermAction::ForEach(node) = &term.action {
                            collect_executed_loop_actions(
                                node,
                                &trace,
                                term_loops.entry(source_term).or_default(),
                                &mut executed_fns,
                            );
                        }
                        credit_applied_callee_imports(name, &decls, &mut seen);
                    }
                }
            }
            matched_source_terms.push(source_terms);
            loop_body_exec.push(term_loops);
        }
        for (index, def) in policies.iter().enumerate() {
            let policy_reached = evaluated
                .get(index)
                .is_some_and(|rows| rows.iter().any(|&count| count > 0))
                || trace.default_actions.contains(&index);
            if !policy_reached {
                continue;
            }
            if def.name.span.file != 0 {
                seen.insert("ast.decl.import");
            }
            let slot = index.min(matched_source_terms.len() - 1);
            let source_terms = &matched_source_terms[slot];
            let term_loops = &loop_body_exec[slot];
            let term_exec = chain
                .policies
                .get(index)
                .map(|policy| {
                    ast_term_execution(
                        policy,
                        matched.get(index).map_or(&[][..], Vec::as_slice),
                        &trace.values,
                    )
                })
                .unwrap_or_default();
            // Destructured without `..`: a new policy-level form does not
            // compile until it is named.
            let PolicyDef {
                name: _,
                params,
                param_types,
                default_action,
                terms,
            } = def;
            for term in terms {
                let TermDef { name, stmts } = term;
                if source_terms.contains(name.node.as_str()) {
                    let loop_exec = term_loops.get(name.node.as_str());
                    let exec = term_exec
                        .get(name.node.as_str())
                        .cloned()
                        .unwrap_or_default();
                    ast_stmts(
                        stmts,
                        &decls,
                        &executed_fns,
                        loop_exec,
                        &exec,
                        false,
                        &mut seen,
                    );
                }
            }
            if default_action.is_some() && trace.default_actions.contains(&index) {
                seen.insert("ast.policy.default-action");
            }
            if !params.is_empty() {
                seen.insert("ast.policy.parameters");
            }
            for ty in param_types {
                seen.insert(param_type_name(*ty));
            }
        }
        if let Some((test, expect)) = test_case {
            test_expect_constructs(test, expect, &mut seen);
        }
        for name in seen {
            assert!(
                CONSTRUCTS.contains(&name),
                "construct {name} is missing from CONSTRUCTS"
            );
            *self.counts.entry(name).or_default() += 1;
        }
    }
}

fn verdict(result: &crate::PolicyResult, evaluation: &crate::PolicyEvaluation) -> String {
    let mut out = match result.action {
        PolicyAction::Permit => "permit".to_string(),
        PolicyAction::Deny => "deny".to_string(),
    };
    if let Some(error) = &evaluation.eval_error {
        // ADR-0103 Decision 4: an evaluation error denies and discards
        // every staged modification.
        assert!(
            result.action == PolicyAction::Deny && result.modifications.is_empty(),
            "an evaluation error must deny with no modifications"
        );
        out = format!("{out} (error {})", error.kind.label());
    }
    let mods = render_mods(&result.modifications);
    if !mods.is_empty() {
        out.push_str(" with ");
        out.push_str(&mods);
    }
    out
}

/// What one lowered row does, in `.rpol` action spelling: its verdict or
/// action and the modifications it stages.
pub(super) fn row_contents(action: &TermAction, chain: &CompiledChain) -> String {
    let staged = |verb: &str, mods: &RouteModifications| {
        let mods = render_mods(mods);
        if mods.is_empty() {
            verb.to_string()
        } else {
            format!("{verb} with {mods}")
        }
    };
    match action {
        TermAction::Permit(mods) => staged("accept", mods),
        TermAction::Done(mods) => staged("done", mods),
        TermAction::Deny => "reject".to_string(),
        TermAction::Continue(mods) => staged("continue", mods),
        TermAction::Bind { name, expr, .. } => format!("let {name} = {expr}"),
        TermAction::ForEach(node) => {
            let source = match node.source {
                LoopSource::Communities => "route.communities",
                LoopSource::AsPath => "route.as-path",
                LoopSource::AsnSet(set) => chain
                    .asn_set_names
                    .get(set.0 as usize)
                    .and_then(Option::as_deref)
                    .unwrap_or("?"),
            };
            let body: Vec<String> = node
                .body
                .iter()
                .map(|term| row_contents(&term.action, chain))
                .collect();
            format!("for {} in {source} {{ {} }}", node.var, body.join(" | "))
        }
        TermAction::Break => "break".to_string(),
        TermAction::ContinueLoop => "next iteration".to_string(),
        TermAction::CommunityVar { add, name, .. } => {
            format!("{} community {name}", if *add { "add" } else { "remove" })
        }
        TermAction::RemoveLargeCommunityAdmin { global_admin } => {
            format!("remove large-community {global_admin}:*:*")
        }
        TermAction::RemoveAllCommunities { attributes } => attributes
            .iter()
            .map(CommunityAttribute::remove_all_str)
            .collect::<Vec<_>>()
            .join("; "),
        TermAction::RemoveCommunitiesInSet {
            attribute,
            set,
            negate,
        } => format!(
            "remove {}{} in {}",
            attribute.keyword(),
            if *negate { " not" } else { "" },
            match set {
                crate::ir::CommunitySetRef::Set(id) => chain
                    .community_set_names
                    .get(id.0 as usize)
                    .and_then(Option::as_deref)
                    .unwrap_or("?"),
                crate::ir::CommunitySetRef::Dataset(id) => chain
                    .datasets
                    .get(id.0 as usize)
                    .map_or("?", |slot| &*slot.name),
            }
        ),
    }
}

/// Staged modifications in `.rpol` action spelling, in a fixed field
/// order and staged value order.
fn render_mods(mods: &RouteModifications) -> String {
    // Destructured without `..`: a new modification does not compile until
    // it is named here.
    let RouteModifications {
        set_local_pref,
        set_med,
        set_next_hop,
        communities_add,
        communities_remove,
        extended_communities_add,
        extended_communities_remove,
        large_communities_add,
        large_communities_remove,
        as_path_prepend,
        set_local_pref_computed,
        set_med_computed,
    } = mods;
    let std = |value: &u32| format!("{}:{}", value >> 16, value & 0xFFFF);
    let mut parts = Vec::new();
    // A lowered row stages computed values; an evaluated result never holds
    // one, so these render only in the term-name rows.
    if let Some(value) = set_local_pref {
        parts.push(format!("set local-pref {value}"));
    }
    if let Some(expr) = &set_local_pref_computed {
        parts.push(format!("set local-pref {expr}"));
    }
    if let Some(value) = set_med {
        parts.push(format!("set med {value}"));
    }
    if let Some(expr) = &set_med_computed {
        parts.push(format!("set med {expr}"));
    }
    match &set_next_hop {
        Some(NextHopAction::Self_) => parts.push("set next-hop self".to_string()),
        Some(NextHopAction::Specific(addr)) => parts.push(format!("set next-hop {addr}")),
        None => {}
    }
    // One part per prepend, in the order they run (each later one lands
    // to the left).
    for prepend in as_path_prepend {
        let asn = match prepend.asn {
            crate::engine::PrependAsn::Asn(asn) => asn.to_string(),
            crate::engine::PrependAsn::Computed(operand) => match operand {
                PrependAs::LocalAs => "self",
                PrependAs::PeerAs => "peer",
                PrependAs::OriginAs => "origin",
                PrependAs::PathFirst => "path-first",
            }
            .to_string(),
        };
        parts.push(format!("prepend as {asn} {}", prepend.count));
    }
    for (verb, values) in [("add", &communities_add), ("remove", &communities_remove)] {
        parts.extend(
            values
                .iter()
                .map(|v| format!("{verb} community {}", std(v))),
        );
    }
    for (verb, values) in [
        ("add", &large_communities_add),
        ("remove", &large_communities_remove),
    ] {
        parts.extend(values.iter().map(|v| format!("{verb} large-community {v}")));
    }
    for (verb, values) in [
        ("add", &extended_communities_add),
        ("remove", &extended_communities_remove),
    ] {
        parts.extend(
            values
                .iter()
                .map(|v| format!("{verb} ext-community {v} ({:#018x})", v.as_u64())),
        );
    }
    parts.join("; ")
}

fn evaluate(chain: &CompiledChain, fixture: &Fixture) -> String {
    let (result, evaluation) = chain.evaluate_with_attribution(&fixture.context());
    verdict(&result, &evaluation)
}

/// Compile a program standalone, or from its file with its imports.
fn compile_program(program: &Program) -> Option<RpolFile> {
    RpolFile::parse(&program.text).ok().or_else(|| {
        let path = program.path.as_ref()?;
        RpolFile::load(
            path,
            &[path.parent().unwrap().to_path_buf()],
            super::DEFAULT_MAX_GRAPH_BYTES,
        )
        .ok()
    })
}

/// The identity of a compiled program: the entrypoint and every module
/// its imports resolved to, in resolution order.
fn program_identity(program: &Program, file: Option<&RpolFile>) -> String {
    match file {
        Some(file) => content_id(
            &file
                .modules
                .iter()
                .map(|module| module.digest.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        ),
        None => content_id(&program.text),
    }
}

fn run_source(
    corpus: &mut Corpus,
    program: &Program,
    file: Option<&RpolFile>,
    matrix: &[(String, Fixture)],
) {
    let id = program.id.as_str();
    let Some(file) = file else {
        assert!(
            !id.starts_with(CURATED),
            "{id}: a curated corpus program does not compile"
        );
        corpus.skipped.push(format!(
            "{id}: does not compile (a deliberate error, or datasets bound by config)"
        ));
        return;
    };
    // The curated programs' own expectations must hold; elsewhere (fuzz
    // seeds, receipts) a failing in-language test is recorded.
    let report = file.run_tests();
    if id.starts_with(CURATED) {
        assert!(
            report.all_passed(),
            "{id}: in-language tests fail: {:?}",
            report.failures
        );
    } else if !report.all_passed() {
        let names: Vec<&str> = report.failures.iter().map(|f| f.name.as_str()).collect();
        corpus.skipped.push(format!(
            "{id}: in-language tests fail: {}",
            names.join(", ")
        ));
    }
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let policy_def = |name: &str| file.file.policies.iter().find(|p| p.name.node == name);

    // The program's own in-language expectations.
    for test in &file.file.tests {
        let fixture = Fixture::build(test);
        let mut bindings = DatasetBindings::new();
        for def in &test.datasets {
            let kind = lowerer
                .dataset_kind(&def.name.node)
                .expect("typechecked: override names a declared dataset");
            bindings.insert(Arc::new(DatasetHandle::new(
                &def.name.node,
                kind,
                override_data(kind, &def.entries),
            )));
        }
        for expect in &test.expects {
            let call = render_expect(expect);
            let line =
                match super::testing::assemble_chain(expect, &mut lowerer, &mut store, &bindings) {
                    Ok((mut chain, _)) => {
                        assert_eq!(chain.reads, Some(chain.walk_reads()), "{id}: {call}");
                        chain.local_asn = fixture.local_asn;
                        let defs: Vec<&PolicyDef> = expect
                            .calls
                            .iter()
                            .filter_map(|call| policy_def(&call.policy.node))
                            .collect();
                        corpus.count(
                            &chain,
                            &defs,
                            file,
                            &fixture.context(),
                            Some((test, expect)),
                        );
                        corpus.record_names(&format!("{id} | {call}"), &chain);
                        evaluate(&chain, &fixture)
                    }
                    Err(_) => "does not assemble".to_string(),
                };
            corpus
                .cases
                .push(format!("{id} | test {} | {call} => {line}", test.name.node));
        }
    }

    // Every zero-parameter policy against the route matrix.
    let empty = DatasetBindings::new();
    for def in &file.file.policies {
        let name = def.name.node.as_str();
        if !def.params.is_empty() {
            corpus.skipped.push(format!(
                "{id}: policy {name} takes parameters (in-language tests only)"
            ));
            continue;
        }
        let mut chain = lowerer.instantiate_member(name, &[], &mut store, &empty);
        if !lowerer.take_missing_datasets().is_empty() {
            corpus.skipped.push(format!(
                "{id}: policy {name} probes a dataset (in-language tests only)"
            ));
            continue;
        }
        // The answers stored with the spliced policy are those of a walk
        // over the policy as lowered.
        let unspliced = lowerer.instantiate_chain(name, &[], &mut store, &empty);
        assert_eq!(unspliced.reads, None, "{id}: {name}");
        assert_eq!(chain.reads, Some(unspliced.walk_reads()), "{id}: {name}");
        corpus.record_names(&format!("{id} | {name}"), &chain);
        for (route, fixture) in matrix {
            chain.local_asn = fixture.local_asn;
            corpus.count(&chain, &[def], file, &fixture.context(), None);
            let line = evaluate(&chain, fixture);
            corpus
                .cases
                .push(format!("{id} | {name} | {route} => {line}"));
        }
    }
}

/// The tracked files of the tree (`git ls-files`), or every file under
/// `root` outside dot directories and `target` when `root` is not a git
/// work tree.
fn tracked_files(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if !name.starts_with('.') && name != "target" {
                    walk(&path, out);
                }
            } else {
                out.push(path);
            }
        }
    }
    let listed = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--", "*.rpol", "*.md"])
        .output()
        .ok()
        .filter(|output| output.status.success());
    let mut files = Vec::new();
    if let Some(output) = listed {
        files.extend(
            output
                .stdout
                .split(|&byte| byte == 0)
                .filter(|name| !name.is_empty())
                .map(|name| root.join(String::from_utf8_lossy(name).as_ref()))
                .filter(|path| path.is_file()),
        );
    } else {
        walk(root, &mut files);
    }
    files.sort();
    files
}

/// Every `.rpol` file and every ```` ```rpol ```` Markdown block, in path
/// order.
fn programs(root: &Path) -> Vec<Program> {
    let mut out = Vec::new();
    for path in tracked_files(root) {
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        match path.extension().and_then(|ext| ext.to_str()) {
            Some("rpol") => {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push(Program {
                    id: rel,
                    text,
                    path: Some(path),
                });
            }
            Some("md") => {
                let text = std::fs::read_to_string(&path).unwrap();
                for body in markdown_blocks(&text) {
                    out.push(Program {
                        id: format!("{rel}#{}", content_id(&body)),
                        text: body,
                        path: None,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// The bodies of the ```` ```rpol ```` blocks of a Markdown file.
fn markdown_blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("```rpol\n") {
        let body = &rest[at + "```rpol\n".len()..];
        let Some(stop) = body.find("```") else { break };
        out.push(body[..stop].to_string());
        rest = &body[stop + 3..];
    }
    out
}

fn render(root: &Path) -> (String, Vec<&'static str>) {
    let matrix_file = RpolFile::parse(MATRIX).expect("the route matrix parses");
    let matrix: Vec<(String, Fixture)> = matrix_file
        .file
        .tests
        .iter()
        .map(|test| (test.name.node.clone(), Fixture::build(test)))
        .collect();
    let mut corpus = Corpus::default();
    let programs = programs(root);
    // A program that repeats an earlier one, entrypoint and resolved
    // imports alike (the generated receipt configs repeat a handful of
    // programs), decides identically; it is listed once against the first
    // copy instead of repeating its cases.
    let mut first_copy: BTreeMap<String, &str> = BTreeMap::new();
    let mut duplicates = Vec::new();
    for program in &programs {
        let file = compile_program(program);
        let identity = program_identity(program, file.as_ref());
        if let Some(first) = first_copy.get(&identity) {
            duplicates.push(format!("{} = {first}", program.id));
            continue;
        }
        first_copy.insert(identity, &program.id);
        run_source(&mut corpus, program, file.as_ref(), &matrix);
    }
    let mut out = String::new();
    writeln!(
        out,
        "# rpol decision corpus: {} programs, {} cases. Regenerate with\n\
         # RPOL_DECISION_GOLDEN_BLESS=1 cargo test -p rustbgpd-policy --lib corpus_decisions_are_pinned",
        programs.len(),
        corpus.cases.len()
    )
    .unwrap();
    out.push_str("\n## constructs (cases exercising each)\n");
    let uncovered = uncovered_constructs(&corpus.counts);
    for name in CONSTRUCTS {
        let count = corpus.counts.get(name).copied().unwrap_or(0);
        writeln!(out, "{name} {count}").unwrap();
    }
    out.push_str("\n## programs and policies without cases\n");
    for line in &corpus.skipped {
        writeln!(out, "{line}").unwrap();
    }
    out.push_str("\n## programs identical to an earlier one\n");
    for line in &duplicates {
        writeln!(out, "{line}").unwrap();
    }
    out.push_str(
        "\n## term names (every lowered row of every instantiation, with what it holds)\n",
    );
    for (key, names) in &corpus.names {
        writeln!(out, "{key} => {names}").unwrap();
    }
    out.push_str("\n## cases\n");
    for line in &corpus.cases {
        writeln!(out, "{line}").unwrap();
    }
    (out, uncovered)
}

fn uncovered_constructs(counts: &BTreeMap<&'static str, usize>) -> Vec<&'static str> {
    CONSTRUCTS
        .iter()
        .copied()
        .filter(|name| counts.get(name).copied().unwrap_or(0) == 0)
        .collect()
}

/// Every construct the counter knows: parser AST node kinds, the fields,
/// operators, operands, parameter types, families, declarations, set
/// members and test forms they carry, and compiled IR guards, actions and
/// modifications. Every name a function below returns must be listed here;
/// the stable-surface checker enforces that, and that the v1 inventory
/// classifies exactly this list.
const CONSTRUCTS: &[&str] = &[
    "ast.policy.default-action",
    "ast.policy.parameters",
    "ast.stmt.if",
    "ast.stmt.else-if",
    "ast.stmt.else",
    "ast.stmt.nested-if",
    "ast.stmt.for",
    "ast.stmt.call",
    "ast.for.field",
    "ast.for.set",
    "ast.action.accept",
    "ast.action.done",
    "ast.action.reject",
    "ast.action.set-local-pref",
    "ast.action.set-med",
    "ast.action.set-next-hop-self",
    "ast.action.set-next-hop-address",
    "ast.action.set-next-hop-parameter",
    "ast.action.community-literal",
    "ast.action.large-community-admin-wildcard",
    "ast.action.community-all",
    "ast.action.community-binding",
    "ast.action.community-in-set",
    "ast.action.community-not-in-set",
    "ast.community.add",
    "ast.community.remove",
    "ast.community.kind.standard",
    "ast.community.kind.large",
    "ast.community.kind.extended",
    "ast.community.kind.any",
    "ast.literal.standard",
    "ast.literal.large",
    "ast.literal.route-target",
    "ast.literal.route-origin",
    "ast.literal.route-target-ipv4",
    "ast.literal.route-origin-ipv4",
    "ast.literal.well-known-ext",
    "ast.literal.link-bandwidth",
    "ast.literal.color",
    "ast.literal.raw-ext",
    "ast.action.prepend",
    "ast.action.let",
    "ast.action.break",
    "ast.action.continue",
    "ast.expr.or",
    "ast.expr.and",
    "ast.expr.not",
    "ast.expr.cmp",
    "ast.expr.in",
    "ast.expr.ident-in",
    "ast.expr.has",
    "ast.expr.has-parameter",
    "ast.expr.exists",
    "ast.expr.matches",
    "ast.expr.contains",
    "ast.contains.literal",
    "ast.contains.parameter",
    "ast.expr.value-cmp",
    "ast.expr.apply",
    "ast.call-arg.integer",
    "ast.call-arg.name",
    "ast.call-arg.community",
    "ast.call-arg.ip",
    "ast.value.literal",
    "ast.value.community",
    "ast.value.identifier",
    "ast.value.field",
    "ast.value.arithmetic",
    "ast.value.call",
    "ast.arith.add",
    "ast.arith.sub",
    "ast.arith.mul",
    "ast.arith.div",
    "ast.arith.rem",
    "ast.cmp.eq",
    "ast.cmp.ne",
    "ast.cmp.ge",
    "ast.cmp.le",
    "ast.rhs.integer",
    "ast.rhs.identifier",
    "ast.rhs.ip",
    "ast.rhs.prefix",
    "ast.rhs.string",
    "ast.rhs.field",
    "ast.field.route.prefix",
    "ast.field.route.communities",
    "ast.field.route.large-communities",
    "ast.field.route.ext-communities",
    "ast.field.route.any-community",
    "ast.field.route.as-path",
    "ast.field.route.as-path.len",
    "ast.field.route.as-path.first",
    "ast.field.route.as-path.unique-len",
    "ast.field.route.communities.len",
    "ast.field.route.large-communities.len",
    "ast.field.route.ext-communities.len",
    "ast.field.route.origin-as",
    "ast.field.route.local-pref",
    "ast.field.route.med",
    "ast.field.route.next-hop",
    "ast.field.route.rpki",
    "ast.field.route.aspa",
    "ast.field.route.route-type",
    "ast.field.route.evpn-route-type",
    "ast.field.route.family",
    "ast.field.peer.address",
    "ast.field.peer.asn",
    "ast.field.peer.group",
    "ast.family.ipv4-unicast",
    "ast.family.ipv6-unicast",
    "ast.family.ipv4-labeled-unicast",
    "ast.family.ipv6-labeled-unicast",
    "ast.family.vpnv4",
    "ast.family.vpnv6",
    "ast.family.ipv4-flowspec",
    "ast.family.ipv6-flowspec",
    "ast.family.vpnv4-flowspec",
    "ast.family.vpnv6-flowspec",
    "ast.family.evpn",
    "ast.family.rtc",
    "ast.family.bgp-ls",
    "ast.family.bgp-ls-vpn",
    "ast.prepend.self",
    "ast.prepend.peer",
    "ast.prepend.origin",
    "ast.prepend.path-first",
    "ast.prepend.literal",
    "ast.prepend.parameter",
    "ast.prepend.count.literal",
    "ast.prepend.count.parameter",
    "ast.param.u32",
    "ast.param.prefix-set",
    "ast.param.community-set",
    "ast.param.asn-set",
    "ast.param.community",
    "ast.param.ip",
    "ast.decl.import",
    "ast.decl.prefix-set",
    "ast.decl.prefix-set.ge-le",
    "ast.decl.community-set",
    "ast.decl.asn-set",
    "ast.decl.as-path-set",
    "ast.decl.dataset.prefix-set",
    "ast.decl.dataset.asn-set",
    "ast.decl.dataset.community-set",
    "ast.decl.fn",
    "ast.decl.fn.let",
    "ast.decl.test",
    "ast.set.community.standard",
    "ast.set.community.large",
    "ast.set.community.route-target",
    "ast.set.community.route-origin",
    "ast.set.community.well-known-ext",
    "ast.set.community.link-bandwidth",
    "ast.set.community.color",
    "ast.set.community.raw-ext",
    "ast.set.pattern.standard",
    "ast.set.pattern.large",
    "ast.set.pattern.route-target",
    "ast.set.pattern.route-origin",
    "ast.set.pattern-field.range",
    "ast.set.pattern-field.private-as",
    "ast.set.asn.range",
    "ast.set.asn.private-as",
    "ast.test.dataset-override",
    "ast.test.route.prefix",
    "ast.test.route.communities",
    "ast.test.route.large-communities",
    "ast.test.route.ext-communities",
    "ast.test.route.as-path",
    "ast.test.route.next-hop",
    "ast.test.route.local-pref",
    "ast.test.route.med",
    "ast.test.route.rpki",
    "ast.test.route.aspa",
    "ast.test.route.route-type",
    "ast.test.route.evpn-route-type",
    "ast.test.route.family",
    "ast.test.peer.address",
    "ast.test.peer.asn",
    "ast.test.peer.local-as",
    "ast.test.peer.group",
    "ast.test.expect.chain",
    "ast.test.expect.with-only",
    "ast.test.expect.accept",
    "ast.test.expect.reject",
    "ast.test.expect.error",
    "ast.test.with.local-pref",
    "ast.test.with.med",
    "ast.test.with.next-hop",
    "ast.test.with.community",
    "ast.test.with.prepend",
    "ast.test.with.prepend-path",
    "ast.test.with.removes",
    "ast.test.with.removes-large-admin",
    "ast.test.with.removes-all",
    "ast.test.with.not-removed",
    "ast.test.with.without-community",
    "ast.test.with.without.local-pref",
    "ast.test.with.without.med",
    "ast.test.with.without.next-hop",
    "ast.test.with.without.prepend",
    "ir.guard.true",
    "ir.guard.prefix-in-set",
    "ir.guard.address-in-set",
    "ir.guard.prefix-eq",
    "ir.guard.prefix-ne",
    "ir.guard.community-contains",
    "ir.guard.community-in-set",
    "ir.guard.community-kind-in-set",
    "ir.guard.as-path-matches",
    "ir.guard.as-path-matches-set",
    "ir.guard.as-path-len",
    "ir.guard.origin-as-eq",
    "ir.guard.origin-as-ne",
    "ir.guard.origin-as-in-set",
    "ir.guard.as-path-in-set",
    "ir.guard.peer-as-in-set",
    "ir.guard.local-pref",
    "ir.guard.med",
    "ir.guard.next-hop-eq",
    "ir.guard.next-hop-eq-peer",
    "ir.guard.next-hop-ne",
    "ir.guard.next-hop-ne-peer",
    "ir.guard.neighbor-in",
    "ir.guard.neighbor-ne",
    "ir.guard.route-type-is",
    "ir.guard.route-type-ne",
    "ir.guard.evpn-route-type-is",
    "ir.guard.evpn-route-type-ne",
    "ir.guard.family-is",
    "ir.guard.family-ne",
    "ir.guard.rpki-is",
    "ir.guard.aspa-is",
    "ir.guard.value-cmp",
    "ir.guard.exists",
    "ir.guard.local-in-asn-set",
    "ir.guard.local-in-community-set",
    "ir.guard.in-dataset",
    "ir.guard.and",
    "ir.guard.or",
    "ir.guard.not",
    "ir.value.const",
    "ir.value.community",
    "ir.value.field",
    "ir.value.local",
    "ir.value.binary",
    "ir.value.min",
    "ir.value.max",
    "ir.value.clamp",
    "ir.action.permit",
    "ir.action.done",
    "ir.action.deny",
    "ir.action.continue",
    "ir.action.bind",
    "ir.action.for-each",
    "ir.action.break",
    "ir.action.continue-loop",
    "ir.action.community-var",
    "ir.action.remove-large-community-admin",
    "ir.action.remove-all-communities",
    "ir.action.remove-communities-in-set",
    "ir.mod.set-local-pref",
    "ir.mod.set-local-pref-computed",
    "ir.mod.set-med",
    "ir.mod.set-med-computed",
    "ir.mod.set-next-hop",
    "ir.mod.prepend",
    "ir.mod.prepend-computed",
    "ir.mod.community-add",
    "ir.mod.community-remove",
    "ir.mod.large-community-add",
    "ir.mod.large-community-remove",
    "ir.mod.ext-community-add",
    "ir.mod.ext-community-remove",
];

type Seen = std::collections::BTreeSet<&'static str>;

/// Destructured declarations of one parsed [`SourceFile`], held so credit
/// checks remain compile-time exhaustive over `SourceFile`'s fields.
struct FileDecls<'a> {
    prefix_sets: &'a [PrefixSetDef],
    community_sets: &'a [CommunitySetDef],
    asn_sets: &'a [AsnSetDef],
    as_path_sets: &'a [super::ast::AsPathSetDef],
    datasets: &'a [DatasetDecl],
    fns: &'a [FnDef],
    policies: &'a [PolicyDef],
}

impl<'a> FileDecls<'a> {
    fn new(file: &'a SourceFile) -> Self {
        // Destructured without `..`: a new declaration kind does not compile
        // until it is wired here.
        let SourceFile {
            // Dissolved by the resolver; `ast.decl.import` reads span files.
            imports: _,
            prefix_sets,
            community_sets,
            asn_sets,
            as_path_sets,
            datasets,
            fns,
            policies,
            // Credited per executed `test` + `expect` case.
            tests: _,
            // Lookup cache over the declarations above.
            names: _,
        } = file;
        Self {
            prefix_sets,
            community_sets,
            asn_sets,
            as_path_sets,
            datasets,
            fns,
            policies,
        }
    }
}

/// Evaluation context for execution-accurate IR and set/declaration crediting.
struct EvalCreditCtx<'a> {
    chain: &'a CompiledChain,
    decls: &'a FileDecls<'a>,
    ctx: &'a crate::RouteContext<'a>,
    trace: &'a crate::eval::CorpusTrace,
    test_datasets: &'a [TestDatasetDef],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LoopActionKind {
    Permit,
    Done,
    Deny,
    SetLocalPref,
    SetMed,
    SetNextHopSelf,
    SetNextHopSpecific(std::net::IpAddr),
    Prepend,
    CommunityLit(bool, CommunityAttribute),
    Bind,
    Break,
    ContinueLoop,
    CommunityVar,
    RemoveLargeAdmin,
    RemoveAll,
    RemoveInSet,
    ForEach,
}

/// Which loop-body IR actions actually executed inside one source term's loop(s).
#[derive(Default)]
struct ExecutedLoopActions {
    ran_any_guard: bool,
    actions: std::collections::HashSet<LoopActionKind>,
}

fn record_loop_mods(mods: &RouteModifications, out: &mut ExecutedLoopActions) {
    if mods.set_local_pref.is_some() || mods.set_local_pref_computed.is_some() {
        out.actions.insert(LoopActionKind::SetLocalPref);
    }
    if mods.set_med.is_some() || mods.set_med_computed.is_some() {
        out.actions.insert(LoopActionKind::SetMed);
    }
    match mods.set_next_hop {
        Some(crate::NextHopAction::Self_) => {
            out.actions.insert(LoopActionKind::SetNextHopSelf);
        }
        Some(crate::NextHopAction::Specific(addr)) => {
            out.actions.insert(LoopActionKind::SetNextHopSpecific(addr));
        }
        None => {}
    }
    if !mods.as_path_prepend.is_empty() {
        out.actions.insert(LoopActionKind::Prepend);
    }
    if !mods.communities_add.is_empty() {
        out.actions.insert(LoopActionKind::CommunityLit(
            true,
            CommunityAttribute::Standard,
        ));
    }
    if !mods.communities_remove.is_empty() {
        out.actions.insert(LoopActionKind::CommunityLit(
            false,
            CommunityAttribute::Standard,
        ));
    }
    if !mods.extended_communities_add.is_empty() {
        out.actions.insert(LoopActionKind::CommunityLit(
            true,
            CommunityAttribute::Extended,
        ));
    }
    if !mods.extended_communities_remove.is_empty() {
        out.actions.insert(LoopActionKind::CommunityLit(
            false,
            CommunityAttribute::Extended,
        ));
    }
    if !mods.large_communities_add.is_empty() {
        out.actions.insert(LoopActionKind::CommunityLit(
            true,
            CommunityAttribute::Large,
        ));
    }
    if !mods.large_communities_remove.is_empty() {
        out.actions.insert(LoopActionKind::CommunityLit(
            false,
            CommunityAttribute::Large,
        ));
    }
}

fn collect_executed_loop_actions<'a>(
    node: &'a crate::ir::ForEachNode,
    trace: &crate::eval::CorpusTrace,
    out: &mut ExecutedLoopActions,
    executed_fns: &mut std::collections::BTreeSet<&'a str>,
) {
    for body in &node.body {
        if trace
            .guards
            .contains(&std::ptr::from_ref(&body.guard).addr())
        {
            out.ran_any_guard = true;
        }
        if !trace.loop_terms.contains(&std::ptr::from_ref(body).addr()) {
            continue;
        }
        match &body.action {
            TermAction::Permit(mods) => {
                out.actions.insert(LoopActionKind::Permit);
                record_loop_mods(mods, out);
            }
            TermAction::Done(mods) => {
                out.actions.insert(LoopActionKind::Done);
                record_loop_mods(mods, out);
            }
            TermAction::Deny => {
                out.actions.insert(LoopActionKind::Deny);
            }
            TermAction::Continue(mods) => record_loop_mods(mods, out),
            TermAction::Bind { name, .. } => {
                if let Some((fn_name, _)) = name.split_once('(') {
                    executed_fns.insert(fn_name);
                }
                out.actions.insert(LoopActionKind::Bind);
            }
            TermAction::Break => {
                out.actions.insert(LoopActionKind::Break);
            }
            TermAction::ContinueLoop => {
                out.actions.insert(LoopActionKind::ContinueLoop);
            }
            TermAction::CommunityVar { .. } => {
                out.actions.insert(LoopActionKind::CommunityVar);
            }
            TermAction::RemoveLargeCommunityAdmin { .. } => {
                out.actions.insert(LoopActionKind::RemoveLargeAdmin);
            }
            TermAction::RemoveAllCommunities { .. } => {
                out.actions.insert(LoopActionKind::RemoveAll);
            }
            TermAction::RemoveCommunitiesInSet { .. } => {
                out.actions.insert(LoopActionKind::RemoveInSet);
            }
            TermAction::ForEach(inner) => {
                collect_executed_loop_actions(inner, trace, out, executed_fns);
                out.actions.insert(LoopActionKind::ForEach);
            }
        }
    }
}

// Known harness limit: predicate-position `if apply imported-p { ... }` lowers
// `imported-p` into a boolean `MatchExpr` without retaining the callee policy
// name in IR, and loop-body `apply` lowers to unnamed `ForEachNode::body`
// terms. Crediting `ast.decl.import` for those two forms would require
// carrying callee provenance in production IR/lowering.
fn credit_applied_callee_imports(ir_name: &str, decls: &FileDecls<'_>, seen: &mut Seen) {
    for segment in ir_name.split('/').skip(1) {
        let call = segment.split(':').next().unwrap_or(segment);
        let policy = call.split('(').next().unwrap_or(call);
        if decls
            .policies
            .iter()
            .any(|def| def.name.node == policy && def.name.span.file != 0)
        {
            seen.insert("ast.decl.import");
        }
    }
}

fn loop_action_executed(action: &ActionStmt, exec: &ExecutedLoopActions) -> bool {
    let has = |kind: LoopActionKind| exec.actions.contains(&kind);
    match action {
        ActionStmt::Accept(_) => has(LoopActionKind::Permit),
        ActionStmt::Done(_) => has(LoopActionKind::Done),
        ActionStmt::Reject(_) => has(LoopActionKind::Deny),
        ActionStmt::SetLocalPref(..) => has(LoopActionKind::SetLocalPref),
        ActionStmt::SetMed(..) => has(LoopActionKind::SetMed),
        ActionStmt::SetNextHop(NextHopArg::Self_(_), _) => has(LoopActionKind::SetNextHopSelf),
        ActionStmt::SetNextHop(NextHopArg::Addr(addr, _), _) => {
            has(LoopActionKind::SetNextHopSpecific(*addr))
        }
        ActionStmt::SetNextHop(NextHopArg::Param(_), _) => exec
            .actions
            .iter()
            .any(|kind| matches!(kind, LoopActionKind::SetNextHopSpecific(_))),
        ActionStmt::Prepend { .. } => has(LoopActionKind::Prepend),
        ActionStmt::Community { add, kind, arg, .. } => match arg {
            CommunityArg::Lit(_) => match kind {
                CommunityKind::Standard => has(LoopActionKind::CommunityLit(
                    *add,
                    CommunityAttribute::Standard,
                )),
                CommunityKind::Ext => has(LoopActionKind::CommunityLit(
                    *add,
                    CommunityAttribute::Extended,
                )),
                CommunityKind::Large => has(LoopActionKind::CommunityLit(
                    *add,
                    CommunityAttribute::Large,
                )),
                CommunityKind::Any => {
                    has(LoopActionKind::CommunityLit(
                        *add,
                        CommunityAttribute::Standard,
                    )) || has(LoopActionKind::CommunityLit(
                        *add,
                        CommunityAttribute::Extended,
                    )) || has(LoopActionKind::CommunityLit(
                        *add,
                        CommunityAttribute::Large,
                    ))
                }
            },
            CommunityArg::LargeAdminWildcard(_) => has(LoopActionKind::RemoveLargeAdmin),
            CommunityArg::All(_) => has(LoopActionKind::RemoveAll),
            CommunityArg::Var(_) => has(LoopActionKind::CommunityVar),
            CommunityArg::InSet { .. } => has(LoopActionKind::RemoveInSet),
        },
        ActionStmt::Let { .. } => has(LoopActionKind::Bind),
        ActionStmt::Break(_) => has(LoopActionKind::Break),
        ActionStmt::Continue(_) => has(LoopActionKind::ContinueLoop),
    }
}

/// The top-level actions and value expressions one source term actually
/// reached in a walk: an evaluation error can stop before later `set`
/// statements even though the term's guard matched.
#[derive(Default, Clone)]
struct AstTermExec {
    local_pref: bool,
    med: bool,
    completed: bool,
    lets: std::collections::BTreeSet<String>,
}

fn ast_term_execution(
    policy: &crate::ir::CompiledPolicy,
    matched: &[u64],
    visited_values: &std::collections::HashSet<usize>,
) -> std::collections::BTreeMap<String, AstTermExec> {
    let mut out: std::collections::BTreeMap<String, AstTermExec> =
        std::collections::BTreeMap::new();
    for (term_index, term) in policy.terms.iter().enumerate() {
        if matched.get(term_index).copied().unwrap_or(0) == 0 {
            continue;
        }
        let Some(name) = term.name.as_deref() else {
            continue;
        };
        let source_term = name.split(['.', '/']).next().unwrap_or(name);
        let exec = out.entry(source_term.to_string()).or_default();
        let mods = match &term.action {
            TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
                Some(mods)
            }
            _ => None,
        };
        if let Some(mods) = mods {
            let mut completed = true;
            if let Some(expr) = &mods.set_local_pref_computed {
                let ran = visited_values.contains(&std::ptr::from_ref(expr.as_ref()).addr());
                exec.local_pref |= ran;
                completed &= ran;
            }
            if let Some(expr) = &mods.set_med_computed {
                let ran = visited_values.contains(&std::ptr::from_ref(expr.as_ref()).addr());
                exec.med |= ran;
                completed &= ran;
            }
            if completed {
                exec.completed = true;
                exec.local_pref |= mods.set_local_pref.is_some();
                exec.med |= mods.set_med.is_some();
            }
        } else {
            match &term.action {
                TermAction::Bind { name, expr, .. } => {
                    if visited_values.contains(&std::ptr::from_ref(expr).addr()) {
                        exec.lets.insert(name.to_string());
                    }
                }
                TermAction::ForEach(_) => {}
                _ => exec.completed = true,
            }
        }
    }
    out
}

fn ast_action_executed(action: &ActionStmt, exec: &AstTermExec) -> bool {
    match action {
        ActionStmt::SetLocalPref(..) => exec.local_pref,
        ActionStmt::SetMed(..) => exec.med,
        ActionStmt::Let { name, .. } => exec.lets.contains(name.node.as_str()),
        _ => exec.completed,
    }
}

fn ast_stmts(
    stmts: &[Stmt],
    decls: &FileDecls<'_>,
    executed_fns: &std::collections::BTreeSet<&str>,
    loop_exec: Option<&ExecutedLoopActions>,
    term_exec: &AstTermExec,
    in_loop: bool,
    seen: &mut Seen,
) {
    for stmt in stmts {
        match stmt {
            Stmt::If(IfStmt {
                branches,
                else_body,
            }) => {
                seen.insert("ast.stmt.if");
                if branches.len() > 1 {
                    seen.insert("ast.stmt.else-if");
                }
                if else_body.is_some() {
                    seen.insert("ast.stmt.else");
                }
                for IfBranch {
                    cond,
                    body,
                    span: _,
                } in branches
                {
                    ast_expr(cond, decls, executed_fns, seen);
                    if body.iter().any(|s| matches!(s, Stmt::If(_))) {
                        seen.insert("ast.stmt.nested-if");
                    }
                    ast_stmts(
                        body,
                        decls,
                        executed_fns,
                        loop_exec,
                        term_exec,
                        in_loop,
                        seen,
                    );
                }
                if let Some(ElseBody { body, span: _ }) = else_body {
                    if body.iter().any(|s| matches!(s, Stmt::If(_))) {
                        seen.insert("ast.stmt.nested-if");
                    }
                    ast_stmts(
                        body,
                        decls,
                        executed_fns,
                        loop_exec,
                        term_exec,
                        in_loop,
                        seen,
                    );
                }
            }
            Stmt::Action(action) => {
                let executed = if in_loop {
                    loop_exec.is_some_and(|exec| loop_action_executed(action, exec))
                } else {
                    ast_action_executed(action, term_exec)
                };
                if executed {
                    ast_action(action, decls, executed_fns, seen);
                }
            }
            Stmt::Call(CallStmt {
                policy: _,
                args,
                span: _,
            }) => {
                ast_call_args(args, seen);
                seen.insert("ast.stmt.call");
            }
            Stmt::For(ForStmt {
                var: _,
                source,
                body,
                span: _,
            }) => {
                if in_loop
                    && !loop_exec
                        .is_some_and(|exec| exec.actions.contains(&LoopActionKind::ForEach))
                {
                    continue;
                }
                seen.insert("ast.stmt.for");
                let source = match source {
                    ForSource::Field(path) => {
                        ast_field(path, seen);
                        "ast.for.field"
                    }
                    ForSource::Set(_) => "ast.for.set",
                };
                seen.insert(source);
                if loop_exec.is_some_and(|exec| exec.ran_any_guard) {
                    ast_stmts(body, decls, executed_fns, loop_exec, term_exec, true, seen);
                }
            }
        }
    }
}

fn ast_action(
    action: &ActionStmt,
    decls: &FileDecls<'_>,
    executed_fns: &std::collections::BTreeSet<&str>,
    seen: &mut Seen,
) {
    let name = match action {
        ActionStmt::Accept(_) => "ast.action.accept",
        ActionStmt::Done(_) => "ast.action.done",
        ActionStmt::Reject(_) => "ast.action.reject",
        ActionStmt::SetLocalPref(value, _) => {
            ast_value(value, decls, executed_fns, seen);
            "ast.action.set-local-pref"
        }
        ActionStmt::SetMed(value, _) => {
            ast_value(value, decls, executed_fns, seen);
            "ast.action.set-med"
        }
        ActionStmt::SetNextHop(NextHopArg::Self_(_), _) => "ast.action.set-next-hop-self",
        ActionStmt::SetNextHop(NextHopArg::Addr(..), _) => "ast.action.set-next-hop-address",
        ActionStmt::SetNextHop(NextHopArg::Param(_), _) => "ast.action.set-next-hop-parameter",
        ActionStmt::Community {
            add,
            kind,
            arg,
            span: _,
        } => {
            seen.insert(if *add {
                "ast.community.add"
            } else {
                "ast.community.remove"
            });
            seen.insert(match kind {
                CommunityKind::Standard => "ast.community.kind.standard",
                CommunityKind::Large => "ast.community.kind.large",
                CommunityKind::Ext => "ast.community.kind.extended",
                CommunityKind::Any => "ast.community.kind.any",
            });
            match arg {
                CommunityArg::Lit(lit) => {
                    ast_literal(lit.node, seen);
                    "ast.action.community-literal"
                }
                CommunityArg::LargeAdminWildcard(_) => "ast.action.large-community-admin-wildcard",
                CommunityArg::All(_) => "ast.action.community-all",
                CommunityArg::Var(_) => "ast.action.community-binding",
                CommunityArg::InSet { negate: false, .. } => "ast.action.community-in-set",
                CommunityArg::InSet { negate: true, .. } => "ast.action.community-not-in-set",
            }
        }
        ActionStmt::Prepend {
            asn,
            count,
            span: _,
        } => {
            seen.insert(match count {
                U32Arg::Lit(..) => "ast.prepend.count.literal",
                U32Arg::Param(_) => "ast.prepend.count.parameter",
            });
            // Every argument form, then the operand it denotes: `origin`
            // and `path-first` arrive as a bare identifier.
            let form = match (asn, asn.operand()) {
                (PrependAsArg::SelfAs, _) => "ast.prepend.self",
                (PrependAsArg::Peer, _) => "ast.prepend.peer",
                (PrependAsArg::Value(_), Some(PrependAs::OriginAs)) => "ast.prepend.origin",
                (PrependAsArg::Value(_), Some(PrependAs::PathFirst)) => "ast.prepend.path-first",
                (PrependAsArg::Value(_), Some(PrependAs::LocalAs | PrependAs::PeerAs)) => {
                    unreachable!("self and peer have their own argument forms")
                }
                (PrependAsArg::Value(U32Arg::Lit(..)), None) => "ast.prepend.literal",
                (PrependAsArg::Value(U32Arg::Param(_)), None) => "ast.prepend.parameter",
            };
            seen.insert(form);
            "ast.action.prepend"
        }
        ActionStmt::Let { init, .. } => {
            ast_value(init, decls, executed_fns, seen);
            "ast.action.let"
        }
        ActionStmt::Break(_) => "ast.action.break",
        ActionStmt::Continue(_) => "ast.action.continue",
    };
    seen.insert(name);
}

fn ast_expr(
    expr: &Expr,
    decls: &FileDecls<'_>,
    executed_fns: &std::collections::BTreeSet<&str>,
    seen: &mut Seen,
) {
    let name = match expr {
        Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
            ast_expr(lhs, decls, executed_fns, seen);
            ast_expr(rhs, decls, executed_fns, seen);
            if matches!(expr, Expr::Or(..)) {
                "ast.expr.or"
            } else {
                "ast.expr.and"
            }
        }
        Expr::Not(inner, _) => {
            ast_expr(inner, decls, executed_fns, seen);
            "ast.expr.not"
        }
        Expr::Cmp { field, op, rhs, .. } => {
            ast_field(field, seen);
            ast_cmp(*op, seen);
            let operand = match rhs {
                Rhs::Int(..) => "ast.rhs.integer",
                Rhs::Ident(_) => "ast.rhs.identifier",
                Rhs::Ip(..) => "ast.rhs.ip",
                Rhs::Prefix(..) => "ast.rhs.prefix",
                Rhs::Str(_) => "ast.rhs.string",
                Rhs::Field(path) => {
                    ast_field(path, seen);
                    "ast.rhs.field"
                }
                // Parsed only so the typechecker can point at `has` and `in`;
                // no compiled program holds one.
                Rhs::Community(_) => unreachable!("typechecked: no community comparison"),
            };
            seen.insert(operand);
            "ast.expr.cmp"
        }
        Expr::In { field, .. } => {
            ast_field(field, seen);
            "ast.expr.in"
        }
        Expr::IdentIn { .. } => "ast.expr.ident-in",
        Expr::Has { field, lit } => {
            ast_literal(lit.node, seen);
            ast_field(field, seen);
            "ast.expr.has"
        }
        Expr::HasParam { field, .. } => {
            ast_field(field, seen);
            "ast.expr.has-parameter"
        }
        Expr::Exists { field, .. } => {
            ast_field(field, seen);
            "ast.expr.exists"
        }
        Expr::Matches { field, .. } => {
            ast_field(field, seen);
            "ast.expr.matches"
        }
        Expr::Contains { field, asn } => {
            seen.insert(match asn {
                U32Arg::Lit(..) => "ast.contains.literal",
                U32Arg::Param(_) => "ast.contains.parameter",
            });
            ast_field(field, seen);
            "ast.expr.contains"
        }
        Expr::ValueCmp { lhs, op, rhs, .. } => {
            ast_value(lhs, decls, executed_fns, seen);
            ast_value(rhs, decls, executed_fns, seen);
            ast_cmp(*op, seen);
            "ast.expr.value-cmp"
        }
        Expr::Apply {
            policy: _,
            args,
            span: _,
        } => {
            ast_call_args(args, seen);
            "ast.expr.apply"
        }
    };
    seen.insert(name);
}

fn ast_value(
    value: &ValueExprAst,
    decls: &FileDecls<'_>,
    executed_fns: &std::collections::BTreeSet<&str>,
    seen: &mut Seen,
) {
    let mut visiting_fns = std::collections::HashSet::new();
    ast_value_inner(value, decls, executed_fns, &mut visiting_fns, seen);
}

fn ast_value_inner<'a>(
    value: &'a ValueExprAst,
    decls: &'a FileDecls<'a>,
    executed_fns: &std::collections::BTreeSet<&str>,
    visiting_fns: &mut std::collections::HashSet<&'a str>,
    seen: &mut Seen,
) {
    let name = match value {
        ValueExprAst::Lit(..) => "ast.value.literal",
        ValueExprAst::Community(..) => "ast.value.community",
        ValueExprAst::Ident(_) => "ast.value.identifier",
        ValueExprAst::Field(path) => {
            ast_field(path, seen);
            "ast.value.field"
        }
        ValueExprAst::Binary { op, lhs, rhs, .. } => {
            ast_value_inner(lhs, decls, executed_fns, visiting_fns, seen);
            ast_value_inner(rhs, decls, executed_fns, visiting_fns, seen);
            seen.insert(match op {
                ArithOp::Add => "ast.arith.add",
                ArithOp::Sub => "ast.arith.sub",
                ArithOp::Mul => "ast.arith.mul",
                ArithOp::Div => "ast.arith.div",
                ArithOp::Rem => "ast.arith.rem",
            });
            "ast.value.arithmetic"
        }
        ValueExprAst::Call { name, args, .. } => {
            for arg in args {
                ast_value_inner(arg, decls, executed_fns, visiting_fns, seen);
            }
            if executed_fns.contains(name.node.as_str())
                && let Some(def) = decls.fns.iter().find(|f| f.name.node == name.node)
                && visiting_fns.insert(def.name.node.as_str())
            {
                let FnDef {
                    name: fn_name,
                    params: _,
                    lets,
                    result,
                } = def;
                seen.insert("ast.decl.fn");
                if fn_name.span.file != 0 {
                    seen.insert("ast.decl.import");
                }
                for FnLet { name: _, init } in lets {
                    seen.insert("ast.decl.fn.let");
                    ast_value_inner(init, decls, executed_fns, visiting_fns, seen);
                }
                ast_value_inner(result, decls, executed_fns, visiting_fns, seen);
                visiting_fns.remove(def.name.node.as_str());
            }
            "ast.value.call"
        }
    };
    seen.insert(name);
}

/// A community literal's form, as written in a `has` probe or an action.
fn ast_literal(lit: CommunityLit, seen: &mut Seen) {
    seen.insert(match lit {
        CommunityLit::Standard(_) => "ast.literal.standard",
        CommunityLit::Large(_) => "ast.literal.large",
        CommunityLit::Ext {
            route_target,
            ipv4_admin,
            global: _,
            local: _,
        } => match (route_target, ipv4_admin) {
            (true, false) => "ast.literal.route-target",
            (false, false) => "ast.literal.route-origin",
            (true, true) => "ast.literal.route-target-ipv4",
            (false, true) => "ast.literal.route-origin-ipv4",
        },
        CommunityLit::ExtRaw(raw) => match raw.to_be_bytes() {
            [0x43, 0, 0, 0, 0, 0, 0, 0..=2] => "ast.literal.well-known-ext",
            [0x40, 4, ..] => "ast.literal.link-bandwidth",
            [3, 0x0b, 0, 0, ..] => "ast.literal.color",
            _ => "ast.literal.raw-ext",
        },
    });
}

/// The argument forms of a policy call, in `apply`, a call statement or an
/// `expect`.
fn ast_call_args(args: &[Spanned<CallArg>], seen: &mut Seen) {
    for arg in args {
        seen.insert(match arg.node {
            CallArg::Int(_) => "ast.call-arg.integer",
            CallArg::Name(_) => "ast.call-arg.name",
            CallArg::Community(_) => "ast.call-arg.community",
            CallArg::Ip(_) => "ast.call-arg.ip",
        });
    }
}

fn ast_cmp(op: CmpOp, seen: &mut Seen) {
    seen.insert(match op {
        CmpOp::Eq => "ast.cmp.eq",
        CmpOp::Ne => "ast.cmp.ne",
        CmpOp::Ge => "ast.cmp.ge",
        CmpOp::Le => "ast.cmp.le",
    });
}

/// The route or peer field a typechecked path reads.
fn ast_field(path: &FieldPath, seen: &mut Seen) {
    seen.insert(match resolve_field(path).expect("typechecked field") {
        Field::Prefix => "ast.field.route.prefix",
        Field::Communities => "ast.field.route.communities",
        Field::LargeCommunities => "ast.field.route.large-communities",
        Field::ExtCommunities => "ast.field.route.ext-communities",
        Field::AnyCommunity => "ast.field.route.any-community",
        Field::AsPath => "ast.field.route.as-path",
        Field::AsPathLen => "ast.field.route.as-path.len",
        Field::PathScalar(crate::ir::AsPathField::First) => "ast.field.route.as-path.first",
        Field::PathScalar(crate::ir::AsPathField::UniqueLen) => {
            "ast.field.route.as-path.unique-len"
        }
        Field::CommunitiesLen => "ast.field.route.communities.len",
        Field::LargeCommunitiesLen => "ast.field.route.large-communities.len",
        Field::ExtCommunitiesLen => "ast.field.route.ext-communities.len",
        Field::OriginAs => "ast.field.route.origin-as",
        Field::LocalPref => "ast.field.route.local-pref",
        Field::Med => "ast.field.route.med",
        Field::NextHop => "ast.field.route.next-hop",
        Field::Rpki => "ast.field.route.rpki",
        Field::Aspa => "ast.field.route.aspa",
        Field::RouteType => "ast.field.route.route-type",
        Field::EvpnRouteType => "ast.field.route.evpn-route-type",
        Field::Family => "ast.field.route.family",
        Field::PeerAddress => "ast.field.peer.address",
        Field::PeerAsn => "ast.field.peer.asn",
        Field::PeerGroup => "ast.field.peer.group",
    });
}

fn param_type_name(ty: ParamType) -> &'static str {
    match ty {
        ParamType::U32 => "ast.param.u32",
        ParamType::PrefixSet => "ast.param.prefix-set",
        ParamType::CommunitySet => "ast.param.community-set",
        ParamType::AsnSet => "ast.param.asn-set",
        ParamType::Community => "ast.param.community",
        ParamType::Ip => "ast.param.ip",
    }
}

fn family_name(family: RouteFamily) -> &'static str {
    match family {
        RouteFamily::Ipv4Unicast => "ast.family.ipv4-unicast",
        RouteFamily::Ipv6Unicast => "ast.family.ipv6-unicast",
        RouteFamily::Ipv4LabeledUnicast => "ast.family.ipv4-labeled-unicast",
        RouteFamily::Ipv6LabeledUnicast => "ast.family.ipv6-labeled-unicast",
        RouteFamily::Vpnv4 => "ast.family.vpnv4",
        RouteFamily::Vpnv6 => "ast.family.vpnv6",
        RouteFamily::Ipv4Flowspec => "ast.family.ipv4-flowspec",
        RouteFamily::Ipv6Flowspec => "ast.family.ipv6-flowspec",
        RouteFamily::Vpnv4Flowspec => "ast.family.vpnv4-flowspec",
        RouteFamily::Vpnv6Flowspec => "ast.family.vpnv6-flowspec",
        RouteFamily::Evpn => "ast.family.evpn",
        RouteFamily::RtConstrain => "ast.family.rtc",
        RouteFamily::BgpLs => "ast.family.bgp-ls",
        RouteFamily::BgpLsVpn => "ast.family.bgp-ls-vpn",
    }
}

/// One executed `test` + `expect` case's test-grammar constructs: its own
/// fixture fields and its own expectation forms (never other tests or matrix
/// cases). Dataset overrides are credited when the evaluated chain probes that
/// dataset (`credit_dataset`).
fn test_expect_constructs(test: &TestDef, expect: &ExpectDef, seen: &mut Seen) {
    let TestDef {
        name: _,
        datasets: _,
        route,
        peer,
        expects: _,
    } = test;
    seen.insert("ast.decl.test");
    for field in route {
        seen.insert(match field {
            RouteField::Prefix(..) => "ast.test.route.prefix",
            RouteField::Communities(..) => "ast.test.route.communities",
            RouteField::LargeCommunities(..) => "ast.test.route.large-communities",
            RouteField::ExtCommunities(..) => "ast.test.route.ext-communities",
            RouteField::AsPath(_) => "ast.test.route.as-path",
            RouteField::NextHop(..) => "ast.test.route.next-hop",
            RouteField::LocalPref(..) => "ast.test.route.local-pref",
            RouteField::Med(..) => "ast.test.route.med",
            RouteField::Rpki(_) => "ast.test.route.rpki",
            RouteField::Aspa(_) => "ast.test.route.aspa",
            RouteField::RouteType(_) => "ast.test.route.route-type",
            RouteField::EvpnRouteType(..) => "ast.test.route.evpn-route-type",
            RouteField::Family(_) => "ast.test.route.family",
        });
    }
    for field in peer {
        seen.insert(match field {
            PeerField::Address(_) => "ast.test.peer.address",
            PeerField::Asn(_) => "ast.test.peer.asn",
            PeerField::LocalAs(_) => "ast.test.peer.local-as",
            PeerField::Group(_) => "ast.test.peer.group",
        });
    }
    let ExpectDef {
        chain,
        calls,
        verdict,
        with,
        with_only,
    } = expect;
    for ExpectCall { policy: _, args } in calls {
        ast_call_args(args, seen);
    }
    if *chain {
        seen.insert("ast.test.expect.chain");
    }
    if *with_only {
        seen.insert("ast.test.expect.with-only");
    }
    seen.insert(match verdict {
        ExpectVerdict::Accept => "ast.test.expect.accept",
        ExpectVerdict::Reject => "ast.test.expect.reject",
        ExpectVerdict::Error(_) => "ast.test.expect.error",
    });
    for assertion in with {
        seen.insert(match assertion {
            WithAssertion::LocalPref(_) => "ast.test.with.local-pref",
            WithAssertion::Med(_) => "ast.test.with.med",
            WithAssertion::NextHop(_) => "ast.test.with.next-hop",
            WithAssertion::Community(_) => "ast.test.with.community",
            WithAssertion::Prepend(..) => "ast.test.with.prepend",
            WithAssertion::PrependPath(_) => "ast.test.with.prepend-path",
            WithAssertion::Removes(_) => "ast.test.with.removes",
            WithAssertion::RemovesLargeAdmin(_) => "ast.test.with.removes-large-admin",
            WithAssertion::RemovesAll(_) => "ast.test.with.removes-all",
            WithAssertion::NotRemoved(_) => "ast.test.with.not-removed",
            WithAssertion::WithoutCommunity(_) => "ast.test.with.without-community",
            WithAssertion::Without(attr) => match attr {
                ScalarAttr::LocalPref => "ast.test.with.without.local-pref",
                ScalarAttr::Med => "ast.test.with.without.med",
                ScalarAttr::NextHop => "ast.test.with.without.next-hop",
                ScalarAttr::Prepend => "ast.test.with.without.prepend",
            },
        });
    }
}

fn host_prefix(ip: std::net::IpAddr) -> Prefix {
    match ip {
        std::net::IpAddr::V4(v4) => Prefix::V4(Ipv4Prefix::new(v4, 32)),
        std::net::IpAddr::V6(v6) => Prefix::V6(Ipv6Prefix::new(v6, 128)),
    }
}

fn asn_member_matches(member: AsnMember, asn: u32) -> bool {
    match member {
        AsnMember::Exact(exact) => asn == exact,
        AsnMember::Range { lo, hi } => (lo..=hi).contains(&asn),
        AsnMember::PrivateAs => rustbgpd_wire::is_private_asn(asn),
    }
}

#[derive(Clone, Copy)]
enum CommunityProbe<'a> {
    Route {
        ctx: &'a crate::RouteContext<'a>,
        kind: Option<CommunityAttribute>,
    },
    Standard(u32),
    Extended(rustbgpd_wire::ExtendedCommunity),
    Large(rustbgpd_wire::LargeCommunity),
}

fn community_member_matches(member: &CommunityMember, probe: CommunityProbe<'_>) -> bool {
    match probe {
        CommunityProbe::Standard(std_comm) => match member {
            CommunityMember::Exact(exact) => exact.matches_standard(std_comm),
            CommunityMember::Pattern(pat) => pat.matches_standard(std_comm),
        },
        CommunityProbe::Extended(ec) => match member {
            CommunityMember::Exact(exact) => exact.matches_ec(&ec),
            CommunityMember::Pattern(pat) => pat.matches_ec(&ec),
        },
        CommunityProbe::Large(lc) => match member {
            CommunityMember::Exact(exact) => exact.matches_large(&lc),
            CommunityMember::Pattern(pat) => pat.matches_large(&lc),
        },
        CommunityProbe::Route { ctx, kind } => {
            if let Some(kind) = kind
                && member.attribute() != kind
            {
                return false;
            }
            match member {
                CommunityMember::Exact(exact) => exact.matches_route_communities(ctx),
                CommunityMember::Pattern(pat) => match **pat {
                    CommunityPattern::Standard { .. } => {
                        ctx.communities.iter().any(|&c| pat.matches_standard(c))
                    }
                    CommunityPattern::Large { .. } => {
                        ctx.large_communities.iter().any(|lc| pat.matches_large(lc))
                    }
                    CommunityPattern::RouteTarget { .. } | CommunityPattern::RouteOrigin { .. } => {
                        ctx.extended_communities.iter().any(|ec| pat.matches_ec(ec))
                    }
                },
            }
        }
    }
}

fn credit_prefix_set(
    id: crate::ir::SetId,
    candidate: Option<Prefix>,
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let Some(name) = eval
        .chain
        .prefix_set_names
        .get(id.0 as usize)
        .and_then(Option::as_deref)
    else {
        return;
    };
    let Some(PrefixSetDef {
        name: def_name,
        entries,
    }) = eval.decls.prefix_sets.iter().find(|s| s.name.node == name)
    else {
        return;
    };
    seen.insert("ast.decl.prefix-set");
    if def_name.span.file != 0 {
        seen.insert("ast.decl.import");
    }
    if let Some(candidate) = candidate {
        for PrefixEntryAst { prefix, ge, le } in entries {
            if (ge.is_some() || le.is_some()) && prefix_entry_matches(*prefix, *ge, *le, candidate)
            {
                seen.insert("ast.decl.prefix-set.ge-le");
            }
        }
    }
}

// Known harness limit: `compile.rs::remap_asns` interns structurally identical
// `AsnSet`s (such as `PRIVATE_AS` and equivalent explicit ranges) under one
// `SetId` retaining only the first declaration name in `asn_set_names`.
// Disambiguating identically-valued differently-named declarations would
// require changing production set interning/IR tables.
fn credit_asn_set(
    id: crate::ir::SetId,
    candidates: &[u32],
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let Some(name) = eval
        .chain
        .asn_set_names
        .get(id.0 as usize)
        .and_then(Option::as_deref)
    else {
        return;
    };
    let Some(AsnSetDef {
        name: def_name,
        entries,
    }) = eval.decls.asn_sets.iter().find(|s| s.name.node == name)
    else {
        return;
    };
    seen.insert("ast.decl.asn-set");
    if def_name.span.file != 0 {
        seen.insert("ast.decl.import");
    }
    for member in entries {
        if candidates
            .iter()
            .any(|&asn| asn_member_matches(member.node, asn))
        {
            asn_member(member.node, seen);
        }
    }
}

fn credit_community_set(
    id: crate::ir::SetId,
    probes: &[CommunityProbe<'_>],
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let Some(name) = eval
        .chain
        .community_set_names
        .get(id.0 as usize)
        .and_then(Option::as_deref)
    else {
        return;
    };
    let Some(CommunitySetDef {
        name: def_name,
        entries,
    }) = eval
        .decls
        .community_sets
        .iter()
        .find(|s| s.name.node == name)
    else {
        return;
    };
    seen.insert("ast.decl.community-set");
    if def_name.span.file != 0 {
        seen.insert("ast.decl.import");
    }
    for member in entries {
        if probes
            .iter()
            .any(|&probe| community_member_matches(&member.node, probe))
        {
            community_member(&member.node, seen);
        }
    }
}

fn credit_as_path_set(id: crate::ir::SetId, eval: &EvalCreditCtx<'_>, seen: &mut Seen) {
    let Some(name) = eval
        .chain
        .as_path_set_names
        .get(id.0 as usize)
        .and_then(Option::as_deref)
    else {
        return;
    };
    let Some(def) = eval.decls.as_path_sets.iter().find(|s| s.name.node == name) else {
        return;
    };
    seen.insert("ast.decl.as-path-set");
    if def.name.span.file != 0 {
        seen.insert("ast.decl.import");
    }
}

enum DatasetCreditProbe<'a> {
    Prefix(Option<Prefix>),
    Asn(Vec<u32>),
    Community(Vec<CommunityProbe<'a>>),
}

fn credit_dataset(
    id: crate::ir::DatasetId,
    probe: &DatasetCreditProbe<'_>,
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let Some(slot) = eval.chain.datasets.get(id.0 as usize) else {
        return;
    };
    let Some(DatasetDecl {
        name: decl_name,
        kind,
        kind_span: _,
    }) = eval
        .decls
        .datasets
        .iter()
        .find(|d| d.name.node == *slot.name)
    else {
        return;
    };
    seen.insert(match kind {
        DatasetKind::Prefix => "ast.decl.dataset.prefix-set",
        DatasetKind::Asn => "ast.decl.dataset.asn-set",
        DatasetKind::Community => "ast.decl.dataset.community-set",
    });
    if decl_name.span.file != 0 {
        seen.insert("ast.decl.import");
    }
    let Some(TestDatasetDef { name: _, entries }) = eval
        .test_datasets
        .iter()
        .find(|d| d.name.node == *slot.name)
    else {
        return;
    };
    seen.insert("ast.test.dataset-override");
    for entry in entries {
        match (&entry.node, probe) {
            (
                DatasetEntryAst::Prefix(PrefixEntryAst { prefix, ge, le }),
                DatasetCreditProbe::Prefix(Some(candidate)),
            ) => {
                if (ge.is_some() || le.is_some())
                    && prefix_entry_matches(*prefix, *ge, *le, *candidate)
                {
                    seen.insert("ast.decl.prefix-set.ge-le");
                }
            }
            (DatasetEntryAst::Asn(member), DatasetCreditProbe::Asn(asns)) => {
                if asns.iter().any(|&asn| asn_member_matches(*member, asn)) {
                    asn_member(*member, seen);
                }
            }
            (DatasetEntryAst::Community(member), DatasetCreditProbe::Community(probes)) => {
                if probes.iter().any(|&p| community_member_matches(member, p)) {
                    community_member(member, seen);
                }
            }
            (
                DatasetEntryAst::Prefix(_)
                | DatasetEntryAst::Asn(_)
                | DatasetEntryAst::Community(_),
                _,
            ) => {}
        }
    }
}

fn credit_dataset_guard(
    probe: &DatasetProbe,
    id: crate::ir::DatasetId,
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let credit_probe = match probe {
        DatasetProbe::Prefix => DatasetCreditProbe::Prefix(eval.ctx.prefix),
        DatasetProbe::Address(field) => {
            DatasetCreditProbe::Prefix(field.read(eval.ctx).map(host_prefix))
        }
        DatasetProbe::OriginAs => {
            DatasetCreditProbe::Asn(eval.ctx.origin_asn.into_iter().collect())
        }
        DatasetProbe::AsPath(field) => {
            DatasetCreditProbe::Asn(field.read(eval.ctx).into_iter().collect())
        }
        DatasetProbe::PeerAs => DatasetCreditProbe::Asn(eval.ctx.peer_asn.into_iter().collect()),
        DatasetProbe::LocalAsn { .. } | DatasetProbe::ConstAsn(_) => DatasetCreditProbe::Asn(
            eval.trace
                .dataset_asn_probes
                .iter()
                .filter_map(|&(ds, asn)| (ds == id).then_some(asn))
                .collect(),
        ),
        DatasetProbe::Community => DatasetCreditProbe::Community(vec![CommunityProbe::Route {
            ctx: eval.ctx,
            kind: None,
        }]),
        DatasetProbe::CommunityKind(kind) => {
            DatasetCreditProbe::Community(vec![CommunityProbe::Route {
                ctx: eval.ctx,
                kind: Some(*kind),
            }])
        }
        DatasetProbe::LocalCommunity { .. } | DatasetProbe::ConstCommunity(_) => {
            DatasetCreditProbe::Community(
                eval.trace
                    .dataset_community_probes
                    .iter()
                    .filter_map(|&(ds, comm)| (ds == id).then_some(CommunityProbe::Standard(comm)))
                    .collect(),
            )
        }
    };
    credit_dataset(id, &credit_probe, eval, seen);
}

/// An asn-set or ASN dataset member's form; an exact ASN is the set itself.
fn asn_member(member: AsnMember, seen: &mut Seen) {
    let name = match member {
        AsnMember::Exact(_) => return,
        AsnMember::Range { .. } => "ast.set.asn.range",
        AsnMember::PrivateAs => "ast.set.asn.private-as",
    };
    seen.insert(name);
}

/// A community-set or community-dataset member: its exact kind, or its
/// pattern kind and field forms.
fn community_member(member: &CommunityMember, seen: &mut Seen) {
    let fields: Vec<CommunityField> = match member {
        CommunityMember::Exact(exact) => {
            seen.insert(match exact {
                CommunityMatch::Standard { .. } => "ast.set.community.standard",
                CommunityMatch::LargeCommunity { .. } => "ast.set.community.large",
                CommunityMatch::RouteTarget { .. } => "ast.set.community.route-target",
                CommunityMatch::RouteOrigin { .. } => "ast.set.community.route-origin",
                CommunityMatch::ExactExt(raw) => match raw.to_be_bytes() {
                    [0x43, 0, 0, 0, 0, 0, 0, 0..=2] => "ast.set.community.well-known-ext",
                    [0x40, 4, ..] => "ast.set.community.link-bandwidth",
                    [3, 0x0b, 0, 0, ..] => "ast.set.community.color",
                    _ => "ast.set.community.raw-ext",
                },
            });
            return;
        }
        CommunityMember::Pattern(pattern) => match **pattern {
            CommunityPattern::Standard { asn, value } => {
                seen.insert("ast.set.pattern.standard");
                vec![asn, value]
            }
            CommunityPattern::Large {
                global_admin,
                local_data1,
                local_data2,
            } => {
                seen.insert("ast.set.pattern.large");
                vec![global_admin, local_data1, local_data2]
            }
            CommunityPattern::RouteTarget { global, local } => {
                seen.insert("ast.set.pattern.route-target");
                vec![global, local]
            }
            CommunityPattern::RouteOrigin { global, local } => {
                seen.insert("ast.set.pattern.route-origin");
                vec![global, local]
            }
        },
    };
    for field in fields {
        seen.insert(match field {
            CommunityField::Range { lo, hi } if lo == hi => continue,
            CommunityField::Range { .. } => "ast.set.pattern-field.range",
            CommunityField::PrivateAs => "ast.set.pattern-field.private-as",
        });
    }
}

/// Credit the guard nodes of `expr` the evaluation visited: an `And` or
/// `Or` child after the short-circuit point stays uncredited.
fn visited_guards(expr: &MatchExpr, eval: &EvalCreditCtx<'_>, seen: &mut Seen) {
    if !eval.trace.guards.contains(&std::ptr::from_ref(expr).addr()) {
        return;
    }
    match expr {
        MatchExpr::And(children) | MatchExpr::Or(children) => {
            seen.insert(if matches!(expr, MatchExpr::And(_)) {
                "ir.guard.and"
            } else {
                "ir.guard.or"
            });
            for child in children {
                visited_guards(child, eval, seen);
            }
        }
        MatchExpr::Not(inner) => {
            seen.insert("ir.guard.not");
            visited_guards(inner, eval, seen);
        }
        leaf => ir_guard(leaf, eval, seen),
    }
}

/// Whether any node in `expr` was executed by `eval_value`.
fn value_tree_visited(expr: &ValueExpr, visited: &std::collections::HashSet<usize>) -> bool {
    if visited.contains(&std::ptr::from_ref(expr).addr()) {
        return true;
    }
    match expr {
        ValueExpr::Const(_)
        | ValueExpr::Community(_)
        | ValueExpr::Field(_)
        | ValueExpr::Local { .. } => false,
        ValueExpr::Binary { lhs, rhs, .. }
        | ValueExpr::Min(lhs, rhs)
        | ValueExpr::Max(lhs, rhs) => {
            value_tree_visited(lhs, visited) || value_tree_visited(rhs, visited)
        }
        ValueExpr::Clamp(v, lo, hi) => {
            value_tree_visited(v, visited)
                || value_tree_visited(lo, visited)
                || value_tree_visited(hi, visited)
        }
    }
}

/// The constructs an executed term's action uses; loop bodies credit only the
/// guards visited and actions whose body term actually executed.
/// Whether `mods` stages a computed (or, with `false`, a literal) prepend.
fn prepend_kind(prepends: &[crate::engine::AsPathPrepend], computed: bool) -> bool {
    prepends
        .iter()
        .any(|p| matches!(p.asn, crate::engine::PrependAsn::Computed(_)) == computed)
}

fn record_executed_fn<'a>(action: &'a TermAction, out: &mut std::collections::BTreeSet<&'a str>) {
    if let TermAction::Bind { name, .. } = action
        && let Some((fn_name, _)) = name.split_once('(')
    {
        out.insert(fn_name);
    }
}

fn credit_removal_in_set(
    attribute: CommunityAttribute,
    set: CommunitySetRef,
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let mut probes = vec![CommunityProbe::Route {
        ctx: eval.ctx,
        kind: Some(attribute),
    }];
    match attribute {
        CommunityAttribute::Standard => {
            for &(ref_set, value) in &eval.trace.removal_staged_standard {
                if ref_set == set {
                    probes.push(CommunityProbe::Standard(value));
                }
            }
        }
        CommunityAttribute::Extended => {
            for &(ref_set, value) in &eval.trace.removal_staged_extended {
                if ref_set == set {
                    probes.push(CommunityProbe::Extended(value));
                }
            }
        }
        CommunityAttribute::Large => {
            for &(ref_set, value) in &eval.trace.removal_staged_large {
                if ref_set == set {
                    probes.push(CommunityProbe::Large(value));
                }
            }
        }
    }
    match set {
        CommunitySetRef::Set(id) => credit_community_set(id, &probes, eval, seen),
        CommunitySetRef::Dataset(id) => {
            credit_dataset(id, &DatasetCreditProbe::Community(probes), eval, seen);
        }
    }
}

fn ir_action(term: &Term, eval: &EvalCreditCtx<'_>, seen: &mut Seen) {
    let mods = match &term.action {
        TermAction::Permit(mods) => {
            seen.insert("ir.action.permit");
            Some(mods)
        }
        TermAction::Done(mods) => {
            seen.insert("ir.action.done");
            Some(mods)
        }
        TermAction::Deny => {
            seen.insert("ir.action.deny");
            None
        }
        TermAction::Continue(mods) => {
            seen.insert("ir.action.continue");
            Some(mods)
        }
        TermAction::Bind { expr, .. } => {
            seen.insert("ir.action.bind");
            visited_values(expr, &eval.trace.values, seen);
            None
        }
        TermAction::ForEach(node) => {
            seen.insert("ir.action.for-each");
            if let LoopSource::AsnSet(id) = node.source {
                let asns = eval.chain.asn_sets[id.0 as usize].asns();
                credit_asn_set(id, asns, eval, seen);
            }
            for body in &node.body {
                visited_guards(&body.guard, eval, seen);
                if eval
                    .trace
                    .loop_terms
                    .contains(&std::ptr::from_ref(body).addr())
                {
                    ir_action(body, eval, seen);
                }
            }
            None
        }
        TermAction::Break => {
            seen.insert("ir.action.break");
            None
        }
        TermAction::ContinueLoop => {
            seen.insert("ir.action.continue-loop");
            None
        }
        TermAction::CommunityVar { .. } => {
            seen.insert("ir.action.community-var");
            None
        }
        TermAction::RemoveLargeCommunityAdmin { .. } => {
            seen.insert("ir.action.remove-large-community-admin");
            None
        }
        TermAction::RemoveAllCommunities { .. } => {
            seen.insert("ir.action.remove-all-communities");
            None
        }
        TermAction::RemoveCommunitiesInSet { attribute, set, .. } => {
            seen.insert("ir.action.remove-communities-in-set");
            credit_removal_in_set(*attribute, *set, eval, seen);
            None
        }
    };
    if let Some(mods) = mods {
        ir_mods(mods, &eval.trace.values, seen);
    }
}

/// The modification kinds a row stages, and the value nodes it executed.
fn ir_mods(mods: &RouteModifications, visited: &std::collections::HashSet<usize>, seen: &mut Seen) {
    // Destructured without `..`: a new modification does not compile until
    // it is named here.
    let RouteModifications {
        set_local_pref,
        set_med,
        set_next_hop,
        communities_add,
        communities_remove,
        extended_communities_add,
        extended_communities_remove,
        large_communities_add,
        large_communities_remove,
        as_path_prepend,
        set_local_pref_computed,
        set_med_computed,
    } = mods;
    let prepends = |computed: bool| prepend_kind(as_path_prepend, computed);
    let lp_computed_ran = set_local_pref_computed
        .as_ref()
        .is_some_and(|expr| value_tree_visited(expr, visited));
    let med_computed_ran = set_med_computed
        .as_ref()
        .is_some_and(|expr| value_tree_visited(expr, visited));
    for (present, name) in [
        (set_local_pref.is_some(), "ir.mod.set-local-pref"),
        (lp_computed_ran, "ir.mod.set-local-pref-computed"),
        (set_med.is_some(), "ir.mod.set-med"),
        (med_computed_ran, "ir.mod.set-med-computed"),
        (set_next_hop.is_some(), "ir.mod.set-next-hop"),
        (prepends(false), "ir.mod.prepend"),
        (prepends(true), "ir.mod.prepend-computed"),
        (!communities_add.is_empty(), "ir.mod.community-add"),
        (!communities_remove.is_empty(), "ir.mod.community-remove"),
        (
            !large_communities_add.is_empty(),
            "ir.mod.large-community-add",
        ),
        (
            !large_communities_remove.is_empty(),
            "ir.mod.large-community-remove",
        ),
        (
            !extended_communities_add.is_empty(),
            "ir.mod.ext-community-add",
        ),
        (
            !extended_communities_remove.is_empty(),
            "ir.mod.ext-community-remove",
        ),
    ] {
        if present {
            seen.insert(name);
        }
    }
    for expr in mods
        .set_local_pref_computed
        .iter()
        .chain(set_med_computed.iter())
    {
        visited_values(expr, visited, seen);
    }
}

fn credit_local_asn_set(set: crate::ir::SetId, eval: &EvalCreditCtx<'_>, seen: &mut Seen) {
    let candidates: Vec<u32> = eval
        .trace
        .local_asn_probes
        .iter()
        .filter_map(|&(id, asn)| (id == set).then_some(asn))
        .collect();
    credit_asn_set(set, &candidates, eval, seen);
}

fn credit_local_community_set(set: crate::ir::SetId, eval: &EvalCreditCtx<'_>, seen: &mut Seen) {
    let probes: Vec<CommunityProbe<'_>> = eval
        .trace
        .local_community_probes
        .iter()
        .filter_map(|&(id, comm)| (id == set).then_some(CommunityProbe::Standard(comm)))
        .collect();
    credit_community_set(set, &probes, eval, seen);
}

fn credit_route_community_set(
    id: crate::ir::SetId,
    kind: Option<CommunityAttribute>,
    eval: &EvalCreditCtx<'_>,
    seen: &mut Seen,
) {
    let probe = CommunityProbe::Route {
        ctx: eval.ctx,
        kind,
    };
    credit_community_set(id, &[probe], eval, seen);
}

fn ir_guard(expr: &MatchExpr, eval: &EvalCreditCtx<'_>, seen: &mut Seen) {
    let name = match expr {
        MatchExpr::True => "ir.guard.true",
        MatchExpr::PrefixInSet(id) => {
            credit_prefix_set(*id, eval.ctx.prefix, eval, seen);
            "ir.guard.prefix-in-set"
        }
        MatchExpr::AddressInSet(field, id) => {
            credit_prefix_set(*id, field.read(eval.ctx).map(host_prefix), eval, seen);
            "ir.guard.address-in-set"
        }
        MatchExpr::PrefixEq { .. } => "ir.guard.prefix-eq",
        MatchExpr::PrefixNe { .. } => "ir.guard.prefix-ne",
        MatchExpr::CommunityContains(_) => "ir.guard.community-contains",
        MatchExpr::CommunityInSet(id) => {
            credit_route_community_set(*id, None, eval, seen);
            "ir.guard.community-in-set"
        }
        MatchExpr::CommunityKindInSet(id, kind) => {
            credit_route_community_set(*id, Some(*kind), eval, seen);
            "ir.guard.community-kind-in-set"
        }
        MatchExpr::AsPathMatches(_) => "ir.guard.as-path-matches",
        MatchExpr::AsPathMatchesSet(id) => {
            credit_as_path_set(*id, eval, seen);
            "ir.guard.as-path-matches-set"
        }
        MatchExpr::AsPathLen(_) => "ir.guard.as-path-len",
        MatchExpr::OriginAsEq(_) => "ir.guard.origin-as-eq",
        MatchExpr::OriginAsNe(_) => "ir.guard.origin-as-ne",
        MatchExpr::OriginAsInSet(id) => {
            credit_asn_set(*id, eval.ctx.origin_asn.as_slice(), eval, seen);
            "ir.guard.origin-as-in-set"
        }
        MatchExpr::AsPathInSet(field, id) => {
            credit_asn_set(*id, field.read(eval.ctx).as_slice(), eval, seen);
            "ir.guard.as-path-in-set"
        }
        MatchExpr::PeerAsInSet(id) => {
            credit_asn_set(*id, eval.ctx.peer_asn.as_slice(), eval, seen);
            "ir.guard.peer-as-in-set"
        }
        MatchExpr::LocalPref(_) => "ir.guard.local-pref",
        MatchExpr::Med(_) => "ir.guard.med",
        MatchExpr::NextHopEq(_) => "ir.guard.next-hop-eq",
        MatchExpr::NextHopEqPeer => "ir.guard.next-hop-eq-peer",
        MatchExpr::NextHopNe(_) => "ir.guard.next-hop-ne",
        MatchExpr::NextHopNePeer => "ir.guard.next-hop-ne-peer",
        MatchExpr::NeighborIn(_) => "ir.guard.neighbor-in",
        MatchExpr::NeighborNe(_) => "ir.guard.neighbor-ne",
        MatchExpr::RouteTypeIs(_) => "ir.guard.route-type-is",
        MatchExpr::RouteTypeNe(_) => "ir.guard.route-type-ne",
        MatchExpr::EvpnRouteTypeIs(_) => "ir.guard.evpn-route-type-is",
        MatchExpr::EvpnRouteTypeNe(_) => "ir.guard.evpn-route-type-ne",
        MatchExpr::FamilyIs(family) => {
            seen.insert(family_name(*family));
            "ir.guard.family-is"
        }
        MatchExpr::FamilyNe(family) => {
            seen.insert(family_name(*family));
            "ir.guard.family-ne"
        }
        MatchExpr::RpkiIs(_) => "ir.guard.rpki-is",
        MatchExpr::AspaIs(_) => "ir.guard.aspa-is",
        MatchExpr::ValueCmp(node) => {
            visited_values(&node.lhs, &eval.trace.values, seen);
            visited_values(&node.rhs, &eval.trace.values, seen);
            "ir.guard.value-cmp"
        }
        MatchExpr::Exists(_) => "ir.guard.exists",
        MatchExpr::LocalInAsnSet { set, .. } => {
            credit_local_asn_set(*set, eval, seen);
            "ir.guard.local-in-asn-set"
        }
        MatchExpr::LocalInCommunitySet { set, .. } => {
            credit_local_community_set(*set, eval, seen);
            "ir.guard.local-in-community-set"
        }
        MatchExpr::InDataset { probe, id } => {
            credit_dataset_guard(probe, *id, eval, seen);
            "ir.guard.in-dataset"
        }
        MatchExpr::And(children) | MatchExpr::Or(children) => {
            for child in children {
                ir_guard(child, eval, seen);
            }
            if matches!(expr, MatchExpr::And(_)) {
                "ir.guard.and"
            } else {
                "ir.guard.or"
            }
        }
        MatchExpr::Not(inner) => {
            ir_guard(inner, eval, seen);
            "ir.guard.not"
        }
    };
    seen.insert(name);
}

/// Credit only the `ValueExpr` nodes `eval_value` actually executed.
fn visited_values(expr: &ValueExpr, visited: &std::collections::HashSet<usize>, seen: &mut Seen) {
    let executed = visited.contains(&std::ptr::from_ref(expr).addr());
    let name = match expr {
        ValueExpr::Const(_) => "ir.value.const",
        ValueExpr::Community(_) => "ir.value.community",
        ValueExpr::Field(_) => "ir.value.field",
        ValueExpr::Local { .. } => "ir.value.local",
        ValueExpr::Binary { lhs, rhs, .. } => {
            visited_values(lhs, visited, seen);
            visited_values(rhs, visited, seen);
            "ir.value.binary"
        }
        ValueExpr::Min(lhs, rhs) | ValueExpr::Max(lhs, rhs) => {
            visited_values(lhs, visited, seen);
            visited_values(rhs, visited, seen);
            if matches!(expr, ValueExpr::Min(..)) {
                "ir.value.min"
            } else {
                "ir.value.max"
            }
        }
        ValueExpr::Clamp(value, lo, hi) => {
            visited_values(value, visited, seen);
            visited_values(lo, visited, seen);
            visited_values(hi, visited, seen);
            "ir.value.clamp"
        }
    };
    if executed {
        seen.insert(name);
    }
}

#[test]
fn corpus_decisions_are_pinned() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../..");
    let golden_path = manifest.join("src/rpol/decision_corpus.golden");
    let (rendered, uncovered) = render(&root);
    let bless = std::env::var_os("RPOL_DECISION_GOLDEN_BLESS").is_some();
    if bless {
        std::fs::write(&golden_path, &rendered).unwrap();
    }
    assert!(
        uncovered.is_empty(),
        "constructs with no corpus case: {uncovered:?}; add a program with `expect` tests \
         under {CURATED}"
    );
    if bless {
        return;
    }
    let golden = std::fs::read_to_string(&golden_path).unwrap();
    if golden == rendered {
        return;
    }
    // Pair changed cases by their key (the text left of `=>`), so each
    // change reads as golden-then-now; other lines diff as plain sets.
    let split = |text: &str| -> BTreeMap<String, String> {
        text.lines()
            .map(|line| match line.split_once(" => ") {
                Some((key, outcome)) => (key.to_string(), outcome.to_string()),
                None => (line.to_string(), String::new()),
            })
            .collect()
    };
    let (old, new) = (split(&golden), split(&rendered));
    let mut diff = String::new();
    let mut shown = 0;
    for key in old
        .keys()
        .chain(new.keys().filter(|key| !old.contains_key(*key)))
    {
        let (before, after) = (old.get(key), new.get(key));
        if before == after {
            continue;
        }
        shown += 1;
        if shown > 40 {
            continue;
        }
        let render = |side: Option<&String>| side.map_or("(absent)".to_string(), Clone::clone);
        writeln!(
            diff,
            "{key}\n    golden: {}\n    now:    {}",
            render(before),
            render(after)
        )
        .unwrap();
    }
    panic!(
        "{shown} rpol corpus lines changed (first 40 shown). Bless only an \
         intentional change, with RPOL_DECISION_GOLDEN_BLESS=1:\n{diff}"
    );
}

/// Coverage follows the evaluator's short-circuit: the second child of an
/// `Or` whose first child matched is not credited, and is once a route
/// reaches it.
#[test]
fn short_circuited_guard_children_are_not_credited() {
    let file = RpolFile::parse(
        "policy p { term t { if route.rpki == valid || route.med >= 5 { accept } } }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("p", &[], &mut store, &DatasetBindings::new());
    let routes = RpolFile::parse(
        "policy q { term t { accept } }
         test valid { route { prefix 192.0.2.0/24; rpki valid; med 1 } expect q == accept }
         test invalid { route { prefix 192.0.2.0/24; rpki invalid; med 1 } expect q == accept }",
    )
    .expect("parses");
    let count = |test: usize| {
        let mut corpus = Corpus::default();
        let fixture = Fixture::build(&routes.file.tests[test]);
        corpus.count(
            &chain,
            &[&file.file.policies[0]],
            &file,
            &fixture.context(),
            None,
        );
        corpus.counts
    };
    let short_circuited = count(0);
    assert_eq!(short_circuited.get("ir.guard.rpki-is"), Some(&1));
    assert_eq!(short_circuited.get("ir.guard.med"), None);
    assert_eq!(count(1).get("ir.guard.med"), Some(&1));
}

/// `ast.policy.default-action` credits only when the policy falls through to
/// its declared default, not when an explicit term verdict decides first.
#[test]
fn default_action_is_credited_only_when_fallback_executes() {
    let file = RpolFile::parse(
        "policy p {
            default-action accept
            term stop { if route.med >= 100 { reject } }
        }
        test explicit { route { prefix 192.0.2.0/24; med 150 } expect p == reject }
        test fallback { route { prefix 192.0.2.0/24; med 5 } expect p == accept }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("p", &[], &mut store, &DatasetBindings::new());
    let count = |test: usize| {
        let mut corpus = Corpus::default();
        let fixture = Fixture::build(&file.file.tests[test]);
        corpus.count(
            &chain,
            &[&file.file.policies[0]],
            &file,
            &fixture.context(),
            None,
        );
        corpus.counts
    };
    assert_eq!(count(0).get("ast.policy.default-action"), None);
    assert_eq!(count(1).get("ast.policy.default-action"), Some(&1));
}

/// Value nodes and computed modifications skipped after an evaluation error
/// stay uncredited, and credit once a route lets them execute.
#[test]
fn value_nodes_skipped_after_error_are_not_credited() {
    let file = RpolFile::parse(
        "policy split_mods {
            term t {
                set local-pref route.as-path.unique-len
                set med clamp(route.med, 0, 100)
                accept
            }
        }
        policy compound_err {
            term t {
                set med route.as-path.unique-len + clamp(route.as-path.unique-len, 0, 100)
                accept
            }
        }
        test no_path { route { prefix 192.0.2.0/24; med 50 } expect split_mods == reject }
        test with_path {
            route { prefix 192.0.2.0/24; med 50; as-path \"64500 64501\" }
            expect split_mods == accept
        }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let split_chain =
        lowerer.instantiate_member("split_mods", &[], &mut store, &DatasetBindings::new());
    let compound_chain =
        lowerer.instantiate_member("compound_err", &[], &mut store, &DatasetBindings::new());
    let count = |chain: &CompiledChain, pol: usize, test: usize| {
        let mut corpus = Corpus::default();
        let fixture = Fixture::build(&file.file.tests[test]);
        corpus.count(
            chain,
            &[&file.file.policies[pol]],
            &file,
            &fixture.context(),
            None,
        );
        corpus.counts
    };
    let split_err = count(&split_chain, 0, 0);
    assert_eq!(split_err.get("ir.mod.set-local-pref-computed"), Some(&1));
    assert_eq!(split_err.get("ir.mod.set-med-computed"), None);
    assert_eq!(split_err.get("ir.value.clamp"), None);
    assert_eq!(split_err.get("ir.value.const"), None);
    assert_eq!(
        split_err.get("ast.action.set-local-pref"),
        Some(&1),
        "{split_err:?}"
    );
    assert_eq!(split_err.get("ast.value.call"), None, "{split_err:?}");
    assert_eq!(split_err.get("ast.value.literal"), None, "{split_err:?}");
    assert_eq!(split_err.get("ast.action.set-med"), None, "{split_err:?}");
    assert_eq!(split_err.get("ast.action.accept"), None, "{split_err:?}");

    let split_ok = count(&split_chain, 0, 1);
    assert_eq!(split_ok.get("ir.mod.set-med-computed"), Some(&1));
    assert_eq!(split_ok.get("ir.value.clamp"), Some(&1));

    let compound_err = count(&compound_chain, 1, 0);
    assert_eq!(compound_err.get("ir.value.binary"), None);
    assert_eq!(compound_err.get("ir.value.clamp"), None);

    let compound_ok = count(&compound_chain, 1, 1);
    assert_eq!(compound_ok.get("ir.value.binary"), Some(&1));
    assert_eq!(compound_ok.get("ir.value.clamp"), Some(&1));
}

/// Loop-body actions (both IR and AST) credit only when their guard matches
/// and the body term executes, and `continue` produces a distinct outcome from
/// both a no-op and `break`.
#[test]
fn loop_body_actions_are_credited_only_when_executed() {
    let file = RpolFile::parse(
        "policy scrub {
            term t {
                for c in route.communities {
                    if c == 65000:1 { continue }
                    if c == 65000:9 { break }
                    remove community c
                }
                accept
            }
        }
        test empty { route { prefix 192.0.2.0/24 } expect scrub == accept }
        test remove_only {
            route { prefix 192.0.2.0/24; communities [65000:2] }
            expect scrub == accept
        }
        test continue_and_break {
            route { prefix 192.0.2.0/24; communities [65000:2, 65000:1, 65000:3, 65000:9, 65000:4] }
            expect scrub == accept with only removes community 65000:2,
                removes community 65000:3, not removed community 65000:1,
                not removed community 65000:4
        }",
    )
    .expect("parses");
    assert!(file.run_tests().all_passed());
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("scrub", &[], &mut store, &DatasetBindings::new());
    let count = |test: usize| {
        let mut corpus = Corpus::default();
        let fixture = Fixture::build(&file.file.tests[test]);
        corpus.count(
            &chain,
            &[&file.file.policies[0]],
            &file,
            &fixture.context(),
            None,
        );
        corpus.counts
    };
    let empty = count(0);
    assert_eq!(empty.get("ir.action.for-each"), Some(&1));
    assert_eq!(empty.get("ast.stmt.for"), Some(&1));
    assert_eq!(empty.get("ir.action.continue-loop"), None);
    assert_eq!(empty.get("ast.action.continue"), None);
    assert_eq!(empty.get("ir.action.break"), None);
    assert_eq!(empty.get("ast.action.break"), None);
    assert_eq!(empty.get("ir.action.community-var"), None);
    assert_eq!(empty.get("ast.action.community-binding"), None);

    let remove_only = count(1);
    assert_eq!(remove_only.get("ir.action.community-var"), Some(&1));
    assert_eq!(remove_only.get("ast.action.community-binding"), Some(&1));
    assert_eq!(remove_only.get("ir.action.continue-loop"), None);
    assert_eq!(remove_only.get("ast.action.continue"), None);
    assert_eq!(remove_only.get("ir.action.break"), None);
    assert_eq!(remove_only.get("ast.action.break"), None);

    let both = count(2);
    assert_eq!(both.get("ir.action.continue-loop"), Some(&1));
    assert_eq!(both.get("ast.action.continue"), Some(&1));
    assert_eq!(both.get("ir.action.break"), Some(&1));
    assert_eq!(both.get("ast.action.break"), Some(&1));
    assert_eq!(both.get("ir.action.community-var"), Some(&1));
    assert_eq!(both.get("ast.action.community-binding"), Some(&1));
}

/// Declarations, set members and `test`-block grammar credit only on cases
/// that actually exercise or match them, never across unrelated policies or
/// non-matching entries in the same file.
#[test]
fn declarations_set_members_and_test_forms_credit_only_when_exercised() {
    let file = RpolFile::parse(
        "prefix-set ps { 10.0.0.0/8 ge 16 le 24, 192.0.2.0/24 }
        asn-set asns { 64500..64510, PRIVATE_AS }
        community-set cs { 65000:1, RT:65000:1 }
        fn helper(x: u32) -> u32 {
            let y = x + 1
            y
        }
        policy plain { term t { accept } }
        policy uses_decls {
            term p { if route.prefix in ps { accept } }
            term a { if route.origin-as in asns { accept } }
            term c { if route.any-community in cs { accept } }
            term f { set med helper(route.med); accept }
        }
        test t_evpn {
            route { prefix 192.0.2.0/24; family evpn; evpn-route-type 2 }
            expect plain == accept
        }
        test t_plain {
            route { prefix 203.0.113.0/24 }
            expect plain == accept
        }
        test t_exact_prefix {
            route { prefix 192.0.2.0/24 }
            expect uses_decls == accept
        }
        test t_gele_prefix {
            route { prefix 10.1.0.0/16 }
            expect uses_decls == accept
        }
        test t_asn_range {
            route { prefix 203.0.113.0/24; as-path \"64505\" }
            expect uses_decls == accept
        }
        test t_fn {
            route { prefix 203.0.113.0/24; med 7 }
            expect uses_decls == accept
        }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let plain_chain = lowerer.instantiate_member("plain", &[], &mut store, &DatasetBindings::new());
    let decls_chain =
        lowerer.instantiate_member("uses_decls", &[], &mut store, &DatasetBindings::new());
    let count = |chain: &CompiledChain, pol: usize, test: usize, as_test: bool| {
        let mut corpus = Corpus::default();
        let test_def = &file.file.tests[test];
        let fixture = Fixture::build(test_def);
        let test_case = as_test.then_some((test_def, &test_def.expects[0]));
        corpus.count(
            chain,
            &[&file.file.policies[pol]],
            &file,
            &fixture.context(),
            test_case,
        );
        corpus.counts
    };

    // Matrix case on `plain` gets zero declarations, set members, or test forms.
    let matrix_plain = count(&plain_chain, 0, 1, false);
    for absent in [
        "ast.decl.test",
        "ast.test.route.evpn-route-type",
        "ast.decl.prefix-set",
        "ast.decl.prefix-set.ge-le",
        "ast.decl.asn-set",
        "ast.set.asn.range",
        "ast.decl.community-set",
        "ast.decl.fn",
        "ast.decl.fn.let",
    ] {
        assert_eq!(matrix_plain.get(absent), None, "{absent}");
    }

    // `t_plain` does not inherit `t_evpn`'s `evpn-route-type`.
    let t_plain = count(&plain_chain, 0, 1, true);
    assert_eq!(t_plain.get("ast.decl.test"), Some(&1));
    assert_eq!(t_plain.get("ast.test.route.evpn-route-type"), None);
    let t_evpn = count(&plain_chain, 0, 0, true);
    assert_eq!(t_evpn.get("ast.test.route.evpn-route-type"), Some(&1));

    // Exact prefix match in `ps` credits `ast.decl.prefix-set` but NOT `ge-le`.
    let exact_pfx = count(&decls_chain, 1, 2, false);
    assert_eq!(exact_pfx.get("ast.decl.prefix-set"), Some(&1));
    assert_eq!(exact_pfx.get("ast.decl.prefix-set.ge-le"), None);
    assert_eq!(exact_pfx.get("ast.decl.fn"), None);

    // Matching the `ge 16 le 24` entry credits `ast.decl.prefix-set.ge-le`.
    let gele_pfx = count(&decls_chain, 1, 3, false);
    assert_eq!(gele_pfx.get("ast.decl.prefix-set.ge-le"), Some(&1));

    // Matching `64500..64510` credits `ast.set.asn.range` but not `private-as` or `fn`.
    let asn_range = count(&decls_chain, 1, 4, false);
    assert_eq!(asn_range.get("ast.decl.asn-set"), Some(&1));
    assert_eq!(asn_range.get("ast.set.asn.range"), Some(&1));
    assert_eq!(asn_range.get("ast.set.asn.private-as"), None);
    assert_eq!(asn_range.get("ast.decl.fn"), None);

    // Falling through to `term f` credits `ast.decl.fn` and `ast.decl.fn.let`,
    // without crediting unmatched set members.
    let fn_case = count(&decls_chain, 1, 5, false);
    assert_eq!(fn_case.get("ast.decl.fn"), Some(&1));
    assert_eq!(fn_case.get("ast.decl.fn.let"), Some(&1));
    assert_eq!(fn_case.get("ast.set.asn.range"), None);
    assert_eq!(fn_case.get("ast.set.community.standard"), None);
}

#[test]
fn skipped_imported_chain_member_does_not_credit_import_while_empty_reached_member_does() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("lib.rpol"),
        "policy imported_empty { default-action accept }\n\
         policy imported_term { term t { accept } }\n",
    )
    .expect("write lib.rpol");
    let main_path = dir.path().join("main.rpol");
    std::fs::write(
        &main_path,
        "import \"lib.rpol\"\n\
         policy stop { term t { reject } }\n\
         policy pass { term t { accept } }\n\
         test skipped_second {\n\
             route { prefix 192.0.2.0/24 }\n\
             expect chain [stop, imported_term] == reject\n\
         }\n\
         test reached_empty_second {\n\
             route { prefix 192.0.2.0/24 }\n\
             expect chain [pass, imported_empty] == accept\n\
         }\n",
    )
    .expect("write main.rpol");
    let file = RpolFile::load(&main_path, &[], super::modules::DEFAULT_MAX_GRAPH_BYTES)
        .expect("loads with import");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let bindings = DatasetBindings::new();

    let run_test = |test_idx: usize, lowerer: &mut lower::Lowerer<'_>, store: &mut SetStore| {
        let test = &file.file.tests[test_idx];
        let fixture = Fixture::build(test);
        let expect = &test.expects[0];
        let (chain, _members) =
            super::testing::assemble_chain(expect, lowerer, store, &bindings).expect("assembles");
        let defs: Vec<&PolicyDef> = expect
            .calls
            .iter()
            .map(|c| file.file.policy(&c.policy.node).expect("policy exists"))
            .collect();
        let mut corpus = Corpus::default();
        corpus.count(
            &chain,
            &defs,
            &file,
            &fixture.context(),
            Some((test, expect)),
        );
        corpus.counts
    };

    let skipped = run_test(0, &mut lowerer, &mut store);
    assert_eq!(
        skipped.get("ast.decl.import"),
        None,
        "rejected first chain member must not credit unreached imported second member"
    );

    let reached_empty = run_test(1, &mut lowerer, &mut store);
    assert_eq!(
        reached_empty.get("ast.decl.import"),
        Some(&1),
        "reached empty imported member must still credit import via default_actions"
    );
    assert_eq!(
        reached_empty.get("ast.policy.default-action"),
        Some(&1),
        "reached empty member's default action must credit"
    );
}

#[test]
fn loop_continue_branch_credits_only_executed_modification_kind() {
    let file = RpolFile::parse(
        "policy p {
            term t {
                for c in route.communities {
                    if c == 65000:1 { set med 1 }
                    if c == 65000:2 { set local-pref 200 }
                }
            }
        }
        test one {
            route { prefix 192.0.2.0/24; communities [65000:1] }
            expect p == accept
        }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("p", &[], &mut store, &DatasetBindings::new());
    let fixture = Fixture::build(&file.file.tests[0]);
    let mut corpus = Corpus::default();
    corpus.count(
        &chain,
        &[&file.file.policies[0]],
        &file,
        &fixture.context(),
        None,
    );
    assert_eq!(corpus.counts.get("ast.action.set-med"), Some(&1));
    assert_eq!(
        corpus.counts.get("ast.action.set-local-pref"),
        None,
        "unexecuted loop branch sharing TermAction::Continue must not credit set-local-pref"
    );
}

#[test]
fn unexecuted_branch_fn_call_in_matched_term_does_not_credit_fn_decl() {
    let file = RpolFile::parse(
        "fn helper(x: u32) -> u32 {
            let y = x + 1
            y
        }
        policy p {
            term t {
                if route.med == 1 { set med helper(route.med) }
                accept
            }
        }
        test skip {
            route { prefix 192.0.2.0/24; med 0 }
            expect p == accept
        }
        test hit {
            route { prefix 192.0.2.0/24; med 1 }
            expect p == accept
        }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("p", &[], &mut store, &DatasetBindings::new());

    let skip_fix = Fixture::build(&file.file.tests[0]);
    let mut skipped = Corpus::default();
    skipped.count(
        &chain,
        &[&file.file.policies[0]],
        &file,
        &skip_fix.context(),
        None,
    );
    assert_eq!(
        skipped.counts.get("ast.decl.fn"),
        None,
        "skipped branch fn call must not credit ast.decl.fn"
    );
    assert_eq!(skipped.counts.get("ast.decl.fn.let"), None);

    let hit_fix = Fixture::build(&file.file.tests[1]);
    let mut hit = Corpus::default();
    hit.count(
        &chain,
        &[&file.file.policies[0]],
        &file,
        &hit_fix.context(),
        None,
    );
    assert_eq!(hit.counts.get("ast.decl.fn"), Some(&1));
    assert_eq!(hit.counts.get("ast.decl.fn.let"), Some(&1));
}

#[test]
fn remove_in_set_credits_pattern_matched_against_staged_community_addition() {
    let file = RpolFile::parse(
        "community-set pat { 65000:* }
        policy p {
            term t {
                add community 65000:1
                remove community in pat
                accept
            }
        }
        test staged {
            route { prefix 192.0.2.0/24 }
            expect p == accept
        }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("p", &[], &mut store, &DatasetBindings::new());
    let fixture = Fixture::build(&file.file.tests[0]);
    let mut corpus = Corpus::default();
    corpus.count(
        &chain,
        &[&file.file.policies[0]],
        &file,
        &fixture.context(),
        None,
    );
    assert_eq!(
        corpus.counts.get("ast.set.pattern.standard"),
        Some(&1),
        "remove-in-set probing staged addition 65000:1 must credit ast.set.pattern.standard"
    );
}

fn single_policy_counts(
    source: &str,
    policy: &str,
    test_name: &str,
) -> BTreeMap<&'static str, usize> {
    let file = RpolFile::parse(source).expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member(policy, &[], &mut store, &DatasetBindings::new());
    let test_def = file
        .file
        .tests
        .iter()
        .find(|test| test.name.node == test_name)
        .expect("test exists");
    let fixture = Fixture::build(test_def);
    let mut corpus = Corpus::default();
    corpus.count(
        &chain,
        &[file.file.policy(policy).expect("policy exists")],
        &file,
        &fixture.context(),
        Some((test_def, &test_def.expects[0])),
    );
    corpus.counts
}

/// Each fidelity item has a seeded case where its construct is present but
/// never runs: the uncovered-construct check must reject it, while the
/// control route that executes it must not leave it uncovered.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table enumerates the seeded and control fixture per construct"
)]
fn seeded_proofs_uncovered_construct_check_rejects_non_executed_constructs() {
    let split = "policy split {
        term t {
            set local-pref route.as-path.unique-len
            set med clamp(route.med, 0, 100)
            accept
        }
    }
    test seed { route { prefix 192.0.2.0/24; med 50 } expect split == reject }
    test hit {
        route { prefix 192.0.2.0/24; med 50; as-path \"64500 64501\" }
        expect split == accept
    }";
    let split_cases: [(&str, &str, &str, &str, &str); 7] = [
        (
            "ast.policy.default-action",
            "p",
            "policy p {
                default-action accept
                term explicit { if route.med >= 1 { reject } }
            }
            test seed { route { prefix 192.0.2.0/24; med 5 } expect p == reject }
            test hit { route { prefix 192.0.2.0/24 } expect p == accept }",
            "seed",
            "hit",
        ),
        ("ir.value.clamp", "split", split, "seed", "hit"),
        ("ast.value.call", "split", split, "seed", "hit"),
        (
            "ir.action.break",
            "looped",
            "policy looped {
                term t {
                    for c in route.communities {
                        if c == 65000:9 { break }
                        remove community c
                    }
                    accept
                }
            }
            test seed { route { prefix 192.0.2.0/24 } expect looped == accept }
            test hit {
                route { prefix 192.0.2.0/24; communities [65000:9] }
                expect looped == accept
            }",
            "seed",
            "hit",
        ),
        (
            "ast.action.continue",
            "p",
            "policy p {
                term t {
                    for c in route.communities {
                        if c == 65000:1 { continue }
                        remove community c
                    }
                    accept
                }
            }
            test seed { route { prefix 192.0.2.0/24 } expect p == accept }
            test hit {
                route { prefix 192.0.2.0/24; communities [65000:1] }
                expect p == accept
            }",
            "seed",
            "hit",
        ),
        (
            "ast.decl.prefix-set.ge-le",
            "p",
            "prefix-set ps { 10.0.0.0/8 ge 16 le 24, 192.0.2.0/24 }
            policy p { term t { if route.prefix in ps { accept } } }
            test seed { route { prefix 192.0.2.0/24 } expect p == accept }
            test hit { route { prefix 10.1.0.0/16 } expect p == accept }",
            "seed",
            "hit",
        ),
        (
            "ast.test.route.evpn-route-type",
            "p",
            "policy p { term t { accept } }
            test seed { route { prefix 192.0.2.0/24 } expect p == accept }
            test hit {
                route { prefix 192.0.2.0/24; family evpn; evpn-route-type 2 }
                expect p == accept
            }",
            "seed",
            "hit",
        ),
    ];
    for (construct, policy, source, seed_test, hit_test) in split_cases {
        let seeded = single_policy_counts(source, policy, seed_test);
        assert!(
            uncovered_constructs(&seeded).contains(&construct),
            "{construct}: seeded non-executed case must fail uncovered check: {seeded:?}"
        );
        let hit = single_policy_counts(source, policy, hit_test);
        assert!(
            !uncovered_constructs(&hit).contains(&construct),
            "{construct}: control case must credit it"
        );
    }
}

#[test]
fn loop_set_next_hop_self_does_not_credit_untaken_address_branch() {
    let file = RpolFile::parse(
        "policy p {
            term t {
                for c in route.communities {
                    if c == 65000:1 { set next-hop self }
                    if c == 65000:2 { set next-hop 192.0.2.1 }
                }
            }
        }
        test self_only {
            route { prefix 192.0.2.0/24; communities [65000:1] }
            expect p == accept
        }",
    )
    .expect("parses");
    let mut store = SetStore::new();
    let mut lowerer = lower::Lowerer::from_tables(&file.file, file.tables());
    let chain = lowerer.instantiate_member("p", &[], &mut store, &DatasetBindings::new());
    let fixture = Fixture::build(&file.file.tests[0]);
    let mut corpus = Corpus::default();
    corpus.count(
        &chain,
        &[&file.file.policies[0]],
        &file,
        &fixture.context(),
        None,
    );
    assert_eq!(corpus.counts.get("ast.action.set-next-hop-self"), Some(&1));
    assert_eq!(
        corpus.counts.get("ast.action.set-next-hop-address"),
        None,
        "executing `set next-hop self` in a loop must not credit an untaken `set next-hop <addr>` branch"
    );
}
