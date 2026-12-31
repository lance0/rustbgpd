//! `rbgp policy check --coverage` (LAN-323): test-coverage attribution
//! over the in-language test runner's walks, plus static policy lints.
//!
//! Coverage is pure attribution — no new evaluation machinery. Every
//! `expect` in a `test` block already walks its instantiated policy
//! through the IR evaluator; the coverage pass re-runs each walk
//! through [`crate::ir::CompiledChain::evaluate_recording_coverage`] and
//! aggregates, per source term, two distinct facts:
//!
//! - **evaluated** — the walk reached the term's guard at all. A term
//!   that was never evaluated means earlier terms always decided.
//! - **matched** — the term's guard matched. Evaluated-but-never-
//!   matched means no test fixture satisfies the guard.
//!
//! IR terms are grouped back to their defining source term (a source
//! term may lower to several IR terms — fallthrough encoding, `let`
//! binds, `if`/`else` splits): a source term counts as *evaluated* in
//! a walk when its first IR term was, and as *matched* when any of its
//! conditional guards matched, including a selected `else` whose
//! earlier branches already decided on a hit. An
//! unconditional term matches whenever it is reached.
//!
//! **`apply` boundary.** `apply(p)` inlines `p`'s *decision* as a
//! boolean guard ([`super::lower`]) — `p`'s terms never appear in the
//! walked chain, so term-level facts through `apply` are not derivable
//! from the existing walks and are out of scope. Policies reached only
//! via `apply` from tested policies are reported as such
//! ([`PolicyTestStatus::ApplyOnly`]), with no term attribution.
//! `fn`s inline fully at lowering and have no terms to attribute.
//!
//! The static lints ride the same pass but need no fixtures: unused
//! sets/datasets/fns, unreachable terms (constant-guard case only —
//! deliberately not a reachability prover), and policies unreferenced
//! within the compilation unit (daemon config chains are not visible
//! to a standalone check, so that lint is phrased accordingly).

use std::collections::{HashMap, HashSet};

use crate::ir::{CompiledPolicy, MatchExpr};
use crate::sets::SetStore;

use super::ast::{
    ActionStmt, CallArg, CmpOp, CommunityArg, Expr, ForSource, IfStmt, Rhs, SourceFile, Stmt,
    TermDef, ValueExprAst,
};
use super::lower::{LoweredBranch, Lowerer};
use super::typeck::{Field, fold_const, optional_field, resolve_field, value_field_of};
use super::{Span, Spanned};

/// Coverage of one branch inside a term containing an `else if` chain or
/// nested `if`, named consistently with explain traces (`t.1`, `t.2`, …, `t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchCoverage {
    /// The branch's IR term name, matching explain traces.
    pub name: String,
    /// Walks whose evaluation reached this branch's guard.
    pub evaluated: u64,
    /// Walks in which this branch's guard matched (for an unconditional
    /// branch such as a deciding chain's `else`: equal to `evaluated`).
    pub matched: u64,
}

/// Coverage of one source term, aggregated over every test walk that
/// ran its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermCoverage {
    /// The term name as written.
    pub name: String,
    /// Walks whose evaluation reached this term's guard.
    pub evaluated: u64,
    /// Walks in which the term's guard matched (for a term with
    /// multiple conditional branches: any branch matched; for an
    /// unconditional term: equal to `evaluated`).
    pub matched: u64,
    /// Per-branch coverage for terms containing an `else if` chain or nested
    /// `if`, in IR / explain order; empty for flat `if`, non-chain terms, and
    /// branches inside `for`-loop bodies (which are unnamed in IR/explain).
    pub branches: Vec<BranchCoverage>,
}

/// How the test suite relates to a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyTestStatus {
    /// At least one `expect` instantiated the policy directly.
    Tested,
    /// Never expected directly, but reachable through `apply` from a
    /// tested policy — exercised as an inlined predicate, so term-level
    /// attribution is not available (see the module docs).
    ApplyOnly,
    /// No test reaches it, directly or via `apply`.
    Untested,
}

impl PolicyTestStatus {
    /// Stable machine-readable label (the `-j` value).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            PolicyTestStatus::Tested => "tested",
            PolicyTestStatus::ApplyOnly => "apply-only",
            PolicyTestStatus::Untested => "untested",
        }
    }
}

/// Coverage of one policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCoverage {
    /// The policy name.
    pub name: String,
    /// Defining module index ([`super::Span::file`]); resolve against
    /// [`super::RpolFile::modules`] for the display path.
    pub file: u32,
    /// Whether tests reach this policy.
    pub status: PolicyTestStatus,
    /// Per-source-term coverage, in source order.
    pub terms: Vec<TermCoverage>,
}

/// A static lint's category — stable machine-readable labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LintKind {
    /// A named set no policy references.
    UnusedSet,
    /// A `dataset` declaration no policy probes.
    UnusedDataset,
    /// An `fn` nothing calls.
    UnusedFn,
    /// A term that can never be evaluated: an earlier term in the same
    /// policy always decides (unconditional or constant-true guard with
    /// a terminal action).
    UnreachableTerm,
    /// An `if`, `else if` or `else` branch no route can reach: its guard
    /// folds to false, or an earlier guard of its chain folds to true.
    UnreachableBranch,
    /// A policy referenced by no test and no `apply` in the compilation
    /// unit. Daemon config chains are not visible here, so this is a
    /// "within these files" fact, not proof of dead code.
    UnreferencedPolicy,
    /// Negated equality on a field with no implicit default matches
    /// when that field is absent, unlike `!=`.
    OptionalFieldNegation,
}

impl LintKind {
    /// Every lint, in label order of the CLI reference.
    pub const ALL: [LintKind; 7] = [
        LintKind::UnusedSet,
        LintKind::UnusedDataset,
        LintKind::UnusedFn,
        LintKind::UnreachableTerm,
        LintKind::UnreachableBranch,
        LintKind::UnreferencedPolicy,
        LintKind::OptionalFieldNegation,
    ];

    /// The lint with this stable label, if any.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.label() == label)
    }

    /// Stable machine-readable label (the `-j` value).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            LintKind::UnusedSet => "unused-set",
            LintKind::UnusedDataset => "unused-dataset",
            LintKind::UnusedFn => "unused-fn",
            LintKind::UnreachableTerm => "unreachable-term",
            LintKind::UnreachableBranch => "unreachable-branch",
            LintKind::UnreferencedPolicy => "unreferenced-policy",
            LintKind::OptionalFieldNegation => "optional-field-negation",
        }
    }
}

/// One static lint finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lint {
    /// The category.
    pub kind: LintKind,
    /// The flagged definition's name; `span.file` is its module index.
    pub span: Span,
    /// Human-readable one-liner.
    pub message: String,
}

/// The `--coverage` result: per-policy term coverage plus static
/// lints. Reporting only — it never fails a check by itself; the CLI's
/// coverage thresholds consume it for the exit code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageReport {
    /// Every policy of the compilation unit, in source order.
    pub policies: Vec<PolicyCoverage>,
    /// Static lint findings, in source order per category.
    pub lints: Vec<Lint>,
}

impl CoverageReport {
    /// Total source terms across every policy (the coverage
    /// denominator — terms of untested and apply-only policies count).
    #[must_use]
    pub fn terms_total(&self) -> usize {
        self.policies.iter().map(|p| p.terms.len()).sum()
    }

    /// Terms some test walk evaluated.
    #[must_use]
    pub fn terms_exercised(&self) -> usize {
        self.policies
            .iter()
            .flat_map(|p| &p.terms)
            .filter(|t| t.evaluated > 0)
            .count()
    }

    /// Source terms whose guard matched in at least one test walk.
    ///
    /// This counts source terms, not individual branches. Apply-only
    /// and untested policies contribute no matches.
    #[must_use]
    pub fn terms_matched(&self) -> usize {
        self.policies
            .iter()
            .flat_map(|p| &p.terms)
            .filter(|t| t.matched > 0)
            .count()
    }

    /// Exercised percentage; 100 for a unit with no terms.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "term counts are tiny")]
    pub fn percent(&self) -> f64 {
        let total = self.terms_total();
        if total == 0 {
            100.0
        } else {
            self.terms_exercised() as f64 / total as f64 * 100.0
        }
    }

    /// Matched source-term percentage; 100 for a unit with no terms.
    /// Uses the same denominator as [`Self::percent`], including
    /// terms of untested and apply-only policies.
    #[must_use]
    #[expect(clippy::cast_precision_loss, reason = "term counts are tiny")]
    pub fn matched_percent(&self) -> f64 {
        let total = self.terms_total();
        if total == 0 {
            100.0
        } else {
            self.terms_matched() as f64 / total as f64 * 100.0
        }
    }
}

#[cfg(test)]
thread_local! {
    static CREDIT_TERM_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_credit_term_probes() {
    CREDIT_TERM_PROBES.with(|probes| probes.set(0));
}

#[cfg(test)]
pub(super) fn credit_term_probes() -> usize {
    CREDIT_TERM_PROBES.with(std::cell::Cell::get)
}

/// Resolve an inlined IR term's source term with one lookup. The test-only
/// probe counts candidate source terms compared; call attribution must stay
/// linear in the number of inlined terms, not quadratic in the callee's
/// term count.
fn credit_term_index(lookup: &HashMap<String, usize>, ir_term: &str) -> Option<usize> {
    let base = ir_term.split('.').next().unwrap_or(ir_term);
    let found = lookup.get(base).copied();
    #[cfg(test)]
    if found.is_some() {
        CREDIT_TERM_PROBES.with(|probes| probes.set(probes.get() + 1));
    }
    found
}

type BranchKey = (u32, usize, usize);
fn span_key(span: Span) -> BranchKey {
    (span.file, span.start, span.end)
}

struct BranchWalkFact<'a> {
    span: Span,
    name: &'a str,
    facts: WalkFacts,
}

/// The accumulator the test runner feeds: one
/// [`record_walk`](Self::record_walk) per `expect` evaluation.
#[derive(Debug)]
pub(super) struct CoverageAccum {
    /// Policy name → `policies` index.
    index: HashMap<String, usize>,
    policies: Vec<PolicyCoverage>,
    /// One source-name → term-index lookup per policy, parallel to
    /// `policies`, so call attribution resolves an inlined term in O(1).
    term_lookup: Vec<HashMap<String, usize>>,
    /// `(policy_slot, term_idx) ->` source branch [`Span`] parallel to
    /// `policies[policy_slot].terms[term_idx].branches`, so differently shaped
    /// instantiations of the same policy aggregate by source branch identity
    /// instead of lowered IR row ordinal.
    branch_spans: HashMap<(usize, usize), Vec<Span>>,
}

/// Per-invocation reached/conditional/hit facts for a term or branch.
#[derive(Default)]
struct WalkFacts {
    reached: bool,
    conditional: bool,
    hit: bool,
}

impl WalkFacts {
    fn record(&mut self, reached: bool, conditional: bool, hit: bool) {
        self.reached |= reached;
        if conditional {
            self.conditional = true;
            self.hit |= reached && hit;
        }
    }

    fn matched(&self) -> bool {
        self.reached && (self.hit || !self.conditional)
    }
}

fn record_branch(
    branches: &mut Vec<BranchCoverage>,
    spans: &mut Vec<Span>,
    span: Span,
    name: &str,
    reached: bool,
    matched: bool,
) {
    let slot_branch = if let Some(idx) = spans.iter().position(|existing| *existing == span) {
        &mut branches[idx]
    } else {
        spans.push(span);
        branches.push(BranchCoverage {
            name: name.to_string(),
            evaluated: 0,
            matched: 0,
        });
        branches.last_mut().expect("just pushed")
    };
    if reached {
        slot_branch.evaluated += 1;
        if matched {
            slot_branch.matched += 1;
        }
    }
}

impl CoverageAccum {
    /// A zeroed skeleton mirroring the unit's policies and terms.
    pub(super) fn new(file: &SourceFile) -> Self {
        let policies: Vec<PolicyCoverage> = file
            .policies
            .iter()
            .map(|def| PolicyCoverage {
                name: def.name.node.clone(),
                file: def.name.span.file,
                status: PolicyTestStatus::Untested,
                terms: def
                    .terms
                    .iter()
                    .map(|term| TermCoverage {
                        name: term.name.node.clone(),
                        evaluated: 0,
                        matched: 0,
                        branches: Vec::new(),
                    })
                    .collect(),
            })
            .collect();
        let index = policies
            .iter()
            .enumerate()
            .map(|(i, p)| (p.name.clone(), i))
            .collect();
        let term_lookup = policies
            .iter()
            .map(|p| {
                p.terms
                    .iter()
                    .enumerate()
                    .map(|(i, term)| (term.name.clone(), i))
                    .collect()
            })
            .collect();
        Self {
            index,
            policies,
            term_lookup,
            branch_spans: HashMap::new(),
        }
    }

    /// Compile each untested unparameterized policy once, after the tests,
    /// to list its chain branches with zero counts. Parameterized policies
    /// are skipped because their branch layout depends on call arguments.
    fn seed_unparameterized_branches(
        &mut self,
        file: &SourceFile,
        tables: &super::lower::SetTables,
    ) {
        let mut lowerer = Lowerer::from_tables(file, tables);
        let mut store = SetStore::new();
        for (slot, def) in file.policies.iter().enumerate() {
            if self.policies[slot].status != PolicyTestStatus::Untested || !def.params.is_empty() {
                continue;
            }
            let (compiled, row_branches) = lowerer.compile_plain_with_branches(def, &mut store);
            self.record_zero_branches(slot, &compiled, &row_branches);
        }
    }

    fn record_zero_branches(
        &mut self,
        slot: usize,
        compiled: &CompiledPolicy,
        row_branches: &[Option<LoweredBranch>],
    ) {
        let src_count = self.policies[slot].terms.len();
        let mut branches: Vec<Vec<(Span, String)>> = (0..src_count).map(|_| Vec::new()).collect();
        let mut src = 0usize;
        let mut walk = CallWalk::default();
        for (i, term) in compiled.terms.iter().enumerate() {
            let Some(ir_name) = term.name.as_deref() else {
                continue;
            };
            while src < src_count && !belongs(ir_name, &self.policies[slot].terms[src].name) {
                src += 1;
            }
            if src >= src_count {
                break;
            }
            let row_branch = row_branches
                .get(i)
                .copied()
                .flatten()
                .and_then(LoweredBranch::span);
            let own = walk.step(ir_name, &term.guard, false, false, row_branch);
            if own && let Some(span) = row_branch {
                let name = ir_name.split('/').next().unwrap_or(ir_name);
                if !branches[src].iter().any(|(existing, _)| *existing == span) {
                    branches[src].push((span, name.to_string()));
                }
            }
        }
        let terms = &mut self.policies[slot].terms;
        for (src_idx, (term, list)) in terms.iter_mut().zip(branches).enumerate() {
            let spans = self.branch_spans.entry((slot, src_idx)).or_default();
            for (span, name) in list {
                record_branch(&mut term.branches, spans, span, &name, false, false);
            }
        }
    }

    /// Fold one test walk's grids (both `0`/`1`-valued: the term list
    /// is straight-line, so a guard evaluates at most once per walk)
    /// into the per-source-term counters. `policy` is the instantiated
    /// single policy the walk ran; the grids and `row_branches` are its rows.
    pub(super) fn record_walk(
        &mut self,
        policy: &CompiledPolicy,
        evaluated: &[u64],
        matched: &[u64],
        row_branches: &[Option<LoweredBranch>],
    ) {
        let Some(&slot) = policy.name.as_deref().and_then(|name| self.index.get(name)) else {
            return;
        };
        let entry = &mut self.policies[slot];
        entry.status = PolicyTestStatus::Tested;
        let src_count = entry.terms.len();
        // Per-source-term walk facts, then fold into the totals.
        let mut reached = vec![false; src_count];
        let mut hit = vec![false; src_count];
        let mut conditional = vec![false; src_count];
        // Per-branch walk facts for chain terms, keyed by source branch Span
        // in first-seen IR order.
        let mut branch_facts: Vec<Vec<BranchWalkFact<'_>>> =
            (0..src_count).map(|_| Vec::new()).collect();
        // IR terms are emitted per source term, in order, named either
        // exactly like the source term or `<term>.<...>` / `<term>/<call>`
        // when one source term lowers to several — group greedily by that
        // contract (term names are identifiers and cannot contain `.`).
        let mut src = 0usize;
        // Terms inlined at `apply` statements credit the called policy's
        // own source terms, named under the call site.
        let mut calls = CallWalk::default();
        for (i, term) in policy.terms.iter().enumerate() {
            let Some(ir_name) = term.name.as_deref() else {
                continue;
            };
            while src < src_count && !belongs(ir_name, &entry.terms[src].name) {
                src += 1;
            }
            if src >= src_count {
                // Shape drift between AST and IR would be a compiler
                // bug; degrade to dropped attribution, never a panic.
                break;
            }
            let was_reached = evaluated.get(i).copied().unwrap_or(0) > 0;
            let was_hit = matched.get(i).copied().unwrap_or(0) > 0;
            if was_reached {
                reached[src] = true;
            }
            // The IPv6 fallback cannot give a source term a condition, even
            // when that term is inlined under a call.
            let branch = row_branches.get(i).copied().flatten();
            if branch == Some(LoweredBranch::Synthetic) {
                continue;
            }
            let row_branch = branch.and_then(LoweredBranch::span);
            // Only the caller's own terms, and the entry of a call it makes,
            // say whether its source term matched; a called term's guard is
            // the called policy's condition.
            let own = calls.step(ir_name, &term.guard, was_reached, was_hit, row_branch);
            let is_conditional = row_branch.is_some() || !own_guard_is_true(&term.guard);
            if own && is_conditional {
                conditional[src] = true;
                if was_hit {
                    hit[src] = true;
                }
            }
            if own && let Some(span) = row_branch {
                let branch_name = ir_name.split('/').next().unwrap_or(ir_name);
                if let Some(existing) = branch_facts[src]
                    .iter_mut()
                    .find(|existing| existing.span == span)
                {
                    existing.facts.record(was_reached, is_conditional, was_hit);
                } else {
                    let mut facts = WalkFacts::default();
                    facts.record(was_reached, is_conditional, was_hit);
                    branch_facts[src].push(BranchWalkFact {
                        span,
                        name: branch_name,
                        facts,
                    });
                }
            }
        }
        for (src_idx, ((term, ((reached, hit), conditional)), branches)) in entry
            .terms
            .iter_mut()
            .zip(reached.into_iter().zip(hit).zip(conditional))
            .zip(branch_facts)
            .enumerate()
        {
            if reached {
                term.evaluated += 1;
                // An unconditional term "matches" whenever reached.
                if hit || !conditional {
                    term.matched += 1;
                }
            }
            let spans = self.branch_spans.entry((slot, src_idx)).or_default();
            for branch in branches {
                record_branch(
                    &mut term.branches,
                    spans,
                    branch.span,
                    branch.name,
                    branch.facts.reached,
                    branch.facts.matched(),
                );
            }
        }
        self.credit_calls(&calls.credits);
    }

    /// Credit the called policies' source terms with this walk's facts,
    /// each source term at most once per walk, by the rules a policy's own
    /// terms follow, decided per call invocation: reached if any of its
    /// terms was, matched if one of its conditional terms matched or it has
    /// none. Each call specializes the callee, so one invocation's guard can
    /// fold to `true` while another's stays conditional.
    fn credit_calls(&mut self, credits: &[Credit<'_>]) {
        let mut per_call: HashMap<(usize, usize, usize), WalkFacts> = HashMap::new();
        let mut branch_order: HashMap<(usize, usize), Vec<(Span, &str)>> = HashMap::new();
        let mut branch_per_call: HashMap<(usize, usize, BranchKey, usize), WalkFacts> =
            HashMap::new();
        for credit in credits {
            let Some(&slot) = self.index.get(credit.policy) else {
                continue;
            };
            let Some(src) = credit_term_index(&self.term_lookup[slot], credit.term) else {
                continue;
            };
            per_call
                .entry((slot, src, credit.invocation))
                .or_default()
                .record(credit.reached, credit.conditional, credit.hit);
            if let Some(span) = credit.branch {
                let order = branch_order.entry((slot, src)).or_default();
                if !order.iter().any(|(existing, _)| *existing == span) {
                    order.push((span, credit.term));
                }
                branch_per_call
                    .entry((slot, src, span_key(span), credit.invocation))
                    .or_default()
                    .record(credit.reached, credit.conditional, credit.hit);
            }
        }
        let mut folded: HashMap<(usize, usize), (bool, bool)> = HashMap::new();
        for ((slot, src, _), facts) in per_call {
            let entry = folded.entry((slot, src)).or_default();
            entry.0 |= facts.reached;
            entry.1 |= facts.matched();
        }
        let mut branch_folded: HashMap<(usize, usize, BranchKey), (bool, bool)> = HashMap::new();
        for ((slot, src, key, _), facts) in branch_per_call {
            let entry = branch_folded.entry((slot, src, key)).or_default();
            entry.0 |= facts.reached;
            entry.1 |= facts.matched();
        }
        for ((slot, src), (reached, matched)) in folded {
            let policy = &mut self.policies[slot];
            policy.status = PolicyTestStatus::Tested;
            if reached {
                policy.terms[src].evaluated += 1;
                if matched {
                    policy.terms[src].matched += 1;
                }
            }
            if let Some(branches) = branch_order.get(&(slot, src)) {
                let term = &mut policy.terms[src];
                let spans = self.branch_spans.entry((slot, src)).or_default();
                for &(span, name) in branches {
                    let (b_reached, b_matched) = branch_folded
                        .get(&(slot, src, span_key(span)))
                        .copied()
                        .unwrap_or((false, false));
                    record_branch(&mut term.branches, spans, span, name, b_reached, b_matched);
                }
            }
        }
    }

    /// Finalize: mark apply-only policies, seed untested branch skeletons
    /// and attach the static lints.
    pub(super) fn finish(
        mut self,
        file: &SourceFile,
        tables: &super::lower::SetTables,
    ) -> CoverageReport {
        // `apply` edges: policy → targets (a static reference walk —
        // whether the guard containing the apply ever evaluates is
        // exactly the fact we cannot attribute; see module docs).
        let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
        for def in &file.policies {
            let mut targets = Vec::new();
            for term in &def.terms {
                collect_stmt_applies(&term.stmts, &mut targets);
            }
            edges.insert(def.name.node.as_str(), targets);
        }
        // BFS from directly-tested policies over apply edges.
        let mut queue: Vec<String> = self
            .policies
            .iter()
            .filter(|p| p.status == PolicyTestStatus::Tested)
            .map(|p| p.name.clone())
            .collect();
        let mut seen: HashSet<String> = queue.iter().cloned().collect();
        while let Some(name) = queue.pop() {
            for &target in edges.get(name.as_str()).into_iter().flatten() {
                if seen.insert(target.to_string()) {
                    if let Some(&slot) = self.index.get(target)
                        && self.policies[slot].status == PolicyTestStatus::Untested
                    {
                        self.policies[slot].status = PolicyTestStatus::ApplyOnly;
                    }
                    queue.push(target.to_string());
                }
            }
        }
        self.seed_unparameterized_branches(file, tables);
        CoverageReport {
            policies: self.policies,
            lints: lints(file),
        }
    }
}

/// `apply` targets referenced by a statement list's guards.
fn collect_stmt_applies<'a>(stmts: &'a [Stmt], out: &mut Vec<&'a str>) {
    for stmt in stmts {
        match stmt {
            Stmt::If(if_stmt) => {
                for branch in &if_stmt.branches {
                    collect_expr_applies(&branch.cond, out);
                }
                for body in if_stmt.bodies() {
                    collect_stmt_applies(body, out);
                }
            }
            Stmt::For(for_stmt) => collect_stmt_applies(&for_stmt.body, out),
            Stmt::Call(call) => out.push(&call.policy.node),
            Stmt::Action(_) => {}
        }
    }
}

fn collect_expr_applies<'a>(expr: &'a Expr, out: &mut Vec<&'a str>) {
    match expr {
        Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
            collect_expr_applies(lhs, out);
            collect_expr_applies(rhs, out);
        }
        Expr::Not(inner, _) => collect_expr_applies(inner, out),
        Expr::Apply { policy, .. } => out.push(&policy.node),
        _ => {}
    }
}

/// One walk fact for a called policy's source term.
struct Credit<'a> {
    policy: &'a str,
    term: &'a str,
    /// The call invocation, numbered by entry in walk order.
    invocation: usize,
    reached: bool,
    conditional: bool,
    hit: bool,
    branch: Option<Span>,
}

/// The per-walk state of the calls in one caller's term list: which call
/// instances were entered and which have returned. Inlined term names say
/// where each term came from (`t.3/a(1):x.2/b:y`), and the flag's own terms
/// (`#enter`, `#return`, `#default`) mark a call's entry, its returns and
/// its fall-through deny. `#` cannot begin a source term name.
#[derive(Default)]
struct CallWalk<'a> {
    /// Call instance → (entered, returned, invocation) in this walk.
    instances: HashMap<String, (bool, bool, usize)>,
    /// Call entries so far, numbering each invocation.
    entries: usize,
    credits: Vec<Credit<'a>>,
}

impl<'a> CallWalk<'a> {
    /// Fold one IR term. Returns whether the term belongs to the caller's
    /// own source term for matching: a term of its own, or the entry of a
    /// call it makes.
    fn step(
        &mut self,
        ir: &'a str,
        guard: &MatchExpr,
        reached: bool,
        hit: bool,
        branch: Option<Span>,
    ) -> bool {
        let segments = call_segments(ir);
        let Some(&(_, innermost_term)) = segments.last() else {
            return true;
        };
        let depth = segments.len();
        let key = instance_key(ir, &segments);
        if innermost_term == "#enter" {
            self.entries += 1;
            self.instances.insert(key, (hit, false, self.entries));
            if depth > 1 {
                // The entry of a nested call is a term of the call around it.
                self.credit(&segments[..depth - 1], ir, guard, reached, hit, branch);
            }
            return depth == 1;
        }
        if innermost_term == "#default" {
            return false;
        }
        if ir.ends_with(":#return") {
            if hit && let Some(state) = self.instances.get_mut(&key) {
                state.1 = true;
            }
            return false;
        }
        self.credit(&segments, ir, guard, reached, hit, branch);
        false
    }

    /// Credit the innermost callee of `segments` when its call instance is
    /// entered and has not returned.
    fn credit(
        &mut self,
        segments: &[(&'a str, &'a str)],
        ir: &'a str,
        guard: &MatchExpr,
        reached: bool,
        hit: bool,
        branch: Option<Span>,
    ) {
        let key = instance_key(ir, segments);
        let (live, invocation) = self
            .instances
            .get(&key)
            .map_or((false, 0), |&(entered, returned, invocation)| {
                (entered && !returned, invocation)
            });
        let &(policy, term) = segments.last().expect("non-empty");
        self.credits.push(Credit {
            policy,
            term,
            invocation,
            reached: reached && live,
            conditional: branch.is_some() || !own_guard_is_true(guard),
            hit,
            branch,
        });
    }
}

/// The `(called policy, callee IR term)` of each call an inlined IR term
/// name passes through: `t.3/a(1):x.2/b:y` gives `(a, x.2)` and `(b, y)`.
fn call_segments(ir: &str) -> Vec<(&str, &str)> {
    ir.split('/')
        .skip(1)
        .filter_map(|segment| {
            // `<call>:<callee-term>`; a call's arguments may hold `:`.
            let mut depth = 0usize;
            let colon = segment.char_indices().find_map(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    ':' if depth == 0 => return Some(i),
                    _ => {}
                }
                None
            })?;
            let call = &segment[..colon];
            let policy = call.split('(').next().unwrap_or(call);
            let term = segment[colon + 1..].split(":#").next().unwrap_or("");
            Some((policy, term))
        })
        .collect()
}

/// A call instance in one walk: the caller's source term, each enclosing
/// call with its source term, and the call itself. Repeated calls of one
/// policy from one term are told apart by walk order (each entry resets).
fn instance_key(ir: &str, segments: &[(&str, &str)]) -> String {
    let caller = ir.split(['.', '/']).next().unwrap_or(ir);
    let mut key = caller.to_string();
    for (index, (policy, term)) in segments.iter().enumerate() {
        key.push('/');
        key.push_str(policy);
        if index + 1 < segments.len() {
            key.push(':');
            key.push_str(term.split('.').next().unwrap_or(term));
        }
    }
    key
}

/// Whether the part of a guard that belongs to its own policy is `True`:
/// the conditions after the last call's flag check (a flag check alone, as
/// on a binding, adds no condition of its own).
fn own_guard_is_true(guard: &MatchExpr) -> bool {
    let is_flag = |expr: &MatchExpr| {
        matches!(expr, MatchExpr::ValueCmp(node)
            if matches!(&node.lhs, crate::ir::ValueExpr::Local { name, .. } if name.starts_with('#')))
    };
    match guard {
        MatchExpr::True => true,
        MatchExpr::And(children) => {
            let start = children.iter().rposition(is_flag).map_or(0, |i| i + 1);
            children[start..].is_empty()
        }
        other => is_flag(other),
    }
}

/// Does IR term name `ir` belong to source term `src`? Either the name
/// itself, a statement-numbered `<src>.<n>` form, or a term inlined under a
/// call, `<src>/<call>:...`.
fn belongs(ir: &str, src: &str) -> bool {
    #[cfg(test)]
    CREDIT_TERM_PROBES.with(|probes| probes.set(probes.get() + 1));
    ir.strip_prefix(src)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '/']))
}

/// `let` bindings in scope whose value can be missing, with the optional
/// field each comes from, as written.
type MissingBindings<'a> = HashMap<&'a str, (Field, String)>;

/// A test under `!` that is false on a route lacking an optional value,
/// so the negation matches that route: the noun for the message and the
/// field, resolved and as written. Since LAN-2790 a comparison or probe
/// on a missing value is false in every form, so computed comparisons,
/// bindings and binding probes qualify as well as the plain equalities.
fn negated_optional(
    inner: &Expr,
    missing: &MissingBindings<'_>,
    file: &SourceFile,
) -> Option<(&'static str, Field, String)> {
    match inner {
        Expr::Cmp { field, op, rhs, .. } => {
            let resolved = resolve_field(field).ok()?;
            let noun = if *op == CmpOp::Eq {
                "equality"
            } else {
                "comparison"
            };
            if matches!(resolved, Field::PathScalar(_)) {
                return Some((noun, resolved, field.render()));
            }
            if let Rhs::Ident(name) = rhs
                && value_field_of(resolved).is_some()
            {
                // A binding on the right of a u32 field lowers to a value
                // comparison, false when the binding has no value.
                if let Some((from, written)) = missing.get(name.node.as_str()) {
                    return Some((noun, *from, written.clone()));
                }
                // An origin AS or peer ASN against a binding or parameter
                // is false when the field is absent, whatever the
                // operator. `route.med` and `route.local-pref` read their
                // defaults instead.
                if matches!(resolved, Field::OriginAs | Field::PeerAsn) {
                    return Some((noun, resolved, field.render()));
                }
            }
            // LAN-2794: an ASN orders against an integer, and the ordering
            // is false when the field is absent.
            if matches!(op, CmpOp::Ge | CmpOp::Le)
                && matches!(resolved, Field::OriginAs | Field::PeerAsn)
                && matches!(rhs, Rhs::Int(..))
            {
                return Some(("comparison", resolved, field.render()));
            }
            let optional = *op == CmpOp::Eq
                && matches!(
                    (resolved, rhs),
                    (
                        Field::Prefix
                            | Field::OriginAs
                            | Field::NextHop
                            | Field::RouteType
                            | Field::EvpnRouteType
                            | Field::Family
                            | Field::PeerAddress
                            | Field::PeerAsn
                            | Field::PeerGroup,
                        Rhs::Int(..) | Rhs::Ip(..) | Rhs::Prefix(..) | Rhs::Str(_)
                    ) | (
                        Field::RouteType | Field::Family | Field::NextHop | Field::PeerAddress,
                        Rhs::Ident(_)
                    )
                );
            optional.then(|| ("equality", resolved, field.render()))
        }
        Expr::ValueCmp { lhs, op, rhs, .. } => {
            let (from, written) = optional_value_field(lhs, missing, file)
                .or_else(|| optional_value_field(rhs, missing, file))?;
            let noun = if *op == CmpOp::Eq {
                "equality"
            } else {
                "comparison"
            };
            Some((noun, from, written))
        }
        Expr::In { field, .. } => match resolve_field(field) {
            Ok(resolved @ (Field::PathScalar(_) | Field::NextHop | Field::PeerAddress)) => {
                Some(("membership test", resolved, field.render()))
            }
            _ => None,
        },
        Expr::IdentIn { ident, .. } => missing
            .get(ident.node.as_str())
            .map(|(from, written)| ("membership test", *from, written.clone())),
        _ => None,
    }
}

/// The first value in `value` that can be missing: a `route.origin-as` /
/// `peer.asn` / `route.as-path.{first,unique-len}` read, or a binding whose
/// value can be missing. Builtins (`min`, `max`, `clamp`) are strict in every
/// argument; user-defined `fn` calls follow the dependencies of their return
/// expression through their parameters and body `let`s.
fn optional_value_field(
    value: &ValueExprAst,
    missing: &MissingBindings<'_>,
    file: &SourceFile,
) -> Option<(Field, String)> {
    let mut visiting = HashSet::new();
    optional_value_field_inner(value, missing, file, &mut visiting)
}

fn optional_value_field_inner<'a>(
    value: &ValueExprAst,
    missing: &MissingBindings<'_>,
    file: &'a SourceFile,
    visiting: &mut HashSet<&'a str>,
) -> Option<(Field, String)> {
    match value {
        ValueExprAst::Field(field) => match resolve_field(field) {
            Ok(resolved @ (Field::OriginAs | Field::PeerAsn | Field::PathScalar(_))) => {
                Some((resolved, field.render()))
            }
            _ => None,
        },
        ValueExprAst::Binary { lhs, rhs, .. } => {
            optional_value_field_inner(lhs, missing, file, visiting)
                .or_else(|| optional_value_field_inner(rhs, missing, file, visiting))
        }
        ValueExprAst::Call { name, args, .. } => {
            if let Some(def) = file.fn_def(&name.node) {
                if visiting.contains(def.name.node.as_str()) {
                    return None;
                }
                // Evaluate arguments in the caller's context before marking the
                // callee as visited so nested calls like `id(id(x))` are not
                // mistaken for recursion.
                let mut fn_missing: MissingBindings<'_> = HashMap::new();
                for (param, arg) in def.params.iter().zip(args) {
                    if let Some(from) = optional_value_field_inner(arg, missing, file, visiting) {
                        fn_missing.insert(param.node.as_str(), from);
                    }
                }
                visiting.insert(def.name.node.as_str());
                for binding in &def.lets {
                    match optional_value_field_inner(&binding.init, &fn_missing, file, visiting) {
                        Some(from) => fn_missing.insert(binding.name.node.as_str(), from),
                        None => fn_missing.remove(binding.name.node.as_str()),
                    };
                }
                let result = optional_value_field_inner(&def.result, &fn_missing, file, visiting);
                visiting.remove(def.name.node.as_str());
                result
            } else {
                // Builtins (`min`, `max`, `clamp`) are strict in every argument.
                args.iter()
                    .find_map(|arg| optional_value_field_inner(arg, missing, file, visiting))
            }
        }
        ValueExprAst::Ident(name) => missing.get(name.node.as_str()).cloned(),
        ValueExprAst::Lit(..) | ValueExprAst::Community(..) => None,
    }
}

/// The `optional-field-negation` message: `!=` is the fix for an
/// equality, and `exists` is suggested only for a field it can test.
fn optional_negation_message(noun: &str, field: Field, written: &str) -> String {
    let fix = if noun == "equality" {
        "use != to require its presence, or "
    } else {
        ""
    };
    if optional_field(field).is_some() {
        format!(
            "negated {noun} matches when {written} is absent; {fix}test `exists {written}` explicitly"
        )
    } else {
        format!(
            "negated {noun} matches when {written} is absent; {fix}test the absent case explicitly"
        )
    }
}

/// The static lints (see module docs for scope).
pub(super) fn lints(file: &SourceFile) -> Vec<Lint> {
    let refs = Refs::collect(file);
    let mut out = Vec::new();
    for (name, span) in file
        .prefix_sets
        .iter()
        .map(|d| (&d.name.node, d.name.span))
        .chain(
            file.community_sets
                .iter()
                .map(|d| (&d.name.node, d.name.span)),
        )
        .chain(file.asn_sets.iter().map(|d| (&d.name.node, d.name.span)))
        .chain(
            file.as_path_sets
                .iter()
                .map(|d| (&d.name.node, d.name.span)),
        )
    {
        if !refs.sets.contains(name.as_str()) {
            out.push(Lint {
                kind: LintKind::UnusedSet,
                span,
                message: format!("set {name} is never referenced by any policy"),
            });
        }
    }
    for decl in &file.datasets {
        if !refs.sets.contains(decl.name.node.as_str()) {
            out.push(Lint {
                kind: LintKind::UnusedDataset,
                span: decl.name.span,
                message: format!("dataset {} is never probed by any policy", decl.name.node),
            });
        }
    }
    for def in &file.fns {
        // Calls from other `fn` bodies count as uses, so an unused
        // helper keeps its callees off this list — flagged one layer
        // at a time, not transitively.
        if !refs.fns.contains(def.name.node.as_str()) {
            out.push(Lint {
                kind: LintKind::UnusedFn,
                span: def.name.span,
                message: format!("fn {} is never called", def.name.node),
            });
        }
    }
    for def in &file.policies {
        if let Some(decider) = def.terms.iter().position(term_always_decides)
            && decider + 1 < def.terms.len()
        {
            for term in &def.terms[decider + 1..] {
                out.push(Lint {
                    kind: LintKind::UnreachableTerm,
                    span: term.name.span,
                    message: format!(
                        "term {} in policy {} is unreachable (term {} always decides)",
                        term.name.node, def.name.node, def.terms[decider].name.node
                    ),
                });
            }
        }
        for term in &def.terms {
            unreachable_branches(&term.stmts, &def.name.node, &mut out);
        }
        if !refs.policies.contains(def.name.node.as_str()) {
            out.push(Lint {
                kind: LintKind::UnreferencedPolicy,
                span: def.name.span,
                message: format!(
                    "policy {} is not referenced by any test or apply in these files \
                     (daemon config chain references are not visible to this check)",
                    def.name.node
                ),
            });
        }
    }
    out.extend(refs.optional_negations);
    out
}

/// Does this term decide every route that reaches it? Only the
/// statically-certain cases: a bare `accept`/`reject`, an `if` whose
/// guard folds to a constant (the #768 folding — parameters and fields
/// never fold) with a terminal branch taken, or an `if` chain whose
/// branches, `else` included, all decide. Loops and runtime guards are
/// conservatively non-deciding.
fn term_always_decides(term: &TermDef) -> bool {
    body_decides(&term.stmts)
}

/// Whether a statement list decides every route that reaches it, by the
/// statically certain cases [`term_always_decides`] lists. The lowerer
/// and the cost model use it to drop a deciding branch's negation from
/// the later branches of its chain.
pub(super) fn body_decides(body: &[Stmt]) -> bool {
    body.iter().any(|stmt| match stmt {
        Stmt::Action(action) => matches!(
            action,
            ActionStmt::Accept(_) | ActionStmt::Done(_) | ActionStmt::Reject(_)
        ),
        // A callee may return, so a call never decides on its own.
        Stmt::For(_) | Stmt::Call(_) => false,
        Stmt::If(if_stmt) => if_decides(if_stmt),
    })
}

/// Whether an `if` chain decides every route that reaches it: the first
/// branch whose guard folds true decides when its body does; a guard
/// that folds false skips its branch; any other branch must decide, and
/// so must the `else`, whose absence decides nothing.
fn if_decides(if_stmt: &IfStmt) -> bool {
    for branch in &if_stmt.branches {
        match const_truth(&branch.cond) {
            Some(true) => return body_decides(&branch.body),
            Some(false) => {}
            None => {
                if !body_decides(&branch.body) {
                    return false;
                }
            }
        }
    }
    if_stmt
        .else_body
        .as_ref()
        .is_some_and(|else_body| body_decides(&else_body.body))
}

/// Branches no route can reach, by constant-folded guards alone: a
/// branch whose guard folds false, and every branch and `else` after one
/// whose guard folds true. A nested `if` inside an unreachable branch is
/// not reported again.
fn unreachable_branches(stmts: &[Stmt], policy: &str, out: &mut Vec<Lint>) {
    for stmt in stmts {
        match stmt {
            Stmt::Action(_) | Stmt::Call(_) => {}
            Stmt::For(for_stmt) => unreachable_branches(&for_stmt.body, policy, out),
            Stmt::If(if_stmt) => {
                let mut decided = false;
                for branch in &if_stmt.branches {
                    if decided {
                        out.push(unreachable_branch(branch.span, policy));
                        continue;
                    }
                    match const_truth(&branch.cond) {
                        Some(false) => out.push(Lint {
                            kind: LintKind::UnreachableBranch,
                            span: branch.span,
                            message: format!(
                                "branch in policy {policy} is unreachable (its condition is \
                                 always false)"
                            ),
                        }),
                        Some(true) => {
                            decided = true;
                            unreachable_branches(&branch.body, policy, out);
                        }
                        None => unreachable_branches(&branch.body, policy, out),
                    }
                }
                if let Some(else_body) = &if_stmt.else_body {
                    if decided {
                        out.push(unreachable_branch(else_body.span, policy));
                    } else {
                        unreachable_branches(&else_body.body, policy, out);
                    }
                }
            }
        }
    }
}

fn unreachable_branch(span: Span, policy: &str) -> Lint {
    Lint {
        kind: LintKind::UnreachableBranch,
        span,
        message: format!(
            "branch in policy {policy} is unreachable (an earlier condition of its chain is \
             always true)"
        ),
    }
}

/// A guard's compile-time truth value, when every leaf folds — the
/// constant-guard case only. Comparisons involving fields, parameters,
/// bindings, sets, or `apply` never fold here.
fn const_truth(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Or(lhs, rhs) => match (const_truth(lhs), const_truth(rhs)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        Expr::And(lhs, rhs) => match (const_truth(lhs), const_truth(rhs)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        Expr::Not(inner, _) => const_truth(inner).map(|b| !b),
        Expr::ValueCmp { lhs, op, rhs, .. } => {
            let (l, r) = (fold_const(lhs)?, fold_const(rhs)?);
            Some(match op {
                CmpOp::Eq => l == r,
                CmpOp::Ne => l != r,
                CmpOp::Ge => l >= r,
                CmpOp::Le => l <= r,
            })
        }
        _ => None,
    }
}

/// Names the compilation unit references, by namespace.
struct Refs<'a> {
    file: &'a SourceFile,
    /// Negated optional-field tests found during the same AST walk.
    optional_negations: Vec<Lint>,
    /// The term walk's `let` bindings in scope whose value can be missing.
    missing: MissingBindings<'a>,
    /// Set and dataset references (one flat namespace).
    sets: HashSet<&'a str>,
    /// `fn` call references (builtin names may appear; harmless — the
    /// lint only asks membership for declared fns).
    fns: HashSet<&'a str>,
    /// Policy references: `apply` targets and test expectations.
    policies: HashSet<&'a str>,
}

impl<'a> Refs<'a> {
    fn collect(file: &'a SourceFile) -> Self {
        let mut refs = Refs {
            file,
            optional_negations: Vec::new(),
            missing: MissingBindings::new(),
            sets: HashSet::new(),
            fns: HashSet::new(),
            policies: HashSet::new(),
        };
        for def in &file.policies {
            for term in &def.terms {
                refs.missing.clear();
                refs.stmts(&term.stmts);
            }
        }
        for def in &file.fns {
            for binding in &def.lets {
                refs.value(&binding.init);
            }
            refs.value(&def.result);
        }
        for test in &file.tests {
            for call in test.expects.iter().flat_map(|expect| &expect.calls) {
                refs.policies.insert(&call.policy.node);
                refs.call_args(&call.policy.node, &call.args);
            }
        }
        refs
    }

    fn stmts(&mut self, stmts: &'a [Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::Call(call) => {
                    self.policies.insert(&call.policy.node);
                    self.call_args(&call.policy.node, &call.args);
                }
                Stmt::If(if_stmt) => {
                    for branch in &if_stmt.branches {
                        self.expr(&branch.cond);
                    }
                    for body in if_stmt.bodies() {
                        let scope = self.missing.clone();
                        self.stmts(body);
                        self.missing = scope;
                    }
                }
                Stmt::Action(action) => self.action(action),
                Stmt::For(for_stmt) => {
                    if let ForSource::Set(name) = &for_stmt.source {
                        self.sets.insert(&name.node);
                    }
                    let scope = self.missing.clone();
                    self.missing.remove(for_stmt.var.node.as_str());
                    self.stmts(&for_stmt.body);
                    self.missing = scope;
                }
            }
        }
    }

    /// A set passed as an argument counts as a use. (A configured chain's
    /// arguments are not visible here, like its policy references.)
    fn call_args(&mut self, policy: &str, args: &'a [Spanned<CallArg>]) {
        let Some(callee) = self.file.policy(policy) else {
            return;
        };
        for (arg, ty) in args.iter().zip(&callee.param_types) {
            if ty.set_kind().is_some()
                && let CallArg::Name(name) = &arg.node
            {
                self.sets.insert(name);
            }
        }
    }

    fn action(&mut self, action: &'a ActionStmt) {
        match action {
            ActionStmt::Let { name, init, .. } => {
                self.value(init);
                match optional_value_field(init, &self.missing, self.file) {
                    Some(from) => self.missing.insert(&name.node, from),
                    None => self.missing.remove(name.node.as_str()),
                };
            }
            ActionStmt::SetLocalPref(value, _) | ActionStmt::SetMed(value, _) => self.value(value),
            ActionStmt::Community {
                arg: CommunityArg::InSet { set, .. },
                ..
            } => {
                self.sets.insert(&set.node);
            }
            ActionStmt::Accept(_)
            | ActionStmt::Done(_)
            | ActionStmt::Reject(_)
            | ActionStmt::SetNextHop(..)
            | ActionStmt::Community { .. }
            | ActionStmt::Prepend { .. }
            | ActionStmt::Break(_)
            | ActionStmt::Continue(_) => {}
        }
    }

    fn expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
                self.expr(lhs);
                self.expr(rhs);
            }
            Expr::Not(inner, span) => {
                if let Some((noun, field, written)) =
                    negated_optional(inner, &self.missing, self.file)
                {
                    self.optional_negations.push(Lint {
                        kind: LintKind::OptionalFieldNegation,
                        span: *span,
                        message: optional_negation_message(noun, field, &written),
                    });
                }
                self.expr(inner);
            }
            Expr::In { set, .. } | Expr::IdentIn { set, .. } => {
                self.sets.insert(&set.node);
            }
            Expr::ValueCmp { lhs, rhs, .. } => {
                self.value(lhs);
                self.value(rhs);
            }
            Expr::Apply { policy, args, .. } => {
                self.policies.insert(&policy.node);
                self.call_args(&policy.node, args);
            }
            Expr::Cmp { .. }
            | Expr::Has { .. }
            | Expr::HasParam { .. }
            | Expr::Exists { .. }
            | Expr::Matches { .. }
            | Expr::Contains { .. } => {}
        }
    }

    fn value(&mut self, value: &'a ValueExprAst) {
        match value {
            ValueExprAst::Call { name, args, .. } => {
                self.fns.insert(&name.node);
                for arg in args {
                    self.value(arg);
                }
            }
            ValueExprAst::Binary { lhs, rhs, .. } => {
                self.value(lhs);
                self.value(rhs);
            }
            ValueExprAst::Lit(..)
            | ValueExprAst::Community(..)
            | ValueExprAst::Ident(_)
            | ValueExprAst::Field(_) => {}
        }
    }
}

#[cfg(test)]
mod expression_tests {
    use super::LintKind;
    use crate::rpol::RpolFile;

    #[test]
    fn negated_as_path_scalar_is_flagged_for_a_missing_value() {
        let source = "policy p { term t { for asn in route.as-path { \
                      if route.med == 0 && !(route.as-path.first == 64500) { accept } } } }";
        let file = RpolFile::parse(source).expect("clean rpol");
        let lints = file.lints();
        let found: Vec<_> = lints
            .iter()
            .filter(|lint| lint.kind == LintKind::OptionalFieldNegation)
            .collect();
        assert_eq!(found.len(), 1, "{lints:?}");
        assert!(
            found[0].message.contains("route.as-path.first"),
            "{}",
            found[0].message
        );
    }
}
