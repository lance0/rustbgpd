//! AST → IR lowering for `.rpol` (runs only on a typechecked AST).
//!
//! ## Term-fallthrough encoding
//!
//! `.rpol` terms are statement sequences; the IR's `Term` is a single
//! `(guard, action)` pair with first-match-wins policy semantics. Each
//! `.rpol` term therefore lowers to **one or more IR terms**:
//!
//! - Every `if` becomes its own IR term (guard = condition); an `else`
//!   becomes a following IR term guarded by the negated condition.
//! - A run of bare modification actions flushes as an unconditional
//!   [`TermAction::Continue`] term before the next `if` (and at term
//!   end), preserving execution order.
//! - A body that ends in `accept` lowers to `TermAction::Permit` with
//!   the body's modifications; `reject` lowers to `Deny` (its body
//!   modifications are dropped — a denied route has no attributes to
//!   modify); a body with no verdict lowers to `Continue` — matched
//!   modifications apply and evaluation falls through to the next term.
//! - IR terms are named after the source statement they execute
//!   (`<term>.<statement>[.<k>]`, see [`term_names`]); one row of the
//!   final statement keeps the plain term name. Explain,
//!   test term hits and policy stats render these names.
//!
//! End of policy uses its declared `default-action`, or `Permit` when
//! omitted. Permit raises no objection and chain evaluation continues;
//! Deny stops the chain and discards staged modifications.
//!
//! ## Parameters
//!
//! Parameterized policies are templates; every use site
//! (`apply(p(42))`, `expect p(42)`, a PR-3 chain reference) is
//! **monomorphized**: the template is lowered with a
//! parameter→constant substitution. Policies are small, so
//! clone-with-substitution costs microseconds at compile time and the
//! evaluator stays constant-only.
//!
//! ## `apply` as a predicate
//!
//! `apply(p)` inlines the *decision* of `p` as a pure boolean guard:
//! "would `p` permit this route?". Actions of the applied policy do
//! NOT execute (unlike a Junos subroutine call) — it is a predicate,
//! not a call. The inlining is first-match-faithful:
//! `Or(over permit-terms i: guard_i && !guard_1..i-1) || (default
//! Permit && no guard matched)`; `Continue` terms don't decide and are
//! skipped. Quadratic in the applied policy's term count — fine for
//! human-written policies; the typechecker bounds the composition
//! (apply DAG plus `MAX_APPLY_DEPTH` / `MAX_APPLY_EXPANSION`,
//! LAN-290), so the recursive inlining below is statically bounded in
//! both stack depth and total nodes before lowering ever runs.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use rustbgpd_wire::ExtendedCommunity;

use crate::datasets::DatasetBindings;
use crate::engine::{
    AsPathPrepend, AsPathRegex, NeighborSetMatch, NextHopAction, PolicyAction, PrependAsn,
    RouteExtendedCommunityAdmin, RouteExtendedCommunityKind, RouteModifications,
    encode_route_extended_community,
};
use crate::eval::{arith, clamp};
use crate::ir::AddressField;
use crate::ir::{
    Cmp, CommunitySetRef, CompiledChain, CompiledPolicy, DatasetId, DatasetProbe, DatasetSlot,
    ForEachNode, LoopSource, MatchExpr, PolicySource, RegexId, SetId, Term, TermAction,
    ValueCmpNode, ValueCmpOp, ValueExpr,
};
use crate::sets::{
    AsPathSet, AsnSet, CommunitySet, NeighborSet, PrefixSet, PrefixSetEntry, SetStore,
};

use super::ast::{
    ActionStmt, CallArg, CmpOp, CommunityArg, CommunityLit, Expr, FnDef, ForSource, IfStmt,
    NextHopArg, ParamType, PolicyDef, PrependAsArg, Rhs, SourceFile, Stmt, U32Arg, ValueExprAst,
};
use super::diag::{Diagnostic, DiagnosticCode, Span, Spanned};
use super::typeck::{
    Field, community_attribute, community_attribute_of, community_attributes, resolve_field,
    value_field_of,
};

/// Static slot allocation for `let` bindings (LAN-302/LAN-303): one
/// register file per **source term** (bindings never cross terms),
/// slots handed out in declaration order. Entering an `if`/`else` or
/// loop body saves a [`mark`](Self::mark) and leaving
/// [`reset`](Self::reset)s to it, so sibling scopes reuse slots — they
/// are never live simultaneously — and the typechecker's per-scope and
/// whole-frame caps keep every allocation inside the
/// `crate::eval::LOCAL_FRAME_SLOTS` register file. Lookup scans
/// innermost last (reverse), giving deterministic shadowing of outer
/// bindings and parameters. Purely a function of the source, so
/// identical source always compiles to identical slot assignments
/// (ADR-0103 Decision 5 determinism).
#[derive(Default)]
struct LetEnv {
    lets: Vec<(String, u8)>,
    // u16, not u8: a full frame's last declare leaves next_slot ==
    // LOCAL_FRAME_SLOTS (256), which the slot type cannot hold — the
    // typecheck frame budget admits exactly-full frames (LAN-304
    // boundary test).
    next_slot: u16,
}

impl LetEnv {
    /// An empty scope whose first binding takes slot `next_slot`: a called
    /// policy's slots sit above its caller's live slots and return flag.
    fn starting_at(next_slot: u16) -> Self {
        Self {
            lets: Vec::new(),
            next_slot,
        }
    }

    /// The slot of the innermost visible binding named `name`.
    fn lookup(&self, name: &str) -> Option<u8> {
        self.lets
            .iter()
            .rev()
            .find(|(local, _)| local == name)
            .map(|&(_, slot)| slot)
    }

    /// Declare a binding, allocating the next slot. The typechecker
    /// bounds `next_slot` below the frame size: every binding live along
    /// one path shares the frame, and sibling scopes reuse slots.
    fn declare(&mut self, name: &str) -> u8 {
        assert!(
            usize::from(self.next_slot) < crate::eval::LOCAL_FRAME_SLOTS,
            "typechecked: per-scope and frame budgets bound the allocation"
        );
        let slot = u8::try_from(self.next_slot).expect("bounded by the frame assert");
        self.next_slot += 1;
        self.lets.push((name.to_string(), slot));
        slot
    }

    /// Snapshot the scope for a nested `if`/`else` body.
    fn mark(&self) -> (usize, u16) {
        (self.lets.len(), self.next_slot)
    }

    /// Leave a nested scope: its names go out of scope and its slots
    /// become reusable by sibling scopes.
    fn reset(&mut self, (len, next_slot): (usize, u16)) {
        self.lets.truncate(len);
        self.next_slot = next_slot;
    }
}

/// How bare identifiers resolve while lowering a value expression:
/// the policy scope (visible `let` bindings shadowing policy
/// parameters — the LAN-302 rule), or an inlined function body
/// (LAN-304), which is closed over nothing — its parameters and body
/// lets are already slot-allocated, and nothing else is visible.
enum Names<'a> {
    /// Policy context: `env` maps parameters to their instantiation
    /// constants; the `LetEnv` resolves visible bindings.
    Policy(&'a HashMap<&'a str, u32>),
    /// Inlined function body: `(source name, qualified render name,
    /// slot)` for the parameters and body lets bound so far, innermost
    /// last (reverse scan gives shadowing).
    FnBody(&'a [(&'a str, Box<str>, u8)]),
}

/// Render a value expression back to `.rpol` source form — the name a
/// call's result slot carries, so guards containing an inlined call
/// render source-level in explain (`penalty(route.as-path.len, 10) >=
/// route.med`). Deterministic from the AST (Decision 5: names
/// participate in chain equality). Minimal parentheses, mirroring
/// [`crate::ir::ValueExpr`]'s Display precedence.
fn render_value_ast(expr: &ValueExprAst) -> String {
    fn binding(expr: &ValueExprAst) -> u8 {
        match expr {
            ValueExprAst::Binary {
                op: crate::ir::ArithOp::Add | crate::ir::ArithOp::Sub,
                ..
            } => 0,
            ValueExprAst::Binary { .. } => 1,
            _ => 2,
        }
    }
    fn render(expr: &ValueExprAst, out: &mut String, min_binding: u8) {
        let paren = binding(expr) < min_binding;
        if paren {
            out.push('(');
        }
        match expr {
            ValueExprAst::Lit(value, _) => {
                let _ = std::fmt::Write::write_fmt(out, format_args!("{value}"));
            }
            ValueExprAst::Community(value, _) => {
                let _ = std::fmt::Write::write_fmt(
                    out,
                    format_args!("{}:{}", value >> 16, value & 0xffff),
                );
            }
            ValueExprAst::Ident(name) => out.push_str(&name.node),
            ValueExprAst::Field(path) => out.push_str(&path.render()),
            ValueExprAst::Binary { op, lhs, rhs, .. } => {
                let this = binding(expr);
                render(lhs, out, this);
                let _ = std::fmt::Write::write_fmt(out, format_args!(" {} ", op.symbol()));
                render(rhs, out, this + 1);
            }
            ValueExprAst::Call { name, args, .. } => {
                out.push_str(&name.node);
                out.push('(');
                for (index, arg) in args.iter().enumerate() {
                    if index > 0 {
                        out.push_str(", ");
                    }
                    render(arg, out, 0);
                }
                out.push(')');
            }
        }
        if paren {
            out.push(')');
        }
    }
    let mut out = String::new();
    render(expr, &mut out, 0);
    out
}

/// Encode a community literal's concrete wire value (for
/// `add`/`remove` actions and test assertions). RT/RO literals pick
/// the RFC 4360 type from the global admin's shape, matching the
/// daemon's other frontends: dotted-quad admin → type 0x01
/// (IPv4-address specific), ASN > 65535 → type 0x02 (4-octet AS),
/// otherwise type 0x00 (2-octet AS).
pub(super) fn ext_community_value(
    route_target: bool,
    global: u32,
    local: u32,
    ipv4_admin: bool,
) -> ExtendedCommunity {
    let kind = if route_target {
        RouteExtendedCommunityKind::Target
    } else {
        RouteExtendedCommunityKind::Origin
    };
    let admin = if ipv4_admin {
        RouteExtendedCommunityAdmin::Ipv4(Ipv4Addr::from(global))
    } else {
        RouteExtendedCommunityAdmin::Asn(global)
    };
    encode_route_extended_community(kind, admin, local).expect("checked at parse time")
}

/// The lowering context: interned set tables shared by every policy
/// (and test instantiation) compiled from one source file.
pub(super) struct Lowerer<'a> {
    file: &'a SourceFile,
    prefix_sets: Vec<Arc<PrefixSet>>,
    community_sets: Vec<Arc<CommunitySet>>,
    asn_sets: Vec<Arc<AsnSet>>,
    as_path_sets: Vec<Arc<AsPathSet>>,
    as_path_set_names: Vec<Option<String>>,
    as_path_set_ids: HashMap<String, SetId>,
    as_path_regexes: Vec<Arc<AsPathRegex>>,
    prefix_set_names: Vec<Option<String>>,
    community_set_names: Vec<Option<String>>,
    asn_set_names: Vec<Option<String>>,
    prefix_set_ids: HashMap<String, SetId>,
    community_set_ids: HashMap<String, SetId>,
    asn_set_ids: HashMap<String, SetId>,
    regex_ids: HashMap<String, RegexId>,
    // ── per-chain-build dataset state (LAN-305), reset by
    // `begin_chain`: unlike the set tables above — which carry every
    // definition — only datasets the chain's guards actually reference
    // get a slot, so the table is the chain's dependency list for
    // swap-time refresh scoping. ──
    datasets: Vec<DatasetSlot>,
    dataset_ids: HashMap<String, DatasetId>,
    bindings: DatasetBindings,
    missing_datasets: Vec<String>,
    /// The non-`u32` arguments of each policy being lowered, with their
    /// parameter types, innermost last (`apply` lowers its target inside
    /// its caller). `u32` arguments ride the `env` map instead.
    typed_frames: Vec<HashMap<String, (PolicyArg, ParamType)>>,
    /// The first frame slot of the policy being lowered: 0 for a chain
    /// member, above the caller's live slots and return flag for a policy
    /// lowered at an `apply` statement.
    slot_base: u16,
    /// Each `apply` statement's callee prepend bound in its latest
    /// lowering, keyed by the statement's address in the source tree: a
    /// caller's own bound is computed right after its body lowers its calls.
    call_prepends: HashMap<usize, u64>,
    /// Each `apply` statement's callee static named-set loop iterations in
    /// its latest lowering, keyed by the statement's address in the source
    /// tree.
    call_loop_iterations: HashMap<usize, u64>,
}

/// The interned set data of one source file: every defined
/// prefix/community/asn set, indexed in definition order. Building
/// this is the expensive part of lowering — at IRR scale a file
/// carries millions of prefix-set entries — so `RpolFile` builds it
/// once and every chain instantiation reuses the `Arc`s instead of
/// re-interning through a fresh store (LAN-788: per-neighbor chain
/// resolution re-interned the full file, turning a ~1 s compile into
/// minutes and one shared set copy into one copy per neighbor).
#[derive(Debug)]
pub(super) struct SetTables {
    prefix: Vec<Arc<PrefixSet>>,
    community: Vec<Arc<CommunitySet>>,
    asn: Vec<Arc<AsnSet>>,
    as_path: Vec<Arc<AsPathSet>>,
}

impl SetTables {
    /// Intern every set defined in `file`. A local store preserves
    /// intra-file deduplication (two identically-valued sets share one
    /// `Arc`). Must only be called on a typechecked AST.
    pub(super) fn build(file: &SourceFile) -> Self {
        let mut store = SetStore::new();
        Self::build_with_store(file, &mut store)
    }

    /// Intern every set defined in `file` through the caller's store.
    /// This preserves content sharing across one-shot compilations.
    pub(super) fn build_with_store(file: &SourceFile, store: &mut SetStore) -> Self {
        let prefix_sets = file
            .prefix_sets
            .iter()
            .map(|def| {
                let entries: Vec<PrefixSetEntry> = def
                    .entries
                    .iter()
                    .map(|entry| PrefixSetEntry {
                        prefix: entry.prefix,
                        ge: entry.ge,
                        le: entry.le,
                    })
                    .collect();
                store.prefix_set(&entries)
            })
            .collect();
        let community_sets = file
            .community_sets
            .iter()
            .map(|def| {
                let (criteria, patterns) = crate::sets::split_community_members(
                    def.entries.iter().map(|entry| &entry.node),
                );
                store.community_set_with_patterns(&criteria, &patterns)
            })
            .collect();
        let asn_sets = file
            .asn_sets
            .iter()
            .map(|def| {
                let members: Vec<_> = def.entries.iter().map(|member| member.node).collect();
                store.asn_set_members(&members)
            })
            .collect();
        Self {
            prefix: prefix_sets,
            community: community_sets,
            asn: asn_sets,
            as_path: file
                .as_path_sets
                .iter()
                .map(|def| {
                    store.intern_as_path_set(def.compiled.get().expect("typechecked AS-path set"))
                })
                .collect(),
        }
    }
}

/// One instantiation argument of a parameterized policy, after its type
/// check: a policy lowers once per distinct argument list, so every
/// argument is a compile-time constant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyArg {
    /// A `u32` value.
    U32(u32),
    /// A standard community, as its RFC 1997 value.
    Community(u32),
    /// The name of a set or dataset, for a set-typed parameter.
    Set(String),
    /// An address, for an `ip` parameter.
    Ip(std::net::IpAddr),
}

impl PolicyArg {
    /// A literal call argument, typechecked against its parameter.
    pub(super) fn from_literal(arg: &CallArg) -> Self {
        match arg {
            CallArg::Int(value) => Self::U32(*value),
            CallArg::Community(value) => Self::Community(*value),
            CallArg::Ip(addr) => Self::Ip(*addr),
            CallArg::Name(set) => Self::Set(set.clone()),
        }
    }
}

impl<'a> Lowerer<'a> {
    /// Build the chain tables over `file`, interning its sets through
    /// the caller-owned store.
    /// One-shot compiles and the general [`RpolFile`](super::RpolFile)
    /// API use this path so separately parsed sources can share content
    /// through the same store. High-fanout callers deliberately use
    /// [`Self::from_tables`] and the file-owned cache instead.
    pub(super) fn new(file: &'a SourceFile, store: &mut SetStore) -> Self {
        Self::from_tables(file, &SetTables::build_with_store(file, store))
    }

    /// Build the chain tables over `file` from pre-interned set
    /// tables: the set `Arc`s are cloned, so every chain built from
    /// the same tables shares one copy of each set's data. Must only
    /// be called with tables built from this same `file`.
    pub(super) fn from_tables(file: &'a SourceFile, tables: &SetTables) -> Self {
        let mut lowerer = Self {
            file,
            prefix_sets: tables.prefix.clone(),
            community_sets: tables.community.clone(),
            asn_sets: tables.asn.clone(),
            as_path_sets: tables.as_path.clone(),
            as_path_set_names: Vec::new(),
            as_path_set_ids: HashMap::new(),
            as_path_regexes: Vec::new(),
            prefix_set_names: Vec::new(),
            community_set_names: Vec::new(),
            asn_set_names: Vec::new(),
            prefix_set_ids: HashMap::new(),
            community_set_ids: HashMap::new(),
            asn_set_ids: HashMap::new(),
            regex_ids: HashMap::new(),
            datasets: Vec::new(),
            dataset_ids: HashMap::new(),
            bindings: DatasetBindings::new(),
            missing_datasets: Vec::new(),
            typed_frames: Vec::new(),
            slot_base: 0,
            call_prepends: HashMap::new(),
            call_loop_iterations: HashMap::new(),
        };
        for (index, def) in file.prefix_sets.iter().enumerate() {
            let id = SetId(u32::try_from(index).expect("fits u32"));
            lowerer.prefix_set_names.push(Some(def.name.node.clone()));
            lowerer.prefix_set_ids.insert(def.name.node.clone(), id);
        }
        for (index, def) in file.community_sets.iter().enumerate() {
            let id = SetId(u32::try_from(index).expect("fits u32"));
            lowerer
                .community_set_names
                .push(Some(def.name.node.clone()));
            lowerer.community_set_ids.insert(def.name.node.clone(), id);
        }
        for (index, def) in file.asn_sets.iter().enumerate() {
            let id = SetId(u32::try_from(index).expect("fits u32"));
            lowerer.asn_set_names.push(Some(def.name.node.clone()));
            lowerer.asn_set_ids.insert(def.name.node.clone(), id);
        }
        for (index, def) in file.as_path_sets.iter().enumerate() {
            let id = SetId(u32::try_from(index).expect("fits u32"));
            lowerer.as_path_set_names.push(Some(def.name.node.clone()));
            lowerer.as_path_set_ids.insert(def.name.node.clone(), id);
        }
        // Regexes are interned lazily at each use site (they can be
        // parameter-dependent via `contains <param>`); the store is
        // borrowed per call instead of held in `self` because test-run
        // instantiation happens after the main chain is built.
        lowerer
    }

    /// Reset per-chain dataset state and adopt `bindings` for the
    /// coming build (LAN-305). Every chain builder calls this first;
    /// bindings differ per build in the test runner (per-test
    /// overrides), and dataset slots must not leak between chains —
    /// the slot table is the chain's refresh-scoping dependency list.
    fn begin_chain(&mut self, bindings: &DatasetBindings) {
        self.datasets.clear();
        self.dataset_ids.clear();
        // Lowering only looks up datasets this unit declares, so copy just
        // those bindings instead of the daemon's whole binding set.
        self.bindings = DatasetBindings::new();
        for decl in &self.file.datasets {
            if let Some(handle) = bindings.get(&decl.name.node) {
                self.bindings.insert(Arc::clone(handle));
            }
        }
        self.missing_datasets.clear();
    }

    /// The declared kind of a dataset, for the test runner's override
    /// construction (LAN-305).
    pub(super) fn dataset_kind(&self, name: &str) -> Option<crate::datasets::DatasetKind> {
        self.file.dataset(name).map(|d| d.kind)
    }

    /// Dataset names referenced during the current build that had no
    /// (kind-matching) binding. Non-empty ⇒ the built chain is invalid
    /// and must be discarded by the caller — its dataset guards are
    /// never-match placeholders.
    pub(super) fn take_missing_datasets(&mut self) -> Vec<String> {
        std::mem::take(&mut self.missing_datasets)
    }

    /// The chain-local [`DatasetId`] for a declared dataset, binding
    /// its slot on first reference. `None` (and a recorded missing
    /// name) when no kind-matching binding exists — the caller
    /// discards the chain via [`take_missing_datasets`](Self::take_missing_datasets).
    fn dataset_ref(&mut self, name: &str) -> Option<DatasetId> {
        if let Some(&id) = self.dataset_ids.get(name) {
            return Some(id);
        }
        let decl = self
            .file
            .dataset(name)
            .expect("callers check the declaration exists");
        match self.bindings.get(name) {
            Some(handle) if handle.kind() == decl.kind => {
                let id = DatasetId(u32::try_from(self.datasets.len()).expect("fits u32"));
                self.datasets.push(DatasetSlot {
                    name: handle.name().clone(),
                    kind: decl.kind,
                    handle: Arc::clone(handle),
                });
                self.dataset_ids.insert(name.to_string(), id);
                Some(id)
            }
            _ => {
                if !self.missing_datasets.iter().any(|m| m == name) {
                    self.missing_datasets.push(name.to_string());
                }
                None
            }
        }
    }

    /// A chain of every zero-parameter policy, in source order, with
    /// the current set tables. Parameterized policies are templates —
    /// they compile where instantiated (`apply`, tests, PR-3 chains).
    pub(super) fn zero_param_chain(
        &mut self,
        store: &mut SetStore,
        bindings: &DatasetBindings,
    ) -> Result<CompiledChain, Diagnostic> {
        self.begin_chain(bindings);
        let mut budget = crate::compile::ChainNodeBudget::default();
        let policies: Vec<CompiledPolicy> = self
            .file
            .policies
            .iter()
            .filter(|def| def.params.is_empty())
            .map(|def| {
                let policy = self.lower_policy(def, &[], store);
                budget.add_policy(&policy).map_err(|reason| {
                    Diagnostic::coded(
                        DiagnosticCode::Lower,
                        def.name.span,
                        reason,
                        "this policy exceeds the remaining chain budget",
                    )
                })?;
                Ok(policy)
            })
            .collect::<Result<_, Diagnostic>>()?;
        Ok(CompiledChain {
            policies,
            prefix_sets: self.prefix_sets.clone(),
            community_sets: self.community_sets.clone(),
            asn_sets: self.asn_sets.clone(),
            as_path_sets: self.as_path_sets.clone(),
            as_path_set_names: self.as_path_set_names.clone(),
            as_path_regexes: self.as_path_regexes.clone(),
            prefix_set_names: self.prefix_set_names.clone(),
            community_set_names: self.community_set_names.clone(),
            asn_set_names: self.asn_set_names.clone(),
            datasets: std::mem::take(&mut self.datasets),
            local_asn: None,
            reads: None,
        })
    }

    /// Monomorphize one policy with concrete arguments into a chain of
    /// its own (used by the in-language test runner).
    pub(super) fn instantiate_chain(
        &mut self,
        name: &str,
        args: &[PolicyArg],
        store: &mut SetStore,
        bindings: &DatasetBindings,
    ) -> CompiledChain {
        let policy = self.lower_named(name, args, store, bindings);
        CompiledChain {
            policies: vec![policy],
            prefix_sets: self.prefix_sets.clone(),
            community_sets: self.community_sets.clone(),
            asn_sets: self.asn_sets.clone(),
            as_path_sets: self.as_path_sets.clone(),
            as_path_set_names: self.as_path_set_names.clone(),
            as_path_regexes: self.as_path_regexes.clone(),
            prefix_set_names: self.prefix_set_names.clone(),
            community_set_names: self.community_set_names.clone(),
            asn_set_names: self.asn_set_names.clone(),
            datasets: std::mem::take(&mut self.datasets),
            local_asn: None,
            reads: None,
        }
    }

    /// [`Self::instantiate_chain`] for one member of a test-runner chain
    /// expectation: the returned chain carries only the set, regex and
    /// dataset entries its policy references, in the order
    /// [`crate::compile::compile_chain`] would merge them. An expectation
    /// can repeat members over one file's tables, so a full table copy per
    /// member would grow with members × tables instead of the chain node
    /// budget.
    #[cfg(test)]
    pub(super) fn instantiate_member(
        &mut self,
        name: &str,
        args: &[PolicyArg],
        store: &mut SetStore,
        bindings: &DatasetBindings,
    ) -> CompiledChain {
        self.instantiate_member_with_branches(name, args, store, bindings)
            .0
    }

    /// Like the test-only `instantiate_member`, also returning each lowered IR row's
    /// branch or synthetic guard, parallel to `chain.policies[0].terms`,
    /// so coverage attribution never merges row indices across differently
    /// shaped instantiations of the same policy.
    pub(super) fn instantiate_member_with_branches(
        &mut self,
        name: &str,
        args: &[PolicyArg],
        store: &mut SetStore,
        bindings: &DatasetBindings,
    ) -> (CompiledChain, Vec<Option<LoweredBranch>>) {
        let (policy, row_branches) = self.lower_named_with_branches(name, args, store, bindings);
        // Lend the tables to a donor chain rather than cloning them, keep
        // only the referenced entries, then take the tables back.
        let donor = CompiledChain {
            policies: vec![policy],
            prefix_sets: std::mem::take(&mut self.prefix_sets),
            community_sets: std::mem::take(&mut self.community_sets),
            asn_sets: std::mem::take(&mut self.asn_sets),
            as_path_sets: std::mem::take(&mut self.as_path_sets),
            as_path_set_names: std::mem::take(&mut self.as_path_set_names),
            as_path_regexes: std::mem::take(&mut self.as_path_regexes),
            prefix_set_names: std::mem::take(&mut self.prefix_set_names),
            community_set_names: std::mem::take(&mut self.community_set_names),
            asn_set_names: std::mem::take(&mut self.asn_set_names),
            datasets: std::mem::take(&mut self.datasets),
            local_asn: None,
            reads: None,
        };
        let member =
            crate::compile::splice_compiled(&[(donor.policies[0].name.clone(), &donor, 0)]);
        self.prefix_sets = donor.prefix_sets;
        self.community_sets = donor.community_sets;
        self.asn_sets = donor.asn_sets;
        self.as_path_sets = donor.as_path_sets;
        self.as_path_set_names = donor.as_path_set_names;
        self.as_path_regexes = donor.as_path_regexes;
        self.prefix_set_names = donor.prefix_set_names;
        self.community_set_names = donor.community_set_names;
        self.asn_set_names = donor.asn_set_names;
        (member, row_branches)
    }

    fn lower_named(
        &mut self,
        name: &str,
        args: &[PolicyArg],
        store: &mut SetStore,
        bindings: &DatasetBindings,
    ) -> CompiledPolicy {
        self.lower_named_with_branches(name, args, store, bindings)
            .0
    }

    fn lower_named_with_branches(
        &mut self,
        name: &str,
        args: &[PolicyArg],
        store: &mut SetStore,
        bindings: &DatasetBindings,
    ) -> (CompiledPolicy, Vec<Option<LoweredBranch>>) {
        self.begin_chain(bindings);
        let def = self.file.policy(name).expect("typechecked: policy exists");
        self.lower_policy_with_branches(def, args, store)
    }

    fn lower_policy(
        &mut self,
        def: &PolicyDef,
        args: &[PolicyArg],
        store: &mut SetStore,
    ) -> CompiledPolicy {
        self.lower_policy_with_branches(def, args, store).0
    }

    fn lower_policy_with_branches(
        &mut self,
        def: &PolicyDef,
        args: &[PolicyArg],
        store: &mut SetStore,
    ) -> (CompiledPolicy, Vec<Option<LoweredBranch>>) {
        debug_assert_eq!(def.params.len(), args.len(), "typechecked arity");
        // `env` holds the `u32` parameters only; every other argument is
        // resolved through the typed frame, at the positions the
        // typechecker resolved to a parameter of that type.
        let mut env: HashMap<&str, u32> = HashMap::new();
        let mut frame = HashMap::new();
        for ((param, arg), ty) in def.params.iter().zip(args).zip(&def.param_types) {
            match arg {
                PolicyArg::U32(value) => {
                    env.insert(param.node.as_str(), *value);
                }
                typed => {
                    frame.insert(param.node.clone(), (typed.clone(), *ty));
                }
            }
        }
        self.typed_frames.push(frame);
        let result = self.lower_policy_body(def, &env, store);
        self.typed_frames.pop();
        result
    }

    /// Lower one unparameterized policy with its row branch spans for
    /// coverage of a policy no test reached.
    pub(super) fn compile_plain_with_branches(
        &mut self,
        def: &PolicyDef,
        store: &mut SetStore,
    ) -> (CompiledPolicy, Vec<Option<LoweredBranch>>) {
        self.begin_chain(&DatasetBindings::new());
        self.lower_policy_with_branches(def, &[], store)
    }

    fn lower_policy_body(
        &mut self,
        def: &PolicyDef,
        env: &HashMap<&str, u32>,
        store: &mut SetStore,
    ) -> (CompiledPolicy, Vec<Option<LoweredBranch>>) {
        let mut terms = Vec::new();
        let mut row_branches = Vec::new();
        for term_def in &def.terms {
            let lowered = self.lower_term(term_def, env, store);
            let names = term_names(&term_def.name.node, term_def.stmts.len(), &lowered.terms);
            for (row, name) in lowered.terms.into_iter().zip(names) {
                row_branches.push(row.branch);
                terms.push(Term {
                    name: Some(name),
                    guard: row.guard,
                    action: row.action,
                });
            }
        }
        let policy = CompiledPolicy {
            name: Some(Arc::from(def.name.node.clone())),
            terms,
            default_action: def
                .default_action
                .as_ref()
                .map_or(PolicyAction::Permit, |action| action.node),
            source: PolicySource::Rpol,
            prepend_bound: super::typeck::policy_prepend_bound(
                def,
                self.file,
                &|count| u64::from(resolve_u32(count, env)),
                &|call| {
                    self.call_prepends
                        .get(&std::ptr::from_ref(call).addr())
                        .copied()
                        .unwrap_or(0)
                },
            ),
            static_loop_iterations: policy_static_loop_iterations(
                def,
                &|name| {
                    self.asn_set_ids
                        .get(name)
                        .map_or(0, |id| self.asn_sets[id.0 as usize].asns().len() as u64)
                },
                &|call| {
                    self.call_loop_iterations
                        .get(&std::ptr::from_ref(call).addr())
                        .copied()
                        .unwrap_or(0)
                },
            ),
        };
        (policy, row_branches)
    }

    /// Lower one `.rpol` term to its IR terms (see module docs for the
    /// fallthrough encoding).
    ///
    /// `let` statements (LAN-302) lower to [`TermAction::Bind`] terms
    /// guarded by their enclosing branch condition — `True` in term-body
    /// position, the `if` guard (or its negation for `else`) inside a
    /// body — so the initializer evaluates exactly when the statement
    /// would execute (eager, fail-closed) and the slot is written
    /// before any IR term that reads it. Pending modification staging
    /// does not need flushing around a Bind: definite assignment means
    /// staged computed expressions only ever read slots whose Bind
    /// terms were emitted earlier.
    fn lower_term(
        &mut self,
        term: &super::ast::TermDef,
        env: &HashMap<&str, u32>,
        store: &mut SetStore,
    ) -> Lowered {
        // Slots reset per source term: bindings never cross terms.
        let mut lets = LetEnv::starting_at(self.slot_base);
        self.lower_stmts(&term.stmts, env, &mut lets, store, false)
    }

    /// Lower one statement sequence — a term body or (recursively) a
    /// `for` body — to guarded IR actions (see module docs for the
    /// fallthrough encoding). `break`/`continue` lower to their
    /// loop-control terms (typechecked: they only occur in loop
    /// bodies); a `for` lowers to a single [`TermAction::ForEach`]
    /// term whose body re-enters this function in a nested `lets`
    /// scope.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per statement kind; splitting would scatter the fallthrough encoding"
    )]
    fn lower_stmts(
        &mut self,
        stmts: &[Stmt],
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        store: &mut SetStore,
        in_chain: bool,
    ) -> Lowered {
        let mut out = Lowered::default();
        let mut pending = RouteModifications::default();
        for (index, stmt) in stmts.iter().enumerate() {
            out.stmt = index + 1;
            match stmt {
                Stmt::Action(ActionStmt::Accept(_)) => {
                    out.push((
                        MatchExpr::True,
                        TermAction::Permit(std::mem::take(&mut pending)),
                    ));
                    return out;
                }
                Stmt::Action(ActionStmt::Done(_)) => {
                    out.push((MatchExpr::True, TermAction::Done(pending)));
                    return out;
                }
                Stmt::Action(ActionStmt::Reject(_)) => {
                    out.push((MatchExpr::True, TermAction::Deny));
                    return out;
                }
                // Loop control (LAN-303): staged modifications so far
                // still apply — `break`/`continue` are control, not
                // verdicts — then the statement is terminal for this
                // body (later statements are typecheck-unreachable).
                Stmt::Action(ActionStmt::Break(_)) => {
                    flush_pending(&mut out, &mut pending);
                    out.push((MatchExpr::True, TermAction::Break));
                    return out;
                }
                Stmt::Action(ActionStmt::Continue(_)) => {
                    flush_pending(&mut out, &mut pending);
                    out.push((MatchExpr::True, TermAction::ContinueLoop));
                    return out;
                }
                // Body `let`: lower the initializer against the scope
                // *before* declaring, so `let x = x + 1` reads the
                // prior `x` (shadowing, not self-reference). Function
                // calls in the initializer hoist their binds ahead of
                // the binding's own (LAN-304).
                Stmt::Action(ActionStmt::Let { name, init, .. }) => {
                    let mut call_binds = Vec::new();
                    let expr = self.lower_value(init, &Names::Policy(env), lets, &mut call_binds);
                    for bind in call_binds {
                        out.push((MatchExpr::True, bind));
                    }
                    let slot = lets.declare(&name.node);
                    out.push((
                        MatchExpr::True,
                        TermAction::Bind {
                            slot,
                            name: name.node.clone().into_boxed_str(),
                            expr,
                        },
                    ));
                }
                // LAN-303: a binding-valued community action resolves
                // per execution, so it needs its own term (flushing
                // staged modifications first preserves execution
                // order). Parameter references are compile-time
                // constants and stage as literals in `apply_action`.
                Stmt::Action(ActionStmt::Community {
                    arg: CommunityArg::LargeAdminWildcard(global),
                    ..
                }) => {
                    flush_pending(&mut out, &mut pending);
                    out.push((
                        MatchExpr::True,
                        TermAction::RemoveLargeCommunityAdmin {
                            global_admin: global.node,
                        },
                    ));
                }
                Stmt::Action(ActionStmt::Community {
                    kind,
                    arg: CommunityArg::InSet { set, negate },
                    ..
                }) => {
                    flush_pending(&mut out, &mut pending);
                    for action in self.remove_in_set(*kind, set, *negate) {
                        out.push((MatchExpr::True, action));
                    }
                }
                Stmt::Action(ActionStmt::Community {
                    kind,
                    arg: CommunityArg::All(_),
                    ..
                }) => {
                    flush_pending(&mut out, &mut pending);
                    let attribute = community_attribute(*kind);
                    let stmt = out.stmt;
                    match out.last_mut() {
                        Some((
                            MatchExpr::True,
                            TermAction::RemoveAllCommunities { attributes },
                            anchor,
                        )) => {
                            // The merged term now executes this statement too.
                            *anchor = stmt;
                            attributes.insert(attribute);
                        }
                        _ => out.push((
                            MatchExpr::True,
                            TermAction::RemoveAllCommunities {
                                attributes: attribute.into(),
                            },
                        )),
                    }
                }
                Stmt::Action(
                    action @ ActionStmt::Community {
                        add,
                        arg: CommunityArg::Var(name),
                        ..
                    },
                ) => {
                    if let Some(slot) = lets.lookup(&name.node) {
                        flush_pending(&mut out, &mut pending);
                        out.push((
                            MatchExpr::True,
                            TermAction::CommunityVar {
                                add: *add,
                                slot,
                                name: name.node.clone().into_boxed_str(),
                            },
                        ));
                    } else {
                        let mut call_binds = Vec::new();
                        self.apply_action(&mut pending, action, env, lets, &mut call_binds);
                        for bind in call_binds {
                            out.push((MatchExpr::True, bind));
                        }
                        out.staged = out.stmt;
                    }
                }
                Stmt::Action(action) => {
                    if let Some(fallback) = self.ipv6_fallback(action, &pending) {
                        out.terms.push(LoweredTerm {
                            guard: MatchExpr::FamilyIs(crate::engine::RouteFamily::Ipv6Unicast),
                            action: fallback,
                            suffix: None,
                            anchor: out.stmt,
                            branch: Some(LoweredBranch::Synthetic),
                        });
                    }
                    let mut call_binds = Vec::new();
                    self.apply_action(&mut pending, action, env, lets, &mut call_binds);
                    for bind in call_binds {
                        out.push((MatchExpr::True, bind));
                    }
                    out.staged = out.stmt;
                }
                Stmt::If(if_stmt) => {
                    flush_pending(&mut out, &mut pending);
                    if if_stmt.is_flat() {
                        self.lower_flat_if(if_stmt, env, lets, store, &mut out, in_chain);
                    } else {
                        self.lower_if_chain(if_stmt, env, lets, store, &mut out);
                    }
                }
                // LAN-303: the loop variable is a binding in a fresh
                // body scope (fresh value per iteration at runtime);
                // sibling scopes reuse its slots, keeping allocation a
                // pure function of the source (Decision 5 determinism).
                Stmt::For(for_stmt) => {
                    flush_pending(&mut out, &mut pending);
                    let source = self.lower_for_source(&for_stmt.source);
                    let scope = lets.mark();
                    let slot = lets.declare(&for_stmt.var.node);
                    let body = self
                        .lower_stmts(&for_stmt.body, env, lets, store, false)
                        .terms
                        .into_iter()
                        .map(|row| Term {
                            name: None,
                            guard: row.guard,
                            action: row.action,
                        })
                        .collect();
                    lets.reset(scope);
                    out.push((
                        MatchExpr::True,
                        TermAction::ForEach(Box::new(ForEachNode {
                            source,
                            slot,
                            var: for_stmt.var.node.clone().into_boxed_str(),
                            body,
                        })),
                    ));
                }
                Stmt::Call(call) => {
                    flush_pending(&mut out, &mut pending);
                    self.lower_call(call, env, lets, store, &mut out);
                }
            }
        }
        flush_pending(&mut out, &mut pending);
        out
    }

    /// A single `if` with flat action bodies: the guard on every term of
    /// the body, its negation on every term of the `else`. When `mark_branches`
    /// is true (a flat `if` nested inside a chain branch), each branch's single
    /// representative row is flagged as a branch while guard/body function-call
    /// binds remain unflagged.
    fn lower_flat_if(
        &mut self,
        if_stmt: &IfStmt,
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        store: &mut SetStore,
        out: &mut Lowered,
        mark_branches: bool,
    ) {
        let is_fn_bind = |action: &TermAction| matches!(action, TermAction::Bind { name, .. } if name.contains(['.', '(']));
        let push_flat_body = |out: &mut Lowered,
                              guard: &MatchExpr,
                              binds: Vec<TermAction>,
                              tail: Vec<(TermAction, bool)>,
                              empty_placeholder: bool,
                              branch_span: Option<Span>| {
            let mark_bind_idx = if branch_span.is_some() && tail.is_empty() && !empty_placeholder {
                binds.iter().position(|action| !is_fn_bind(action))
            } else {
                None
            };
            for (idx, bind) in binds.into_iter().enumerate() {
                out.terms.push(LoweredTerm {
                    guard: guard.clone(),
                    action: bind,
                    suffix: None,
                    anchor: out.stmt,
                    branch: (mark_bind_idx == Some(idx))
                        .then_some(branch_span)
                        .flatten()
                        .map(LoweredBranch::Own),
                });
            }
            if tail.is_empty() && empty_placeholder {
                // An empty/no-op then-branch still gates the else.
                out.terms.push(LoweredTerm {
                    guard: guard.clone(),
                    action: TermAction::Continue(RouteModifications::default()),
                    suffix: None,
                    anchor: out.stmt,
                    branch: branch_span.map(LoweredBranch::Own),
                });
            }
            let mut branch = branch_span.map(LoweredBranch::Own);
            for (action, ipv6_only) in tail {
                out.terms.push(LoweredTerm {
                    guard: if ipv6_only {
                        conjoin(
                            Some(guard),
                            MatchExpr::FamilyIs(crate::engine::RouteFamily::Ipv6Unicast),
                        )
                    } else {
                        guard.clone()
                    },
                    action,
                    suffix: None,
                    anchor: out.stmt,
                    branch: if ipv6_only {
                        Some(LoweredBranch::Synthetic)
                    } else {
                        branch.take()
                    },
                });
            }
        };
        let branch = &if_stmt.branches[0];
        // Function calls in the guard hoist their binds as
        // unconditional terms ahead of the guard's own
        // (LAN-304): they evaluate when the walk reaches
        // this statement — eager like `let`, so both the
        // positive and negated guard read written slots.
        let mut guard_binds = Vec::new();
        let guard = self.lower_expr(&branch.cond, env, lets, store, &mut guard_binds);
        for bind in guard_binds {
            out.push((MatchExpr::True, bind));
        }
        let scope = lets.mark();
        let (then_binds, then_tail) = self.lower_body(&branch.body, env, lets);
        lets.reset(scope);
        let needs_else_guard = if_stmt.else_body.is_some();
        push_flat_body(
            out,
            &guard,
            then_binds,
            then_tail,
            needs_else_guard,
            mark_branches.then_some(branch.span),
        );
        if let Some(else_body) = &if_stmt.else_body {
            let scope = lets.mark();
            let (else_binds, else_tail) = self.lower_body(&else_body.body, env, lets);
            lets.reset(scope);
            let negated = MatchExpr::Not(Box::new(guard));
            push_flat_body(
                out,
                &negated,
                else_binds,
                else_tail,
                false,
                mark_branches.then_some(else_body.span),
            );
        }
    }

    /// An `else if` chain or a nested `if`, as first-match IR terms with no
    /// new runtime node: every term a branch body lowers to is guarded by
    /// the branch's path condition, the negation of each earlier branch
    /// guard and then its own guard, joined by `And` in that order (`And`
    /// short-circuits, so a later guard evaluates only where the source
    /// would reach it). The final `else` takes the negations alone, and a
    /// nested `if` lowers the same way inside its body, so its terms
    /// conjoin onto the enclosing path.
    fn lower_if_chain(
        &mut self,
        if_stmt: &IfStmt,
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        store: &mut SetStore,
        out: &mut Lowered,
    ) {
        // The negation of every earlier branch guard that can fall through;
        // `None` before the first such branch. An earlier branch whose body
        // decides on every path needs no negation: a later term is reached
        // only when that branch's guard did not match (an erroring guard
        // denies the route at the branch's own term).
        let mut prefix: Option<MatchExpr> = None;
        let count = if_stmt.branches.len();
        for (index, branch) in if_stmt.branches.iter().enumerate() {
            // A guard's function-call binds evaluate when the walk reaches
            // the branch: under the negations of the earlier branches.
            let mut guard_binds = Vec::new();
            let guard = self.lower_expr(&branch.cond, env, lets, store, &mut guard_binds);
            for bind in guard_binds {
                out.push((prefix.clone().unwrap_or(MatchExpr::True), bind));
            }
            let here = conjoin(prefix.as_ref(), guard.clone());
            let gated = index + 1 < count || if_stmt.else_body.is_some();
            self.lower_branch(
                &branch.body,
                branch.span,
                Some(&here),
                gated,
                env,
                lets,
                store,
                out,
            );
            if !super::coverage::body_decides(&branch.body) {
                prefix = Some(conjoin(prefix.as_ref(), MatchExpr::Not(Box::new(guard))));
            }
        }
        if let Some(else_body) = &if_stmt.else_body {
            self.lower_branch(
                &else_body.body,
                else_body.span,
                prefix.as_ref(),
                false,
                env,
                lets,
                store,
                out,
            );
        }
    }

    /// One branch body under `path` (`None`: no condition), in its own
    /// `lets` scope. `gated`: a later branch follows, so an empty body still
    /// lowers to one term (as a flat `if` does), keeping every branch
    /// attributable.
    #[expect(
        clippy::too_many_arguments,
        reason = "the lowering context plus the branch's path and output"
    )]
    fn lower_branch(
        &mut self,
        body: &[Stmt],
        branch_span: Span,
        path: Option<&MatchExpr>,
        gated: bool,
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        store: &mut SetStore,
        out: &mut Lowered,
    ) {
        let scope = lets.mark();
        let terms = self.lower_stmts(body, env, lets, store, true);
        lets.reset(scope);
        let path_or_true = || path.cloned().unwrap_or(MatchExpr::True);
        if terms.is_empty() && gated {
            out.terms.push(LoweredTerm {
                guard: path_or_true(),
                action: TermAction::Continue(RouteModifications::default()),
                suffix: None,
                anchor: out.stmt,
                branch: Some(LoweredBranch::Own(branch_span)),
            });
            return;
        }
        let has_nested_chain = terms
            .terms
            .iter()
            .any(|row| matches!(row.branch, Some(LoweredBranch::Own(_))));
        // For a leaf branch (no nested non-flat `if`), pick its single
        // representative own row: prefer the first own non-`Bind` action (a
        // call's `#enter` row counts as the call action), falling back to the
        // first user `let` `Bind` for `let`-only branches. Synthetic function-
        // call binds (names containing `.` or `(`) are never branch rows.
        let leaf_chosen = if has_nested_chain {
            None
        } else {
            let is_own = |row: &LoweredTerm| {
                row.branch != Some(LoweredBranch::Synthetic)
                    && (row.suffix.is_none()
                        || row
                            .suffix
                            .as_deref()
                            .is_some_and(|s| s.ends_with(":#enter")))
            };
            let is_call_enter = |row: &LoweredTerm| {
                row.suffix
                    .as_deref()
                    .is_some_and(|s| s.ends_with(":#enter"))
            };
            let is_fn_bind = |row: &LoweredTerm| matches!(&row.action, TermAction::Bind { name, .. } if name.contains(['.', '(']));
            terms
                .terms
                .iter()
                .position(|row| {
                    is_own(row)
                        && (is_call_enter(row) || !matches!(row.action, TermAction::Bind { .. }))
                })
                .or_else(|| {
                    terms
                        .terms
                        .iter()
                        .position(|row| is_own(row) && !is_fn_bind(row))
                })
        };
        for (idx, row) in terms.terms.into_iter().enumerate() {
            let guard = match row.guard {
                MatchExpr::True => path_or_true(),
                inner => conjoin(path, inner),
            };
            let branch = if has_nested_chain {
                row.branch
            } else if leaf_chosen == Some(idx) {
                Some(LoweredBranch::Own(branch_span))
            } else {
                row.branch
            };
            out.terms.push(LoweredTerm {
                guard,
                action: row.action,
                suffix: row.suffix,
                anchor: out.stmt,
                branch,
            });
        }
    }

    /// Resolve a loop's iteration source (LAN-303; runs on typechecked
    /// ASTs only).
    fn lower_for_source(&self, source: &ForSource) -> LoopSource {
        match source {
            ForSource::Field(path) => match resolve_field(path).expect("typechecked") {
                Field::Communities => LoopSource::Communities,
                Field::AsPath => LoopSource::AsPath,
                _ => unreachable!("typechecked: iterable fields are communities/as-path"),
            },
            ForSource::Set(name) => LoopSource::AsnSet(self.asn_set_ids[&name.node]),
        }
    }

    /// `binds` receives the hoisted `Bind` terms of any user-function
    /// calls inside the guard's value expressions (LAN-304); the
    /// caller emits them ahead of the guard's terms.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per expression form; splitting would scatter the lowering table"
    )]
    fn lower_expr(
        &mut self,
        expr: &Expr,
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        store: &mut SetStore,
        binds: &mut Vec<TermAction>,
    ) -> MatchExpr {
        match expr {
            Expr::And(lhs, rhs) => {
                let mut children = vec![
                    self.lower_expr(lhs, env, lets, store, binds),
                    self.lower_expr(rhs, env, lets, store, binds),
                ];
                // Guards are pure; order And-children cheapest-first
                // (the IR invariant shared with the TOML compiler).
                // Call binds hoisted above already wrote their slots,
                // so reordering the reads cannot diverge.
                children.sort_by_key(MatchExpr::cost_class);
                MatchExpr::And(children)
            }
            Expr::Or(lhs, rhs) => MatchExpr::Or(vec![
                self.lower_expr(lhs, env, lets, store, binds),
                self.lower_expr(rhs, env, lets, store, binds),
            ]),
            Expr::Not(inner, _) => {
                MatchExpr::Not(Box::new(self.lower_expr(inner, env, lets, store, binds)))
            }
            Expr::Cmp { field, op, rhs, .. } => {
                // An `ip` parameter resolves only where the typechecker
                // resolves one: against an address field. Elsewhere the
                // name is an enum member or a `u32` parameter.
                if let Rhs::Ident(name) = rhs
                    && resolve_field(field).is_ok_and(super::typeck::takes_ip_param)
                    && let Some(PolicyArg::Ip(addr)) = self.bound(&name.node)
                {
                    return lower_cmp(field, *op, &Rhs::Ip(*addr, name.span), env, lets);
                }
                lower_cmp(field, *op, rhs, env, lets)
            }
            // LAN-299: value comparisons keep their shape (constant
            // subtrees folded) even when one side folds to a constant.
            // Since LAN-2790 a missing operand makes both shapes false,
            // so the shape changes only the IR and its rendering, never
            // the verdict.
            Expr::ValueCmp { lhs, op, rhs, .. } => MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                op: match op {
                    CmpOp::Eq => ValueCmpOp::Eq,
                    CmpOp::Ne => ValueCmpOp::Ne,
                    CmpOp::Ge => ValueCmpOp::Ge,
                    CmpOp::Le => ValueCmpOp::Le,
                },
                lhs: self.lower_value(lhs, &Names::Policy(env), lets, binds),
                rhs: self.lower_value(rhs, &Names::Policy(env), lets, binds),
            })),
            Expr::In { field, set } => {
                let set = &self.bound_set(set);
                // LAN-305: a dataset reference lowers to a pinned
                // runtime probe — content is external and never folds.
                if self.file.dataset(&set.node).is_some() {
                    let probe = match resolve_field(field).expect("typechecked") {
                        Field::Prefix => DatasetProbe::Prefix,
                        Field::NextHop => DatasetProbe::Address(AddressField::NextHop),
                        Field::PeerAddress => DatasetProbe::Address(AddressField::Peer),
                        Field::OriginAs => DatasetProbe::OriginAs,
                        Field::PathScalar(field) => DatasetProbe::AsPath(field),
                        Field::PeerAsn => DatasetProbe::PeerAs,
                        Field::AnyCommunity => DatasetProbe::Community,
                        other => DatasetProbe::CommunityKind(
                            community_attribute_of(other).expect("typechecked: community field"),
                        ),
                    };
                    return match self.dataset_ref(&set.node) {
                        Some(id) => MatchExpr::InDataset { probe, id },
                        // Missing binding: never-match placeholder in a
                        // chain the caller discards (take_missing_datasets).
                        None => MatchExpr::Or(Vec::new()),
                    };
                }
                match resolve_field(field).expect("typechecked") {
                    Field::Prefix => MatchExpr::PrefixInSet(self.prefix_set_ids[&set.node]),
                    Field::NextHop => MatchExpr::AddressInSet(
                        AddressField::NextHop,
                        self.prefix_set_ids[&set.node],
                    ),
                    Field::PeerAddress => {
                        MatchExpr::AddressInSet(AddressField::Peer, self.prefix_set_ids[&set.node])
                    }
                    Field::AsPath => MatchExpr::AsPathMatchesSet(self.as_path_set_ids[&set.node]),
                    Field::OriginAs => MatchExpr::OriginAsInSet(self.asn_set_ids[&set.node]),
                    Field::PathScalar(field) => {
                        MatchExpr::AsPathInSet(field, self.asn_set_ids[&set.node])
                    }
                    Field::PeerAsn => MatchExpr::PeerAsInSet(self.asn_set_ids[&set.node]),
                    Field::AnyCommunity => {
                        MatchExpr::CommunityInSet(self.community_set_ids[&set.node])
                    }
                    other => MatchExpr::CommunityKindInSet(
                        self.community_set_ids[&set.node],
                        community_attribute_of(other).expect("typechecked: community field"),
                    ),
                }
            }
            // LAN-303: `<binding> in <set>` — a binding probes at
            // runtime; a parameter is a compile-time constant and the
            // probe folds to its truth value here (True / empty-Or =
            // never matches).
            Expr::IdentIn { ident, set } => {
                let bound = &self.bound_set(set);
                let asn_set = self.probes_asn_set(set, bound);
                let set = bound;
                // LAN-305: `<binding|param> in <dataset>` stays a
                // runtime probe either way — dataset content swaps at
                // runtime, so even a parameter probe cannot fold.
                if let Some(decl) = self.file.dataset(&set.node) {
                    let asn_kind = decl.kind == crate::datasets::DatasetKind::Asn;
                    let probe = if let Some(slot) = lets.lookup(&ident.node) {
                        let name = ident.node.clone().into_boxed_str();
                        if asn_kind {
                            DatasetProbe::LocalAsn { slot, name }
                        } else {
                            DatasetProbe::LocalCommunity { slot, name }
                        }
                    } else if asn_kind {
                        DatasetProbe::ConstAsn(
                            *env.get(ident.node.as_str())
                                .expect("typechecked: parameter in scope"),
                        )
                    } else {
                        DatasetProbe::ConstCommunity(self.community(ident, env))
                    };
                    return match self.dataset_ref(&set.node) {
                        Some(id) => MatchExpr::InDataset { probe, id },
                        None => MatchExpr::Or(Vec::new()),
                    };
                }
                if let Some(slot) = lets.lookup(&ident.node) {
                    if asn_set {
                        MatchExpr::LocalInAsnSet {
                            slot,
                            name: ident.node.clone().into_boxed_str(),
                            set: self.asn_set_ids[&set.node],
                        }
                    } else {
                        MatchExpr::LocalInCommunitySet {
                            slot,
                            name: ident.node.clone().into_boxed_str(),
                            set: self.community_set_ids[&set.node],
                        }
                    }
                } else {
                    let matched = if asn_set {
                        let value = *env
                            .get(ident.node.as_str())
                            .expect("typechecked: parameter in scope");
                        let id = self.asn_set_ids[&set.node];
                        self.asn_sets[id.0 as usize].contains(value)
                    } else {
                        let value = self.community(ident, env);
                        let id = self.community_set_ids[&set.node];
                        self.community_sets[id.0 as usize].contains_standard(value)
                    };
                    if matched {
                        MatchExpr::True
                    } else {
                        MatchExpr::Or(Vec::new())
                    }
                }
            }
            Expr::Has { lit, .. } => MatchExpr::CommunityContains(lit.node.to_match()),
            Expr::HasParam { param, .. } => MatchExpr::CommunityContains(
                CommunityLit::Standard(self.community(param, env)).to_match(),
            ),
            Expr::Exists { field, .. } => MatchExpr::Exists(
                resolve_field(field)
                    .ok()
                    .and_then(super::typeck::optional_field)
                    .expect("typechecked: `exists` takes an optional field"),
            ),
            Expr::Matches { pattern, .. } => {
                MatchExpr::AsPathMatches(self.intern_regex(&pattern.node, store))
            }
            Expr::Contains { asn, .. } => {
                let asn = resolve_u32(asn, env);
                MatchExpr::AsPathMatches(self.intern_regex(&format!("_{asn}_"), store))
            }
            Expr::Apply { policy, args, .. } => {
                // Recursion bounded at typecheck (LAN-290): the apply
                // graph is a DAG no deeper than MAX_APPLY_DEPTH and the
                // inlined predicate no larger than MAX_APPLY_EXPANSION
                // nodes, so this cannot overflow or explode (lowering
                // only ever sees typechecked ASTs).
                // A name is the caller's own parameter (passed through
                // with its bound value) or a set, as the typechecker
                // resolved it.
                let args = self.reference_args(args, env);
                let def = self
                    .file
                    .policy(&policy.node)
                    .expect("typechecked: apply target exists");
                let inlined = self.lower_policy(def, &args, store);
                accept_predicate(&inlined)
            }
        }
    }

    /// The set or address argument bound to parameter `name` in the policy
    /// being lowered, if any.
    fn bound(&self, name: &str) -> Option<&PolicyArg> {
        self.typed_frames
            .last()
            .and_then(|frame| frame.get(name))
            .map(|(arg, _)| arg)
    }

    /// Whether a `<value> in <set>` probe reads an asn-set: a set
    /// parameter's declared kind decides, never a second lookup by the
    /// bound name, which an asn-set and a community-set can share.
    fn probes_asn_set(&self, set: &Spanned<String>, bound: &Spanned<String>) -> bool {
        match self
            .typed_frames
            .last()
            .and_then(|frame| frame.get(&set.node))
        {
            Some((_, ty)) => *ty == ParamType::AsnSet,
            None => self.asn_set_ids.contains_key(&bound.node),
        }
    }

    /// A reference's arguments for instantiation. A name is the caller's
    /// own parameter, passed through with its bound value, or a set, as
    /// the typechecker resolved it.
    fn reference_args(
        &self,
        args: &[Spanned<CallArg>],
        env: &HashMap<&str, u32>,
    ) -> Vec<PolicyArg> {
        args.iter()
            .map(|arg| match &arg.node {
                CallArg::Name(name) => env.get(name.as_str()).map_or_else(
                    || {
                        self.bound(name)
                            .cloned()
                            .unwrap_or_else(|| PolicyArg::Set(name.clone()))
                    },
                    |value| PolicyArg::U32(*value),
                ),
                literal => PolicyArg::from_literal(literal),
            })
            .collect()
    }

    /// `apply p(args)` as a statement (ADR-0096 amendment, 2026-11-01).
    /// The callee lowers on its own, its slots above the caller's live
    /// slots and one return-flag slot, and its terms are emitted here:
    /// - a `Bind` clearing the flag;
    /// - each callee term behind "flag is clear", so nothing after a
    ///   return runs;
    /// - a `done` unchanged through every call and loop, so it still
    ///   permits the enclosing chain member;
    /// - an `accept` (`Permit`) as a flag `Bind` of that term's ordinal,
    ///   then its modifications behind "flag is that ordinal";
    /// - for a callee falling through to `default-action reject`, a final
    ///   `Deny` behind "flag is clear".
    ///
    /// No callee guard is evaluated again after its own term, so the plain
    /// slot offset is sound (the amendment's frame rule).
    fn lower_call(
        &mut self,
        call: &super::ast::CallStmt,
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        store: &mut SetStore,
        out: &mut Lowered,
    ) {
        let args = self.reference_args(&call.args, env);
        let def = self
            .file
            .policy(&call.policy.node)
            .expect("typechecked: called policy exists");
        let scope = lets.mark();
        let flag = lets.declare(RETURN_FLAG);
        let outer_base = self.slot_base;
        self.slot_base = lets.next_slot;
        let (callee, callee_branches) = self.lower_policy_with_branches(def, &args, store);
        self.call_prepends
            .insert(std::ptr::from_ref(call).addr(), callee.prepend_bound);
        self.call_loop_iterations.insert(
            std::ptr::from_ref(call).addr(),
            callee.static_loop_iterations,
        );
        self.slot_base = outer_base;
        lets.reset(scope);

        let written: Vec<CallArg> = call.args.iter().map(|arg| arg.node.clone()).collect();
        let call_name = super::testing::render_call(&call.policy.node, &written);
        out.push_named(
            MatchExpr::True,
            TermAction::Bind {
                slot: flag,
                name: RETURN_FLAG.into(),
                expr: ValueExpr::Const(0),
            },
            format!("/{call_name}:#enter"),
        );
        let mut ordinal: u32 = 0;
        for (term, branch) in callee.terms.into_iter().zip(callee_branches) {
            let guard = conjoin(Some(&flag_is(flag, 0)), term.guard);
            ordinal += 1;
            let suffix = format!("/{call_name}:{}", term.name.as_deref().unwrap_or("?"));
            emit_returning(flag, ordinal, guard, term.action, &suffix, branch, out);
        }
        if callee.default_action == PolicyAction::Deny {
            out.push_named(
                flag_is(flag, 0),
                TermAction::Deny,
                format!("/{call_name}:#default"),
            );
        }
    }

    /// The value of a parameter `name` in a community or value position:
    /// a `u32` parameter's value, or a `community` argument.
    fn community(&self, name: &Spanned<String>, env: &HashMap<&str, u32>) -> u32 {
        if let Some(value) = env.get(name.node.as_str()) {
            return *value;
        }
        match self.bound(&name.node) {
            Some(PolicyArg::Community(value)) => *value,
            _ => unreachable!("typechecked: `u32` or `community` parameter in scope"),
        }
    }

    /// An IPv4 write cannot replace a usable IPv6-unicast action. Emit
    /// that earlier choice under its family guard only: an overwritten
    /// `self` must not disqualify an explicit-only family at attachment.
    fn ipv6_fallback(&self, action: &ActionStmt, mods: &RouteModifications) -> Option<TermAction> {
        let ActionStmt::SetNextHop(arg, _) = action else {
            return None;
        };
        let previous = mods.set_next_hop.as_ref()?;
        let ipv4 =
            |hop: &NextHopAction| matches!(hop, NextHopAction::Specific(addr) if addr.is_ipv4());
        (!ipv4(previous) && ipv4(&self.next_hop_action(arg))).then(|| {
            TermAction::Continue(RouteModifications {
                set_next_hop: Some(previous.clone()),
                ..Default::default()
            })
        })
    }

    /// A `set next-hop` operand, with an `ip` parameter resolved.
    fn next_hop_action(&self, arg: &NextHopArg) -> NextHopAction {
        match arg {
            NextHopArg::Self_(_) => NextHopAction::Self_,
            NextHopArg::Addr(addr, _) => NextHopAction::Specific(*addr),
            NextHopArg::Param(name) => match self.bound(&name.node) {
                Some(PolicyArg::Ip(addr)) => NextHopAction::Specific(*addr),
                _ => unreachable!("typechecked: `ip` parameter in scope"),
            },
        }
    }

    /// `set` itself, or the set its set-typed parameter is bound to.
    fn bound_set(&self, set: &Spanned<String>) -> Spanned<String> {
        match self.bound(&set.node) {
            Some(PolicyArg::Set(name)) => Spanned::new(name.clone(), set.span),
            _ => set.clone(),
        }
    }

    fn intern_regex(&mut self, pattern: &str, store: &mut SetStore) -> RegexId {
        if let Some(&id) = self.regex_ids.get(pattern) {
            return id;
        }
        let interned = store
            .as_path_regex_pattern(pattern)
            .expect("typechecked: regex compiles");
        let id = RegexId(u32::try_from(self.as_path_regexes.len()).expect("fits u32"));
        self.as_path_regexes.push(interned);
        self.regex_ids.insert(pattern.to_string(), id);
        id
    }
}

#[expect(clippy::too_many_lines, reason = "one arm per comparable policy field")]
fn lower_cmp(
    field: &super::ast::FieldPath,
    op: CmpOp,
    rhs: &Rhs,
    env: &HashMap<&str, u32>,
    lets: &LetEnv,
) -> MatchExpr {
    let resolved = resolve_field(field).expect("typechecked");
    // LAN-302: a `let` binding on the right of a u32-field comparison
    // is a runtime value, so the comparison lowers to the checked
    // value-comparison node (a missing operand on either side makes it
    // false, like every computed form) rather than a constant-bound
    // scalar node. Gated on u32 fields: on enum-typed fields the member
    // spelling wins (position-typed resolution — bindings are read
    // only in value positions), mirroring the typechecker.
    if let Rhs::Ident(name) = rhs
        && let Some(field) = value_field_of(resolved)
        && let Some(slot) = lets.lookup(&name.node)
    {
        return MatchExpr::ValueCmp(Box::new(ValueCmpNode {
            op: match op {
                CmpOp::Eq => ValueCmpOp::Eq,
                CmpOp::Ne => ValueCmpOp::Ne,
                CmpOp::Ge => ValueCmpOp::Ge,
                CmpOp::Le => ValueCmpOp::Le,
            },
            lhs: ValueExpr::Field(field),
            rhs: ValueExpr::Local {
                slot,
                name: name.node.clone().into_boxed_str(),
            },
        }));
    }
    match resolved {
        Field::LocalPref => u32_cmp(op, rhs_u32(rhs, env), MatchExpr::LocalPref),
        Field::Med => u32_cmp(op, rhs_u32(rhs, env), MatchExpr::Med),
        Field::AsPathLen => u32_cmp(op, rhs_u32(rhs, env), MatchExpr::AsPathLen),
        // No dedicated scalar node. ValueCmp makes every comparison
        // (including !=) false when a path operand is missing.
        Field::PathScalar(_)
        | Field::CommunitiesLen
        | Field::LargeCommunitiesLen
        | Field::ExtCommunitiesLen => MatchExpr::ValueCmp(Box::new(ValueCmpNode {
            op: match op {
                CmpOp::Eq => ValueCmpOp::Eq,
                CmpOp::Ne => ValueCmpOp::Ne,
                CmpOp::Ge => ValueCmpOp::Ge,
                CmpOp::Le => ValueCmpOp::Le,
            },
            lhs: ValueExpr::Field(value_field_of(resolved).expect("u32 field")),
            rhs: ValueExpr::Const(rhs_u32(rhs, env)),
        })),
        // `!=` gets a dedicated Ne node rather than `Not(Eq)`: an absent
        // origin (empty or AS_SET-only path) must match neither `==` nor
        // `!=` (LAN-209 class), and `Not(OriginAsEq)` would wrongly
        // match every origin-less route.
        // LAN-2794: ordering an ASN (private-range checks) is a value
        // comparison, false when the origin is absent like the plain nodes.
        Field::OriginAs | Field::PeerAsn if matches!(op, CmpOp::Ge | CmpOp::Le) => {
            MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                op: if op == CmpOp::Ge {
                    ValueCmpOp::Ge
                } else {
                    ValueCmpOp::Le
                },
                lhs: ValueExpr::Field(value_field_of(resolved).expect("an ASN field")),
                rhs: ValueExpr::Const(rhs_u32(rhs, env)),
            }))
        }
        Field::OriginAs => {
            let asn = rhs_u32(rhs, env);
            if op == CmpOp::Ne {
                MatchExpr::OriginAsNe(asn)
            } else {
                MatchExpr::OriginAsEq(asn)
            }
        }
        // `!=` gets a dedicated Ne node rather than `Not(Eq)`: a
        // non-EVPN route (absent evpn-route-type) must match neither `==`
        // nor `!=` (LAN-209 class), and `Not(EvpnRouteTypeIs)` would
        // wrongly match every non-EVPN route.
        Field::EvpnRouteType => {
            let Rhs::Int(value, _) = rhs else {
                unreachable!("typechecked: evpn-route-type takes an integer literal")
            };
            let evpn_type = u8::try_from(*value).expect("typechecked range");
            if op == CmpOp::Ne {
                MatchExpr::EvpnRouteTypeNe(evpn_type)
            } else {
                MatchExpr::EvpnRouteTypeIs(evpn_type)
            }
        }
        // `negate_if` (i.e. `Not(Eq)`) is safe for rpki/aspa ONLY
        // because their context fields are non-optional total enums —
        // "absent" is an explicit value (`NotFound` / `Unknown`), so
        // `Not` is a true complement. Fields whose context value is an
        // `Option` (peer.*, next-hop, prefix, …) must lower `!=` to a
        // dedicated Ne node instead: `Not` matches on absence (LAN-209,
        // LAN-895).
        Field::Rpki => {
            let node = MatchExpr::RpkiIs(match rhs_ident(rhs) {
                "valid" => rustbgpd_wire::RpkiValidation::Valid,
                "invalid" => rustbgpd_wire::RpkiValidation::Invalid,
                _ => rustbgpd_wire::RpkiValidation::NotFound,
            });
            negate_if(op == CmpOp::Ne, node)
        }
        Field::Aspa => {
            let node = MatchExpr::AspaIs(match rhs_ident(rhs) {
                "valid" => rustbgpd_wire::AspaValidation::Valid,
                "invalid" => rustbgpd_wire::AspaValidation::Invalid,
                _ => rustbgpd_wire::AspaValidation::Unknown,
            });
            negate_if(op == CmpOp::Ne, node)
        }
        // `!=` gets a dedicated Ne node rather than `Not(Eq)`: an absent
        // route-type must match neither `==` nor `!=` (LAN-209 class),
        // and `Not(RouteTypeIs)` would wrongly match when it is absent.
        Field::RouteType => {
            let route_type = match rhs_ident(rhs) {
                "local" => crate::engine::RouteType::Local,
                "internal" => crate::engine::RouteType::Internal,
                _ => crate::engine::RouteType::External,
            };
            if op == CmpOp::Ne {
                MatchExpr::RouteTypeNe(route_type)
            } else {
                MatchExpr::RouteTypeIs(route_type)
            }
        }
        // `!=` gets a dedicated Ne node rather than `Not(Eq)`: a context
        // without typed family knowledge must match neither `==` nor
        // `!=` (LAN-209 class), and `Not(FamilyIs)` would wrongly match
        // it.
        Field::Family => {
            let family = family_value(rhs_ident(rhs));
            if op == CmpOp::Ne {
                MatchExpr::FamilyNe(family)
            } else {
                MatchExpr::FamilyIs(family)
            }
        }
        // `!=` gets a dedicated Ne node rather than `Not(Eq)`: an absent
        // next-hop must match neither `==` nor `!=` (LAN-209), and
        // `Not(NextHopEq)` would wrongly match when the attribute is
        // absent.
        Field::NextHop => match rhs {
            Rhs::Ip(addr, _) => {
                if op == CmpOp::Ne {
                    MatchExpr::NextHopNe(*addr)
                } else {
                    MatchExpr::NextHopEq(*addr)
                }
            }
            // Strict next-hop (`route.next-hop == peer.address`); the
            // typechecker only lets `peer.address` through here.
            Rhs::Field(_) => {
                if op == CmpOp::Ne {
                    MatchExpr::NextHopNePeer
                } else {
                    MatchExpr::NextHopEqPeer
                }
            }
            _ => unreachable!("typechecked: next-hop compares an IP or peer.address"),
        },
        // `!=` gets a dedicated Ne node rather than `Not(Eq)` (LAN-895):
        // an absent peer field (peer.group on an ungrouped peer;
        // peer-less explain dry-runs) must match neither `==` nor `!=`
        // (LAN-209 class), and `Not(NeighborIn)` would wrongly match
        // when it is absent.
        Field::PeerAddress => {
            let Rhs::Ip(addr, _) = rhs else {
                unreachable!("typechecked: peer.address compares an IP")
            };
            let set = Arc::<NeighborSet>::from(NeighborSetMatch {
                addresses: vec![*addr],
                ..NeighborSetMatch::default()
            });
            if op == CmpOp::Ne {
                MatchExpr::NeighborNe(set)
            } else {
                MatchExpr::NeighborIn(set)
            }
        }
        Field::PeerAsn => {
            let set = Arc::<NeighborSet>::from(NeighborSetMatch {
                remote_asns: vec![rhs_u32(rhs, env)],
                ..NeighborSetMatch::default()
            });
            if op == CmpOp::Ne {
                MatchExpr::NeighborNe(set)
            } else {
                MatchExpr::NeighborIn(set)
            }
        }
        Field::PeerGroup => {
            let Rhs::Str(group) = rhs else {
                unreachable!("typechecked: peer.group compares a string")
            };
            let set = Arc::<NeighborSet>::from(NeighborSetMatch {
                peer_groups: vec![group.node.clone()],
                ..NeighborSetMatch::default()
            });
            if op == CmpOp::Ne {
                MatchExpr::NeighborNe(set)
            } else {
                MatchExpr::NeighborIn(set)
            }
        }
        // `!=` gets a dedicated Ne node rather than `Not(Eq)`: a
        // prefixless route (BGP-LS / RTC NLRIs) must match neither `==`
        // nor `!=` (LAN-209 class), and `Not(PrefixEq)` would wrongly
        // match when the prefix is absent.
        Field::Prefix => {
            let Rhs::Prefix(prefix, _) = rhs else {
                unreachable!("typechecked: prefix compares a prefix")
            };
            if op == CmpOp::Ne {
                MatchExpr::PrefixNe {
                    prefix: *prefix,
                    ge: None,
                    le: None,
                }
            } else {
                MatchExpr::PrefixEq {
                    prefix: *prefix,
                    ge: None,
                    le: None,
                }
            }
        }
        Field::Communities
        | Field::LargeCommunities
        | Field::ExtCommunities
        | Field::AnyCommunity
        | Field::AsPath => {
            unreachable!("typechecked: no direct comparison on lists")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoweredBranch {
    Own(Span),
    Callee(Span),
    /// An implementation guard, not a condition in the source policy.
    Synthetic,
}

impl LoweredBranch {
    pub(super) fn span(self) -> Option<Span> {
        match self {
            Self::Own(span) | Self::Callee(span) => Some(span),
            Self::Synthetic => None,
        }
    }
}

struct LoweredTerm {
    guard: MatchExpr,
    action: TermAction,
    suffix: Option<String>,
    anchor: usize,
    branch: Option<LoweredBranch>,
}

/// Lowered IR terms of one source term, in walk order, before naming. Each
/// carries the name suffix of a term inlined at an `apply` statement
/// (`/<call>:<callee-term>`) and the 1-based term-body statement it is
/// anchored to (see [`term_names`]).
#[derive(Default)]
struct Lowered {
    terms: Vec<LoweredTerm>,
    /// The statement being lowered: the anchor of every term pushed.
    stmt: usize,
    /// The last statement that staged a modification: the anchor of the
    /// staged run's flushed term.
    staged: usize,
}

impl Lowered {
    fn push(&mut self, (guard, action): (MatchExpr, TermAction)) {
        self.terms.push(LoweredTerm {
            guard,
            action,
            suffix: None,
            anchor: self.stmt,
            branch: None,
        });
    }

    /// A term with its name suffix under a call site.
    fn push_named(&mut self, guard: MatchExpr, action: TermAction, suffix: String) {
        self.push_named_branch(guard, action, suffix, None);
    }

    fn push_named_branch(
        &mut self,
        guard: MatchExpr,
        action: TermAction,
        suffix: String,
        branch: Option<LoweredBranch>,
    ) {
        self.terms.push(LoweredTerm {
            guard,
            action,
            suffix: Some(suffix),
            anchor: self.stmt,
            branch,
        });
    }

    fn last_mut(&mut self) -> Option<(&mut MatchExpr, &mut TermAction, &mut usize)> {
        self.terms
            .last_mut()
            .map(|row| (&mut row.guard, &mut row.action, &mut row.anchor))
    }

    fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }
}

/// The names of one source term's IR terms. Each row is anchored to the
/// 1-based term-body statement it executes (a staged run of modifications
/// to its last statement). One row of the final statement owns the bare
/// term name: its last row holding its own `accept` or `reject` (a row
/// inlined from a called policy is not its own), else its last row. Every
/// other row is `<term>.<statement>` (`.<statement>` omitted when the body
/// has one statement), then `.<k>`, its 1-based position among its
/// statement's rows, when that statement lowers to more than one row, then
/// any call suffix. A lowering change to one statement can renumber only
/// that statement's `.<k>` rows, and one that splits a staged run off the
/// final row adds an earlier row: the bare row keeps its name.
fn term_names(term: &str, statements: usize, lowered: &[LoweredTerm]) -> Vec<String> {
    let mut group_sizes: HashMap<usize, usize> = HashMap::new();
    for row in lowered {
        *group_sizes.entry(row.anchor).or_default() += 1;
    }
    let final_rows = || (0..lowered.len()).filter(|&i| lowered[i].anchor == statements);
    let bare = final_rows()
        .rev()
        .find(|&i| {
            lowered[i].suffix.is_none()
                && matches!(
                    lowered[i].action,
                    TermAction::Permit(_) | TermAction::Done(_) | TermAction::Deny
                )
        })
        .or_else(|| final_rows().next_back());
    let mut ordinals: HashMap<usize, usize> = HashMap::new();
    lowered
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let ordinal = ordinals.entry(row.anchor).or_default();
            *ordinal += 1;
            let suffix = row.suffix.as_deref().unwrap_or_default();
            if bare == Some(index) {
                return format!("{term}{suffix}");
            }
            let statement = if statements > 1 {
                format!(".{}", row.anchor)
            } else {
                String::new()
            };
            let ordinal = if group_sizes[&row.anchor] > 1 {
                format!(".{ordinal}")
            } else {
                String::new()
            };
            format!("{term}{statement}{ordinal}{suffix}")
        })
        .collect()
}

/// The binding name of a call's return flag, shown in explain traces. No
/// source identifier can spell it, so no binding can shadow it.
const RETURN_FLAG: &str = "#return";

/// `flag == value`, the guard a call puts on its inlined terms.
fn flag_is(flag: u8, value: u32) -> MatchExpr {
    MatchExpr::ValueCmp(Box::new(ValueCmpNode {
        op: ValueCmpOp::Eq,
        lhs: ValueExpr::Local {
            slot: flag,
            name: RETURN_FLAG.into(),
        },
        rhs: ValueExpr::Const(value),
    }))
}

/// One callee term emitted into its caller under `guard`. A `Permit` sets
/// the flag to `ordinal` and applies its modifications behind "flag is
/// `ordinal`". A loop body gets the same treatment, with a `Break` after
/// each return and after each inner loop whose body returned; a loop that
/// can return is followed by an empty `#return` term behind "flag is
/// `ordinal`", so every return leaves a top-level marker.
fn emit_returning(
    flag: u8,
    ordinal: u32,
    guard: MatchExpr,
    action: TermAction,
    suffix: &str,
    branch: Option<LoweredBranch>,
    out: &mut Lowered,
) {
    let callee_branch = match branch {
        Some(LoweredBranch::Own(span)) => Some(LoweredBranch::Callee(span)),
        other => other,
    };
    match action {
        TermAction::Permit(mods) => {
            out.push_named_branch(
                guard,
                TermAction::Bind {
                    slot: flag,
                    name: RETURN_FLAG.into(),
                    expr: ValueExpr::Const(ordinal),
                },
                suffix.to_string(),
                callee_branch,
            );
            out.push_named(
                flag_is(flag, ordinal),
                TermAction::Continue(mods),
                format!("{suffix}:#return"),
            );
        }
        TermAction::ForEach(mut node) => {
            let returns = node
                .body
                .iter()
                .any(|term| term.any_term(&|t| matches!(t.action, TermAction::Permit(_))));
            node.body = loop_body_returning(flag, ordinal, std::mem::take(&mut node.body));
            out.push_named_branch(
                guard,
                TermAction::ForEach(node),
                suffix.to_string(),
                callee_branch,
            );
            if returns {
                // The return already applied its modifications inside the
                // loop; this empty marker only shows that the call returned.
                out.push_named(
                    flag_is(flag, ordinal),
                    TermAction::Continue(RouteModifications::default()),
                    format!("{suffix}:#return"),
                );
            }
        }
        other => out.push_named_branch(guard, other, suffix.to_string(), callee_branch),
    }
}

/// A callee loop body with its returns rewritten: an `accept` sets the
/// flag, applies its modifications and leaves the loop; an inner loop is
/// followed by a `Break` when the flag is set. The loop body's own walk
/// order is unchanged otherwise.
fn loop_body_returning(flag: u8, ordinal: u32, body: Vec<Term>) -> Vec<Term> {
    let mut out = Vec::with_capacity(body.len());
    for term in body {
        match term.action {
            TermAction::Permit(mods) => {
                out.push(Term {
                    name: term.name.clone(),
                    guard: term.guard,
                    action: TermAction::Bind {
                        slot: flag,
                        name: RETURN_FLAG.into(),
                        expr: ValueExpr::Const(ordinal),
                    },
                });
                out.push(Term {
                    name: term.name.clone(),
                    guard: flag_is(flag, ordinal),
                    action: TermAction::Continue(mods),
                });
                out.push(Term {
                    name: term.name,
                    guard: flag_is(flag, ordinal),
                    action: TermAction::Break,
                });
            }
            TermAction::ForEach(mut node) => {
                node.body = loop_body_returning(flag, ordinal, std::mem::take(&mut node.body));
                let name = term.name.clone();
                out.push(Term {
                    name: term.name,
                    guard: term.guard,
                    action: TermAction::ForEach(node),
                });
                out.push(Term {
                    name,
                    guard: MatchExpr::Not(Box::new(flag_is(flag, 0))),
                    action: TermAction::Break,
                });
            }
            action => out.push(Term {
                name: term.name,
                guard: term.guard,
                action,
            }),
        }
    }
    out
}

/// `path && inner`, as one flat `And` with the path's conditions first,
/// in order and never re-sorted: `And` evaluates its children in order and
/// stops at the first miss, so `inner` runs only where the path holds (a
/// branch's guard never evaluates where the source would not reach it).
/// Flattening keeps every term one level deep however long its chain, so
/// a term whose first condition misses costs one evaluation.
fn conjoin(path: Option<&MatchExpr>, inner: MatchExpr) -> MatchExpr {
    let Some(path) = path else {
        return inner;
    };
    let mut children = match path {
        MatchExpr::And(children) => children.clone(),
        other => vec![other.clone()],
    };
    match inner {
        MatchExpr::And(more) => children.extend(more),
        MatchExpr::True => {}
        other => children.push(other),
    }
    MatchExpr::And(children)
}

/// Flush staged modifications as an unconditional
/// [`TermAction::Continue`] term, preserving execution order around
/// terms that must stand alone (`if` blocks, loops, loop control,
/// binding-valued community actions).
///
/// The flushed term is anchored to the last statement that staged into it
/// (see [`term_names`]).
fn flush_pending(out: &mut Lowered, pending: &mut RouteModifications) {
    if !pending.is_empty() {
        out.terms.push(LoweredTerm {
            guard: MatchExpr::True,
            action: TermAction::Continue(std::mem::take(pending)),
            suffix: None,
            anchor: out.staged,
            branch: None,
        });
    }
}

fn flush_flat(tail: &mut Vec<(TermAction, bool)>, mods: &mut RouteModifications) {
    if !mods.is_empty() {
        tail.push((TermAction::Continue(std::mem::take(mods)), false));
    }
}

/// Adjacent strip-all forms share one action so a guarded body evaluates
/// its condition once for the whole removal.
fn push_flat_removal(tail: &mut Vec<(TermAction, bool)>, kind: super::ast::CommunityKind) {
    let attribute = community_attribute(kind);
    match tail.last_mut() {
        Some((TermAction::RemoveAllCommunities { attributes }, _)) => {
            attributes.insert(attribute);
        }
        _ => tail.push((
            TermAction::RemoveAllCommunities {
                attributes: attribute.into(),
            },
            false,
        )),
    }
}

/// Lower a flat `if` body (actions only) to its `let` bindings
/// (LAN-302 — [`TermAction::Bind`]s the caller emits ahead of the
/// action terms, guarded by the branch condition; function-call binds
/// hoist here too, LAN-304) and its ordered action tail: staged
/// modifications as `Continue` terms interleaved (in execution order)
/// with binding-valued community actions (LAN-303), ending with the
/// body's terminal — `Permit` on `accept`, `Deny` on `reject`,
/// `Break`/`ContinueLoop` on loop control — or nothing when the body
/// only modifies/does nothing. The caller wraps this in a `lets` scope
/// mark/reset — body bindings are not visible outside the body.
impl Lowerer<'_> {
    fn lower_body(
        &mut self,
        body: &[Stmt],
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
    ) -> (Vec<TermAction>, Vec<(TermAction, bool)>) {
        // Flat bodies only (the caller checked `IfStmt::is_flat`).
        let actions = body.iter().filter_map(|stmt| match stmt {
            Stmt::Action(action) => Some(action),
            _ => None,
        });
        let mut binds = Vec::new();
        let mut tail = Vec::new();
        let mut mods = RouteModifications::default();

        for action in actions {
            match action {
                ActionStmt::Accept(_) => {
                    tail.push((TermAction::Permit(mods), false));
                    return (binds, tail);
                }
                ActionStmt::Done(_) => {
                    tail.push((TermAction::Done(mods), false));
                    return (binds, tail);
                }
                ActionStmt::Reject(_) => {
                    tail.push((TermAction::Deny, false));
                    return (binds, tail);
                }
                // Loop control (LAN-303): staged modifications still
                // apply, then the branch is terminal.
                ActionStmt::Break(_) => {
                    flush_flat(&mut tail, &mut mods);
                    tail.push((TermAction::Break, false));
                    return (binds, tail);
                }
                ActionStmt::Continue(_) => {
                    flush_flat(&mut tail, &mut mods);
                    tail.push((TermAction::ContinueLoop, false));
                    return (binds, tail);
                }
                ActionStmt::Let { name, init, .. } => {
                    let expr = self.lower_value(init, &Names::Policy(env), lets, &mut binds);
                    let slot = lets.declare(&name.node);
                    binds.push(TermAction::Bind {
                        slot,
                        name: name.node.clone().into_boxed_str(),
                        expr,
                    });
                }
                // LAN-303: binding-valued community action — its own
                // term, in execution order relative to staged
                // modifications.
                ActionStmt::Community {
                    arg: CommunityArg::LargeAdminWildcard(global),
                    ..
                } => {
                    flush_flat(&mut tail, &mut mods);
                    tail.push((
                        TermAction::RemoveLargeCommunityAdmin {
                            global_admin: global.node,
                        },
                        false,
                    ));
                }
                ActionStmt::Community {
                    kind,
                    arg: CommunityArg::InSet { set, negate },
                    ..
                } => {
                    flush_flat(&mut tail, &mut mods);
                    tail.extend(
                        self.remove_in_set(*kind, set, *negate)
                            .into_iter()
                            .map(|action| (action, false)),
                    );
                }
                ActionStmt::Community {
                    kind,
                    arg: CommunityArg::All(_),
                    ..
                } => {
                    flush_flat(&mut tail, &mut mods);
                    push_flat_removal(&mut tail, *kind);
                }
                ActionStmt::Community {
                    add,
                    arg: CommunityArg::Var(name),
                    ..
                } if lets.lookup(&name.node).is_some() => {
                    flush_flat(&mut tail, &mut mods);
                    tail.push((
                        TermAction::CommunityVar {
                            add: *add,
                            slot: lets.lookup(&name.node).expect("checked above"),
                            name: name.node.clone().into_boxed_str(),
                        },
                        false,
                    ));
                }
                other => {
                    if let Some(fallback) = self.ipv6_fallback(other, &mods) {
                        tail.push((fallback, true));
                    }
                    self.apply_action(&mut mods, other, env, lets, &mut binds);
                }
            }
        }
        flush_flat(&mut tail, &mut mods);
        (binds, tail)
    }

    /// Stage one modification action into `mods`. Function calls in
    /// computed `set` values hoist their `Bind` terms into `binds`
    /// (LAN-304); the caller emits them ahead of the term that carries
    /// the staged modifications, so the computed expression's `Local`
    /// reads always follow their writes in walk order.
    fn apply_action(
        &self,
        mods: &mut RouteModifications,
        action: &ActionStmt,
        env: &HashMap<&str, u32>,
        lets: &mut LetEnv,
        binds: &mut Vec<TermAction>,
    ) {
        match action {
            ActionStmt::Accept(_)
            | ActionStmt::Done(_)
            | ActionStmt::Reject(_)
            | ActionStmt::Let { .. }
            | ActionStmt::Break(_)
            | ActionStmt::Continue(_) => {
                unreachable!("verdicts, `let`, and loop control handled by callers")
            }
            // LAN-299: a computed set value that folds to a constant
            // (literal, parameter, or constant arithmetic) lowers to
            // the literal field — `set med 25 + 25` compiles to
            // exactly what `set med 50` does. Only expressions that
            // read route/peer fields (or an inlined call's result,
            // LAN-304) stay computed (resolved per route by the
            // evaluator).
            ActionStmt::SetLocalPref(expr, _) => {
                let value = self.lower_value(expr, &Names::Policy(env), lets, binds);
                (mods.set_local_pref, mods.set_local_pref_computed) = set_slots(value);
            }
            ActionStmt::SetMed(expr, _) => {
                let value = self.lower_value(expr, &Names::Policy(env), lets, binds);
                (mods.set_med, mods.set_med_computed) = set_slots(value);
            }
            ActionStmt::SetNextHop(arg, _) => {
                mods.set_next_hop = Some(self.next_hop_action(arg));
            }
            // LAN-303: a parameter-valued community reference is a
            // compile-time constant — it stages as a literal, exactly like
            // writing the value. (Binding-valued references are emitted as
            // their own CommunityVar terms by the statement/body lowerers
            // and never reach here.)
            ActionStmt::Community {
                arg:
                    CommunityArg::LargeAdminWildcard(_)
                    | CommunityArg::All(_)
                    | CommunityArg::InSet { .. },
                ..
            } => unreachable!("route-dependent community action handled by callers"),
            ActionStmt::Community {
                add,
                arg: CommunityArg::Var(name),
                ..
            } => {
                let value = self.community(name, env);
                stage(mods, |step| {
                    push_op(
                        *add,
                        value,
                        &mut step.communities_add,
                        &mut step.communities_remove,
                    );
                });
            }
            ActionStmt::Community {
                add,
                arg: CommunityArg::Lit(lit),
                ..
            } => match lit.node {
                CommunityLit::Standard(value) => stage(mods, |step| {
                    push_op(
                        *add,
                        value,
                        &mut step.communities_add,
                        &mut step.communities_remove,
                    );
                }),
                CommunityLit::Large(lc) => stage(mods, |step| {
                    push_op(
                        *add,
                        lc,
                        &mut step.large_communities_add,
                        &mut step.large_communities_remove,
                    );
                }),
                CommunityLit::Ext {
                    route_target,
                    global,
                    local,
                    ipv4_admin,
                } => {
                    let value = ext_community_value(route_target, global, local, ipv4_admin);
                    stage(mods, |step| push_ext(*add, value, step));
                }
                CommunityLit::ExtRaw(raw) => {
                    let value = ExtendedCommunity::new(raw);
                    stage(mods, |step| push_ext(*add, value, step));
                }
            },
            ActionStmt::Prepend { asn, count, .. } => {
                // A literal is range-checked at typecheck. A parameter's
                // argument is checked where the policy is instantiated,
                // against every use it reaches through `apply` arguments
                // (`typeck::param_value_uses`), on every instantiation path:
                // a test `expect`, `apply`, a configured chain and the
                // `&[u32]` compile APIs.
                let count = u8::try_from(resolve_u32(count, env))
                    .ok()
                    .filter(|count| *count != 0)
                    .expect("checked at typecheck or instantiation: prepend count is 1-255");
                // Prepends accumulate in statement order. A computed operand
                // (LAN-296, `PrependAsArg::operand`) resolves per route.
                let asn = match (asn.operand(), asn) {
                    (Some(operand), _) => PrependAsn::Computed(operand),
                    (None, PrependAsArg::Value(arg)) => PrependAsn::Asn(resolve_u32(arg, env)),
                    (None, _) => unreachable!("non-Value prepend args always denote an operand"),
                };
                mods.as_path_prepend.push(AsPathPrepend { asn, count });
            }
        }
    }
}

/// The literal and computed slots of a `set` value. Both forms share the
/// attribute, so staging one clears the other and the later `set` wins.
fn set_slots(value: ValueExpr) -> (Option<u32>, Option<std::sync::Arc<ValueExpr>>) {
    match value {
        ValueExpr::Const(value) => (Some(value), None),
        computed => (None, Some(std::sync::Arc::new(computed))),
    }
}

/// Stage one community action in statement order. The action merges into
/// the term's modifications the way a later term's do, so the later
/// operation on a value wins: `add X; remove X` leaves X absent and
/// `remove X; add X` leaves it present.
fn stage(mods: &mut RouteModifications, fill: impl FnOnce(&mut RouteModifications)) {
    let mut step = RouteModifications::default();
    fill(&mut step);
    mods.merge_from(step);
}

/// Push `value` onto `adds` for an `add` statement, else onto `removes`.
fn push_op<T>(add: bool, value: T, adds: &mut Vec<T>, removes: &mut Vec<T>) {
    if add {
        adds.push(value);
    } else {
        removes.push(value);
    }
}

/// [`push_op`] for an extended community.
fn push_ext(add: bool, value: ExtendedCommunity, step: &mut RouteModifications) {
    push_op(
        add,
        value,
        &mut step.extended_communities_add,
        &mut step.extended_communities_remove,
    );
}

impl<'a> Lowerer<'a> {
    /// `remove <kind> in SET` / `not in SET` as its scan action; the
    /// typechecker has resolved `set` to a community-set or a community
    /// dataset. `remove any-community in SET` is one scan per kind the set
    /// has members of (LAN-2794), and one per kind for a dataset, whose
    /// members are known only at runtime (LAN-2785).
    fn remove_in_set(
        &mut self,
        kind: super::ast::CommunityKind,
        set: &Spanned<String>,
        negate: bool,
    ) -> Vec<TermAction> {
        let name = self.bound_set(set).node;
        let set = if self.file.dataset(&name).is_some() {
            match self.dataset_ref(&name) {
                Some(id) => CommunitySetRef::Dataset(id),
                // Missing binding: the caller discards this chain
                // (take_missing_datasets), so the scan is never run.
                None => return Vec::new(),
            }
        } else {
            CommunitySetRef::Set(self.community_set_ids[&name])
        };
        community_attributes(kind)
            .iter()
            .filter(|&&attribute| match set {
                CommunitySetRef::Set(id) => {
                    kind != super::ast::CommunityKind::Any
                        || self.community_sets[id.0 as usize].has_kind(attribute)
                }
                CommunitySetRef::Dataset(_) => true,
            })
            .map(|&attribute| TermAction::RemoveCommunitiesInSet {
                attribute,
                set,
                negate,
            })
            .collect()
    }

    /// Lower a value expression to IR: parameters substituted, `let`
    /// bindings resolved to frame slots (innermost first — LAN-302
    /// shadowing), constant subtrees folded bottom-up with the evaluator's
    /// saturating arithmetic (LAN-2791), and user-function calls fully inlined
    /// (LAN-304) — each call hoists `Bind` terms into `binds` (the
    /// caller emits them ahead of the reading term) and reads its
    /// result slot. A constant step with a parameter folds with
    /// saturation (`4294967295 + p` with `p = 1` folds to 4294967295), so
    /// an argument value never decides whether a policy loads.
    fn lower_value(
        &self,
        expr: &ValueExprAst,
        names: &Names<'_>,
        lets: &mut LetEnv,
        binds: &mut Vec<TermAction>,
    ) -> ValueExpr {
        match expr {
            ValueExprAst::Lit(value, _) => ValueExpr::Const(*value),
            ValueExprAst::Community(value, _) => ValueExpr::Community(*value),
            ValueExprAst::Ident(name) => match names {
                // Innermost binding shadows parameters (and outer
                // bindings) in value positions — the typechecker
                // resolves by the same rule.
                Names::Policy(env) => {
                    if let Some(slot) = lets.lookup(&name.node) {
                        return ValueExpr::Local {
                            slot,
                            name: name.node.clone().into_boxed_str(),
                        };
                    }
                    // A `u32` parameter's value, or a `community`
                    // argument, which keeps its spelling (LAN-2794).
                    match env.get(name.node.as_str()) {
                        Some(value) => ValueExpr::Const(*value),
                        None => ValueExpr::Community(self.community(name, env)),
                    }
                }
                // Function bodies see their parameters and earlier
                // body lets, nothing else (closed over nothing). The
                // read renders by its qualified `fn.binding` name so
                // explain and eval-error surfaces name the function.
                Names::FnBody(bound) => {
                    let (_, qualified, slot) = bound
                        .iter()
                        .rev()
                        .find(|(source, _, _)| *source == name.node)
                        .expect("typechecked: fn-body names resolve");
                    ValueExpr::Local {
                        slot: *slot,
                        name: qualified.clone(),
                    }
                }
            },
            ValueExprAst::Field(path) => {
                debug_assert!(
                    matches!(names, Names::Policy(_)),
                    "typechecked: function bodies read no context fields"
                );
                let field = value_field_of(resolve_field(path).expect("typechecked"))
                    .expect("typechecked: u32 field operand");
                ValueExpr::Field(field)
            }
            ValueExprAst::Binary { op, lhs, rhs, .. } => {
                let lhs = self.lower_value(lhs, names, lets, binds);
                let rhs = self.lower_value(rhs, names, lets, binds);
                if let (ValueExpr::Const(l), ValueExpr::Const(r)) = (&lhs, &rhs)
                    && let Ok(folded) = arith(*op, *l, *r)
                {
                    return ValueExpr::Const(folded);
                }
                ValueExpr::Binary {
                    op: *op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                }
            }
            ValueExprAst::Call { name, args, .. } => {
                // A user-defined function inlines (LAN-304); the
                // builtins keep their dedicated IR nodes below.
                if let Some(def) = self.file.fn_def(&name.node) {
                    return self.inline_call(def, args, names, lets, binds);
                }
                let mut args: Vec<ValueExpr> = args
                    .iter()
                    .map(|arg| self.lower_value(arg, names, lets, binds))
                    .collect();
                let consts: Vec<Option<u32>> = args
                    .iter()
                    .map(|arg| match arg {
                        ValueExpr::Const(value) => Some(*value),
                        _ => None,
                    })
                    .collect();
                match (name.node.as_str(), consts.as_slice()) {
                    ("min", [Some(a), Some(b)]) => ValueExpr::Const((*a).min(*b)),
                    ("max", [Some(a), Some(b)]) => ValueExpr::Const((*a).max(*b)),
                    ("clamp", [Some(x), Some(lo), Some(hi)]) => {
                        ValueExpr::Const(clamp(*x, *lo, *hi))
                    }
                    ("min", _) => {
                        let b = Box::new(args.pop().expect("typechecked arity"));
                        let a = Box::new(args.pop().expect("typechecked arity"));
                        ValueExpr::Min(a, b)
                    }
                    ("max", _) => {
                        let b = Box::new(args.pop().expect("typechecked arity"));
                        let a = Box::new(args.pop().expect("typechecked arity"));
                        ValueExpr::Max(a, b)
                    }
                    // A literal-only inverted clamp is a typecheck
                    // error; any other clamp is `min(max(x, lo), hi)`.
                    _ => {
                        let hi = Box::new(args.pop().expect("typechecked arity"));
                        let lo = Box::new(args.pop().expect("typechecked arity"));
                        let x = Box::new(args.pop().expect("typechecked arity"));
                        ValueExpr::Clamp(x, lo, hi)
                    }
                }
            }
        }
    }

    /// Inline one user-function call (LAN-304, ADR-0103 Decision 2): a
    /// call is sugar for a scope of lets — each argument binds to a
    /// caller-frame slot named `fn.param`, each body `let` to
    /// `fn.binding`, and the result expression to a slot named by the
    /// rendered call itself, which the call site reads. Slots allocate
    /// monotonically (never reused within a statement — later terms
    /// may read them when computed modifications resolve), a pure
    /// function of the source (Decision 5 determinism); the frame,
    /// depth, and expansion budgets are typecheck-enforced through the
    /// same Kahn DP as `apply` before lowering runs, so this recursion
    /// (bounded by `MAX_CALL_DEPTH`) cannot overflow or explode.
    fn inline_call(
        &self,
        def: &'a FnDef,
        args: &[ValueExprAst],
        names: &Names<'_>,
        lets: &mut LetEnv,
        binds: &mut Vec<TermAction>,
    ) -> ValueExpr {
        debug_assert_eq!(def.params.len(), args.len(), "typechecked arity");
        let mut bound: Vec<(&str, Box<str>, u8)> = Vec::new();
        for (param, arg) in def.params.iter().zip(args) {
            // Arguments evaluate in the CALLER's name context.
            let expr = self.lower_value(arg, names, lets, binds);
            let qualified: Box<str> = format!("{}.{}", def.name.node, param.node).into();
            let slot = lets.declare(&qualified);
            binds.push(TermAction::Bind {
                slot,
                name: qualified.clone(),
                expr,
            });
            bound.push((param.node.as_str(), qualified, slot));
        }
        for l in &def.lets {
            // Initializers resolve before their own name is bound —
            // shadowing, never self-reference (the LAN-302 rule).
            let expr = self.lower_value(&l.init, &Names::FnBody(&bound), lets, binds);
            let qualified: Box<str> = format!("{}.{}", def.name.node, l.name.node).into();
            let slot = lets.declare(&qualified);
            binds.push(TermAction::Bind {
                slot,
                name: qualified.clone(),
                expr,
            });
            bound.push((l.name.node.as_str(), qualified, slot));
        }
        let result = self.lower_value(&def.result, &Names::FnBody(&bound), lets, binds);
        // The result slot is named by the rendered call, so guards
        // reading it render source-level in explain.
        let rendered_args: Vec<String> = args.iter().map(render_value_ast).collect();
        let call_name: Box<str> = format!("{}({})", def.name.node, rendered_args.join(", ")).into();
        let slot = lets.declare(&call_name);
        binds.push(TermAction::Bind {
            slot,
            name: call_name.clone(),
            expr: result,
        });
        ValueExpr::Local {
            slot,
            name: call_name,
        }
    }
}

fn resolve_u32(arg: &U32Arg, env: &HashMap<&str, u32>) -> u32 {
    match arg {
        U32Arg::Lit(value, _) => *value,
        U32Arg::Param(name) => *env
            .get(name.node.as_str())
            .expect("typechecked: parameter in scope"),
    }
}

fn rhs_u32(rhs: &Rhs, env: &HashMap<&str, u32>) -> u32 {
    match rhs {
        Rhs::Int(value, _) => *value,
        Rhs::Ident(name) => *env
            .get(name.node.as_str())
            .expect("typechecked: parameter in scope"),
        _ => unreachable!("typechecked: u32 operand"),
    }
}

fn rhs_ident(rhs: &Rhs) -> &str {
    match rhs {
        Rhs::Ident(name) => &name.node,
        _ => unreachable!("typechecked: enum operand"),
    }
}

/// Language spelling → [`crate::engine::RouteFamily`] (the inverse of
/// `RouteFamily::as_str`; members pinned by `FAMILY_MEMBERS`).
pub(super) fn family_value(name: &str) -> crate::engine::RouteFamily {
    use crate::engine::RouteFamily;
    match name {
        "ipv4-unicast" => RouteFamily::Ipv4Unicast,
        "ipv6-unicast" => RouteFamily::Ipv6Unicast,
        "ipv4-labeled-unicast" => RouteFamily::Ipv4LabeledUnicast,
        "ipv6-labeled-unicast" => RouteFamily::Ipv6LabeledUnicast,
        "vpnv4" => RouteFamily::Vpnv4,
        "vpnv6" => RouteFamily::Vpnv6,
        "ipv4-flowspec" => RouteFamily::Ipv4Flowspec,
        "ipv6-flowspec" => RouteFamily::Ipv6Flowspec,
        "vpnv4-flowspec" => RouteFamily::Vpnv4Flowspec,
        "vpnv6-flowspec" => RouteFamily::Vpnv6Flowspec,
        "evpn" => RouteFamily::Evpn,
        "rtc" => RouteFamily::RtConstrain,
        "bgp-ls" => RouteFamily::BgpLs,
        _ => RouteFamily::BgpLsVpn,
    }
}

fn u32_cmp(op: CmpOp, value: u32, make: impl Fn(Cmp) -> MatchExpr) -> MatchExpr {
    match op {
        CmpOp::Ge => make(Cmp::Ge(value)),
        CmpOp::Le => make(Cmp::Le(value)),
        CmpOp::Eq => MatchExpr::And(vec![make(Cmp::Ge(value)), make(Cmp::Le(value))]),
        CmpOp::Ne => MatchExpr::Not(Box::new(MatchExpr::And(vec![
            make(Cmp::Ge(value)),
            make(Cmp::Le(value)),
        ]))),
    }
}

fn negate_if(negate: bool, node: MatchExpr) -> MatchExpr {
    if negate {
        MatchExpr::Not(Box::new(node))
    } else {
        node
    }
}

/// The pure boolean "would this policy permit the route?" — the
/// `apply` predicate. First-match-faithful over decision-bearing terms
/// (`Continue` terms don't decide and are skipped).
fn accept_predicate(policy: &CompiledPolicy) -> MatchExpr {
    let mut not_prior: Vec<MatchExpr> = Vec::new();
    let mut arms: Vec<MatchExpr> = Vec::new();
    for term in &policy.terms {
        match term.action {
            TermAction::Continue(_)
            | TermAction::RemoveLargeCommunityAdmin { .. }
            | TermAction::RemoveAllCommunities { .. }
            | TermAction::RemoveCommunitiesInSet { .. } => {}
            // LAN-302/LAN-303: the typechecker rejects `apply` of a
            // policy that declares bindings or contains loops, so an
            // inlined predicate never contains these terms.
            TermAction::Bind { .. }
            | TermAction::ForEach(_)
            | TermAction::Break
            | TermAction::ContinueLoop
            | TermAction::CommunityVar { .. } => {
                unreachable!("typechecked: apply targets declare no bindings or loops")
            }
            TermAction::Done(_) => {
                unreachable!("typechecked: predicate targets cannot contain done")
            }
            TermAction::Permit(_) => {
                let mut children = not_prior.clone();
                children.push(term.guard.clone());
                arms.push(and_of(children));
                not_prior.push(MatchExpr::Not(Box::new(term.guard.clone())));
            }
            TermAction::Deny => {
                not_prior.push(MatchExpr::Not(Box::new(term.guard.clone())));
            }
        }
    }
    if policy.default_action == PolicyAction::Permit {
        arms.push(and_of(not_prior));
    }
    or_of(arms)
}

fn and_of(mut children: Vec<MatchExpr>) -> MatchExpr {
    children.retain(|child| *child != MatchExpr::True);
    match children.len() {
        0 => MatchExpr::True,
        1 => children.pop().expect("len checked"),
        _ => MatchExpr::And(children),
    }
}

fn or_of(mut children: Vec<MatchExpr>) -> MatchExpr {
    if children.contains(&MatchExpr::True) {
        return MatchExpr::True;
    }
    match children.len() {
        0 => MatchExpr::Or(Vec::new()), // never matches
        1 => children.pop().expect("len checked"),
        _ => MatchExpr::Or(children),
    }
}

/// Static loop-iteration fuel steps along any single path through `stmts`,
/// counting named `asn-set` loops in the exact unit the runtime charges
/// (`1` per entered iteration, nested named-set loops multiplying as
/// `iters * (1 + inner)`, `apply` calls adding per call site, and `if`/`else`
/// branches taking the maximum). Loops over route attributes are
/// data-dependent and contribute zero.
fn static_loop_walk(
    stmts: &[Stmt],
    mut running: u64,
    set_len: &dyn Fn(&str) -> u64,
    call: &dyn Fn(&super::ast::CallStmt) -> u64,
) -> (Option<u64>, u64) {
    let mut peak = running;
    for stmt in stmts {
        match stmt {
            Stmt::Action(
                ActionStmt::Accept(_)
                | ActionStmt::Done(_)
                | ActionStmt::Reject(_)
                | ActionStmt::Break(_)
                | ActionStmt::Continue(_),
            ) => return (None, peak.max(running)),
            Stmt::Action(_) => {}
            Stmt::Call(call_stmt) => {
                running = running.saturating_add(call(call_stmt));
                peak = peak.max(running);
            }
            Stmt::If(if_stmt) => {
                let mut max_fallthrough = if_stmt.else_body.is_none().then_some(running);
                let bodies = if_stmt
                    .branches
                    .iter()
                    .map(|branch| &branch.body)
                    .chain(if_stmt.else_body.iter().map(|body| &body.body));
                for body in bodies {
                    let (after, branch_peak) = static_loop_walk(body, running, set_len, call);
                    peak = peak.max(branch_peak);
                    if let Some(after) = after {
                        max_fallthrough = Some(max_fallthrough.map_or(after, |m| m.max(after)));
                    }
                }
                let Some(next) = max_fallthrough else {
                    return (None, peak);
                };
                running = next;
            }
            Stmt::For(for_stmt) => {
                if let ForSource::Set(name) = &for_stmt.source {
                    let iters = set_len(&name.node);
                    let (body_after, body_peak) =
                        static_loop_walk(&for_stmt.body, 0, set_len, call);
                    let per_iter = 1u64.saturating_add(body_peak.max(body_after.unwrap_or(0)));
                    running = running.saturating_add(iters.saturating_mul(per_iter));
                    peak = peak.max(running);
                }
            }
        }
    }
    (Some(running), peak.max(running))
}

/// Largest total of static named-set loop iterations along any path through
/// `def`, matching the runtime fuel charge of one step per entered iteration.
fn policy_static_loop_iterations(
    def: &PolicyDef,
    set_len: &dyn Fn(&str) -> u64,
    call: &dyn Fn(&super::ast::CallStmt) -> u64,
) -> u64 {
    let (mut running, mut bound) = (0u64, 0u64);
    for term in &def.terms {
        let (after, peak) = static_loop_walk(&term.stmts, running, set_len, call);
        bound = bound.max(peak);
        let Some(next) = after else {
            break;
        };
        running = next;
    }
    bound.max(running)
}
