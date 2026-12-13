//! The spanned `.rpol` AST — the parser's output, the typechecker's
//! and lowerer's input.
//!
//! Every node that can appear in a diagnostic carries a [`Span`].
//! Literals are already value-parsed (the parser validates ranges and
//! address syntax so later passes never re-parse text).

use std::net::IpAddr;

use rustbgpd_wire::{LargeCommunity, Prefix};

use crate::engine::{CommunityMatch, PolicyAction};
use crate::ir::CommunityAttribute;
use crate::sets::{CommunityMember, CommunityPattern};

use super::diag::{Span, Spanned};

/// A parsed `.rpol` source file.
#[derive(Debug, Default)]
pub struct SourceFile {
    /// `import "path"` declarations (LAN-300), in source order.
    /// Consumed by the module resolver ([`super::modules`]); the merged
    /// compilation unit it produces carries none.
    pub imports: Vec<Spanned<String>>,
    /// `prefix-set` definitions.
    pub prefix_sets: Vec<PrefixSetDef>,
    /// `community-set` definitions.
    pub community_sets: Vec<CommunitySetDef>,
    /// `asn-set` definitions.
    pub asn_sets: Vec<AsnSetDef>,
    /// `as-path-set` definitions.
    pub as_path_sets: Vec<AsPathSetDef>,
    /// `dataset` declarations (LAN-305), in source order.
    pub datasets: Vec<DatasetDecl>,
    /// `fn` definitions (LAN-304), in source order.
    pub fns: Vec<FnDef>,
    /// `policy` definitions, in source order.
    pub policies: Vec<PolicyDef>,
    /// `test` blocks.
    pub tests: Vec<TestDef>,
    /// Definition and community-kind indexes for per-reference checks and
    /// lowering, built on first use from the complete unit.
    pub(crate) names: std::sync::OnceLock<SourceNames>,
}

/// Definition positions by name in a [`SourceFile`], the first definition
/// winning as a linear `find` would.
#[derive(Debug, Default)]
pub(crate) struct SourceNames {
    prefix_sets: std::collections::HashMap<String, usize>,
    community_sets: std::collections::HashMap<String, CommunitySetIndex>,
    asn_sets: std::collections::HashMap<String, usize>,
    datasets: std::collections::HashMap<String, usize>,
    fns: std::collections::HashMap<String, usize>,
    policies: std::collections::HashMap<String, usize>,
}

/// First members by attribute preserve the earliest conflicting diagnostic span.
#[derive(Debug)]
struct CommunitySetIndex {
    position: usize,
    first: [Option<usize>; 3],
    has_rt_or_ro: bool,
}

impl CommunitySetIndex {
    fn new(position: usize, def: &CommunitySetDef) -> Self {
        let mut index = Self {
            position,
            first: [None; 3],
            has_rt_or_ro: false,
        };
        for (member, entry) in def.entries.iter().enumerate() {
            let kind = match entry.node.attribute() {
                CommunityAttribute::Standard => 0,
                CommunityAttribute::Extended => 1,
                CommunityAttribute::Large => 2,
            };
            index.first[kind].get_or_insert(member);
            index.has_rt_or_ro |= match &entry.node {
                CommunityMember::Exact(CommunityMatch::ExactExt(raw)) => {
                    let ec = rustbgpd_wire::ExtendedCommunity::new(*raw);
                    ec.route_target().is_some() || ec.route_origin().is_some()
                }
                CommunityMember::Exact(cm) => matches!(
                    cm,
                    CommunityMatch::RouteTarget { .. } | CommunityMatch::RouteOrigin { .. }
                ),
                CommunityMember::Pattern(pattern) => matches!(
                    **pattern,
                    CommunityPattern::RouteTarget { .. } | CommunityPattern::RouteOrigin { .. }
                ),
            };
        }
        index
    }
}

impl SourceFile {
    fn names(&self) -> &SourceNames {
        let names = self.names.get_or_init(|| {
            let index = |names: &mut dyn Iterator<Item = &String>| {
                let mut index = std::collections::HashMap::new();
                for (position, name) in names.enumerate() {
                    index.entry(name.clone()).or_insert(position);
                }
                index
            };
            SourceNames {
                prefix_sets: index(&mut self.prefix_sets.iter().map(|s| &s.name.node)),
                community_sets: {
                    let mut index = std::collections::HashMap::new();
                    for (position, def) in self.community_sets.iter().enumerate() {
                        index
                            .entry(def.name.node.clone())
                            .or_insert_with(|| CommunitySetIndex::new(position, def));
                    }
                    index
                },
                asn_sets: index(&mut self.asn_sets.iter().map(|s| &s.name.node)),
                datasets: index(&mut self.datasets.iter().map(|d| &d.name.node)),
                fns: index(&mut self.fns.iter().map(|f| &f.name.node)),
                policies: index(&mut self.policies.iter().map(|p| &p.name.node)),
            }
        });
        // The unit is complete before its first lookup: the resolver merges
        // modules into a fresh file, and nothing extends one after.
        names
    }

    /// The first `prefix-set` named `name`.
    pub(crate) fn prefix_set(&self, name: &str) -> Option<&PrefixSetDef> {
        self.names()
            .prefix_sets
            .get(name)
            .map(|&position| &self.prefix_sets[position])
    }

    /// The first `community-set` named `name`.
    pub(crate) fn community_set(&self, name: &str) -> Option<&CommunitySetDef> {
        self.names()
            .community_sets
            .get(name)
            .map(|index| &self.community_sets[index.position])
    }

    /// The first member of a named community-set outside `attribute`.
    pub(crate) fn other_community_member(
        &self,
        name: &str,
        attribute: CommunityAttribute,
    ) -> Option<&Spanned<CommunityMember>> {
        let index = self.names().community_sets.get(name)?;
        let def = &self.community_sets[index.position];
        index
            .first
            .iter()
            .flatten()
            .copied()
            .filter(|&position| def.entries[position].node.attribute() != attribute)
            .min()
            .map(|position| &def.entries[position])
    }

    /// Whether a named community-set includes a route-target or route-origin criterion.
    pub(crate) fn community_set_has_rt_or_ro(&self, name: &str) -> bool {
        self.names()
            .community_sets
            .get(name)
            .is_some_and(|index| index.has_rt_or_ro)
    }

    /// The first `asn-set` named `name`.
    pub(crate) fn asn_set(&self, name: &str) -> Option<&AsnSetDef> {
        self.names()
            .asn_sets
            .get(name)
            .map(|&position| &self.asn_sets[position])
    }

    /// The first dataset declared as `name`.
    pub(crate) fn dataset(&self, name: &str) -> Option<&DatasetDecl> {
        self.names()
            .datasets
            .get(name)
            .map(|&position| &self.datasets[position])
    }

    /// The first `fn` named `name`.
    pub(crate) fn fn_def(&self, name: &str) -> Option<&FnDef> {
        self.names()
            .fns
            .get(name)
            .map(|&position| &self.fns[position])
    }

    /// The first policy named `name`.
    pub(crate) fn policy(&self, name: &str) -> Option<&PolicyDef> {
        self.names()
            .policies
            .get(name)
            .map(|&position| &self.policies[position])
    }
}

/// `fn NAME(params) -> u32 { lets… result }` — a pure user-defined
/// value function (LAN-304, ADR-0103 Decision 2). Bodies are
/// expression-shaped: `let` bindings followed by exactly one result
/// expression — no verdicts, actions, `if`, or loops. Functions are
/// closed over nothing (no `route.`/`peer.` reads inside bodies; every
/// input arrives as a parameter — enforced by the typechecker), so
/// they are pure functions of their arguments, and calls fully inline
/// at lowering (no runtime call frames).
#[derive(Debug)]
pub struct FnDef {
    /// Function name. `fn` is a top-level contextual identifier
    /// (ADR-0103 Decision 2.2), not a reserved word.
    pub name: Spanned<String>,
    /// Declared parameters (all `u32` this slice).
    pub params: Vec<Spanned<String>>,
    /// Body `let` bindings, in source order.
    pub lets: Vec<FnLet>,
    /// The result expression (the body's last — and only — expression).
    pub result: ValueExprAst,
}

/// One `let <name> = <expr>` inside a function body (LAN-304).
#[derive(Debug)]
pub struct FnLet {
    /// The binding name (may shadow a parameter or earlier binding).
    pub name: Spanned<String>,
    /// The initializer.
    pub init: ValueExprAst,
}

/// `prefix-set NAME { entries }`.
#[derive(Debug)]
pub struct PrefixSetDef {
    /// Set name.
    pub name: Spanned<String>,
    /// Member prefixes with optional ge/le bounds.
    pub entries: Vec<PrefixEntryAst>,
}

/// One prefix-set member: `10.0.0.0/8 ge 24 le 28`.
#[derive(Debug)]
pub struct PrefixEntryAst {
    /// The member prefix.
    pub prefix: Prefix,
    /// Minimum candidate length (inclusive).
    pub ge: Option<u8>,
    /// Maximum candidate length (inclusive).
    pub le: Option<u8>,
}

/// `dataset <kind> NAME` (LAN-305) — declares an external dataset:
/// a named set whose members come from an operator-maintained file
/// (bound to a path by the daemon's `[policy.datasets]` config)
/// instead of source text. Declaration only: kind and name are
/// compile-time knowledge, content is a runtime snapshot. Datasets
/// share the flat set namespace — a dataset and a set with the same
/// name is a compile error.
#[derive(Debug)]
pub struct DatasetDecl {
    /// Dataset name.
    pub name: Spanned<String>,
    /// Declared kind (which probe positions accept it and how its
    /// file parses).
    pub kind: crate::datasets::DatasetKind,
    /// Span of the kind keyword, for diagnostics.
    pub kind_span: Span,
}

/// One member of a `test`-block `dataset NAME { ... }` override
/// (LAN-305): the literal forms are token-distinguishable, so the
/// parser accepts any of them and the typechecker pins the member
/// kinds against the declared dataset kind.
#[derive(Debug)]
pub enum DatasetEntryAst {
    /// A prefix entry with optional `ge`/`le`.
    Prefix(PrefixEntryAst),
    /// An ASN, an ASN range, or `PRIVATE_AS`.
    Asn(crate::sets::AsnMember),
    /// A community literal or pattern of any kind.
    Community(crate::sets::CommunityMember),
}

/// `dataset NAME { members }` inside a `test` block (LAN-305): the
/// test's content for a declared dataset — tests never read operator
/// files, so a test whose policy probes a dataset must provide the
/// snapshot it runs against.
#[derive(Debug)]
pub struct TestDatasetDef {
    /// The declared dataset this overrides.
    pub name: Spanned<String>,
    /// Members, parsed with the same literal parsers set definitions
    /// use.
    pub entries: Vec<Spanned<DatasetEntryAst>>,
}

/// `as-path-set NAME { "^64500_", "_64501$" }`.
#[derive(Debug)]
pub struct AsPathSetDef {
    /// Set name.
    pub name: Spanned<String>,
    /// Independently scoped patterns with their diagnostic positions.
    pub entries: Vec<Spanned<String>>,
    /// Keep the automaton built when checking the combined size limit.
    pub(super) compiled: std::sync::OnceLock<std::sync::Arc<crate::sets::AsPathSet>>,
}

/// `asn-set NAME { 64500, 64501, ... }`.
#[derive(Debug)]
pub struct AsnSetDef {
    /// Set name.
    pub name: Spanned<String>,
    /// Members: ASNs (u32 literals, range-checked at parse), inclusive
    /// ranges and `PRIVATE_AS`.
    pub entries: Vec<Spanned<crate::sets::AsnMember>>,
}

/// `community-set NAME { literals }`.
#[derive(Debug)]
pub struct CommunitySetDef {
    /// Set name.
    pub name: Spanned<String>,
    /// Member criteria (standard / large / RT / RO literals and
    /// patterns, mixed).
    pub entries: Vec<Spanned<crate::sets::CommunityMember>>,
}

/// A community literal of any of the three kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityLit {
    /// `65000:100` or a well-known name (`NO_EXPORT`, …) — RFC 1997.
    Standard(u32),
    /// `65000:1:2` / `LC:65000:1:2` — RFC 8092.
    Large(LargeCommunity),
    /// `RT:65001:100` / `RO:...` — RFC 4360 Route Target / Route Origin.
    Ext {
        /// True for Route Target (sub-type 0x02), false for Route
        /// Origin (sub-type 0x03).
        route_target: bool,
        /// Global administrator (ASN, or an IPv4 address as u32).
        global: u32,
        /// Local administrator.
        local: u32,
        /// True when the global admin was written as a dotted-quad
        /// IPv4 address (selects the type 0x01 wire encoding).
        ipv4_admin: bool,
    },
    /// Exact wire value of an `OV_*`, `LB:`, `COLOR:` or `0x` literal.
    ExtRaw(u64),
}

/// The community kind named by an action or fixture keyword
/// (`community` / `large-community` / `ext-community`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityKind {
    /// Standard (RFC 1997).
    Standard,
    /// Large (RFC 8092).
    Large,
    /// Extended (eight wire octets).
    Ext,
    /// Every kind: `remove any-community in S` only (LAN-2794), the
    /// kind-agnostic removal for a set that mixes kinds.
    Any,
}

impl CommunityLit {
    /// The literal's kind.
    #[must_use]
    pub fn kind(self) -> CommunityKind {
        match self {
            CommunityLit::Standard(_) => CommunityKind::Standard,
            CommunityLit::Large(_) => CommunityKind::Large,
            CommunityLit::Ext { .. } | CommunityLit::ExtRaw(_) => CommunityKind::Ext,
        }
    }

    /// The equivalent match criterion (encoding-agnostic for RT/RO).
    #[must_use]
    pub fn to_match(self) -> CommunityMatch {
        match self {
            CommunityLit::Standard(value) => CommunityMatch::Standard { value },
            CommunityLit::Large(lc) => CommunityMatch::LargeCommunity {
                global_admin: lc.global_admin,
                local_data1: lc.local_data1,
                local_data2: lc.local_data2,
            },
            CommunityLit::Ext {
                route_target: true,
                global,
                local,
                ..
            } => CommunityMatch::RouteTarget { global, local },
            CommunityLit::Ext {
                route_target: false,
                global,
                local,
                ..
            } => CommunityMatch::RouteOrigin { global, local },
            CommunityLit::ExtRaw(raw) => CommunityMatch::ExactExt(raw),
        }
    }
}

/// `policy NAME(params) { [default-action accept|reject] terms }`.
#[derive(Debug)]
pub struct PolicyDef {
    /// Policy name.
    pub name: Spanned<String>,
    /// Declared parameters.
    pub params: Vec<Spanned<String>>,
    /// Each parameter's declared type, parallel to `params`.
    pub param_types: Vec<ParamType>,
    /// Optional policy fallback; omission preserves accept-and-continue.
    pub default_action: Option<Spanned<PolicyAction>>,
    /// Named terms, in source order.
    pub terms: Vec<TermDef>,
}

/// `term NAME { statements }`.
#[derive(Debug)]
pub struct TermDef {
    /// Term name (carried into the IR for explain).
    pub name: Spanned<String>,
    /// Body statements, in source order.
    pub stmts: Vec<Stmt>,
}

/// A term-body statement.
#[derive(Debug)]
pub enum Stmt {
    /// `if <expr> { body } [else if <expr> { body }]... [else { body }]`.
    If(IfStmt),
    /// A bare action executed unconditionally.
    Action(ActionStmt),
    /// `for <var> in <source> { statements }` (LAN-303). Legal in term
    /// bodies and (nested, depth-capped) in loop bodies; `if` bodies
    /// hold actions, `let` and nested `if` only.
    For(ForStmt),
    /// `apply <policy>[(args)]`: run another policy's terms in place
    /// (ADR-0096 amendment, 2026-11-01). Its `reject` denies the route,
    /// its `accept` or fall-through returns here, and its writes stage
    /// into this policy.
    Call(CallStmt),
}

/// `apply <policy>[(args)]` in statement position.
#[derive(Debug)]
pub struct CallStmt {
    /// The called policy.
    pub policy: Spanned<String>,
    /// Arguments, checked against the callee's parameter types.
    pub args: Vec<Spanned<CallArg>>,
    /// The whole statement, `apply` included.
    pub span: Span,
}

/// `for <var> in <source> { body }` — a bounded loop (LAN-303). `for`
/// is a statement-initial contextual identifier (ADR-0103 Decision
/// 2.2): statement position previously admitted no bare identifier but
/// `let`, so consuming it is purely additive.
#[derive(Debug)]
pub struct ForStmt {
    /// The loop variable: an immutable `u32` binding scoped to the
    /// body, fresh per iteration.
    pub var: Spanned<String>,
    /// What to iterate.
    pub source: ForSource,
    /// Body statements — the term-body statement grammar plus
    /// `break`/`continue` and nested `for`.
    pub body: Vec<Stmt>,
    /// Span of `for <var> in <source>`.
    pub span: Span,
}

/// A loop's iteration source as parsed: a `route.`/`peer.` field path
/// or a named set. The typechecker restricts these to the finite
/// `u32`-valued sources (`route.communities`, `route.as-path`,
/// `asn-set` names).
#[derive(Debug)]
pub enum ForSource {
    /// `route.<field>` (or `peer.<field>`, rejected at typecheck).
    Field(FieldPath),
    /// A named set.
    Set(Spanned<String>),
}

impl ForSource {
    /// The source's span.
    #[must_use]
    pub fn span(&self) -> Span {
        match self {
            ForSource::Field(path) => path.span,
            ForSource::Set(name) => name.span,
        }
    }
}

/// `if <cond> { body } [else if <cond> { body }]... [else { body }]`.
///
/// The `else if` chain is flat: one [`IfBranch`] per condition, in
/// source order, so no consumer recurses along a long chain. A branch
/// body holds actions, `let` bindings and nested `if` statements
/// (depth-capped by the typechecker); loops stay at term and loop-body
/// level.
#[derive(Debug)]
pub struct IfStmt {
    /// The `if` branch, then each `else if` branch. Never empty.
    pub branches: Vec<IfBranch>,
    /// The final `else` body, if any.
    pub else_body: Option<ElseBody>,
}

/// One conditional branch of an [`IfStmt`].
#[derive(Debug)]
pub struct IfBranch {
    /// The guard expression.
    pub cond: Expr,
    /// Statements when this guard matches and no earlier one did.
    pub body: Vec<Stmt>,
    /// Span of the `if` keyword + condition.
    pub span: Span,
}

/// The final `else` of an [`IfStmt`].
#[derive(Debug)]
pub struct ElseBody {
    /// Statements when no branch guard matched.
    pub body: Vec<Stmt>,
    /// Span of the `else` keyword.
    pub span: Span,
}

impl IfStmt {
    /// Span of the leading `if` keyword + condition.
    #[must_use]
    pub fn span(&self) -> Span {
        self.branches[0].span
    }

    /// Every body — each branch's, then the final `else` — in source
    /// order.
    pub fn bodies(&self) -> impl Iterator<Item = &[Stmt]> {
        self.branches
            .iter()
            .map(|branch| branch.body.as_slice())
            .chain(self.else_body.iter().map(|other| other.body.as_slice()))
    }

    /// Whether every body is a flat list of actions (the pre-nesting
    /// shape, which lowers exactly as it always has).
    #[must_use]
    pub fn is_flat(&self) -> bool {
        self.branches.len() == 1
            && self
                .bodies()
                .flatten()
                .all(|stmt| matches!(stmt, Stmt::Action(_)))
    }
}

/// A `u32` value expression (LAN-299): saturating arithmetic (LAN-2791)
/// over literals, parameters, u32-typed context fields, and the bounded
/// builtins (`min`/`max`/`clamp`). Appears in `set local-pref`/`set
/// med` value positions and on either side of a comparison; the
/// typechecker enforces u32 operand typing and non-zero divisors, the
/// lowerer constant-folds into [`crate::ir::ValueExpr`].
#[derive(Debug, Clone)]
pub enum ValueExprAst {
    /// Integer literal.
    Lit(u32, Span),
    /// A standard community literal (`65000:1`), as its RFC 1997 value. It
    /// is a community, never a u32 operand (LAN-2794).
    Community(u32, Span),
    /// Parameter reference (bare identifier in a value position).
    Ident(Spanned<String>),
    /// A `route.`/`peer.` field read (u32-typed fields only, checked
    /// by the typechecker).
    Field(FieldPath),
    /// A binary arithmetic operation (`+ - *` saturate).
    Binary {
        /// The operator.
        op: crate::ir::ArithOp,
        /// Left operand.
        lhs: Box<ValueExprAst>,
        /// Right operand.
        rhs: Box<ValueExprAst>,
        /// Whole-expression span.
        span: Span,
    },
    /// A builtin call: `min(a, b)`, `max(a, b)`, `clamp(x, lo, hi)`.
    /// The name is contextual (a parameter named `min` used bare keeps
    /// its parameter meaning); the typechecker validates name and
    /// arity.
    Call {
        /// The builtin name as written.
        name: Spanned<String>,
        /// Argument expressions.
        args: Vec<ValueExprAst>,
        /// Whole-call span.
        span: Span,
    },
}

impl ValueExprAst {
    /// The expression's source span.
    #[must_use]
    pub fn span(&self) -> Span {
        match self {
            ValueExprAst::Lit(_, span)
            | ValueExprAst::Community(_, span)
            | ValueExprAst::Binary { span, .. }
            | ValueExprAst::Call { span, .. } => *span,
            ValueExprAst::Ident(name) => name.span,
            ValueExprAst::Field(path) => path.span,
        }
    }
}

/// A `u32`-valued argument position: literal or parameter reference.
#[derive(Debug, Clone)]
pub enum U32Arg {
    /// Integer literal.
    Lit(u32, Span),
    /// Reference to a policy parameter (resolved by the typechecker,
    /// substituted at instantiation).
    Param(Spanned<String>),
}

impl U32Arg {
    /// The argument's source span.
    #[must_use]
    pub fn span(&self) -> Span {
        match self {
            U32Arg::Lit(_, span) => *span,
            U32Arg::Param(name) => name.span,
        }
    }
}

/// The `prepend as <operand>` argument (LAN-296): a literal/parameter
/// ASN or a computed operand.
#[derive(Debug)]
pub enum PrependAsArg {
    /// Literal ASN or parameter reference (`prepend as 65001 3`,
    /// `prepend as n 3`). The bare identifiers `origin` and
    /// `path-first` also arrive here and denote their computed operands
    /// (see [`Self::operand`]); no parameter can take those names.
    Value(U32Arg),
    /// `prepend as self <count>` — the local speaker's ASN.
    SelfAs,
    /// `prepend as peer <count>` — the evaluation peer's ASN
    /// (import-only; rejected on export attachment).
    Peer,
}

impl PrependAsArg {
    /// The computed operand this argument denotes, or `None` for the
    /// literal/parameter form: the single decision point shared by the
    /// typechecker and the lowerer. Parameters cannot be named `origin`
    /// or `path-first`, so the name alone decides.
    #[must_use]
    pub fn operand(&self) -> Option<crate::engine::PrependAs> {
        match self {
            PrependAsArg::SelfAs => Some(crate::engine::PrependAs::LocalAs),
            PrependAsArg::Peer => Some(crate::engine::PrependAs::PeerAs),
            PrependAsArg::Value(U32Arg::Param(name))
                if matches!(name.node.as_str(), "origin" | "path-first") =>
            {
                Some(if name.node == "origin" {
                    crate::engine::PrependAs::OriginAs
                } else {
                    crate::engine::PrependAs::PathFirst
                })
            }
            PrependAsArg::Value(_) => None,
        }
    }
}

/// An action statement inside a term or `if` body.
#[derive(Debug)]
pub enum ActionStmt {
    /// `accept` — terminal permit.
    Accept(Span),
    /// `done` — permit the chain member, even inside a called policy.
    Done(Span),
    /// `reject` — terminal deny.
    Reject(Span),
    /// `set local-pref <value-expr>` (a plain literal or parameter is
    /// the degenerate expression).
    SetLocalPref(ValueExprAst, Span),
    /// `set med <value-expr>`.
    SetMed(ValueExprAst, Span),
    /// `set next-hop <ip|self>`.
    SetNextHop(NextHopArg, Span),
    /// `add`/`remove` `community`/`large-community`/`ext-community`.
    Community {
        /// True for `add`, false for `remove`.
        add: bool,
        /// The kind keyword written (must match the literal's kind).
        kind: CommunityKind,
        /// The community literal or a `u32` binding reference
        /// (LAN-303).
        arg: CommunityArg,
        /// Whole-statement span.
        span: Span,
    },
    /// `prepend as <asn|self|peer|origin> <count>`.
    Prepend {
        /// ASN to prepend: literal/parameter, or a computed operand
        /// (LAN-296).
        asn: PrependAsArg,
        /// Number of copies (1–255, checked by the typechecker).
        count: U32Arg,
        /// Whole-statement span.
        span: Span,
    },
    /// `break` (LAN-303): exit the innermost enclosing loop. A
    /// statement-position contextual identifier like `let`; the
    /// typechecker rejects it outside a loop body.
    Break(Span),
    /// `continue` (LAN-303): skip to the enclosing loop's next
    /// iteration. Same placement rules as `break`.
    Continue(Span),
    /// `let <name> = <value-expr>` (LAN-302): an immutable, lexically
    /// scoped `u32` binding, legal in statement position — a term body
    /// or an `if`/`else` body. `let` is a contextual identifier
    /// (statement position admits no other bare identifier), not a
    /// reserved word — ADR-0103 Decision 2.2. Parsed alongside actions
    /// because statement position is exactly where actions live;
    /// the typechecker scopes it and the lowerer emits a `Bind` term.
    Let {
        /// The binding name.
        name: Spanned<String>,
        /// The initializer (a saturating u32 value expression).
        init: ValueExprAst,
        /// Whole-statement span.
        span: Span,
    },
}

impl ActionStmt {
    /// The action's source span.
    #[must_use]
    pub fn span(&self) -> Span {
        match self {
            ActionStmt::Accept(span)
            | ActionStmt::Done(span)
            | ActionStmt::Reject(span)
            | ActionStmt::SetLocalPref(_, span)
            | ActionStmt::SetMed(_, span)
            | ActionStmt::SetNextHop(_, span)
            | ActionStmt::Community { span, .. }
            | ActionStmt::Prepend { span, .. }
            | ActionStmt::Break(span)
            | ActionStmt::Continue(span)
            | ActionStmt::Let { span, .. } => *span,
        }
    }
}

/// The operand of an `add`/`remove` community action: a literal, or a
/// binding reference (LAN-303) whose `u32` value stages per execution
/// — the scrub-loop form `remove community <loop-var>`. Bindings are
/// standard-kind only (the u32 value model).
#[derive(Debug)]
pub enum CommunityArg {
    /// A community literal of the action's kind.
    Lit(Spanned<CommunityLit>),
    /// `remove large-community <global-admin>:*:*` — the one supported
    /// wildcard form. The evaluator expands it against the arrived route
    /// into concrete large-community removals.
    LargeAdminWildcard(Spanned<u32>),
    /// `remove community *`, `remove ext-community *`, or
    /// `remove large-community *:*:*` — every value of the action's kind on
    /// the arrived route, except RFC 1997 well-known standard communities
    /// (`0xFFFF0000`–`0xFFFFFFFF`), which stay unless named. Removal-only.
    All(Span),
    /// A `let`/loop binding or policy parameter (standard communities
    /// only; parameters resolve to literals at compile time).
    Var(Spanned<String>),
    /// `remove <kind> in SET` / `remove <kind> not in SET` — every arrived
    /// value of the action's kind that is (or, with `not in`, is not) a
    /// member of the community-set. Removal-only; well-known standard
    /// communities are removed only when the set names them exactly.
    InSet {
        /// The community-set.
        set: Spanned<String>,
        /// True for `not in`.
        negate: bool,
    },
}

/// `set next-hop` operand.
#[derive(Debug)]
pub enum NextHopArg {
    /// `self` — rewrite to the local address.
    Self_(Span),
    /// A specific address.
    Addr(IpAddr, Span),
    /// An `ip` policy parameter, substituted at instantiation.
    Param(Spanned<String>),
}

/// A policy parameter's declared type. Every argument is a compile-time
/// constant: a policy instantiates once per distinct argument list, so
/// the evaluator still sees only literals and interned sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamType {
    /// `u32`: any u32 value position.
    U32,
    /// `prefix-set`: a prefix-set or prefix dataset name.
    PrefixSet,
    /// `community-set`: a community-set or community dataset name.
    CommunitySet,
    /// `asn-set`: an asn-set or ASN dataset name.
    AsnSet,
    /// `community`: one standard (RFC 1997) community, `65000:100`.
    Community,
    /// `ip`: one IPv4 or IPv6 address.
    Ip,
}

impl ParamType {
    /// The type as written in a parameter list.
    #[must_use]
    pub fn keyword(self) -> &'static str {
        match self {
            ParamType::U32 => "u32",
            ParamType::PrefixSet => "prefix-set",
            ParamType::CommunitySet => "community-set",
            ParamType::AsnSet => "asn-set",
            ParamType::Community => "community",
            ParamType::Ip => "ip",
        }
    }

    /// The indefinite article for [`Self::keyword`] in a message.
    #[must_use]
    pub fn article(self) -> &'static str {
        match self {
            ParamType::AsnSet | ParamType::Ip => "an",
            _ => "a",
        }
    }

    /// Whether the parameter names a set (or dataset) of this kind.
    #[must_use]
    pub fn set_kind(self) -> Option<crate::datasets::DatasetKind> {
        match self {
            ParamType::PrefixSet => Some(crate::datasets::DatasetKind::Prefix),
            ParamType::CommunitySet => Some(crate::datasets::DatasetKind::Community),
            ParamType::AsnSet => Some(crate::datasets::DatasetKind::Asn),
            ParamType::U32 | ParamType::Community | ParamType::Ip => None,
        }
    }
}

/// One argument of a policy reference, as written: in `apply(p(...))`, in
/// a test `expect`, or in a configured chain reference such as
/// `"customer-in(200, cust-65001)"`. It is checked against the callee's
/// parameter types before instantiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallArg {
    /// An integer literal.
    Int(u32),
    /// A name: a set or dataset, or (inside `apply`) a caller parameter.
    Name(String),
    /// A standard community literal, as its u32 value.
    Community(u32),
    /// An IP address literal.
    Ip(IpAddr),
}

impl std::fmt::Display for CallArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallArg::Int(value) => write!(f, "{value}"),
            CallArg::Name(name) => f.write_str(name),
            CallArg::Community(value) => write!(f, "{}:{}", value >> 16, value & 0xffff),
            CallArg::Ip(addr) => write!(f, "{addr}"),
        }
    }
}

/// The context object a field path starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldRoot {
    /// `route.` — the route under evaluation.
    Route,
    /// `peer.` — the evaluation peer.
    Peer,
}

/// A dotted field path: `route.local-pref`, `route.as-path.len`,
/// `peer.asn`. Segments are contextual identifiers resolved by the
/// typechecker.
#[derive(Debug, Clone)]
pub struct FieldPath {
    /// `route` or `peer`.
    pub root: FieldRoot,
    /// Dotted segments after the root.
    pub segs: Vec<Spanned<String>>,
    /// Span of the whole path.
    pub span: Span,
}

impl FieldPath {
    /// The path rendered back to source form (`route.local-pref`).
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = match self.root {
            FieldRoot::Route => String::from("route"),
            FieldRoot::Peer => String::from("peer"),
        };
        for seg in &self.segs {
            out.push('.');
            out.push_str(&seg.node);
        }
        out
    }
}

/// Comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `>=`
    Ge,
    /// `<=`
    Le,
}

/// A comparison right-hand side, resolved by the typechecker against
/// the field's type.
#[derive(Debug, Clone)]
pub enum Rhs {
    /// Integer literal.
    Int(u32, Span),
    /// Bare identifier: a policy parameter or an enum member
    /// (`valid`, `internal`, …).
    Ident(Spanned<String>),
    /// IP address literal.
    Ip(IpAddr, Span),
    /// Prefix literal.
    Prefix(Prefix, Span),
    /// String literal (peer-group names).
    Str(Spanned<String>),
    /// Community literal (never valid in a comparison — accepted so
    /// the typechecker can point at `has`/`in` instead).
    Community(Spanned<CommunityLit>),
    /// A field path on the right-hand side. The only accepted
    /// field-vs-field comparison is strict next-hop
    /// (`route.next-hop == peer.address`); the typechecker rejects
    /// everything else with a spanned diagnostic.
    Field(FieldPath),
}

impl Rhs {
    /// The operand's source span.
    #[must_use]
    pub fn span(&self) -> Span {
        match self {
            Rhs::Int(_, span) | Rhs::Ip(_, span) | Rhs::Prefix(_, span) => *span,
            Rhs::Ident(s) | Rhs::Str(s) => s.span,
            Rhs::Community(lit) => lit.span,
            Rhs::Field(path) => path.span,
        }
    }

    /// Short description for type-mismatch diagnostics.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self {
            Rhs::Int(..) => "integer",
            Rhs::Ident(_) => "identifier",
            Rhs::Ip(..) => "IP address",
            Rhs::Prefix(..) => "prefix",
            Rhs::Str(_) => "string",
            Rhs::Community(_) => "community literal",
            Rhs::Field(_) => "field reference",
        }
    }
}

/// A boolean guard expression.
#[derive(Debug)]
pub enum Expr {
    /// `a || b`
    Or(Box<Expr>, Box<Expr>),
    /// `a && b`
    And(Box<Expr>, Box<Expr>),
    /// `!a`
    Not(Box<Expr>, Span),
    /// `field <op> rhs`
    Cmp {
        /// Left-hand field.
        field: FieldPath,
        /// The operator.
        op: CmpOp,
        /// Right-hand operand.
        rhs: Rhs,
        /// Whole-comparison span.
        span: Span,
    },
    /// `field in set-name`
    In {
        /// Left-hand field (`route.prefix` or a community list).
        field: FieldPath,
        /// The referenced set.
        set: Spanned<String>,
    },
    /// `<binding> in set-name` (LAN-303): a `u32` binding (loop
    /// variable or `let`) probed against an `asn-set`, or — when the
    /// binding carries a standard community — a `community-set`'s
    /// standard members. Parameters are compile-time constants and
    /// fold to a constant truth value at lowering.
    IdentIn {
        /// The binding or parameter name.
        ident: Spanned<String>,
        /// The referenced set.
        set: Spanned<String>,
    },
    /// `field has <community literal>`
    Has {
        /// Left-hand community-list field.
        field: FieldPath,
        /// The community literal to probe for.
        lit: Spanned<CommunityLit>,
    },
    /// `route.communities has <community parameter>`
    HasParam {
        /// Left-hand community-list field.
        field: FieldPath,
        /// The `community`-typed parameter.
        param: Spanned<String>,
    },
    /// `exists route.med`: the route (or evaluation peer) carries the
    /// optional value (LAN-2790).
    Exists {
        /// The optional field.
        field: FieldPath,
        /// Whole-predicate span, `exists` included.
        span: Span,
    },
    /// `route.as-path matches "regex"`
    Matches {
        /// Left-hand field (must be `route.as-path`).
        field: FieldPath,
        /// The Cisco-style regex pattern.
        pattern: Spanned<String>,
    },
    /// `route.as-path contains <asn>`
    Contains {
        /// Left-hand field (must be `route.as-path`).
        field: FieldPath,
        /// The ASN to look for (boundary-anchored).
        asn: U32Arg,
    },
    /// A comparison containing arithmetic or a builtin on either side
    /// (LAN-299): `route.med + 50 >= p`, `route.as-path.len * 10 >=
    /// route.med`, `route.med == min(a, b)`. Plain comparisons keep
    /// the [`Cmp`](Self::Cmp) shape. This shape evaluates with
    /// saturating arithmetic; a missing operand makes it false, like the
    /// plain shape's absent field (LAN-2790).
    ValueCmp {
        /// Left value expression.
        lhs: ValueExprAst,
        /// The operator.
        op: CmpOp,
        /// Right value expression.
        rhs: ValueExprAst,
        /// Whole-comparison span.
        span: Span,
    },
    /// `apply(policy)` / `apply(policy(args))` — policy-as-predicate.
    Apply {
        /// The referenced policy.
        policy: Spanned<String>,
        /// Instantiation arguments.
        args: Vec<Spanned<CallArg>>,
        /// Whole-call span.
        span: Span,
    },
}

impl Expr {
    /// The expression's source span.
    #[must_use]
    pub fn span(&self) -> Span {
        match self {
            Expr::Or(l, r) | Expr::And(l, r) => l.span().to(r.span()),
            Expr::Not(_, span)
            | Expr::Cmp { span, .. }
            | Expr::ValueCmp { span, .. }
            | Expr::Apply { span, .. }
            | Expr::Exists { span, .. } => *span,
            Expr::In { field, set } => field.span.to(set.span),
            Expr::IdentIn { ident, set } => ident.span.to(set.span),
            Expr::Has { field, lit } => field.span.to(lit.span),
            Expr::HasParam { field, param } => field.span.to(param.span),
            Expr::Matches { field, pattern } => field.span.to(pattern.span),
            Expr::Contains { field, asn } => field.span.to(asn.span()),
        }
    }
}

/// `test NAME { route {...} [peer {...}] expect ... }`.
#[derive(Debug)]
pub struct TestDef {
    /// Test name.
    pub name: Spanned<String>,
    /// `dataset NAME { ... }` content overrides (LAN-305), before the
    /// fixture.
    pub datasets: Vec<TestDatasetDef>,
    /// The route fixture.
    pub route: Vec<RouteField>,
    /// Optional peer fixture.
    pub peer: Vec<PeerField>,
    /// Expectations, in order.
    pub expects: Vec<ExpectDef>,
}

/// One field of a `route { ... }` fixture.
#[derive(Debug)]
pub enum RouteField {
    /// `prefix 10.0.0.0/24`
    Prefix(Prefix, Span),
    /// `communities [65000:100, ...]` (standard).
    Communities(Vec<Spanned<CommunityLit>>, Span),
    /// `large-communities [...]`.
    LargeCommunities(Vec<Spanned<CommunityLit>>, Span),
    /// `ext-communities [...]`.
    ExtCommunities(Vec<Spanned<CommunityLit>>, Span),
    /// `as-path "65001 65002"`.
    AsPath(Spanned<String>),
    /// `next-hop 10.0.0.1`.
    NextHop(IpAddr, Span),
    /// `local-pref 200`.
    LocalPref(u32, Span),
    /// `med 50`.
    Med(u32, Span),
    /// `rpki valid|invalid|not-found`.
    Rpki(Spanned<String>),
    /// `aspa valid|invalid|unknown`.
    Aspa(Spanned<String>),
    /// `route-type local|internal|external`.
    RouteType(Spanned<String>),
    /// `evpn-route-type 2`.
    EvpnRouteType(u32, Span),
    /// `family ipv4-unicast|evpn|...` (LAN-295).
    Family(Spanned<String>),
}

/// One field of a `peer { ... }` fixture.
#[derive(Debug)]
pub enum PeerField {
    /// `address 10.0.0.1`.
    Address(IpAddr),
    /// `asn 65001`.
    Asn(u32),
    /// `local-as 64512` — the session's local speaker ASN, backing the
    /// `prepend as self` operand (LAN-296). In the daemon this comes
    /// from `[global] asn` at chain attach; a test fixture states it
    /// explicitly (omitted ⇒ `prepend as self` fails closed).
    LocalAs(u32),
    /// `group "leaf"`.
    Group(Spanned<String>),
}

/// One policy instantiation named by an `expect`: `policy(args)`.
#[derive(Debug)]
pub struct ExpectCall {
    /// The policy.
    pub policy: Spanned<String>,
    /// Instantiation arguments (literals and set names in `expect`).
    pub args: Vec<Spanned<CallArg>>,
}

/// `expect policy(args) == accept|reject|error [KIND] [with assertions]`,
/// or `expect chain [p1, p2(args), ...] == ...` for a configured chain.
#[derive(Debug)]
pub struct ExpectDef {
    /// Written as `chain [...]` — the members evaluate as one daemon
    /// policy chain. A plain `expect p` is a one-member chain.
    pub chain: bool,
    /// The policies under test, in chain order (exactly one unless
    /// `chain`).
    pub calls: Vec<ExpectCall>,
    /// The expected verdict.
    pub verdict: ExpectVerdict,
    /// `with` attribute assertions (accept/reject verdicts only —
    /// an error discards modifications, so the parser rejects `with`
    /// after `error`).
    pub with: Vec<WithAssertion>,
    /// `with only` rejects every modification not named by an assertion.
    pub with_only: bool,
}

/// The right-hand side of an `expect ... ==` (LAN-301, ADR-0103
/// Decision 4): `accept` and `reject` assert clean verdicts — an
/// evaluation error FAILS either one, with the error rendered — and
/// `error [KIND]` pins the fail-closed rail itself, optionally down
/// to the [`EvalErrorKind`](crate::eval::EvalErrorKind) label
/// (`error divide-by-zero`).
#[derive(Debug)]
pub enum ExpectVerdict {
    /// `== accept` — clean permit.
    Accept,
    /// `== reject` — clean deny (NOT an evaluation error).
    Reject,
    /// `== error [KIND]` — evaluation error, any kind when `None`.
    Error(Option<Spanned<String>>),
}

/// One `with` assertion — checked against the evaluation result's
/// modifications.
#[derive(Debug)]
pub enum WithAssertion {
    /// `local-pref 200` — `set_local_pref == Some(200)`.
    LocalPref(u32),
    /// `med 50`.
    Med(u32),
    /// `next-hop 10.0.0.1` / `next-hop self`.
    NextHop(NextHopArg),
    /// `community 65001:999` (any kind) — present in the adds.
    Community(Spanned<CommunityLit>),
    /// `prepend as 65001 3`.
    Prepend(u32, u32),
    /// `prepend "666.5 666.5 2.5 2.5 2.5"` — the policy places exactly these
    /// ASNs in front of the `AS_PATH`, leftmost first (asplain or asdot).
    PrependPath(Vec<u32>),
    /// `removes community 65001:999` (any kind) — present in the
    /// removes.
    Removes(Spanned<CommunityLit>),
    /// `removes large-community 65001:*:*` — remove every matching fixture value.
    RemovesLargeAdmin(u32),
    /// `removes community *`, `removes ext-community *` or `removes
    /// large-community *:*:*` — every fixture value the matching scrub
    /// removes (all of the kind except well-known standard communities) is
    /// removed.
    RemovesAll(CommunityKind),
    /// `not removed community 65001:999` — a fixture value is not removed.
    NotRemoved(Spanned<CommunityLit>),
    /// `without community 65001:999` (any kind) — absent from the adds.
    WithoutCommunity(Spanned<CommunityLit>),
    /// `without local-pref|med|next-hop|prepend` — the scalar is not set.
    Without(ScalarAttr),
}

/// A scalar modification a `without` assertion can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarAttr {
    /// `local-pref`.
    LocalPref,
    /// `med`.
    Med,
    /// `next-hop`.
    NextHop,
    /// `prepend`.
    Prepend,
}

impl ScalarAttr {
    /// The source spelling.
    #[must_use]
    pub fn keyword(self) -> &'static str {
        match self {
            Self::LocalPref => "local-pref",
            Self::Med => "med",
            Self::NextHop => "next-hop",
            Self::Prepend => "prepend",
        }
    }
}
