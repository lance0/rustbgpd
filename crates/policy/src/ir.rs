//! The typed, compiled policy IR (ADR-0096).
//!
//! This is the single evaluation representation every policy frontend
//! compiles into: TOML statement chains today (`crate::compile`), the
//! `.rpol` language in a later slice. It is a **public, analyzable**
//! surface (ADR-0096 Decision 3) because four consumers introspect it:
//! the `requires_*` hot-path gates (IR analyses below), the ADR-0076
//! live-impact planner (structural diff), explain rendering, and
//! `rbgp policy test`.
//!
//! Match *data* lives outside the expression tree in indexed,
//! `Arc`-shared structures ([`crate::sets`]); expression nodes
//! reference them by [`SetId`] / [`RegexId`] into the owning
//! [`CompiledChain`]'s tables. Guards are side-effect-free, so
//! And-children may be (and are, at compile time) ordered by static
//! cost class without changing results.
//!
//! Spans and term names are optional carriers for the future `.rpol`
//! frontend; the TOML compiler leaves term names empty.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_wire::{AspaValidation, Prefix, RpkiValidation};

use crate::datasets::{DatasetHandle, DatasetKind};
use crate::engine::{
    AsPathRegex, CommunityMatch, NeighborSetMatch, PolicyAction, RouteFamily, RouteModifications,
    RouteType,
};
use crate::sets::{AsPathSet, AsnSet, CommunitySet, PrefixSet};

/// Index of a match set within its owning [`CompiledChain`]'s table
/// (`prefix_sets` or `community_sets`, per the referencing node).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetId(pub u32);

/// Index of a dataset binding within its owning [`CompiledChain`]'s
/// `datasets` table (LAN-305).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatasetId(pub u32);

/// The community set a [`TermAction::RemoveCommunitiesInSet`] scan reads:
/// a source set, or a community dataset read from the walk's pinned
/// snapshot (LAN-2785).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunitySetRef {
    /// Indexes [`CompiledChain::community_sets`].
    Set(SetId),
    /// Indexes [`CompiledChain::datasets`]; members are filtered by kind
    /// at runtime, like a dataset probe.
    Dataset(DatasetId),
}

impl CommunitySetRef {
    /// The source set, or `None` for a dataset.
    #[must_use]
    pub fn source_set(self) -> Option<SetId> {
        match self {
            Self::Set(id) => Some(id),
            Self::Dataset(_) => None,
        }
    }
}

/// Address operands of prefix-set membership. The NLRI is already a prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressField {
    /// The same resolved address used for next-hop equality.
    NextHop,
    /// The evaluation peer, not the route's source peer on export.
    Peer,
}

impl AddressField {
    /// The `.rpol` source spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NextHop => "route.next-hop",
            Self::Peer => "peer.address",
        }
    }
}

/// What a [`MatchExpr::InDataset`] guard probes against the pinned
/// dataset snapshot — the dataset mirror of the per-kind `*InSet`
/// nodes (LAN-305). Kind agreement (an ASN probe against an asn-set
/// dataset, …) is a typecheck guarantee; the evaluator fails closed on
/// a mismatch, like every compiler-bug rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatasetProbe {
    /// `route.prefix in <dataset>` (prefix-set kind).
    Prefix,
    /// An address as a host prefix against a prefix-set dataset.
    Address(AddressField),
    /// `route.origin-as in <dataset>` (asn-set kind). Never matches
    /// when the origin is absent, mirroring [`MatchExpr::OriginAsInSet`].
    OriginAs,
    /// A numeric AS-path field against an asn-set dataset.
    AsPath(AsPathField),
    /// `peer.asn in <dataset>` (asn-set kind). Reads peer identity, so
    /// it counts toward [`CompiledChain::requires_peer_context`].
    PeerAs,
    /// `route.any-community in <dataset>` (community-set kind) — the
    /// kind-agnostic OR-any semantics of [`MatchExpr::CommunityInSet`].
    Community,
    /// `route.<kind>-communities in <dataset>` (community-set kind) —
    /// one kind against that kind's members, like
    /// [`MatchExpr::CommunityKindInSet`] (LAN-2794).
    CommunityKind(CommunityAttribute),
    /// `<binding> in <dataset>` (asn-set kind): one frame load plus
    /// one hash probe, mirroring [`MatchExpr::LocalInAsnSet`].
    LocalAsn {
        /// Frame slot to read.
        slot: u8,
        /// The binding name as written (explain rendering; equality
        /// participant like set names).
        name: Box<str>,
    },
    /// `<binding> in <dataset>` (community-set kind): probes the
    /// standard partition by raw `u32`, mirroring
    /// [`MatchExpr::LocalInCommunitySet`].
    LocalCommunity {
        /// Frame slot to read.
        slot: u8,
        /// The binding name as written.
        name: Box<str>,
    },
    /// `<parameter> in <dataset>` (asn-set kind). Unlike parameter
    /// probes against in-language sets — which fold to their truth
    /// value at compile time — dataset content is external and swaps
    /// at runtime, so the probe stays a runtime probe of the constant.
    ConstAsn(u32),
    /// `<parameter> in <dataset>` (community-set kind): standard
    /// partition probe of the constant.
    ConstCommunity(u32),
}

/// One dataset binding in a [`CompiledChain`]'s `datasets` table: the
/// declared name and kind plus the shared live handle the evaluator
/// pins snapshots from.
///
/// Slots compare by name, kind and the handle's source, never by content.
/// This is ADR-0103 Decision 5.3 ("data diffs as data"): a dataset content
/// swap must not make the referencing chain diff as changed (no spurious
/// live-impact classification, no counter reset), while renaming or
/// re-kinding a dataset is a source change that honestly does. The handle's
/// source is fixed when it is created and differs only for a handle that
/// follows other contents than the live one: a retirement copy, or a
/// successor beside the handle it replaces.
#[derive(Debug, Clone)]
pub struct DatasetSlot {
    /// The declared dataset name.
    pub name: Arc<str>,
    /// The declared kind.
    pub kind: DatasetKind,
    /// The live handle; `Arc`-shared with the daemon's dataset
    /// registry so content swaps are visible to installed chains
    /// without reinstalling them.
    pub handle: Arc<DatasetHandle>,
}

impl PartialEq for DatasetSlot {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.kind == other.kind
            && self.handle.source == other.handle.source
    }
}

impl Eq for DatasetSlot {}

/// Index of a compiled AS-path regex within its owning
/// [`CompiledChain`]'s `as_path_regexes` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexId(pub u32);

/// An inclusive comparison against an unsigned attribute value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmp {
    /// Value must be `>=` the operand.
    Ge(u32),
    /// Value must be `<=` the operand.
    Le(u32),
}

/// A checked `u32` arithmetic operator (LAN-299, ADR-0103 Decision 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArithOp {
    /// `+` — saturates at `u32::MAX` (LAN-2791).
    Add,
    /// `-` — saturates at 0 (LAN-2791).
    Sub,
    /// `*` — saturates at `u32::MAX` (LAN-2791).
    Mul,
    /// `/` — the divisor is a non-zero constant or `max(e, k)` with
    /// `k >= 1`, so it never divides by zero (LAN-2791).
    Div,
    /// `%` — the same divisor rule as `/`.
    Rem,
}

impl ArithOp {
    /// The source spelling.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            ArithOp::Add => "+",
            ArithOp::Sub => "-",
            ArithOp::Mul => "*",
            ArithOp::Div => "/",
            ArithOp::Rem => "%",
        }
    }
}

/// Numeric subfields that read the typed path rather than its length or text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AsPathField {
    /// Leftmost ASN of a leading sequence.
    First,
    /// Distinct sequence ASNs plus one hop per set.
    UniqueLen,
}

impl AsPathField {
    /// The `.rpol` source spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::First => "route.as-path.first",
            Self::UniqueLen => "route.as-path.unique-len",
        }
    }
}

/// An optional route or peer value that `exists <field>` tests
/// (LAN-2790).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionalField {
    /// `route.origin-as`: missing on an empty or `AS_SET`-only path.
    OriginAs,
    /// Presence of a numeric AS-path field.
    AsPath(AsPathField),
    /// `peer.asn`: missing when the evaluation peer's ASN is unknown.
    PeerAsn,
    /// `route.med`: the `MULTI_EXIT_DISC` attribute.
    Med,
    /// `route.local-pref`: the `LOCAL_PREF` attribute.
    LocalPref,
    /// `route.next-hop`.
    NextHop,
}

impl OptionalField {
    /// The `.rpol` source spelling (also the explain rendering).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            OptionalField::OriginAs => "route.origin-as",
            OptionalField::AsPath(field) => field.as_str(),
            OptionalField::PeerAsn => "peer.asn",
            OptionalField::Med => "route.med",
            OptionalField::LocalPref => "route.local-pref",
            OptionalField::NextHop => "route.next-hop",
        }
    }
}

/// A `u32`-typed context field readable as a value-expression operand
/// (LAN-299). Absent-value semantics per field, mirroring today's
/// comparison defaults where a documented default exists:
///
/// - [`LocalPref`](Self::LocalPref) / [`Med`](Self::Med): the RFC 4271
///   implicit defaults (100 / 0) when the attribute is absent — the
///   same values plain comparisons already see.
/// - [`AsPathLen`](Self::AsPathLen) and the community counts: always
///   present (0 for an empty path or list).
/// - [`OriginAs`](Self::OriginAs) / [`PeerAsn`](Self::PeerAsn): no
///   default exists. An absent value makes the whole expression
///   unresolvable: a condition reading it is false, and an action that
///   needs it denies the route (LAN-2790), mirroring how computed
///   prepend operands fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueField {
    /// `route.local-pref` (absent → 100).
    LocalPref,
    /// `route.med` (absent → 0).
    Med,
    /// `route.as-path.len`.
    AsPathLen,
    /// A numeric field of the typed path.
    AsPath(AsPathField),
    /// `route.origin-as` (absent on an empty or `AS_SET`-only path: a
    /// condition reading it is false, an action needing it denies).
    OriginAs,
    /// `peer.asn` (absent when unknown, with the same rule as
    /// `route.origin-as`). Reads peer identity, so
    /// a chain whose value expressions contain it counts toward
    /// [`CompiledChain::requires_peer_context`].
    PeerAsn,
    /// `route.communities.len` — standard communities on the arrived route.
    CommunitiesLen,
    /// `route.large-communities.len` — large communities on the arrived route.
    LargeCommunitiesLen,
    /// `route.ext-communities.len` — extended communities on the arrived route.
    ExtCommunitiesLen,
}

impl ValueField {
    /// The `.rpol` source spelling (also the explain rendering).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ValueField::LocalPref => "route.local-pref",
            ValueField::Med => "route.med",
            ValueField::AsPathLen => "route.as-path.len",
            ValueField::AsPath(field) => field.as_str(),
            ValueField::OriginAs => "route.origin-as",
            ValueField::PeerAsn => "peer.asn",
            ValueField::CommunitiesLen => "route.communities.len",
            ValueField::LargeCommunitiesLen => "route.large-communities.len",
            ValueField::ExtCommunitiesLen => "route.ext-communities.len",
        }
    }
}

/// A compiled `u32` value expression (LAN-299): saturating arithmetic
/// (LAN-2791) over constants, context fields, and the bounded builtins.
/// Evaluated per route by `eval_value` (`crate::eval`). An absent operand
/// makes a condition false; in an action it is an evaluation error that
/// resolves the route as Deny (ADR-0103 Decision 4, as amended by
/// LAN-2790 and LAN-2791). Constant subtrees are folded at compile time
/// with the same saturating operators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueExpr {
    /// A constant (literal, parameter, or folded subtree).
    Const(u32),
    /// A standard community constant (a literal or a `community`
    /// argument): it evaluates like [`Const`](Self::Const) and renders
    /// as `ASN:value`, so explain shows the value a policy compares or
    /// binds as it was written (LAN-2794).
    Community(u32),
    /// A `u32` context field read.
    Field(ValueField),
    /// A `let`-binding read (LAN-302): one indexed load from the
    /// evaluation frame ([`TermAction::Bind`] wrote the slot earlier in
    /// the same walk — definite assignment is a compile-time guarantee).
    /// `name` is the source binding name, carried for explain rendering
    /// and eval-error logs; it participates in equality like set names
    /// do (renaming a binding is a source change).
    Local {
        /// Frame slot index (< `LOCAL_FRAME_SLOTS`).
        slot: u8,
        /// The binding name as written.
        name: Box<str>,
    },
    /// A checked binary arithmetic operation.
    Binary {
        /// The operator.
        op: ArithOp,
        /// Left operand.
        lhs: Box<ValueExpr>,
        /// Right operand.
        rhs: Box<ValueExpr>,
    },
    /// `min(a, b)`.
    Min(Box<ValueExpr>, Box<ValueExpr>),
    /// `max(a, b)`.
    Max(Box<ValueExpr>, Box<ValueExpr>),
    /// `clamp(x, lo, hi)` — `lo > hi` is a compile error when statically
    /// known, an evaluation error otherwise.
    Clamp(Box<ValueExpr>, Box<ValueExpr>, Box<ValueExpr>),
}

impl ValueExpr {
    /// Does any node satisfy `pred`? The value-expression sibling of
    /// [`MatchExpr::any_node`], used by the `requires_*` analyses.
    pub fn any_node(&self, pred: &impl Fn(&ValueExpr) -> bool) -> bool {
        if pred(self) {
            return true;
        }
        match self {
            ValueExpr::Const(_)
            | ValueExpr::Community(_)
            | ValueExpr::Field(_)
            | ValueExpr::Local { .. } => false,
            ValueExpr::Binary { lhs, rhs, .. }
            | ValueExpr::Min(lhs, rhs)
            | ValueExpr::Max(lhs, rhs) => lhs.any_node(pred) || rhs.any_node(pred),
            ValueExpr::Clamp(x, lo, hi) => {
                x.any_node(pred) || lo.any_node(pred) || hi.any_node(pred)
            }
        }
    }

    /// Whether evaluating this expression reads the evaluation peer's
    /// identity (a [`ValueField::PeerAsn`] operand).
    #[must_use]
    pub fn reads_peer(&self) -> bool {
        self.any_node(&|node| matches!(node, ValueExpr::Field(ValueField::PeerAsn)))
    }
}

impl fmt::Display for ValueExpr {
    /// Render in `.rpol` surface syntax with minimal parentheses
    /// (`*`/`/`/`%` bind tighter than `+`/`-`), for explain traces and
    /// eval-error logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn binding(expr: &ValueExpr) -> u8 {
            match expr {
                ValueExpr::Binary {
                    op: ArithOp::Add | ArithOp::Sub,
                    ..
                } => 0,
                ValueExpr::Binary { .. } => 1,
                _ => 2,
            }
        }
        fn render(expr: &ValueExpr, f: &mut fmt::Formatter<'_>, min_binding: u8) -> fmt::Result {
            let paren = binding(expr) < min_binding;
            if paren {
                write!(f, "(")?;
            }
            match expr {
                ValueExpr::Const(value) => write!(f, "{value}")?,
                ValueExpr::Community(value) => write!(f, "{}:{}", value >> 16, value & 0xffff)?,
                ValueExpr::Field(field) => write!(f, "{}", field.as_str())?,
                ValueExpr::Local { name, .. } => write!(f, "{name}")?,
                ValueExpr::Binary { op, lhs, rhs } => {
                    let this = binding(expr);
                    render(lhs, f, this)?;
                    write!(f, " {} ", op.symbol())?;
                    // Right side binds one tighter so `a - (b - c)`
                    // keeps its parentheses.
                    render(rhs, f, this + 1)?;
                }
                ValueExpr::Min(a, b) => {
                    write!(f, "min(")?;
                    render(a, f, 0)?;
                    write!(f, ", ")?;
                    render(b, f, 0)?;
                    write!(f, ")")?;
                }
                ValueExpr::Max(a, b) => {
                    write!(f, "max(")?;
                    render(a, f, 0)?;
                    write!(f, ", ")?;
                    render(b, f, 0)?;
                    write!(f, ")")?;
                }
                ValueExpr::Clamp(x, lo, hi) => {
                    write!(f, "clamp(")?;
                    render(x, f, 0)?;
                    write!(f, ", ")?;
                    render(lo, f, 0)?;
                    write!(f, ", ")?;
                    render(hi, f, 0)?;
                    write!(f, ")")?;
                }
            }
            if paren {
                write!(f, ")")?;
            }
            Ok(())
        }
        render(self, f, 0)
    }
}

/// What a compiled `for` loop iterates (LAN-303, ADR-0103 Decision 3).
/// Every source is finite by construction: route attribute lists are
/// wire-bounded and set snapshots are load-bounded; the evaluator
/// additionally enforces the per-loop iteration cap and fuel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopSource {
    /// `route.communities` — the route's standard (RFC 1997)
    /// communities as raw `u32` values, in attribute order. Large and
    /// extended communities are not `u32`-shaped and do not iterate in
    /// this slice (ADR-0103 Decision 2 value model).
    Communities,
    /// `route.as-path` — every ASN in wire order (segments in order,
    /// ASNs within each segment in stored order, prepend duplicates
    /// included; `AS_SET` members yielded individually — see
    /// `rustbgpd_wire::AsPath::asns`). A route without an `AS_PATH`
    /// iterates zero times.
    AsPath,
    /// A named `asn-set` — members in canonical order (the interned
    /// sorted, deduplicated representation), so iteration order is
    /// deterministic across compiles and insertion orders.
    AsnSet(SetId),
}

impl LoopSource {
    /// The `.rpol` source spelling for attribute sources (set sources
    /// render by set name via the chain tables).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            LoopSource::Communities => "route.communities",
            LoopSource::AsPath => "route.as-path",
            LoopSource::AsnSet(_) => "<asn-set>",
        }
    }
}

/// A compiled `for` loop (LAN-303): bind each element of `source` to
/// frame slot `slot` and walk `body` per iteration. The loop is one IR
/// term inside its policy (the term grid stays a function of the
/// source — ADR-0103 Decision 6.1); body terms live here, outside the
/// policy's term/counter grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForEachNode {
    /// What to iterate.
    pub source: LoopSource,
    /// Frame slot the loop variable occupies (a fresh value is written
    /// per iteration; the slot follows LAN-302 scope reuse rules).
    pub slot: u8,
    /// The loop variable name as written, for explain rendering.
    pub var: Box<str>,
    /// Body terms, walked per iteration with loop semantics:
    /// [`TermAction::Permit`]/[`TermAction::Deny`] terminate the policy
    /// exactly as in an `if` body, [`TermAction::Continue`] accumulates
    /// staged modifications, [`TermAction::Break`] exits this loop,
    /// [`TermAction::ContinueLoop`] skips to the next iteration, and
    /// nested [`TermAction::ForEach`] terms recurse (nesting depth is
    /// typecheck-capped).
    pub body: Vec<Term>,
}

/// Comparison operator of a [`MatchExpr::ValueCmp`] guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueCmpOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `>=`
    Ge,
    /// `<=`
    Le,
}

impl ValueCmpOp {
    /// The source spelling.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            ValueCmpOp::Eq => "==",
            ValueCmpOp::Ne => "!=",
            ValueCmpOp::Ge => ">=",
            ValueCmpOp::Le => "<=",
        }
    }
}

/// A comparison between two value expressions (LAN-299) — the compiled
/// form of any `.rpol` comparison containing arithmetic or a builtin.
/// Boxed behind [`MatchExpr::ValueCmp`] so plain guard nodes keep their
/// size. A missing operand (absent origin/peer ASN) makes the
/// comparison false, like the plain scalar nodes (LAN-2790); arithmetic
/// saturates (LAN-2791); only a fail-closed
/// kind ([`EvalErrorKind::fails_closed`](crate::eval::EvalErrorKind::fails_closed))
/// denies the route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueCmpNode {
    /// The comparison operator.
    pub op: ValueCmpOp,
    /// Left value expression.
    pub lhs: ValueExpr,
    /// Right value expression.
    pub rhs: ValueExpr,
}

/// A typed match expression — the guard side of a [`Term`].
///
/// Every node is a pure, side-effect-free predicate over a
/// `RouteContext`. Semantics mirror the legacy `PolicyStatement`
/// matcher exactly (pinned by the golden corpus in
/// `engine/tests/ir_parity.rs`):
///
/// - Prefix nodes (`PrefixEq` / `PrefixNe` / `PrefixInSet`) never match
///   a prefixless route (e.g. BGP-LS / RTC NLRIs) — `!=` mirrors `==`.
/// - [`Cmp`] on `LocalPref` / `Med` sees the RFC 4271 implicit defaults
///   (`LOCAL_PREF` 100, `MED` 0) when the attribute is absent.
/// - `RouteTypeIs` / `EvpnRouteTypeIs` / `NextHopEq` and their `Ne`
///   siblings (`RouteTypeNe` / `EvpnRouteTypeNe` / `NextHopNe`) never
///   match when the corresponding context field is `None` (`!=` mirrors
///   `==`: an absent attribute satisfies neither).
/// - `NeighborIn` and its `Ne` sibling `NeighborNe` likewise never
///   match when the compared peer field is absent (LAN-895).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchExpr {
    /// Always matches (an unconditional term).
    True,
    /// The route's prefix is a member of an indexed prefix set.
    PrefixInSet(SetId),
    /// An address as a host prefix in an indexed prefix set.
    AddressInSet(AddressField, SetId),
    /// The route's prefix matches one inline `(prefix, ge, le)` triple
    /// (see [`crate::sets::prefix_entry_matches`]). Single-prefix
    /// matches stay inline rather than paying a set indirection.
    PrefixEq {
        /// The covering prefix; candidates are masked at its length.
        prefix: Prefix,
        /// Minimum candidate prefix length (inclusive).
        ge: Option<u8>,
        /// Maximum candidate prefix length (inclusive).
        le: Option<u8>,
    },
    /// The route's prefix does **not** match this `(prefix, ge, le)`
    /// triple. Unlike `Not(PrefixEq{…})`, this never matches a
    /// prefixless route (BGP-LS / RTC NLRIs): `!=` mirrors `==`, so an
    /// absent prefix satisfies neither.
    PrefixNe {
        /// The covering prefix; candidates are masked at its length.
        prefix: Prefix,
        /// Minimum candidate prefix length (inclusive).
        ge: Option<u8>,
        /// Maximum candidate prefix length (inclusive).
        le: Option<u8>,
    },
    /// Any route community satisfies this single criterion.
    CommunityContains(CommunityMatch),
    /// Any route community satisfies any criterion in an indexed set —
    /// the kind-agnostic probe (`route.any-community in S`, TOML
    /// `match_community`).
    CommunityInSet(SetId),
    /// A route community **of one kind** satisfies a criterion of that
    /// kind in an indexed set (LAN-2794): `route.communities in S` reads
    /// only the standard communities, and likewise for large and extended,
    /// in one pass over that attribute.
    CommunityKindInSet(SetId, CommunityAttribute),
    /// The rendered `AS_PATH` string matches a compiled regex.
    AsPathMatches(RegexId),
    /// Any expression in a named set matches the rendered `AS_PATH`.
    AsPathMatchesSet(SetId),
    /// Comparison against the `AS_PATH` ASN count.
    AsPathLen(Cmp),
    /// The route's origin AS (last ASN of the rightmost non-empty
    /// `AS_SEQUENCE`) equals this ASN. Never matches when the origin is
    /// absent (empty or `AS_SET`-only path).
    OriginAsEq(u32),
    /// The route's origin AS differs from this ASN. Unlike
    /// `Not(OriginAsEq(_))`, this never matches when the origin is
    /// absent — `!=` mirrors `==`, so an absent origin satisfies
    /// neither.
    OriginAsNe(u32),
    /// The route's origin AS is a member of an indexed ASN set. Never
    /// matches when the origin is absent.
    OriginAsInSet(SetId),
    /// A numeric AS-path field is present and in the indexed ASN set.
    AsPathInSet(AsPathField, SetId),
    /// The evaluation peer's ASN is a member of an indexed ASN set.
    /// Never matches when the peer ASN is unknown. Reads peer identity,
    /// so it counts toward [`CompiledChain::requires_peer_context`].
    PeerAsInSet(SetId),
    /// Comparison against `LOCAL_PREF` (implicit default 100).
    LocalPref(Cmp),
    /// Comparison against `MED` (implicit default 0).
    Med(Cmp),
    /// The route's next-hop equals this address.
    NextHopEq(IpAddr),
    /// The route's next-hop equals the evaluation peer's address
    /// (strict next-hop, `.rpol` `route.next-hop == peer.address`).
    /// Never matches when either side is unknown. Reads peer identity,
    /// so it counts toward [`CompiledChain::requires_peer_context`]:
    /// on an export chain the verdict is per-target-peer and the peer
    /// must not join an update group.
    NextHopEqPeer,
    /// The route's next-hop differs from this address. Unlike
    /// `Not(NextHopEq(_))`, this never matches when the next-hop is
    /// absent — `!=` mirrors `==`, so an absent attribute satisfies
    /// neither.
    NextHopNe(IpAddr),
    /// The route's next-hop differs from the evaluation peer's address
    /// (strict next-hop `!=`, `.rpol` `route.next-hop != peer.address`).
    /// Never matches when either side is unknown. Like
    /// [`NextHopEqPeer`](Self::NextHopEqPeer) it reads peer identity, so
    /// it counts toward [`CompiledChain::requires_peer_context`].
    NextHopNePeer,
    /// The evaluation peer matches a neighbor set (address, ASN, or
    /// peer-group membership — OR within the set). Boxed: the set is
    /// three `Vec`s (72 bytes) and would otherwise dominate every
    /// `MatchExpr`'s size — And-children are walked as a contiguous
    /// `Vec`, so small nodes are cache locality.
    NeighborIn(Box<NeighborSetMatch>),
    /// The evaluation peer is known and matches **no** set member.
    /// Unlike `Not(NeighborIn(_))`, this never matches when the
    /// compared peer field is absent (an ungrouped peer has no
    /// `peer.group`; explain dry-runs may carry no peer at all) —
    /// `!=` mirrors `==`, so an absent field satisfies neither
    /// (LAN-895). Reads peer identity, so like
    /// [`NeighborIn`](Self::NeighborIn) it counts toward
    /// [`CompiledChain::requires_peer_context`].
    NeighborNe(Box<NeighborSetMatch>),
    /// The route's source class equals this type.
    RouteTypeIs(RouteType),
    /// The route's source class differs from this type. Unlike
    /// `Not(RouteTypeIs(_))`, this never matches when the route-type is
    /// absent — `!=` mirrors `==`.
    RouteTypeNe(RouteType),
    /// The route is an EVPN NLRI of this route type (RFC 7432 §7).
    EvpnRouteTypeIs(u8),
    /// The route is an EVPN NLRI whose route type differs from this one.
    /// Unlike `Not(EvpnRouteTypeIs(_))`, this never matches a non-EVPN
    /// (absent evpn-route-type) route — `!=` mirrors `==`.
    EvpnRouteTypeNe(u8),
    /// The route's typed AFI/SAFI family equals this one (`.rpol`
    /// `route.family == evpn`, LAN-295). Route-context-only: it reads
    /// no peer identity, so it does NOT count toward
    /// [`CompiledChain::requires_peer_context`] and never disqualifies
    /// a peer from update-group sharing. `.rpol`-only — the TOML
    /// frontend has no family match field (same posture as strict
    /// next-hop).
    FamilyIs(RouteFamily),
    /// The route's typed family differs from this one. Unlike
    /// `Not(FamilyIs(_))`, this never matches a context without typed
    /// family knowledge — `!=` mirrors `==`.
    FamilyNe(RouteFamily),
    /// RPKI origin validation state equals this state (RFC 6811).
    RpkiIs(RpkiValidation),
    /// ASPA path verification state equals this state.
    AspaIs(AspaValidation),
    /// A comparison between two `u32` value expressions (LAN-299) —
    /// any `.rpol` comparison containing arithmetic or a builtin. A
    /// condition never fails: an operand that is missing or cannot be
    /// computed makes the comparison false, exactly like the plain
    /// scalar nodes above (LAN-2790). Only a compiler-bug rail denies.
    ValueCmp(Box<ValueCmpNode>),
    /// `exists <field>`: the route (or evaluation peer) carries the
    /// optional value (LAN-2790). The one way to tell a missing value
    /// from a present one, since comparisons on a missing value are
    /// false and `route.local-pref`/`route.med` read their defaults.
    Exists(OptionalField),
    /// A `let`/loop binding's `u32` value is a member of an indexed
    /// ASN set (LAN-303, `.rpol` `<binding> in <asn-set>`). One frame
    /// load plus one hash probe; an unwritten frame is the fail-closed
    /// [`EvalErrorKind`](crate::eval::EvalErrorKind) compiler-bug rail,
    /// like every `Local` read.
    LocalInAsnSet {
        /// Frame slot to read.
        slot: u8,
        /// The binding name as written (explain rendering; participates
        /// in equality like set names do).
        name: Box<str>,
        /// The probed set (indexes [`CompiledChain::asn_sets`]).
        set: SetId,
    },
    /// A binding's `u32` value matches a community set's **standard**
    /// members (LAN-303, `.rpol` `<binding> in <community-set>` where
    /// the binding iterates `route.communities`). Standard communities
    /// are raw `u32` values, so this is one hash probe against the
    /// set's standard partition; large/extended members of the set are
    /// not `u32`-comparable and never match a binding.
    LocalInCommunitySet {
        /// Frame slot to read.
        slot: u8,
        /// The binding name as written.
        name: Box<str>,
        /// The probed set (indexes [`CompiledChain::community_sets`]).
        set: SetId,
    },
    /// A membership probe against a generation-pinned external dataset
    /// (LAN-305, ADR-0103 Decision 8.5). `id` indexes
    /// [`CompiledChain::datasets`]; the evaluator resolves it against
    /// the snapshot frame pinned once at walk start, so every probe in
    /// one walk sees the same generation. Semantics per probe form
    /// mirror the corresponding `*InSet` node exactly — the same
    /// indexed structures do the matching.
    InDataset {
        /// What is probed.
        probe: DatasetProbe,
        /// The dataset (indexes [`CompiledChain::datasets`]).
        id: DatasetId,
    },
    /// All children match (empty = true).
    And(Vec<MatchExpr>),
    /// Any child matches (empty = false).
    Or(Vec<MatchExpr>),
    /// The child does not match.
    Not(Box<MatchExpr>),
}

impl MatchExpr {
    /// Static evaluation cost class, used to order And-children
    /// cheapest-first at compile time (mirroring the legacy matcher's
    /// tiers): scalar comparisons (0) < prefix (1) < neighbor-set (2) <
    /// community probe/scan (3) < AS-path regex (4). Compound nodes
    /// take their most expensive descendant.
    #[must_use]
    pub fn cost_class(&self) -> u8 {
        match self {
            MatchExpr::True
            | MatchExpr::AsPathLen(_)
            | MatchExpr::OriginAsEq(_)
            | MatchExpr::OriginAsNe(_)
            | MatchExpr::LocalPref(_)
            | MatchExpr::Med(_)
            | MatchExpr::NextHopEq(_)
            | MatchExpr::NextHopEqPeer
            | MatchExpr::NextHopNe(_)
            | MatchExpr::NextHopNePeer
            | MatchExpr::RouteTypeIs(_)
            | MatchExpr::RouteTypeNe(_)
            | MatchExpr::EvpnRouteTypeIs(_)
            | MatchExpr::EvpnRouteTypeNe(_)
            | MatchExpr::FamilyIs(_)
            | MatchExpr::FamilyNe(_)
            | MatchExpr::RpkiIs(_)
            | MatchExpr::AspaIs(_)
            | MatchExpr::Exists(_)
            // Straight-line checked arithmetic over scalars — the
            // cheap tier, like the comparisons it generalizes.
            | MatchExpr::ValueCmp(_) => 0,
            MatchExpr::PrefixInSet(_)
            | MatchExpr::AddressInSet(..)
            | MatchExpr::PrefixEq { .. }
            | MatchExpr::PrefixNe { .. }
            // ASN-set membership is one hash probe against an indexed
            // table — cheaper than a community scan, comparable to the
            // prefix probe tier.
            | MatchExpr::OriginAsInSet(_)
            | MatchExpr::AsPathInSet(_, _)
            | MatchExpr::PeerAsInSet(_)
            // A binding probe (LAN-303) is one frame load + one hash
            // probe — the same tier, for both set kinds (the community
            // form probes one partition by value, never scanning the
            // route's lists).
            | MatchExpr::LocalInAsnSet { .. }
            | MatchExpr::LocalInCommunitySet { .. } => 1,
            // Dataset probes cost what the same-kind set probe costs
            // (same structures); the community form scans the route's
            // lists (tier 3), everything else is a hash probe (tier 1).
            MatchExpr::InDataset { probe, .. } => match probe {
                DatasetProbe::Community | DatasetProbe::CommunityKind(_) => 3,
                _ => 1,
            },
            MatchExpr::NeighborIn(_) | MatchExpr::NeighborNe(_) => 2,
            MatchExpr::CommunityContains(_)
            | MatchExpr::CommunityInSet(_)
            | MatchExpr::CommunityKindInSet(..) => 3,
            MatchExpr::AsPathMatches(_) | MatchExpr::AsPathMatchesSet(_) => 4,
            MatchExpr::Not(inner) => inner.cost_class(),
            MatchExpr::And(children) | MatchExpr::Or(children) => {
                children.iter().map(Self::cost_class).max().unwrap_or(0)
            }
        }
    }

    /// Depth-first structural walk: does any node (including `self`)
    /// satisfy `pred`? This is the primitive the `requires_*` analyses
    /// build on.
    pub fn any_node(&self, pred: &impl Fn(&MatchExpr) -> bool) -> bool {
        if pred(self) {
            return true;
        }
        match self {
            MatchExpr::And(children) | MatchExpr::Or(children) => {
                children.iter().any(|child| child.any_node(pred))
            }
            MatchExpr::Not(inner) => inner.any_node(pred),
            _ => false,
        }
    }
}

/// What a matched term does with the route.
///
/// Chain continuation semantics live at the *chain* level, matching
/// today's GoBGP-style rules: within a policy the first matching term
/// decides; across the chain a `Permit` accumulates its modifications
/// and evaluation continues to the next policy, while a `Deny`
/// terminates the whole chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermAction {
    /// Accept the route, contributing these attribute modifications.
    Permit(RouteModifications),
    /// `done` survives call inlining, where `accept` becomes a local
    /// return. Both execute as a permit of this member, not the chain.
    Done(RouteModifications),
    /// Reject the route (terminates chain evaluation; contributes no
    /// modifications).
    Deny,
    /// The guard matched: apply these modifications and continue to the
    /// next term of the *same* policy (Junos-style modify-and-continue).
    ///
    /// This is the `.rpol` frontend's term-fallthrough carrier — a term
    /// body that executes `set`/`add`/`remove` actions but ends without
    /// an `accept`/`reject` verdict lowers to `Continue`. Continue
    /// modifications accumulate policy-locally and are merged into the
    /// policy's eventual `Permit` decision (its own modifications win
    /// on scalar conflicts, matching chain merge semantics); a later
    /// `Deny` discards them. The TOML frontend never emits this
    /// variant.
    Continue(RouteModifications),
    /// Evaluate `expr` and write the result into frame slot `slot` — a
    /// lowered `.rpol` `let` statement (LAN-302, ADR-0103 Decision 2).
    /// Like [`Continue`](Self::Continue) it never decides: the walk
    /// keeps going. The initializer is **eager**: it evaluates whenever
    /// the walk reaches this term (its guard is the enclosing branch
    /// condition — `True` for a term-body `let`), used or not, and any
    /// evaluation error denies the route on the uniform eval-error
    /// rail. Slots are statically allocated per source term; bindings
    /// are immutable in the language, so a slot is written once per
    /// scope activation (sibling scopes may reuse slots — never live
    /// simultaneously). `name` is carried for explain rendering. The
    /// TOML frontend never emits this variant, and `apply` targets are
    /// rejected at typecheck when they declare bindings, so it never
    /// appears inside an inlined predicate.
    Bind {
        /// Frame slot to write (< `LOCAL_FRAME_SLOTS`).
        slot: u8,
        /// The source binding name, for explain surfaces.
        name: Box<str>,
        /// The initializer (a checked value expression).
        expr: ValueExpr,
    },
    /// A bounded `for` loop (LAN-303, ADR-0103 Decision 3): iterate
    /// the node's finite source, binding each element and walking the
    /// body terms per iteration. Never decides by itself — a body
    /// verdict decides the policy; otherwise the walk continues past
    /// the loop. Runtime-metered: each iteration decrements the
    /// per-evaluation fuel and counts against the per-loop cap
    /// (`MAX_LOOP_ITERATIONS`); exhaustion of either is an evaluation
    /// error on the uniform Deny rail. `.rpol`-only — the TOML
    /// frontend never emits this variant.
    ForEach(Box<ForEachNode>),
    /// `break` — exit the innermost enclosing loop; the walk continues
    /// after it. Only valid inside a [`ForEach`](Self::ForEach) body
    /// (the typechecker rejects it elsewhere); reaching one at policy
    /// level is the fail-closed compiler-bug rail.
    Break,
    /// `continue` — skip to the enclosing loop's next iteration. Same
    /// placement rules as [`Break`](Self::Break).
    ContinueLoop,
    /// `add`/`remove community <binding>` (LAN-303): stage the
    /// binding's `u32` value as a standard-community add/remove at
    /// execution time — inside a loop this resolves per iteration, so
    /// a scrub loop stages each matched community individually. Like
    /// [`Continue`](Self::Continue) it never decides. The staged value
    /// lands in the ordinary literal modification lists, so downstream
    /// consumers only ever see concrete values (the LAN-296/LAN-299
    /// discipline).
    CommunityVar {
        /// True for `add`, false for `remove`.
        add: bool,
        /// Frame slot holding the community value.
        slot: u8,
        /// The binding name as written, for explain surfaces.
        name: Box<str>,
    },
    /// Scan the arrived route's large communities once and stage concrete
    /// removals for every value whose global administrator equals this ASN.
    /// `.rpol` `remove large-community <u32>:*:*`; route-only and internal.
    RemoveLargeCommunityAdmin {
        /// Exact RFC 8092 global administrator to remove.
        global_admin: u32,
    },
    /// Scan the arrived route's communities of each listed attribute once
    /// and stage a concrete removal for every value, except that standard
    /// communities in the RFC 1997 well-known range (`0xFFFF0000`–`0xFFFFFFFF`)
    /// are kept. `.rpol` `remove community *`, `remove large-community
    /// *:*:*` and `remove ext-community *`; adjacent forms share one action,
    /// so their guard is evaluated once. Route-only, with the same bounded
    /// scan as [`RemoveLargeCommunityAdmin`](Self::RemoveLargeCommunityAdmin).
    RemoveAllCommunities {
        /// The community attributes to clear.
        attributes: CommunityAttributes,
    },
    /// Scan the arrived route's communities of one attribute once and stage
    /// a concrete removal for every value that is a member of the set (or,
    /// with `negate`, is not). A dataset is read from the walk's pinned
    /// snapshot, so an empty or other-kind snapshot under `negate` removes
    /// every value of the kind the rules below allow. A well-known standard community
    /// (RFC 1997, `0xFFFF0000`–`0xFFFFFFFF`) is removed only when the set names it
    /// as an exact member — a pattern never names one, and `not in` never
    /// removes one. Over extended communities `not in` considers only route
    /// targets and route origins and keeps every other extended type. `.rpol` `remove <kind> in SET` / `remove <kind> not in
    /// SET`; route-only, with the bounded scan of
    /// [`RemoveAllCommunities`](Self::RemoveAllCommunities).
    RemoveCommunitiesInSet {
        /// The community attribute scanned.
        attribute: CommunityAttribute,
        /// The source set or dataset.
        set: CommunitySetRef,
        /// True for `not in`.
        negate: bool,
    },
}

/// Whether a standard community is in the well-known range reserved by
/// RFC 1997, `0xFFFF0000`–`0xFFFFFFFF` (the IANA "BGP Well-known
/// Communities" registry): `NO_EXPORT`, `NO_ADVERTISE`,
/// `NO_EXPORT_SUBCONFED`, `NOPEER`, `BLACKHOLE`, `GRACEFUL_SHUTDOWN` and
/// the rest. `remove community *` keeps these; only an explicit removal
/// strips one.
#[must_use]
pub(crate) const fn is_well_known_community(value: u32) -> bool {
    value >> 16 == 0xFFFF
}

/// A community attribute, for actions that address one as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommunityAttribute {
    /// RFC 1997 standard communities.
    Standard,
    /// RFC 4360 extended communities.
    Extended,
    /// RFC 8092 large communities.
    Large,
}

impl CommunityAttribute {
    /// The route field that reads this attribute, as written in a probe.
    #[must_use]
    pub fn field(self) -> &'static str {
        match self {
            CommunityAttribute::Standard => "route.communities",
            CommunityAttribute::Extended => "route.ext-communities",
            CommunityAttribute::Large => "route.large-communities",
        }
    }

    /// The `.rpol` action keyword: `community`, `ext-community` or
    /// `large-community`.
    #[must_use]
    pub fn keyword(self) -> &'static str {
        match self {
            Self::Standard => "community",
            Self::Extended => "ext-community",
            Self::Large => "large-community",
        }
    }

    /// The `.rpol` strip-all spelling (also the explain rendering).
    #[must_use]
    pub fn remove_all_str(self) -> &'static str {
        match self {
            Self::Standard => "remove community *",
            Self::Extended => "remove ext-community *",
            Self::Large => "remove large-community *:*:*",
        }
    }
}

/// The set of community attributes one
/// [`TermAction::RemoveAllCommunities`] clears.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CommunityAttributes {
    /// RFC 1997 standard communities.
    pub standard: bool,
    /// RFC 4360 extended communities.
    pub extended: bool,
    /// RFC 8092 large communities.
    pub large: bool,
}

impl CommunityAttributes {
    /// Add `attribute` to the set.
    pub fn insert(&mut self, attribute: CommunityAttribute) {
        match attribute {
            CommunityAttribute::Standard => self.standard = true,
            CommunityAttribute::Extended => self.extended = true,
            CommunityAttribute::Large => self.large = true,
        }
    }

    /// The listed attributes, in standard, extended, large order.
    pub fn iter(self) -> impl Iterator<Item = CommunityAttribute> {
        [
            (self.standard, CommunityAttribute::Standard),
            (self.extended, CommunityAttribute::Extended),
            (self.large, CommunityAttribute::Large),
        ]
        .into_iter()
        .filter_map(|(listed, attribute)| listed.then_some(attribute))
    }

    /// The `.rpol` statements, joined as written in source order.
    #[must_use]
    pub fn render(self) -> String {
        self.iter()
            .map(CommunityAttribute::remove_all_str)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl From<CommunityAttribute> for CommunityAttributes {
    fn from(attribute: CommunityAttribute) -> Self {
        let mut attributes = Self::default();
        attributes.insert(attribute);
        attributes
    }
}

/// Borrowed execution view of [`TermAction`] for the three policy walks.
/// The source distinction between `done` and `accept` matters only during
/// inlining and for display. Exhaustive projection makes a new
/// action a compile-time obligation for live evaluation, coverage evaluation,
/// and statement tracing without adding allocation or dynamic dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TermActionView<'a> {
    Permit(&'a RouteModifications),
    Deny,
    Continue(&'a RouteModifications),
    Bind {
        slot: u8,
        name: &'a str,
        expr: &'a ValueExpr,
    },
    ForEach(&'a ForEachNode),
    Break,
    ContinueLoop,
    CommunityVar {
        add: bool,
        slot: u8,
        name: &'a str,
    },
    RemoveLargeCommunityAdmin {
        global_admin: u32,
    },
    RemoveAllCommunities {
        attributes: CommunityAttributes,
    },
    RemoveCommunitiesInSet {
        attribute: CommunityAttribute,
        set: CommunitySetRef,
        negate: bool,
    },
}

impl TermAction {
    /// Borrow this action through the exhaustive execution-walk view.
    #[must_use]
    pub(crate) fn view(&self) -> TermActionView<'_> {
        match self {
            Self::Permit(mods) | Self::Done(mods) => TermActionView::Permit(mods),
            Self::Deny => TermActionView::Deny,
            Self::Continue(mods) => TermActionView::Continue(mods),
            Self::Bind { slot, name, expr } => TermActionView::Bind {
                slot: *slot,
                name,
                expr,
            },
            Self::ForEach(node) => TermActionView::ForEach(node),
            Self::Break => TermActionView::Break,
            Self::ContinueLoop => TermActionView::ContinueLoop,
            Self::CommunityVar { add, slot, name } => TermActionView::CommunityVar {
                add: *add,
                slot: *slot,
                name,
            },
            Self::RemoveLargeCommunityAdmin { global_admin } => {
                TermActionView::RemoveLargeCommunityAdmin {
                    global_admin: *global_admin,
                }
            }
            Self::RemoveAllCommunities { attributes } => TermActionView::RemoveAllCommunities {
                attributes: *attributes,
            },
            Self::RemoveCommunitiesInSet {
                attribute,
                set,
                negate,
            } => TermActionView::RemoveCommunitiesInSet {
                attribute: *attribute,
                set: *set,
                negate: *negate,
            },
        }
    }
}

/// One guarded action inside a [`CompiledPolicy`] — the compiled form
/// of a TOML `PolicyStatement` or (later) an `.rpol` `term` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Term {
    /// Term name for explain surfaces. `None` for TOML statements
    /// (they are unnamed); the `.rpol` frontend populates it.
    pub name: Option<String>,
    /// The match guard; [`MatchExpr::True`] for an unconditional term.
    pub guard: MatchExpr,
    /// The action taken when the guard matches.
    pub action: TermAction,
}

impl Term {
    /// Does any term — this one or, recursively, any
    /// [`TermAction::ForEach`] body term — satisfy `pred`? The
    /// primitive the chain-level `requires_*` analyses walk with, so
    /// guards and actions inside loop bodies participate exactly like
    /// top-level ones (LAN-303).
    pub fn any_term(&self, pred: &impl Fn(&Term) -> bool) -> bool {
        if pred(self) {
            return true;
        }
        match &self.action {
            TermAction::ForEach(node) => node.body.iter().any(|term| term.any_term(pred)),
            _ => false,
        }
    }
}

/// Which frontend produced a compiled policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicySource {
    /// Compiled from a TOML `PolicyStatement` chain.
    Toml,
    /// Compiled from `.rpol` source (the language frontend,
    /// [`crate::rpol`]).
    Rpol,
    /// A built-in honor tail ([`crate::NamedPolicy::honor_tail`]),
    /// compiled like TOML. Its guards read the received standard
    /// communities plus the adds earlier members staged.
    HonorTail {
        /// The one standard community the tail matches, when it has that
        /// shape: only a staged add of it changes the tail's match.
        marker: Option<u32>,
    },
}

/// One compiled policy: ordered terms with first-match-wins semantics
/// and a default action when no term matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    /// Configured policy name (`None` for inline / anonymous policies);
    /// carried for chain attribution. Shared with each attributed
    /// evaluation so the live metrics path does not allocate one owned
    /// policy label per route.
    pub name: Option<Arc<str>>,
    /// Ordered terms; the first whose guard matches decides.
    pub terms: Vec<Term>,
    /// Action when no term matches.
    pub default_action: PolicyAction,
    /// The frontend this policy was compiled from.
    pub source: PolicySource,
    /// The most ASNs one evaluation of this policy can prepend, computed
    /// when it is compiled: for `.rpol`, the largest total of the prepends
    /// along any path to an `accept`, arguments substituted, `if` branches
    /// that fall through counted together and a loop counted once per
    /// iteration; for TOML, the largest statement's. Chain attachment sums
    /// it across members against
    /// [`MAX_PREPEND_ASNS`](crate::engine::MAX_PREPEND_ASNS). Zero for hand-built IR.
    pub prepend_bound: u64,
    /// Static loop-iteration fuel steps over named `asn-set`s along the
    /// longest path through this policy, matching the runtime charge of one
    /// step per entered iteration (nested named-set loops multiply as
    /// `iters * (1 + inner)` and `apply` calls add per call site; loops over
    /// route attributes are data-dependent and contribute zero). Chain
    /// attachment sums it across members against
    /// `MAX_EVAL_COST`. Zero for TOML and
    /// hand-built IR.
    pub static_loop_iterations: u64,
}

/// A compiled policy chain plus the indexed match data its expression
/// nodes reference.
///
/// The set tables are `Arc`-shared with the [`crate::sets::SetStore`]
/// that interned them, so identical set data is stored once across
/// policies and chains. [`SetId`] / [`RegexId`] values index these
/// tables; constructing a chain whose nodes reference out-of-range ids
/// is a compiler bug (the evaluator indexes directly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledChain {
    /// Policies evaluated in order (`GoBGP` chain semantics: permits
    /// accumulate modifications and continue; a deny terminates).
    pub policies: Vec<CompiledPolicy>,
    /// Prefix sets referenced by [`MatchExpr::PrefixInSet`].
    pub prefix_sets: Vec<Arc<PrefixSet>>,
    /// Community sets referenced by [`MatchExpr::CommunityInSet`].
    pub community_sets: Vec<Arc<CommunitySet>>,
    /// ASN sets referenced by [`MatchExpr::OriginAsInSet`] /
    /// [`MatchExpr::PeerAsInSet`].
    pub asn_sets: Vec<Arc<AsnSet>>,
    /// Named expression sets referenced by [`MatchExpr::AsPathMatchesSet`].
    pub as_path_sets: Vec<Arc<AsPathSet>>,
    /// Compiled regexes referenced by [`MatchExpr::AsPathMatches`].
    pub as_path_regexes: Vec<Arc<AsPathRegex>>,
    /// Source names of `prefix_sets` entries (same indexing), for
    /// explain rendering. `None` for sets the frontend had no name for
    /// (the TOML compiler; inline data). Participates in `PartialEq`
    /// like everything else here: renaming a set changes chain
    /// identity, which is honest — the rename is a config change.
    pub prefix_set_names: Vec<Option<String>>,
    /// Source names of `community_sets` entries (same indexing).
    pub community_set_names: Vec<Option<String>>,
    /// Source names of `asn_sets` entries (same indexing).
    pub asn_set_names: Vec<Option<String>>,
    /// Source names of `as_path_sets` entries (same indexing).
    pub as_path_set_names: Vec<Option<String>>,
    /// External dataset bindings referenced by
    /// [`MatchExpr::InDataset`] nodes, indexed by [`DatasetId`]
    /// (LAN-305). Unlike the set tables — which carry every definition
    /// in the source file — only datasets some guard actually
    /// references get a slot, so this table *is* the chain's dataset
    /// dependency list (the `requires_*`-style scoping input for
    /// swap-time refresh). Live slot equality is (name, kind), never
    /// content: a content swap does not change chain identity.
    pub datasets: Vec<DatasetSlot>,
    /// The local speaker's ASN, stamped at attach time by the config
    /// chain resolver — the value `.rpol` `prepend as self` resolves
    /// to (LAN-296, see [`crate::engine::PrependAs`]). Carried on the
    /// chain rather than the per-route context because it is
    /// config-constant (`[global] asn`) and rides with the policy into
    /// every evaluation path (live distribution, import, explain
    /// dry-runs) without per-site plumbing. `None` for chains compiled
    /// outside a daemon config (standalone `rbgp policy check`, unit
    /// tests) unless the harness provides one — `prepend as self` then
    /// fails closed. Participates in `PartialEq` like everything else:
    /// deterministic from config, so unchanged reloads still diff as
    /// no-ops.
    pub local_asn: Option<u32>,
}

impl CompiledChain {
    /// An empty chain (matches an empty `PolicyChain`: implicit permit).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            policies: Vec::new(),
            prefix_sets: Vec::new(),
            community_sets: Vec::new(),
            asn_sets: Vec::new(),
            as_path_sets: Vec::new(),
            as_path_set_names: Vec::new(),
            as_path_regexes: Vec::new(),
            prefix_set_names: Vec::new(),
            community_set_names: Vec::new(),
            asn_set_names: Vec::new(),
            datasets: Vec::new(),
            local_asn: None,
        }
    }

    /// Conservatively classify the disposition of a route whose selected
    /// validation dimension is exactly invalid. The walk follows policy and
    /// short-circuit order, but treats every unrelated predicate as unknown.
    /// `visits` is shared by callers that analyze a fleet snapshot.
    #[must_use]
    pub fn invalid_validation_disposition(
        &self,
        dimension: ValidationDimension,
        visits: &mut usize,
        visit_limit: usize,
    ) -> ValidationDisposition {
        let mut outcomes = OUTCOME_PERMIT;
        for policy in &self.policies {
            if outcomes & OUTCOME_PERMIT == 0 {
                break;
            }
            outcomes &= !OUTCOME_PERMIT;
            outcomes |= policy_outcomes(policy, dimension, visits, visit_limit);
        }
        match outcomes {
            OUTCOME_DENY => ValidationDisposition::Enforced,
            OUTCOME_PERMIT => ValidationDisposition::Unenforced,
            _ => ValidationDisposition::Unknown,
        }
    }

    /// Whether some guard probes the named external dataset (LAN-305)
    /// — the scoping predicate for swap-time refresh: a dataset
    /// content swap refreshes exactly the peers whose chains satisfy
    /// this, mirroring the RPKI/ASPA cache-update pattern.
    #[must_use]
    pub fn references_dataset(&self, name: &str) -> bool {
        self.datasets.iter().any(|slot| &*slot.name == name)
    }

    /// The datasets this chain's guards reference, in [`DatasetId`]
    /// order.
    pub fn referenced_datasets(&self) -> impl Iterator<Item = &DatasetSlot> {
        self.datasets.iter()
    }

    /// Whether every guard that probes `handle` reads only
    /// `route.prefix` or `route.origin-as`. A content swap of such a
    /// dataset can change this chain's verdict only for routes whose
    /// prefix or origin AS the two snapshots answer differently for
    /// ([`DatasetData::route_key_verdict_differs`]). Peer-ASN, binding,
    /// constant and community probes are not bounded that way.
    ///
    /// [`DatasetData::route_key_verdict_differs`]: crate::datasets::DatasetData::route_key_verdict_differs
    #[must_use]
    pub fn dataset_probed_by_route_keys_only(&self, handle: &Arc<DatasetHandle>) -> bool {
        let reads_handle = |id: &DatasetId| {
            self.datasets
                .get(id.0 as usize)
                .is_none_or(|slot| Arc::ptr_eq(&slot.handle, handle))
        };
        // A removal by dataset membership reads the route's communities.
        !self.any_term_node(&|term| {
            term.guard.any_node(&|expr| match expr {
                MatchExpr::InDataset { probe, id } => {
                    !matches!(probe, DatasetProbe::Prefix | DatasetProbe::OriginAs)
                        && reads_handle(id)
                }
                _ => false,
            }) || matches!(
                &term.action,
                TermAction::RemoveCommunitiesInSet {
                    set: CommunitySetRef::Dataset(id),
                    ..
                } if reads_handle(id)
            )
        })
    }

    /// The community set a removal scan reads, from `pinned` for a dataset.
    /// An unpinned slot or a snapshot of another kind is the fail-closed
    /// [`EvalErrorKind::DatasetUnpinned`](crate::eval::EvalErrorKind) rail.
    pub(crate) fn removal_set<'a>(
        &'a self,
        set: CommunitySetRef,
        pinned: &'a crate::eval::PinnedDatasets,
    ) -> Result<&'a CommunitySet, crate::eval::EvalErrorKind> {
        match set {
            CommunitySetRef::Set(id) => Ok(&self.community_sets[id.0 as usize]),
            CommunitySetRef::Dataset(id) => match pinned
                .get(id.0 as usize)
                .and_then(Option::as_ref)
                .map(|snapshot| &snapshot.data)
            {
                Some(crate::datasets::DatasetData::Community(set)) => Ok(set),
                _ => Err(crate::eval::EvalErrorKind::DatasetUnpinned),
            },
        }
    }

    /// Whether evaluating this chain needs the rendered `AS_PATH`
    /// string — true iff some guard contains a regex or regex-set
    /// probe ([`MatchExpr::AsPathLen`] uses
    /// the cheap ASN count instead and does not count here).
    #[must_use]
    pub fn requires_as_path_string(&self) -> bool {
        self.any_guard_node(&|expr| {
            matches!(
                expr,
                MatchExpr::AsPathMatches(_) | MatchExpr::AsPathMatchesSet(_)
            )
        })
    }

    /// Whether evaluating this chain depends on RPKI origin-validation
    /// state (any [`MatchExpr::RpkiIs`] node).
    #[must_use]
    pub fn requires_rpki_validation(&self) -> bool {
        self.any_guard_node(&|expr| matches!(expr, MatchExpr::RpkiIs(_)))
    }

    /// Whether evaluating this chain depends on ASPA path-validation
    /// state (any [`MatchExpr::AspaIs`] node).
    #[must_use]
    pub fn requires_aspa_validation(&self) -> bool {
        self.any_guard_node(&|expr| matches!(expr, MatchExpr::AspaIs(_)))
    }

    /// Whether evaluating this chain depends on any external validation
    /// cache (RPKI or ASPA).
    #[must_use]
    pub fn requires_validation_state(&self) -> bool {
        self.requires_rpki_validation() || self.requires_aspa_validation()
    }

    /// Whether evaluating this chain depends on the evaluation peer's
    /// identity (any [`MatchExpr::NeighborIn`] /
    /// [`MatchExpr::NeighborNe`] node — peer address,
    /// ASN, or peer-group matching — a strict-next-hop
    /// [`MatchExpr::NextHopEqPeer`] / [`MatchExpr::NextHopNePeer`]
    /// node, a [`MatchExpr::PeerAsInSet`] membership probe, a
    /// `peer.asn` operand inside a value expression — guard
    /// [`MatchExpr::ValueCmp`] or a computed `set` value, LAN-299 — or
    /// a peer-derived `prepend as peer` action, LAN-296 — the last is
    /// defense in depth: export attachment rejects it outright).
    /// Content-equal chains with
    /// such a guard can still yield peer-different verdicts, so
    /// update-group fingerprinting must not group peers that share one.
    /// `prepend as self` / `prepend as origin` are chain/route-context
    /// only and deliberately do NOT count here; arithmetic over route
    /// fields alone likewise never disqualifies grouping. Import
    /// chains are evaluated per-session and are unaffected by this
    /// flag.
    #[must_use]
    pub fn requires_peer_context(&self) -> bool {
        self.any_guard_node(&|expr| match expr {
            MatchExpr::NeighborIn(_)
            | MatchExpr::NeighborNe(_)
            | MatchExpr::NextHopEqPeer
            | MatchExpr::NextHopNePeer
            | MatchExpr::PeerAsInSet(_)
            | MatchExpr::Exists(OptionalField::PeerAsn)
            | MatchExpr::AddressInSet(AddressField::Peer, _)
            | MatchExpr::InDataset {
                probe: DatasetProbe::PeerAs | DatasetProbe::Address(AddressField::Peer),
                ..
            } => true,
            MatchExpr::ValueCmp(node) => node.lhs.reads_peer() || node.rhs.reads_peer(),
            _ => false,
        }) || self.peer_prepend_action().is_some()
            || self.any_action_value(&ValueExpr::reads_peer)
    }

    // Include eager `let` initializers even if nobody reads the binding.
    fn any_action_value(&self, reads: &impl Fn(&ValueExpr) -> bool) -> bool {
        self.any_term_node(&|term| match &term.action {
            TermAction::Bind { expr, .. } => reads(expr),
            TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
                [&mods.set_local_pref_computed, &mods.set_med_computed]
                    .into_iter()
                    .flatten()
                    .any(|expr| reads(expr))
            }
            _ => false,
        })
    }

    /// Whether evaluating this chain needs the typed `AS_PATH` on the
    /// route context — true iff some term (loop bodies included)
    /// iterates `route.as-path` (LAN-303, [`LoopSource::AsPath`]) or
    /// resolves `prepend as path-first` or reads `first` or `unique-len`.
    /// Construction sites that leave [`crate::engine::RouteContext::as_path`]
    /// `None` make such loops iterate zero times, so callers with a
    /// typed path in hand should always pass it.
    #[must_use]
    pub fn requires_as_path_asns(&self) -> bool {
        let reads = |value: &ValueExpr| {
            value.any_node(&|node| matches!(node, ValueExpr::Field(ValueField::AsPath(_))))
        };
        self.any_guard_node(&|expr| match expr {
            MatchExpr::AsPathInSet(..)
            | MatchExpr::Exists(OptionalField::AsPath(_))
            | MatchExpr::InDataset {
                probe: DatasetProbe::AsPath(_),
                ..
            } => true,
            MatchExpr::ValueCmp(node) => reads(&node.lhs) || reads(&node.rhs),
            _ => false,
        }) || self.any_action_value(&reads)
            || self.any_term_node(&|term| {
                matches!(
                    &term.action,
                    TermAction::ForEach(node) if node.source == LoopSource::AsPath
                )
            })
            || self.any_action_mods(&|mods| {
                mods.as_path_prepend.iter().any(|prepend| {
                    prepend.asn
                        == crate::engine::PrependAsn::Computed(crate::engine::PrependAs::PathFirst)
                })
            })
    }

    /// The first `prepend as peer` action in the chain, as the owning
    /// `(policy-name, term-name)` pair for diagnostics — `None` when
    /// the chain carries no peer-derived prepend.
    ///
    /// Direction legality (LAN-296): such an action is import-only. On
    /// an export chain it would prepend the *receiving* peer's own ASN
    /// — dropped by the receiver as an own-AS loop (RFC 4271 §9.1.2) —
    /// so the config chain resolver rejects export attachment using
    /// this probe (see [`crate::engine::PrependAs`] for the decision
    /// note and the FRR/BIRD comparison).
    #[must_use]
    pub fn peer_prepend_action(&self) -> Option<(Option<&str>, Option<&str>)> {
        use crate::engine::PrependAs;
        let carries_peer_prepend = |term: &Term| {
            let (TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods)) =
                &term.action
            else {
                return false;
            };
            mods.as_path_prepend.iter().any(|prepend| {
                prepend.asn == crate::engine::PrependAsn::Computed(PrependAs::PeerAs)
            })
        };
        for policy in &self.policies {
            for term in &policy.terms {
                // Attribute a hit inside a loop body to the enclosing
                // top-level term — that is the name explain and the
                // attach-time rejection render.
                if term.any_term(&carries_peer_prepend) {
                    return Some((policy.name.as_deref(), term.name.as_deref()));
                }
            }
        }
        None
    }

    /// The first `(policy, term)` whose `set next-hop` can execute for a
    /// route of `family`, including inside loop bodies. A term counts unless
    /// its guard provably never matches that family: only `route.family` and
    /// EVPN route-type predicates, combined through `and`/`or`/`not`, are
    /// analysed, and anything the analysis cannot prove counts.
    #[must_use]
    pub fn set_next_hop_reaching(
        &self,
        family: RouteFamily,
    ) -> Option<(Option<&str>, Option<&str>)> {
        self.set_next_hop_reaching_matching(family, |_| true)
    }

    /// Like [`Self::set_next_hop_reaching`], restricted to `set next-hop self`.
    #[must_use]
    pub fn set_next_hop_self_reaching(
        &self,
        family: RouteFamily,
    ) -> Option<(Option<&str>, Option<&str>)> {
        self.set_next_hop_reaching_matching(family, |action| {
            matches!(action, crate::engine::NextHopAction::Self_)
        })
    }

    pub(crate) fn set_next_hop_reaching_matching(
        &self,
        family: RouteFamily,
        matches_action: impl Fn(&crate::engine::NextHopAction) -> bool,
    ) -> Option<(Option<&str>, Option<&str>)> {
        fn reaches(
            term: &Term,
            family: RouteFamily,
            matches_action: &impl Fn(&crate::engine::NextHopAction) -> bool,
        ) -> bool {
            if guard_excludes_family(&term.guard, family) {
                return false;
            }
            match &term.action {
                TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
                    mods.set_next_hop.as_ref().is_some_and(matches_action)
                }
                TermAction::ForEach(node) => node
                    .body
                    .iter()
                    .any(|body| reaches(body, family, matches_action)),
                _ => false,
            }
        }
        self.policies.iter().find_map(|policy| {
            policy
                .terms
                .iter()
                .find(|term| reaches(term, family, &matches_action))
                .map(|term| (policy.name.as_deref(), term.name.as_deref()))
        })
    }

    /// Does any term across all policies — recursing into
    /// [`TermAction::ForEach`] bodies (LAN-303) — satisfy `pred`?
    fn any_term_node(&self, pred: &impl Fn(&Term) -> bool) -> bool {
        self.policies
            .iter()
            .flat_map(|policy| policy.terms.iter())
            .any(|term| term.any_term(pred))
    }

    /// Does any guard node across all policies satisfy `pred`?
    fn any_guard_node(&self, pred: &impl Fn(&MatchExpr) -> bool) -> bool {
        self.any_term_node(&|term| term.guard.any_node(pred))
    }

    /// Do any term's action modifications (Permit or Continue) across
    /// all policies satisfy `pred`?
    fn any_action_mods(&self, pred: &impl Fn(&RouteModifications) -> bool) -> bool {
        self.any_term_node(&|term| match &term.action {
            TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
                pred(mods)
            }
            _ => false,
        })
    }
}

/// Does `guard` never match a route of `family`? Only family and EVPN
/// route-type predicates (and their `and`/`or`/`not` combinations) are
/// analysed; any other predicate is unknown, so the answer is `false`.
fn guard_excludes_family(guard: &MatchExpr, family: RouteFamily) -> bool {
    match guard {
        MatchExpr::FamilyIs(other) => *other != family,
        MatchExpr::FamilyNe(other) => *other == family,
        // Only an EVPN NLRI carries an EVPN route type.
        MatchExpr::EvpnRouteTypeIs(_) | MatchExpr::EvpnRouteTypeNe(_) => {
            family != RouteFamily::Evpn
        }
        MatchExpr::And(children) => children.iter().any(|g| guard_excludes_family(g, family)),
        MatchExpr::Or(children) => children.iter().all(|g| guard_excludes_family(g, family)),
        MatchExpr::Not(inner) => guard_matches_family(inner, family),
        _ => false,
    }
}

/// Does `guard` match every route of `family`? The dual of
/// [`guard_excludes_family`], needed for `not`/`else` branches. Assumes
/// a typed family, which every live evaluation context carries.
fn guard_matches_family(guard: &MatchExpr, family: RouteFamily) -> bool {
    match guard {
        MatchExpr::True => true,
        MatchExpr::FamilyIs(other) => *other == family,
        MatchExpr::FamilyNe(other) => *other != family,
        MatchExpr::And(children) => children.iter().all(|g| guard_matches_family(g, family)),
        MatchExpr::Or(children) => children.iter().any(|g| guard_matches_family(g, family)),
        MatchExpr::Not(inner) => guard_excludes_family(inner, family),
        _ => false,
    }
}

/// Validation axis selected by the posture analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationDimension {
    /// RPKI origin validation.
    Rpki,
    /// ASPA path validation.
    Aspa,
}

/// Proven disposition of an invalid route under a compiled import chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationDisposition {
    /// Every reachable evaluation rejects the route cleanly.
    Enforced,
    /// Every reachable evaluation permits the route cleanly.
    Unenforced,
    /// The disposition depends on unrelated input or a reachable error path.
    Unknown,
}

const TRUTH_FALSE: u8 = 1;
const TRUTH_TRUE: u8 = 2;
const TRUTH_FAULT: u8 = 4;
const OUTCOME_PERMIT: u8 = 1;
const OUTCOME_DENY: u8 = 2;
const OUTCOME_FAULT: u8 = 4;

fn consume_visit(visits: &mut usize, limit: usize) -> bool {
    if *visits >= limit {
        false
    } else {
        *visits += 1;
        true
    }
}

fn guard_truth(
    guard: &MatchExpr,
    dimension: ValidationDimension,
    visits: &mut usize,
    limit: usize,
) -> u8 {
    if !consume_visit(visits, limit) {
        return TRUTH_FAULT;
    }
    match guard {
        MatchExpr::True => TRUTH_TRUE,
        MatchExpr::RpkiIs(value) if dimension == ValidationDimension::Rpki => {
            if *value == RpkiValidation::Invalid {
                TRUTH_TRUE
            } else {
                TRUTH_FALSE
            }
        }
        MatchExpr::AspaIs(value) if dimension == ValidationDimension::Aspa => {
            if *value == AspaValidation::Invalid {
                TRUTH_TRUE
            } else {
                TRUTH_FALSE
            }
        }
        MatchExpr::And(children) => {
            let mut states = TRUTH_TRUE;
            for child in children {
                if states & TRUTH_TRUE == 0 {
                    break;
                }
                let child_truth = guard_truth(child, dimension, visits, limit);
                let mut next = states & (TRUTH_FALSE | TRUTH_FAULT);
                if states & TRUTH_TRUE != 0 {
                    next |= child_truth;
                }
                states = next;
            }
            states
        }
        MatchExpr::Or(children) => {
            let mut states = TRUTH_FALSE;
            for child in children {
                if states & TRUTH_FALSE == 0 {
                    break;
                }
                let child_truth = guard_truth(child, dimension, visits, limit);
                let mut next = states & (TRUTH_TRUE | TRUTH_FAULT);
                if states & TRUTH_FALSE != 0 {
                    next |= child_truth;
                }
                states = next;
            }
            states
        }
        MatchExpr::Not(inner) => {
            let states = guard_truth(inner, dimension, visits, limit);
            (if states & TRUTH_FALSE != 0 {
                TRUTH_TRUE
            } else {
                0
            }) | (if states & TRUTH_TRUE != 0 {
                TRUTH_FALSE
            } else {
                0
            }) | (states & TRUTH_FAULT)
        }
        MatchExpr::ValueCmp(_) => TRUTH_FALSE | TRUTH_TRUE | TRUTH_FAULT,
        _ => TRUTH_FALSE | TRUTH_TRUE,
    }
}

fn clean_modifications(modifications: &RouteModifications) -> bool {
    modifications
        .as_path_prepend
        .iter()
        .all(|prepend| matches!(prepend.asn, crate::engine::PrependAsn::Asn(_)))
        && modifications.set_local_pref_computed.is_none()
        && modifications.set_med_computed.is_none()
}

fn policy_outcomes(
    policy: &CompiledPolicy,
    dimension: ValidationDimension,
    visits: &mut usize,
    limit: usize,
) -> u8 {
    if !consume_visit(visits, limit) {
        return OUTCOME_FAULT;
    }
    let mut pending = true;
    let mut outcomes = 0;
    for term in &policy.terms {
        if !pending {
            break;
        }
        let truth = guard_truth(&term.guard, dimension, visits, limit);
        outcomes |= if truth & TRUTH_FAULT != 0 {
            OUTCOME_FAULT
        } else {
            0
        };
        let false_reachable = truth & TRUTH_FALSE != 0;
        if truth & TRUTH_TRUE != 0 {
            if consume_visit(visits, limit) {
                match &term.action {
                    TermAction::Deny => outcomes |= OUTCOME_DENY,
                    TermAction::Permit(mods) | TermAction::Done(mods)
                        if clean_modifications(mods) =>
                    {
                        outcomes |= OUTCOME_PERMIT;
                    }
                    TermAction::Continue(mods) if clean_modifications(mods) => {}
                    _ => outcomes |= OUTCOME_FAULT,
                }
            } else {
                outcomes |= OUTCOME_FAULT;
            }
        }
        pending = false_reachable
            || (truth & TRUTH_TRUE != 0
                && matches!(&term.action, TermAction::Continue(mods) if clean_modifications(mods)));
    }
    if pending {
        outcomes |= match policy.default_action {
            PolicyAction::Permit => OUTCOME_PERMIT,
            PolicyAction::Deny => OUTCOME_DENY,
        };
    }
    outcomes
}

#[cfg(test)]
mod action_view_tests {
    use super::*;

    #[test]
    fn decision_and_loop_action_views_preserve_payloads() {
        let permit_mods = RouteModifications {
            set_local_pref: Some(200),
            ..RouteModifications::default()
        };
        let permit = TermAction::Permit(permit_mods);
        let TermActionView::Permit(mods) = permit.view() else {
            panic!("permit view changed variant");
        };
        assert_eq!(mods.set_local_pref, Some(200));

        let continue_mods = RouteModifications {
            set_med: Some(50),
            ..RouteModifications::default()
        };
        let continued = TermAction::Continue(continue_mods);
        let TermActionView::Continue(mods) = continued.view() else {
            panic!("continue view changed variant");
        };
        assert_eq!(mods.set_med, Some(50));

        assert_eq!(TermAction::Deny.view(), TermActionView::Deny);
        assert_eq!(TermAction::Break.view(), TermActionView::Break);
        assert_eq!(
            TermAction::ContinueLoop.view(),
            TermActionView::ContinueLoop
        );

        let loop_action = TermAction::ForEach(Box::new(ForEachNode {
            source: LoopSource::Communities,
            slot: 7,
            var: "community".into(),
            body: vec![Term {
                name: Some("stop".to_string()),
                guard: MatchExpr::True,
                action: TermAction::Break,
            }],
        }));
        let TermActionView::ForEach(node) = loop_action.view() else {
            panic!("for-each view changed variant");
        };
        assert_eq!(node.source, LoopSource::Communities);
        assert_eq!(node.slot, 7);
        assert_eq!(node.var.as_ref(), "community");
        assert!(matches!(node.body[0].action, TermAction::Break));
    }

    #[test]
    fn bound_action_views_preserve_every_field() {
        let bind = TermAction::Bind {
            slot: 3,
            name: "peer".into(),
            expr: ValueExpr::Const(65_001),
        };
        let TermActionView::Bind { slot, name, expr } = bind.view() else {
            panic!("bind view changed variant");
        };
        assert_eq!(slot, 3);
        assert_eq!(name, "peer");
        assert_eq!(expr, &ValueExpr::Const(65_001));

        let community = TermAction::CommunityVar {
            add: false,
            slot: 5,
            name: "tag".into(),
        };
        let TermActionView::CommunityVar { add, slot, name } = community.view() else {
            panic!("community-variable view changed variant");
        };
        assert!(!add);
        assert_eq!(slot, 5);
        assert_eq!(name, "tag");

        let remove = TermAction::RemoveLargeCommunityAdmin {
            global_admin: 4_200_000_001,
        };
        let TermActionView::RemoveLargeCommunityAdmin { global_admin } = remove.view() else {
            panic!("large-community removal view changed variant");
        };
        assert_eq!(global_admin, 4_200_000_001);
    }
}

#[cfg(test)]
mod validation_posture_tests {
    use super::*;

    fn policy(terms: Vec<(MatchExpr, TermAction)>, default_action: PolicyAction) -> CompiledPolicy {
        CompiledPolicy {
            name: None,
            terms: terms
                .into_iter()
                .map(|(guard, action)| Term {
                    name: None,
                    guard,
                    action,
                })
                .collect(),
            default_action,
            source: PolicySource::Toml,
            prepend_bound: 0,
            static_loop_iterations: 0,
        }
    }

    fn disposition(
        policies: Vec<CompiledPolicy>,
        dimension: ValidationDimension,
    ) -> ValidationDisposition {
        let mut chain = CompiledChain::empty();
        chain.policies = policies;
        chain.invalid_validation_disposition(dimension, &mut 0, 100_000)
    }

    #[test]
    fn validation_posture_handles_decisions_defaults_and_continuation() {
        let deny = policy(
            vec![(MatchExpr::True, TermAction::Deny)],
            PolicyAction::Permit,
        );
        let permit = policy(
            vec![(
                MatchExpr::True,
                TermAction::Permit(RouteModifications::default()),
            )],
            PolicyAction::Deny,
        );
        assert_eq!(
            disposition(vec![deny.clone()], ValidationDimension::Rpki),
            ValidationDisposition::Enforced
        );
        assert_eq!(
            disposition(vec![permit.clone()], ValidationDimension::Rpki),
            ValidationDisposition::Unenforced
        );
        assert_eq!(
            disposition(vec![permit, deny], ValidationDimension::Rpki),
            ValidationDisposition::Enforced
        );
        assert_eq!(
            disposition(
                vec![policy(Vec::new(), PolicyAction::Deny)],
                ValidationDimension::Rpki
            ),
            ValidationDisposition::Enforced
        );
        assert_eq!(
            disposition(
                vec![policy(
                    vec![
                        (
                            MatchExpr::RpkiIs(RpkiValidation::Invalid),
                            TermAction::Continue(RouteModifications::default()),
                        ),
                        (MatchExpr::True, TermAction::Deny),
                    ],
                    PolicyAction::Permit,
                )],
                ValidationDimension::Rpki,
            ),
            ValidationDisposition::Enforced
        );
    }

    #[test]
    fn validation_posture_keeps_axes_independent_and_short_circuits() {
        let exact = policy(
            vec![(MatchExpr::RpkiIs(RpkiValidation::Invalid), TermAction::Deny)],
            PolicyAction::Permit,
        );
        assert_eq!(
            disposition(vec![exact.clone()], ValidationDimension::Rpki),
            ValidationDisposition::Enforced
        );
        assert_eq!(
            disposition(vec![exact], ValidationDimension::Aspa),
            ValidationDisposition::Unknown
        );
        let wrong = policy(
            vec![(MatchExpr::RpkiIs(RpkiValidation::Valid), TermAction::Deny)],
            PolicyAction::Permit,
        );
        assert_eq!(
            disposition(vec![wrong], ValidationDimension::Rpki),
            ValidationDisposition::Unenforced
        );
        let fault = MatchExpr::ValueCmp(Box::new(ValueCmpNode {
            op: ValueCmpOp::Eq,
            lhs: ValueExpr::Field(ValueField::OriginAs),
            rhs: ValueExpr::Const(1),
        }));
        let lazy_or = policy(
            vec![(
                MatchExpr::Or(vec![
                    MatchExpr::RpkiIs(RpkiValidation::Invalid),
                    fault.clone(),
                ]),
                TermAction::Deny,
            )],
            PolicyAction::Permit,
        );
        assert_eq!(
            disposition(vec![lazy_or], ValidationDimension::Rpki),
            ValidationDisposition::Enforced
        );
        let lazy_not_and = policy(
            vec![(
                MatchExpr::Not(Box::new(MatchExpr::And(vec![
                    MatchExpr::RpkiIs(RpkiValidation::Valid),
                    fault,
                ]))),
                TermAction::Deny,
            )],
            PolicyAction::Permit,
        );
        assert_eq!(
            disposition(vec![lazy_not_and], ValidationDimension::Rpki),
            ValidationDisposition::Enforced
        );
    }

    #[test]
    fn validation_posture_is_unknown_for_reachable_data_errors_and_loops() {
        let dataset = policy(
            vec![(
                MatchExpr::InDataset {
                    probe: DatasetProbe::Prefix,
                    id: DatasetId(0),
                },
                TermAction::Deny,
            )],
            PolicyAction::Permit,
        );
        assert_eq!(
            disposition(vec![dataset], ValidationDimension::Rpki),
            ValidationDisposition::Unknown
        );

        let reachable_error = policy(
            vec![(
                MatchExpr::True,
                TermAction::Bind {
                    slot: 0,
                    name: "value".into(),
                    expr: ValueExpr::Const(1),
                },
            )],
            PolicyAction::Deny,
        );
        let reachable_loop = policy(
            vec![(
                MatchExpr::True,
                TermAction::ForEach(Box::new(ForEachNode {
                    source: LoopSource::Communities,
                    slot: 0,
                    var: "community".into(),
                    body: Vec::new(),
                })),
            )],
            PolicyAction::Deny,
        );
        for candidate in [reachable_error, reachable_loop] {
            assert_eq!(
                disposition(vec![candidate], ValidationDimension::Rpki),
                ValidationDisposition::Unknown
            );
        }

        let unreachable_error = policy(
            vec![
                (MatchExpr::True, TermAction::Deny),
                (
                    MatchExpr::True,
                    TermAction::Bind {
                        slot: 0,
                        name: "unreachable".into(),
                        expr: ValueExpr::Const(1),
                    },
                ),
            ],
            PolicyAction::Permit,
        );
        assert_eq!(
            disposition(vec![unreachable_error], ValidationDimension::Rpki),
            ValidationDisposition::Enforced
        );

        let mut chain = CompiledChain::empty();
        chain.policies.push(policy(Vec::new(), PolicyAction::Deny));
        assert_eq!(
            chain.invalid_validation_disposition(ValidationDimension::Rpki, &mut 0, 0),
            ValidationDisposition::Unknown
        );
    }

    #[test]
    fn ir_helper_queries_and_renderers_cover_exact_edges() {
        use crate::datasets::{DatasetData, DatasetHandle, DatasetKind};
        use crate::sets::AsnSet;

        for (reference, expected) in [
            (CommunitySetRef::Set(SetId(3)), Some(SetId(3))),
            (CommunitySetRef::Dataset(DatasetId(1)), None),
        ] {
            assert_eq!(reference.source_set(), expected);
        }

        let attributes = CommunityAttributes {
            standard: true,
            extended: true,
            large: true,
        };
        assert_eq!(
            attributes.render(),
            "remove community *; remove ext-community *; remove large-community *:*:*"
        );
        assert_eq!(
            CommunityAttributes {
                standard: false,
                extended: false,
                large: false,
            }
            .render(),
            ""
        );

        let slot = DatasetSlot {
            name: "asns".into(),
            kind: DatasetKind::Asn,
            handle: Arc::new(DatasetHandle::new(
                "asns",
                DatasetKind::Asn,
                DatasetData::Asn(AsnSet::new([64500])),
            )),
        };
        let mut chain = CompiledChain::empty();
        chain.datasets.push(slot);
        let names: Vec<_> = chain
            .referenced_datasets()
            .map(|slot| slot.name.to_string())
            .collect();
        assert_eq!(names, ["asns"]);

        let mut reach = CompiledChain::empty();
        reach.policies.push(CompiledPolicy {
            name: Some(Arc::from("loop")),
            terms: vec![Term {
                name: Some("outer".to_string()),
                guard: MatchExpr::True,
                action: TermAction::ForEach(Box::new(ForEachNode {
                    source: LoopSource::Communities,
                    slot: 0,
                    var: "c".into(),
                    body: vec![Term {
                        name: None,
                        guard: MatchExpr::True,
                        action: TermAction::Permit(RouteModifications {
                            set_next_hop: Some(crate::engine::NextHopAction::Self_),
                            ..RouteModifications::default()
                        }),
                    }],
                })),
            }],
            default_action: PolicyAction::Deny,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        });
        assert_eq!(
            reach.set_next_hop_reaching(RouteFamily::Ipv4Unicast),
            Some((Some("loop"), Some("outer")))
        );

        assert!(guard_matches_family(
            &MatchExpr::And(vec![
                MatchExpr::True,
                MatchExpr::FamilyIs(RouteFamily::Ipv4Unicast)
            ]),
            RouteFamily::Ipv4Unicast
        ));
        let mut visits = 0;
        assert!(consume_visit(&mut visits, 1));
        assert!(!consume_visit(&mut visits, 1));
        assert_eq!(visits, 1);

        let mut deny_first = CompiledChain::empty();
        deny_first.policies.push(policy(
            vec![(MatchExpr::True, TermAction::Deny)],
            PolicyAction::Permit,
        ));
        deny_first.policies.push(policy(
            vec![(
                MatchExpr::True,
                TermAction::Permit(RouteModifications::default()),
            )],
            PolicyAction::Deny,
        ));
        assert_eq!(
            deny_first.invalid_validation_disposition(ValidationDimension::Rpki, &mut 0, 100),
            ValidationDisposition::Enforced
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive validation truth-table matrix"
    )]
    fn validation_truth_tables_preserve_faults_and_budget_edges() {
        let all = TRUTH_FALSE | TRUTH_TRUE | TRUTH_FAULT;
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                    op: ValueCmpOp::Eq,
                    lhs: ValueExpr::Const(1),
                    rhs: ValueExpr::Const(1),
                })),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            all
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::AspaIs(AspaValidation::Invalid),
                ValidationDimension::Aspa,
                &mut visits,
                100
            ),
            TRUTH_TRUE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::AspaIs(AspaValidation::Valid),
                ValidationDimension::Aspa,
                &mut visits,
                100
            ),
            TRUTH_FALSE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::AspaIs(AspaValidation::Invalid),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_FALSE | TRUTH_TRUE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::RpkiIs(RpkiValidation::Invalid),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_TRUE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::RpkiIs(RpkiValidation::Valid),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_FALSE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::RpkiIs(RpkiValidation::Invalid),
                ValidationDimension::Aspa,
                &mut visits,
                100
            ),
            TRUTH_FALSE | TRUTH_TRUE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::Not(Box::new(MatchExpr::True)),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_FALSE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::Not(Box::new(MatchExpr::Not(Box::new(MatchExpr::True)))),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_TRUE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::Not(Box::new(MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                    op: ValueCmpOp::Eq,
                    lhs: ValueExpr::Const(1),
                    rhs: ValueExpr::Const(1),
                })))),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            all
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::And(vec![
                    MatchExpr::True,
                    MatchExpr::Not(Box::new(MatchExpr::True)),
                ]),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_FALSE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::And(vec![
                    MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                        op: ValueCmpOp::Eq,
                        lhs: ValueExpr::Const(1),
                        rhs: ValueExpr::Const(1),
                    })),
                    MatchExpr::True,
                ]),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            all
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::Or(vec![
                    MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                        op: ValueCmpOp::Eq,
                        lhs: ValueExpr::Const(1),
                        rhs: ValueExpr::Const(1),
                    })),
                    MatchExpr::Not(Box::new(MatchExpr::True)),
                ]),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            all
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::And(vec![
                    MatchExpr::Not(Box::new(MatchExpr::True)),
                    MatchExpr::True,
                ]),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_FALSE
        );
        assert_eq!(visits, 3);
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::Or(vec![
                    MatchExpr::True,
                    MatchExpr::Not(Box::new(MatchExpr::True)),
                ]),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_TRUE
        );
        assert_eq!(visits, 2);
        let mut visits = 0;
        assert_eq!(
            guard_truth(
                &MatchExpr::CommunityContains(CommunityMatch::Standard { value: 1 }),
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            TRUTH_FALSE | TRUTH_TRUE
        );
        let mut visits = 0;
        assert_eq!(
            guard_truth(&MatchExpr::True, ValidationDimension::Rpki, &mut visits, 0),
            TRUTH_FAULT
        );
    }

    #[test]
    fn validation_outcomes_reject_computed_modifications_and_fault_budgets() {
        let computed_local_pref = RouteModifications {
            set_local_pref_computed: Some(Arc::new(ValueExpr::Const(100))),
            ..RouteModifications::default()
        };
        let computed_med = RouteModifications {
            set_med_computed: Some(Arc::new(ValueExpr::Const(10))),
            ..RouteModifications::default()
        };
        let computed_prepend = RouteModifications {
            as_path_prepend: vec![crate::engine::AsPathPrepend {
                asn: crate::engine::PrependAsn::Computed(crate::engine::PrependAs::PathFirst),
                count: 1,
            }],
            ..RouteModifications::default()
        };
        assert!(clean_modifications(&RouteModifications::default()));
        assert!(!clean_modifications(&computed_local_pref));
        assert!(!clean_modifications(&computed_med));
        assert!(!clean_modifications(&computed_prepend));

        for action in [
            TermAction::Permit(computed_local_pref.clone()),
            TermAction::Done(computed_local_pref.clone()),
            TermAction::Continue(computed_med.clone()),
            TermAction::Continue(computed_prepend.clone()),
        ] {
            let candidate = policy(vec![(MatchExpr::True, action)], PolicyAction::Deny);
            let mut visits = 0;
            assert!(
                policy_outcomes(&candidate, ValidationDimension::Rpki, &mut visits, 100)
                    & OUTCOME_FAULT
                    != 0
            );
        }
        for action in [
            TermAction::Permit(RouteModifications::default()),
            TermAction::Done(RouteModifications::default()),
            TermAction::Continue(RouteModifications::default()),
        ] {
            let candidate = policy(vec![(MatchExpr::True, action)], PolicyAction::Deny);
            let mut visits = 0;
            let outcomes = policy_outcomes(&candidate, ValidationDimension::Rpki, &mut visits, 100);
            assert_ne!(outcomes & OUTCOME_FAULT, OUTCOME_FAULT);
            assert!(outcomes & (OUTCOME_PERMIT | OUTCOME_DENY) != 0);
        }

        let value_cmp = MatchExpr::ValueCmp(Box::new(ValueCmpNode {
            op: ValueCmpOp::Eq,
            lhs: ValueExpr::Const(1),
            rhs: ValueExpr::Const(1),
        }));
        let fault_policy = policy(vec![(value_cmp, TermAction::Deny)], PolicyAction::Deny);
        let mut visits = 0;
        assert!(
            policy_outcomes(&fault_policy, ValidationDimension::Rpki, &mut visits, 100)
                & OUTCOME_FAULT
                != 0
        );
        let permit_policy = policy(
            vec![(
                MatchExpr::True,
                TermAction::Permit(RouteModifications::default()),
            )],
            PolicyAction::Deny,
        );
        let mut visits = 0;
        assert_eq!(
            policy_outcomes(&permit_policy, ValidationDimension::Rpki, &mut visits, 2)
                & OUTCOME_FAULT,
            OUTCOME_FAULT
        );
        let continue_policy = policy(
            vec![(
                MatchExpr::True,
                TermAction::Continue(RouteModifications::default()),
            )],
            PolicyAction::Deny,
        );
        let mut visits = 0;
        assert_eq!(
            policy_outcomes(
                &continue_policy,
                ValidationDimension::Rpki,
                &mut visits,
                100
            ),
            OUTCOME_DENY
        );
    }
}
