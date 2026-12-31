//! The `.rpol` typechecker: name resolution, per-field operator/type
//! rules, parameter scoping, `apply` DAG validation, and did-you-mean
//! suggestions. Runs on the full AST even after parse errors, so one
//! `check` reports as much as possible.
//!
//! The type universe is fixed (ADR-0096 Decision 4): bool (guards),
//! u32 (`local-pref`, `med`, `as-path.len`, `peer.asn`,
//! `evpn-route-type`, parameters), prefix, the three community kinds,
//! as-path, the `rpki`/`aspa`/`route-type` enums, IP addresses, and
//! strings (regexes, peer groups). Inference is trivial by design —
//! every field has a known type and every operator a fixed signature.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::datasets::{DatasetKind, MAX_UNIT_DATASETS};
use crate::engine::AsPathRegex;
use crate::eval::{MAX_EVAL_COST, MAX_LOOP_ITERATIONS, clamp};
use crate::ir::{ArithOp, AsPathField, ValueField};

use super::ast::{
    ActionStmt, AsnSetDef, CallArg, CallStmt, CmpOp, CommunityArg, CommunityKind, CommunitySetDef,
    DatasetDecl, DatasetEntryAst, Expr, FieldPath, FieldRoot, FnDef, ForSource, ForStmt, IfStmt,
    NextHopArg, ParamType, PolicyDef, PrependAsArg, Rhs, RouteField, SourceFile, Stmt, U32Arg,
    ValueExprAst,
};
use super::diag::{Diagnostic, DiagnosticCode, MAX_DIAGNOSTICS, Span, Spanned, closest};

/// A resolved route/peer context field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Field {
    Prefix,
    Communities,
    LargeCommunities,
    ExtCommunities,
    /// `route.any-community`: the kind-agnostic community probe, valid
    /// only on the left of `in` (LAN-2794).
    AnyCommunity,
    AsPath,
    AsPathLen,
    PathScalar(AsPathField),
    CommunitiesLen,
    LargeCommunitiesLen,
    ExtCommunitiesLen,
    OriginAs,
    LocalPref,
    Med,
    NextHop,
    Rpki,
    Aspa,
    RouteType,
    EvpnRouteType,
    Family,
    PeerAddress,
    PeerAsn,
    PeerGroup,
}

const ROUTE_FIELDS: &[(&str, Field)] = &[
    ("prefix", Field::Prefix),
    ("communities", Field::Communities),
    ("large-communities", Field::LargeCommunities),
    ("ext-communities", Field::ExtCommunities),
    ("any-community", Field::AnyCommunity),
    ("as-path", Field::AsPath),
    ("origin-as", Field::OriginAs),
    ("local-pref", Field::LocalPref),
    ("med", Field::Med),
    ("next-hop", Field::NextHop),
    ("rpki", Field::Rpki),
    ("aspa", Field::Aspa),
    ("route-type", Field::RouteType),
    ("evpn-route-type", Field::EvpnRouteType),
    ("family", Field::Family),
];

const PEER_FIELDS: &[(&str, Field)] = &[
    ("address", Field::PeerAddress),
    ("asn", Field::PeerAsn),
    ("group", Field::PeerGroup),
];

/// Maximum `apply` composition depth (LAN-290). The DAG check rules
/// out recursion, but a linear chain of applies still nests: lowering
/// inlines each `apply` recursively, and every level embeds the
/// applied policy's predicate at least twice (once positive, once
/// negated for the default-permit arm), so inlined size doubles per
/// level and useful compositions are intrinsically shallow — 8 already
/// allows a 256× multiplier, generous for human-written policy stacks
/// (typical depth 2–3). rpol files arrive via SIGHUP overlay at
/// runtime, so an unbounded chain is a config-triggered stack overflow
/// in the lowering recursion.
const MAX_APPLY_DEPTH: u32 = 8;

/// Maximum IR guard nodes one policy may expand to through `apply`
/// inlining (LAN-290). `apply(p)` inlines `p`'s decision as a
/// predicate at every use site (quadratic in `p`'s decision-term
/// count — see `lower::accept_predicate`), so a wide apply DAG
/// multiplies nodes exponentially even within the depth limit. Bounds
/// compile-time work and compiled-chain memory; a typical
/// human-written guard is under ten nodes.
const MAX_APPLY_EXPANSION: u64 = 100_000;

// `MAX_EVAL_COST` (ADR-0103 Decision 3) lives in `crate::eval` so the
// compile-time cost DP and the runtime fuel initializer can never
// disagree; it is enforced here in the same Kahn-ordered DP as the
// apply bounds. Every guard node, value operator/builtin (LAN-299),
// and loop iteration × body step (LAN-303, multiplicative — nested
// loops multiply) counts; a policy whose bound exceeds it is rejected
// with a diagnostic naming the policy.

/// Maximum `for`-loop nesting depth (LAN-303) — the apply-depth
/// precedent: composition bounds are small because each level
/// multiplies. Deeper nests are almost always a modeling error, and
/// the cost DP would reject most of them anyway.
const MAX_LOOP_DEPTH: u32 = 4;

/// Maximum `if` nesting depth: an `if` inside an `if` body, up to this
/// many levels, the loop precedent. An `else if` chain is one level, at
/// any length. Each level conjoins one more guard into every IR term it
/// lowers to, and the cost DP charges every re-evaluated guard.
const MAX_IF_DEPTH: u32 = 4;

/// The value-expression builtins (LAN-299) and their arities.
const VALUE_BUILTINS: &[(&str, usize)] = &[("min", 2), ("max", 2), ("clamp", 3)];

/// Maximum function call-graph depth (LAN-304, ADR-0103 Decision 3):
/// calls fully inline at lowering, so — exactly like `apply` — every
/// level of the call chain multiplies the inlined shape, and useful
/// compositions are intrinsically shallow. Enforced in the same
/// Kahn-ordered DP as the apply bounds, before lowering runs; the
/// lowering recursion trusts it.
const MAX_CALL_DEPTH: u32 = 8;

/// One function's inlining budget entry (LAN-304), computed by
/// [`Checker::check_fn_graph`] in Kahn (callee-first) order so every
/// entry is exact for the fully-inlined shape:
///
/// - `depth`: call-graph depth (a leaf is 1) — bounded by
///   [`MAX_CALL_DEPTH`].
/// - `cost`: worst-case evaluation steps / IR nodes one call site
///   expands to, excluding the argument expressions (those are charged
///   at the call site): one `Bind` term per parameter, each body
///   `let`'s bind + initializer, and the result bind + expression.
/// - `slots`: caller-frame slots one call site consumes — parameters +
///   body lets + the result slot + every nested call's slots. Mirrors
///   the lowerer's monotonic allocation exactly (nested-call binds
///   inside argument expressions are charged by the caller's
///   `call_slots` walk, not here).
struct FnCost {
    depth: u32,
    cost: u64,
    slots: u64,
}

/// Maximum `let` bindings per lexical scope (LAN-302, ADR-0103
/// Decision 3). A scope is one term, loop, or `if`/`else` body. Sibling
/// scopes reuse slots, and every binding live along one path shares the
/// fixed `crate::eval::LOCAL_FRAME_SLOTS` frame, which
/// `declare_binding` and the per-term high-water check enforce, so
/// deeper nesting never grows the frame at runtime.
const MAX_LOCALS: usize = 64;

/// Name-resolution scope for one policy body (LAN-302): the declared
/// parameters plus the `let` bindings currently visible, in
/// declaration order. Lookup is by reverse scan, so the innermost
/// declaration wins — deterministic shadowing of outer bindings and
/// of parameters. Bindings are visible only in **value positions**
/// (comparison operands, `set local-pref`/`set med` expressions);
/// position-typed identifiers — enum members, `origin` in
/// `prepend as`, builtin call names — resolve exactly as before, the
/// same per-position rule that lets a parameter named `origin` keep
/// its meaning (LAN-296).
struct Scope<'a> {
    params: Vec<&'a str>,
    /// The policy's parameters of a type other than `u32`, which resolve
    /// only in positions of their own type.
    typed: Vec<(&'a str, ParamType)>,
    /// `let` and loop bindings in scope, with the type each carries
    /// (LAN-2794): a binding takes its initializer's or source's type.
    lets: Vec<(String, ValueType, bool)>,
    /// False inside a function body (LAN-304): functions are closed
    /// over nothing — `route.`/`peer.` field reads are rejected there;
    /// every input arrives as a parameter, which keeps the
    /// `requires_*` analyses call-site-local and memoization trivial.
    fields_allowed: bool,
}

impl Scope<'_> {
    fn is_param(&self, name: &str) -> bool {
        self.params.contains(&name)
    }

    fn is_local(&self, name: &str) -> bool {
        self.lets.iter().any(|(local, ..)| local == name)
    }

    /// The type of the innermost binding `name`, if one is in scope.
    fn local_type(&self, name: &str) -> Option<ValueType> {
        self.lets
            .iter()
            .rev()
            .find(|(local, ..)| local == name)
            .map(|(_, ty, _)| *ty)
    }

    /// Whether the innermost binding `name` holds a compile-time constant
    /// (a `let` of literals and parameters).
    fn local_is_constant(&self, name: &str) -> bool {
        self.lets
            .iter()
            .rev()
            .find(|(local, ..)| local == name)
            .is_some_and(|(_, _, constant)| *constant)
    }

    /// The names of every binding in scope, for suggestions.
    fn local_names(&self) -> impl Iterator<Item = &str> {
        self.lets.iter().map(|(local, ..)| local.as_str())
    }

    fn typed_param(&self, name: &str) -> Option<ParamType> {
        self.typed
            .iter()
            .find(|(param, _)| *param == name)
            .map(|(_, ty)| *ty)
    }

    /// The type of a parameter `name`, `u32` included.
    fn param_type(&self, name: &str) -> Option<ParamType> {
        if self.is_param(name) {
            Some(ParamType::U32)
        } else {
            self.typed_param(name)
        }
    }
}

/// Enum members per enum-typed field, in language spelling.
pub(super) const RPKI_MEMBERS: &[&str] = &["valid", "invalid", "not-found"];
pub(super) const ASPA_MEMBERS: &[&str] = &["valid", "invalid", "unknown"];
pub(super) const ROUTE_TYPE_MEMBERS: &[&str] = &["local", "internal", "external"];
/// The closed route-family set (LAN-295) — one spelling per
/// [`crate::engine::RouteFamily`] variant.
pub(super) const FAMILY_MEMBERS: &[&str] = &[
    "ipv4-unicast",
    "ipv6-unicast",
    "ipv4-labeled-unicast",
    "ipv6-labeled-unicast",
    "vpnv4",
    "vpnv6",
    "ipv4-flowspec",
    "ipv6-flowspec",
    "vpnv4-flowspec",
    "vpnv6-flowspec",
    "evpn",
    "rtc",
    "bgp-ls",
    "bgp-ls-vpn",
];

/// Whether a comparison against `field` resolves an identifier to an `ip`
/// parameter: the address fields. Shared with lowering, so both passes
/// read a name the same way.
pub(super) fn takes_ip_param(field: Field) -> bool {
    matches!(field, Field::NextHop | Field::PeerAddress)
}

/// What a reserved parameter name already means, or `None` for a free
/// name: an enum value, a well-known community, or a `prepend as`
/// operand. Reserving them at the declaration gives every pass the same
/// reading of the name.
fn reserved_param_meaning(name: &str) -> Option<String> {
    if is_reserved_community_name(name) {
        return Some("a well-known community".to_string());
    }
    if matches!(name, "origin" | "path-first") {
        return Some(format!("the `prepend as {name}` operand"));
    }
    [
        ("route.rpki", RPKI_MEMBERS),
        ("route.aspa", ASPA_MEMBERS),
        ("route.route-type", ROUTE_TYPE_MEMBERS),
        ("route.family", FAMILY_MEMBERS),
    ]
    .iter()
    .find(|(_, members)| members.contains(&name))
    .map(|(field, _)| format!("a `{field}` value"))
}

/// Reserve RFC-assigned names before adding literal support, so that a
/// future alias cannot change the meaning of an existing binding.
fn is_reserved_community_name(name: &str) -> bool {
    super::parser::is_well_known_alias(name)
        || matches!(
            name,
            "NOPEER" | "ACCEPT_OWN" | "LLGR_STALE" | "NO_LLGR" | "STANDBY_PE"
        )
}

/// The optional value `exists <field>` tests, or `None` for a field
/// that is always present (LAN-2790).
pub(super) fn optional_field(field: Field) -> Option<crate::ir::OptionalField> {
    use crate::ir::OptionalField;
    match field {
        Field::OriginAs => Some(OptionalField::OriginAs),
        Field::PathScalar(field) => Some(OptionalField::AsPath(field)),
        Field::PeerAsn => Some(OptionalField::PeerAsn),
        Field::Med => Some(OptionalField::Med),
        Field::LocalPref => Some(OptionalField::LocalPref),
        Field::NextHop => Some(OptionalField::NextHop),
        _ => None,
    }
}

/// Resolve a dotted field path to a [`Field`], or a diagnostic with a
/// suggestion.
pub(super) fn resolve_field(path: &FieldPath) -> Result<Field, Diagnostic> {
    let (table, root_name) = match path.root {
        FieldRoot::Route => (ROUTE_FIELDS, "route"),
        FieldRoot::Peer => (PEER_FIELDS, "peer"),
    };
    let first = &path.segs[0];
    let Some(&(_, field)) = table.iter().find(|(name, _)| *name == first.node) else {
        let mut diag = Diagnostic::coded(
            DiagnosticCode::Typecheck,
            first.span,
            format!("unknown field `{root_name}.{}`", first.node),
            format!("`{root_name}` has no field `{}`", first.node),
        );
        if root_name == "route" && matches!(first.node.as_str(), "as-path-length" | "as-path-len") {
            diag = diag.with_note("use `route.as-path.len` to count AS hops");
        } else if let Some(suggestion) = closest(&first.node, table.iter().map(|(name, _)| *name)) {
            diag = diag.with_note(format!("did you mean `{root_name}.{suggestion}`?"));
        }
        if let Some((base, suffix)) = first.node.rsplit_once('-')
            && suffix.parse::<u32>().is_ok()
            && table.iter().any(|&(name, _)| name == base)
        {
            diag = diag.with_note("for subtraction, put spaces around `-`, e.g. `route.med - 1`");
        }
        return Err(diag);
    };
    match path.segs.len() {
        1 => Ok(field),
        2 if field == Field::AsPath => match path.segs[1].node.as_str() {
            "len" => Ok(Field::AsPathLen),
            "first" => Ok(Field::PathScalar(AsPathField::First)),
            "unique-len" => Ok(Field::PathScalar(AsPathField::UniqueLen)),
            _ => Err(no_sub_field(first, &path.segs[1])),
        },
        2 if path.segs[1].node == "len" => match field {
            Field::Communities => Ok(Field::CommunitiesLen),
            Field::LargeCommunities => Ok(Field::LargeCommunitiesLen),
            Field::ExtCommunities => Ok(Field::ExtCommunitiesLen),
            _ => Err(no_sub_field(first, &path.segs[1])),
        },
        _ => Err(no_sub_field(first, &path.segs[1])),
    }
}

fn no_sub_field(first: &Spanned<String>, extra: &Spanned<String>) -> Diagnostic {
    Diagnostic::coded(
        DiagnosticCode::Typecheck,
        extra.span,
        format!("field `{}` has no sub-field `{}`", first.node, extra.node),
        "unexpected sub-field",
    )
    .with_note(if first.node == "prefix" {
        "match lengths with `ge` and `le` in a prefix-set, e.g. \
         `prefix-set long { 0.0.0.0/0 ge 25, ::/0 ge 49 }` then `route.prefix in long`"
    } else {
        "the sub-fields are `route.as-path.len`, `route.as-path.first`, \
         `route.as-path.unique-len`, `route.communities.len`, \
         `route.large-communities.len`, and `route.ext-communities.len`"
    })
}

/// The u32-typed [`ValueField`] a resolved field reads as a
/// value-expression operand (LAN-299), or `None` for non-u32 fields.
/// The single decision point shared by the typechecker and the
/// lowerer, so the two passes cannot disagree about which fields are
/// arithmetic operands.
pub(super) fn value_field_of(field: Field) -> Option<ValueField> {
    match field {
        Field::LocalPref => Some(ValueField::LocalPref),
        Field::Med => Some(ValueField::Med),
        Field::AsPathLen => Some(ValueField::AsPathLen),
        Field::PathScalar(field) => Some(ValueField::AsPath(field)),
        Field::CommunitiesLen => Some(ValueField::CommunitiesLen),
        Field::LargeCommunitiesLen => Some(ValueField::LargeCommunitiesLen),
        Field::ExtCommunitiesLen => Some(ValueField::ExtCommunitiesLen),
        Field::OriginAs => Some(ValueField::OriginAs),
        Field::PeerAsn => Some(ValueField::PeerAsn),
        _ => None,
    }
}

/// Typecheck a parsed source file. Returns every diagnostic found.
#[must_use]
pub fn typecheck(file: &SourceFile) -> Vec<Diagnostic> {
    super::diag::with_suggestion_budget(MAX_DIAGNOSTICS, || typecheck_inner(file))
}

fn typecheck_inner(file: &SourceFile) -> Vec<Diagnostic> {
    let mut sets = HashMap::new();
    let named = file
        .prefix_sets
        .iter()
        .map(|s| ("prefix-set", &s.name, None, None))
        .chain(
            file.community_sets
                .iter()
                .map(|s| ("community-set", &s.name, Some(s), None)),
        )
        .chain(
            file.asn_sets
                .iter()
                .map(|s| ("asn-set", &s.name, None, Some(s))),
        )
        .chain(
            file.as_path_sets
                .iter()
                .map(|s| ("as-path-set", &s.name, None, None)),
        );
    for (kind, name, community, asn) in named {
        // First definition wins, as the linear lookups did; a name defined
        // twice is already a diagnostic.
        sets.entry(name.node.as_str()).or_insert(SetEntry {
            kind,
            span: name.span,
            community,
            asn,
        });
    }
    let mut checker = Checker {
        file,
        sets,
        diags: Vec::new(),
    };
    checker.check_declarations();
    // Functions first (LAN-304): their Kahn DP produces the per-fn
    // cost/slot/depth table the policy bounds below fold in.
    let fn_costs = checker.check_fns();
    // One name index and one frame memo for every call site: a called
    // policy's frame does not depend on its caller.
    let policies: HashMap<&str, &PolicyDef> = file
        .policies
        .iter()
        .map(|p| (p.name.node.as_str(), p))
        .collect();
    let mut frames = HashMap::new();
    for policy in &file.policies {
        checker.check_policy(policy);
        checker.check_policy_frames(policy, &fn_costs, &policies, &mut frames);
    }
    checker.check_apply_dag();
    checker.check_apply_bounds(&fn_costs);
    checker.check_tests();
    // Prepend analysis follows calls with concrete arguments. Only walk a
    // validated DAG: the expansion check charges every inlined call site,
    // even when distinct arguments prevent memo reuse.
    if checker.diags.is_empty() {
        for policy in &file.policies {
            checker.check_prepend_bound(policy);
        }
    }
    checker.diags
}

/// One named set in [`Checker::sets`].
struct SetEntry<'a> {
    kind: &'static str,
    span: Span,
    community: Option<&'a CommunitySetDef>,
    asn: Option<&'a AsnSetDef>,
}

struct Checker<'a> {
    file: &'a SourceFile,
    /// Every named set by name, so a reference resolves in constant time
    /// rather than by a scan of every set (other definitions: the
    /// [`SourceFile`] lookups).
    sets: HashMap<&'a str, SetEntry<'a>>,
    /// At most [`MAX_DIAGNOSTICS`]; see [`Checker::push_diag`].
    diags: Vec<Diagnostic>,
}

/// How a prepend's count reads for the static bound: the typechecker counts
/// a parameter at its smallest value, 1; lowering substitutes the argument.
pub(super) type PrependCount<'a> = &'a dyn Fn(&U32Arg) -> u64;

/// The most ASNs one `apply` statement's callee can prepend, with the
/// call's arguments substituted: the callee's accepts return to the caller,
/// so its prepends add to the caller's running total.
pub(super) type PrependCall<'a> = &'a dyn Fn(&CallStmt) -> u64;

/// Every ASN `stmts` can prepend, as if each could run: every prepend's
/// count, an `if`'s branches summed, a loop body times the loop's static
/// iteration bound.
fn prepend_total(
    stmts: &[Stmt],
    file: &SourceFile,
    count: PrependCount<'_>,
    call: PrependCall<'_>,
) -> u64 {
    stmts
        .iter()
        .map(|stmt| match stmt {
            Stmt::Action(ActionStmt::Prepend { count: n, .. }) => count(n),
            Stmt::Action(_) => 0,
            Stmt::Call(call_stmt) => call(call_stmt),
            Stmt::If(if_stmt) => if_stmt
                .branches
                .iter()
                .map(|branch| prepend_total(&branch.body, file, count, call))
                .chain(
                    if_stmt
                        .else_body
                        .iter()
                        .map(|body| prepend_total(&body.body, file, count, call)),
                )
                .fold(0, u64::saturating_add),
            Stmt::For(for_stmt) => loop_iteration_bound(&for_stmt.source, file)
                .saturating_mul(prepend_total(&for_stmt.body, file, count, call)),
        })
        .fold(0, u64::saturating_add)
}

/// Walk `stmts` from `running` prepended ASNs: prepends add up along a path
/// and an `accept` ends one. Returns the running total for the paths that
/// fall through (`None` when every path decides) and the largest total any
/// `accept` reached. Branches that fall through add up, as if every guard
/// matched; a loop adds its [`prepend_total`], and a call its callee's
/// bound.
fn prepend_walk(
    stmts: &[Stmt],
    mut running: u64,
    file: &SourceFile,
    count: PrependCount<'_>,
    call: PrependCall<'_>,
) -> (Option<u64>, u64) {
    let mut peak = 0;
    for stmt in stmts {
        match stmt {
            Stmt::Action(ActionStmt::Prepend { count: n, .. }) => {
                running = running.saturating_add(count(n));
            }
            Stmt::Action(ActionStmt::Accept(_) | ActionStmt::Done(_)) => {
                return (None, peak.max(running));
            }
            Stmt::Action(ActionStmt::Reject(_)) => return (None, peak),
            Stmt::Action(_) => {}
            Stmt::Call(call_stmt) => {
                running = running.saturating_add(call(call_stmt));
                peak = peak.max(running);
            }
            Stmt::If(if_stmt) => {
                let mut added: u64 = 0;
                let mut falls_through = if_stmt.else_body.is_none();
                let bodies = if_stmt
                    .branches
                    .iter()
                    .map(|branch| &branch.body)
                    .chain(if_stmt.else_body.iter().map(|body| &body.body));
                for body in bodies {
                    let (after, branch_peak) = prepend_walk(body, running, file, count, call);
                    peak = peak.max(branch_peak);
                    if let Some(after) = after {
                        added = added.saturating_add(after - running);
                        falls_through = true;
                    }
                }
                if !falls_through {
                    return (None, peak);
                }
                running = running.saturating_add(added);
            }
            Stmt::For(for_stmt) => {
                running = running.saturating_add(
                    loop_iteration_bound(&for_stmt.source, file).saturating_mul(prepend_total(
                        &for_stmt.body,
                        file,
                        count,
                        call,
                    )),
                );
                peak = peak.max(running);
            }
        }
    }
    (Some(running), peak)
}

/// The most ASNs one evaluation of `def` can prepend: the largest total
/// [`prepend_walk`] reaches over its terms in order (a term that always
/// decides leaves the running total for the next one unchanged), or the
/// total that falls through to the default action. The typechecker and
/// lowering both compute it here, with their own [`PrependCount`], and
/// lowering stores it on [`crate::ir::CompiledPolicy::prepend_bound`].
pub(super) fn policy_prepend_bound(
    def: &PolicyDef,
    file: &SourceFile,
    count: PrependCount<'_>,
    call: PrependCall<'_>,
) -> u64 {
    let (mut running, mut bound) = (0, 0);
    for term in &def.terms {
        let (after, peak) = prepend_walk(&term.stmts, running, file, count, call);
        bound = bound.max(peak);
        running = after.unwrap_or(running);
    }
    bound.max(running)
}

#[cfg(test)]
thread_local! {
    static PREPEND_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The most ASNs the callee of `call` can prepend, its `u32` parameters
/// read from the call's arguments: a literal as written, a forwarded
/// parameter through the caller's `count`. Memoized per callee and
/// argument values; a chain deeper than [`MAX_APPLY_DEPTH`] stops here,
/// where the apply-depth check reports it.
fn call_prepend_bound(
    file: &SourceFile,
    call: &CallStmt,
    count: PrependCount<'_>,
    depth: u32,
    memo: &std::cell::RefCell<HashMap<(String, Vec<u64>), u64>>,
) -> u64 {
    #[cfg(test)]
    PREPEND_VISITS.set(PREPEND_VISITS.get() + 1);
    if depth > MAX_APPLY_DEPTH {
        return 0;
    }
    let Some(def) = file.policy(&call.policy.node) else {
        return 0;
    };
    let values: Vec<u64> = call
        .args
        .iter()
        .map(|arg| match &arg.node {
            CallArg::Int(value) => u64::from(*value),
            CallArg::Name(name) => count(&U32Arg::Param(Spanned::new(name.clone(), arg.span))),
            _ => 0,
        })
        .collect();
    let key = (def.name.node.clone(), values);
    if let Some(&bound) = memo.borrow().get(&key) {
        return bound;
    }
    let callee_count = |count: &U32Arg| match count {
        U32Arg::Lit(value, _) => u64::from(*value),
        U32Arg::Param(name) => def
            .params
            .iter()
            .position(|param| param.node == name.node)
            .and_then(|index| key.1.get(index).copied())
            .unwrap_or(1),
    };
    let bound = policy_prepend_bound(def, file, &callee_count, &|inner| {
        call_prepend_bound(file, inner, &callee_count, depth + 1, memo)
    });
    memo.borrow_mut().insert(key, bound);
    bound
}

impl<'a> Checker<'a> {
    /// Collect a diagnostic unless [`MAX_DIAGNOSTICS`] are
    /// already held; the compile fails either way.
    /// Whether the diagnostic cap is reached: the compile fails anyway, so
    /// optional diagnostic work can stop.
    fn full(&self) -> bool {
        self.diags.len() >= MAX_DIAGNOSTICS
    }

    /// The named community-set, if `name` is one.
    fn community_set(&self, name: &str) -> Option<&'a CommunitySetDef> {
        self.sets.get(name).and_then(|entry| entry.community)
    }

    fn names_community_set(&self, name: &str, scope: &Scope<'_>) -> bool {
        match scope.param_type(name) {
            Some(ty) => ty == ParamType::CommunitySet,
            None => {
                self.community_set(name).is_some()
                    || self
                        .dataset_of(name)
                        .is_some_and(|d| d.kind == DatasetKind::Community)
            }
        }
    }

    fn push_diag(&mut self, diag: Diagnostic) {
        if self.diags.len() < MAX_DIAGNOSTICS {
            self.diags.push(diag);
        }
    }

    /// The static prepend cap: one evaluation of the policy can place at
    /// most [`crate::engine::MAX_PREPEND_ASNS`] ASNs in front of a path.
    fn check_prepend_bound(&mut self, def: &PolicyDef) {
        // A parameter count counts its smallest value here; instantiation
        // rechecks with the argument.
        let count = |count: &U32Arg| match count {
            U32Arg::Lit(value, _) => u64::from(*value),
            U32Arg::Param(_) => 1,
        };
        let memo = std::cell::RefCell::new(HashMap::new());
        let bound = policy_prepend_bound(def, self.file, &count, &|call| {
            call_prepend_bound(self.file, call, &count, 0, &memo)
        });
        let limit = crate::engine::MAX_PREPEND_ASNS;
        if bound > limit as u64 {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    def.name.span,
                    format!(
                        "policy `{}` can prepend {bound} ASNs to one route; at most {limit} fit",
                        def.name.node
                    ),
                    "prepend limit exceeded",
                )
                .with_note(
                    "prepends add up along a path until an `accept`; `if` branches that fall \
                     through add up together, and a prepend inside a loop counts once per \
                     iteration: 4,096 times in a loop over a route attribute, so such a loop \
                     cannot prepend",
                ),
            );
        }
    }

    fn policy(&self, name: &str) -> Option<&'a PolicyDef> {
        self.file.policy(name)
    }

    fn duplicate_check<'n>(
        &mut self,
        kind: &str,
        names: impl IntoIterator<Item = &'n Spanned<String>>,
    ) {
        let mut seen: HashMap<&str, Span> = HashMap::new();
        for name in names {
            if let Some(&first) = seen.get(name.node.as_str()) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        name.span,
                        format!("duplicate {kind} `{}`", name.node),
                        format!("`{}` is already defined", name.node),
                    )
                    .with_label(first, "first definition is here"),
                );
            } else {
                seen.insert(&name.node, name.span);
            }
        }
    }

    /// LAN-2803: every set kind shares one namespace, as datasets already
    /// do. An `in` reference cannot tell an asn-set from a community-set of
    /// the same name, so a name defined by two kinds is an error naming
    /// both; a same-kind duplicate is reported by `duplicate_check`.
    fn cross_kind_set_check(&mut self) {
        let sets = self
            .file
            .prefix_sets
            .iter()
            .map(|s| ("prefix-set", &s.name))
            .chain(
                self.file
                    .community_sets
                    .iter()
                    .map(|s| ("community-set", &s.name)),
            )
            .chain(self.file.asn_sets.iter().map(|s| ("asn-set", &s.name)))
            .chain(
                self.file
                    .as_path_sets
                    .iter()
                    .map(|s| ("as-path-set", &s.name)),
            );
        let mut seen: HashMap<&str, (&'static str, Span)> = HashMap::new();
        for (kind, name) in sets {
            match seen.get(name.node.as_str()) {
                Some(&(first_kind, first_span)) if first_kind != kind => {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            name.span,
                            format!(
                                "{kind} `{}` collides with the {first_kind} of the same name",
                                name.node
                            ),
                            "sets of every kind share one namespace",
                        )
                        .with_label(first_span, format!("{first_kind} defined here"))
                        .with_note("rename one of them — `in` could not tell which to probe"),
                    );
                }
                Some(_) => {}
                None => {
                    seen.insert(&name.node, (kind, name.span));
                }
            }
        }
    }

    fn check_declarations(&mut self) {
        self.duplicate_check("prefix-set", self.file.prefix_sets.iter().map(|s| &s.name));
        self.duplicate_check(
            "community-set",
            self.file.community_sets.iter().map(|s| &s.name),
        );
        self.duplicate_check("asn-set", self.file.asn_sets.iter().map(|s| &s.name));
        self.duplicate_check(
            "as-path-set",
            self.file.as_path_sets.iter().map(|s| &s.name),
        );
        self.check_as_path_sets();
        self.cross_kind_set_check();
        // Functions get their own namespace (LAN-304): duplicates are
        // errors; sharing a name with a set or policy is allowed —
        // every reference position is disjoint (calls in value
        // positions, `apply` for policies, `in` for sets), the same
        // positional rule the contextual keywords ride on.
        self.duplicate_check("fn", self.file.fns.iter().map(|f| &f.name));
        self.duplicate_check("policy", self.file.policies.iter().map(|p| &p.name));
        self.duplicate_check("test", self.file.tests.iter().map(|t| &t.name));
        // LAN-305: datasets share the flat set namespace — reference
        // positions (`in`) cannot tell a dataset from a set, so a
        // shared name is ambiguity, not shadowing.
        self.duplicate_check("dataset", self.file.datasets.iter().map(|d| &d.name));
        for decl in &self.file.datasets {
            if let Some((kind, span)) = self.set_def_of(&decl.name.node) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        decl.name.span,
                        format!(
                            "dataset `{}` collides with the {kind} of the same name",
                            decl.name.node
                        ),
                        "datasets share the set namespace",
                    )
                    .with_label(span, "set defined here")
                    .with_note("rename one of them — `in` could not tell which to probe"),
                );
            }
        }
        let set_names = self
            .file
            .prefix_sets
            .iter()
            .map(|s| ("prefix-set", &s.name))
            .chain(
                self.file
                    .community_sets
                    .iter()
                    .map(|s| ("community-set", &s.name)),
            )
            .chain(self.file.asn_sets.iter().map(|s| ("asn-set", &s.name)))
            .chain(
                self.file
                    .as_path_sets
                    .iter()
                    .map(|s| ("as-path-set", &s.name)),
            )
            .chain(self.file.datasets.iter().map(|d| ("dataset", &d.name)));
        for (kind, name) in set_names {
            self.check_community_name(kind, name);
        }
        if self.file.datasets.len() > MAX_UNIT_DATASETS {
            let extra = &self.file.datasets[MAX_UNIT_DATASETS];
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Typecheck,
                extra.name.span,
                format!(
                    "more than {MAX_UNIT_DATASETS} dataset declarations in one compilation unit"
                ),
                "dataset budget exceeded",
            ));
        }
    }

    fn check_as_path_sets(&mut self) {
        const MAX_MEMBERS: usize = 512;
        const MAX_BYTES: usize = 64 * 1024;
        let mut store = crate::sets::SetStore::new();
        for def in &self.file.as_path_sets {
            if self.full() {
                break;
            }
            if def.entries.len() > MAX_MEMBERS
                || def.entries.iter().map(|e| e.node.len()).sum::<usize>() > MAX_BYTES
            {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Typecheck, def.name.span,
                    format!("as-path-set `{}` exceeds the limit of {MAX_MEMBERS} members or {MAX_BYTES} pattern bytes", def.name.node),
                    "limits apply before deduplication",
                ));
                continue;
            }
            let patterns = def.entries.iter().map(|e| e.node.clone()).collect();
            match store.compile_as_path_set(patterns) {
                Ok(set) => {
                    let _ = def.compiled.set(set);
                }
                Err(error) => {
                    // Only pay for individual compilation when the combined
                    // matcher failed. Report every bad literal at its own span.
                    let before = self.diags.len();
                    for entry in &def.entries {
                        if self.full() {
                            return;
                        }
                        if let Err(reason) = AsPathRegex::new(&entry.node) {
                            self.push_diag(Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                entry.span,
                                reason,
                                "regex does not compile",
                            ));
                        }
                    }
                    if self.diags.len() == before {
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            def.name.span,
                            format!(
                                "cannot compile combined as-path-set `{}`: {error}",
                                def.name.node
                            ),
                            "reduce the number or complexity of the expressions",
                        ));
                    }
                }
            }
        }
    }

    /// The declaration of a dataset by name (LAN-305).
    fn dataset_of(&self, name: &str) -> Option<&'a DatasetDecl> {
        self.file.dataset(name)
    }

    /// The names of every declared dataset of `kind`, for did-you-mean
    /// candidate lists (LAN-328).
    fn dataset_names(
        &self,
        kind: DatasetKind,
    ) -> impl Iterator<Item = &'a Spanned<String>> + use<'a> {
        self.file
            .datasets
            .iter()
            .filter(move |d| d.kind == kind)
            .map(|d| &d.name)
    }

    /// The kind and definition span of a source-defined set by name.
    fn set_def_of(&self, name: &str) -> Option<(&'static str, Span)> {
        self.sets.get(name).map(|entry| (entry.kind, entry.span))
    }

    /// The kind and definition span of any user-defined symbol by name
    /// (LAN-328): sets, datasets, functions, policies. Used by the
    /// unknown-reference diagnostics to say what an exact name match in
    /// a different kind actually is, instead of suggesting a typo fix.
    fn symbol_def_of(&self, name: &str) -> Option<(&'static str, Span)> {
        self.set_def_of(name)
            .or_else(|| self.dataset_of(name).map(|d| ("dataset", d.name.span)))
            .or_else(|| self.file.fn_def(name).map(|f| ("function", f.name.span)))
            .or_else(|| self.policy(name).map(|p| ("policy", p.name.span)))
    }

    // ── functions (LAN-304) ─────────────────────────────────────────

    /// Check every `fn` body — parameters, `let` scoping, purity (no
    /// context-field reads), builtin-name collisions — then validate
    /// the call graph and return the per-function cost table.
    fn check_fns(&mut self) -> HashMap<&'a str, FnCost> {
        for def in &self.file.fns {
            if VALUE_BUILTINS.iter().any(|(b, _)| *b == def.name.node) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        def.name.span,
                        format!(
                            "function `{}` shadows the builtin of the same name",
                            def.name.node
                        ),
                        "`min`, `max`, and `clamp` are reserved value builtins",
                    )
                    .with_note("rename the function; builtin calls always win in value positions"),
                );
            }
            self.duplicate_check("parameter", def.params.iter());
            for param in &def.params {
                self.check_community_name("parameter", param);
            }
            let mut scope = Scope {
                params: def.params.iter().map(|p| p.node.as_str()).collect(),
                typed: Vec::new(),
                lets: Vec::new(),
                fields_allowed: false,
            };
            // Parameters and lets share the body's single scope, so
            // both count against the per-scope binding cap.
            for (index, l) in def.lets.iter().enumerate() {
                self.check_community_name("binding", &l.name);
                // Initializer checked before declaring, so
                // `let x = x + 1` reads a parameter/earlier `x`
                // (shadowing, never self-reference) — the LAN-302 rule.
                self.check_value_expr(&l.init, &scope);
                // LAN-2794: a function computes u32 values only, so a
                // community literal cannot leave it as a number.
                self.require_u32_operand(&l.init, &scope, "a function body");
                if def.params.len() + index == MAX_LOCALS {
                    self.locals_exceeded(l.name.span);
                }
                scope
                    .lets
                    .push((l.name.node.clone(), ValueType::U32, false));
            }
            self.check_value_expr(&def.result, &scope);
            self.require_u32_operand(&def.result, &scope, "a function body");
        }
        self.check_fn_graph()
    }

    /// Validate the function call graph — a DAG (cycles are compile
    /// errors naming the cycle), depth-capped at [`MAX_CALL_DEPTH`] —
    /// and compute each function's inlining cost/slot footprint in the
    /// same Kahn-ordered DP discipline as the apply bounds
    /// (ADR-0103 Decision 3: one place answers "how big can this
    /// program get").
    #[expect(
        clippy::too_many_lines,
        reason = "one Kahn pass — cycle check, depth, cost, slots; splitting would scatter the DP"
    )]
    fn check_fn_graph(&mut self) -> HashMap<&'a str, FnCost> {
        let file = self.file;
        let mut edges: HashMap<&str, Vec<(&str, Span)>> = HashMap::new();
        for def in &file.fns {
            let mut targets = Vec::new();
            for l in &def.lets {
                collect_fn_calls(&l.init, file, &mut targets);
            }
            collect_fn_calls(&def.result, file, &mut targets);
            edges.insert(&def.name.node, targets);
        }
        // Cycles: reuse the apply DFS — same diagnostic shape.
        let mut done: HashSet<&str> = HashSet::new();
        for def in &file.fns {
            let name = def.name.node.as_str();
            if done.contains(name) {
                continue;
            }
            let mut path: Vec<&str> = Vec::new();
            if let Some((cycle, span)) = find_cycle(name, &edges, &mut path, &mut done) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        span,
                        format!("function call cycle: {}", cycle.join(" -> ")),
                        "this call closes the cycle",
                    )
                    .with_note(
                        "functions cannot recurse, directly or mutually — the call graph \
                         must form a DAG (ADR-0103)",
                    ),
                );
            }
        }
        // Kahn DP (callee-first). Functions on a diagnosed cycle never
        // become ready and are skipped; call sites naming them find no
        // entry and charge trivially (the file already has errors).
        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut pending: HashMap<&str, usize> = HashMap::new();
        let mut ready: VecDeque<&str> = VecDeque::new();
        // Seed each name once. A duplicate `fn` is diagnosed elsewhere but
        // the cost pass still runs; `edges`/`defs` key by name (last def
        // wins), so seeding per `file.fns` entry would push a reverse-edge
        // for every duplicate while `pending.insert` kept only one count —
        // and the decrement below would then underflow.
        let mut seeded: HashSet<&str> = HashSet::new();
        for def in &file.fns {
            let name = def.name.node.as_str();
            if !seeded.insert(name) {
                continue;
            }
            let known: Vec<&str> = edges[name]
                .iter()
                .map(|&(target, _)| target)
                .filter(|target| edges.contains_key(target))
                .collect();
            if known.is_empty() {
                ready.push_back(name);
            } else {
                pending.insert(name, known.len());
                for target in known {
                    dependents.entry(target).or_default().push(name);
                }
            }
        }
        let defs: HashMap<&str, &FnDef> =
            file.fns.iter().map(|f| (f.name.node.as_str(), f)).collect();
        let mut costs: HashMap<&str, FnCost> = HashMap::new();
        while let Some(name) = ready.pop_front() {
            let def = defs[name];
            let deepest = edges[name]
                .iter()
                .filter_map(|&(target, span)| costs.get(target).map(|c| (c.depth + 1, span)))
                .max_by_key(|&(d, _)| d);
            let depth = match deepest {
                Some((d, span)) if d > MAX_CALL_DEPTH => {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            span,
                            format!("function call chain nests more than {MAX_CALL_DEPTH} deep"),
                            "this call exceeds the call-depth limit",
                        )
                        .with_note(
                            "calls fully inline at compile time, so every level multiplies \
                             the inlined shape (ADR-0103); flatten the composition",
                        ),
                    );
                    // Record trivially so dependents don't cascade —
                    // one root cause, one diagnostic.
                    costs.insert(
                        name,
                        FnCost {
                            depth: 0,
                            cost: 1,
                            slots: 0,
                        },
                    );
                    for &dependent in dependents.get(name).into_iter().flatten() {
                        let left = pending.get_mut(dependent).expect("counted above");
                        *left -= 1;
                        if *left == 0 {
                            ready.push_back(dependent);
                        }
                    }
                    continue;
                }
                Some((d, _)) => d,
                None => 1,
            };
            // One call site's fully-inlined shape: a Bind term per
            // parameter, each body let's bind + initializer, the
            // result bind + expression (argument costs land at the
            // call site via `value_cost`).
            let mut cost: u64 = def.params.len() as u64;
            let mut slots: u64 = (def.params.len() + def.lets.len() + 1) as u64;
            for l in &def.lets {
                cost = cost
                    .saturating_add(1)
                    .saturating_add(value_cost(&l.init, &costs));
                slots = slots.saturating_add(call_slots(&l.init, &costs));
            }
            cost = cost
                .saturating_add(1)
                .saturating_add(value_cost(&def.result, &costs));
            slots = slots.saturating_add(call_slots(&def.result, &costs));
            costs.insert(name, FnCost { depth, cost, slots });
            for &dependent in dependents.get(name).into_iter().flatten() {
                let left = pending.get_mut(dependent).expect("counted above");
                *left -= 1;
                if *left == 0 {
                    ready.push_back(dependent);
                }
            }
        }
        costs
    }

    /// The LAN-304 frame budget: inlined function bodies consume
    /// caller-frame slots, invisibly to the source-level `let`
    /// accounting, so each term's slot high-water mark — mirroring the
    /// lowerer's monotonic allocation with body-level scope reuse
    /// exactly — must fit the register file. Deep call chains × locals
    /// exceed it at compile time, never at the lowerer's assert.
    fn check_policy_frames(
        &mut self,
        policy: &PolicyDef,
        fns: &HashMap<&'a str, FnCost>,
        policies: &HashMap<&'a str, &'a PolicyDef>,
        frames: &mut HashMap<&'a str, Option<u64>>,
    ) {
        for term in &policy.terms {
            let mut frame_of = |callee: &str| policy_frame(policies, callee, fns, frames, 1);
            let hw = stmts_slot_high_water(&term.stmts, 0, fns, &mut frame_of);
            let frame = crate::eval::LOCAL_FRAME_SLOTS as u64;
            if hw > frame {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        term.name.span,
                        format!(
                            "term `{}` needs {hw} binding slots after function inlining — \
                             more than the {frame}-slot frame",
                            term.name.node
                        ),
                        "binding frame exceeded",
                    )
                    .with_note(
                        "every call site materializes its arguments, body bindings, and \
                         result as caller-frame slots; shallow the call chain or split \
                         the term",
                    ),
                );
            }
        }
    }

    // ── policies ────────────────────────────────────────────────────

    fn check_policy(&mut self, policy: &PolicyDef) {
        self.duplicate_check("parameter", policy.params.iter());
        self.duplicate_check("term", policy.terms.iter().map(|t| &t.name));
        for param in &policy.params {
            if let Some(meaning) = reserved_param_meaning(&param.node) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        param.span,
                        format!("parameter `{}` has the name of {meaning}", param.node),
                        "reserved name",
                    )
                    .with_note(
                        "a parameter cannot be named like an enum value, a well-known \
                         community or the `prepend as` operands `origin` and `path-first`: \
                         those positions read the name with its fixed meaning; rename the \
                         parameter",
                    ),
                );
            }
        }
        let mut params = Vec::new();
        let mut typed = Vec::new();
        for (param, ty) in policy.params.iter().zip(&policy.param_types) {
            if *ty == ParamType::U32 {
                params.push(param.node.as_str());
                continue;
            }
            typed.push((param.node.as_str(), *ty));
            // A set parameter stands where a set name does; sharing a
            // name with a set would make that position ambiguous.
            if ty.set_kind().is_some()
                && let Some((kind, span)) = self.symbol_def_of(&param.node)
                && matches!(
                    kind,
                    "prefix-set" | "community-set" | "asn-set" | "as-path-set" | "dataset"
                )
            {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        param.span,
                        format!(
                            "parameter `{}` has the name of {} {kind}",
                            param.node,
                            article(kind)
                        ),
                        "set parameters and sets share one namespace",
                    )
                    .with_label(span, format!("`{}` is defined here", param.node)),
                );
            }
        }
        let mut scope = Scope {
            params,
            typed,
            lets: Vec::new(),
            fields_allowed: true,
        };
        for term in &policy.terms {
            // Each term body is its own scope: bindings never cross
            // terms (LAN-302).
            scope.lets.clear();
            self.check_stmts(&term.stmts, &mut scope, 0);
        }
    }

    /// One statement sequence — a term body or, recursively, a `for`
    /// body (LAN-303) — as its own lexical scope. `loop_depth` counts
    /// enclosing loops (0 in a term body); `break`/`continue` need it,
    /// and nesting is capped against [`MAX_LOOP_DEPTH`].
    fn check_stmts(&mut self, stmts: &[Stmt], scope: &mut Scope, loop_depth: u32) {
        let mark = scope.lets.len();
        let mut scope_locals = 0usize;
        let mut terminated: Option<(Span, &'static str)> = None;
        for stmt in stmts {
            if let Some((terminal_span, label)) = terminated {
                let span = match stmt {
                    Stmt::If(if_stmt) => if_stmt.span(),
                    Stmt::Action(action) => action.span(),
                    Stmt::For(for_stmt) => for_stmt.span,
                    Stmt::Call(call) => call.span,
                };
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        span,
                        "unreachable statement",
                        "this statement can never execute",
                    )
                    .with_label(terminal_span, label),
                );
                break;
            }
            match stmt {
                // A body `let`: check the initializer against the
                // scope *before* declaring (so `let x = x + 1` reads
                // the outer/prior `x`), then bring the name into scope
                // for everything after it.
                Stmt::Action(ActionStmt::Let { name, init, .. }) => {
                    self.check_value_expr(init, scope);
                    let ty = binding_type(init, scope);
                    self.declare_binding(scope, name, ty, &mut scope_locals);
                }
                Stmt::Action(action) => {
                    self.check_action(action, scope, loop_depth);
                    match action {
                        ActionStmt::Accept(_) | ActionStmt::Done(_) | ActionStmt::Reject(_) => {
                            terminated = Some((action.span(), "the term already decided here"));
                        }
                        ActionStmt::Break(_) | ActionStmt::Continue(_) => {
                            terminated =
                                Some((action.span(), "the walk already left this body here"));
                        }
                        _ => {}
                    }
                }
                Stmt::If(if_stmt) => self.check_if(if_stmt, scope, loop_depth, 0),
                Stmt::For(for_stmt) => self.check_for(for_stmt, scope, loop_depth),
                Stmt::Call(call) => self.check_call_stmt(call, scope),
            }
        }
        scope.lets.truncate(mark);
    }

    /// One `for` loop (LAN-303): validate the source is one of the
    /// finite u32-valued forms, cap nesting, then check the body in a
    /// fresh scope holding the loop variable.
    fn check_for(&mut self, for_stmt: &ForStmt, scope: &mut Scope, loop_depth: u32) {
        if let ForSource::Set(name) = &for_stmt.source
            && let Some(ty) = scope.typed_param(&name.node)
        {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    name.span,
                    format!(
                        "parameter `{}` is {} {}; loops iterate a named asn-set only",
                        name.node,
                        ty.article(),
                        ty.keyword()
                    ),
                    "a set parameter is not a loop source",
                )
                .with_note("a loop's bound is the set's size at compile time, which a parameter does not have"),
            );
        }
        if loop_depth == MAX_LOOP_DEPTH {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    for_stmt.span,
                    format!("loops nest more than {MAX_LOOP_DEPTH} deep"),
                    "loop nesting limit exceeded",
                )
                .with_note(
                    "nested loop cost multiplies per level (ADR-0103); restructure with \
                     set-membership probes instead",
                ),
            );
        }
        self.check_for_source(&for_stmt.source);
        let mark = scope.lets.len();
        let mut scope_locals = 0usize;
        // The loop variable is an immutable binding in the body scope,
        // fresh per iteration (LAN-302 slot model), typed by its source
        // (LAN-2794): an ASN from the AS path or an asn-set, a standard
        // community from `route.communities`.
        let ty = match &for_stmt.source {
            ForSource::Field(path) if matches!(resolve_field(path), Ok(Field::Communities)) => {
                ValueType::Community
            }
            ForSource::Field(_) | ForSource::Set(_) => ValueType::Asn,
        };
        self.declare_binding(scope, &for_stmt.var, (ty, false), &mut scope_locals);
        self.check_stmts(&for_stmt.body, scope, loop_depth + 1);
        scope.lets.truncate(mark);
    }

    /// The three iterable source forms (LAN-303): `route.communities`
    /// (standard communities), `route.as-path` (ASNs), a named `asn-set`.
    /// Everything else gets a spanned diagnostic naming why — the
    /// finite-source grammar is what makes every loop bound provable
    /// or runtime-meterable.
    #[expect(
        clippy::too_many_lines,
        reason = "one match over the three iterable forms keeps type diagnostics and finite-source bounds together"
    )]
    fn check_for_source(&mut self, source: &ForSource) {
        match source {
            ForSource::Field(path) => match resolve_field(path) {
                Err(diag) => self.push_diag(diag),
                Ok(Field::Communities | Field::AsPath) => {}
                Ok(Field::LargeCommunities | Field::ExtCommunities) => self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        path.span,
                        format!("`{}` is not iterable", path.render()),
                        "only standard communities iterate",
                    )
                    .with_note(
                        "a loop variable is an ASN or a standard community (RFC 1997): \
                         only route.communities and route.as-path iterate — probe \
                         large/ext communities with `has` or `in`",
                    ),
                ),
                Ok(_) => self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        path.span,
                        format!("`{}` is not iterable", path.render()),
                        "not a collection",
                    )
                    .with_note(
                        "iterable sources: route.communities, route.as-path, or an asn-set name",
                    ),
                ),
            },
            ForSource::Set(name) => {
                // LAN-305: datasets are probe-only in this slice —
                // content is a runtime snapshot, so iteration bounds
                // are not compile-time knowledge the cost DP can use.
                if let Some(decl) = self.dataset_of(&name.node) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            name.span,
                            format!("dataset `{}` is not iterable", name.node),
                            "datasets are probe-only",
                        )
                        .with_label(decl.kind_span, "declared here")
                        .with_note(
                            "dataset content is an external runtime snapshot; probe it with `in` (one hash lookup) instead of iterating",
                        ),
                    );
                    return;
                }
                if let Some(def) = self
                    .sets
                    .get(name.node.as_str())
                    .and_then(|entry| entry.asn)
                {
                    // A range is a probe surface, not a member list: a
                    // loop over `0..4294967295` would have no useful bound.
                    if let Some(range) = def
                        .entries
                        .iter()
                        .find(|entry| !matches!(entry.node, crate::sets::AsnMember::Exact(_)))
                    {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                name.span,
                                format!("asn-set `{}` holds ranges and is not iterable", name.node),
                                "set with ranges",
                            )
                            .with_label(range.span, "range member")
                            .with_note(
                                "probe it with `in` instead, or iterate a set of exact ASNs",
                            ),
                        );
                        return;
                    }
                    // Set sizes are compile-time knowledge: enforce
                    // the per-loop bound here instead of erroring per
                    // route at runtime.
                    if def.entries.len() > MAX_LOOP_ITERATIONS as usize {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                name.span,
                                format!(
                                    "asn-set `{}` has {} members — more than the \
                                     {MAX_LOOP_ITERATIONS}-iteration loop bound",
                                    name.node,
                                    def.entries.len(),
                                ),
                                "set too large to iterate",
                            )
                            .with_note(
                                "probe large sets with `in` (one hash lookup) instead of \
                                 iterating them",
                            ),
                        );
                    }
                    return;
                }
                if self.full() {
                    return;
                }
                let mut diag = Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    name.span,
                    format!("`{}` is not an iterable set", name.node),
                    "loops iterate asn-sets",
                );
                diag = match self.set_kind_of(&name.node) {
                    Some("community-set") => diag.with_note(
                        "community-set members are mixed-kind (not u32); iterate \
                         route.communities and probe with `in` instead",
                    ),
                    Some("prefix-set") => diag.with_note(
                        "prefix-set members are not u32 values; probe with \
                         `route.prefix in` instead",
                    ),
                    _ => {
                        if let Some((kind, span)) = self.symbol_def_of(&name.node) {
                            diag.with_note(format!(
                                "`{}` is {} {kind}, not an iterable asn-set",
                                name.node,
                                article(kind)
                            ))
                            .with_label(span, format!("`{}` is defined here", name.node))
                        } else {
                            with_suggestion(
                                diag,
                                &name.node,
                                self.file
                                    .asn_sets
                                    .iter()
                                    .map(|s| (s.name.node.as_str(), Some(s.name.span))),
                            )
                        }
                    }
                };
                self.push_diag(diag);
            }
        }
    }

    /// One `if` chain at `if_depth` enclosing `if` bodies: every guard,
    /// then every body. `MAX_IF_DEPTH` caps the nesting.
    fn check_if(&mut self, if_stmt: &IfStmt, scope: &mut Scope, loop_depth: u32, if_depth: u32) {
        if if_depth == MAX_IF_DEPTH {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    if_stmt.span(),
                    format!("`if` statements nest more than {MAX_IF_DEPTH} deep"),
                    "`if` nesting limit exceeded",
                )
                .with_note(
                    "every level conjoins another guard into each branch; use `else if` \
                     or split the term",
                ),
            );
        }
        for branch in &if_stmt.branches {
            self.check_expr(&branch.cond, scope);
            self.check_if_body(&branch.body, scope, loop_depth, if_depth + 1);
        }
        if let Some(else_body) = &if_stmt.else_body {
            self.check_if_body(&else_body.body, scope, loop_depth, if_depth + 1);
        }
    }

    /// One `if`/`else` body — its own lexical scope (LAN-302): `let`
    /// bindings declared here are visible to the rest of the body and
    /// nowhere else. `loop_depth` scopes `break`/`continue` (LAN-303);
    /// `if_depth` counts the enclosing `if` bodies, this one included.
    fn check_if_body(&mut self, body: &[Stmt], scope: &mut Scope, loop_depth: u32, if_depth: u32) {
        let mark = scope.lets.len();
        let mut body_locals = 0usize;
        let mut terminated: Option<Span> = None;
        for stmt in body {
            if let Some(verdict_span) = terminated {
                let (span, message, label) = match stmt {
                    Stmt::Action(action) => (
                        action.span(),
                        "unreachable action",
                        "this action can never execute",
                    ),
                    Stmt::Call(call) => (
                        call.span,
                        "unreachable statement",
                        "this statement can never execute",
                    ),
                    Stmt::If(if_stmt) => (
                        if_stmt.span(),
                        "unreachable statement",
                        "this statement can never execute",
                    ),
                    Stmt::For(for_stmt) => (
                        for_stmt.span,
                        "unreachable statement",
                        "this statement can never execute",
                    ),
                };
                self.push_diag(
                    Diagnostic::coded(DiagnosticCode::Typecheck, span, message, label)
                        .with_label(verdict_span, "the branch already decided here"),
                );
                break;
            }
            let action = match stmt {
                Stmt::Action(action) => action,
                Stmt::If(if_stmt) => {
                    self.check_if(if_stmt, scope, loop_depth, if_depth);
                    continue;
                }
                Stmt::Call(call) => {
                    self.check_call_stmt(call, scope);
                    continue;
                }
                // The parser admits no loop in an `if` body.
                Stmt::For(for_stmt) => {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        for_stmt.span,
                        "`for` is not allowed in an `if` body",
                        "loops go in term or loop bodies",
                    ));
                    continue;
                }
            };
            if let ActionStmt::Let { name, init, .. } = action {
                self.check_value_expr(init, scope);
                let ty = binding_type(init, scope);
                self.declare_binding(scope, name, ty, &mut body_locals);
                continue;
            }
            self.check_action(action, scope, loop_depth);
            if matches!(
                action,
                ActionStmt::Accept(_)
                    | ActionStmt::Done(_)
                    | ActionStmt::Reject(_)
                    | ActionStmt::Break(_)
                    | ActionStmt::Continue(_)
            ) {
                terminated = Some(action.span());
            }
        }
        scope.lets.truncate(mark);
    }

    /// Declare one binding: per-scope `MAX_LOCALS` cap (LAN-302) plus
    /// the whole-frame slot cap (LAN-303 — nested loop scopes share
    /// the 256-slot register file, `crate::eval::LOCAL_FRAME_SLOTS`).
    /// Diagnostics fire once at the first binding past each limit; the
    /// name still enters scope so resolution keeps reporting.
    fn declare_binding(
        &mut self,
        scope: &mut Scope,
        name: &Spanned<String>,
        (ty, constant): (ValueType, bool),
        scope_locals: &mut usize,
    ) {
        self.check_community_name("binding", name);
        if *scope_locals == MAX_LOCALS {
            self.locals_exceeded(name.span);
        }
        *scope_locals += 1;
        if scope.lets.len() == crate::eval::LOCAL_FRAME_SLOTS {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    name.span,
                    format!(
                        "more than {} bindings live at once across nested scopes",
                        crate::eval::LOCAL_FRAME_SLOTS
                    ),
                    "binding frame exceeded",
                )
                .with_note("split the term or fold intermediate values"),
            );
        }
        scope.lets.push((name.node.clone(), ty, constant));
    }

    fn check_community_name(&mut self, kind: &str, name: &Spanned<String>) {
        if is_reserved_community_name(&name.node) {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    name.span,
                    format!(
                        "{kind} `{}` has the name of a well-known community",
                        name.node
                    ),
                    "reserved name",
                )
                .with_note(
                    "well-known community names are reserved, including names whose \
                     literal syntax is not supported yet; rename the declaration",
                ),
            );
        }
    }

    /// The 65th `let` of one scope (LAN-302, `MAX_LOCALS`): fires once,
    /// at the first binding past the limit.
    fn locals_exceeded(&mut self, span: Span) {
        self.push_diag(
            Diagnostic::coded(
                DiagnosticCode::Typecheck,
                span,
                format!("more than {MAX_LOCALS} `let` bindings in one scope"),
                "binding limit exceeded",
            )
            .with_note(
                "bindings compile to a fixed frame of 64 slots per scope (ADR-0103); \
                 split the term or fold intermediate values",
            ),
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per action kind; splitting would scatter the per-action rules"
    )]
    fn check_action(&mut self, action: &ActionStmt, scope: &Scope<'_>, loop_depth: u32) {
        match action {
            ActionStmt::SetNextHop(NextHopArg::Param(name), _) => {
                if scope.typed_param(&name.node) != Some(ParamType::Ip)
                    && !self.typed_param_misused(name, scope, "an `ip` parameter")
                {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        name.span,
                        format!("unknown `ip` parameter `{}`", name.node),
                        "`set next-hop` takes an address, `self`, or an `ip` parameter",
                    ));
                }
            }
            // LAN-2794: `any-community` addresses every kind, so it only
            // removes the members of a set; a value has one kind.
            ActionStmt::Community {
                kind: CommunityKind::Any,
                arg,
                span,
                ..
            } if !matches!(arg, CommunityArg::InSet { .. }) => {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        *span,
                        "`any-community` removes only by set",
                        "a single value has one kind",
                    )
                    .with_note(
                        "write `remove any-community in SET`, or name the kind: \
                         `community`, `large-community` or `ext-community`",
                    ),
                );
            }
            ActionStmt::Accept(_)
            | ActionStmt::Done(_)
            | ActionStmt::Reject(_)
            | ActionStmt::SetNextHop(..)
            | ActionStmt::Community {
                add: false,
                arg: CommunityArg::All(_),
                ..
            } => {}
            ActionStmt::Let { .. } => unreachable!("`let` is scoped by the statement walkers"),
            // Loop control outside a loop body (LAN-303).
            ActionStmt::Break(span) | ActionStmt::Continue(span) => {
                if loop_depth == 0 {
                    let word = if matches!(action, ActionStmt::Break(_)) {
                        "break"
                    } else {
                        "continue"
                    };
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!("`{word}` outside a loop"),
                            "no enclosing `for` loop",
                        )
                        .with_note("`break`/`continue` control the innermost `for` body"),
                    );
                }
            }
            ActionStmt::SetLocalPref(expr, _) | ActionStmt::SetMed(expr, _) => {
                self.check_value_expr(expr, scope);
                // LAN-2794: an ASN may be set as a whole value; a community
                // is not a number.
                if value_type(expr, scope) == ValueType::Community {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            expr.span(),
                            "`set` takes a u32 value or an ASN, but this is a community",
                            "communities are not numbers",
                        )
                        .with_note("add or remove a community instead: `add community c`"),
                    );
                }
            }
            ActionStmt::Community {
                add,
                kind,
                arg: CommunityArg::Lit(lit),
                ..
            } => {
                if lit.node.kind() != *kind {
                    let (kind_word, lit_word) =
                        (kind_keyword(*kind), kind_keyword(lit.node.kind()));
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            lit.span,
                            format!(
                                "community kind mismatch: `{kind_word}` action with {}",
                                kind_literal(lit.node.kind())
                            ),
                            format!("this is {}", kind_literal(lit.node.kind())),
                        )
                        .with_note(format!("use `add/remove {lit_word}` for this literal")),
                    );
                } else if *add
                    && let super::ast::CommunityLit::ExtRaw(raw) = lit.node
                    && let Some(label) = invalid_flowspec_rate(raw)
                {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        lit.span,
                        format!("{label} must be 0 (discard) or positive"),
                        "a negative or NaN rate would discard all matching traffic",
                    ));
                }
            }
            ActionStmt::Community {
                add: true,
                kind,
                arg: CommunityArg::All(span),
                ..
            } => {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    *span,
                    format!("`add {}` takes a literal value", kind_keyword(*kind)),
                    "wildcards are removal-only",
                ));
            }
            ActionStmt::Community {
                add,
                kind,
                arg: CommunityArg::LargeAdminWildcard(global),
                ..
            } => {
                if *add || *kind != CommunityKind::Large {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        global.span,
                        "large-community wildcard requires `remove large-community`",
                        "wildcards are removal-only and large-community-only",
                    ));
                }
            }
            // LAN-303: `add/remove community <binding>` — a binding holds
            // at most a standard community, so the variable form is
            // standard-kind only, and the name must resolve to a binding
            // or parameter.
            ActionStmt::Community {
                kind,
                arg: CommunityArg::Var(name),
                ..
            } => {
                if *kind != CommunityKind::Standard {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            name.span,
                            format!(
                                "`{}` actions take a literal, not a binding",
                                kind_keyword(*kind)
                            ),
                            "bindings hold standard communities only",
                        )
                        .with_note(
                            "a binding is a u32, an ASN or a standard (RFC 1997) community; \
                             large/extended community actions need a literal",
                        ),
                    );
                }
                // A `let` shadows an outer parameter here, as in value
                // positions; lowering resolves the same way.
                let local = scope.local_type(&name.node);
                let community_param =
                    local.is_none() && scope.typed_param(&name.node) == Some(ParamType::Community);
                // LAN-2794: a community action takes a community, or a
                // constant u32 standing for one (like a literal); never an
                // ASN or a runtime u32.
                let runtime_value = local.filter(|ty| {
                    *ty == ValueType::Asn
                        || (*ty == ValueType::U32 && !scope.local_is_constant(&name.node))
                });
                if let Some(ty) = runtime_value {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            name.span,
                            format!("`{}` is {}, not a community", name.node, ty.describe()),
                            "community actions take a community",
                        )
                        .with_note(
                            "bind a community: a loop over `route.communities`, or a parameter \
                             declared `community`",
                        ),
                    );
                } else if local.is_some() || community_param || scope.is_param(&name.node) {
                    // Resolved; a u32 parameter is a constant here.
                } else if !self.typed_param_misused(name, scope, "a community") {
                    let mut diag = Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        name.span,
                        format!("unknown parameter or binding `{}`", name.node),
                        "not a parameter or `let`/loop binding in scope",
                    );
                    if let Some(suggestion) = closest(
                        &name.node,
                        scope.params.iter().copied().chain(scope.local_names()),
                    ) {
                        diag = diag.with_note(format!("did you mean `{suggestion}`?"));
                    }
                    self.push_diag(diag);
                }
            }
            ActionStmt::Community {
                add,
                kind,
                arg: CommunityArg::InSet { set, negate },
                ..
            } => self.check_remove_in_set(*add, *kind, set, *negate, scope),
            ActionStmt::Prepend { asn, count, .. } => {
                // A computed operand (`self`, `peer`, `origin`,
                // `path-first`) needs no parameter check. Parameters
                // cannot take the operand names, so the operand decision
                // (`PrependAsArg::operand`, shared with lowering) depends
                // on the name alone. `let` bindings deliberately
                // do not resolve here: this is not a value position
                // (LAN-302 scoping rule), so `prepend as origin` keeps
                // its operand meaning even under a `let origin`.
                if asn.operand().is_none()
                    && let PrependAsArg::Value(arg) = asn
                {
                    self.check_u32_arg(arg, scope);
                    if let U32Arg::Lit(asn, span) = arg
                        && *asn == 0
                    {
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            "AS 0 cannot be prepended (RFC 7607)",
                            "ASN cannot be 0",
                        ));
                    }
                }
                match count {
                    U32Arg::Lit(value, span) => {
                        if *value == 0 || *value > 255 {
                            self.push_diag(Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                *span,
                                format!("prepend count {value} out of range"),
                                "must be 1-255",
                            ));
                        }
                    }
                    // A u32 parameter: its argument is range-checked where the
                    // policy is instantiated (an attach, a test, `apply`).
                    U32Arg::Param(_) => self.check_u32_arg(count, scope),
                }
            }
        }
    }

    /// Typecheck a value expression (LAN-299): operands must be u32 —
    /// literals, declared parameters, `let` bindings (LAN-302),
    /// u32-typed fields — builtins must be `min`/`max`/`clamp` with
    /// the right arity, every literal-only subexpression must stay in
    /// u32 (`4294967295 + 1` is a compile error at its span, a typo;
    /// everything else saturates), and every divisor must be non-zero
    /// (LAN-2791).
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per value-expression kind; splitting would scatter the operand rules"
    )]
    fn check_value_expr(&mut self, expr: &ValueExprAst, scope: &Scope<'_>) {
        match expr {
            ValueExprAst::Lit(..) | ValueExprAst::Community(..) => {}
            // A bare identifier in a value position resolves innermost
            // `let` first, then parameters (LAN-302 shadowing). A name
            // followed by `(` is a builtin call (the `Call` arm), the
            // same per-position rule parameters already follow.
            ValueExprAst::Ident(name) => self.check_value_ident(name, scope),
            // Purity by construction (LAN-304): function bodies are
            // closed over nothing — every input arrives as a
            // parameter, so `requires_*` analyses stay call-site-local
            // and a call is a pure function of its arguments.
            ValueExprAst::Field(path) if !scope.fields_allowed => {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        path.span,
                        format!("`{}` read inside a function body", path.render()),
                        "functions are closed over nothing",
                    )
                    .with_note(
                        "functions are pure over their parameters (ADR-0103); pass the \
                         field as an argument at the call site",
                    ),
                );
            }
            ValueExprAst::Field(path) => match resolve_field(path) {
                Err(diag) => self.push_diag(diag),
                Ok(resolved) => {
                    if value_field_of(resolved).is_none() {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                path.span,
                                format!("`{}` is not a u32 field", path.render()),
                                "arithmetic operands are u32",
                            )
                            .with_note(
                                "value fields: route.local-pref, route.med, route.as-path.len, \
                                 route.as-path.first, route.as-path.unique-len \
                                 and the community counts (u32); route.origin-as and peer.asn \
                                 (ASNs, no arithmetic)",
                            ),
                        );
                    }
                }
            },
            ValueExprAst::Binary { op, lhs, rhs, span } => {
                self.check_value_expr(lhs, scope);
                self.check_value_expr(rhs, scope);
                self.require_u32_operand(lhs, scope, "arithmetic");
                self.require_u32_operand(rhs, scope, "arithmetic");
                // LAN-2791: arithmetic saturates, but literal-only
                // arithmetic that leaves u32 can only be a typo. Reported
                // at the smallest failing subexpression: both children
                // fold cleanly, this operator fails.
                if let (Some(l), Some(r)) = (fold_const(lhs), fold_const(rhs))
                    && let Err(kind) = checked_arith(*op, l, r)
                {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        *span,
                        format!("this constant expression is invalid: {kind}"),
                        "statically invalid arithmetic",
                    ));
                } else if matches!(op, ArithOp::Div | ArithOp::Rem) && !nonzero_divisor(rhs) {
                    // LAN-2791: a divisor that can be zero would make the
                    // route's data decide an error; require one that cannot.
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            rhs.span(),
                            format!("the divisor of `{}` can be zero", op.symbol()),
                            "divisor must be a non-zero constant",
                        )
                        .with_note(
                            "divide by a non-zero constant, or bound a variable divisor \
                             with `max(divisor, 1)`",
                        ),
                    );
                }
            }
            ValueExprAst::Call { name, args, span } => {
                for arg in args {
                    self.check_value_expr(arg, scope);
                    self.require_u32_operand(arg, scope, &format!("`{}`", name.node));
                }
                let Some(&(_, arity)) = VALUE_BUILTINS
                    .iter()
                    .find(|(builtin, _)| *builtin == name.node)
                else {
                    // A user-defined function (LAN-304): arity-checked
                    // here; the call graph and budgets are validated
                    // in `check_fn_graph`.
                    if let Some(def) = self.file.fn_def(&name.node) {
                        if def.params.len() != args.len() {
                            self.push_diag(
                                Diagnostic::coded(
                                    DiagnosticCode::Typecheck,
                                    *span,
                                    format!(
                                        "function `{}` takes {} argument{} but {} {} supplied",
                                        name.node,
                                        def.params.len(),
                                        if def.params.len() == 1 { "" } else { "s" },
                                        args.len(),
                                        if args.len() == 1 { "was" } else { "were" },
                                    ),
                                    "wrong number of arguments",
                                )
                                .with_label(def.name.span, "function defined here"),
                            );
                        }
                        return;
                    }
                    if self.full() {
                        return;
                    }
                    let mut diag = Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        name.span,
                        format!("unknown function or builtin `{}`", name.node),
                        "not a function or value builtin",
                    );
                    if let Some((kind, span)) = self.symbol_def_of(&name.node) {
                        let note = if kind == "policy" {
                            format!(
                                "`{}` is a policy — policies are predicates, composed with \
                                 `apply({}(...))`, not called for a value",
                                name.node, name.node
                            )
                        } else {
                            format!(
                                "`{}` is {} {kind}, not a function",
                                name.node,
                                article(kind)
                            )
                        };
                        diag = diag
                            .with_note(note)
                            .with_label(span, format!("`{}` is defined here", name.node));
                    } else {
                        diag = with_suggestion(
                            diag,
                            &name.node,
                            VALUE_BUILTINS.iter().map(|(b, _)| (*b, None)).chain(
                                self.file
                                    .fns
                                    .iter()
                                    .map(|f| (f.name.node.as_str(), Some(f.name.span))),
                            ),
                        );
                        if diag.notes.is_empty() {
                            diag = diag.with_note(
                                "value builtins: min(a, b), max(a, b), clamp(x, lo, hi)",
                            );
                        }
                    }
                    self.push_diag(diag);
                    return;
                };
                if args.len() != arity {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        *span,
                        format!(
                            "`{}` takes {arity} argument{} but {} {} supplied",
                            name.node,
                            if arity == 1 { "" } else { "s" },
                            args.len(),
                            if args.len() == 1 { "was" } else { "were" },
                        ),
                        "wrong number of arguments",
                    ));
                    return;
                }
                // Literal-only inverted clamp bounds are a compile
                // error, a typo like literal overflow; any other clamp
                // is `min(max(x, lo), hi)` and never fails (LAN-2791).
                if name.node == "clamp"
                    && let (Some(lo), Some(hi)) = (fold_const(&args[1]), fold_const(&args[2]))
                    && lo > hi
                {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        *span,
                        format!("clamp bounds are inverted: lo ({lo}) > hi ({hi})"),
                        "this clamp always returns hi",
                    ));
                }
            }
        }
    }

    /// LAN-2794: arithmetic, builtins and function arguments take u32
    /// values; an ASN or a community there is reported at the operand.
    fn require_u32_operand(&mut self, operand: &ValueExprAst, scope: &Scope<'_>, position: &str) {
        let ty = value_type(operand, scope);
        let note = match ty {
            ValueType::U32 => return,
            ValueType::Asn => {
                "compare an ASN with `==`, `!=`, `>=` or `<=` against an integer literal or \
                 u32 parameter, or probe an asn-set; arithmetic on ASNs has no meaning"
            }
            ValueType::Community => {
                "compare a community with `==` or `!=` against a community literal, probe a \
                 community-set, or add or remove it"
            }
        };
        self.push_diag(
            Diagnostic::coded(
                DiagnosticCode::Typecheck,
                operand.span(),
                format!("{position} takes u32 values, but this is {}", ty.describe()),
                format!("{} take no arithmetic", ty.plural()),
            )
            .with_note(note),
        );
    }

    /// LAN-2794: whether two compared values' types meet. Each side is its
    /// type and whether it is a compile-time constant. An ASN compares with
    /// an ASN (`==`/`!=`) or a constant u32 (any operator); a community with
    /// a community (`==`/`!=`), a literal `65000:1` included; u32 with u32.
    fn check_compare_types(
        &mut self,
        lhs: (ValueType, bool),
        rhs: (ValueType, bool),
        op: CmpOp,
        span: Span,
    ) {
        let ordering = matches!(op, CmpOp::Ge | CmpOp::Le);
        let problem = match (lhs, rhs) {
            ((ValueType::Asn, _), (ValueType::Asn, _)) if ordering => {
                Some("two ASNs compare with `==` and `!=` only")
            }
            ((ValueType::Community, _), (ValueType::Community, _)) if ordering => {
                Some("communities compare with `==` and `!=` only")
            }
            ((ValueType::U32, _), (ValueType::U32, _))
            | ((ValueType::Asn, _), (ValueType::Asn, _))
            | ((ValueType::Community, _), (ValueType::Community, _)) => None,
            ((ValueType::Asn, _), (ValueType::U32, constant))
            | ((ValueType::U32, constant), (ValueType::Asn, _)) => (!constant).then_some(
                "an ASN compares with an ASN, an integer literal or a u32 parameter, \
                     not a runtime u32 value",
            ),
            ((ValueType::Community, _), (ValueType::U32, _))
            | ((ValueType::U32, _), (ValueType::Community, _)) => Some(if ordering {
                "communities compare with `==` and `!=` only"
            } else {
                "a community compares with a community: a literal such as `65000:1`, a \
                 binding, or a parameter declared `community`"
            }),
            ((ValueType::Asn, _), (ValueType::Community, _))
            | ((ValueType::Community, _), (ValueType::Asn, _)) => {
                Some("an ASN and a community never compare equal; they are different kinds")
            }
        };
        if let Some(problem) = problem {
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Typecheck,
                span,
                format!("{} compared with {}", lhs.0.describe(), rhs.0.describe()),
                problem,
            ));
        }
    }

    /// LAN-2794: a binding or parameter probes a set of its own kind. An
    /// ASN (or a u32 parameter, a constant ASN) probes an asn-set; a
    /// community probes a community-set whose members are all standard. A
    /// runtime u32 probes neither: that is how a community matched an ASN.
    fn check_probe_kind(
        &mut self,
        ident: &Spanned<String>,
        (ty, constant): (ValueType, bool),
        set: &Spanned<String>,
        kind: DatasetKind,
    ) {
        let problem = match (ty, kind) {
            (ValueType::Asn, DatasetKind::Asn) => None,
            (ValueType::U32, DatasetKind::Asn) if constant => None,
            (ValueType::Community, DatasetKind::Community) => {
                self.check_set_member_kinds(
                    set,
                    crate::ir::CommunityAttribute::Standard,
                    &format!("{} in", ident.node),
                    &format!("route.any-community in {}", set.node),
                );
                None
            }
            (ValueType::U32, DatasetKind::Asn) => Some(
                "bind an ASN instead: a loop over `route.as-path` or an asn-set, or \
                 `let x = route.origin-as`",
            ),
            (ValueType::U32, _) => Some(
                "bind a community instead: a loop over `route.communities`, or a parameter \
                 declared `community`",
            ),
            (ValueType::Asn, _) => Some("an ASN probes an asn-set"),
            (ValueType::Community, _) => Some("a community probes a community-set"),
        };
        if let Some(note) = problem {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    ident.span.to(set.span),
                    format!(
                        "`{}` is {}, but `{}` is {} {kind}",
                        ident.node,
                        ty.describe(),
                        set.node,
                        article(&kind.to_string())
                    ),
                    "a value probes a set of its own kind",
                )
                .with_note(note),
            );
        }
    }

    /// A bare identifier in a value position (LAN-302): innermost `let`
    /// binding, else parameter (a `community` parameter is a community
    /// value, LAN-2794), else a spanned unknown-name diagnostic suggesting
    /// across both.
    fn check_value_ident(&mut self, name: &Spanned<String>, scope: &Scope<'_>) {
        if scope.is_local(&name.node)
            || scope.is_param(&name.node)
            || scope.typed_param(&name.node) == Some(ParamType::Community)
        {
            return;
        }
        if self.typed_param_misused(name, scope, "a u32 value") {
            return;
        }
        let mut diag = Diagnostic::coded(
            DiagnosticCode::Typecheck,
            name.span,
            format!("unknown parameter or binding `{}`", name.node),
            "not a parameter or `let` binding in scope",
        );
        if let Some(suggestion) = closest(
            &name.node,
            scope.params.iter().copied().chain(scope.local_names()),
        ) {
            diag = diag.with_note(format!("did you mean `{suggestion}`?"));
        }
        self.push_diag(diag);
    }

    /// A compile-time-constant u32 position (prepend operands/counts,
    /// `apply` arguments, `contains` ASNs): literals and parameters
    /// only. `let` bindings are runtime values and get a dedicated
    /// diagnostic instead of "unknown parameter" (LAN-302).
    fn check_u32_arg(&mut self, arg: &U32Arg, scope: &Scope<'_>) {
        let U32Arg::Param(name) = arg else { return };
        if scope.is_param(&name.node) {
            return;
        }
        if self.typed_param_misused(name, scope, "a u32 value") {
            return;
        }
        if scope.is_local(&name.node) {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    name.span,
                    format!("`{}` is a `let` binding", name.node),
                    "this position needs a literal or parameter",
                )
                .with_note("bindings are runtime values; this argument is fixed at compile time"),
            );
            return;
        }
        let mut diag = Diagnostic::coded(
            DiagnosticCode::Typecheck,
            name.span,
            format!("unknown parameter `{}`", name.node),
            "not a parameter of this policy",
        );
        if let Some(suggestion) = closest(&name.node, scope.params.iter().copied()) {
            diag = diag.with_note(format!("did you mean `{suggestion}`?"));
        }
        self.push_diag(diag);
    }

    /// A parameter in a position of another type: reports it and returns
    /// true. The caller has already accepted the types the position takes.
    fn typed_param_misused(
        &mut self,
        name: &Spanned<String>,
        scope: &Scope<'_>,
        wanted: &str,
    ) -> bool {
        let Some(ty) = scope.param_type(&name.node) else {
            return false;
        };
        self.push_diag(Diagnostic::coded(
            DiagnosticCode::Typecheck,
            name.span,
            format!(
                "parameter `{}` is {} {}, but this position needs {wanted}",
                name.node,
                ty.article(),
                ty.keyword()
            ),
            "parameter type mismatch",
        ));
        true
    }

    /// A typed parameter where a set name goes: `route.prefix in p`,
    /// `x in p`. `wanted` lists the set types the position accepts.
    fn check_set_param(&mut self, set: &Spanned<String>, ty: ParamType, wanted: &[ParamType]) {
        if !wanted.contains(&ty) {
            let names: Vec<_> = wanted
                .iter()
                .map(|ty| format!("`{}`", ty.keyword()))
                .collect();
            self.push_diag(Diagnostic::coded(
                DiagnosticCode::Typecheck,
                set.span,
                format!(
                    "parameter `{}` is {} {}, but this probe needs {}",
                    set.node,
                    ty.article(),
                    ty.keyword(),
                    names.join(" or ")
                ),
                "parameter type mismatch",
            ));
        }
    }

    /// A policy reference (`apply(p(...))` or `apply p(...)`): the policy
    /// exists, and its arguments match its parameters in number and type.
    /// Returns the referenced policy when it exists.
    fn check_policy_ref(
        &mut self,
        policy: &Spanned<String>,
        args: &[Spanned<CallArg>],
        span: Span,
        scope: &Scope<'_>,
    ) -> Option<&'a PolicyDef> {
        // `policy` returns the `'a` borrow, independent of `self`
        // (diagnostics below need `&mut self`).
        let Some(target) = self.policy(&policy.node) else {
            if self.full() {
                return None;
            }
            let mut diag = Diagnostic::coded(
                DiagnosticCode::Typecheck,
                policy.span,
                format!("unknown policy `{}`", policy.node),
                "no policy with this name",
            );
            if let Some((kind, span)) = self.symbol_def_of(&policy.node) {
                diag = diag
                    .with_note(format!(
                        "`{}` is {} {kind}, not a policy — `apply` composes policies",
                        policy.node,
                        article(kind)
                    ))
                    .with_label(span, format!("`{}` is defined here", policy.node));
            } else {
                diag = with_suggestion(
                    diag,
                    &policy.node,
                    self.file
                        .policies
                        .iter()
                        .map(|p| (p.name.node.as_str(), Some(p.name.span))),
                );
            }
            self.push_diag(diag);
            return None;
        };
        self.check_call_args(target, args, Some(scope));
        if target.params.len() != args.len() {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    span,
                    format!(
                        "policy `{}` takes {} argument{} but {} {} supplied",
                        policy.node,
                        target.params.len(),
                        if target.params.len() == 1 { "" } else { "s" },
                        args.len(),
                        if args.len() == 1 { "was" } else { "were" },
                    ),
                    "wrong number of arguments",
                )
                .with_label(target.name.span, "policy defined here"),
            );
        }
        Some(target)
    }

    /// `apply p(args)` as a statement: the callee runs in place, so unlike
    /// `apply(p)` it may hold `let`, `for`, function calls and its own
    /// calls. Cycles and depth are checked over the whole `apply` graph.
    fn check_call_stmt(&mut self, call: &CallStmt, scope: &Scope<'_>) {
        self.check_policy_ref(&call.policy, &call.args, call.span, scope);
    }

    /// The arguments of a policy reference against the callee's parameter
    /// types. `scope` is the caller's inside `apply`, where a name may be
    /// one of its parameters; `None` in a test `expect`.
    fn check_call_args(
        &mut self,
        target: &PolicyDef,
        args: &[Spanned<CallArg>],
        scope: Option<&Scope<'_>>,
    ) {
        for (index, arg) in args.iter().enumerate().take(target.param_types.len()) {
            // Only diagnostics come of the checks below.
            if self.full() {
                return;
            }
            let ty = target.param_types[index];
            if let (Some(scope), CallArg::Name(name)) = (scope, &arg.node)
                && scope.is_local(name)
            {
                // A `let` shadows a parameter of the same name here as in
                // value positions, and a binding is a runtime value, not a
                // compile-time argument.
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        arg.span,
                        format!("`{name}` is a `let` binding"),
                        "a call argument needs a literal, a set or a parameter",
                    )
                    .with_note(
                        "bindings are runtime values; arguments are fixed at compile time. \
                         A `let` of the same name shadows a parameter here, so rename it",
                    ),
                );
                continue;
            }
            if let (Some(scope), CallArg::Name(name)) = (scope, &arg.node) {
                // A u32 position keeps its established checks: parameter,
                // `let` binding, or unknown name.
                if ty == ParamType::U32 && scope.typed_param(name).is_none() {
                    self.check_u32_arg(&U32Arg::Param(Spanned::new(name.clone(), arg.span)), scope);
                    continue;
                }
                if let Some(caller) = scope.param_type(name) {
                    if caller != ty {
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            arg.span,
                            format!(
                                "parameter `{name}` is {} {}, but `{}` takes {} {}",
                                caller.article(),
                                caller.keyword(),
                                target.params[index].node,
                                ty.article(),
                                ty.keyword()
                            ),
                            "parameter type mismatch",
                        ));
                    }
                    continue;
                }
            }
            if let Err(reason) = check_call_arg(self.file, target, index, &arg.node) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        arg.span,
                        reason,
                        "invalid argument",
                    )
                    .with_label(target.params[index].span, "parameter declared here"),
                );
            }
        }
    }

    // ── expressions ─────────────────────────────────────────────────

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive per-field/type dispatch; splitting would scatter the match"
    )]
    fn check_expr(&mut self, expr: &Expr, scope: &Scope<'_>) {
        match expr {
            Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
                self.check_expr(lhs, scope);
                self.check_expr(rhs, scope);
            }
            Expr::Not(inner, _) => self.check_expr(inner, scope),
            Expr::Cmp { field, op, rhs, .. } => self.check_cmp(field, *op, rhs, scope),
            // LAN-299: both sides of a value comparison are u32 value
            // expressions; all four operators apply (the checked
            // evaluation model has no unordered u32 fields).
            Expr::ValueCmp { lhs, op, rhs, span } => {
                self.check_value_expr(lhs, scope);
                self.check_value_expr(rhs, scope);
                // LAN-2794: both sides' types must meet.
                self.check_compare_types(
                    (value_type(lhs, scope), is_constant(lhs, scope)),
                    (value_type(rhs, scope), is_constant(rhs, scope)),
                    *op,
                    *span,
                );
            }
            Expr::In { field, set } => self.check_in(field, set, scope),
            // LAN-303: `<binding> in <set>` — an ASN against an asn-set,
            // or a community against a community-set's standard members.
            Expr::IdentIn { ident, set } => {
                // LAN-2794: the probed value's type: a binding's own, a
                // `community` parameter, or a u32 parameter (a constant).
                let value = if let Some(ty) = scope.local_type(&ident.node) {
                    Some((ty, scope.local_is_constant(&ident.node)))
                } else if scope.typed_param(&ident.node) == Some(ParamType::Community) {
                    Some((ValueType::Community, true))
                } else if scope.is_param(&ident.node) {
                    Some((ValueType::U32, true))
                } else {
                    self.check_value_ident(ident, scope);
                    None
                };
                let set_kind = if let Some(ty) = scope.typed_param(&set.node) {
                    self.check_set_param(set, ty, &[ParamType::AsnSet, ParamType::CommunitySet]);
                    match ty {
                        ParamType::AsnSet => Some(DatasetKind::Asn),
                        ParamType::CommunitySet => Some(DatasetKind::Community),
                        _ => None,
                    }
                } else if self.set_kind_of(&set.node) == Some("asn-set") {
                    Some(DatasetKind::Asn)
                } else if self.set_kind_of(&set.node) == Some("community-set") {
                    Some(DatasetKind::Community)
                } else {
                    self.dataset_of(&set.node)
                        .map(|decl| decl.kind)
                        .filter(|kind| *kind != DatasetKind::Prefix)
                };
                if let (Some(value), Some(kind)) = (value, set_kind) {
                    self.check_probe_kind(ident, value, set, kind);
                }
                if scope.typed_param(&set.node).is_some()
                    || matches!(
                        self.set_kind_of(&set.node),
                        Some("asn-set" | "community-set")
                    )
                {
                    // Resolved above.
                } else if let Some(decl) = self.dataset_of(&set.node) {
                    // LAN-305: asn-set / community-set datasets probe
                    // exactly like their in-language kinds; prefix
                    // datasets are not u32-probeable.
                    if decl.kind == DatasetKind::Prefix {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                set.span,
                                format!(
                                    "`{}` is a prefix-set dataset; bindings are u32 values and cannot probe prefixes",
                                    set.node
                                ),
                                "wrong dataset kind",
                            )
                            .with_label(decl.kind_span, "declared here"),
                        );
                    }
                } else if self.full() {
                    // The compile already fails; no diagnostic to build.
                } else {
                    let mut diag = Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        set.span,
                        format!("unknown asn-set or community-set `{}`", set.node),
                        "binding membership probes asn-sets and community-sets",
                    );
                    if let Some((kind, span)) = self.symbol_def_of(&set.node) {
                        let note = if kind == "prefix-set" {
                            format!(
                                "`{}` is a prefix-set; bindings are u32 values and cannot \
                                 probe prefixes",
                                set.node
                            )
                        } else {
                            format!(
                                "`{}` is {} {kind}, not an asn-set or community-set",
                                set.node,
                                article(kind)
                            )
                        };
                        diag = diag
                            .with_note(note)
                            .with_label(span, format!("`{}` is defined here", set.node));
                    } else {
                        diag = with_suggestion(
                            diag,
                            &set.node,
                            self.file
                                .asn_sets
                                .iter()
                                .map(|s| &s.name)
                                .chain(self.file.community_sets.iter().map(|s| &s.name))
                                .chain(self.dataset_names(DatasetKind::Asn))
                                .chain(self.dataset_names(DatasetKind::Community))
                                .map(|n| (n.node.as_str(), Some(n.span))),
                        );
                    }
                    self.push_diag(diag);
                }
            }
            Expr::HasParam { field, param } => match resolve_field(field) {
                Err(diag) => self.push_diag(diag),
                Ok(resolved)
                    if membership_param(resolved) == Some(ParamType::CommunitySet)
                        && self.names_community_set(&param.node, scope) =>
                {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            param.span,
                            format!(
                                "`{}` is a community-set, not a single community",
                                param.node
                            ),
                            "`has` tests a single value",
                        )
                        .with_note(format!(
                            "use `{} in {}`",
                            field.render(),
                            param.node
                        )),
                    );
                }
                Ok(Field::Communities) => {
                    if scope.typed_param(&param.node) != Some(ParamType::Community)
                        && !self.typed_param_misused(param, scope, "a `community` parameter")
                    {
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            param.span,
                            format!("unknown `community` parameter `{}`", param.node),
                            "`has` takes a community literal or a `community` parameter",
                        ));
                    }
                }
                Ok(_) => self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        field.span.to(param.span),
                        format!(
                            "`{}` cannot be probed with a `community` parameter",
                            field.render()
                        ),
                        "`community` parameters are standard communities",
                    )
                    .with_note("`has <parameter>` works on route.communities"),
                ),
            },
            // LAN-2790: a presence test for the optional values a
            // condition can see as missing (or as their default).
            Expr::Exists { field, span } => match resolve_field(field) {
                Err(diag) => self.push_diag(diag),
                Ok(resolved) => {
                    if optional_field(resolved).is_none() {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                *span,
                                format!("`exists` does not support `{}`", field.render()),
                                "no presence test for this field",
                            )
                            .with_note(
                                "presence tests support only: route.origin-as, peer.asn, \
                                 route.as-path.first, route.as-path.unique-len, \
                                 route.med, route.local-pref, route.next-hop",
                            ),
                        );
                    }
                }
            },
            Expr::Has { field, lit } => match resolve_field(field) {
                Err(diag) => self.push_diag(diag),
                Ok(resolved) => {
                    let expected = match resolved {
                        Field::Communities => Some(CommunityKind::Standard),
                        Field::LargeCommunities => Some(CommunityKind::Large),
                        Field::ExtCommunities => Some(CommunityKind::Ext),
                        _ => None,
                    };
                    match expected {
                            None => self.push_diag(
                                Diagnostic::coded(
                                    DiagnosticCode::Typecheck,
                                    field.span,
                                    format!("`has` is not defined on `{}`", field.render()),
                                    "`has` probes a community list",
                                )
                                .with_note(
                                    "`has` works on route.communities, route.large-communities, and route.ext-communities",
                                ),
                            ),
                            Some(kind) if lit.node.kind() != kind => self.push_diag(
                                Diagnostic::coded(
                                    DiagnosticCode::Typecheck,
                                    lit.span,
                                    format!(
                                        "community kind mismatch: `{}` holds {} communities but this is {}",
                                        field.render(),
                                        kind_describe(kind),
                                        kind_literal(lit.node.kind()),
                                    ),
                                    "wrong community kind",
                                )
                                .with_note(format!(
                                    "match it via `route.{}`",
                                    kind_field(lit.node.kind())
                                )),
                            ),
                            Some(_) => {}
                        }
                }
            },
            Expr::Matches { field, pattern } => {
                self.require_as_path(field, "matches");
                if let Err(error) = AsPathRegex::new(&pattern.node) {
                    self.push_diag(Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        pattern.span,
                        error,
                        "regex does not compile",
                    ));
                }
            }
            Expr::Contains { field, asn } => {
                self.require_as_path(field, "contains");
                if let U32Arg::Param(name) = asn
                    && !scope.is_param(&name.node)
                    && !scope.is_local(&name.node)
                    && self.file.asn_set(&name.node).is_some()
                {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            name.span,
                            format!(
                                "`contains` takes one AS, not the asn-set `{}`",
                                name.node
                            ),
                            "an asn-set cannot be passed to `contains`",
                        )
                        .with_note(format!(
                            "use a loop: `for asn in route.as-path {{ if asn in {} {{ reject }} }}`",
                            name.node
                        )),
                    );
                } else {
                    self.check_u32_arg(asn, scope);
                }
            }
            Expr::Apply { policy, args, span } => {
                let Some(target) = self.check_policy_ref(policy, args, *span, scope) else {
                    return;
                };
                if let Some(at) = first_action(target, |a| matches!(a, ActionStmt::Done(_))) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!("cannot `apply(...)` policy `{}`: it contains `done`", policy.node),
                            "a predicate cannot end the calling policy",
                        )
                        .with_label(at, "`done` here")
                        .with_note("use `accept` to return true, or call the policy with an `apply` statement"),
                    );
                }
                // A policy with an `apply` statement runs another policy's
                // terms, which a pure predicate cannot.
                if let Some(call_span) = first_call_stmt(target) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!(
                                "cannot `apply(...)` policy `{}`: it runs another policy",
                                policy.node
                            ),
                            "`apply(...)` targets cannot hold `apply` statements",
                        )
                        .with_label(call_span, "first `apply` statement is here")
                        .with_note(
                            "`apply(...)` inlines the target as a pure predicate, with no term \
                             walk to run a called policy in; test the called policy directly",
                        ),
                    );
                }
                // LAN-302: `apply` inlines its target as a pure
                // predicate expression — there is no term walk to
                // execute the target's `Bind` terms in, so a target
                // that declares bindings is rejected here rather than
                // given silently divergent semantics. LAN-304 `fn` is
                // the designed vehicle for composing computed values.
                if let Some(let_span) =
                    first_action(target, |a| matches!(a, ActionStmt::Let { .. }))
                {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!(
                                "cannot `apply` policy `{}`: it declares `let` bindings",
                                policy.node
                            ),
                            "`apply` targets cannot use `let`",
                        )
                        .with_label(let_span, "first `let` is here")
                        .with_note(
                            "`apply` inlines the target as a pure predicate; factor the \
                             shared value into the applying policy instead",
                        ),
                    );
                }
                // LAN-303: loops execute per iteration; a pure inlined
                // predicate has no walk to run them in — same rule as
                // `let` above.
                if let Some(loop_span) = first_loop(target) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!(
                                "cannot `apply` policy `{}`: it contains a `for` loop",
                                policy.node
                            ),
                            "`apply` targets cannot use `for`",
                        )
                        .with_label(loop_span, "first `for` is here")
                        .with_note(
                            "`apply` inlines the target as a pure predicate; keep loops \
                             in the applying policy instead",
                        ),
                    );
                }
                // LAN-304: a function call is sugar for a scope of
                // `let` bindings, so it rides the same rule — a pure
                // inlined predicate has no walk to execute binds in.
                if let Some(call_span) = first_fn_call(target, self.file) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!(
                                "cannot `apply` policy `{}`: it calls functions",
                                policy.node
                            ),
                            "`apply` targets cannot call functions",
                        )
                        .with_label(call_span, "first call is here")
                        .with_note(
                            "`apply` inlines the target as a pure predicate, and a call \
                             lowers to binding terms a predicate cannot execute; call the \
                             function in the applying policy instead",
                        ),
                    );
                }
            }
        }
    }

    fn require_as_path(&mut self, field: &FieldPath, op: &str) {
        match resolve_field(field) {
            Err(diag) => self.push_diag(diag),
            Ok(Field::AsPath) => {}
            Ok(_) => self.push_diag(Diagnostic::coded(
                DiagnosticCode::Typecheck,
                field.span,
                format!("`{op}` is not defined on `{}`", field.render()),
                format!("`{op}` works on route.as-path"),
            )),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per field type; splitting would scatter the comparison rules"
    )]
    fn check_cmp(&mut self, field: &FieldPath, op: CmpOp, rhs: &Rhs, scope: &Scope<'_>) {
        let resolved = match resolve_field(field) {
            Ok(resolved) => resolved,
            Err(diag) => {
                self.push_diag(diag);
                return;
            }
        };
        if binding_value_cmp(rhs, resolved, scope) {
            if let Rhs::Ident(name) = rhs {
                // LAN-2794: the binding's type meets the field's.
                let field_ty = if matches!(resolved, Field::OriginAs | Field::PeerAsn) {
                    ValueType::Asn
                } else {
                    ValueType::U32
                };
                let binding_ty = scope.local_type(&name.node).unwrap_or(ValueType::U32);
                self.check_compare_types(
                    (field_ty, false),
                    (binding_ty, scope.local_is_constant(&name.node)),
                    op,
                    field.span.to(rhs.span()),
                );
            }
            return;
        }
        let eq_only = |checker: &mut Self| {
            if matches!(op, CmpOp::Ge | CmpOp::Le) {
                checker.push_diag(Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    field.span.to(rhs.span()),
                    format!("`{}` supports only `==` and `!=`", field.render()),
                    "ordering comparison on an unordered field",
                ));
            }
        };
        match resolved {
            // LAN-2794: an ASN orders against an integer literal or u32
            // parameter, for private-range checks, like the u32 fields.
            Field::LocalPref
            | Field::Med
            | Field::AsPathLen
            | Field::PathScalar(_)
            | Field::CommunitiesLen
            | Field::LargeCommunitiesLen
            | Field::ExtCommunitiesLen
            | Field::PeerAsn
            | Field::OriginAs => {
                self.expect_u32_rhs(field, rhs, scope);
            }
            Field::EvpnRouteType => {
                eq_only(self);
                self.check_evpn_route_type_rhs(field, rhs);
            }
            Field::Rpki => {
                eq_only(self);
                self.expect_enum_rhs(field, rhs, RPKI_MEMBERS, scope);
            }
            Field::Aspa => {
                eq_only(self);
                self.expect_enum_rhs(field, rhs, ASPA_MEMBERS, scope);
            }
            Field::RouteType => {
                eq_only(self);
                self.expect_enum_rhs(field, rhs, ROUTE_TYPE_MEMBERS, scope);
            }
            Field::Family => {
                eq_only(self);
                self.expect_enum_rhs(field, rhs, FAMILY_MEMBERS, scope);
            }
            field
                if takes_ip_param(field)
                    && matches!(rhs, Rhs::Ident(name) if scope.typed_param(&name.node) == Some(ParamType::Ip)) =>
            {
                eq_only(self);
            }
            Field::NextHop => {
                eq_only(self);
                self.check_next_hop_rhs(field, rhs);
            }
            Field::PeerAddress => {
                eq_only(self);
                if let Rhs::Ip(addr, span) = rhs {
                    if let Err(why) = crate::sets::check_neighbor_address(*addr) {
                        self.push_diag(Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            *span,
                            format!("invalid peer.address {addr}: {why}"),
                            "match peer.group or peer.asn instead",
                        ));
                    }
                } else {
                    self.push_diag(type_mismatch(field, "an IP address", rhs));
                }
            }
            Field::PeerGroup => {
                eq_only(self);
                if !matches!(rhs, Rhs::Str(_)) {
                    self.push_diag(type_mismatch(field, "a quoted group name", rhs));
                }
            }
            Field::Prefix => {
                eq_only(self);
                if !matches!(rhs, Rhs::Prefix(..)) {
                    self.push_diag(
                        type_mismatch(field, "a prefix literal", rhs)
                            .with_note("for set membership use `route.prefix in <prefix-set>`"),
                    );
                }
            }
            Field::Communities
            | Field::LargeCommunities
            | Field::ExtCommunities
            | Field::AnyCommunity => {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        field.span.to(rhs.span()),
                        format!("`{}` cannot be compared directly", field.render()),
                        "community lists have no `==`",
                    )
                    .with_note(
                        "use `has <community>` for one value or `in <community-set>` for a set",
                    ),
                );
            }
            Field::AsPath => {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        field.span.to(rhs.span()),
                        "`route.as-path` cannot be compared directly",
                        "AS paths have no `==`",
                    )
                    .with_note(
                        "use `route.as-path.len` for length, `.first`, `.unique-len`, `contains <asn>`, or `matches \"<regex>\"`",
                    ),
                );
            }
        }
    }

    /// `route.evpn-route-type` compares against supported Types 1–6.
    /// Unsupported types never enter the RIB, so reject dead comparisons.
    fn check_evpn_route_type_rhs(&mut self, field: &FieldPath, rhs: &Rhs) {
        match rhs {
            Rhs::Int(value, span) if !(1..=6).contains(value) => {
                self.push_diag(Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    *span,
                    format!("EVPN route type {value} out of range"),
                    "must be 1-6 (RFC 7432, RFC 9136, RFC 9251)",
                ));
            }
            Rhs::Int(..) => {}
            other => {
                self.push_diag(type_mismatch(field, "an integer EVPN route type", other));
            }
        }
    }

    /// `route.next-hop` compares against an IP literal or — the one
    /// legal field-vs-field comparison (strict next-hop) —
    /// `peer.address`.
    fn check_next_hop_rhs(&mut self, field: &FieldPath, rhs: &Rhs) {
        match rhs {
            Rhs::Ip(..) => {}
            Rhs::Field(path) => match resolve_field(path) {
                Ok(Field::PeerAddress) => {}
                Ok(_) => self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        path.span,
                        format!(
                            "`route.next-hop` cannot be compared against `{}`",
                            path.render()
                        ),
                        "only `peer.address` is allowed here",
                    )
                    .with_note(
                        "strict next-hop is `route.next-hop == peer.address`; other fields have no next-hop comparison",
                    ),
                ),
                Err(diag) => self.push_diag(diag),
            },
            other => self.push_diag(type_mismatch(
                field,
                "an IP address or `peer.address`",
                other,
            )),
        }
    }

    fn expect_u32_rhs(&mut self, field: &FieldPath, rhs: &Rhs, scope: &Scope<'_>) {
        match rhs {
            Rhs::Int(..) => {}
            Rhs::Ident(name) => {
                self.check_u32_arg(&U32Arg::Param(name.clone()), scope);
            }
            other => self.push_diag(type_mismatch(field, "a u32 value or parameter", other)),
        }
    }

    fn expect_enum_rhs(
        &mut self,
        field: &FieldPath,
        rhs: &Rhs,
        members: &[&str],
        scope: &Scope<'_>,
    ) {
        let Rhs::Ident(name) = rhs else {
            self.push_diag(type_mismatch(
                field,
                &format!("one of {}", member_list(members)),
                rhs,
            ));
            return;
        };
        if members.contains(&name.node.as_str()) {
            return;
        }
        let mut diag = Diagnostic::coded(
            DiagnosticCode::Typecheck,
            name.span,
            format!("`{}` is not a valid `{}` value", name.node, field.render()),
            format!("expected one of {}", member_list(members)),
        );
        if scope.is_local(&name.node) {
            diag = diag.with_note(format!(
                "`{}` is a u32 `let` binding; `{}` is an enum field",
                name.node,
                field.render()
            ));
        } else if scope.is_param(&name.node) {
            diag = diag.with_note(format!(
                "`{}` is a u32 parameter; `{}` is an enum field",
                name.node,
                field.render()
            ));
        } else if let Some(suggestion) = closest(&name.node, members.iter().copied()) {
            diag = diag.with_note(format!("did you mean `{suggestion}`?"));
        }
        self.push_diag(diag);
    }

    /// The set kind an `in` membership test needs for a resolved field,
    /// and a description of what mistakenly-referenced kind a name
    /// actually is (for the wrong-kind note).
    fn set_kind_of(&self, name: &str) -> Option<&'static str> {
        self.sets.get(name).map(|entry| entry.kind)
    }

    /// `remove <kind> in SET` / `not in SET`: removal-only, against a
    /// community-set (not a dataset) that has members of the action's kind
    /// — otherwise `in` removes nothing and `not in` removes everything.
    fn check_remove_in_set(
        &mut self,
        add: bool,
        kind: CommunityKind,
        set: &Spanned<String>,
        negate: bool,
        scope: &Scope<'_>,
    ) {
        let keyword = kind_keyword(kind);
        let form = if negate { "not in" } else { "in" };
        if add {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    set.span,
                    format!("`add {keyword} {form}` is not an action"),
                    "set membership selects arrived values to remove",
                )
                .with_note(format!("use `remove {keyword} {form} {}`", set.node)),
            );
            return;
        }
        if kind == CommunityKind::Any && negate {
            self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    set.span,
                    "`remove any-community not in` is not an action",
                    "an allow-list is per kind",
                )
                .with_note(format!(
                    "write one `remove <kind> not in {}` per kind you scrub",
                    set.node
                )),
            );
            return;
        }
        // A set parameter stands for its argument here, as in every other
        // set position. Its members are known only at instantiation, so
        // the member-kind notes below apply to named sets.
        if let Some(ty) = scope.typed_param(&set.node) {
            self.check_set_param(set, ty, &[ParamType::CommunitySet]);
            return;
        }
        if let Some(def) = self.community_set(&set.node) {
            match removal_set_problem(self.file, def, kind, negate) {
                None => {}
                Some(RemovalSetProblem::OtherKind { member, span }) => {
                    self.push_diag(other_kind_removal(set, member, span, kind, form));
                }
                Some(RemovalSetProblem::NoRouteTargetOrOrigin) => {
                    self.push_diag(ext_not_in_without_rt_ro(set, def.name.span));
                }
                Some(RemovalSetProblem::NoMembers { effect }) => {
                    let mut diag = Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    set.span,
                    format!(
                        "community-set `{}` has no {} members, so `remove {keyword} {form} {}` {effect}",
                        set.node,
                        kind_describe(kind),
                        set.node,
                    ),
                    format!("no {} member", kind_describe(kind)),
                )
                .with_label(def.name.span, format!("`{}` is defined here", set.node));
                    if negate {
                        diag = diag.with_note(format!(
                            "to strip every {}, write `{}`",
                            kind_describe(kind),
                            community_attribute(kind).remove_all_str()
                        ));
                    }
                    self.push_diag(diag);
                }
            }
        } else if let Some(decl) = self.dataset_of(&set.node) {
            // LAN-2785: a community dataset's members are known only at
            // runtime and are filtered by kind there, so it gets none of the
            // member checks above.
            if decl.kind != DatasetKind::Community {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        set.span,
                        format!(
                            "`remove {keyword} {form}` takes a community-set or community \
                             dataset; `{}` is {} {} dataset",
                            set.node,
                            article(&decl.kind.to_string()),
                            decl.kind
                        ),
                        "not a community dataset",
                    )
                    .with_label(decl.kind_span, "declared here"),
                );
            }
        } else {
            self.check_set_reference(
                set,
                "community-set",
                "removal by membership needs a community-set",
                self.file.community_sets.iter().map(|s| &s.name),
            );
        }
    }

    /// Diagnose an `in <set>` reference that must resolve to a set of
    /// `kind`, with wrong-kind and did-you-mean notes. `names` (the
    /// suggestion candidates) is read only for an unknown reference while
    /// diagnostics are still being collected.
    fn check_set_reference<'n>(
        &mut self,
        set: &Spanned<String>,
        kind: &str,
        need: &str,
        names: impl Iterator<Item = &'n Spanned<String>>,
    ) {
        if self.set_kind_of(&set.node) == Some(kind) || self.full() {
            return;
        }
        let mut diag = Diagnostic::coded(
            DiagnosticCode::Typecheck,
            set.span,
            format!("unknown {kind} `{}`", set.node),
            format!("no {kind} with this name"),
        );
        // An exact name match of a different kind beats a typo
        // suggestion (LAN-328): the reference is wrong, not misspelled.
        if let Some((actual, span)) = self.symbol_def_of(&set.node) {
            diag = diag
                .with_note(format!(
                    "`{}` is {} {actual}; {need}",
                    set.node,
                    article(actual)
                ))
                .with_label(span, format!("`{}` is defined here", set.node));
            if kind == "as-path-set" && actual == "asn-set" {
                diag = diag.with_note(format!(
                    "to reject a path containing any listed ASN, use \
                     `for a in route.as-path {{ if a in {} {{ reject }} }}` in a term",
                    set.node
                ));
            }
        } else {
            diag = with_suggestion(
                diag,
                &set.node,
                names.map(|n| (n.node.as_str(), Some(n.span))),
            );
        }
        self.push_diag(diag);
    }

    /// LAN-2794: a kind-specific probe or removal of a named community-set
    /// reads only members of its own kind, so a member of another kind is
    /// a compile error pointing at `instead` (the kind-agnostic form).
    /// Returns whether it reported one. Set parameters and datasets are
    /// known only at runtime and filter by kind there.
    fn check_set_member_kinds(
        &mut self,
        set: &Spanned<String>,
        attribute: crate::ir::CommunityAttribute,
        form: &str,
        instead: &str,
    ) -> bool {
        if self.community_set(&set.node).is_none() {
            return false;
        }
        let Some(member) = self.file.other_community_member(&set.node, attribute) else {
            return false;
        };
        let other = attribute_describe(member.node.attribute());
        self.push_diag(
            Diagnostic::coded(
                DiagnosticCode::Typecheck,
                set.span,
                format!(
                    "community-set `{}` has {} {other} member, but `{form}` reads only {} \
                     communities",
                    set.node,
                    article(other),
                    attribute_describe(attribute)
                ),
                "a member of another kind",
            )
            .with_label(member.span, format!("{} {other} member", article(other)))
            .with_note(format!(
                "for a set that mixes kinds, write `{instead}`, or split the set by kind"
            )),
        );
        true
    }

    fn check_in(&mut self, field: &FieldPath, set: &Spanned<String>, scope: &Scope<'_>) {
        let resolved = match resolve_field(field) {
            Ok(resolved) => resolved,
            Err(diag) => {
                self.push_diag(diag);
                return;
            }
        };
        // LAN-305: a dataset reference resolves like a set of its
        // declared kind; a wrong-kind dataset is the same class of
        // error as a wrong-kind set.
        let param = membership_param(resolved);
        if let (Some(wanted), Some(ty)) = (param, scope.typed_param(&set.node)) {
            self.check_set_param(set, ty, &[wanted]);
            return;
        }
        if let (Some(expected), Some(decl)) = (
            param.and_then(ParamType::set_kind),
            self.dataset_of(&set.node),
        ) {
            if decl.kind != expected {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        set.span,
                        format!(
                            "`{}` is a {} dataset but this probe needs a {expected}",
                            set.node, decl.kind
                        ),
                        "wrong dataset kind",
                    )
                    .with_label(decl.kind_span, "declared here"),
                );
            }
            return;
        }
        match resolved {
            // Right-kind datasets are valid `in` targets (LAN-305), so
            // they are suggestion candidates alongside the sets.
            Field::Prefix | Field::NextHop | Field::PeerAddress => self.check_set_reference(
                set,
                "prefix-set",
                match resolved {
                    Field::NextHop => "`route.next-hop in` needs a prefix-set",
                    Field::PeerAddress => "`peer.address in` needs a prefix-set",
                    _ => "`route.prefix in` needs a prefix-set",
                },
                self.file
                    .prefix_sets
                    .iter()
                    .map(|s| &s.name)
                    .chain(self.dataset_names(DatasetKind::Prefix)),
            ),
            Field::Communities
            | Field::LargeCommunities
            | Field::ExtCommunities
            | Field::AnyCommunity => {
                self.check_set_reference(
                    set,
                    "community-set",
                    "community membership needs a community-set",
                    self.file
                        .community_sets
                        .iter()
                        .map(|s| &s.name)
                        .chain(self.dataset_names(DatasetKind::Community)),
                );
                if let Some(attribute) = community_attribute_of(resolved) {
                    self.check_set_member_kinds(
                        set,
                        attribute,
                        &format!("{} in", field.render()),
                        &format!("route.any-community in {}", set.node),
                    );
                }
            }
            Field::AsPath => self.check_set_reference(
                set,
                "as-path-set",
                "`route.as-path in` needs an as-path-set",
                self.file.as_path_sets.iter().map(|s| &s.name),
            ),
            Field::OriginAs | Field::PeerAsn | Field::PathScalar(_) => self.check_set_reference(
                set,
                "asn-set",
                "ASN membership needs an asn-set",
                self.file
                    .asn_sets
                    .iter()
                    .map(|s| &s.name)
                    .chain(self.dataset_names(DatasetKind::Asn)),
            ),
            _ => self.push_diag(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    field.span.to(set.span),
                    format!("`in` is not defined on `{}`", field.render()),
                    "`in` tests set membership",
                )
                .with_note(
                    "`in` works on route.prefix / route.next-hop / peer.address (prefix-sets), community lists \
                     (community-sets), and route.origin-as / peer.asn / route.as-path.first / \
                     route.as-path.unique-len (asn-sets), or route.as-path (as-path-sets)",
                ),
            ),
        }
    }

    // ── apply DAG ───────────────────────────────────────────────────

    /// Policies referenced through `apply` must form a DAG. Reports one
    /// diagnostic per cycle, naming the full path.
    fn check_apply_dag(&mut self) {
        let edges = apply_edges(self.file);
        let mut done: HashSet<&str> = HashSet::new();
        for policy in &self.file.policies {
            let name = policy.name.node.as_str();
            if done.contains(name) {
                continue;
            }
            let mut path: Vec<&str> = Vec::new();
            if let Some((cycle, span)) = find_cycle(name, &edges, &mut path, &mut done) {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        span,
                        format!("`apply` cycle: {}", cycle.join(" -> ")),
                        "this `apply` closes the cycle",
                    )
                    .with_note("policy composition must form a DAG (no recursion)"),
                );
            }
        }
    }

    /// Bound `apply` composition depth and worst-case inlined size
    /// (LAN-290; [`MAX_APPLY_DEPTH`] / [`MAX_APPLY_EXPANSION`]).
    /// Lowering inlines applies recursively and trusts the
    /// typechecker, so both bounds are enforced here, before any
    /// lowering runs. Costs are parameter-independent (arguments are
    /// `u32` constants), so one analysis covers every monomorphization.
    /// The walk is iterative (Kahn topological order) — the checker
    /// itself cannot overflow on a deep chain — and policies on an
    /// `apply` cycle (diagnosed by [`Self::check_apply_dag`]) never
    /// become ready and are skipped. A policy over a limit gets one
    /// diagnostic and poisons its dependents (their costs clamp to
    /// trivial), so a single root cause does not cascade. `fns` folds
    /// LAN-304 function inlining into the same DP: every call site
    /// charges the callee's fully-inlined cost.
    fn check_apply_bounds(&mut self, fns: &HashMap<&'a str, FnCost>) {
        let file = self.file;
        let edges = apply_edges(file);
        // Kahn scaffolding: a policy is ready once every *known* apply
        // target (unknown names are diagnosed elsewhere) is processed.
        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut pending: HashMap<&str, usize> = HashMap::new();
        let mut ready: VecDeque<&str> = VecDeque::new();
        // Seed each name once — a duplicate `policy` is diagnosed
        // elsewhere but this pass still runs, and `edges`/`defs` key by
        // name; seeding per `file.policies` entry would push a duplicate
        // reverse-edge while `pending.insert` kept one count, underflowing
        // the decrement below (mirrors the `check_fns` guard).
        let mut seeded: HashSet<&str> = HashSet::new();
        for policy in &file.policies {
            let name = policy.name.node.as_str();
            if !seeded.insert(name) {
                continue;
            }
            let known: Vec<&str> = edges[name]
                .iter()
                .map(|&(target, _)| target)
                .filter(|target| edges.contains_key(target))
                .collect();
            if known.is_empty() {
                ready.push_back(name);
            } else {
                pending.insert(name, known.len());
                for target in known {
                    dependents.entry(target).or_default().push(name);
                }
            }
        }
        let defs: HashMap<&str, &PolicyDef> = file
            .policies
            .iter()
            .map(|p| (p.name.node.as_str(), p))
            .collect();
        let mut depth: HashMap<&str, u32> = HashMap::new();
        let mut pred_cost: HashMap<&str, u64> = HashMap::new();
        let mut calls: HashMap<&str, InlineCost> = HashMap::new();
        let mut poisoned: HashSet<&str> = HashSet::new();
        while let Some(name) = ready.pop_front() {
            if let Some(diag) = bound_policy(
                defs[name],
                &edges[name],
                file,
                fns,
                &mut depth,
                &mut pred_cost,
                &mut calls,
                &mut poisoned,
            ) {
                self.push_diag(diag);
            }
            for &dependent in dependents.get(name).into_iter().flatten() {
                let left = pending.get_mut(dependent).expect("counted above");
                *left -= 1;
                if *left == 0 {
                    ready.push_back(dependent);
                }
            }
        }
    }

    // ── tests ───────────────────────────────────────────────────────

    #[expect(
        clippy::too_many_lines,
        reason = "fixture fields, dataset overrides, and expect arity in one linear pass"
    )]
    fn check_tests(&mut self) {
        for test in &self.file.tests {
            let mut seen_fields: HashMap<&'static str, Span> = HashMap::new();
            for field in &test.route {
                let (name, span) = route_field_name(field);
                if let Some(&first) = seen_fields.get(name) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            span,
                            format!("duplicate route fixture field `{name}`"),
                            "already set",
                        )
                        .with_label(first, "first set here"),
                    );
                } else {
                    seen_fields.insert(name, span);
                }
                match field {
                    RouteField::Rpki(value) => {
                        self.check_fixture_enum(value, "rpki", RPKI_MEMBERS);
                    }
                    RouteField::Aspa(value) => {
                        self.check_fixture_enum(value, "aspa", ASPA_MEMBERS);
                    }
                    RouteField::RouteType(value) => {
                        self.check_fixture_enum(value, "route-type", ROUTE_TYPE_MEMBERS);
                    }
                    RouteField::Family(value) => {
                        self.check_fixture_enum(value, "family", FAMILY_MEMBERS);
                    }
                    RouteField::EvpnRouteType(value, span) => {
                        if *value > 255 {
                            self.push_diag(Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                *span,
                                format!("EVPN route type {value} out of range"),
                                "must be 0-255",
                            ));
                        }
                    }
                    RouteField::Communities(lits, _) => {
                        self.check_fixture_community_kinds(lits, CommunityKind::Standard);
                    }
                    RouteField::LargeCommunities(lits, _) => {
                        self.check_fixture_community_kinds(lits, CommunityKind::Large);
                    }
                    RouteField::ExtCommunities(lits, _) => {
                        self.check_fixture_community_kinds(lits, CommunityKind::Ext);
                    }
                    RouteField::AsPath(value) => {
                        if let Err(error) = super::testing::parse_fixture_as_path(&value.node) {
                            // Point at the offending character when the
                            // literal has no escapes (string offsets then
                            // map 1:1 past the opening quote).
                            let span = if value.node.contains(['\\', '"']) {
                                value.span
                            } else {
                                let start = value.span.start + 1 + error.offset;
                                Span {
                                    start,
                                    end: start + error.len,
                                    file: value.span.file,
                                }
                            };
                            self.push_diag(
                                Diagnostic::coded(
                                    DiagnosticCode::Typecheck,
                                    span,
                                    format!("invalid fixture `as-path`: {}", error.message),
                                    "not an AS path",
                                )
                                .with_note(
                                    "write space-separated ASNs, with `{...}` for an AS_SET \
                                     (e.g. \"64500 {64501 64502}\")",
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
            // LAN-305: dataset overrides must name declared datasets,
            // once each, with members of the declared kind.
            let mut seen_datasets: HashMap<&str, Span> = HashMap::new();
            for def in &test.datasets {
                if let Some(&first) = seen_datasets.get(def.name.node.as_str()) {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            def.name.span,
                            format!("duplicate dataset override `{}`", def.name.node),
                            "already provided",
                        )
                        .with_label(first, "first override is here"),
                    );
                } else {
                    seen_datasets.insert(&def.name.node, def.name.span);
                }
                let Some(decl) = self.dataset_of(&def.name.node) else {
                    if self.full() {
                        continue;
                    }
                    let mut diag = Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        def.name.span,
                        format!("unknown dataset `{}`", def.name.node),
                        "no dataset declared with this name",
                    );
                    if let Some((kind, span)) = self.symbol_def_of(&def.name.node) {
                        diag = diag
                            .with_note(format!(
                                "`{}` is {} {kind}, not a dataset — overrides fill declared \
                                 datasets",
                                def.name.node,
                                article(kind)
                            ))
                            .with_label(span, format!("`{}` is defined here", def.name.node));
                    } else {
                        diag = with_suggestion(
                            diag,
                            &def.name.node,
                            self.file
                                .datasets
                                .iter()
                                .map(|d| (d.name.node.as_str(), Some(d.name.span))),
                        );
                    }
                    self.push_diag(diag);
                    continue;
                };
                for entry in &def.entries {
                    let ok = matches!(
                        (&entry.node, decl.kind),
                        (DatasetEntryAst::Prefix(_), DatasetKind::Prefix)
                            | (DatasetEntryAst::Asn(_), DatasetKind::Asn)
                            | (DatasetEntryAst::Community(_), DatasetKind::Community)
                    );
                    if !ok {
                        self.push_diag(
                            Diagnostic::coded(
                                DiagnosticCode::Typecheck,
                                entry.span,
                                format!(
                                    "member kind mismatch: dataset `{}` is a {}",
                                    def.name.node, decl.kind
                                ),
                                "wrong member kind",
                            )
                            .with_label(decl.kind_span, "declared here"),
                        );
                    }
                }
            }
            for call in test.expects.iter().flat_map(|expect| &expect.calls) {
                let Some(target) = self.policy(&call.policy.node) else {
                    if self.full() {
                        continue;
                    }
                    let mut diag = Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        call.policy.span,
                        format!("unknown policy `{}`", call.policy.node),
                        "no policy with this name",
                    );
                    if let Some((kind, span)) = self.symbol_def_of(&call.policy.node) {
                        diag = diag
                            .with_note(format!(
                                "`{}` is {} {kind}, not a policy — `expect` runs policies",
                                call.policy.node,
                                article(kind)
                            ))
                            .with_label(span, format!("`{}` is defined here", call.policy.node));
                    } else {
                        diag = with_suggestion(
                            diag,
                            &call.policy.node,
                            self.file
                                .policies
                                .iter()
                                .map(|p| (p.name.node.as_str(), Some(p.name.span))),
                        );
                    }
                    self.push_diag(diag);
                    continue;
                };
                self.check_call_args(target, &call.args, None);
                if target.params.len() != call.args.len() {
                    self.push_diag(
                        Diagnostic::coded(
                            DiagnosticCode::Typecheck,
                            call.args
                                .last()
                                .map_or(call.policy.span, |arg| call.policy.span.to(arg.span)),
                            format!(
                                "policy `{}` takes {} argument{} but {} {} supplied",
                                call.policy.node,
                                target.params.len(),
                                if target.params.len() == 1 { "" } else { "s" },
                                call.args.len(),
                                if call.args.len() == 1 { "was" } else { "were" },
                            ),
                            "wrong number of arguments",
                        )
                        .with_label(target.name.span, "policy defined here"),
                    );
                }
            }
        }
    }

    fn check_fixture_enum(&mut self, value: &Spanned<String>, field: &str, members: &[&str]) {
        if !members.contains(&value.node.as_str()) {
            let mut diag = Diagnostic::coded(
                DiagnosticCode::Typecheck,
                value.span,
                format!("`{}` is not a valid `{field}` value", value.node),
                format!("expected one of {}", member_list(members)),
            );
            if let Some(suggestion) = closest(&value.node, members.iter().copied()) {
                diag = diag.with_note(format!("did you mean `{suggestion}`?"));
            }
            self.push_diag(diag);
        }
    }

    fn check_fixture_community_kinds(
        &mut self,
        lits: &[Spanned<super::ast::CommunityLit>],
        expected: CommunityKind,
    ) {
        for lit in lits {
            if lit.node.kind() != expected {
                self.push_diag(
                    Diagnostic::coded(
                        DiagnosticCode::Typecheck,
                        lit.span,
                        format!(
                            "expected {} in this list, found {}",
                            kind_literal(expected),
                            kind_literal(lit.node.kind()),
                        ),
                        "wrong community kind",
                    )
                    .with_note(format!(
                        "put it in the `{}` fixture field",
                        kind_field(lit.node.kind())
                    )),
                );
            }
        }
    }
}

/// `apply` edges per policy: name → (target, span of the apply), in
/// source order, duplicates kept.
fn apply_edges(file: &SourceFile) -> HashMap<&str, Vec<(&str, Span)>> {
    fn walk_stmts<'a>(stmts: &'a [Stmt], targets: &mut Vec<(&'a str, Span)>) {
        for stmt in stmts {
            match stmt {
                Stmt::Call(call) => targets.push((&call.policy.node, call.span)),
                Stmt::If(if_stmt) => {
                    for branch in &if_stmt.branches {
                        collect_applies(&branch.cond, targets);
                    }
                    for body in if_stmt.bodies() {
                        walk_stmts(body, targets);
                    }
                }
                Stmt::Action(_) => {}
                // LAN-303: `if apply(p)` inside a loop body still
                // participates in the DAG/bounds analyses.
                Stmt::For(for_stmt) => walk_stmts(&for_stmt.body, targets),
            }
        }
    }
    let mut edges: HashMap<&str, Vec<(&str, Span)>> = HashMap::new();
    for policy in &file.policies {
        let mut targets = Vec::new();
        for term in &policy.terms {
            walk_stmts(&term.stmts, &mut targets);
        }
        edges.insert(&policy.name.node, targets);
    }
    edges
}

/// Record trivial costs for an over-limit (or dependent-of-over-limit)
/// policy so one root cause yields one diagnostic, not a cascade.
fn poison_policy<'a>(
    name: &'a str,
    depth: &mut HashMap<&'a str, u32>,
    pred_cost: &mut HashMap<&'a str, u64>,
    poisoned: &mut HashSet<&'a str>,
) {
    poisoned.insert(name);
    depth.insert(name, 0);
    pred_cost.insert(name, 1);
}

/// One policy's LAN-290 bound check (see
/// [`Checker::check_apply_bounds`]): update the `depth` / `pred_cost`
/// memo tables (its apply targets are already present — Kahn order)
/// and return the diagnostic if the policy breaks a limit. An
/// over-limit or poisoned policy records trivial costs so dependents
/// don't repeat the diagnosis.
#[expect(
    clippy::too_many_lines,
    reason = "one DP pass over every statement kind; splitting would scatter the budget model"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the DP's memo tables travel together through one Kahn pass"
)]
fn bound_policy<'a>(
    def: &'a PolicyDef,
    targets: &[(&'a str, Span)],
    file: &SourceFile,
    fns: &HashMap<&'a str, FnCost>,
    depth: &mut HashMap<&'a str, u32>,
    pred_cost: &mut HashMap<&'a str, u64>,
    calls: &mut HashMap<&'a str, InlineCost>,
    poisoned: &mut HashSet<&'a str>,
) -> Option<Diagnostic> {
    let name = def.name.node.as_str();
    if targets.iter().any(|(target, _)| poisoned.contains(target)) {
        poison_policy(name, depth, pred_cost, poisoned);
        return None;
    }
    // Composition depth: one past the deepest apply target (unknown
    // targets have no entry and are diagnosed elsewhere).
    let deepest = targets
        .iter()
        .filter_map(|&(target, span)| depth.get(target).map(|&d| (d + 1, span)))
        .max_by_key(|&(d, _)| d);
    if let Some((d, span)) = deepest {
        if d > MAX_APPLY_DEPTH {
            poison_policy(name, depth, pred_cost, poisoned);
            return Some(
                Diagnostic::coded(
                    DiagnosticCode::Typecheck,
                    span,
                    format!("`apply` chain nests policies more than {MAX_APPLY_DEPTH} deep"),
                    "this `apply` exceeds the composition depth limit",
                )
                .with_note(
                    "every apply level inlines (and at least doubles) the applied policy's \
                     predicate; flatten the composition",
                ),
            );
        }
        depth.insert(name, d);
    } else {
        depth.insert(name, 0);
    }
    // Expansion: per-arm guard costs in decision order (upper bound:
    // every `if` decides; an `else` adds a negated arm; a bare action
    // charges a `True`-guarded term for itself and each hoisted call
    // bind, though a run of them may merge into one). Action value expressions
    // (LAN-299) count toward the evaluation-cost budget alongside.
    let mut arms: Vec<u64> = Vec::new();
    let mut action_cost: u64 = 0;
    // LAN-303: loop body IR nodes (counted once, toward compiled size)
    // — the iteration-multiplied step cost lands in `action_cost`.
    let mut loop_nodes: u64 = 0;
    for term in &def.terms {
        for stmt in &term.stmts {
            match stmt {
                Stmt::If(if_stmt) => {
                    if_terms(
                        if_stmt,
                        PathCost::default(),
                        pred_cost,
                        calls,
                        fns,
                        &mut |guard, terms, action, steps| {
                            push_arms(&mut arms, guard, terms);
                            action_cost = action_cost.saturating_add(steps);
                            if let Some(action) = action {
                                action_cost =
                                    action_cost.saturating_add(action_value_cost(action, fns));
                            }
                        },
                    );
                }
                Stmt::Action(action) => {
                    let terms = guarded_action_terms(std::slice::from_ref(action), fns);
                    push_arms(&mut arms, 1, terms);
                    action_cost = action_cost.saturating_add(action_value_cost(action, fns));
                }
                Stmt::Call(call) => {
                    let charge = call_cost(call, PathCost::default(), calls);
                    push_arms(&mut arms, charge.lump_nodes, 1);
                    push_arms(&mut arms, charge.per_term, charge.emitted);
                    action_cost = action_cost
                        .saturating_add(charge.lump_steps.saturating_sub(charge.lump_nodes));
                }
                // LAN-303: one IR term for the loop itself; the body
                // charges the eval-cost budget at bound × per-iteration
                // steps — multiplicative for nested loops, which is
                // what rejects e.g. a communities loop nested inside an
                // as-path loop (4096 × 4096 body steps) at compile time
                // rather than metering it per route.
                Stmt::For(for_stmt) => {
                    arms.push(1);
                    let (nodes, steps) = for_costs(for_stmt, pred_cost, calls, file, fns);
                    loop_nodes = loop_nodes.saturating_add(nodes);
                    action_cost = action_cost.saturating_add(steps);
                }
            }
        }
    }
    let lowered: u64 = arms
        .iter()
        .fold(0u64, |acc, &g| acc.saturating_add(g))
        .saturating_add(loop_nodes);
    // ADR-0103 Decision 3: the worst-case per-route step bound. With
    // no loops, every lowered guard node and action value operator
    // evaluates at most once per route, so the bound is the same DP
    // sum the expansion budget uses plus the action value costs.
    if lowered.saturating_add(action_cost) > MAX_EVAL_COST {
        poison_policy(name, depth, pred_cost, poisoned);
        return Some(
            Diagnostic::coded(
                DiagnosticCode::Typecheck,
                def.name.span,
                format!(
                    "policy `{name}` exceeds the worst-case evaluation budget \
                     of {MAX_EVAL_COST} steps per route"
                ),
                "evaluation cost limit exceeded",
            )
            .with_note(
                "every guard node, arithmetic operator, and builtin counts one step; \
                 `apply` inlining multiplies — split or flatten the composition",
            ),
        );
    }
    if lowered > MAX_APPLY_EXPANSION {
        poison_policy(name, depth, pred_cost, poisoned);
        return Some(
            Diagnostic::coded(
                DiagnosticCode::Typecheck,
                def.name.span,
                format!(
                    "policy `{name}` expands past {MAX_APPLY_EXPANSION} IR nodes \
                     through `apply` inlining or `if` branches"
                ),
                "compiled size limit exceeded",
            )
            .with_note(
                "apply(p) inlines p's decision predicate — and every function call its \
                 fully-inlined body — at every use site, and every `else if` branch \
                 repeats the negation of each earlier guard in its chain; split or \
                 flatten the composition, or shorten the chain",
            ),
        );
    }
    // Cost of applying this policy elsewhere: `accept_predicate` is
    // first-match-faithful — arm i carries every prior decision arm's
    // guard negated — so it is a quadratic prefix sum over arm costs
    // (the trailing `prior` is the default-permit arm).
    let (loop_terms, loop_returns, loop_execs) = loop_facts(&def.terms, file, calls);
    calls.insert(
        name,
        InlineCost {
            nodes: lowered,
            steps: lowered.saturating_add(action_cost),
            terms: arms.len() as u64,
            returns: count_accepts(&def.terms),
            loop_terms,
            loop_returns,
            loop_execs,
        },
    );
    let mut prior: u64 = 0;
    let mut total: u64 = 1; // the Or node
    for &g in &arms {
        total = total.saturating_add(prior).saturating_add(g);
        prior = prior.saturating_add(g).saturating_add(1);
    }
    pred_cost.insert(name, total.saturating_add(prior));
    None
}

/// How a policy uses its parameters where an argument has a range: as a
/// `prepend` count (1–255), a `prepend` ASN (not 0, RFC 7607), a `set
/// next-hop` operand (a usable unicast address), a `peer.address`
/// comparison (no IPv6 link-local addresses), or the set of `remove
/// <kind> in` / `not in` (a community-set, not a dataset). A parameter
/// passed on through `apply(q(...))` inherits the uses of `q`'s parameter,
/// so an argument is checked against every place its value reaches.
#[derive(Clone, Default)]
pub(super) struct ValueUses<'a> {
    counts: Vec<&'a str>,
    prepend_asns: Vec<&'a str>,
    next_hops: Vec<&'a str>,
    peer_addresses: Vec<&'a str>,
    /// Each removal by membership a parameter names: the parameter, the
    /// community kind and whether it is `not in`.
    removal_sets: Vec<(&'a str, CommunityKind, bool)>,
}

impl<'a> ValueUses<'a> {
    /// The parameter uses of one action.
    fn record(&mut self, action: &'a ActionStmt) {
        match action {
            ActionStmt::Prepend { asn, count, .. } => {
                if let U32Arg::Param(name) = count {
                    self.counts.push(&name.node);
                }
                if asn.operand().is_none()
                    && let PrependAsArg::Value(U32Arg::Param(name)) = asn
                {
                    self.prepend_asns.push(&name.node);
                }
            }
            ActionStmt::SetNextHop(NextHopArg::Param(name), _) => self.next_hops.push(&name.node),
            ActionStmt::Community {
                kind,
                arg: CommunityArg::InSet { set, negate },
                ..
            } => self.removal_sets.push((&set.node, *kind, *negate)),
            _ => {}
        }
    }
}

/// The [`ValueUses`] of `def`'s parameters, following `apply` arguments.
/// Each policy is analysed once; a policy met again on its own path (a
/// cycle) contributes nothing, and the walk stops past
/// [`MAX_APPLY_DEPTH`]. Both are rejected on their own, and in a file
/// that passes those checks neither cut is ever taken. The cut keeps
/// the recursion within the depth limit, since this runs before the
/// composition checks.
pub(super) fn param_value_uses<'a>(file: &'a SourceFile, def: &'a PolicyDef) -> ValueUses<'a> {
    /// A reference to another policy and its arguments: an `apply(...)`
    /// condition or an `apply` statement.
    type Reference<'a> = (&'a str, &'a [Spanned<CallArg>]);
    fn exprs<'a>(expr: &'a Expr, uses: &mut ValueUses<'a>, applies: &mut Vec<Reference<'a>>) {
        match expr {
            Expr::And(lhs, rhs) | Expr::Or(lhs, rhs) => {
                exprs(lhs, uses, applies);
                exprs(rhs, uses, applies);
            }
            Expr::Not(inner, _) => exprs(inner, uses, applies),
            Expr::Apply { policy, args, .. } => applies.push((&policy.node, args)),
            Expr::Cmp {
                field,
                rhs: Rhs::Ident(name),
                ..
            } if matches!(resolve_field(field), Ok(Field::PeerAddress)) => {
                uses.peer_addresses.push(&name.node);
            }
            _ => {}
        }
    }
    fn walk<'a>(stmts: &'a [Stmt], uses: &mut ValueUses<'a>, applies: &mut Vec<Reference<'a>>) {
        for stmt in stmts {
            match stmt {
                Stmt::Action(action) => uses.record(action),
                Stmt::Call(call) => applies.push((&call.policy.node, &call.args)),
                Stmt::If(if_stmt) => {
                    for branch in &if_stmt.branches {
                        exprs(&branch.cond, uses, applies);
                    }
                    for body in if_stmt.bodies() {
                        walk(body, uses, applies);
                    }
                }
                Stmt::For(for_stmt) => walk(&for_stmt.body, uses, applies),
            }
        }
    }
    fn uses<'a>(
        file: &'a SourceFile,
        def: &'a PolicyDef,
        depth: u32,
        memo: &mut HashMap<&'a str, Option<ValueUses<'a>>>,
    ) -> ValueUses<'a> {
        if depth > MAX_APPLY_DEPTH {
            return ValueUses::default();
        }
        match memo.get(def.name.node.as_str()) {
            Some(Some(done)) => return done.clone(),
            Some(None) => return ValueUses::default(),
            None => {}
        }
        memo.insert(&def.name.node, None);
        let mut out = ValueUses::default();
        let mut applies = Vec::new();
        for term in &def.terms {
            walk(&term.stmts, &mut out, &mut applies);
        }
        for (policy, args) in applies {
            let Some(callee) = file.policy(policy) else {
                continue;
            };
            let inner = uses(file, callee, depth + 1, memo);
            for (arg, param) in args.iter().zip(&callee.params) {
                let CallArg::Name(name) = &arg.node else {
                    continue;
                };
                let Some(own) = def.params.iter().find(|p| p.node == *name) else {
                    continue;
                };
                let own = own.node.as_str();
                let param = param.node.as_str();
                for (theirs, ours) in [
                    (&inner.counts, &mut out.counts),
                    (&inner.prepend_asns, &mut out.prepend_asns),
                    (&inner.next_hops, &mut out.next_hops),
                    (&inner.peer_addresses, &mut out.peer_addresses),
                ] {
                    if theirs.contains(&param) && !ours.contains(&own) {
                        ours.push(own);
                    }
                }
                for &(theirs, kind, negate) in &inner.removal_sets {
                    if theirs == param && !out.removal_sets.contains(&(own, kind, negate)) {
                        out.removal_sets.push((own, kind, negate));
                    }
                }
            }
        }
        memo.insert(&def.name.node, Some(out.clone()));
        out
    }
    uses(file, def, 0, &mut HashMap::new())
}

/// One literal argument against the callee's parameter at `index`: its
/// type, an existing set or dataset of the parameter's kind, and the
/// value range of a parameter used as a `prepend` count or `set next-hop`
/// operand. The same check runs for a test `expect`, an `apply`, and a
/// configured chain reference.
pub(super) fn check_call_arg(
    file: &SourceFile,
    def: &PolicyDef,
    index: usize,
    arg: &CallArg,
) -> Result<(), String> {
    let ty = def.param_types[index];
    let param = def.params[index].node.as_str();
    let uses = param_value_uses(file, def);
    match (ty, arg) {
        (ParamType::U32, CallArg::Int(value)) => {
            if uses.counts.contains(&param) && !(1..=255).contains(value) {
                return Err(format!(
                    "prepend count {value} out of range for parameter `{param}` (must be 1-255)"
                ));
            }
            if uses.prepend_asns.contains(&param) && *value == 0 {
                return Err(format!(
                    "AS 0 cannot be prepended (RFC 7607) for parameter `{param}`"
                ));
            }
            Ok(())
        }
        (ParamType::Community, CallArg::Community(_)) => Ok(()),
        (ParamType::Ip, CallArg::Ip(addr)) => {
            if uses.peer_addresses.contains(&param)
                && let Err(why) = crate::sets::check_neighbor_address(*addr)
            {
                return Err(format!(
                    "invalid peer.address {addr} for parameter `{param}`: {why}"
                ));
            }
            if uses.next_hops.contains(&param)
                && let Err(why) = crate::engine::NextHopAction::check_specific(*addr)
            {
                return Err(format!(
                    "invalid next hop {addr} for parameter `{param}`: {why}"
                ));
            }
            Ok(())
        }
        (
            ParamType::PrefixSet | ParamType::CommunitySet | ParamType::AsnSet,
            CallArg::Name(name),
        ) => {
            let kind = ty.set_kind().expect("a set type");
            let declared = match ty {
                ParamType::PrefixSet => file.prefix_set(name).is_some(),
                ParamType::CommunitySet => file.community_set(name).is_some(),
                _ => file.asn_set(name).is_some(),
            } || file.dataset(name).is_some_and(|d| d.kind == kind);
            let removals = uses
                .removal_sets
                .iter()
                .filter(|(used, _, _)| *used == param);
            let community_set = file.community_set(name);
            if declared {
                for &(_, kind, negate) in removals {
                    // A community dataset is checked at runtime (LAN-2785).
                    let Some(def) = community_set else {
                        continue;
                    };
                    let form = if negate { "not in" } else { "in" };
                    let action = format!("`remove {} {form} {param}`", kind_keyword(kind));
                    match removal_set_problem(file, def, kind, negate) {
                        None => {}
                        Some(RemovalSetProblem::OtherKind { member, .. }) => {
                            return Err(other_kind_message(name, member, kind, form));
                        }
                        Some(RemovalSetProblem::NoRouteTargetOrOrigin) => {
                            return Err(format!(
                                "community-set `{name}` has no route-target or route-origin \
                                 members, so {action} removes every route target and route origin"
                            ));
                        }
                        Some(RemovalSetProblem::NoMembers { effect }) => {
                            return Err(format!(
                                "community-set `{name}` has no {} members, so {action} {effect}",
                                kind_describe(kind)
                            ));
                        }
                    }
                }
                Ok(())
            } else {
                Err(format!(
                    "unknown {} `{name}` for parameter `{param}` (name {} {} or {} {kind} dataset)",
                    ty.keyword(),
                    ty.article(),
                    ty.keyword(),
                    ty.article()
                ))
            }
        }
        _ => Err(format!(
            "argument `{arg}` is not {} {} (parameter `{param}`)",
            ty.article(),
            ty.keyword()
        )),
    }
}

/// Upper bound on the IR nodes `expr` lowers to, given the predicate
/// costs of already-processed `apply` targets (a missing entry —
/// unknown name or on a diagnosed cycle — counts as trivial; the file
/// has errors and will never lower). Doubles as the worst-case
/// per-route step count for the `MAX_EVAL_COST` budget: with no loops
/// (LAN-303), every lowered node evaluates at most once per route.
/// Recursion depth is capped by the parser's `MAX_EXPR_DEPTH`
/// (LAN-184).
fn guard_cost(expr: &Expr, pred_cost: &HashMap<&str, u64>, fns: &HashMap<&str, FnCost>) -> u64 {
    match expr {
        Expr::And(lhs, rhs) | Expr::Or(lhs, rhs) => 1u64
            .saturating_add(guard_cost(lhs, pred_cost, fns))
            .saturating_add(guard_cost(rhs, pred_cost, fns)),
        Expr::Not(inner, _) => 1u64.saturating_add(guard_cost(inner, pred_cost, fns)),
        // `==`/`!=` on u32 fields lower widest: `Not(And(Ge, Le))`.
        Expr::Cmp { .. } => 4,
        // LAN-299: every operator/builtin in the value expressions
        // counts one step in the DP. LAN-304: a function call charges
        // its fully-inlined body per call site.
        Expr::ValueCmp { lhs, rhs, .. } => 1u64
            .saturating_add(value_cost(lhs, fns))
            .saturating_add(value_cost(rhs, fns)),
        Expr::Apply { policy, .. } => pred_cost.get(policy.node.as_str()).copied().unwrap_or(1),
        _ => 1,
    }
}

/// Static iteration bound of one loop source (LAN-303): the actual
/// member count for asn-set sources (compile-time knowledge; larger
/// than the cap is rejected with its own diagnostic), the hard
/// per-loop cap for route-attribute sources (their only static bound —
/// the runtime cap guarantees it).
fn loop_iteration_bound(source: &ForSource, file: &SourceFile) -> u64 {
    match source {
        ForSource::Set(name) => file
            .asn_set(&name.node)
            .map_or(u64::from(MAX_LOOP_ITERATIONS), |s| s.entries.len() as u64),
        ForSource::Field(_) => u64::from(MAX_LOOP_ITERATIONS),
    }
}

/// Record `terms` lowered terms of `guard` IR nodes each, at most one past
/// the size budget: an inlined function graph can multiply a term count
/// into the billions, and every arm costs at least one node, so a capped
/// list still exceeds the budget and its diagnostic fires.
fn push_arms(arms: &mut Vec<u64>, guard: u64, terms: u64) {
    let room = (MAX_APPLY_EXPANSION + 1).saturating_sub(arms.len() as u64);
    arms.extend((0..terms.min(room)).map(|_| guard));
}

/// IR nodes of the `flag == n` check a call adds to each inlined term: the
/// comparison, the flag slot read and the constant.
const CALL_FLAG_NODES: u64 = 3;

/// What inlining a policy at a call site costs, recorded once per policy
/// in the Kahn-ordered DP (ADR-0096 amendment, 2026-11-01). Saturating
/// totals only: nothing is allocated per inlined term.
#[derive(Clone, Copy)]
struct InlineCost {
    /// The policy's own IR nodes: guards, loop bodies and its own calls.
    nodes: u64,
    /// Its worst-case evaluation steps, at least `nodes`.
    steps: u64,
    /// The IR terms it emits outside loop bodies, its own calls' expansion
    /// included. Each gains the call-site path and the flag check.
    terms: u64,
    /// Its `accept`s outside loops, each adding a flag `Bind` and a
    /// `Continue`, and its outermost loops holding an `accept`, each
    /// followed by a return marker.
    returns: u64,
    /// Loop terms in its emitted IR, at any depth and through its calls:
    /// a caller adds a flag `Break` after each one inside a loop body.
    loop_terms: u64,
    /// Its own `accept`s inside loop bodies, each adding a flag `Bind`, a
    /// `Continue` and a `Break` there.
    loop_returns: u64,
    /// Loop-body executions in its emitted IR, through its calls: the most
    /// times a flag term inside a loop body can run per route.
    loop_execs: u64,
}

/// One `apply` statement's charge under `path`: a lump of the callee's own
/// nodes and steps (with the flag terms its loops gain), and `emitted`
/// terms each costing `per_term` nodes for the call-site path and the flag
/// check. A caller records the lump as one term and the rest as `emitted`
/// terms, so its own emitted-term count includes the nested expansion.
struct CallCharge {
    lump_nodes: u64,
    lump_steps: u64,
    per_term: u64,
    emitted: u64,
}

fn call_cost(call: &CallStmt, path: PathCost, calls: &HashMap<&str, InlineCost>) -> CallCharge {
    let Some(callee) = calls.get(call.policy.node.as_str()) else {
        // Unknown or on a diagnosed cycle: the file already has errors.
        return CallCharge {
            lump_nodes: 1,
            lump_steps: 1,
            per_term: 1,
            emitted: 1,
        };
    };
    let flag_term = CALL_FLAG_NODES.saturating_add(2);
    let loop_flag_terms = callee
        .loop_terms
        .saturating_add(callee.loop_returns.saturating_mul(3));
    CallCharge {
        lump_nodes: callee
            .nodes
            .saturating_add(loop_flag_terms.saturating_mul(flag_term)),
        lump_steps: callee.steps.saturating_add(
            callee
                .loop_execs
                .saturating_mul(flag_term)
                .saturating_mul(loop_flag_terms.max(1)),
        ),
        per_term: path.with(CALL_FLAG_NODES).cost().saturating_add(1),
        // Entry clear, a fall-through deny, and each return's extra term.
        emitted: callee
            .terms
            .saturating_add(callee.returns)
            .saturating_add(2),
    }
}

/// The loop facts of a policy's emitted IR, for [`InlineCost`]:
/// `(loop_terms, loop_returns, loop_execs)`, through its calls.
fn loop_facts(
    terms: &[super::ast::TermDef],
    file: &SourceFile,
    calls: &HashMap<&str, InlineCost>,
) -> (u64, u64, u64) {
    fn walk(
        stmts: &[Stmt],
        multiplier: u64,
        in_loop: bool,
        file: &SourceFile,
        calls: &HashMap<&str, InlineCost>,
        facts: &mut (u64, u64, u64),
    ) {
        for stmt in stmts {
            match stmt {
                Stmt::For(for_stmt) => {
                    let execs =
                        multiplier.saturating_mul(loop_iteration_bound(&for_stmt.source, file));
                    facts.0 = facts.0.saturating_add(1);
                    facts.2 = facts.2.saturating_add(execs);
                    walk(&for_stmt.body, execs, true, file, calls, facts);
                }
                Stmt::If(if_stmt) => {
                    for body in if_stmt.bodies() {
                        walk(body, multiplier, in_loop, file, calls, facts);
                    }
                }
                // Lexical membership, not the multiplier: a loop over a
                // one-entry set multiplies by 1 and still lowers its
                // return as `Bind`, `Continue` and `Break`.
                Stmt::Action(ActionStmt::Accept(_)) if in_loop => {
                    facts.1 = facts.1.saturating_add(1);
                }
                Stmt::Action(_) => {}
                Stmt::Call(call) => {
                    if let Some(callee) = calls.get(call.policy.node.as_str()) {
                        facts.0 = facts.0.saturating_add(callee.loop_terms);
                        facts.2 = facts
                            .2
                            .saturating_add(multiplier.saturating_mul(callee.loop_execs.max(1)));
                    }
                }
            }
        }
    }
    let mut facts = (0, 0, 0);
    for term in terms {
        walk(&term.stmts, 1, false, file, calls, &mut facts);
    }
    facts
}

/// The return markers of `terms`: each `accept` outside loop bodies, and
/// each outermost loop that holds an `accept` (its return marker follows
/// the loop).
fn count_accepts(terms: &[super::ast::TermDef]) -> u64 {
    fn holds_accept(stmts: &[Stmt]) -> bool {
        stmts.iter().any(|stmt| match stmt {
            Stmt::Action(ActionStmt::Accept(_)) => true,
            Stmt::If(if_stmt) => if_stmt.bodies().any(holds_accept),
            Stmt::For(for_stmt) => holds_accept(&for_stmt.body),
            Stmt::Action(_) | Stmt::Call(_) => false,
        })
    }
    fn in_stmts(stmts: &[Stmt]) -> u64 {
        stmts
            .iter()
            .map(|stmt| match stmt {
                Stmt::Action(ActionStmt::Accept(_)) => 1,
                Stmt::If(if_stmt) => if_stmt.bodies().map(in_stmts).fold(0, u64::saturating_add),
                Stmt::For(for_stmt) => u64::from(holds_accept(&for_stmt.body)),
                Stmt::Action(_) | Stmt::Call(_) => 0,
            })
            .fold(0, u64::saturating_add)
    }
    terms
        .iter()
        .map(|term| in_stmts(&term.stmts))
        .fold(0, u64::saturating_add)
}

/// One loop's `(body IR nodes, worst-case evaluation steps)` for the
/// cost DP (LAN-303): nodes count once toward compiled size; steps are
/// the static iteration bound × per-iteration body cost — nested loops
/// multiply through the recursion, which is the ADR-0103 Decision 3
/// compounding-composition defense.
fn for_costs(
    for_stmt: &ForStmt,
    pred_cost: &HashMap<&str, u64>,
    calls: &HashMap<&str, InlineCost>,
    file: &SourceFile,
    fns: &HashMap<&str, FnCost>,
) -> (u64, u64) {
    let mut nodes: u64 = 1; // the ForEach term
    let mut body_steps: u64 = 1; // the loop-var bind per iteration
    for stmt in &for_stmt.body {
        match stmt {
            // Upper bound per iteration: every lowered term's guard (each
            // branch's path conjunction, re-evaluated per term) plus
            // every body action.
            Stmt::If(if_stmt) => {
                if_terms(
                    if_stmt,
                    PathCost::default(),
                    pred_cost,
                    calls,
                    fns,
                    &mut |guard, terms, action, steps| {
                        let guards = guard.saturating_mul(terms);
                        nodes = nodes.saturating_add(guards);
                        body_steps = body_steps.saturating_add(guards).saturating_add(steps);
                        if let Some(action) = action {
                            nodes = nodes.saturating_add(1);
                            body_steps = body_steps
                                .saturating_add(1)
                                .saturating_add(action_value_cost(action, fns));
                        }
                    },
                );
            }
            Stmt::Action(action) => {
                let terms = guarded_action_terms(std::slice::from_ref(action), fns);
                nodes = nodes.saturating_add(terms);
                body_steps = body_steps
                    .saturating_add(terms)
                    .saturating_add(action_value_cost(action, fns));
            }
            Stmt::For(inner) => {
                let (inner_nodes, inner_steps) = for_costs(inner, pred_cost, calls, file, fns);
                nodes = nodes.saturating_add(inner_nodes);
                body_steps = body_steps.saturating_add(inner_steps);
            }
            // The whole inlined callee, per iteration.
            Stmt::Call(call) => {
                let charge = call_cost(call, PathCost::default(), calls);
                let terms = charge.per_term.saturating_mul(charge.emitted);
                nodes = nodes
                    .saturating_add(charge.lump_nodes)
                    .saturating_add(terms);
                body_steps = body_steps
                    .saturating_add(charge.lump_steps)
                    .saturating_add(terms);
            }
        }
    }
    let bound = loop_iteration_bound(&for_stmt.source, file);
    (nodes, bound.saturating_mul(body_steps).saturating_add(1))
}

/// The type a value carries (LAN-2794). Arithmetic is u32-only; an `asn`
/// (`route.origin-as`, `peer.asn`, an AS-path or asn-set loop variable)
/// compares and probes asn-sets; a `community` (a `route.communities` loop
/// variable) compares with community literals, probes community-sets and
/// is added or removed. A `let` takes its initializer's type, so a typed
/// value cannot be laundered through a u32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ValueType {
    U32,
    Asn,
    Community,
}

impl ValueType {
    fn plural(self) -> &'static str {
        match self {
            ValueType::U32 => "u32 values",
            ValueType::Asn => "ASNs",
            ValueType::Community => "communities",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            ValueType::U32 => "a u32 value",
            ValueType::Asn => "an ASN",
            ValueType::Community => "a community",
        }
    }
}

/// The type of a value expression in `scope` (LAN-2794): a binding's own
/// type, `community` for a community literal or `community` parameter,
/// `asn` for the two ASN fields, otherwise u32 (arithmetic and builtins
/// are u32-only, so a typed operand is reported where it occurs).
fn value_type(expr: &ValueExprAst, scope: &Scope<'_>) -> ValueType {
    match expr {
        ValueExprAst::Ident(name) => scope.local_type(&name.node).unwrap_or_else(|| {
            if scope.typed_param(&name.node) == Some(ParamType::Community) {
                ValueType::Community
            } else {
                ValueType::U32
            }
        }),
        ValueExprAst::Community(..) => ValueType::Community,
        ValueExprAst::Field(path) => match resolve_field(path) {
            Ok(Field::OriginAs | Field::PeerAsn) => ValueType::Asn,
            _ => ValueType::U32,
        },
        ValueExprAst::Lit(..) | ValueExprAst::Binary { .. } | ValueExprAst::Call { .. } => {
            ValueType::U32
        }
    }
}

/// A `let`'s type and whether it holds a compile-time constant (LAN-2794):
/// it takes its initializer's type, so a typed value is never laundered
/// through a u32, and a constant u32 stays usable where constants are.
fn binding_type(init: &ValueExprAst, scope: &Scope<'_>) -> (ValueType, bool) {
    let ty = value_type(init, scope);
    (ty, ty == ValueType::U32 && is_constant(init, scope))
}

/// Whether a value is a compile-time constant (LAN-2794): literals,
/// parameters and constant bindings, combined by arithmetic and calls. An
/// ASN compares with a constant u32, never a runtime one.
fn is_constant(expr: &ValueExprAst, scope: &Scope<'_>) -> bool {
    match expr {
        ValueExprAst::Lit(..) | ValueExprAst::Community(..) => true,
        ValueExprAst::Ident(name) => {
            if scope.is_local(&name.node) {
                scope.local_is_constant(&name.node)
            } else {
                scope.is_param(&name.node)
                    || scope.typed_param(&name.node) == Some(ParamType::Community)
            }
        }
        ValueExprAst::Field(_) => false,
        ValueExprAst::Binary { lhs, rhs, .. } => is_constant(lhs, scope) && is_constant(rhs, scope),
        ValueExprAst::Call { args, .. } => args.iter().all(|arg| is_constant(arg, scope)),
    }
}

/// LAN-302: a `let` binding on the right of a u32-field comparison
/// makes it a value comparison (that is what it lowers to), so all
/// four operators apply and both sides are u32 — nothing further to
/// check. Non-u32 fields keep their per-field diagnostics (enum
/// members win in enum positions; bindings resolve only in value
/// positions).
fn binding_value_cmp(rhs: &Rhs, resolved: Field, scope: &Scope<'_>) -> bool {
    matches!(rhs, Rhs::Ident(name)
        if scope.is_local(&name.node) && value_field_of(resolved).is_some())
}

/// An `if` path condition as the lowerer builds it: one flat `And` over
/// `count` conditions whose IR nodes sum to `nodes` (no `And` node for a
/// single condition; the unconditional `True` node for none).
#[derive(Clone, Copy, Default)]
struct PathCost {
    nodes: u64,
    count: u64,
}

impl PathCost {
    /// The path with one more condition of `nodes` IR nodes.
    fn with(self, nodes: u64) -> Self {
        Self {
            nodes: self.nodes.saturating_add(nodes),
            count: self.count.saturating_add(1),
        }
    }

    /// The path's IR nodes, its `And` included; an empty path lowers to
    /// one `True` node.
    fn cost(self) -> u64 {
        self.nodes.saturating_add(u64::from(self.count > 1)).max(1)
    }
}

/// Every IR term an `if` chain lowers to, reported as
/// `(guard nodes, terms, action)` — mirroring the lowerer: branch `k`
/// is guarded by the path condition, the negation of every earlier
/// branch guard that can fall through, and its own guard, in one flat
/// `And`; the final `else` by the path and those negations; a nested
/// `if` conjoins its chain onto its body's path. A branch whose body
/// always decides adds no negation (`coverage::body_decides`). Every
/// term re-evaluates its whole guard, and each report charges it.
/// `action` is `None` for an empty body's placeholder term and for a
/// nested guard's function-call binds. A single flat `if` keeps its
/// established lowering, the `else` guarded by the negated condition.
fn if_terms<'a>(
    if_stmt: &'a IfStmt,
    path: PathCost,
    pred_cost: &HashMap<&str, u64>,
    calls: &HashMap<&str, InlineCost>,
    fns: &HashMap<&str, FnCost>,
    out: &mut dyn FnMut(u64, u64, Option<&'a ActionStmt>, u64),
) {
    fn body_terms<'a>(
        body: &'a [Stmt],
        path: PathCost,
        pred_cost: &HashMap<&str, u64>,
        calls: &HashMap<&str, InlineCost>,
        fns: &HashMap<&str, FnCost>,
        out: &mut dyn FnMut(u64, u64, Option<&'a ActionStmt>, u64),
    ) {
        if body.is_empty() {
            out(path.cost(), 1, None, 0);
        }
        let mut pending_ipv6 = false;
        for stmt in body {
            // An IPv4 write after a usable IPv6 choice gives one of the two
            // writes an extra family guard. An IP parameter can be either
            // family. As in lowering, ordinary staged edits keep the choice.
            let mut guard = path;
            match stmt {
                Stmt::Action(ActionStmt::SetNextHop(arg, _)) => {
                    if pending_ipv6
                        && !matches!(
                            arg,
                            NextHopArg::Self_(_) | NextHopArg::Addr(std::net::IpAddr::V6(_), _)
                        )
                    {
                        guard = path.with(1);
                    }
                    pending_ipv6 = !matches!(arg, NextHopArg::Addr(std::net::IpAddr::V4(_), _));
                }
                Stmt::Action(ActionStmt::Community {
                    arg:
                        CommunityArg::All(_)
                        | CommunityArg::InSet { .. }
                        | CommunityArg::LargeAdminWildcard(_),
                    ..
                })
                | Stmt::Call(_)
                | Stmt::If(_)
                | Stmt::For(_) => pending_ipv6 = false,
                Stmt::Action(_) => {}
            }
            match stmt {
                Stmt::Action(action) => out(
                    guard.cost(),
                    guarded_action_terms(std::slice::from_ref(action), fns),
                    Some(action),
                    0,
                ),
                Stmt::If(inner) => if_terms(inner, path, pred_cost, calls, fns, out),
                Stmt::Call(call) => {
                    let charge = call_cost(call, path, calls);
                    out(
                        charge.lump_nodes,
                        1,
                        None,
                        charge.lump_steps.saturating_sub(charge.lump_nodes),
                    );
                    out(charge.per_term, charge.emitted, None, 0);
                }
                // Rejected by the typechecker; nothing lowers.
                Stmt::For(_) => {}
            }
        }
    }
    let flat = if_stmt.is_flat();
    let mut prefix = path;
    for branch in &if_stmt.branches {
        let guard = guard_cost(&branch.cond, pred_cost, fns);
        // A guard's function-call binds run once the walk reaches the
        // branch, under its path condition.
        let binds = guard_call_slots(&branch.cond, fns);
        if binds != 0 {
            out(prefix.cost(), binds, None, 0);
        }
        body_terms(&branch.body, prefix.with(guard), pred_cost, calls, fns, out);
        // A flat `if` whose body only binds still gates its `else` with a
        // placeholder term after the binds.
        if flat
            && if_stmt.else_body.is_some()
            && !branch.body.is_empty()
            && branch
                .body
                .iter()
                .all(|stmt| matches!(stmt, Stmt::Action(ActionStmt::Let { .. })))
        {
            out(prefix.with(guard).cost(), 1, None, 0);
        }
        if flat || !super::coverage::body_decides(&branch.body) {
            prefix = prefix.with(guard.saturating_add(1));
        }
    }
    if let Some(else_body) = &if_stmt.else_body {
        body_terms(&else_body.body, prefix, pred_cost, calls, fns, out);
    }
}

/// Conservative guarded-tail count: every source action plus every Bind term
/// hoisted by an inline user call, with one arm retained for an empty branch.
/// `remove any-community in S` counts one term per kind, the most S can
/// lower to (LAN-2794).
fn guarded_action_terms(actions: &[ActionStmt], fns: &HashMap<&str, FnCost>) -> u64 {
    actions
        .iter()
        .map(|action| {
            1 + match action {
                ActionStmt::SetLocalPref(expr, _)
                | ActionStmt::SetMed(expr, _)
                | ActionStmt::Let { init: expr, .. } => call_slots(expr, fns),
                ActionStmt::Community {
                    kind,
                    arg: CommunityArg::InSet { .. },
                    ..
                } => community_attributes(*kind).len() as u64 - 1,
                _ => 0,
            }
        })
        .fold(0, u64::saturating_add)
        .max(1)
}

/// The value-expression steps an action contributes to the
/// evaluation-cost budget (LAN-299: only the computed `set` values
/// carry expressions; everything else is constant-time. LAN-302: a
/// `let` charges its initializer plus one slot-write step; each read
/// already costs one step as a `value_cost` operand).
fn action_value_cost(action: &ActionStmt, fns: &HashMap<&str, FnCost>) -> u64 {
    match action {
        ActionStmt::SetLocalPref(expr, _) | ActionStmt::SetMed(expr, _) => value_cost(expr, fns),
        ActionStmt::Let { init, .. } => value_cost(init, fns).saturating_add(1),
        ActionStmt::Community {
            arg: CommunityArg::LargeAdminWildcard(_),
            ..
        } => crate::eval::MAX_LARGE_COMMUNITIES_PER_ROUTE,
        // One step per arrived value of the kind, as for the strip-all form.
        // A step probes the set: one exact hash probe plus at most
        // `MAX_COMMUNITY_PATTERN_SCAN` pattern comparisons.
        ActionStmt::Community {
            kind,
            arg: CommunityArg::All(_) | CommunityArg::InSet { .. },
            ..
        } => community_attributes(*kind)
            .iter()
            .map(|&attribute| crate::eval::max_communities_per_route(attribute))
            .fold(0, u64::saturating_add),
        _ => 0,
    }
}

/// Find a forbidden action in a predicate target, including nested bodies.
fn first_action(def: &PolicyDef, pred: fn(&ActionStmt) -> bool) -> Option<Span> {
    fn in_stmts(stmts: &[Stmt], pred: fn(&ActionStmt) -> bool) -> Option<Span> {
        stmts.iter().find_map(|stmt| match stmt {
            Stmt::Action(action) => pred(action).then(|| action.span()),
            Stmt::Call(_) => None,
            Stmt::If(if_stmt) => if_stmt.bodies().find_map(|body| in_stmts(body, pred)),
            Stmt::For(for_stmt) => in_stmts(&for_stmt.body, pred),
        })
    }
    def.terms
        .iter()
        .find_map(|term| in_stmts(&term.stmts, pred))
}

/// Span of the first `apply` statement anywhere in a policy, or `None`.
/// Backs the rejection of such a policy as an `apply(...)` target.
fn first_call_stmt(def: &PolicyDef) -> Option<Span> {
    fn in_stmts(stmts: &[Stmt]) -> Option<Span> {
        stmts.iter().find_map(|stmt| match stmt {
            Stmt::Call(call) => Some(call.span),
            Stmt::Action(_) => None,
            Stmt::If(if_stmt) => if_stmt.bodies().find_map(in_stmts),
            Stmt::For(for_stmt) => in_stmts(&for_stmt.body),
        })
    }
    def.terms.iter().find_map(|term| in_stmts(&term.stmts))
}

/// Span of the first `for` loop anywhere in a policy, or `None`.
/// Backs the LAN-303 `apply`-target rejection (loops cannot inline as
/// pure predicates).
fn first_loop(def: &PolicyDef) -> Option<Span> {
    fn in_stmts(stmts: &[Stmt]) -> Option<Span> {
        stmts.iter().find_map(|stmt| match stmt {
            Stmt::For(for_stmt) => Some(for_stmt.span),
            _ => None,
        })
    }
    def.terms.iter().find_map(|term| in_stmts(&term.stmts))
}

/// Span of the first user-function call anywhere in a policy — guard
/// value expressions, `set` values, and `let` initializers, in every
/// statement position — or `None`. Backs the LAN-304 `apply`-target
/// rejection (calls lower to binding terms a pure predicate cannot
/// execute).
fn first_fn_call(def: &PolicyDef, file: &SourceFile) -> Option<Span> {
    fn in_value(expr: &ValueExprAst, file: &SourceFile) -> Option<Span> {
        match expr {
            ValueExprAst::Lit(..)
            | ValueExprAst::Community(..)
            | ValueExprAst::Ident(_)
            | ValueExprAst::Field(_) => None,
            ValueExprAst::Binary { lhs, rhs, .. } => {
                in_value(lhs, file).or_else(|| in_value(rhs, file))
            }
            ValueExprAst::Call { name, args, span } => {
                if file.fn_def(&name.node).is_some() {
                    return Some(*span);
                }
                args.iter().find_map(|arg| in_value(arg, file))
            }
        }
    }
    fn in_expr(expr: &Expr, file: &SourceFile) -> Option<Span> {
        match expr {
            Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
                in_expr(lhs, file).or_else(|| in_expr(rhs, file))
            }
            Expr::Not(inner, _) => in_expr(inner, file),
            Expr::ValueCmp { lhs, rhs, .. } => in_value(lhs, file).or_else(|| in_value(rhs, file)),
            _ => None,
        }
    }
    fn in_action(action: &ActionStmt, file: &SourceFile) -> Option<Span> {
        match action {
            ActionStmt::SetLocalPref(expr, _)
            | ActionStmt::SetMed(expr, _)
            | ActionStmt::Let { init: expr, .. } => in_value(expr, file),
            _ => None,
        }
    }
    fn in_stmts(stmts: &[Stmt], file: &SourceFile) -> Option<Span> {
        stmts.iter().find_map(|stmt| match stmt {
            Stmt::Action(action) => in_action(action, file),
            Stmt::If(if_stmt) => if_stmt
                .branches
                .iter()
                .find_map(|branch| in_expr(&branch.cond, file))
                .or_else(|| if_stmt.bodies().find_map(|body| in_stmts(body, file))),
            Stmt::For(for_stmt) => in_stmts(&for_stmt.body, file),
            Stmt::Call(_) => None,
        })
    }
    def.terms
        .iter()
        .find_map(|term| in_stmts(&term.stmts, file))
}

/// Every user-function call in a value expression, as `(name, span)`
/// call-graph edges (LAN-304) — builtins and unknown names excluded,
/// arguments walked for nested calls.
fn collect_fn_calls<'a>(expr: &'a ValueExprAst, file: &SourceFile, out: &mut Vec<(&'a str, Span)>) {
    match expr {
        ValueExprAst::Lit(..)
        | ValueExprAst::Community(..)
        | ValueExprAst::Ident(_)
        | ValueExprAst::Field(_) => {}
        ValueExprAst::Binary { lhs, rhs, .. } => {
            collect_fn_calls(lhs, file, out);
            collect_fn_calls(rhs, file, out);
        }
        ValueExprAst::Call { name, args, span } => {
            if file.fn_def(&name.node).is_some() {
                out.push((&name.node, *span));
            }
            for arg in args {
                collect_fn_calls(arg, file, out);
            }
        }
    }
}

/// Caller-frame slots a value expression's function calls consume when
/// inlined (LAN-304): each call site allocates its callee's full slot
/// footprint plus whatever its argument expressions' own calls need —
/// exactly the lowerer's monotonic allocation order.
fn call_slots(expr: &ValueExprAst, fns: &HashMap<&str, FnCost>) -> u64 {
    match expr {
        ValueExprAst::Lit(..)
        | ValueExprAst::Community(..)
        | ValueExprAst::Ident(_)
        | ValueExprAst::Field(_) => 0,
        ValueExprAst::Binary { lhs, rhs, .. } => {
            call_slots(lhs, fns).saturating_add(call_slots(rhs, fns))
        }
        ValueExprAst::Call { name, args, .. } => {
            let own = fns.get(name.node.as_str()).map_or(0, |fc| fc.slots);
            args.iter()
                .map(|arg| call_slots(arg, fns))
                .fold(own, u64::saturating_add)
        }
    }
}

/// Function-call slots consumed by a guard expression's value
/// comparisons (LAN-304 frame accounting; other guard forms carry no
/// value expressions).
fn guard_call_slots(expr: &Expr, fns: &HashMap<&str, FnCost>) -> u64 {
    match expr {
        Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
            guard_call_slots(lhs, fns).saturating_add(guard_call_slots(rhs, fns))
        }
        Expr::Not(inner, _) => guard_call_slots(inner, fns),
        Expr::ValueCmp { lhs, rhs, .. } => {
            call_slots(lhs, fns).saturating_add(call_slots(rhs, fns))
        }
        // `apply` targets cannot call functions (rejected above).
        _ => 0,
    }
}

/// One statement sequence's frame-slot high-water mark (LAN-304),
/// mirroring the lowerer's `LetEnv` discipline exactly: statement-level
/// allocations (guard call binds, `set` value call binds, `let`s and
/// their initializer call binds) persist for the rest of the term;
/// `if`/`else` and loop bodies mark/reset, so sibling scopes reuse
/// slots (their readers execute before the sibling's binds — LAN-302).
/// An `apply` statement takes one flag slot above the live slots and the
/// callee's frame above that (`frame_of` gives a callee's frame).
fn stmts_slot_high_water(
    stmts: &[Stmt],
    base: u64,
    fns: &HashMap<&str, FnCost>,
    frame_of: &mut dyn FnMut(&str) -> u64,
) -> u64 {
    let mut cur = base;
    let mut high = base;
    for stmt in stmts {
        match stmt {
            Stmt::Call(call) => {
                high = high.max(
                    cur.saturating_add(1)
                        .saturating_add(frame_of(&call.policy.node)),
                );
            }
            Stmt::Action(ActionStmt::Let { init, .. }) => {
                cur = cur.saturating_add(call_slots(init, fns)).saturating_add(1);
            }
            Stmt::Action(ActionStmt::SetLocalPref(expr, _) | ActionStmt::SetMed(expr, _)) => {
                cur = cur.saturating_add(call_slots(expr, fns));
            }
            Stmt::Action(_) => {}
            // Every branch guard's call binds persist at this level; each
            // body is a nested scope, reset on exit.
            Stmt::If(if_stmt) => {
                for branch in &if_stmt.branches {
                    cur = cur.saturating_add(guard_call_slots(&branch.cond, fns));
                    high = high.max(stmts_slot_high_water(&branch.body, cur, fns, frame_of));
                }
                if let Some(else_body) = &if_stmt.else_body {
                    high = high.max(stmts_slot_high_water(&else_body.body, cur, fns, frame_of));
                }
            }
            // Loop variable + body in a nested scope, reset on exit.
            Stmt::For(for_stmt) => {
                high = high.max(stmts_slot_high_water(
                    &for_stmt.body,
                    cur.saturating_add(1),
                    fns,
                    frame_of,
                ));
            }
        }
        high = high.max(cur);
    }
    high
}

/// The frame a policy needs when called: the largest high-water mark of
/// its terms, its own calls included. Each policy is computed once; a
/// cycle, or a chain past [`MAX_APPLY_DEPTH`], contributes nothing here
/// and is rejected on its own.
fn policy_frame<'a>(
    policies: &HashMap<&'a str, &'a PolicyDef>,
    name: &str,
    fns: &HashMap<&str, FnCost>,
    memo: &mut HashMap<&'a str, Option<u64>>,
    depth: u32,
) -> u64 {
    if depth > MAX_APPLY_DEPTH {
        return 0;
    }
    let Some((&key, def)) = policies.get_key_value(name) else {
        return 0;
    };
    match memo.get(key) {
        Some(Some(frame)) => return *frame,
        Some(None) => return 0,
        None => {}
    }
    memo.insert(key, None);
    let mut frame = 0;
    for term in &def.terms {
        let mut frame_of = |callee: &str| policy_frame(policies, callee, fns, memo, depth + 1);
        frame = frame.max(stmts_slot_high_water(&term.stmts, 0, fns, &mut frame_of));
    }
    memo.insert(key, Some(frame));
    frame
}

/// Worst-case evaluation steps of a value expression (LAN-299): one
/// per operand read and one per operator/builtin step (`clamp`
/// charges two — it is a min/max pair).
fn value_cost(expr: &ValueExprAst, fns: &HashMap<&str, FnCost>) -> u64 {
    match expr {
        ValueExprAst::Lit(..)
        | ValueExprAst::Community(..)
        | ValueExprAst::Ident(_)
        | ValueExprAst::Field(_) => 1,
        ValueExprAst::Binary { lhs, rhs, .. } => 1u64
            .saturating_add(value_cost(lhs, fns))
            .saturating_add(value_cost(rhs, fns)),
        ValueExprAst::Call { name, args, .. } => {
            // LAN-304: a user-function call charges its fully-inlined
            // body (the Kahn table entry) plus the result read; its
            // arguments are charged below like any operand. A name in
            // neither table is an unknown-call diagnostic elsewhere.
            let op_cost = if let Some(fc) = fns.get(name.node.as_str()) {
                fc.cost.saturating_add(1)
            } else if name.node == "clamp" {
                2
            } else {
                1
            };
            args.iter()
                .map(|arg| value_cost(arg, fns))
                .fold(op_cost, u64::saturating_add)
        }
    }
}

/// Whether a divisor can never be zero (LAN-2791): a literal-only
/// constant other than 0, or `max(e, k)` / `max(k, e)` with a literal-only
/// `k >= 1`.
fn nonzero_divisor(divisor: &ValueExprAst) -> bool {
    match divisor {
        ValueExprAst::Call { name, args, .. } if name.node == "max" => args
            .iter()
            .any(|arg| fold_const(arg).is_some_and(|k| k >= 1)),
        other => fold_const(other).is_some_and(|k| k != 0),
    }
}

/// Literal-only errors are compile diagnostics, not runtime error kinds.
fn checked_arith(op: ArithOp, lhs: u32, rhs: u32) -> Result<u32, &'static str> {
    match op {
        ArithOp::Add => lhs.checked_add(rhs).ok_or("arithmetic overflow"),
        ArithOp::Sub => lhs.checked_sub(rhs).ok_or("arithmetic underflow"),
        ArithOp::Mul => lhs.checked_mul(rhs).ok_or("arithmetic overflow"),
        ArithOp::Div => lhs.checked_div(rhs).ok_or("division by zero"),
        ArithOp::Rem => lhs.checked_rem(rhs).ok_or("remainder by zero"),
    }
}

/// A literal-only subtree's checked-folded value, or `None` when it
/// contains a parameter/field or a folding step that itself fails
/// (reported where it happens — see `check_value_expr`). Literal-only
/// arithmetic folds checked, because leaving u32 there can only be a
/// typo; everything else saturates (LAN-2791).
pub(super) fn fold_const(expr: &ValueExprAst) -> Option<u32> {
    match expr {
        ValueExprAst::Lit(value, _) => Some(*value),
        ValueExprAst::Community(..) | ValueExprAst::Ident(_) | ValueExprAst::Field(_) => None,
        ValueExprAst::Binary { op, lhs, rhs, .. } => {
            checked_arith(*op, fold_const(lhs)?, fold_const(rhs)?).ok()
        }
        ValueExprAst::Call { name, args, .. } => match (name.node.as_str(), args.as_slice()) {
            ("min", [a, b]) => Some(fold_const(a)?.min(fold_const(b)?)),
            ("max", [a, b]) => Some(fold_const(a)?.max(fold_const(b)?)),
            ("clamp", [x, lo, hi]) => Some(clamp(fold_const(x)?, fold_const(lo)?, fold_const(hi)?)),
            _ => None,
        },
    }
}

fn collect_applies<'a>(expr: &'a Expr, out: &mut Vec<(&'a str, Span)>) {
    match expr {
        Expr::Or(lhs, rhs) | Expr::And(lhs, rhs) => {
            collect_applies(lhs, out);
            collect_applies(rhs, out);
        }
        Expr::Not(inner, _) => collect_applies(inner, out),
        Expr::Apply { policy, span, .. } => out.push((&policy.node, *span)),
        _ => {}
    }
}

/// DFS cycle detection over the `apply` (or function call) graph, with
/// an explicit stack: an acyclic chain of any length cannot exhaust the
/// thread stack before the depth checks reject it. `path` is the current
/// DFS path; returns the cycle (closed: `a -> b -> a`) and the span of
/// the closing edge. Every node the walk leaves, including on a cycle, is
/// recorded in `done`.
fn find_cycle<'a>(
    start: &'a str,
    edges: &HashMap<&'a str, Vec<(&'a str, Span)>>,
    path: &mut Vec<&'a str>,
    done: &mut HashSet<&'a str>,
) -> Option<(Vec<String>, Span)> {
    if done.contains(start) {
        return None;
    }
    // Each frame is a node on the path and the index of its next edge.
    let mut stack: Vec<(&'a str, usize)> = vec![(start, 0)];
    path.push(start);
    while let Some(&(node, next)) = stack.last() {
        let targets = edges.get(node).map_or(&[][..], Vec::as_slice);
        let Some(&(target, span)) = targets.get(next) else {
            stack.pop();
            path.pop();
            done.insert(node);
            continue;
        };
        if let Some(frame) = stack.last_mut() {
            frame.1 += 1;
        }
        if let Some(position) = path.iter().position(|&seen| seen == target) {
            let mut cycle: Vec<String> = path[position..].iter().map(ToString::to_string).collect();
            cycle.push(target.to_string());
            for (left, _) in stack.drain(..).rev() {
                path.pop();
                done.insert(left);
            }
            return Some((cycle, span));
        }
        if !done.contains(target) {
            stack.push((target, 0));
            path.push(target);
        }
    }
    None
}

/// "a" / "an" for a symbol-kind noun in a diagnostic note
/// ("an asn-set", "a prefix-set").
fn article(kind: &str) -> &'static str {
    if kind.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

/// Attach the shared "did you mean" note for the closest candidate
/// (LAN-328), plus a definition-site label when the candidate is a
/// user-defined symbol — ariadne renders the label with the defining
/// file and line. Candidates without a span (builtins) get the note
/// only; no candidate within the [`closest`] budget leaves `diag`
/// untouched.
fn with_suggestion<'n>(
    diag: Diagnostic,
    name: &str,
    candidates: impl IntoIterator<Item = (&'n str, Option<Span>)>,
) -> Diagnostic {
    // `closest` would return nothing; do not gather the candidates first.
    if !super::diag::suggestion_budget_left() {
        return diag;
    }
    // One past the cap is enough for `closest` to refuse an oversized set.
    let candidates: Vec<(&str, Option<Span>)> = candidates
        .into_iter()
        .take(super::diag::MAX_SUGGESTION_CANDIDATES + 1)
        .collect();
    let Some(suggestion) = closest(name, candidates.iter().map(|&(candidate, _)| candidate)) else {
        return diag;
    };
    let diag = diag.with_note(format!("did you mean `{suggestion}`?"));
    let defined = candidates
        .iter()
        .find(|&&(candidate, _)| candidate == suggestion)
        .and_then(|&(_, span)| span);
    match defined {
        Some(span) => diag.with_label(span, format!("`{suggestion}` is defined here")),
        None => diag,
    }
}

fn type_mismatch(field: &FieldPath, expected: &str, found: &Rhs) -> Diagnostic {
    Diagnostic::coded(
        DiagnosticCode::Typecheck,
        found.span(),
        format!(
            "type mismatch: `{}` compares against {expected}, found {}",
            field.render(),
            found.describe()
        ),
        format!("expected {expected}"),
    )
}

fn member_list(members: &[&str]) -> String {
    members
        .iter()
        .map(|member| format!("`{member}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn kind_literal(kind: CommunityKind) -> String {
    let kind = kind_describe(kind);
    format!("{} {kind} literal", article(kind))
}

fn kind_describe(kind: CommunityKind) -> &'static str {
    match kind {
        CommunityKind::Standard => "standard-community",
        CommunityKind::Large => "large-community",
        CommunityKind::Ext => "extended-community",
        CommunityKind::Any => "community",
    }
}

/// The `remove ext-community not in SET` diagnostic for a set without a
/// route-target or route-origin member.
fn ext_not_in_without_rt_ro(set: &Spanned<String>, def_span: Span) -> Diagnostic {
    Diagnostic::coded(
        DiagnosticCode::Typecheck,
        set.span,
        format!(
            "community-set `{}` has no route-target or route-origin members, so \
             `remove ext-community not in {}` removes every route target and route origin",
            set.node, set.node,
        ),
        "no RT or RO member",
    )
    .with_label(def_span, format!("`{}` is defined here", set.node))
    .with_note(
        "`ext-community not in` considers only route targets and route origins; \
         other extended communities are never removed by it",
    )
}

/// Why a community-set cannot be the set of `remove <kind> in` / `not in`.
enum RemovalSetProblem {
    /// LAN-2794: a member of another kind. A kind-specific removal reads
    /// only its own kind, so the member could never match.
    OtherKind { member: CommunityKind, span: Span },
    /// `ext-community not in` with extended members but no route target or
    /// route origin: it would remove every arrived RT and RO.
    NoRouteTargetOrOrigin,
    /// No member of the action's kind; `effect` says what the action
    /// would do instead.
    NoMembers { effect: String },
}

/// LAN-2794: the diagnostic for a named removal set with a member of
/// another kind, at `member_span`. An `in` removal of every listed value
/// can become `remove any-community in`; a `not in` allow-list is per kind,
/// so it keeps its kind and operator over a set split by kind.
fn other_kind_removal(
    set: &Spanned<String>,
    member: CommunityKind,
    member_span: Span,
    kind: CommunityKind,
    form: &str,
) -> Diagnostic {
    let note = if form == "in" {
        format!(
            "for a set that mixes kinds, write `remove any-community in {}`, or split the set \
             by kind",
            set.node
        )
    } else {
        format!(
            "an allow-list is per kind: split `{set}` by kind and keep `remove {keyword} not in` \
             over its {kind} members; `remove any-community in {set}` would remove the allowed \
             members instead, of every kind",
            set = set.node,
            keyword = kind_keyword(kind),
            kind = kind_describe(kind),
        )
    };
    Diagnostic::coded(
        DiagnosticCode::Typecheck,
        set.span,
        other_kind_message(&set.node, member, kind, form),
        "a member of another kind",
    )
    .with_label(member_span, format!("{} member", kind_describe(member)))
    .with_note(note)
}

/// LAN-2794: the message for a removal set with a member of another kind.
fn other_kind_message(set: &str, member: CommunityKind, kind: CommunityKind, form: &str) -> String {
    format!(
        "community-set `{set}` has {} {} member, but `remove {} {form}` reads only {} values",
        article(kind_describe(member)),
        kind_describe(member),
        kind_keyword(kind),
        kind_describe(kind)
    )
}

/// The member check for a removal set, shared by a named set and a set
/// reached through a parameter, so both are held to the same rules.
fn removal_set_problem(
    file: &SourceFile,
    def: &super::ast::CommunitySetDef,
    kind: CommunityKind,
    negate: bool,
) -> Option<RemovalSetProblem> {
    // `any-community` removes members of every kind.
    if kind == CommunityKind::Any {
        return None;
    }
    if let Some(other) = file.other_community_member(&def.name.node, community_attribute(kind)) {
        return Some(RemovalSetProblem::OtherKind {
            member: member_kind(&other.node),
            span: other.span,
        });
    }
    let has_kind = !def.entries.is_empty();
    // `ext-community not in` acts on route targets and route origins only,
    // so its set needs one of those.
    if negate
        && kind == CommunityKind::Ext
        && has_kind
        && !file.community_set_has_rt_or_ro(&def.name.node)
    {
        return Some(RemovalSetProblem::NoRouteTargetOrOrigin);
    }
    if has_kind {
        return None;
    }
    let effect = if negate && kind == CommunityKind::Ext {
        "removes every arrived route target and route origin".to_string()
    } else if negate {
        format!("removes every arrived {}", kind_describe(kind))
    } else {
        "never removes anything".to_string()
    };
    Some(RemovalSetProblem::NoMembers { effect })
}

/// The community kind of a set member.
fn member_kind(member: &crate::sets::CommunityMember) -> CommunityKind {
    use crate::engine::CommunityMatch;
    use crate::sets::{CommunityMember, CommunityPattern};
    match member {
        CommunityMember::Exact(CommunityMatch::Standard { .. }) => CommunityKind::Standard,
        CommunityMember::Exact(CommunityMatch::LargeCommunity { .. }) => CommunityKind::Large,
        CommunityMember::Exact(_) => CommunityKind::Ext,
        CommunityMember::Pattern(pattern) => match **pattern {
            CommunityPattern::Standard { .. } => CommunityKind::Standard,
            CommunityPattern::Large { .. } => CommunityKind::Large,
            CommunityPattern::RouteTarget { .. } | CommunityPattern::RouteOrigin { .. } => {
                CommunityKind::Ext
            }
        },
    }
}

/// The IR attribute a single-kind community action addresses.
/// `any-community` addresses every kind; see [`community_attributes`]
/// (the typechecker admits it only in `remove any-community in S`).
pub(super) fn community_attribute(kind: CommunityKind) -> crate::ir::CommunityAttribute {
    match kind {
        CommunityKind::Standard => crate::ir::CommunityAttribute::Standard,
        CommunityKind::Large => crate::ir::CommunityAttribute::Large,
        CommunityKind::Ext => crate::ir::CommunityAttribute::Extended,
        CommunityKind::Any => unreachable!("typechecked: any-community addresses every kind"),
    }
}

/// Every IR attribute a community action kind addresses: one, or all
/// three for `any-community` (LAN-2794).
pub(super) fn community_attributes(
    kind: CommunityKind,
) -> &'static [crate::ir::CommunityAttribute] {
    use crate::ir::CommunityAttribute;
    match kind {
        CommunityKind::Standard => &[CommunityAttribute::Standard],
        CommunityKind::Large => &[CommunityAttribute::Large],
        CommunityKind::Ext => &[CommunityAttribute::Extended],
        CommunityKind::Any => &[
            CommunityAttribute::Standard,
            CommunityAttribute::Extended,
            CommunityAttribute::Large,
        ],
    }
}

/// Set parameters and datasets support the same membership probes.
/// A named AS-path regex set is a source declaration only.
fn membership_param(field: Field) -> Option<ParamType> {
    match field {
        Field::Prefix | Field::NextHop | Field::PeerAddress => Some(ParamType::PrefixSet),
        Field::Communities
        | Field::LargeCommunities
        | Field::ExtCommunities
        | Field::AnyCommunity => Some(ParamType::CommunitySet),
        Field::OriginAs | Field::PeerAsn | Field::PathScalar(_) => Some(ParamType::AsnSet),
        _ => None,
    }
}

/// Check raw bits before the RFC 8955 §7.1/§7.2 receive decoder maps
/// negative rates to zero. Only locally added actions originate a rate.
fn invalid_flowspec_rate(raw: u64) -> Option<&'static str> {
    let [kind, subtype, _, _, a, b, c, d] = raw.to_be_bytes();
    let label = match (kind, subtype) {
        (0x80, 0x06) => "traffic-rate-bytes",
        (0x80, 0x0c) => "traffic-rate-packets",
        _ => return None,
    };
    let rate = f32::from_be_bytes([a, b, c, d]);
    (rate.is_nan() || rate < 0.0).then_some(label)
}

/// The community attribute a kind-specific community field reads
/// (LAN-2794); `None` for `route.any-community` and non-community fields.
pub(super) fn community_attribute_of(field: Field) -> Option<crate::ir::CommunityAttribute> {
    use crate::ir::CommunityAttribute;
    match field {
        Field::Communities => Some(CommunityAttribute::Standard),
        Field::LargeCommunities => Some(CommunityAttribute::Large),
        Field::ExtCommunities => Some(CommunityAttribute::Extended),
        _ => None,
    }
}

/// A community attribute in prose: `standard`, `large` or `extended`.
fn attribute_describe(attribute: crate::ir::CommunityAttribute) -> &'static str {
    use crate::ir::CommunityAttribute;
    match attribute {
        CommunityAttribute::Standard => "standard",
        CommunityAttribute::Large => "large",
        CommunityAttribute::Extended => "extended",
    }
}

pub(super) fn kind_keyword(kind: CommunityKind) -> &'static str {
    match kind {
        CommunityKind::Standard => "community",
        CommunityKind::Large => "large-community",
        CommunityKind::Ext => "ext-community",
        CommunityKind::Any => "any-community",
    }
}

fn kind_field(kind: CommunityKind) -> &'static str {
    match kind {
        CommunityKind::Standard => "communities",
        CommunityKind::Large => "large-communities",
        CommunityKind::Ext => "ext-communities",
        CommunityKind::Any => "any-community",
    }
}

fn route_field_name(field: &RouteField) -> (&'static str, Span) {
    match field {
        RouteField::Prefix(_, span) => ("prefix", *span),
        RouteField::Communities(_, span) => ("communities", *span),
        RouteField::LargeCommunities(_, span) => ("large-communities", *span),
        RouteField::ExtCommunities(_, span) => ("ext-communities", *span),
        RouteField::AsPath(value) => ("as-path", value.span),
        RouteField::NextHop(_, span) => ("next-hop", *span),
        RouteField::LocalPref(_, span) => ("local-pref", *span),
        RouteField::Med(_, span) => ("med", *span),
        RouteField::Rpki(value) => ("rpki", value.span),
        RouteField::Aspa(value) => ("aspa", value.span),
        RouteField::RouteType(value) => ("route-type", value.span),
        RouteField::EvpnRouteType(_, span) => ("evpn-route-type", *span),
        RouteField::Family(value) => ("family", value.span),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::super::compile_rpol;
    use crate::sets::SetStore;

    fn rendered(source: &str) -> String {
        let mut store = SetStore::new();
        match compile_rpol(source, &mut store) {
            Ok(_) => panic!("expected diagnostics for:\n{source}"),
            Err(diags) => diags.render("test.rpol", source, false),
        }
    }

    fn diagnostic_count(source: &str) -> usize {
        let mut store = SetStore::new();
        match compile_rpol(source, &mut store) {
            Ok(_) => panic!("expected diagnostics for:\n{source}"),
            Err(diags) => diags.0.len(),
        }
    }

    #[test]
    fn function_locals_exceed_scope_limit() {
        let mut source = String::from("fn f(x: u32) -> u32 {\n");
        for index in 0..64 {
            writeln!(source, "let v{index} = x;").unwrap();
        }
        source.push_str("v63\n}\n");
        assert_eq!(diagnostic_count(&source), 1);
        let text = rendered(&source);
        assert!(
            text.contains("more than 64 `let` bindings in one scope"),
            "{text}"
        );
    }

    #[test]
    fn function_depth_limit_releases_dependent() {
        let mut source = String::from("fn f0(x: u32) -> u32 { x }\n");
        for index in 1..10 {
            writeln!(source, "fn f{index}(x: u32) -> u32 {{ f{}(x) }}", index - 1).unwrap();
        }
        source.push_str("fn g(x: u32) -> u32 { f8(x) + f8(x) }\n");
        assert_eq!(diagnostic_count(&source), 1);
        let text = rendered(&source);
        assert!(
            text.contains("function call chain nests more than 8 deep"),
            "{text}"
        );
    }

    #[test]
    fn remove_in_set_empty_members_effects() {
        let text = rendered(
            "community-set empty {}
             policy p { term t { remove community in empty; accept } }",
        );
        assert!(
            text.contains("community-set `empty` has no standard-community members"),
            "{text}"
        );
        assert!(text.contains("never removes anything"), "{text}");
        assert!(text.contains("`empty` is defined here"), "{text}");

        let text = rendered(
            "community-set empty {}
             policy p { term t { remove community not in empty; accept } }",
        );
        assert!(
            text.contains("removes every arrived standard-community"),
            "{text}"
        );
        assert!(
            text.contains("to strip every standard-community, write `remove community *`"),
            "{text}"
        );

        let text = rendered(
            "community-set empty {}
             policy p { term t { remove ext-community not in empty; accept } }",
        );
        assert!(
            text.contains("removes every arrived route target and route origin"),
            "{text}"
        );
        assert!(
            text.contains("to strip every extended-community, write `remove ext-community *`"),
            "{text}"
        );
    }

    #[test]
    fn apply_target_function_call_under_not() {
        let text = rendered(
            "fn f(x: u32) -> u32 { x }
             policy target { term t { if !(route.med == f(1)) { accept } } }
             policy p { term t { if apply(target) { accept } } }",
        );
        assert!(
            text.contains("cannot `apply` policy `target`: it calls functions"),
            "{text}"
        );
        assert!(text.contains("first call is here"), "{text}");
    }

    #[test]
    fn constant_remainder_by_zero() {
        let text = rendered("policy p { term t { set med 5 % 0; accept } }");
        assert!(
            text.contains("this constant expression is invalid: remainder by zero"),
            "{text}"
        );
    }

    fn rejected_before_prepend(source: &str, diagnostic: &str) {
        super::PREPEND_VISITS.set(0);
        let text = rendered(source);
        assert!(text.contains(diagnostic), "{text}");
        assert_eq!(super::PREPEND_VISITS.get(), 0);
    }

    #[test]
    fn prepend_skips_self_calls() {
        let calls = "apply p; ".repeat(10);
        rejected_before_prepend(
            &format!("policy p {{ term t {{ {calls}accept }} }}"),
            "`apply` cycle: p -> p",
        );
    }

    #[test]
    fn prepend_skips_mutual_recursion() {
        rejected_before_prepend(
            "policy a { term t { apply b; accept } }
             policy b { term t { apply a; accept } }",
            "`apply` cycle: a -> b -> a",
        );
    }

    #[test]
    fn prepend_visits_at_apply_expansion_limit() {
        // Each leaf call costs 17 nodes and emits 5 terms. Each middle call
        // costs 77 * 17 + (77 * 5 + 2) * 4 = 2857 nodes. Five bare actions
        // bring the root to exactly 100,000; one more must stop the walk.
        let mut source = String::from(
            "policy leaf(x: u32, y: u32) { term t { accept } }
             policy middle(x: u32) { term t {",
        );
        for y in 1..=77 {
            writeln!(source, "apply leaf(x, {y});").unwrap();
        }
        source.push_str("} } policy root { term t {");
        for x in 1..=35 {
            writeln!(source, "apply middle({x});").unwrap();
        }
        source.push_str(&"set med 1; ".repeat(5));
        let at_limit = format!("{source} }} }}");
        super::PREPEND_VISITS.set(0);
        super::super::RpolFile::parse(&at_limit).unwrap();
        let visits = super::PREPEND_VISITS.get();
        assert!(
            visits > 0 && visits <= super::MAX_APPLY_EXPANSION,
            "{visits}"
        );

        source.push_str("accept } }");
        rejected_before_prepend(&source, "expands past 100000 IR nodes");
    }

    #[test]
    fn reversed_apply_chain_reaches_frame_depth_guard() {
        let mut source = String::new();
        for index in (1..10).rev() {
            writeln!(
                source,
                "policy p{index} {{ term t {{ apply p{}; accept }} }}",
                index - 1
            )
            .unwrap();
        }
        source.push_str("policy p0 { term t { accept } }\n");
        let text = rendered(&source);
        assert!(text.contains("nests policies more than 8 deep"), "{text}");
    }
}
