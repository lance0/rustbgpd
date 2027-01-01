//! Statement-level chain attribution — explain-only.
//!
//! `explain_chain_statements`
//! re-walks a policy chain the same way
//! [`PolicyChain::evaluate_with_attribution`] does, but records *which
//! statement* inside each policy decided (or that the policy fell
//! through to its default action), the conditions that statement
//! matched, and the attribute modifications it contributes — the
//! per-statement enrichment ADR-0073 deferred from v1.
//!
//! This module follows the same discipline as the RIB-side tiebreaker
//! explain (`best_path_cmp_with_reason` in `crates/rib`): the hot
//! evaluation path is **never** routed through here. The chain walk is
//! deliberately duplicated rather than factored into the live
//! evaluator, and the two are pinned together by the agreement matrix
//! in `engine/tests/statement_trace.rs` — the trace's terminal action must
//! equal what `evaluate_chain_with_attribution` returns for the same context.
//! On a Deny, its final policy also equals the configured denying member; on
//! a Permit, the trace retains the member walk while `PolicyEvaluation` uses
//! the shared nonempty-chain completion label. Per-statement *matching* is not
//! duplicated: both walks call the same (private) `PolicyStatement::matches`,
//! so they cannot disagree about whether an individual statement fires.
//!
//! Rendering contract: `matched_conditions` and `modifications` are
//! lists of `"<label> <detail>"` strings whose leading label is stable
//! (`prefix`, `community`, `as_path`, `neighbor_set`, `route_type`,
//! `evpn_route_type`, `rpki`, `aspa`, `as_path_len`, `local_pref`,
//! `med`, `next_hop`, `any`, plus `guard` for an `.rpol` member's
//! deciding guard; modification labels add `extended_community` /
//! `large_community`). The detail portion is human-oriented and not a
//! machine-parsable grammar — consume the structured indices and the
//! leading label for automation, mirroring the `vs_best_reason` /
//! `vs_best_detail` split on the best-path explain surface.
//!
//! `.rpol` chain members (ADR-0096) trace at term granularity: the
//! step's `term_name`/`term_traces` carry the walk over the member's
//! compiled IR terms, with guards rendered back to `.rpol` surface
//! syntax by this module's pretty-printer (sets by source name). Guard
//! *evaluation* is shared with the live evaluator
//! (`CompiledChain::guard_matches`), so the two walks cannot disagree
//! about whether a guard fires; the rpol agreement matrix in
//! `statement_trace.rs` additionally pins the trace against
//! `evaluate_recording_hits` term by term.

use std::fmt::Write as _;

use super::{
    CommunityMatch, IMPLICIT_LOCAL_PREF, IMPLICIT_MED, NextHopAction, PolicyAction, PolicyChain,
    PolicyStatement, PrependAsn, RouteContext, RouteModifications, RouteType, StatementMismatch,
};
use crate::ir::{Cmp, CompiledChain, CompiledPolicy, MatchExpr, Term, TermAction, TermActionView};

/// One step of a statement-level chain trace: how a single policy in
/// the chain disposed of the route.
///
/// Exactly one step exists per policy the chain *evaluated* — a Deny
/// terminates the walk, so policies after a denying one carry no step
/// (they were never consulted; inventing "skipped" steps would imply an
/// evaluation that did not happen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementAttribution {
    /// 0-based position of the policy within the chain.
    pub policy_index: usize,
    /// Configured policy name (`None` = inline / anonymous).
    pub policy_name: Option<String>,
    /// 0-based index of the first matching statement within the
    /// policy. `None` = no statement matched and the policy's
    /// `default_action` decided (the fallthrough case).
    pub statement_index: Option<usize>,
    /// The action this policy contributed (the matched statement's
    /// action, or the default action on fallthrough).
    pub action: PolicyAction,
    /// Stable `"<label> <detail>"` summaries of every condition the
    /// matched statement carries — all of them matched (statement
    /// conditions AND together). `["any"]` for an unconditional
    /// statement; empty on a default-action fallthrough (there is no
    /// statement to summarize).
    pub matched_conditions: Vec<String>,
    /// TOML statements tried before the decision that did not match, in
    /// order, each as `statement <index>: <condition> does not match
    /// route <value>`. On a default-action fallthrough every statement
    /// appears; on a matched statement the statements before the first
    /// match appear. At most 32 entries; see
    /// `unmatched_statements_omitted`. Empty for `.rpol` members, whose
    /// per-term walk is in `term_traces`.
    pub unmatched_statements: Vec<String>,
    /// Number of tried non-matching TOML statements left out of
    /// `unmatched_statements` by the 32-entry cap.
    pub unmatched_statements_omitted: usize,
    /// Rendered modifications this statement contributes, with
    /// `before -> after` for scalar attributes. The "before" side is
    /// always the route's *pre-policy* value: chain semantics
    /// accumulate modifications and apply them once after the walk, and
    /// conditions read the route as received.
    /// For an `.rpol` member this is the policy's own contribution
    /// (matched `Continue` terms folded under the deciding permit): the
    /// trace walks it from what the earlier members staged, as the live
    /// walk does, and renders what it changed. An earlier addition or
    /// removal it cancelled renders as the opposite operation with a
    /// `(cancels an earlier addition)` / `(cancels an earlier removal)`
    /// note.
    pub modifications: Vec<String>,
    /// `.rpol` term name of the deciding term (ADR-0096). `None` for
    /// TOML statements and for default-action fallthroughs.
    pub term_name: Option<String>,
    /// Per-term rendered trace lines for an `.rpol` member, in walk
    /// order: `term <name>: <guard> => <action> [matched|not matched]`.
    /// Terms after the deciding one were never evaluated and carry no
    /// line (the same philosophy as chain policies after a deny); on a
    /// default-action fallthrough every term appears. Empty for TOML
    /// members. Guards render in `.rpol` surface syntax (sets by their
    /// source name); human-oriented, not a machine-parsable grammar.
    pub term_traces: Vec<String>,
    /// Number of `.rpol` tried terms omitted from `term_traces` by the
    /// export explanation's 32-term bound. Always zero for import
    /// explanations, which keep every term, and for TOML members.
    pub term_traces_omitted: usize,
}

/// A full statement-level trace of one chain evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStatementTrace {
    /// The terminal action — must agree with
    /// [`PolicyChain::evaluate_with_attribution`] for the same inputs
    /// (pinned by the agreement tests).
    pub action: PolicyAction,
    /// One entry per policy evaluated, in chain order. Empty for an
    /// absent or empty chain (implicit permit, nothing to attribute).
    pub steps: Vec<StatementAttribution>,
}

/// Re-walk `chain` against `ctx`, attributing the decision to the
/// statement (or default action) inside each evaluated policy.
///
/// Explain-only: never called from the live import/export evaluation
/// path. `None` / empty chains return `Permit` with no steps, matching
/// `evaluate_chain_with_attribution`'s implicit-permit contract.
#[must_use]
pub fn explain_chain_statements(
    chain: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
) -> ChainStatementTrace {
    trace_chain_with_frame(chain, ctx, None, false)
}

/// As [`explain_chain_statements`], using a dataset pin already taken for
/// this chain's compiled IR (for example an export explain's conditional
/// gate frame). Reusing the frame keeps the trace's dataset generations
/// aligned with the walk whose result it describes.
#[must_use]
pub fn explain_chain_statements_pinned(
    chain: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
    frame: Option<&crate::eval::PinnedFrame>,
) -> ChainStatementTrace {
    trace_chain_with_frame(chain, ctx, frame, false)
}

/// As [`explain_chain_statements_pinned`], bounding each `.rpol` member's
/// non-deciding term lines to 32 and counting the rest in
/// `term_traces_omitted`. The deciding term is always retained. This is the
/// export explanation's bound; import explanations use
/// [`explain_chain_statements`] and keep every term.
#[must_use]
pub fn explain_export_chain_statements_pinned(
    chain: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
    frame: Option<&crate::eval::PinnedFrame>,
) -> ChainStatementTrace {
    trace_chain_with_frame(chain, ctx, frame, true)
}

fn trace_chain_with_frame(
    chain: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
    frame: Option<&crate::eval::PinnedFrame>,
    cap_rpol_terms: bool,
) -> ChainStatementTrace {
    let Some(chain) = chain else {
        return ChainStatementTrace {
            action: PolicyAction::Permit,
            steps: Vec::new(),
        };
    };
    if frame.is_some() {
        return trace_chain(chain, ctx, frame, cap_rpol_terms);
    }
    // The trace walks donor tables separately, unlike the merged live
    // chain. A publication between members invalidates the entire trace.
    crate::datasets::consistent(|_| trace_chain(chain, ctx, None, cap_rpol_terms))
}

#[expect(
    clippy::too_many_lines,
    reason = "one walk mirroring the live chain walk member by member; splitting would decouple them"
)]
fn trace_chain(
    chain: &PolicyChain,
    ctx: &RouteContext<'_>,
    frame: Option<&crate::eval::PinnedFrame>,
    cap_rpol_terms: bool,
) -> ChainStatementTrace {
    let mut steps = Vec::new();
    // LAN-303: the trace walk meters loop fuel exactly like the live
    // evaluation — one budget across the whole chain walk.
    let mut fuel: u64 = crate::eval::MAX_EVAL_COST;
    // As in the live walk, each member starts from the modifications the
    // earlier members staged, so its scans see and cancel them.
    let mut accumulated = RouteModifications::default();
    for (policy_index, named) in chain.policies.iter().enumerate() {
        if let Some(rpol) = named.rpol.as_deref() {
            // `.rpol` member: walk the pre-compiled IR terms against
            // the donor chain's own set tables (guard evaluation goes
            // through the live evaluator's `guard_matches`, so the two
            // walks cannot disagree about a guard).
            let donor_pinned = trace_pinned_for_donor(chain, rpol, frame);
            let fresh_pinned;
            let pinned: &crate::eval::PinnedDatasets = if let Some(pinned) = donor_pinned.as_ref() {
                pinned
            } else {
                fresh_pinned = rpol.pin_datasets();
                fresh_pinned.as_ref().unwrap_or(&crate::eval::NO_DATASETS)
            };
            let mut denied = false;
            for policy in &rpol.policies {
                let (mut step, total) = trace_rpol_policy(
                    policy_index,
                    named,
                    policy,
                    RpolTraceInput {
                        ctx,
                        before: &accumulated,
                        pinned,
                        fuel: &mut fuel,
                        cap_non_deciding_terms: cap_rpol_terms,
                    },
                );
                accumulated = total;
                if let Some(line) = prepend_limit_line(&accumulated) {
                    step.action = PolicyAction::Deny;
                    step.modifications.clear();
                    step.term_traces.push(line);
                }
                denied = step.action == PolicyAction::Deny;
                steps.push(step);
                if denied {
                    break;
                }
            }
            if denied {
                return ChainStatementTrace {
                    action: PolicyAction::Deny,
                    steps,
                };
            }
            continue;
        }
        // Same honor-tail context as the live walk.
        let tail = if named.honor_tail {
            super::honor_tail_communities(
                ctx.communities,
                Some(&accumulated),
                super::honor_marker(&named.policy),
            )
        } else {
            None
        };
        let tail_ctx = tail.as_deref().map(|communities| RouteContext {
            communities,
            ..*ctx
        });
        let ctx = tail_ctx.as_ref().unwrap_or(ctx);
        let entries = &named.policy.entries;
        let matched = entries.iter().position(|e| e.matches(ctx));
        let tried = matched.unwrap_or(entries.len());
        let (unmatched_statements, unmatched_statements_omitted) =
            render_unmatched_statements(entries, tried, ctx);
        let (statement_index, mut action, matched_conditions, mut modifications) = match matched {
            Some(index) => {
                let entry = &named.policy.entries[index];
                // Live-path parity: a Deny terminator returns
                // `PolicyResult::deny()` and never applies its set
                // clauses, so a denying statement must not claim
                // modifications in the trace either.
                let modifications = if entry.action == PolicyAction::Permit {
                    render_modifications(&entry.modifications, ctx, None, &[])
                } else {
                    Vec::new()
                };
                (
                    Some(index),
                    entry.action,
                    render_matched_conditions(entry, ctx),
                    modifications,
                )
            }
            None => (None, named.policy.default_action, Vec::new(), Vec::new()),
        };
        if let Some(index) = matched
            && action == PolicyAction::Permit
        {
            let mods = named.policy.entries[index].modifications.clone();
            if crate::eval::charge_merge(&mut fuel, Some(&accumulated), &mods).is_ok() {
                accumulated.merge_applicable(mods, ctx);
            } else {
                // Out of fuel merging into the staged total: the live walk
                // fails the route closed on the evaluation-error rail.
                action = PolicyAction::Deny;
                modifications = Vec::new();
            }
        }
        let mut term_traces = Vec::new();
        if let Some(line) = prepend_limit_line(&accumulated) {
            action = PolicyAction::Deny;
            modifications = Vec::new();
            term_traces.push(line);
        }
        steps.push(StatementAttribution {
            policy_index,
            policy_name: named.name.clone(),
            statement_index,
            action,
            matched_conditions,
            unmatched_statements,
            unmatched_statements_omitted,
            modifications,
            term_name: None,
            term_traces,
            term_traces_omitted: 0,
        });
        if action == PolicyAction::Deny {
            // Chain semantics: a Deny terminates evaluation. Later
            // policies were never consulted, so they get no step.
            return ChainStatementTrace {
                action: PolicyAction::Deny,
                steps,
            };
        }
    }
    ChainStatementTrace {
        action: PolicyAction::Permit,
        steps,
    }
}

/// Cap on tried statements rendered per policy step. The remainder is
/// reported as a count rather than flooding an operator answer.
const MAX_TRACE_STATEMENTS: usize = 32;

/// Cap on non-deciding `.rpol` term lines in an export explanation. The
/// deciding term is always kept, and the rest are counted in
/// `term_traces_omitted`.
const MAX_EXPORT_TERM_TRACES: usize = 32;

/// Byte cap for a single rendered condition value, marker included. Matches
/// the retained route-field bound used by `rbgp rib received --rejected`.
const MAX_CONDITION_VALUE_BYTES: usize = 96;

/// Marker appended to a condition value cut at the byte cap.
const VALUE_TRUNCATION_MARKER: char = '…';

/// Map the export chain's pinned dataset snapshots onto a donor `.rpol`
/// member's own dataset slots, so the trace probes the same generations as
/// the walk whose decision it explains.
fn trace_pinned_for_donor(
    chain: &PolicyChain,
    donor: &CompiledChain,
    frame: Option<&crate::eval::PinnedFrame>,
) -> Option<crate::eval::PinnedDatasets> {
    let snapshots = frame?.pinned_datasets()?;
    let merged = chain.compiled();
    let mut pinned: crate::eval::PinnedDatasets =
        [const { None }; crate::datasets::MAX_UNIT_DATASETS];
    for (index, slot) in donor.datasets.iter().enumerate() {
        let merged_index = merged.datasets.iter().position(|candidate| {
            candidate.name == slot.name && std::sync::Arc::ptr_eq(&candidate.handle, &slot.handle)
        });
        if let Some(merged_index) = merged_index
            && let Some(target) = pinned.get_mut(index)
        {
            *target = snapshots.get(merged_index).and_then(Clone::clone);
        }
    }
    Some(pinned)
}

/// Cut `value` to at most `max_bytes` on a UTF-8 boundary, replacing the tail
/// with [`VALUE_TRUNCATION_MARKER`]. Mirrors retained-route truncation.
fn cut_value(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes.saturating_sub(VALUE_TRUNCATION_MARKER.len_utf8());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut bounded = String::with_capacity(end + VALUE_TRUNCATION_MARKER.len_utf8());
    bounded.push_str(&value[..end]);
    bounded.push(VALUE_TRUNCATION_MARKER);
    bounded
}

fn bounded_value(value: &str) -> String {
    cut_value(value, MAX_CONDITION_VALUE_BYTES)
}

fn bounded_list(items: impl IntoIterator<Item = String>) -> String {
    let mut out = String::new();
    for (index, item) in items.into_iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&item);
        if out.len() > MAX_CONDITION_VALUE_BYTES {
            break;
        }
    }
    cut_value(&out, MAX_CONDITION_VALUE_BYTES)
}

fn list_or_none(items: impl IntoIterator<Item = String>) -> String {
    let mut items = items.into_iter().peekable();
    if items.peek().is_none() {
        "none".to_string()
    } else {
        bounded_list(items)
    }
}

fn fmt_configured_community(criteria: &[CommunityMatch]) -> String {
    match criteria {
        [only] => format!("community {}", bounded_value(&fmt_community_match(only))),
        many => format!(
            "community [{}]",
            bounded_list(many.iter().map(fmt_community_match))
        ),
    }
}

fn fmt_route_communities(criteria: &[CommunityMatch], ctx: &RouteContext<'_>) -> String {
    let mut standard = false;
    let mut large = false;
    let mut extended = false;
    for criterion in criteria {
        match criterion {
            CommunityMatch::Standard { .. } => standard = true,
            CommunityMatch::LargeCommunity { .. } => large = true,
            CommunityMatch::RouteTarget { .. }
            | CommunityMatch::RouteOrigin { .. }
            | CommunityMatch::ExactExt(_) => extended = true,
        }
    }
    let mut parts = Vec::new();
    if standard {
        parts.push(format!(
            "communities [{}]",
            list_or_none(
                ctx.communities
                    .iter()
                    .map(|value| fmt_standard_community(*value))
            )
        ));
    }
    if large {
        parts.push(format!(
            "large_communities [{}]",
            list_or_none(ctx.large_communities.iter().map(ToString::to_string))
        ));
    }
    if extended {
        parts.push(format!(
            "extended_communities [{}]",
            list_or_none(ctx.extended_communities.iter().map(ToString::to_string))
        ));
    }
    parts.join(", ")
}

fn fmt_neighbor_set(set: &crate::sets::NeighborSet) -> String {
    let mut parts = Vec::new();
    if !set.addresses.is_empty() {
        parts.push(format!(
            "addresses [{}]",
            bounded_list(set.addresses.iter().map(ToString::to_string))
        ));
    }
    if !set.remote_asns.is_empty() {
        parts.push(format!(
            "remote_asns [{}]",
            bounded_list(set.remote_asns.iter().map(ToString::to_string))
        ));
    }
    if !set.peer_groups.is_empty() {
        parts.push(format!(
            "peer_groups [{}]",
            bounded_list(set.peer_groups.iter().map(|group| format!("{group:?}")))
        ));
    }
    if parts.is_empty() {
        "neighbor_set (empty)".to_string()
    } else {
        format!("neighbor_set {}", parts.join(", "))
    }
}

fn fmt_route_peer(ctx: &RouteContext<'_>) -> String {
    let address = ctx
        .peer_address
        .map_or_else(|| "none".to_string(), |address| address.to_string());
    let asn = ctx
        .peer_asn
        .map_or_else(|| "none".to_string(), |asn| asn.to_string());
    let group = bounded_value(ctx.peer_group.unwrap_or("none"));
    format!("address {address}, asn {asn}, group {group}")
}

fn fmt_actual_local_pref(ctx: &RouteContext<'_>) -> String {
    ctx.local_pref.map_or_else(
        || format!("absent (implicit {IMPLICIT_LOCAL_PREF})"),
        |value| value.to_string(),
    )
}

fn fmt_actual_med(ctx: &RouteContext<'_>) -> String {
    ctx.med.map_or_else(
        || format!("absent (implicit {IMPLICIT_MED})"),
        |value| value.to_string(),
    )
}

/// Render the configured condition and the route value for a statement's
/// first non-matching condition.
fn render_statement_mismatch(mismatch: StatementMismatch<'_>, ctx: &RouteContext<'_>) -> String {
    match mismatch {
        StatementMismatch::RouteType(configured) => format!(
            "route_type {} does not match route route_type {}",
            route_type_label(configured),
            ctx.route_type.map_or("none", route_type_label)
        ),
        StatementMismatch::EvpnRouteType(configured) => format!(
            "evpn_route_type {configured} does not match route evpn_route_type {}",
            ctx.evpn_route_type
                .map_or_else(|| "none".to_string(), |value| value.to_string())
        ),
        StatementMismatch::RpkiValidation(configured) => format!(
            "rpki {configured} does not match route rpki {}",
            ctx.validation_state
        ),
        StatementMismatch::AspaValidation(configured) => format!(
            "aspa {configured} does not match route aspa {}",
            ctx.aspa_state
        ),
        StatementMismatch::AsPathLengthGe(configured) => format!(
            "as_path_len >= {configured} does not match route as_path_len {}",
            ctx.as_path_len
        ),
        StatementMismatch::AsPathLengthLe(configured) => format!(
            "as_path_len <= {configured} does not match route as_path_len {}",
            ctx.as_path_len
        ),
        StatementMismatch::LocalPrefGe(configured) => format!(
            "local_pref >= {configured} does not match route local_pref {}",
            fmt_actual_local_pref(ctx)
        ),
        StatementMismatch::LocalPrefLe(configured) => format!(
            "local_pref <= {configured} does not match route local_pref {}",
            fmt_actual_local_pref(ctx)
        ),
        StatementMismatch::MedGe(configured) => format!(
            "med >= {configured} does not match route med {}",
            fmt_actual_med(ctx)
        ),
        StatementMismatch::MedLe(configured) => format!(
            "med <= {configured} does not match route med {}",
            fmt_actual_med(ctx)
        ),
        StatementMismatch::NextHop(configured) => format!(
            "next_hop {configured} does not match route next_hop {}",
            ctx.next_hop
                .map_or_else(|| "none".to_string(), |value| value.to_string())
        ),
        StatementMismatch::Prefix { prefix, ge, le } => {
            let mut configured = format!("prefix {prefix}");
            if let Some(ge) = ge {
                let _ = write!(configured, " ge {ge}");
            }
            if let Some(le) = le {
                let _ = write!(configured, " le {le}");
            }
            format!(
                "{configured} does not match route prefix {}",
                ctx.prefix
                    .map_or_else(|| "none".to_string(), |value| value.to_string())
            )
        }
        StatementMismatch::NeighborSet(set) => format!(
            "{} does not match route peer {}",
            fmt_neighbor_set(set),
            fmt_route_peer(ctx)
        ),
        StatementMismatch::Community(criteria) => format!(
            "{} does not match route {}",
            fmt_configured_community(criteria),
            fmt_route_communities(criteria, ctx)
        ),
        StatementMismatch::AsPathRegex(pattern) => format!(
            "as_path ~ {:?} does not match route as_path {:?}",
            bounded_value(pattern),
            bounded_value(ctx.as_path_str)
        ),
    }
}

pub(super) fn render_unmatched_statements(
    entries: &[PolicyStatement],
    tried: usize,
    ctx: &RouteContext<'_>,
) -> (Vec<String>, usize) {
    let shown = tried.min(MAX_TRACE_STATEMENTS);
    let mut lines = Vec::with_capacity(shown);
    for (index, entry) in entries.iter().take(shown).enumerate() {
        let Some(mismatch) = entry.first_mismatch(ctx) else {
            debug_assert!(false, "tried statement {index} matched");
            continue;
        };
        lines.push(format!(
            "statement {index}: {}",
            render_statement_mismatch(mismatch, ctx)
        ));
    }
    (lines, tried - shown)
}

/// The live walk's defence-in-depth prepend cap, as a trace line on the
/// member whose prepends took the running total past
/// [`MAX_PREPEND_ASNS`](super::MAX_PREPEND_ASNS): the route fails closed
/// (`prepend-limit-exceeded`).
fn prepend_limit_line(accumulated: &RouteModifications) -> Option<String> {
    let prepended = accumulated.prepend_len();
    (prepended > super::MAX_PREPEND_ASNS).then(|| {
        format!(
            "evaluation error: prepends reach {prepended} ASNs, more than {} \
             (prepend-limit-exceeded) — fail closed => reject",
            super::MAX_PREPEND_ASNS
        )
    })
}

/// Render a standard (RFC 1997) community as `ASN:VALUE`.
fn fmt_standard_community(value: u32) -> String {
    #[cfg(test)]
    FORMATTED_COMMUNITIES.with(|count| count.set(count.get() + 1));
    format!("{}:{}", value >> 16, value & 0xFFFF)
}

fn fmt_community_match(cm: &CommunityMatch) -> String {
    match cm {
        CommunityMatch::Standard { value } => fmt_standard_community(*value),
        CommunityMatch::RouteTarget { global, local } => format!("RT:{global}:{local}"),
        CommunityMatch::RouteOrigin { global, local } => format!("RO:{global}:{local}"),
        CommunityMatch::LargeCommunity {
            global_admin,
            local_data1,
            local_data2,
        } => format!("LC:{global_admin}:{local_data1}:{local_data2}"),
        // Well-known values (e.g. the RFC 8097 OV_* states) render by
        // name via the wire Display impl; unknown raws render as hex.
        CommunityMatch::ExactExt(raw) => {
            let ec = rustbgpd_wire::ExtendedCommunity::new(*raw);
            // RT:/RO: guards match across encodings; a hex guard does not.
            if ec.route_target().is_some() || ec.route_origin().is_some() {
                format!("0x{raw:016x}")
            } else {
                ec.to_string()
            }
        }
    }
}

fn route_type_label(route_type: RouteType) -> &'static str {
    match route_type {
        RouteType::Local => "local",
        RouteType::Internal => "internal",
        RouteType::External => "external",
    }
}

/// Summarize every condition the matched statement carries. All of
/// them held (statement predicates AND together), so listing the
/// configured set *is* the matched-condition set. Within the
/// `match_community` OR-list, only the criterion that actually matched
/// the route is reported.
fn render_matched_conditions(entry: &PolicyStatement, ctx: &RouteContext<'_>) -> Vec<String> {
    let mut out = Vec::new();

    if let Some(prefix) = entry.prefix {
        let mut s = format!("prefix {prefix}");
        if let Some(ge) = entry.ge {
            let _ = write!(s, " ge {ge}");
        }
        if let Some(le) = entry.le {
            let _ = write!(s, " le {le}");
        }
        out.push(s);
    }

    if !entry.match_community.is_empty() {
        // OR semantics: report the first criterion the route satisfies
        // (the statement matched, so one must exist).
        let matched = entry.match_community.iter().find(|cm| {
            ctx.extended_communities.iter().any(|ec| cm.matches_ec(ec))
                || ctx.communities.iter().any(|c| cm.matches_standard(*c))
                || ctx.large_communities.iter().any(|lc| cm.matches_large(lc))
        });
        if let Some(cm) = matched {
            out.push(format!("community {}", fmt_community_match(cm)));
        }
    }

    if let Some(regex) = entry.match_as_path.as_ref() {
        out.push(format!("as_path ~ {:?}", regex.pattern()));
    }

    if let Some(set) = entry.match_neighbor_set.as_ref() {
        // Report the member kind that admitted this peer, mirroring
        // `NeighborSetMatch::matches`'s address → ASN → group order.
        if let Some(addr) = ctx.peer_address.filter(|a| set.addresses.contains(a)) {
            out.push(format!("neighbor_set address {addr}"));
        } else if let Some(asn) = ctx.peer_asn.filter(|a| set.remote_asns.contains(a)) {
            out.push(format!("neighbor_set asn {asn}"));
        } else if let Some(group) = ctx
            .peer_group
            .filter(|g| set.peer_groups.iter().any(|name| name == g))
        {
            out.push(format!("neighbor_set group {group}"));
        }
    }

    if let Some(route_type) = entry.match_route_type {
        out.push(format!("route_type {}", route_type_label(route_type)));
    }
    if let Some(rt) = entry.match_evpn_route_type {
        out.push(format!("evpn_route_type {rt}"));
    }
    if let Some(state) = entry.match_rpki_validation {
        out.push(format!("rpki {state}"));
    }
    if let Some(state) = entry.match_aspa_validation {
        out.push(format!("aspa {state}"));
    }
    if let Some(v) = entry.match_as_path_length_ge {
        out.push(format!("as_path_len >= {v}"));
    }
    if let Some(v) = entry.match_as_path_length_le {
        out.push(format!("as_path_len <= {v}"));
    }
    if let Some(v) = entry.match_local_pref_ge {
        out.push(format!("local_pref >= {v}"));
    }
    if let Some(v) = entry.match_local_pref_le {
        out.push(format!("local_pref <= {v}"));
    }
    if let Some(v) = entry.match_med_ge {
        out.push(format!("med >= {v}"));
    }
    if let Some(v) = entry.match_med_le {
        out.push(format!("med <= {v}"));
    }
    if let Some(nh) = entry.match_next_hop {
        out.push(format!("next_hop {nh}"));
    }

    if out.is_empty() {
        // Unconditional statement: it matches everything. Render that
        // honestly instead of an empty list (which would read like a
        // default-action fallthrough).
        out.push("any".to_string());
    }
    out
}

/// Render the statement's modifications, with `before -> after` where
/// the pre-policy value is knowable from the context. Scalar "before"
/// values use the same implicit defaults the match engine uses
/// (`LOCAL_PREF` 100 / `MED` 0, RFC 4271) so the rendered transition is
/// consistent with what `local_pref >= N` matching saw.
fn render_modifications(
    mods: &RouteModifications,
    ctx: &RouteContext<'_>,
    tables: Option<&CompiledChain>,
    locals: &[crate::eval::LocalSlot],
) -> Vec<String> {
    let mut out = Vec::new();

    if let Some(lp) = mods.set_local_pref {
        out.push(format!(
            "local_pref {} -> {lp}",
            ctx.local_pref.unwrap_or(IMPLICIT_LOCAL_PREF)
        ));
    }
    if let Some(med) = mods.set_med {
        out.push(format!("med {} -> {med}", ctx.med.unwrap_or(IMPLICIT_MED)));
    }
    // LAN-299: computed set values render with their source expression
    // plus the value they resolve to for this route. The unresolvable
    // case never reaches here — the trace walk denies at the failing
    // term first — but renders honestly if it ever did.
    if let Some(expr) = &mods.set_local_pref_computed {
        let before = ctx.local_pref.unwrap_or(IMPLICIT_LOCAL_PREF);
        match crate::eval::eval_value(expr, ctx, locals) {
            Ok(value) => out.push(format!("local_pref {before} -> {expr} = {value}")),
            Err(kind) => out.push(format!(
                "local_pref {before} -> {expr} (unresolvable: {kind})"
            )),
        }
    }
    if let Some(expr) = &mods.set_med_computed {
        let before = ctx.med.unwrap_or(IMPLICIT_MED);
        match crate::eval::eval_value(expr, ctx, locals) {
            Ok(value) => out.push(format!("med {before} -> {expr} = {value}")),
            Err(kind) => out.push(format!("med {before} -> {expr} (unresolvable: {kind})")),
        }
    }
    // Live parity: an inapplicable next-hop action is skipped, not shown.
    if let Some(action) = mods.set_next_hop.as_ref().filter(|a| a.applies_to(ctx)) {
        let before = ctx
            .next_hop
            .map_or_else(|| "none".to_string(), |a| a.to_string());
        let after = match action {
            NextHopAction::Self_ => "self".to_string(),
            NextHopAction::Specific(addr) => addr.to_string(),
        };
        out.push(format!("next_hop {before} -> {after}"));
    }
    for c in &mods.communities_add {
        out.push(format!("community + {}", fmt_standard_community(*c)));
    }
    for c in &mods.communities_remove {
        out.push(format!("community - {}", fmt_standard_community(*c)));
    }
    for ec in &mods.extended_communities_add {
        out.push(format!("extended_community + {ec}"));
    }
    for ec in &mods.extended_communities_remove {
        out.push(format!("extended_community - {ec}"));
    }
    for lc in &mods.large_communities_add {
        out.push(format!("large_community + {lc}"));
    }
    for lc in &mods.large_communities_remove {
        out.push(format!("large_community - {lc}"));
    }
    // One line per prepend, in the order they run (each later one lands
    // to the left). LAN-296: a computed operand renders with its source
    // spelling plus the value it resolves to for this route (`tables`
    // carries the chain's attach-time `local_asn` for `self`). The
    // unresolvable case never reaches here — the trace walk denies at
    // the failing term first — but renders honestly if it ever did.
    for prepend in &mods.as_path_prepend {
        let count = prepend.count;
        match prepend.asn {
            PrependAsn::Asn(asn) => out.push(format!("as_path prepend {asn} x{count}")),
            PrependAsn::Computed(operand) => {
                match tables.and_then(|chain| operand.resolve(chain.local_asn, ctx)) {
                    Some(asn) => out.push(format!(
                        "as_path prepend {}={asn} x{count}",
                        operand.as_str()
                    )),
                    None => out.push(format!(
                        "as_path prepend {} x{count} (unresolvable)",
                        operand.as_str()
                    )),
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------
// `.rpol` member tracing (ADR-0096 explain slice).
// ---------------------------------------------------------------------

/// The trace line for a term whose merge into the staged modifications ran
/// out of evaluation fuel.
fn merge_failure_trace(term: &Term, kind: crate::eval::EvalErrorKind) -> String {
    format!(
        "term {}: evaluation error: {kind} — fail closed => reject",
        term.name.as_deref().unwrap_or("<unnamed>"),
    )
}

/// The trace line for a community scan that stopped the walk: over its wire
/// bound (`Ok(false)`, a plain fail-closed reject) or out of evaluation fuel
/// (`Err`, the eval-error rail).
fn scan_failure_trace(
    term: &Term,
    scanned: Result<bool, crate::eval::EvalErrorKind>,
    bound: &str,
) -> String {
    let name = term.name.as_deref().unwrap_or("<unnamed>");
    match scanned {
        Err(kind) => format!("term {name}: evaluation error: {kind} — fail closed => reject"),
        Ok(_) => format!("term {name}: {bound} — fail closed => reject"),
    }
}

/// Per-term trace accumulation for one `.rpol` policy: keeps term lines
/// together so an export explanation can bound non-deciding terms without
/// dropping the deciding term, and can skip rendering once the bound is full.
struct RpolTermTraces {
    lines: Vec<String>,
    pending: Vec<String>,
    shown_terms: usize,
    omitted_terms: usize,
    bounded: bool,
    current_omitted: bool,
}

impl RpolTermTraces {
    fn new(bounded: bool) -> Self {
        Self {
            lines: Vec::new(),
            pending: Vec::new(),
            shown_terms: 0,
            omitted_terms: 0,
            bounded,
            current_omitted: false,
        }
    }

    fn start_term(&mut self) {
        self.finish_previous_non_deciding();
    }

    fn wants_unmatched_line(&self) -> bool {
        !self.bounded || self.shown_terms < MAX_EXPORT_TERM_TRACES
    }

    fn omit_current_term(&mut self) {
        self.current_omitted = true;
        self.omitted_terms += 1;
    }

    fn push(&mut self, line: String) {
        self.pending.push(line);
    }

    fn finish_previous_non_deciding(&mut self) {
        if self.current_omitted {
            self.pending.clear();
            self.current_omitted = false;
            return;
        }
        if self.pending.is_empty() {
            return;
        }
        if !self.bounded || self.shown_terms < MAX_EXPORT_TERM_TRACES {
            self.lines.append(&mut self.pending);
            self.shown_terms += 1;
        } else {
            self.pending.clear();
            self.omitted_terms += 1;
        }
    }

    fn finish(mut self, has_deciding_term: bool) -> (Vec<String>, usize) {
        if has_deciding_term {
            // The deciding term's lines are always retained.
            self.lines.append(&mut self.pending);
        } else {
            self.finish_previous_non_deciding();
        }
        (self.lines, self.omitted_terms)
    }
}

struct RpolTraceInput<'a, 'ctx> {
    ctx: &'a RouteContext<'ctx>,
    before: &'a RouteModifications,
    pinned: &'a crate::eval::PinnedDatasets,
    fuel: &'a mut u64,
    cap_non_deciding_terms: bool,
}

/// Trace one pre-compiled `.rpol` policy: walk its terms exactly like
/// `CompiledChain::evaluate_policy` (first decider wins, matched
/// `Continue` modifications accumulate under an eventual permit and are
/// discarded by a deny), rendering a `term_traces` line per evaluated
/// term. `tables` is the member's donor chain — its set/regex tables
/// and names are self-contained.
///
/// The walk starts from `before`, the modifications the earlier members
/// staged, exactly like the live walk, and returns the running total after
/// this member. The member's `modifications` lines render the change from
/// `before` to that total ([`render_member_delta`]), so a scan that cancels
/// an earlier member's addition shows the cancellation on its own line.
#[expect(
    clippy::too_many_lines,
    reason = "one walk mirroring the live evaluator's term loop; splitting would decouple them"
)]
fn trace_rpol_policy(
    policy_index: usize,
    named: &super::NamedPolicy,
    policy: &CompiledPolicy,
    input: RpolTraceInput<'_, '_>,
) -> (StatementAttribution, RouteModifications) {
    let RpolTraceInput {
        ctx,
        before,
        pinned,
        fuel,
        cap_non_deciding_terms,
    } = input;
    let policy_name = named.name.clone();
    let tables = named
        .rpol
        .as_deref()
        .expect("rpol trace requires an rpol member");
    let mut term_traces = RpolTermTraces::new(cap_non_deciding_terms);
    let mut continued: Option<RouteModifications> = (!before.is_empty()).then(|| before.clone());
    let mut decided: Option<(usize, &Term)> = None;
    // A permitting action's modifications travel with the decision so
    // the result never needs to inspect the original action again.
    // Loop permits are already resolved by the shared evaluator;
    // direct permits retain their source expressions for explain.
    // The deciding permit's running total, with computed operands resolved
    // as the live walk resolves them (the next member is seeded from it),
    // plus the deciding term's own source modifications when they carry
    // computed operands, so its line renders the source expression.
    let mut deciding_permit: Option<(RouteModifications, Option<RouteModifications>)> = None;
    // LAN-302: the trace walk re-derives `let` bindings term by term
    // (explain may allocate/zero eagerly; the hot path never records)
    // and feeds the frame into the shared guard evaluation.
    let mut locals: Option<crate::eval::LocalFrame> = Some(crate::eval::EMPTY_LOCAL_FRAME);
    // LAN-296/LAN-299: set when a term errors — an unresolvable
    // computed operand, or a compiler-bug rail in a guard. The live
    // evaluator fails the route closed at that term (the eval-error
    // rail), and the trace must agree (pinned by the agreement matrix
    // in `statement_trace.rs`).
    let mut eval_failed = false;
    // LAN-305: dataset generations are pinned once for the whole trace
    // walk by the caller, exactly like the live evaluator — the trace's
    // probes and its generation annotations come from the same snapshots.
    for (index, term) in policy.terms.iter().enumerate() {
        term_traces.start_term();
        let matched = match tables.guard_matches(
            &term.guard,
            ctx,
            crate::eval::locals_slice(locals.as_ref()),
            pinned,
        ) {
            Ok(matched) => matched,
            // A compiler-bug rail in the guard (a condition never fails
            // otherwise, LAN-2790): render the error in place of a
            // verdict (ADR-0103 Decision 6.4) and decide the route as a
            // fail-closed reject, mirroring the live walk.
            Err(kind) => {
                term_traces.push(format!(
                    "term {}: {}{} => evaluation error: {kind} — fail closed => reject",
                    term.name.as_deref().unwrap_or("<unnamed>"),
                    render_prec(&term.guard, tables, 0, Some(ctx.as_path_str)),
                    guard_note(&term.guard, tables, pinned, ctx),
                ));
                eval_failed = true;
                decided = Some((index, term));
                break;
            }
        };
        // A called policy's return flag is compiler bookkeeping: its binds
        // run as in the live walk but get no trace line of their own.
        let flag_bind =
            matches!(&term.action, TermAction::Bind { name, .. } if name.starts_with('#'));
        if !flag_bind {
            if matched || term_traces.wants_unmatched_line() {
                term_traces.push(format!(
                    "term {}: {}{} => {} [{}]",
                    term.name.as_deref().unwrap_or("<unnamed>"),
                    render_prec(&term.guard, tables, 0, Some(ctx.as_path_str)),
                    guard_note(&term.guard, tables, pinned, ctx),
                    render_term_action(&term.action, tables),
                    if matched { "matched" } else { "not matched" },
                ));
            } else {
                term_traces.omit_current_term();
            }
        }
        if !matched {
            continue;
        }
        match term.action.view() {
            // LAN-302: eager binding initialization, identical to the
            // live walk (the shared `exec_bind`). A value that cannot be
            // computed is bound as its state (LAN-2790) and noted; only
            // a compiler-bug rail is terminal.
            TermActionView::Bind { slot, name, expr } => {
                match crate::eval::exec_bind(slot, expr, ctx, &mut locals) {
                    Ok(()) => {
                        if let Some(Err(kind)) =
                            crate::eval::locals_slice(locals.as_ref()).get(usize::from(slot))
                        {
                            term_traces.push(format!(
                                "term {}: `{name}` has no value ({kind}): conditions on it are false",
                                term.name.as_deref().unwrap_or("<unnamed>"),
                            ));
                        }
                    }
                    Err(kind) => {
                        term_traces.push(format!(
                            "term {}: evaluation error: {kind} — fail closed => reject",
                            term.name.as_deref().unwrap_or("<unnamed>"),
                        ));
                        eval_failed = true;
                        decided = Some((index, term));
                        break;
                    }
                }
            }
            // LAN-303: run the shared loop evaluator with the same
            // fuel, snapshot, and body semantics as the live walk.
            TermActionView::ForEach(node) => {
                match tables.eval_for_each(node, ctx, &mut locals, &mut continued, fuel, pinned) {
                    Ok(outcome) => {
                        let summary = match (&outcome.flow, outcome.decided_at) {
                            (crate::eval::LoopFlow::Completed, _) => format!(
                                "completed after {} iteration(s), no verdict",
                                outcome.iterations
                            ),
                            (crate::eval::LoopFlow::Permit(_, done), Some(at)) => {
                                let verdict = if *done { "done" } else { "accept" };
                                format!(
                                    "{verdict} at iteration {} of {}",
                                    at + 1,
                                    outcome.iterations
                                )
                            }
                            (crate::eval::LoopFlow::Deny, Some(at)) => {
                                format!("reject at iteration {} of {}", at + 1, outcome.iterations)
                            }
                            (
                                crate::eval::LoopFlow::Permit(..) | crate::eval::LoopFlow::Deny,
                                None,
                            ) => {
                                format!("{} iteration(s)", outcome.iterations)
                            }
                        };
                        term_traces.push(format!(
                            "term {}: loop {summary}",
                            term.name.as_deref().unwrap_or("<unnamed>"),
                        ));
                        match outcome.flow {
                            crate::eval::LoopFlow::Completed => {}
                            crate::eval::LoopFlow::Permit(mods, _) => {
                                let mut merged = continued.take().unwrap_or_default();
                                if let Err(kind) =
                                    crate::eval::charge_merge(fuel, Some(&merged), &mods)
                                {
                                    term_traces.push(merge_failure_trace(term, kind));
                                    eval_failed = true;
                                    decided = Some((index, term));
                                    break;
                                }
                                merged.merge_applicable(mods, ctx);
                                deciding_permit = Some((merged, None));
                                decided = Some((index, term));
                                break;
                            }
                            crate::eval::LoopFlow::Deny => {
                                decided = Some((index, term));
                                break;
                            }
                        }
                    }
                    Err((kind, at)) => {
                        term_traces.push(format!(
                            "term {}: loop evaluation error at iteration {}: {kind} — fail \
                             closed => reject",
                            term.name.as_deref().unwrap_or("<unnamed>"),
                            at + 1,
                        ));
                        eval_failed = true;
                        decided = Some((index, term));
                        break;
                    }
                }
            }
            TermActionView::CommunityVar {
                add,
                slot,
                name: _name,
            } => {
                if let Err(kind) = crate::eval::exec_community_var(
                    add,
                    slot,
                    locals.as_ref(),
                    &mut continued,
                    fuel,
                ) {
                    term_traces.push(format!(
                        "term {}: evaluation error: {kind} — fail closed => reject",
                        term.name.as_deref().unwrap_or("<unnamed>"),
                    ));
                    eval_failed = true;
                    decided = Some((index, term));
                    break;
                }
            }
            TermActionView::RemoveLargeCommunityAdmin { global_admin } => {
                let scanned = crate::eval::exec_remove_large_community_admin(
                    global_admin,
                    ctx,
                    &mut continued,
                    fuel,
                );
                if scanned != Ok(true) {
                    term_traces.push(scan_failure_trace(
                        term,
                        scanned,
                        "large-community input exceeds the wildcard-removal bound",
                    ));
                    eval_failed = scanned.is_err();
                    decided = Some((index, term));
                    break;
                }
            }
            TermActionView::RemoveAllCommunities { attributes } => {
                let scanned =
                    crate::eval::exec_remove_all_communities(attributes, ctx, &mut continued, fuel);
                if scanned != Ok(true) {
                    term_traces.push(scan_failure_trace(
                        term,
                        scanned,
                        &format!(
                            "community input exceeds the `{}` bound",
                            attributes.render()
                        ),
                    ));
                    eval_failed = scanned.is_err();
                    decided = Some((index, term));
                    break;
                }
            }
            TermActionView::RemoveCommunitiesInSet {
                attribute,
                set,
                negate,
            } => {
                let scanned = tables.removal_set(set, pinned).and_then(|set| {
                    crate::eval::exec_remove_communities_in_set(
                        attribute,
                        set,
                        negate,
                        ctx,
                        &mut continued,
                        fuel,
                    )
                });
                if scanned != Ok(true) {
                    term_traces.push(scan_failure_trace(
                        term,
                        scanned,
                        &format!(
                            "community input exceeds the `{}` bound",
                            render_remove_in_set(attribute, set, negate, tables)
                        ),
                    ));
                    eval_failed = scanned.is_err();
                    decided = Some((index, term));
                    break;
                }
            }
            // Policy-level loop control is a compiler-bug rail.
            TermActionView::Break | TermActionView::ContinueLoop => {
                term_traces.push(format!(
                    "term {}: evaluation error: {} — fail closed => reject",
                    term.name.as_deref().unwrap_or("<unnamed>"),
                    crate::eval::EvalErrorKind::StrayLoopControl,
                ));
                eval_failed = true;
                decided = Some((index, term));
                break;
            }
            TermActionView::Permit(mods) => {
                let resolved = match tables.resolve_computed(
                    mods,
                    ctx,
                    crate::eval::locals_slice(locals.as_ref()),
                    continued.as_ref(),
                ) {
                    Ok(resolved) => resolved,
                    Err(kind) => {
                        term_traces.push(format!(
                            "term {}: evaluation error: {kind} — fail closed => reject",
                            term.name.as_deref().unwrap_or("<unnamed>"),
                        ));
                        eval_failed = true;
                        decided = Some((index, term));
                        break;
                    }
                };
                let mut merged = continued.take().unwrap_or_default();
                if let Err(kind) = crate::eval::charge_merge(fuel, Some(&merged), mods) {
                    term_traces.push(merge_failure_trace(term, kind));
                    eval_failed = true;
                    decided = Some((index, term));
                    break;
                }
                // Seed the next member with resolved values, as the live
                // walk does; render this member's source expressions.
                let source = resolved.is_some().then(|| mods.clone());
                merged.merge_applicable(resolved.unwrap_or_else(|| mods.clone()), ctx);
                deciding_permit = Some((merged, source));
                decided = Some((index, term));
                break;
            }
            TermActionView::Deny => {
                decided = Some((index, term));
                break;
            }
            TermActionView::Continue(mods) => {
                let resolved = match tables.resolve_computed(
                    mods,
                    ctx,
                    crate::eval::locals_slice(locals.as_ref()),
                    continued.as_ref(),
                ) {
                    Ok(resolved) => resolved,
                    Err(kind) => {
                        term_traces.push(format!(
                            "term {}: evaluation error: {kind} — fail closed => reject",
                            term.name.as_deref().unwrap_or("<unnamed>"),
                        ));
                        eval_failed = true;
                        decided = Some((index, term));
                        break;
                    }
                };
                // Resolve at action time: later sibling scopes may
                // reuse the frame slots this term read.
                let mods = resolved.unwrap_or_else(|| mods.clone());
                if let Err(kind) = crate::eval::charge_merge(fuel, continued.as_ref(), &mods) {
                    term_traces.push(merge_failure_trace(term, kind));
                    eval_failed = true;
                    decided = Some((index, term));
                    break;
                }
                continued
                    .get_or_insert_with(RouteModifications::default)
                    .merge_applicable(mods, ctx);
            }
        }
    }
    let has_deciding_term = decided.is_some();
    let (term_traces, term_traces_omitted) = term_traces.finish(has_deciding_term);
    if let Some((index, term)) = decided {
        // Live-path parity: a deny discards accumulated Continue
        // modifications and contributes none of its own; a fail-closed
        // evaluation error denies regardless of the term's own action.
        let locals_view = crate::eval::locals_slice(locals.as_ref());
        let (action, modifications, total) = match deciding_permit {
            Some((merged, source)) if !eval_failed => {
                let total = crate::eval::applicable(merged, ctx);
                (
                    PolicyAction::Permit,
                    render_member_delta(before, &total, source.as_ref(), ctx, tables, locals_view),
                    total,
                )
            }
            _ => (PolicyAction::Deny, Vec::new(), before.clone()),
        };
        let step = StatementAttribution {
            policy_index,
            policy_name,
            statement_index: Some(index),
            action,
            matched_conditions: vec![format!(
                "guard {}{}",
                render_prec(&term.guard, tables, 0, Some(ctx.as_path_str)),
                guard_note(&term.guard, tables, pinned, ctx)
            )],
            unmatched_statements: Vec::new(),
            unmatched_statements_omitted: 0,
            modifications,
            term_name: term.name.clone(),
            term_traces,
            term_traces_omitted,
        };
        (step, total)
    } else {
        // Fallthrough to the policy default; a permitting default
        // keeps accumulated Continue modifications (live parity).
        let (modifications, total) = match policy.default_action {
            PolicyAction::Permit => {
                let total = crate::eval::applicable(continued.unwrap_or_default(), ctx);
                (
                    render_member_delta(
                        before,
                        &total,
                        None,
                        ctx,
                        tables,
                        crate::eval::locals_slice(locals.as_ref()),
                    ),
                    total,
                )
            }
            PolicyAction::Deny => (Vec::new(), before.clone()),
        };
        let step = StatementAttribution {
            policy_index,
            policy_name,
            statement_index: None,
            action: policy.default_action,
            matched_conditions: Vec::new(),
            unmatched_statements: Vec::new(),
            unmatched_statements_omitted: 0,
            modifications,
            term_name: None,
            term_traces,
            term_traces_omitted,
        };
        (step, total)
    }
}

/// Render what one `.rpol` member changed: the running total `before` it
/// against the total `after` it.
///
/// Scalars compare resolved values and render when the member changed them,
/// from the deciding term's own `source` expression when it computed one.
/// Prepends render the member's own, in the order they run.
/// Communities compare by logical presence per kind: a value newly added or
/// newly removed renders as usual; an earlier addition (removal) no longer
/// present renders `- V (cancels an earlier addition)` (`+ V (cancels an
/// earlier removal)`) in place of the member's own line for it; a value
/// whose presence did not change renders nothing, so removing and re-adding
/// an earlier addition is no change. Cancellations render first, then the
/// member's surviving operations. Hash sets keep this linear in the staged
/// entries.
fn render_member_delta(
    before: &RouteModifications,
    after: &RouteModifications,
    source: Option<&RouteModifications>,
    ctx: &RouteContext<'_>,
    tables: &CompiledChain,
    locals: &[crate::eval::LocalSlot],
) -> Vec<String> {
    let mut own = RouteModifications::default();
    if (after.set_local_pref, &after.set_local_pref_computed)
        != (before.set_local_pref, &before.set_local_pref_computed)
    {
        if let Some(expr) =
            source.and_then(|own_source| own_source.set_local_pref_computed.as_ref())
        {
            own.set_local_pref_computed = Some(expr.clone());
        } else {
            own.set_local_pref = after.set_local_pref;
            own.set_local_pref_computed
                .clone_from(&after.set_local_pref_computed);
        }
    }
    if (after.set_med, &after.set_med_computed) != (before.set_med, &before.set_med_computed) {
        if let Some(expr) = source.and_then(|own_source| own_source.set_med_computed.as_ref()) {
            own.set_med_computed = Some(expr.clone());
        } else {
            own.set_med = after.set_med;
            own.set_med_computed.clone_from(&after.set_med_computed);
        }
    }
    if after.set_next_hop != before.set_next_hop {
        own.set_next_hop.clone_from(&after.set_next_hop);
    }
    // Prepends only accumulate, so the member's own are the tail past the
    // running total before it, resolved as the live walk resolved them. The
    // deciding term's, last in that tail, carry its source spelling, so a
    // computed operand renders as `path-first=65000`.
    let own_prepends = after
        .as_path_prepend
        .get(before.as_path_prepend.len()..)
        .unwrap_or_default();
    let spelled = source.map_or(&[][..], |source| source.as_path_prepend.as_slice());
    let spelled_from = own_prepends.len().saturating_sub(spelled.len());
    let prepend_lines: Vec<String> = own_prepends
        .iter()
        .enumerate()
        .map(|(index, prepend)| {
            let asn = match prepend.asn {
                PrependAsn::Asn(asn) => asn.to_string(),
                PrependAsn::Computed(operand) => operand.as_str().to_string(),
            };
            let operand = index
                .checked_sub(spelled_from)
                .and_then(|at| spelled.get(at))
                .and_then(|source| match source.asn {
                    PrependAsn::Computed(operand) => Some(operand.as_str()),
                    PrependAsn::Asn(_) => None,
                });
            match operand {
                Some(operand) => format!("as_path prepend {operand}={asn} x{}", prepend.count),
                None => format!("as_path prepend {asn} x{}", prepend.count),
            }
        })
        .collect();
    let mut out = Vec::new();
    let standard = presence_delta(
        (&before.communities_add, &before.communities_remove),
        (&after.communities_add, &after.communities_remove),
    );
    let extended = presence_delta_by(
        (
            &before.extended_communities_add,
            &before.extended_communities_remove,
        ),
        (
            &after.extended_communities_add,
            &after.extended_communities_remove,
        ),
        super::ext_community_identity,
    );
    let large = presence_delta(
        (
            &before.large_communities_add,
            &before.large_communities_remove,
        ),
        (
            &after.large_communities_add,
            &after.large_communities_remove,
        ),
    );
    standard.render_cancellations(
        "community",
        |value| fmt_standard_community(*value),
        &mut out,
    );
    extended.render_cancellations("extended_community", ToString::to_string, &mut out);
    large.render_cancellations("large_community", ToString::to_string, &mut out);
    own.communities_add = standard.added;
    own.communities_remove = standard.removed;
    own.extended_communities_add = extended.added;
    own.extended_communities_remove = extended.removed;
    own.large_communities_add = large.added;
    own.large_communities_remove = large.removed;
    out.extend(render_modifications(&own, ctx, Some(tables), locals));
    out.extend(prepend_lines);
    out
}

/// One community kind's change in logical presence across a member.
pub(super) struct PresenceDelta<T> {
    /// Earlier additions no longer present.
    pub(super) cancelled_adds: Vec<T>,
    /// Earlier removals no longer present.
    pub(super) cancelled_removes: Vec<T>,
    /// Values newly added, other than those that cancel an earlier removal.
    pub(super) added: Vec<T>,
    /// Values newly removed, other than those that cancel an earlier addition.
    pub(super) removed: Vec<T>,
}

impl<T> PresenceDelta<T> {
    fn render_cancellations(
        &self,
        label: &str,
        render: impl Fn(&T) -> String,
        out: &mut Vec<String>,
    ) {
        for value in &self.cancelled_adds {
            out.push(format!(
                "{label} - {} (cancels an earlier addition)",
                render(value)
            ));
        }
        for value in &self.cancelled_removes {
            out.push(format!(
                "{label} + {} (cancels an earlier removal)",
                render(value)
            ));
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Membership probes and entries visited by [`presence_delta`], for the
    /// linear-bound test.
    pub(super) static DELTA_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Standard communities formatted, for the lazy-list test.
    pub(super) static FORMATTED_COMMUNITIES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Count `steps` of delta work (tests only).
fn delta_steps(steps: usize) {
    #[cfg(test)]
    DELTA_STEPS.with(|total| total.set(total.get() + steps as u64));
    #[cfg(not(test))]
    let _ = steps;
}

/// Whether `value` is in `set`: one hash probe.
fn present<T: Eq + std::hash::Hash>(set: &std::collections::HashSet<T>, value: &T) -> bool {
    delta_steps(1);
    set.contains(value)
}

/// Each distinct value of `values` (by `key`) passing `keep`, in first-seen
/// order: one hash probe per entry.
fn distinct_by<T: Copy, K: Eq + std::hash::Hash>(
    values: &[T],
    key: impl Fn(T) -> K,
    keep: impl Fn(&K) -> bool,
) -> Vec<T> {
    let mut seen = std::collections::HashSet::new();
    values
        .iter()
        .copied()
        .filter(|value| {
            let id = key(*value);
            keep(&id) && seen.insert(id)
        })
        .collect()
}

/// The presence delta of one kind's staged `(adds, removes)`, keyed by
/// logical identity, linear in the entries.
pub(super) fn presence_delta_by<T: Copy, K: Eq + std::hash::Hash>(
    before: (&[T], &[T]),
    after: (&[T], &[T]),
    key: impl Fn(T) -> K,
) -> PresenceDelta<T> {
    let set = |values: &[T]| -> std::collections::HashSet<K> {
        delta_steps(values.len());
        values.iter().copied().map(&key).collect()
    };
    let (before_adds, before_removes) = (set(before.0), set(before.1));
    let (after_adds, after_removes) = (set(after.0), set(after.1));
    let cancelled_adds = distinct_by(before.0, &key, |id| !present(&after_adds, id));
    let cancelled_removes = distinct_by(before.1, &key, |id| !present(&after_removes, id));
    let added = distinct_by(after.0, &key, |id| {
        // Not already added, and not the cancellation of an earlier removal.
        !present(&before_adds, id) && (!present(&before_removes, id) || present(&after_removes, id))
    });
    let removed = distinct_by(after.1, &key, |id| {
        // Not already removed, and not the cancellation of an earlier addition.
        !present(&before_removes, id) && (!present(&before_adds, id) || present(&after_adds, id))
    });
    PresenceDelta {
        cancelled_adds,
        cancelled_removes,
        added,
        removed,
    }
}

/// The presence delta of one kind's staged `(adds, removes)`, linear in the
/// entries.
pub(super) fn presence_delta<T: Copy + Eq + std::hash::Hash>(
    before: (&[T], &[T]),
    after: (&[T], &[T]),
) -> PresenceDelta<T> {
    presence_delta_by(before, after, |value| value)
}

/// Render a compiled term's action in `.rpol` surface syntax, e.g.
/// `set local-pref 200; accept` / `reject` / `add community 65001:999;
/// continue` (`continue` names the IR fallthrough — a term body that
/// modified without a verdict).
fn render_term_action(action: &TermAction, tables: &CompiledChain) -> String {
    let (mods, verdict) = match action {
        TermAction::Permit(mods) => (Some(mods), "accept"),
        TermAction::Done(mods) => (Some(mods), "done"),
        TermAction::Deny => (None, "reject"),
        TermAction::Continue(mods) => (Some(mods), "continue"),
        // LAN-302: a lowered `let` renders in its source form.
        TermAction::Bind { name, expr, .. } => return format!("let {name} = {expr}"),
        // LAN-303: loops render in source form with a body-size
        // summary, never the body itself (bounded output).
        TermAction::ForEach(node) => {
            let source = match node.source {
                crate::ir::LoopSource::AsnSet(id) => {
                    set_label(&tables.asn_set_names, id.0, "asn-set")
                }
                other => other.as_str().to_string(),
            };
            return format!(
                "for {} in {source} {{ {} body term(s) }}",
                node.var,
                node.body.len()
            );
        }
        TermAction::Break => return "break".to_string(),
        TermAction::ContinueLoop => return "continue (loop)".to_string(),
        TermAction::CommunityVar { add, name, .. } => {
            return format!("{} community {name}", if *add { "add" } else { "remove" });
        }
        TermAction::RemoveLargeCommunityAdmin { global_admin } => {
            return format!("remove large-community {global_admin}:*:*");
        }
        TermAction::RemoveAllCommunities { attributes } => return attributes.render(),
        TermAction::RemoveCommunitiesInSet {
            attribute,
            set,
            negate,
        } => return render_remove_in_set(*attribute, *set, *negate, tables),
    };
    let mut parts = mods.map_or_else(Vec::new, render_action_stmts);
    parts.push(verdict.to_string());
    parts.join("; ")
}

/// Modifications as `.rpol` action statements (static description of
/// what the term *does* — contrast `render_modifications`, which
/// renders the `before -> after` transition for a specific route).
fn render_action_stmts(mods: &RouteModifications) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(lp) = mods.set_local_pref {
        out.push(format!("set local-pref {lp}"));
    }
    if let Some(med) = mods.set_med {
        out.push(format!("set med {med}"));
    }
    // LAN-299 computed set values render in their source form.
    if let Some(expr) = &mods.set_local_pref_computed {
        out.push(format!("set local-pref {expr}"));
    }
    if let Some(expr) = &mods.set_med_computed {
        out.push(format!("set med {expr}"));
    }
    if let Some(action) = mods.set_next_hop.as_ref() {
        let target = match action {
            NextHopAction::Self_ => "self".to_string(),
            NextHopAction::Specific(addr) => addr.to_string(),
        };
        out.push(format!("set next-hop {target}"));
    }
    for c in &mods.communities_add {
        out.push(format!("add community {}", fmt_standard_community(*c)));
    }
    for c in &mods.communities_remove {
        out.push(format!("remove community {}", fmt_standard_community(*c)));
    }
    for lc in &mods.large_communities_add {
        out.push(format!(
            "add community {}:{}:{}",
            lc.global_admin, lc.local_data1, lc.local_data2
        ));
    }
    for lc in &mods.large_communities_remove {
        out.push(format!(
            "remove community {}:{}:{}",
            lc.global_admin, lc.local_data1, lc.local_data2
        ));
    }
    for ec in &mods.extended_communities_add {
        out.push(format!("add community {ec}"));
    }
    for ec in &mods.extended_communities_remove {
        out.push(format!("remove community {ec}"));
    }
    // LAN-296 computed operands render in their source form.
    for prepend in &mods.as_path_prepend {
        match prepend.asn {
            PrependAsn::Asn(asn) => out.push(format!("prepend {asn} {}", prepend.count)),
            PrependAsn::Computed(operand) => {
                out.push(format!("prepend as {} {}", operand.as_str(), prepend.count));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------
// Guard pretty-printer: compiled MatchExpr back to `.rpol` surface
// syntax. Sets render by their source name where the chain tables carry
// one. Compact and human-oriented; a lowering round-trip is NOT
// guaranteed (e.g. `==` on integers renders as its `>= && <=` pair,
// `contains N` as its `matches "_N_"` regex).
// ---------------------------------------------------------------------

/// Binding strength for parenthesization: `Or` < `And` < atoms.
/// A multi-member neighbor set renders as an internal `||`, so it
/// binds like `Or`.
fn binding(expr: &MatchExpr) -> u8 {
    match expr {
        MatchExpr::Or(_) => 0,
        MatchExpr::NeighborIn(set)
            if set.addresses.len() + set.remote_asns.len() + set.peer_groups.len() > 1 =>
        {
            0
        }
        // A multi-member `Ne` set renders as an internal `&&`.
        MatchExpr::NeighborNe(set)
            if set.addresses.len() + set.remote_asns.len() + set.peer_groups.len() > 1 =>
        {
            1
        }
        MatchExpr::And(_) => 1,
        _ => 2,
    }
}

/// Render `expr` against `tables` (the chain whose set/regex ids the
/// expression references).
#[cfg(test)]
pub(crate) fn render_expr(expr: &MatchExpr, tables: &CompiledChain) -> String {
    render_prec(expr, tables, 0, None)
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per MatchExpr node type; splitting would scatter the rendering table"
)]
fn render_prec(
    expr: &MatchExpr,
    tables: &CompiledChain,
    min_binding: u8,
    path: Option<&str>,
) -> String {
    let rendered = match expr {
        MatchExpr::True => "true".to_string(),
        MatchExpr::AddressInSet(field, id) => format!(
            "{} in {}",
            field.as_str(),
            set_label(&tables.prefix_set_names, id.0, "prefix-set")
        ),
        MatchExpr::PrefixInSet(id) => format!(
            "route.prefix in {}",
            set_label(&tables.prefix_set_names, id.0, "prefix-set")
        ),
        MatchExpr::PrefixEq { prefix, ge, le } => {
            let mut out = format!("route.prefix == {prefix}");
            if let Some(ge) = ge {
                let _ = write!(out, " ge {ge}");
            }
            if let Some(le) = le {
                let _ = write!(out, " le {le}");
            }
            out
        }
        MatchExpr::PrefixNe { prefix, ge, le } => {
            let mut out = format!("route.prefix != {prefix}");
            if let Some(ge) = ge {
                let _ = write!(out, " ge {ge}");
            }
            if let Some(le) = le {
                let _ = write!(out, " le {le}");
            }
            out
        }
        MatchExpr::CommunityContains(cm) => {
            format!(
                "{} has {}",
                community_field(&[*cm], &[]),
                fmt_community_match(cm)
            )
        }
        MatchExpr::CommunityInSet(id) => {
            let field = tables
                .community_sets
                .get(id.0 as usize)
                .map_or("route.communities", |set| {
                    community_field(set.criteria(), set.patterns())
                });
            format!(
                "{field} in {}",
                set_label(&tables.community_set_names, id.0, "community-set")
            )
        }
        MatchExpr::CommunityKindInSet(id, kind) => format!(
            "{} in {}",
            kind.field(),
            set_label(&tables.community_set_names, id.0, "community-set")
        ),
        MatchExpr::AsPathMatchesSet(id) => {
            let name = set_label(&tables.as_path_set_names, id.0, "as-path-set");
            let mut guard = format!("route.as-path in {name}");
            if let Some(path) = path
                && let Some(pattern) = tables.as_path_sets[id.0 as usize].first_match(path)
            {
                let _ = write!(guard, " [matches {pattern:?}]");
            }
            guard
        }
        MatchExpr::AsPathMatches(id) => format!(
            "route.as-path matches {:?}",
            tables
                .as_path_regexes
                .get(id.0 as usize)
                .map_or("", |regex| regex.pattern())
        ),
        MatchExpr::AsPathLen(cmp) => render_cmp("route.as-path.len", *cmp),
        MatchExpr::OriginAsEq(asn) => format!("route.origin-as == {asn}"),
        MatchExpr::OriginAsNe(asn) => format!("route.origin-as != {asn}"),
        MatchExpr::AsPathInSet(field, id) => format!(
            "{} in {}",
            field.as_str(),
            set_label(&tables.asn_set_names, id.0, "asn-set")
        ),
        MatchExpr::OriginAsInSet(id) => format!(
            "route.origin-as in {}",
            set_label(&tables.asn_set_names, id.0, "asn-set")
        ),
        MatchExpr::PeerAsInSet(id) => format!(
            "peer.asn in {}",
            set_label(&tables.asn_set_names, id.0, "asn-set")
        ),
        // LAN-303: binding membership probes render in source form.
        MatchExpr::LocalInAsnSet { name, set, .. } => format!(
            "{name} in {}",
            set_label(&tables.asn_set_names, set.0, "asn-set")
        ),
        MatchExpr::LocalInCommunitySet { name, set, .. } => format!(
            "{name} in {}",
            set_label(&tables.community_set_names, set.0, "community-set")
        ),
        MatchExpr::LocalPref(cmp) => render_cmp("route.local-pref", *cmp),
        MatchExpr::Med(cmp) => render_cmp("route.med", *cmp),
        // LAN-299: value expressions carry their own precedence-aware
        // Display; the comparison itself binds like the other atoms.
        MatchExpr::ValueCmp(node) => {
            format!("{} {} {}", node.lhs, node.op.symbol(), node.rhs)
        }
        MatchExpr::NextHopEq(addr) => format!("route.next-hop == {addr}"),
        MatchExpr::NextHopNe(addr) => format!("route.next-hop != {addr}"),
        MatchExpr::NextHopEqPeer => "route.next-hop == peer.address".to_string(),
        MatchExpr::NextHopNePeer => "route.next-hop != peer.address".to_string(),
        MatchExpr::NeighborIn(set) => {
            let mut parts: Vec<String> = Vec::new();
            for addr in &set.addresses {
                parts.push(format!("peer.address == {addr}"));
            }
            for asn in &set.remote_asns {
                parts.push(format!("peer.asn == {asn}"));
            }
            for group in &set.peer_groups {
                parts.push(format!("peer.group == {group:?}"));
            }
            if parts.is_empty() {
                // An empty neighbor set never matches.
                "false".to_string()
            } else {
                parts.join(" || ")
            }
        }
        MatchExpr::NeighborNe(set) => {
            let mut parts: Vec<String> = Vec::new();
            for addr in &set.addresses {
                parts.push(format!("peer.address != {addr}"));
            }
            for asn in &set.remote_asns {
                parts.push(format!("peer.asn != {asn}"));
            }
            for group in &set.peer_groups {
                parts.push(format!("peer.group != {group:?}"));
            }
            if parts.is_empty() {
                // An empty neighbor set never matches.
                "false".to_string()
            } else {
                parts.join(" && ")
            }
        }
        MatchExpr::RouteTypeIs(route_type) => {
            format!("route.route-type == {}", route_type_label(*route_type))
        }
        MatchExpr::RouteTypeNe(route_type) => {
            format!("route.route-type != {}", route_type_label(*route_type))
        }
        MatchExpr::EvpnRouteTypeIs(evpn_type) => {
            format!("route.evpn-route-type == {evpn_type}")
        }
        MatchExpr::EvpnRouteTypeNe(evpn_type) => {
            format!("route.evpn-route-type != {evpn_type}")
        }
        MatchExpr::FamilyIs(family) => format!("route.family == {}", family.as_str()),
        MatchExpr::FamilyNe(family) => format!("route.family != {}", family.as_str()),
        MatchExpr::RpkiIs(state) => format!(
            "route.rpki == {}",
            match state {
                rustbgpd_wire::RpkiValidation::Valid => "valid",
                rustbgpd_wire::RpkiValidation::Invalid => "invalid",
                rustbgpd_wire::RpkiValidation::NotFound => "not-found",
            }
        ),
        MatchExpr::Exists(field) => format!("exists {}", field.as_str()),
        MatchExpr::AspaIs(state) => format!(
            "route.aspa == {}",
            match state {
                rustbgpd_wire::AspaValidation::Valid => "valid",
                rustbgpd_wire::AspaValidation::Invalid => "invalid",
                rustbgpd_wire::AspaValidation::Unknown => "unknown",
                // `AspaValidation` is non-exhaustive: render future states
                // without claiming a specific one.
                _ => "unrecognized",
            }
        ),
        MatchExpr::And(children) => {
            if children.is_empty() {
                "true".to_string()
            } else {
                children
                    .iter()
                    .map(|child| render_prec(child, tables, 2, path))
                    .collect::<Vec<_>>()
                    .join(" && ")
            }
        }
        MatchExpr::Or(children) => {
            if children.is_empty() {
                // An empty Or never matches.
                "false".to_string()
            } else {
                children
                    .iter()
                    .map(|child| render_prec(child, tables, 1, path))
                    .collect::<Vec<_>>()
                    .join(" || ")
            }
        }
        // LAN-305: dataset probes render like their set siblings, by
        // dataset name (the chain's dataset table always carries one).
        // Generation annotation is appended at the trace layer
        // (`dataset_note`), where the walk's pinned snapshots live.
        MatchExpr::InDataset { probe, id } => {
            let name = dataset_label(tables, *id);
            match probe {
                crate::ir::DatasetProbe::Prefix => format!("route.prefix in {name}"),
                crate::ir::DatasetProbe::Address(field) => format!("{} in {name}", field.as_str()),
                crate::ir::DatasetProbe::AsPath(field) => format!("{} in {name}", field.as_str()),
                crate::ir::DatasetProbe::OriginAs => format!("route.origin-as in {name}"),
                crate::ir::DatasetProbe::PeerAs => format!("peer.asn in {name}"),
                crate::ir::DatasetProbe::Community => format!("route.any-community in {name}"),
                crate::ir::DatasetProbe::CommunityKind(kind) => {
                    format!("{} in {name}", kind.field())
                }
                crate::ir::DatasetProbe::LocalAsn { name: binding, .. }
                | crate::ir::DatasetProbe::LocalCommunity { name: binding, .. } => {
                    format!("{binding} in {name}")
                }
                crate::ir::DatasetProbe::ConstAsn(value) => format!("{value} in {name}"),
                crate::ir::DatasetProbe::ConstCommunity(value) => {
                    format!("{}:{} in {name}", value >> 16, value & 0xffff)
                }
            }
        }
        MatchExpr::Not(inner) => {
            // Always parenthesized: `!(...)` is unambiguous regardless
            // of the inner expression's shape.
            return format!("!({})", render_prec(inner, tables, 0, path));
        }
    };
    if binding(expr) < min_binding {
        format!("({rendered})")
    } else {
        rendered
    }
}

fn render_cmp(field: &str, cmp: Cmp) -> String {
    match cmp {
        Cmp::Ge(bound) => format!("{field} >= {bound}"),
        Cmp::Le(bound) => format!("{field} <= {bound}"),
    }
}

/// The `.rpol` field a kind-agnostic community probe reads: all-standard →
/// `route.communities`, all-large → `route.large-communities`,
/// all-RT/RO → `route.ext-communities`, mixed → `route.any-community`
/// (a per-kind field reads only its own kind).
fn community_field(
    criteria: &[CommunityMatch],
    patterns: &[crate::sets::CommunityPattern],
) -> &'static str {
    use crate::sets::CommunityPattern;
    let exact = criteria.iter().map(|cm| match cm {
        CommunityMatch::Standard { .. } => "route.communities",
        CommunityMatch::LargeCommunity { .. } => "route.large-communities",
        CommunityMatch::RouteTarget { .. }
        | CommunityMatch::RouteOrigin { .. }
        | CommunityMatch::ExactExt(_) => "route.ext-communities",
    });
    let patterns = patterns.iter().map(|pattern| match pattern {
        CommunityPattern::Standard { .. } => "route.communities",
        CommunityPattern::Large { .. } => "route.large-communities",
        CommunityPattern::RouteTarget { .. } | CommunityPattern::RouteOrigin { .. } => {
            "route.ext-communities"
        }
    });
    let mut fields = exact.chain(patterns);
    let Some(first) = fields.next() else {
        return "route.communities";
    };
    if fields.all(|field| field == first) {
        first
    } else {
        "route.any-community"
    }
}

/// `remove large-community not in scrub` — the `.rpol` spelling.
fn render_remove_in_set(
    attribute: crate::ir::CommunityAttribute,
    set: crate::ir::CommunitySetRef,
    negate: bool,
    tables: &CompiledChain,
) -> String {
    let set = match set {
        crate::ir::CommunitySetRef::Set(id) => {
            set_label(&tables.community_set_names, id.0, "community-set")
        }
        crate::ir::CommunitySetRef::Dataset(id) => dataset_label(tables, id),
    };
    format!(
        "remove {} {}in {set}",
        attribute.keyword(),
        if negate { "not " } else { "" },
    )
}

fn set_label(names: &[Option<String>], id: u32, kind: &str) -> String {
    names
        .get(id as usize)
        .cloned()
        .flatten()
        .unwrap_or_else(|| format!("{kind}#{id}"))
}

/// The declared name of a chain's dataset binding.
fn dataset_label(tables: &CompiledChain, id: crate::ir::DatasetId) -> String {
    tables
        .datasets
        .get(id.0 as usize)
        .map_or_else(|| format!("dataset#{}", id.0), |slot| slot.name.to_string())
}

/// Annotate the guard with arrived field values and the generations
/// of the pinned datasets it probes, never the dataset contents.
fn guard_note(
    expr: &MatchExpr,
    tables: &CompiledChain,
    pinned: &crate::eval::PinnedDatasets,
    ctx: &RouteContext<'_>,
) -> String {
    use crate::ir::{
        AddressField, AsPathField, DatasetProbe, OptionalField, ValueExpr, ValueField,
    };
    let mut note = String::new();
    for field in [AddressField::NextHop, AddressField::Peer] {
        if expr.any_node(&|node| matches!(node,
            MatchExpr::AddressInSet(f, _) | MatchExpr::InDataset { probe: DatasetProbe::Address(f), .. } if *f == field
        )) {
            let _ = write!(note, " [{}=", field.as_str());
            match field.read(ctx) {
                Some(value) => { let _ = write!(note, "{value}]"); }
                None => note.push_str("absent]"),
            }
        }
    }
    for field in [AsPathField::First, AsPathField::UniqueLen] {
        let reads = |value: &ValueExpr| {
            value.any_node(
                &|node| matches!(node, ValueExpr::Field(ValueField::AsPath(f)) if *f == field),
            )
        };
        if expr.any_node(&|node| match node {
            MatchExpr::AsPathInSet(f, _)
            | MatchExpr::InDataset {
                probe: DatasetProbe::AsPath(f),
                ..
            }
            | MatchExpr::Exists(OptionalField::AsPath(f)) => *f == field,
            MatchExpr::ValueCmp(cmp) => reads(&cmp.lhs) || reads(&cmp.rhs),
            _ => false,
        }) {
            let _ = write!(note, " [{}=", field.as_str());
            match field.read(ctx) {
                Some(value) => {
                    let _ = write!(note, "{value}]");
                }
                None => note.push_str("absent]"),
            }
        }
    }
    for (index, slot) in tables.datasets.iter().enumerate() {
        let id = u32::try_from(index).unwrap_or(u32::MAX);
        if !expr.any_node(&|node| matches!(node, MatchExpr::InDataset { id: d, .. } if d.0 == id)) {
            continue;
        }
        let generation = pinned
            .get(index)
            .and_then(Option::as_ref)
            .map(|snapshot| snapshot.generation);
        match generation {
            Some(generation) => {
                let _ = write!(
                    note,
                    " [dataset {} {}, gen {generation}]",
                    slot.kind, slot.name
                );
            }
            None => {
                let _ = write!(note, " [dataset {} {}, unpinned]", slot.kind, slot.name);
            }
        }
    }
    note
}
