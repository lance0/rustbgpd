//! rustbgpd-policy — Policy engine
//!
//! Route filtering, matching, and attribute modification.
//! Supports prefix lists, community matching, and route modifications.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

/// Policy engine core — match, modify, and filter routes.
pub mod engine;

pub mod community;
pub mod compile;
pub mod datasets;
pub mod extcomm;
pub mod ir;
pub mod rpol;
pub mod sets;
mod source_file;

mod eval;

pub use engine::evaluate_chain_with_reject_term;
pub use engine::explain::{
    ChainStatementTrace, StatementAttribution, explain_chain_statements,
    explain_chain_statements_pinned, explain_export_chain_statements_pinned,
};
pub use engine::{
    AsPathPrepend, AsPathRegex, CHAIN_DEFAULT_PERMIT_ATTRIBUTION, CommunityMatch,
    ExportNextHopSupport, MAX_PREPEND_ASNS, NamedPolicy, NeighborSetMatch, NextHopAction, Policy,
    PolicyAction, PolicyChain, PolicyEvaluation, PolicyResult, PolicyStatement, PrependAs,
    PrependAsn, RFC8212_MISSING_EXPORT_POLICY, RFC8212_MISSING_IMPORT_POLICY, RouteContext,
    RouteExtendedCommunityAdmin, RouteExtendedCommunityKind, RouteFamily, RouteModifications,
    RouteType, TermHitRow, apply_modifications, chain_default_permit_label,
    encode_route_extended_community, evaluate_chain, evaluate_chain_with_attribution,
    is_rfc8212_reserved_policy_name, parse_community_match,
};
pub use eval::{EvalError, EvalErrorKind, PinnedFrame, PolicyHitCounters, PolicyTermLabels};
