//! The IR evaluator (ADR-0096) — the single evaluation engine behind
//! `evaluate_chain_with_attribution`.
//!
//! Semantics are decision-identical to the legacy statement walker
//! (pinned by the golden corpus in `engine/tests/ir_parity.rs`):
//! first-match-wins within a policy, `GoBGP` chain semantics across
//! policies (permits accumulate modifications and continue, a deny
//! terminates), RFC 4271 implicit `LOCAL_PREF`/`MED` defaults in
//! comparisons, and the same attribution rules.
//!
//! The no-match / no-modification path allocates nothing: guard
//! evaluation is all borrows, modifications are cloned only when a
//! matched permit term actually carries some, and the attribution name
//! is Arc-cloned only when the caller actually asked for attribution
//! (the `ATTR` const generic) — the plain [`CompiledChain::evaluate`]
//! path never touches it.

use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use std::sync::Arc;

use crate::datasets::{DatasetData, DatasetSnapshot, MAX_UNIT_DATASETS};
use crate::engine::{
    AsPathPrepend, IMPLICIT_LOCAL_PREF, IMPLICIT_MED, PolicyAction, PolicyEvaluation, PolicyResult,
    PrependAs, PrependAsn, RouteContext, RouteModifications, honor_tail_communities,
};
use crate::ir::{
    ArithOp, AsPathField, Cmp, CommunityAttribute, CommunityAttributes, CompiledChain,
    CompiledPolicy, DatasetProbe, ForEachNode, LoopSource, MatchExpr, OptionalField, PolicySource,
    Term, TermAction, TermActionView, ValidationDimension, ValueCmpOp, ValueExpr, ValueField,
    is_well_known_community,
};
use crate::sets::{CommunitySet, prefix_entry_matches};

#[cfg(test)]
#[derive(Default)]
pub(crate) struct CorpusTrace {
    /// Address of every [`MatchExpr`] node [`CompiledChain::eval_expr`] visited.
    pub(crate) guards: HashSet<usize>,
    /// Address of every [`ValueExpr`] node whose operation [`eval_value`] ran
    /// (leaves when evaluated; compound ops once their operands succeed).
    pub(crate) values: HashSet<usize>,
    /// Address of every loop-body [`Term`] whose guard matched and action ran.
    pub(crate) loop_terms: HashSet<usize>,
    /// Policy indices in `CompiledChain::policies` whose `default_action` ran.
    pub(crate) default_actions: HashSet<usize>,
    /// `(SetId, asn)` pairs probed through `LocalInAsnSet`.
    pub(crate) local_asn_probes: Vec<(crate::ir::SetId, u32)>,
    /// `(SetId, standard_community)` pairs probed through `LocalInCommunitySet`.
    pub(crate) local_community_probes: Vec<(crate::ir::SetId, u32)>,
    /// `(DatasetId, asn)` pairs probed through `InDataset` (`LocalAsn`/`ConstAsn`).
    pub(crate) dataset_asn_probes: Vec<(crate::ir::DatasetId, u32)>,
    /// `(DatasetId, standard_community)` pairs probed through `InDataset`
    /// (`LocalCommunity`/`ConstCommunity`).
    pub(crate) dataset_community_probes: Vec<(crate::ir::DatasetId, u32)>,
    /// Earlier staged community additions probed by `RemoveCommunitiesInSet`.
    pub(crate) removal_staged_standard: Vec<(crate::ir::CommunitySetRef, u32)>,
    pub(crate) removal_staged_extended:
        Vec<(crate::ir::CommunitySetRef, rustbgpd_wire::ExtendedCommunity)>,
    pub(crate) removal_staged_large:
        Vec<(crate::ir::CommunitySetRef, rustbgpd_wire::LargeCommunity)>,
}

#[cfg(test)]
thread_local! {
    /// Test-only: while `Some`, records exact execution facts for the decision
    /// corpus so constructs credit only when an evaluation executes them.
    pub(crate) static CORPUS_TRACE: std::cell::RefCell<Option<CorpusTrace>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn record_visited_value(expr: &ValueExpr) {
    CORPUS_TRACE.with(|trace| {
        if let Some(trace) = trace.borrow_mut().as_mut() {
            trace.values.insert(std::ptr::from_ref(expr).addr());
        }
    });
}

#[cfg(test)]
fn record_removal_staged_probes(
    set: crate::ir::CommunitySetRef,
    attribute: CommunityAttribute,
    staged: Option<&RouteModifications>,
) {
    let Some(staged) = staged else {
        return;
    };
    CORPUS_TRACE.with(|trace| {
        let mut guard = trace.borrow_mut();
        let Some(trace) = guard.as_mut() else {
            return;
        };
        match attribute {
            CommunityAttribute::Standard => {
                for &value in &staged.communities_add {
                    trace.removal_staged_standard.push((set, value));
                }
            }
            CommunityAttribute::Extended => {
                for &value in &staged.extended_communities_add {
                    trace.removal_staged_extended.push((set, value));
                }
            }
            CommunityAttribute::Large => {
                for &value in &staged.large_communities_add {
                    trace.removal_staged_large.push((set, value));
                }
            }
        }
    });
}

/// The per-walk dataset pin frame (LAN-305, ADR-0103 Decision 8.5):
/// slot `i` holds the snapshot pinned for the chain's `DatasetId(i)`.
/// Built once at walk start by [`CompiledChain::pin_datasets`] and
/// read-only thereafter, so every probe in one walk — however many
/// guards reference the same dataset — sees exactly one generation,
/// even when a swap lands mid-walk. Chains without datasets pass the
/// shared empty frame; the fixed array is stack storage, sized by the
/// compile-time `MAX_UNIT_DATASETS` budget, so the pin allocates
/// nothing.
pub(crate) type PinnedDatasets = [Option<Arc<DatasetSnapshot>>; MAX_UNIT_DATASETS];

/// Caller-owned `(evaluated, matched)` per-term coverage grids.
type CoverageGrids<'a> = (&'a mut [Vec<u64>], &'a mut [Vec<u64>]);

/// One chain's dataset snapshots for a dry run or a multi-chain decision.
#[derive(Debug)]
pub struct PinnedFrame(Option<PinnedDatasets>);

impl PinnedFrame {
    /// Pin every chain in the comparison up front. If publication crosses
    /// the reads, retry all frames, not just the chain that saw the change:
    /// the chains may share only a subset of their handles.
    #[must_use]
    pub fn pin_all<const N: usize>(chains: [&CompiledChain; N]) -> [Self; N] {
        crate::datasets::consistent(|publishing| {
            chains.map(|chain| Self::pin_at(chain, publishing))
        })
    }

    fn pin_at(chain: &CompiledChain, publishing: bool) -> Self {
        Self((!chain.datasets.is_empty()).then(|| chain.pin_datasets_at(publishing)))
    }

    /// Pin a variable number of walks under one publication version. Preserve
    /// empty slots for inactive predicates: dataset IDs are local to a chain.
    /// If no walk uses datasets, skip both allocation and version reads.
    #[must_use]
    pub fn pin_group<'a>(
        chains: &(impl Iterator<Item = Option<&'a CompiledChain>> + Clone),
    ) -> Vec<Self> {
        if !chains
            .clone()
            .flatten()
            .any(|chain| !chain.datasets.is_empty())
        {
            return Vec::new();
        }
        let mut frames = Vec::new();
        crate::datasets::consistent(|publishing| {
            frames.clear();
            frames.extend(
                chains
                    .clone()
                    .map(|chain| chain.map_or(Self(None), |chain| Self::pin_at(chain, publishing))),
            );
        });
        frames
    }

    /// The snapshots this frame pinned, or `None` when its chain has no
    /// dataset bindings. The explain trace reuses these so its probe
    /// generations match the walk it describes.
    pub(crate) fn pinned_datasets(&self) -> Option<&PinnedDatasets> {
        self.0.as_ref()
    }

    /// Walk the chain this frame was pinned for, optionally counting live
    /// hits. A publication can retry pinning, never the counted walk.
    #[must_use]
    pub fn evaluate_with_attribution(
        &self,
        chain: &CompiledChain,
        ctx: &RouteContext<'_>,
        hits: Option<&PolicyHitCounters>,
    ) -> (PolicyResult, PolicyEvaluation) {
        let mut fuel = MAX_EVAL_COST;
        let pinned = self.0.as_ref().unwrap_or(&NO_DATASETS);
        let (result, evaluation, _) = if let Some(hits) = hits {
            hits.evals.fetch_add(1, Ordering::Relaxed);
            chain.walk::<true, true, false>(ctx, Some(hits), &mut fuel, pinned)
        } else {
            chain.walk::<false, true, false>(ctx, None, &mut fuel, pinned)
        };
        (result, evaluation)
    }
}

/// The dataset-free pin frame — what every chain compiled without
/// dataset references walks with, at zero per-route cost beyond one
/// branch.
pub(crate) static NO_DATASETS: PinnedDatasets = [const { None }; MAX_UNIT_DATASETS];

/// Worst-case per-route evaluation steps (ADR-0103 Decision 3,
/// `MAX_EVAL_COST`): the compile-time budget the typecheck cost DP
/// enforces per policy, and the runtime fuel every evaluation starts
/// with (LAN-303). Not operator-tunable.
pub(crate) const MAX_EVAL_COST: u64 = 1_000_000;

/// Conservative upper bound derived from a 16-bit attribute-value length and
/// 12-octet RFC 8092 values. Wildcard removal pre-pays this full scan.
pub(crate) const MAX_LARGE_COMMUNITIES_PER_ROUTE: u64 = 5_461;

/// The same 16-bit bound for 4-octet RFC 1997 values (`remove community *`).
pub(crate) const MAX_COMMUNITIES_PER_ROUTE: u64 = 16_383;

/// The same 16-bit bound for 8-octet RFC 4360 values (`remove ext-community *`).
pub(crate) const MAX_EXT_COMMUNITIES_PER_ROUTE: u64 = 8_191;

/// The wire bound on one route's values of `attribute`, which a strip-all
/// scan pre-pays at compile time and fails closed above at run time.
pub(crate) fn max_communities_per_route(attribute: CommunityAttribute) -> u64 {
    match attribute {
        CommunityAttribute::Standard => MAX_COMMUNITIES_PER_ROUTE,
        CommunityAttribute::Extended => MAX_EXT_COMMUNITIES_PER_ROUTE,
        CommunityAttribute::Large => MAX_LARGE_COMMUNITIES_PER_ROUTE,
    }
}

fn saturating_len(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Hard per-loop iteration cap (ADR-0103 Decision 3,
/// `MAX_LOOP_ITERATIONS`): a loop whose source still has elements
/// after this many iterations fails the route closed
/// ([`EvalErrorKind::LoopLimitExceeded`]) — cap-then-**error**, never
/// silent truncation. Reachable only through pathological
/// data-dependent input (e.g. an extended-message route carrying tens
/// of thousands of communities); set sources larger than this are
/// rejected at compile time.
pub(crate) const MAX_LOOP_ITERATIONS: u32 = 4096;

/// Why a route evaluation failed (LAN-299, the ADR-0103 Decision 4
/// rails). ANY of these resolves the route as a uniform **Deny**:
/// staged modifications are discarded, the chain's
/// [`PolicyHitCounters::eval_errors`] counter increments on the
/// counting paths, a rate-limited WARN names the failing policy/term,
/// and explain traces render the error in place of a verdict. Later
/// language slices (locals, loops, functions — ADR-0103) add kinds
/// here; the disposition never varies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalErrorKind {
    /// `/` with a zero divisor. Unreachable through the compiler — a
    /// divisor is a non-zero constant or `max(e, k)` with `k >= 1`
    /// (LAN-2791) — so this is the fail-closed disposition of a
    /// compiler bug.
    DivideByZero,
    /// `%` with a zero divisor; unreachable like
    /// [`DivideByZero`](Self::DivideByZero).
    RemainderByZero,
    /// A `u32` field operand with no default was absent (origin AS on
    /// an empty/`AS_SET`-only path, unknown peer ASN).
    AbsentField(ValueField),
    /// A computed prepend operand (LAN-296) could not resolve —
    /// unknown context value, or zero (ASN 0 is prohibited on the
    /// wire, RFC 7607).
    AbsentPrependOperand(PrependAs),
    /// A `let`-binding slot was read with no frame written (LAN-302).
    /// Unreachable through the compiler — definite assignment and
    /// static slot allocation guarantee every `Local` read follows its
    /// `Bind` in walk order — so this is the fail-closed disposition
    /// of a compiler bug, mirroring how stale hit-counter shapes
    /// degrade instead of panicking on the production path.
    UnboundLocal,
    /// The per-evaluation instruction fuel ran out (LAN-303, ADR-0103
    /// Decision 3): the walk executed `MAX_EVAL_COST` (1,000,000)
    /// fuel steps. Per-policy typechecking and chain-level static loop
    /// accounting bound static named-set loops below the budget across the
    /// whole chain, so exhaustion indicates data-dependent iteration or
    /// staged community work compounding across a chain, or a compiler bug
    /// — both fail closed.
    FuelExhausted,
    /// One loop iterated past `MAX_LOOP_ITERATIONS` (4,096) with
    /// source elements remaining (LAN-303) — e.g. a peer-supplied route
    /// carrying more communities than the cap. Cap-then-error: the
    /// route is denied, never partially processed.
    LoopLimitExceeded,
    /// A `break`/`continue` term reached the policy-level walk
    /// (LAN-303). Unreachable through the compiler — the typechecker
    /// confines loop control to loop bodies — so this is the
    /// fail-closed disposition of a compiler bug, like
    /// [`UnboundLocal`](Self::UnboundLocal).
    StrayLoopControl,
    /// The chain's prepends would place more than
    /// [`MAX_PREPEND_ASNS`](crate::engine::MAX_PREPEND_ASNS) ASNs in front
    /// of the path. Unreachable for a chain that passed the static cap
    /// (typecheck, instantiation, chain attach), so this is defence in
    /// depth for a chain composed without it.
    PrependLimitExceeded,
    /// A dataset probe found no pinned snapshot in its slot, or a
    /// snapshot of the wrong kind (LAN-305). Unreachable through the
    /// compiler — lowering binds every referenced dataset or fails the
    /// compile, and kind agreement is a typecheck guarantee — so this
    /// is the fail-closed disposition of a compiler bug, like
    /// [`UnboundLocal`](Self::UnboundLocal).
    DatasetUnpinned,
}

/// Defence in depth behind the static prepend cap (typecheck, instantiation
/// and chain attach bound it): an evaluation error, logged and attributed to
/// `policy`, the member whose prepends took the running total past
/// [`MAX_PREPEND_ASNS`](crate::engine::MAX_PREPEND_ASNS).
fn prepend_limit_error(
    policy: &CompiledPolicy,
    accumulated: &RouteModifications,
) -> Option<EvalError> {
    if accumulated.prepend_len() <= crate::engine::MAX_PREPEND_ASNS {
        return None;
    }
    let kind = EvalErrorKind::PrependLimitExceeded;
    warn_eval_error(policy.name.as_deref(), None, kind);
    Some(EvalError {
        kind,
        policy: policy.name.as_ref().map(ToString::to_string),
        term: None,
    })
}

/// Both operands of a value node, each evaluated, so a value that cannot
/// be computed on one side never hides a fail-closed kind on the other;
/// otherwise the left error wins.
fn both<A, B>(
    lhs: Result<A, EvalErrorKind>,
    rhs: Result<B, EvalErrorKind>,
) -> Result<(A, B), EvalErrorKind> {
    match (lhs, rhs) {
        (Ok(lhs), Ok(rhs)) => Ok((lhs, rhs)),
        (Err(lhs), Err(rhs)) if rhs.fails_closed() && !lhs.fails_closed() => Err(rhs),
        (Err(kind), _) | (_, Err(kind)) => Err(kind),
    }
}

/// One evaluation error with its blame context (LAN-301): the kind
/// plus the failing policy/term names, as the live walk resolved them.
/// Carried on [`PolicyEvaluation`]
/// (error path only — the hot path never builds one) and retained per
/// chain as [`PolicyHitCounters::last_error`] for the stats surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalError {
    /// Why the evaluation failed.
    pub kind: EvalErrorKind,
    /// Name of the failing policy (`None` = inline / anonymous).
    pub policy: Option<String>,
    /// Name of the failing term (`Bind` terms carry the qualified
    /// `term (let binding)` form); `None` for unnamed TOML statements.
    pub term: Option<String>,
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in policy {} term {}",
            self.kind.label(),
            self.policy.as_deref().unwrap_or("<inline>"),
            self.term.as_deref().unwrap_or("<unnamed>"),
        )
    }
}

impl EvalErrorKind {
    /// Whether this kind fails the route closed wherever it occurs,
    /// conditions included: a compiler-bug rail or a resource limit.
    /// Only a missing value (the kinds listed here) makes a condition
    /// false instead, with the deny left to an action that needs the
    /// value (LAN-2790), so a kind added later fails closed until it is
    /// listed. Arithmetic saturates and divisors are never zero
    /// (LAN-2791), so the arithmetic kinds are not values here.
    #[must_use]
    pub fn fails_closed(self) -> bool {
        !matches!(
            self,
            EvalErrorKind::AbsentField(_) | EvalErrorKind::AbsentPrependOperand(_)
        )
    }

    /// Stable short label (counter/log-friendly).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            EvalErrorKind::DivideByZero => "divide-by-zero",
            EvalErrorKind::RemainderByZero => "remainder-by-zero",
            EvalErrorKind::AbsentField(_) => "absent-operand",
            EvalErrorKind::AbsentPrependOperand(_) => "absent-prepend-operand",
            EvalErrorKind::UnboundLocal => "unbound-local",
            EvalErrorKind::FuelExhausted => "fuel-exhausted",
            EvalErrorKind::LoopLimitExceeded => "loop-limit-exceeded",
            EvalErrorKind::StrayLoopControl => "stray-loop-control",
            EvalErrorKind::PrependLimitExceeded => "prepend-limit-exceeded",
            EvalErrorKind::DatasetUnpinned => "dataset-unpinned",
        }
    }

    /// Every stable label, for surfaces that validate operator-written
    /// kind names (the in-language `expect ... == error KIND` form).
    /// The kind set is closed by construction — extending the enum
    /// extends this list (the exhaustive `label` match enforces it).
    pub const LABELS: &'static [&'static str] = &[
        "divide-by-zero",
        "remainder-by-zero",
        "absent-operand",
        "absent-prepend-operand",
        "unbound-local",
        "fuel-exhausted",
        "loop-limit-exceeded",
        "stray-loop-control",
        "prepend-limit-exceeded",
        "dataset-unpinned",
    ];
}

impl fmt::Display for EvalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvalErrorKind::DivideByZero => write!(f, "division by zero"),
            EvalErrorKind::RemainderByZero => write!(f, "remainder by zero"),
            EvalErrorKind::AbsentField(field) => {
                write!(f, "`{}` has no value for this route", field.as_str())
            }
            EvalErrorKind::AbsentPrependOperand(operand) => {
                write!(f, "prepend as {} unresolvable (", operand.as_str())?;
                match operand {
                    PrependAs::LocalAs => write!(f, "the chain carries no local ASN")?,
                    PrependAs::PeerAs => write!(f, "the peer ASN is unknown")?,
                    PrependAs::OriginAs => write!(f, "the route has no origin AS")?,
                    PrependAs::PathFirst => write!(f, "the route has no usable first path ASN")?,
                }
                write!(f, ")")
            }
            EvalErrorKind::UnboundLocal => {
                write!(f, "internal error: unbound `let` slot (fail closed)")
            }
            EvalErrorKind::FuelExhausted => {
                write!(
                    f,
                    "evaluation fuel exhausted ({MAX_EVAL_COST} iteration steps)"
                )
            }
            EvalErrorKind::LoopLimitExceeded => {
                write!(
                    f,
                    "loop exceeded {MAX_LOOP_ITERATIONS} iterations with elements remaining"
                )
            }
            EvalErrorKind::StrayLoopControl => {
                write!(
                    f,
                    "internal error: break/continue outside a loop (fail closed)"
                )
            }
            EvalErrorKind::PrependLimitExceeded => write!(
                f,
                "prepends exceed {} ASNs (fail closed)",
                crate::engine::MAX_PREPEND_ASNS
            ),
            EvalErrorKind::DatasetUnpinned => {
                write!(
                    f,
                    "internal error: dataset snapshot unpinned or wrong kind (fail closed)"
                )
            }
        }
    }
}

/// Size of the per-evaluation `let`-binding register file (LAN-302 /
/// LAN-303): scopes are a term body, up to `MAX_LOOP_DEPTH` (4) nested
/// loop bodies, and up to four nested `if`/`else` bodies — each capped
/// at `MAX_LOCALS` = 64 bindings by the typechecker, which additionally
/// rejects any program whose live bindings along one path exceed this
/// frame (the slot is a `u8`, so 256 is the natural register-file size
/// and stays well under ADR-0103 Decision 3's 1,024-slot cap). Slots
/// reset per source term and sibling scopes reuse.
pub(crate) const LOCAL_FRAME_SLOTS: usize = 256;

/// One `let` or loop slot: the bound value, or why a `let`
/// initializer could not be computed (LAN-2790). A condition that reads
/// an `Err` slot is false; an action that needs it denies the route with
/// the stored kind.
pub(crate) type LocalSlot = Result<u32, EvalErrorKind>;

/// The fixed-size evaluation frame `let` bindings live in: a stack
/// array, allocated (and zeroed) lazily only when a policy's walk
/// reaches its first [`TermAction::Bind`] — policies without bindings
/// never touch it, preserving the V1 hot-path cost exactly.
pub(crate) type LocalFrame = [LocalSlot; LOCAL_FRAME_SLOTS];

/// A frame before any binding is written.
pub(crate) const EMPTY_LOCAL_FRAME: LocalFrame = [Ok(0); LOCAL_FRAME_SLOTS];

/// The frame as a read slice: empty when no binding has executed yet
/// (a `Local` read against it is the fail-closed
/// [`EvalErrorKind::UnboundLocal`] compiler-bug rail).
#[inline]
pub(crate) fn locals_slice(locals: Option<&LocalFrame>) -> &[LocalSlot] {
    locals.map_or(&[], |frame| &frame[..])
}

/// Evaluate a `let` initializer into its slot (LAN-2790). A value that
/// cannot be computed is stored as its error kind, so the binding
/// carries the state instead of denying here; only a fail-closed kind
/// (see [`EvalErrorKind::fails_closed`]) is terminal. Shared by every
/// walk and by explain.
pub(crate) fn exec_bind(
    slot: u8,
    expr: &ValueExpr,
    ctx: &RouteContext<'_>,
    locals: &mut Option<LocalFrame>,
) -> Result<(), EvalErrorKind> {
    let value = eval_value(expr, ctx, locals_slice(locals.as_ref()));
    if let Err(kind) = value
        && kind.fails_closed()
    {
        return Err(kind);
    }
    locals.get_or_insert(EMPTY_LOCAL_FRAME)[usize::from(slot)] = value;
    Ok(())
}

impl crate::ir::AddressField {
    pub(crate) fn read(self, ctx: &RouteContext<'_>) -> Option<std::net::IpAddr> {
        match self {
            Self::NextHop => ctx.next_hop,
            Self::Peer => ctx.peer_address,
        }
    }

    fn matches(self, ctx: &RouteContext<'_>, set: &crate::sets::PrefixSet) -> bool {
        use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};
        use std::net::IpAddr;
        self.read(ctx).is_some_and(|addr| {
            set.matches(match addr {
                IpAddr::V4(addr) => Prefix::V4(Ipv4Prefix::new(addr, 32)),
                IpAddr::V6(addr) => Prefix::V6(Ipv6Prefix::new(addr, 128)),
            })
        })
    }
}

impl AsPathField {
    pub(crate) fn read(self, ctx: &RouteContext<'_>) -> Option<u32> {
        match self {
            Self::First => PrependAs::PathFirst.resolve(None, ctx),
            Self::UniqueLen => Some(unique_path_len(ctx.as_path?)),
        }
    }
}

fn unique_path_len(path: &rustbgpd_wire::AsPath) -> u32 {
    use rustbgpd_wire::AsPathSegment::{AsSequence, AsSet};

    // Ordinary paths need neither sorting nor scratch space.
    if let [AsSequence(seq)] = path.segments.as_slice()
        && seq.len() <= 32
    {
        return saturating_len(
            seq.iter()
                .enumerate()
                .filter(|(i, asn)| !seq[..*i].contains(asn))
                .count(),
        );
    }
    let sets = path
        .segments
        .iter()
        .filter(|seg| matches!(seg, AsSet(_)))
        .count();
    let mut asns = path
        .segments
        .iter()
        .flat_map(|seg| match seg {
            AsSequence(seq) => seq.as_slice(),
            AsSet(_) => &[],
        })
        .copied();
    // Keep guards heap-free even above the default 750-hop limit.
    // Count each ASN in the last block in which it occurs.
    let mut count = sets;
    loop {
        let mut block = [0; 1024];
        let mut n = 0;
        for slot in &mut block {
            let Some(asn) = asns.next() else { break };
            *slot = asn;
            n += 1;
        }
        let block = &mut block[..n];
        block.sort_unstable();
        count += block.chunk_by(|a, b| a == b).count();
        if n < 1024 {
            return saturating_len(count);
        }
        let mut later = [false; 1024];
        for asn in asns.clone() {
            let i = block.partition_point(|&value| value < asn);
            if block.get(i) == Some(&asn) && !later[i] {
                count -= 1;
                later[i] = true;
            }
        }
    }
}

/// Evaluate a compiled value expression against a route context and
/// the current `let`-binding frame (`&[]` when the caller has none —
/// expressions without `Local` reads never index it). Pure and
/// allocation-free; `+ - *` saturate and divisors are never zero
/// (LAN-2791, amending ADR-0103 Decision 2), so the SIGFPE class stays
/// unrepresentable. Recursion depth
/// is bounded by the frontend (`MAX_EXPR_DEPTH`).
pub(crate) fn eval_value(
    expr: &ValueExpr,
    ctx: &RouteContext<'_>,
    locals: &[LocalSlot],
) -> Result<u32, EvalErrorKind> {
    match expr {
        ValueExpr::Const(value) | ValueExpr::Community(value) => {
            #[cfg(test)]
            record_visited_value(expr);
            Ok(*value)
        }
        // One indexed load; the slot was written by this walk's Bind
        // term (definite assignment) and may hold the kind its
        // initializer failed with (LAN-2790). `get` degrades a compiler
        // bug to a fail-closed eval error instead of a panic.
        ValueExpr::Local { slot, .. } => {
            #[cfg(test)]
            record_visited_value(expr);
            locals
                .get(*slot as usize)
                .copied()
                .unwrap_or(Err(EvalErrorKind::UnboundLocal))
        }
        ValueExpr::Field(field) => {
            #[cfg(test)]
            record_visited_value(expr);
            match field {
                ValueField::LocalPref => Ok(ctx.local_pref.unwrap_or(IMPLICIT_LOCAL_PREF)),
                ValueField::Med => Ok(ctx.med.unwrap_or(IMPLICIT_MED)),
                // Wire-bounded far below u32::MAX; saturate rather than
                // invent an error kind for an impossible input.
                ValueField::AsPathLen => Ok(u32::try_from(ctx.as_path_len).unwrap_or(u32::MAX)),
                ValueField::AsPath(path) => {
                    path.read(ctx).ok_or(EvalErrorKind::AbsentField(*field))
                }
                ValueField::CommunitiesLen => Ok(saturating_len(ctx.communities.len())),
                ValueField::LargeCommunitiesLen => Ok(saturating_len(ctx.large_communities.len())),
                ValueField::ExtCommunitiesLen => Ok(saturating_len(ctx.extended_communities.len())),
                ValueField::OriginAs => ctx
                    .origin_asn
                    .ok_or(EvalErrorKind::AbsentField(ValueField::OriginAs)),
                ValueField::PeerAsn => ctx
                    .peer_asn
                    .ok_or(EvalErrorKind::AbsentField(ValueField::PeerAsn)),
            }
        }
        ValueExpr::Binary { op, lhs, rhs } => {
            let (lhs, rhs) = both(eval_value(lhs, ctx, locals), eval_value(rhs, ctx, locals))?;
            #[cfg(test)]
            record_visited_value(expr);
            arith(*op, lhs, rhs)
        }
        ValueExpr::Min(a, b) => {
            let (a, b) = both(eval_value(a, ctx, locals), eval_value(b, ctx, locals))?;
            #[cfg(test)]
            record_visited_value(expr);
            Ok(a.min(b))
        }
        ValueExpr::Max(a, b) => {
            let (a, b) = both(eval_value(a, ctx, locals), eval_value(b, ctx, locals))?;
            #[cfg(test)]
            record_visited_value(expr);
            Ok(a.max(b))
        }
        ValueExpr::Clamp(x, lo, hi) => {
            let (x, (lo, hi)) = both(
                eval_value(x, ctx, locals),
                both(eval_value(lo, ctx, locals), eval_value(hi, ctx, locals)),
            )?;
            #[cfg(test)]
            record_visited_value(expr);
            Ok(clamp(x, lo, hi))
        }
    }
}

/// One arithmetic step as evaluated (LAN-2791): `+ - *` saturate at 0
/// and `u32::MAX`; `/` and `%` fail only on a zero divisor, which the
/// typechecker rules out. Shared by evaluation and the lowerer's
/// constant folding so the two can never disagree.
pub(crate) fn arith(op: ArithOp, lhs: u32, rhs: u32) -> Result<u32, EvalErrorKind> {
    match op {
        ArithOp::Add => Ok(lhs.saturating_add(rhs)),
        ArithOp::Sub => Ok(lhs.saturating_sub(rhs)),
        ArithOp::Mul => Ok(lhs.saturating_mul(rhs)),
        ArithOp::Div => lhs.checked_div(rhs).ok_or(EvalErrorKind::DivideByZero),
        ArithOp::Rem => lhs.checked_rem(rhs).ok_or(EvalErrorKind::RemainderByZero),
    }
}

/// `clamp(x, lo, hi)` as `min(max(x, lo), hi)` (LAN-2791): total, so
/// inverted bounds yield `hi` instead of failing.
pub(crate) fn clamp(x: u32, lo: u32, hi: u32) -> u32 {
    x.max(lo).min(hi)
}

/// Rate-limited operator-visible WARN for evaluation errors: at most
/// one line per second process-wide (errors are per-route and can
/// arrive at line rate; the counters carry the volume). The clock read
/// is on the error path only — the ADR-0103 Decision 7 purity contract
/// exempts observability, and the hot path never reaches here.
fn warn_eval_error(policy: Option<&str>, term: Option<&str>, kind: EvalErrorKind) {
    static START: OnceLock<Instant> = OnceLock::new();
    static LAST_WARN: AtomicU64 = AtomicU64::new(0);
    let now = START.get_or_init(Instant::now).elapsed().as_secs() + 1;
    let last = LAST_WARN.load(Ordering::Relaxed);
    if now > last
        && LAST_WARN
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            policy = policy.unwrap_or("<inline>"),
            term = term.unwrap_or("<unnamed>"),
            reason = kind.label(),
            "policy evaluation error: {kind} — route denied (fail closed)"
        );
    }
}

/// Live per-term guard-hit counters for one chain (ADR-0096 Decision
/// 3.3, the IOS-XR `show pcl` idea): `hits[p][t]` counts how many
/// evaluated routes matched policy `p`'s term `t`'s guard, plus a
/// chain-level evaluation count as the denominator. Incremented with
/// relaxed atomics on the live evaluation path (one uncontended add per
/// matched term) and read by the policy-stats surface.
///
/// A counter set is shaped for — and only valid against — the
/// [`CompiledChain`] it was built from. It lives on the owning
/// `PolicyChain` instance, so replacing a chain resets the counts by
/// construction ("since chain install" semantics).
///
/// The instance describes itself (ADR-0136): it carries the chain's
/// immutable policy and term labels, and a process-wide [`id`](Self::id)
/// drawn at creation. The same id means the same monotonic counters; a new
/// id means the counts restarted.
#[derive(Debug)]
pub struct PolicyHitCounters {
    id: u64,
    labels: Vec<PolicyTermLabels>,
    policies: Vec<Vec<AtomicU64>>,
    evals: AtomicU64,
    eval_errors: AtomicU64,
    /// Most recent evaluation error (LAN-301) — the "why" behind a
    /// nonzero `eval_errors`, surfaced by `rbgp policy stats`. Behind
    /// a `Mutex` because it carries names; written on the (cold,
    /// rate-bounded) error path only, never on the hot path.
    last_error: std::sync::Mutex<Option<EvalError>>,
}

/// One policy's immutable labels, carried by its [`PolicyHitCounters`]:
/// the chain-member name (`None` = inline / anonymous) and each term's name
/// (`None` for TOML statements), in chain walk order.
pub type PolicyTermLabels = (Option<Arc<str>>, Vec<Option<String>>);

/// The one process-wide counter-instance id sequence (ADR-0136). Starts at
/// 1 so 0 never names an instance.
static NEXT_COUNTER_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

impl PolicyHitCounters {
    /// Zeroed counters shaped like `chain` (one per term), labeled from it,
    /// with a fresh instance id.
    #[must_use]
    pub fn for_chain(chain: &CompiledChain) -> Self {
        Self {
            id: NEXT_COUNTER_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            labels: chain
                .policies
                .iter()
                .map(|policy| {
                    (
                        policy.name.clone(),
                        policy.terms.iter().map(|term| term.name.clone()).collect(),
                    )
                })
                .collect(),
            policies: chain
                .policies
                .iter()
                .map(|policy| (0..policy.terms.len()).map(|_| AtomicU64::new(0)).collect())
                .collect(),
            evals: AtomicU64::new(0),
            eval_errors: AtomicU64::new(0),
            last_error: std::sync::Mutex::new(None),
        }
    }

    /// Start a fresh counter identity containing only evaluations that still
    /// contribute to the private build. An error cannot be subtracted because
    /// doing so may require reconstructing the previous last error.
    pub(crate) fn excluding(&self, superseded: &Self, chain: &CompiledChain) -> Option<Self> {
        if superseded.eval_errors() != 0 || self.labels != superseded.labels {
            return None;
        }
        let mut fresh = Self::for_chain(chain);
        *fresh.evals.get_mut() = self.evals().checked_sub(superseded.evals())?;
        *fresh.eval_errors.get_mut() = self.eval_errors();
        *fresh.last_error.get_mut().ok()? = self.last_error();
        for ((target, total), excluded) in fresh
            .policies
            .iter_mut()
            .flatten()
            .zip(self.policies.iter().flatten())
            .zip(superseded.policies.iter().flatten())
        {
            *target.get_mut() = total
                .load(Ordering::Relaxed)
                .checked_sub(excluded.load(Ordering::Relaxed))?;
        }
        Some(fresh)
    }

    /// Fold counts from a private staged build into an already-installed
    /// counter instance with identical labels, preserving `target`'s identity.
    pub(crate) fn merge_into(&self, target: &Self) -> bool {
        if self.labels != target.labels {
            return false;
        }
        target.evals.fetch_add(self.evals(), Ordering::Relaxed);
        for (dst, src) in target
            .policies
            .iter()
            .flatten()
            .zip(self.policies.iter().flatten())
        {
            dst.fetch_add(src.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        let errors = self.eval_errors();
        if errors != 0 {
            // As in `record_eval_error`: the count and its detail change
            // together, and a poisoned lock loses no errors.
            let last = self.last_error();
            let mut slot = target
                .last_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            target.eval_errors.fetch_add(errors, Ordering::Relaxed);
            if last.is_some() {
                *slot = last;
            }
        }
        true
    }

    /// Process-wide identity of this counter instance, unique and increasing
    /// in creation order. Equal ids name the same monotonic counters.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The immutable policy and term labels, shaped like the counters.
    #[must_use]
    pub fn labels(&self) -> &[PolicyTermLabels] {
        &self.labels
    }

    /// Snapshot the per-term hit counters as labeled rows for the
    /// policy-stats surface, in chain walk order. Uses only this instance:
    /// it never compiles or touches a chain.
    #[must_use]
    pub fn term_hit_rows(&self) -> Vec<crate::engine::TermHitRow> {
        let mut rows = Vec::new();
        for (policy_index, ((policy, terms), hits)) in
            self.labels.iter().zip(&self.policies).enumerate()
        {
            for (term_index, (term, hits)) in terms.iter().zip(hits).enumerate() {
                rows.push(crate::engine::TermHitRow {
                    policy_index,
                    policy: policy.as_ref().map(ToString::to_string),
                    term_index,
                    term: term.clone(),
                    hits: hits.load(Ordering::Relaxed),
                });
            }
        }
        rows
    }

    /// Routes evaluated through the chain since these counters were
    /// created (= since the chain instance was installed).
    #[must_use]
    pub fn evals(&self) -> u64 {
        self.evals.load(Ordering::Relaxed)
    }

    /// Routes denied by an evaluation error (LAN-299, ADR-0103
    /// Decision 4: an action that needs an absent operand, or a
    /// fail-closed rail) since
    /// chain install. A nonzero value means some policy is erroring —
    /// the rate-limited WARN log and explain traces name where and
    /// why.
    #[must_use]
    pub fn eval_errors(&self) -> u64 {
        self.eval_errors.load(Ordering::Relaxed)
    }

    /// The most recent evaluation error, if any route has errored
    /// since chain install (LAN-301) — kind plus the failing
    /// policy/term, for the stats surface.
    #[must_use]
    pub fn last_error(&self) -> Option<EvalError> {
        self.last_error.lock().map_or(None, |guard| guard.clone())
    }

    /// Read the error count and detail together without waiting for the cold
    /// error writer. A poisoned tuple is unavailable, even after later writes.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` while an error is being recorded, or `Poisoned`
    /// if an earlier writer panicked while holding the error lock.
    pub fn try_snapshot_error(
        &self,
    ) -> Result<(u64, Option<EvalError>), std::sync::TryLockError<()>> {
        match self.last_error.try_lock() {
            Ok(error) => Ok((self.eval_errors(), error.clone())),
            Err(std::sync::TryLockError::WouldBlock) => Err(std::sync::TryLockError::WouldBlock),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(std::sync::TryLockError::Poisoned(
                std::sync::PoisonError::new(()),
            )),
        }
    }

    /// Hold the error lock, as an error writer does. Test support for readers
    /// that must not wait on it, or that must report it poisoned.
    #[doc(hidden)]
    pub fn hold_error_lock_for_test(&self) -> std::sync::MutexGuard<'_, Option<EvalError>> {
        self.last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Observe one term's counter; absent indices indicate a shape mismatch.
    #[must_use]
    pub fn term_hits(&self, policy_index: usize, term_index: usize) -> Option<u64> {
        self.policies
            .get(policy_index)?
            .get(term_index)
            .map(|hits| hits.load(Ordering::Relaxed))
    }

    /// Record one evaluation error: bump the counter and retain the
    /// error as [`last_error`](Self::last_error). Error path only.
    fn record_eval_error(&self, error: &EvalError) {
        // Preserve every error increment after poisoning, while nonblocking
        // readers continue to report the poisoned tuple as unavailable.
        let mut guard = self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.eval_errors.fetch_add(1, Ordering::Relaxed);
        *guard = Some(error.clone());
    }

    /// Snapshot of the per-term hit grid (`snapshot()[p][t]`).
    #[must_use]
    pub fn snapshot(&self) -> Vec<Vec<u64>> {
        self.policies
            .iter()
            .map(|terms| {
                terms
                    .iter()
                    .map(|hit| hit.load(Ordering::Relaxed))
                    .collect()
            })
            .collect()
    }
}

/// The result of one loop evaluation (LAN-303): how many iterations
/// executed, whether (and where) a body verdict decided the policy.
/// The extra fields are cheap scalars carried for explain rendering
/// (loop summary + the deciding iteration — never per-iteration
/// output).
pub(crate) struct LoopOutcome {
    /// Iterations entered (each paid one fuel step).
    pub(crate) iterations: u32,
    /// 0-based iteration index of the deciding verdict, `None` when
    /// the loop ran to completion or exited via `break`.
    pub(crate) decided_at: Option<u32>,
    /// How the loop resolved.
    pub(crate) flow: LoopFlow,
}

/// How a loop resolved (LAN-303).
#[expect(
    clippy::large_enum_variant,
    reason = "transient per-decision return value, never stored or collected"
)]
pub(crate) enum LoopFlow {
    /// Ran out of elements or hit `break`: the enclosing walk
    /// continues after the loop.
    Completed,
    /// The bit preserves the source spelling (`done` vs `accept`) for explain.
    Permit(RouteModifications, bool),
    /// A body `reject` decided the policy.
    Deny,
}

/// The element stream of one loop source (LAN-303). Attribute lists
/// and set snapshots iterate as slices; the typed `AS_PATH` flattens
/// through `AsPath::asns` (boxed — one allocation at loop entry, on
/// the loop path only; the loop-free hot path never constructs one).
enum ElementIter<'a> {
    Slice(std::slice::Iter<'a, u32>),
    Path(Box<dyn Iterator<Item = u32> + 'a>),
}

impl Iterator for ElementIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        match self {
            ElementIter::Slice(iter) => iter.next().copied(),
            ElementIter::Path(iter) => iter.next(),
        }
    }
}

/// Execute a [`TermAction::CommunityVar`]: read the binding's value
/// from the frame and stage it as a standard-community add/remove in
/// the policy-local accumulator. A missing frame/slot is the
/// fail-closed compiler-bug rail, like every `Local` read.
pub(crate) fn exec_community_var(
    add: bool,
    slot: u8,
    locals: Option<&LocalFrame>,
    continued: &mut Option<RouteModifications>,
    fuel: &mut u64,
) -> Result<(), EvalErrorKind> {
    let value = locals_slice(locals)
        .get(usize::from(slot))
        .copied()
        .unwrap_or(Err(EvalErrorKind::UnboundLocal))?;
    let mut mods = RouteModifications::default();
    if add {
        mods.communities_add.push(value);
    } else {
        mods.communities_remove.push(value);
    }
    charge_merge(fuel, continued.as_ref(), &mods)?;
    continued
        .get_or_insert_with(RouteModifications::default)
        .merge_from(mods);
    Ok(())
}

/// Charge merging `new` into the staged `target` for the staged entries the
/// later-wins merge traverses: for each kind `new` adds (removes), one pass
/// over `target`'s staged removals (additions) of that kind to cancel the
/// opposite operation. Staged lists have no compile-time bound and a loop
/// merges once per iteration, so without this the work would grow with
/// iterations times staged entries, outside the budget.
pub(crate) fn charge_merge(
    fuel: &mut u64,
    target: Option<&RouteModifications>,
    new: &RouteModifications,
) -> Result<(), EvalErrorKind> {
    let Some(target) = target else {
        return Ok(());
    };
    let pass = |staged: usize, touched: bool| if touched { staged } else { 0 };
    charge_staged_scan(
        fuel,
        pass(
            target.communities_add.len(),
            !new.communities_remove.is_empty(),
        ) + pass(
            target.communities_remove.len(),
            !new.communities_add.is_empty(),
        ) + pass(
            target.extended_communities_add.len(),
            !new.extended_communities_remove.is_empty(),
        ) + pass(
            target.extended_communities_remove.len(),
            !new.extended_communities_add.is_empty(),
        ) + pass(
            target.large_communities_add.len(),
            !new.large_communities_remove.is_empty(),
        ) + pass(
            target.large_communities_remove.len(),
            !new.large_communities_add.is_empty(),
        ),
    )
}

/// Charge a scan one fuel step per staged entry of its kind it visits: the
/// adds it cancels in statement order and the removals it dedups its own
/// against. The compile-time cost pre-pays the arrived values only; staged
/// lists have no static bound (a loop stages one entry per iteration, and a
/// chain carries them from member to member), so each scan pays for them
/// here and fails closed when the evaluation budget runs out.
fn charge_staged_scan(fuel: &mut u64, staged: usize) -> Result<(), EvalErrorKind> {
    *fuel = u64::try_from(staged)
        .ok()
        .and_then(|steps| fuel.checked_sub(steps))
        .ok_or(EvalErrorKind::FuelExhausted)?;
    Ok(())
}

/// Execute the bounded `.rpol` global-admin wildcard removal. One scan of the
/// arrived route produces stable, deduplicated concrete removals, which merge
/// through the ordinary policy-local accumulator; in statement order the scan
/// also cancels the earlier staged adds with that administrator. The staged
/// large-community entries it visits are metered by [`charge_staged_scan`]. Input beyond the pre-paid wire bound fails closed
/// (`Ok(false)`) before the scan; fuel exhaustion is an evaluation error.
pub(crate) fn exec_remove_large_community_admin(
    global_admin: u32,
    ctx: &RouteContext<'_>,
    continued: &mut Option<RouteModifications>,
    fuel: &mut u64,
) -> Result<bool, EvalErrorKind> {
    if ctx.large_communities.len()
        > usize::try_from(MAX_LARGE_COMMUNITIES_PER_ROUTE).expect("fixed bound fits usize")
    {
        return Ok(false);
    }
    charge_staged_scan(
        fuel,
        continued.as_ref().map_or(0, |current| {
            staged_entries(current, CommunityAttribute::Large)
        }),
    )?;
    let mut mods = RouteModifications::default();
    let mut seen: HashSet<_> = continued.as_ref().map_or_else(HashSet::new, |current| {
        current.large_communities_remove.iter().copied().collect()
    });
    for community in ctx.large_communities {
        if community.global_admin == global_admin && seen.insert(*community) {
            mods.large_communities_remove.push(*community);
        }
    }
    // Statement order: the scan also cancels an earlier staged add it
    // matches, as a named removal would.
    if let Some(current) = continued.as_mut() {
        current
            .large_communities_add
            .retain(|community| community.global_admin != global_admin);
    }
    if !mods.large_communities_remove.is_empty() {
        continued
            .get_or_insert_with(RouteModifications::default)
            .merge_from(mods);
    }
    Ok(true)
}

/// Stage a removal of every arrived community of each listed attribute not
/// already staged for removal, keeping well-known standard communities
/// ([`is_well_known_community`]): `remove community *` never strips
/// `NO_EXPORT` and its kin unless they are named. Like
/// [`exec_remove_large_community_admin`], a route carrying more values of a
/// listed attribute than its wire bound fails closed (`Ok(false)`) before
/// any scan, so the compile-time pre-payment holds. The staged entries of
/// the listed attributes it visits are metered by [`charge_staged_scan`].
pub(crate) fn exec_remove_all_communities(
    attributes: CommunityAttributes,
    ctx: &RouteContext<'_>,
    continued: &mut Option<RouteModifications>,
    fuel: &mut u64,
) -> Result<bool, EvalErrorKind> {
    let arrived = |attribute| match attribute {
        CommunityAttribute::Standard => ctx.communities.len(),
        CommunityAttribute::Extended => ctx.extended_communities.len(),
        CommunityAttribute::Large => ctx.large_communities.len(),
    };
    if attributes.iter().any(|attribute| {
        u64::try_from(arrived(attribute)).unwrap_or(u64::MAX) > max_communities_per_route(attribute)
    }) {
        return Ok(false);
    }
    let staged = continued.as_ref();
    charge_staged_scan(
        fuel,
        staged.map_or(0, |current| {
            attributes
                .iter()
                .map(|attribute| staged_entries(current, attribute))
                .sum()
        }),
    )?;
    let mut mods = RouteModifications::default();
    if attributes.standard {
        stage_removals(
            ctx.communities,
            staged.map_or(&[], |mods| &mods.communities_remove),
            is_well_known_community,
            &mut mods.communities_remove,
        );
    }
    if attributes.extended {
        stage_removals(
            ctx.extended_communities,
            staged.map_or(&[], |mods| &mods.extended_communities_remove),
            |_| false,
            &mut mods.extended_communities_remove,
        );
    }
    if attributes.large {
        stage_removals(
            ctx.large_communities,
            staged.map_or(&[], |mods| &mods.large_communities_remove),
            |_| false,
            &mut mods.large_communities_remove,
        );
    }
    // Statement order: the scan also cancels every earlier staged add of a
    // listed attribute, except a well-known standard community, which
    // `remove community *` keeps even when the policy just added it.
    if let Some(current) = continued.as_mut() {
        if attributes.standard {
            current
                .communities_add
                .retain(|&value| is_well_known_community(value));
        }
        if attributes.extended {
            current.extended_communities_add.clear();
        }
        if attributes.large {
            current.large_communities_add.clear();
        }
    }
    if !mods.is_empty() {
        continued
            .get_or_insert_with(RouteModifications::default)
            .merge_from(mods);
    }
    Ok(true)
}

/// How many adds and removals of `attribute` are staged in `mods`.
fn staged_entries(mods: &RouteModifications, attribute: CommunityAttribute) -> usize {
    match attribute {
        CommunityAttribute::Standard => mods.communities_add.len() + mods.communities_remove.len(),
        CommunityAttribute::Extended => {
            mods.extended_communities_add.len() + mods.extended_communities_remove.len()
        }
        CommunityAttribute::Large => {
            mods.large_communities_add.len() + mods.large_communities_remove.len()
        }
    }
}

/// `mods` with a next-hop action that does not apply to the route dropped,
/// as [`RouteModifications::merge_applicable`] drops one.
pub(crate) fn applicable(
    mut mods: RouteModifications,
    ctx: &RouteContext<'_>,
) -> RouteModifications {
    if mods
        .set_next_hop
        .as_ref()
        .is_some_and(|action| !action.applies_to(ctx))
    {
        mods.set_next_hop = None;
    }
    mods
}

/// Append to `out` every arrived value that `keep` rejects and that is not
/// already staged or appended: one pass over `arrived`, allocating only the
/// dedup set of staged removals.
fn stage_removals<T: Copy + Eq + std::hash::Hash>(
    arrived: &[T],
    staged: &[T],
    keep: impl Fn(T) -> bool,
    out: &mut Vec<T>,
) {
    if arrived.is_empty() {
        return;
    }
    let mut seen: HashSet<T> = staged.iter().copied().collect();
    out.extend(
        arrived
            .iter()
            .copied()
            .filter(|value| !keep(*value) && seen.insert(*value)),
    );
}

/// Stage a removal of every arrived value of `attribute` that is a member
/// of `set` (or, with `negate`, is not), skipping values already staged.
/// A well-known standard community is removed only by `in` and only when
/// the set names it as an exact member: patterns never name one, and an
/// allow-list `not in` scrub cannot strip `NO_EXPORT`. Likewise `not in`
/// over extended communities considers only route targets and route
/// origins (every encoding) and keeps every other extended type. A route carrying more
/// values of the attribute than its wire bound fails closed (`Ok(false)`)
/// before any scan, so the compile-time pre-payment holds. Each value costs
/// one exact probe plus at most
/// [`MAX_COMMUNITY_PATTERN_SCAN`](crate::sets::MAX_COMMUNITY_PATTERN_SCAN)
/// pattern comparisons; the staged entries of the attribute it visits (the
/// adds it probes the same way, the removals it dedups against) are metered
/// by [`charge_staged_scan`].
pub(crate) fn exec_remove_communities_in_set(
    attribute: CommunityAttribute,
    set: &CommunitySet,
    negate: bool,
    ctx: &RouteContext<'_>,
    continued: &mut Option<RouteModifications>,
    fuel: &mut u64,
) -> Result<bool, EvalErrorKind> {
    let arrived = match attribute {
        CommunityAttribute::Standard => ctx.communities.len(),
        CommunityAttribute::Extended => ctx.extended_communities.len(),
        CommunityAttribute::Large => ctx.large_communities.len(),
    };
    if u64::try_from(arrived).unwrap_or(u64::MAX) > max_communities_per_route(attribute) {
        return Ok(false);
    }
    charge_staged_scan(
        fuel,
        continued
            .as_ref()
            .map_or(0, |current| staged_entries(current, attribute)),
    )?;
    // Which values the scan keeps; it removes the rest, among the arrived
    // values and, in statement order, among the earlier staged adds.
    let keep_standard = |value: u32| {
        if is_well_known_community(value) {
            negate || !set.contains_standard_exact(value)
        } else {
            set.contains_standard(value) == negate
        }
    };
    // `not in` scrubs route targets and route origins only: every other
    // extended type (encapsulation, color, EVPN, link bandwidth, origin
    // validation) stays even when the set includes exact wire values.
    let keep_extended = |value: rustbgpd_wire::ExtendedCommunity| {
        if negate && value.route_target().is_none() && value.route_origin().is_none() {
            true
        } else {
            set.contains_ext(&value) == negate
        }
    };
    let keep_large = |value: rustbgpd_wire::LargeCommunity| set.contains_large(&value) == negate;
    let staged = continued.as_ref();
    let mut mods = RouteModifications::default();
    match attribute {
        CommunityAttribute::Standard => stage_removals(
            ctx.communities,
            staged.map_or(&[], |mods| &mods.communities_remove),
            keep_standard,
            &mut mods.communities_remove,
        ),
        CommunityAttribute::Extended => stage_removals(
            ctx.extended_communities,
            staged.map_or(&[], |mods| &mods.extended_communities_remove),
            keep_extended,
            &mut mods.extended_communities_remove,
        ),
        CommunityAttribute::Large => stage_removals(
            ctx.large_communities,
            staged.map_or(&[], |mods| &mods.large_communities_remove),
            keep_large,
            &mut mods.large_communities_remove,
        ),
    }
    if let Some(current) = continued.as_mut() {
        match attribute {
            CommunityAttribute::Standard => {
                current
                    .communities_add
                    .retain(|&value| keep_standard(value));
            }
            CommunityAttribute::Extended => {
                current
                    .extended_communities_add
                    .retain(|&value| keep_extended(value));
            }
            CommunityAttribute::Large => {
                current
                    .large_communities_add
                    .retain(|&value| keep_large(value));
            }
        }
    }
    if !mods.is_empty() {
        continued
            .get_or_insert_with(RouteModifications::default)
            .merge_from(mods);
    }
    Ok(true)
}

/// A policy's disposition of the route, borrowing the matched term's
/// modifications (cloned only if merged). `PermitOwned` carries
/// modifications accumulated from `Continue` terms merged with the
/// deciding term's own — only policies that actually hit a `Continue`
/// term (an `.rpol`-only construct) pay the clone. `Error` is the
/// LAN-299 evaluation-error rail: a guard or action-time value
/// expression failed; the caller denies the route, counts, and warns.
#[expect(
    clippy::large_enum_variant,
    reason = "transient per-policy return value, never stored or collected"
)]
enum PolicyDecision<'a> {
    Permit(Option<&'a RouteModifications>),
    PermitOwned(RouteModifications),
    Deny {
        term_index: Option<usize>,
    },
    Error {
        kind: EvalErrorKind,
        term_index: usize,
    },
}

/// The communities a built-in honor tail reads ([`PolicySource::HonorTail`]),
/// or `None` for every other policy and whenever the received slice suffices.
fn honor_tail_context(
    policy: &CompiledPolicy,
    ctx: &RouteContext<'_>,
    staged: Option<&RouteModifications>,
) -> Option<Vec<u32>> {
    match policy.source {
        PolicySource::HonorTail { marker } => {
            honor_tail_communities(ctx.communities, staged, marker)
        }
        _ => None,
    }
}

impl CompiledChain {
    /// Evaluate a route against this chain. Identical to
    /// [`evaluate_with_attribution`](Self::evaluate_with_attribution)
    /// without the attribution.
    #[must_use]
    pub fn evaluate(&self, ctx: &RouteContext<'_>) -> PolicyResult {
        self.evaluate_attributed::<false, false>(ctx, None).0
    }

    /// Evaluate a route against this chain with stable decision attribution — the
    /// IR backend of
    /// `PolicyChain::evaluate_with_attribution`, with identical
    /// semantics and results.
    #[must_use]
    pub fn evaluate_with_attribution(
        &self,
        ctx: &RouteContext<'_>,
    ) -> (PolicyResult, PolicyEvaluation) {
        self.evaluate_attributed::<false, true>(ctx, None)
    }

    /// Evaluate with live hit counting but without attribution — the
    /// non-attributed hot path (`PolicyChain::evaluate`). Skips the
    /// configured denial-name or shared Permit-label clone that attribution
    /// pays per call.
    #[must_use]
    pub fn evaluate_counting(
        &self,
        ctx: &RouteContext<'_>,
        hits: &PolicyHitCounters,
    ) -> PolicyResult {
        hits.evals.fetch_add(1, Ordering::Relaxed);
        self.evaluate_attributed::<true, false>(ctx, Some(hits)).0
    }

    /// [`evaluate_with_attribution`](Self::evaluate_with_attribution)
    /// plus live hit counting: every matched guard bumps its term's
    /// counter (relaxed; `Continue` terms included, terms after the
    /// decider are never evaluated and never count) and the chain-level
    /// evaluation count increments once. `hits` is expected to have
    /// been built from this chain ([`PolicyHitCounters::for_chain`]); a
    /// set shorter than the chain (e.g. a stale hot-reload leftover)
    /// degrades to skipped increments rather than a panic.
    #[must_use]
    pub fn evaluate_with_attribution_counting(
        &self,
        ctx: &RouteContext<'_>,
        hits: &PolicyHitCounters,
    ) -> (PolicyResult, PolicyEvaluation) {
        hits.evals.fetch_add(1, Ordering::Relaxed);
        self.evaluate_attributed::<true, true>(ctx, Some(hits))
    }

    /// Retention-only attributed evaluation: return the named compiled
    /// term that issued a clean Deny, when one exists. The term is carried
    /// out of the same walk; permits and default/TOML/error denies return
    /// `None` without cloning a term label.
    pub(crate) fn evaluate_with_attribution_counting_and_reject_term(
        &self,
        ctx: &RouteContext<'_>,
        hits: &PolicyHitCounters,
    ) -> (PolicyResult, PolicyEvaluation, Option<String>) {
        hits.evals.fetch_add(1, Ordering::Relaxed);
        let mut fuel: u64 = MAX_EVAL_COST;
        let (result, evaluation, term) =
            self.evaluate_fueled::<true, true, true>(ctx, Some(hits), &mut fuel);
        let term = term.filter(|_| evaluation.eval_error.is_none());
        (result, evaluation, term.and_then(|term| term.name.clone()))
    }

    /// [`evaluate_with_attribution`](Self::evaluate_with_attribution) plus
    /// the deny attribution of the deciding term, read from the same walk
    /// and dataset pin, so it describes the term that produced the verdict:
    ///
    /// - the deciding `.rpol` term's name, for any deny a named term
    ///   decided: its own `reject`, a loop verdict, a fail-closed bound, or
    ///   an evaluation error on it. `None` for a permit, a default-action
    ///   deny and an unnamed (TOML) statement. Borrowed from the chain, so
    ///   nothing is allocated.
    /// - the validation states the deciding term's guard tests. Non-empty
    ///   only when a term's own `reject` decided without an evaluation
    ///   error and its guard contains an RPKI ([`MatchExpr::RpkiIs`]) or
    ///   ASPA ([`MatchExpr::AspaIs`]) comparison, at any depth: a TOML
    ///   statement's validation condition beside its others, or one operand
    ///   of an `.rpol` `||` or `!`.
    ///
    /// Explain-only: the term name is what an explain renders as
    /// `"<policy>:<term>"`.
    #[must_use]
    pub fn evaluate_with_deny_attribution(
        &self,
        ctx: &RouteContext<'_>,
    ) -> (
        PolicyResult,
        PolicyEvaluation,
        Option<&str>,
        Vec<ValidationDimension>,
    ) {
        self.evaluate_with_deny_attribution_in(ctx, None)
    }

    /// As [`Self::evaluate_with_deny_attribution`], using this chain's
    /// frame from a multi-chain decision when supplied.
    #[must_use]
    pub fn evaluate_with_deny_attribution_in(
        &self,
        ctx: &RouteContext<'_>,
        frame: Option<&PinnedFrame>,
    ) -> (
        PolicyResult,
        PolicyEvaluation,
        Option<&str>,
        Vec<ValidationDimension>,
    ) {
        let mut fuel = MAX_EVAL_COST;
        let (result, evaluation, term) = match frame {
            Some(frame) => self.walk::<false, true, true>(
                ctx,
                None,
                &mut fuel,
                frame.0.as_ref().unwrap_or(&NO_DATASETS),
            ),
            None => self.evaluate_fueled::<false, true, true>(ctx, None, &mut fuel),
        };
        let mut tested = Vec::new();
        if let Some(term) = term.filter(|term| {
            evaluation.eval_error.is_none() && matches!(term.action, TermAction::Deny)
        }) {
            if term
                .guard
                .any_node(&|expr| matches!(expr, MatchExpr::RpkiIs(_)))
            {
                tested.push(ValidationDimension::Rpki);
            }
            if term
                .guard
                .any_node(&|expr| matches!(expr, MatchExpr::AspaIs(_)))
            {
                tested.push(ValidationDimension::Aspa);
            }
        }
        let term_name = term.and_then(|term| term.name.as_deref());
        (result, evaluation, term_name, tested)
    }

    /// `COUNT` monomorphizes the walk: the non-counting instantiation
    /// compiles the counter plumbing away entirely, so the plain
    /// [`evaluate_with_attribution`](Self::evaluate_with_attribution)
    /// path costs exactly what it did before counters existed. `ATTR`
    /// does the same for attribution: the `false` instantiation never
    /// clones a policy name, so [`evaluate`](Self::evaluate) and
    /// [`evaluate_counting`](Self::evaluate_counting) allocate nothing
    /// for the discarded `PolicyEvaluation`.
    fn evaluate_attributed<const COUNT: bool, const ATTR: bool>(
        &self,
        ctx: &RouteContext<'_>,
        hits: Option<&PolicyHitCounters>,
    ) -> (PolicyResult, PolicyEvaluation) {
        // The LAN-303 runtime fuel: one register write per evaluation.
        // Decremented ONLY at loop iteration steps (`eval_for_each`) —
        // straight-line code is pre-paid by the compile-time cost DP,
        // so a loop-free walk never touches it again and the V1 hot
        // path keeps its exact cost profile (ADR-0103 Decision 3).
        let mut fuel: u64 = MAX_EVAL_COST;
        let (result, evaluation, _) =
            self.evaluate_fueled::<COUNT, ATTR, false>(ctx, hits, &mut fuel);
        (result, evaluation)
    }

    /// [`evaluate_attributed`](Self::evaluate_attributed) against a
    /// caller-owned fuel counter, so tests can pin fuel accounting
    /// exactness (consumed == loop iterations) and exhaustion.
    #[cfg(test)]
    pub(crate) fn evaluate_measuring_fuel(&self, ctx: &RouteContext<'_>) -> (PolicyResult, u64) {
        let mut fuel: u64 = MAX_EVAL_COST;
        let (result, _, _) = self.evaluate_fueled::<false, false, false>(ctx, None, &mut fuel);
        (result, MAX_EVAL_COST - fuel)
    }

    /// Pin one coherent set before spending fuel or counting hits.
    /// Dataset-free chains skip even the publication version loads.
    pub(crate) fn pin_datasets(&self) -> Option<PinnedDatasets> {
        if self.datasets.is_empty() {
            return None;
        }
        Some(crate::datasets::consistent(|publishing| {
            self.pin_datasets_at(publishing)
        }))
    }

    fn pin_datasets_at(&self, publishing: bool) -> PinnedDatasets {
        let mut pinned: PinnedDatasets = [const { None }; MAX_UNIT_DATASETS];
        for (slot, binding) in pinned.iter_mut().zip(&self.datasets) {
            *slot = Some(binding.handle.pin_at(publishing));
        }
        pinned
    }

    fn evaluate_fueled<const COUNT: bool, const ATTR: bool, const TERM: bool>(
        &self,
        ctx: &RouteContext<'_>,
        hits: Option<&PolicyHitCounters>,
        fuel: &mut u64,
    ) -> (PolicyResult, PolicyEvaluation, Option<&Term>) {
        let pinned_frame = self.pin_datasets();
        self.walk::<COUNT, ATTR, TERM>(
            ctx,
            hits,
            fuel,
            pinned_frame.as_ref().unwrap_or(&NO_DATASETS),
        )
    }

    fn walk<const COUNT: bool, const ATTR: bool, const TERM: bool>(
        &self,
        ctx: &RouteContext<'_>,
        hits: Option<&PolicyHitCounters>,
        fuel: &mut u64,
        pinned: &PinnedDatasets,
    ) -> (PolicyResult, PolicyEvaluation, Option<&Term>) {
        let mut accumulated = RouteModifications::default();
        for (policy_index, policy) in self.policies.iter().enumerate() {
            let policy_hits = if COUNT {
                // Counters are shaped for — and live on — the chain they
                // were built from (they are replaced together), so a set
                // shorter than the chain is a construction impossibility.
                // `get` rather than `[]` keeps that invariant a
                // stat-undercount rather than a daemon panic if a future
                // refactor ever breaks it on this production path.
                hits.and_then(|h| h.policies.get(policy_index).map(Vec::as_slice))
            } else {
                None
            };
            // Each member starts from the modifications the earlier members
            // staged, so its statements apply after theirs: a later scan or
            // removal cancels an earlier member's add, as within a policy.
            let seed = (!accumulated.is_empty()).then(|| std::mem::take(&mut accumulated));
            let seeded = seed.is_some();
            match self.evaluate_policy::<COUNT>(policy, ctx, policy_hits, fuel, pinned, seed) {
                PolicyDecision::Deny { term_index } => {
                    let matched_term = if TERM {
                        term_index.and_then(|index| policy.terms.get(index))
                    } else {
                        None
                    };
                    return (
                        PolicyResult::deny(),
                        PolicyEvaluation {
                            action: PolicyAction::Deny,
                            matched_policy: if ATTR { policy.name.clone() } else { None },
                            eval_error: None,
                        },
                        matched_term,
                    );
                }
                // The LAN-299 eval-error rail (ADR-0103 Decision 4):
                // uniform Deny, staged modifications discarded (the
                // accumulator drops here), operator-visible counter +
                // rate-limited WARN naming the failing policy/term.
                PolicyDecision::Error { kind, term_index } => {
                    // A failing Bind names its binding — for
                    // call-inlined binds (LAN-304) the qualified
                    // `fn.binding` name, so the WARN names both the
                    // function and the calling term. Error path only;
                    // the hot path never allocates here.
                    let term = policy.terms.get(term_index);
                    let term_label = term.map(|term| {
                        let name = term.name.as_deref().unwrap_or("<unnamed>");
                        match &term.action {
                            TermAction::Bind { name: bind, .. } => format!("{name} (let {bind})"),
                            _ => name.to_string(),
                        }
                    });
                    warn_eval_error(policy.name.as_deref(), term_label.as_deref(), kind);
                    let error = EvalError {
                        kind,
                        policy: policy.name.as_ref().map(ToString::to_string),
                        term: term_label,
                    };
                    if COUNT && let Some(hits) = hits {
                        hits.record_eval_error(&error);
                    }
                    return (
                        PolicyResult::deny(),
                        PolicyEvaluation {
                            action: PolicyAction::Deny,
                            matched_policy: if ATTR { policy.name.clone() } else { None },
                            eval_error: Some(error),
                        },
                        // The failing term decided; callers that want only a
                        // clean reject check `eval_error`.
                        if TERM { term } else { None },
                    );
                }
                // Unseeded (nothing staged before this member): merge as the
                // only contribution. A seeded member always returns
                // `PermitOwned`, so these arms never drop the seed.
                PolicyDecision::Permit(Some(mods)) if !mods.is_empty() => {
                    debug_assert!(!seeded, "a seeded member permits with owned mods");
                    accumulated.merge_applicable(mods.clone(), ctx);
                }
                PolicyDecision::Permit(_) => {
                    debug_assert!(!seeded, "a seeded member permits with owned mods");
                }
                // Seeded or owned: the member's result already includes the
                // earlier members' modifications.
                PolicyDecision::PermitOwned(mods) => accumulated = applicable(mods, ctx),
            }
            if let Some(error) = prepend_limit_error(policy, &accumulated) {
                if COUNT && let Some(hits) = hits {
                    hits.record_eval_error(&error);
                }
                return (
                    PolicyResult::deny(),
                    PolicyEvaluation {
                        action: PolicyAction::Deny,
                        matched_policy: if ATTR { policy.name.clone() } else { None },
                        eval_error: Some(error),
                    },
                    None,
                );
            }
        }
        // A nonempty chain that completes without rejection has no
        // terminal member. Retain one process-shared sentinel instead;
        // a genuinely empty chain remains inline / unattributed.
        let matched_policy = if ATTR && !self.policies.is_empty() {
            Some(crate::engine::chain_default_permit_label())
        } else {
            None
        };
        (
            PolicyResult {
                action: PolicyAction::Permit,
                modifications: accumulated,
            },
            PolicyEvaluation {
                action: PolicyAction::Permit,
                matched_policy,
                eval_error: None,
            },
            None,
        )
    }

    /// A zeroed per-term hit-counter grid shaped like this chain, for
    /// [`evaluate_recording_hits`](Self::evaluate_recording_hits).
    #[must_use]
    pub fn zero_term_hits(&self) -> Vec<Vec<u64>> {
        self.policies
            .iter()
            .map(|policy| vec![0; policy.terms.len()])
            .collect()
    }

    /// Evaluate recording per-term guard hits — the `rbgp policy test`
    /// backend (ADR-0096 Decision 6). Decision semantics are identical
    /// to [`evaluate_with_attribution`](Self::evaluate_with_attribution)
    /// (same walk, same merge rules; an evaluation error denies the
    /// route, LAN-299 — dry runs move no live counters and log no
    /// WARN); additionally `hits[p][t]` is
    /// incremented whenever policy `p`'s term `t`'s guard matches
    /// during the walk (`Continue` terms included; terms after the
    /// deciding term are not evaluated, mirroring first-match-wins).
    ///
    /// # Panics
    ///
    /// If `hits` is not shaped like `policies` (one counter per term).
    #[must_use]
    pub fn evaluate_recording_hits(
        &self,
        ctx: &RouteContext<'_>,
        hits: &mut [Vec<u64>],
    ) -> PolicyResult {
        // Scratch evaluated grid: this is a dry-run-only path, so the
        // per-call grid allocation is fine.
        let mut evaluated = self.zero_term_hits();
        self.evaluate_recording_coverage(ctx, &mut evaluated, hits)
    }

    /// [`evaluate_recording_hits`](Self::evaluate_recording_hits) that
    /// additionally records guard *evaluations*: `evaluated[p][t]`
    /// increments whenever the walk reaches policy `p`'s term `t`'s
    /// guard (matched or not), `matched[p][t]` whenever the guard
    /// matches. The two facts back `rbgp policy check --coverage`
    /// (LAN-323): a term that was never *evaluated* means earlier terms
    /// always decided; one that was evaluated but never *matched* means
    /// no fixture satisfied its guard. Decision semantics are identical.
    ///
    /// # Panics
    ///
    /// If either grid is not shaped like `policies` (one counter per
    /// term).
    #[must_use]
    pub fn evaluate_recording_coverage(
        &self,
        ctx: &RouteContext<'_>,
        evaluated: &mut [Vec<u64>],
        matched: &mut [Vec<u64>],
    ) -> PolicyResult {
        // LAN-305: pin dataset generations once, identically to the live walk.
        let pinned_frame = self.pin_datasets();
        self.evaluate_recording_coverage_in(
            ctx,
            Some((evaluated, matched)),
            pinned_frame.as_ref().unwrap_or(&NO_DATASETS),
        )
    }

    /// The dry-run decision of
    /// [`evaluate_recording_hits`](Self::evaluate_recording_hits) (no live
    /// counters, no evaluation-error WARN) without recording coverage,
    /// reading datasets from `frame`, pinned earlier by
    /// [`PinnedFrame::pin_all`] for this chain. Allocates nothing per call.
    #[must_use]
    pub fn evaluate_pinned(&self, ctx: &RouteContext<'_>, frame: &PinnedFrame) -> PolicyResult {
        self.evaluate_recording_coverage_in(ctx, None, frame.0.as_ref().unwrap_or(&NO_DATASETS))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one walk mirroring the live evaluator's term loop; splitting would decouple them"
    )]
    /// The dry-run walk. `grids` is `(evaluated, matched)`; `None` records
    /// nothing, with identical decisions.
    fn evaluate_recording_coverage_in(
        &self,
        ctx: &RouteContext<'_>,
        mut grids: Option<CoverageGrids<'_>>,
        pinned: &PinnedDatasets,
    ) -> PolicyResult {
        if let Some((evaluated, matched)) = &grids {
            assert_eq!(matched.len(), self.policies.len(), "hits shaped like chain");
            assert_eq!(
                evaluated.len(),
                self.policies.len(),
                "evaluated shaped like chain"
            );
            for ((policy, policy_evals), policy_hits) in self
                .policies
                .iter()
                .zip(evaluated.iter())
                .zip(matched.iter())
            {
                assert_eq!(policy_hits.len(), policy.terms.len());
                assert_eq!(policy_evals.len(), policy.terms.len());
            }
        }
        // LAN-303: dry runs are metered identically to the live walk.
        let mut fuel: u64 = MAX_EVAL_COST;
        let mut accumulated = RouteModifications::default();
        for (policy_index, policy) in self.policies.iter().enumerate() {
            // As in the live walk, each member starts from what the earlier
            // members staged.
            let mut continued: Option<RouteModifications> =
                (!accumulated.is_empty()).then(|| std::mem::take(&mut accumulated));
            // An honor tail reads the received communities plus the staged adds.
            let tail = honor_tail_context(policy, ctx, continued.as_ref());
            let tail_ctx = tail.as_deref().map(|communities| RouteContext {
                communities,
                ..*ctx
            });
            let ctx = tail_ctx.as_ref().unwrap_or(ctx);
            // `Some(None)` = permit with no deciding-term mods;
            // `None` after the loop = fell through to default_action.
            let mut permit_mods: Option<Option<RouteModifications>> = None;
            let mut denied = false;
            // LAN-302: same lazy `let` frame as the live walk.
            let mut locals: Option<LocalFrame> = None;
            for (term_index, term) in policy.terms.iter().enumerate() {
                if let Some((evaluated, _)) = &mut grids {
                    evaluated[policy_index][term_index] += 1;
                }
                let mut err = None;
                let matched = self.eval_expr(
                    &term.guard,
                    ctx,
                    locals_slice(locals.as_ref()),
                    pinned,
                    &mut err,
                );
                if err.is_some() {
                    // Compiler-bug rail in a guard: fail closed.
                    denied = true;
                    break;
                }
                if matched {
                    if let Some((_, hits)) = &mut grids {
                        hits[policy_index][term_index] += 1;
                    }
                    match term.action.view() {
                        TermActionView::Permit(mods) => {
                            match self.resolve_computed(
                                mods,
                                ctx,
                                locals_slice(locals.as_ref()),
                                continued.as_ref(),
                            ) {
                                Ok(resolved) => {
                                    permit_mods =
                                        Some(Some(resolved.unwrap_or_else(|| mods.clone())));
                                }
                                // Unresolvable computed operand: fail
                                // closed (same rule as the live walk).
                                Err(_) => denied = true,
                            }
                            break;
                        }
                        // Deny denies; stray loop control (confined
                        // to loop bodies by the typechecker) fails
                        // closed like the live walk — same disposition.
                        TermActionView::Deny
                        | TermActionView::Break
                        | TermActionView::ContinueLoop => {
                            denied = true;
                            break;
                        }
                        TermActionView::Continue(mods) => {
                            let Ok(resolved) = self.resolve_computed(
                                mods,
                                ctx,
                                locals_slice(locals.as_ref()),
                                continued.as_ref(),
                            ) else {
                                denied = true;
                                break;
                            };
                            let mods = resolved.unwrap_or_else(|| mods.clone());
                            if charge_merge(&mut fuel, continued.as_ref(), &mods).is_err() {
                                denied = true;
                                break;
                            }
                            continued
                                .get_or_insert_with(RouteModifications::default)
                                .merge_applicable(mods, ctx);
                        }
                        // LAN-302: eager `let`, identical to the live
                        // walk — an uncomputable value is bound as its
                        // state (LAN-2790); a compiler-bug rail fails
                        // closed.
                        TermActionView::Bind {
                            slot,
                            name: _name,
                            expr,
                        } => {
                            if exec_bind(slot, expr, ctx, &mut locals).is_err() {
                                denied = true;
                                break;
                            }
                        }
                        // LAN-303: loops run identically to the live
                        // walk (same eval_for_each), errors fail
                        // closed. Body terms are outside the counter
                        // grid — the loop's own term counted above.
                        TermActionView::ForEach(node) => {
                            let Ok(outcome) = self.eval_for_each(
                                node,
                                ctx,
                                &mut locals,
                                &mut continued,
                                &mut fuel,
                                pinned,
                            ) else {
                                denied = true;
                                break;
                            };
                            match outcome.flow {
                                LoopFlow::Completed => {}
                                LoopFlow::Permit(mods, _) => {
                                    permit_mods = Some(Some(mods));
                                    break;
                                }
                                LoopFlow::Deny => {
                                    denied = true;
                                    break;
                                }
                            }
                        }
                        TermActionView::CommunityVar {
                            add,
                            slot,
                            name: _name,
                        } => {
                            if exec_community_var(
                                add,
                                slot,
                                locals.as_ref(),
                                &mut continued,
                                &mut fuel,
                            )
                            .is_err()
                            {
                                denied = true;
                                break;
                            }
                        }
                        TermActionView::RemoveLargeCommunityAdmin { global_admin } => {
                            // Over the wire bound or out of fuel: fail
                            // closed, as the live walk does.
                            if !matches!(
                                exec_remove_large_community_admin(
                                    global_admin,
                                    ctx,
                                    &mut continued,
                                    &mut fuel,
                                ),
                                Ok(true)
                            ) {
                                denied = true;
                                break;
                            }
                        }
                        TermActionView::RemoveAllCommunities { attributes } => {
                            if !matches!(
                                exec_remove_all_communities(
                                    attributes,
                                    ctx,
                                    &mut continued,
                                    &mut fuel,
                                ),
                                Ok(true)
                            ) {
                                denied = true;
                                break;
                            }
                        }
                        TermActionView::RemoveCommunitiesInSet {
                            attribute,
                            set,
                            negate,
                        } => {
                            #[cfg(test)]
                            record_removal_staged_probes(set, attribute, continued.as_ref());
                            if !matches!(
                                self.removal_set(set, pinned).and_then(|set| {
                                    exec_remove_communities_in_set(
                                        attribute,
                                        set,
                                        negate,
                                        ctx,
                                        &mut continued,
                                        &mut fuel,
                                    )
                                }),
                                Ok(true)
                            ) {
                                denied = true;
                                break;
                            }
                        }
                    }
                }
            }
            if permit_mods.is_none() && !denied {
                #[cfg(test)]
                CORPUS_TRACE.with(|trace| {
                    if let Some(trace) = trace.borrow_mut().as_mut() {
                        trace.default_actions.insert(policy_index);
                    }
                });
                match policy.default_action {
                    PolicyAction::Permit => permit_mods = Some(None),
                    PolicyAction::Deny => denied = true,
                }
            }
            if denied {
                return PolicyResult::deny();
            }
            let mut merged = continued.unwrap_or_default();
            if let Some(Some(mods)) = permit_mods {
                if charge_merge(&mut fuel, Some(&merged), &mods).is_err() {
                    return PolicyResult::deny();
                }
                merged.merge_applicable(mods, ctx);
            }
            accumulated = applicable(merged, ctx);
            // The live walk's defence-in-depth prepend cap, at the member
            // that crosses it, so later members count no hits.
            if accumulated.prepend_len() > crate::engine::MAX_PREPEND_ASNS {
                return PolicyResult::deny();
            }
        }
        PolicyResult {
            action: PolicyAction::Permit,
            modifications: accumulated,
        }
    }

    /// First-match-wins term walk; the policy's default action decides
    /// on fallthrough. [`TermAction::Continue`] terms are the one
    /// exception to first-match-wins: a matched Continue applies its
    /// modifications policy-locally and the walk keeps going; the
    /// eventual Permit merges them (the deciding term's own
    /// modifications winning scalar conflicts, mirroring chain-level
    /// merge), while a Deny — matched term or default — discards them.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per term action; splitting would scatter the walk semantics"
    )]
    fn evaluate_policy<'a, const COUNT: bool>(
        &self,
        policy: &'a CompiledPolicy,
        ctx: &RouteContext<'_>,
        hits: Option<&[AtomicU64]>,
        fuel: &mut u64,
        pinned: &PinnedDatasets,
        seed: Option<RouteModifications>,
    ) -> PolicyDecision<'a> {
        let mut continued: Option<RouteModifications> = seed;
        // An honor tail reads the received communities plus the staged adds.
        let tail = honor_tail_context(policy, ctx, continued.as_ref());
        let tail_ctx = tail.as_deref().map(|communities| RouteContext {
            communities,
            ..*ctx
        });
        let ctx = tail_ctx.as_ref().unwrap_or(ctx);
        // LAN-302: the `let`-binding register file, materialized (one
        // stack zeroing, no heap) only when the walk reaches a Bind
        // term — binding-free policies never touch it.
        let mut locals: Option<LocalFrame> = None;
        for (term_index, term) in policy.terms.iter().enumerate() {
            let mut err = None;
            let matched = self.eval_expr(
                &term.guard,
                ctx,
                locals_slice(locals.as_ref()),
                pinned,
                &mut err,
            );
            if let Some(kind) = err {
                // Compiler-bug rail in a guard: terminal for the route
                // regardless of the guard's boolean outcome.
                return PolicyDecision::Error { kind, term_index };
            }
            if matched {
                if COUNT && let Some(hits) = hits {
                    // Same shape invariant as the per-policy slice: a
                    // term row shorter than the policy is impossible by
                    // construction, but `get` degrades to a skipped
                    // increment instead of a panic if it ever isn't.
                    if let Some(counter) = hits.get(term_index) {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                }
                match term.action.view() {
                    TermActionView::Permit(mods) => {
                        // LAN-296/LAN-299: fold computed operands
                        // (prepend, set values) into literal fields
                        // before the modifications leave the
                        // evaluator; an unresolvable operand fails the
                        // route closed on the eval-error rail.
                        let resolved = match self.resolve_computed(
                            mods,
                            ctx,
                            locals_slice(locals.as_ref()),
                            continued.as_ref(),
                        ) {
                            Ok(resolved) => resolved,
                            Err(kind) => return PolicyDecision::Error { kind, term_index },
                        };
                        return match (continued, resolved) {
                            (Some(mut acc), resolved) => {
                                let mods = resolved.unwrap_or_else(|| mods.clone());
                                if let Err(kind) = charge_merge(fuel, Some(&acc), &mods) {
                                    return PolicyDecision::Error { kind, term_index };
                                }
                                acc.merge_applicable(mods, ctx);
                                PolicyDecision::PermitOwned(acc)
                            }
                            (None, Some(owned)) => PolicyDecision::PermitOwned(owned),
                            // The hot path: no Continue terms, nothing
                            // computed — borrow as before.
                            (None, None) => PolicyDecision::Permit(Some(mods)),
                        };
                    }
                    TermActionView::Deny => {
                        return PolicyDecision::Deny {
                            term_index: Some(term_index),
                        };
                    }
                    TermActionView::Continue(mods) => {
                        let resolved = match self.resolve_computed(
                            mods,
                            ctx,
                            locals_slice(locals.as_ref()),
                            continued.as_ref(),
                        ) {
                            Ok(resolved) => resolved,
                            Err(kind) => return PolicyDecision::Error { kind, term_index },
                        };
                        let mods = resolved.unwrap_or_else(|| mods.clone());
                        if let Err(kind) = charge_merge(fuel, continued.as_ref(), &mods) {
                            return PolicyDecision::Error { kind, term_index };
                        }
                        continued
                            .get_or_insert_with(RouteModifications::default)
                            .merge_applicable(mods, ctx);
                    }
                    // LAN-302: eager `let` — evaluate the initializer
                    // (against the frame as written so far; earlier
                    // bindings are readable), write the slot, keep
                    // walking. A value that cannot be computed is bound
                    // as its state (LAN-2790): a condition reading it is
                    // false and an action needing it denies. Only a
                    // compiler-bug rail is terminal here.
                    TermActionView::Bind {
                        slot,
                        name: _name,
                        expr,
                    } => {
                        if let Err(kind) = exec_bind(slot, expr, ctx, &mut locals) {
                            return PolicyDecision::Error { kind, term_index };
                        }
                    }
                    // LAN-303: a bounded loop. A body verdict decides
                    // the policy; otherwise the walk continues after
                    // it. Any error (fuel, iteration cap, body
                    // evaluation) is terminal on the uniform rail,
                    // attributed to the loop's term.
                    TermActionView::ForEach(node) => {
                        match self.eval_for_each(
                            node,
                            ctx,
                            &mut locals,
                            &mut continued,
                            fuel,
                            pinned,
                        ) {
                            Ok(outcome) => match outcome.flow {
                                LoopFlow::Completed => {}
                                LoopFlow::Permit(mods, _) => {
                                    return match continued {
                                        Some(mut acc) => {
                                            if let Err(kind) = charge_merge(fuel, Some(&acc), &mods)
                                            {
                                                return PolicyDecision::Error { kind, term_index };
                                            }
                                            acc.merge_applicable(mods, ctx);
                                            PolicyDecision::PermitOwned(acc)
                                        }
                                        None => PolicyDecision::PermitOwned(mods),
                                    };
                                }
                                LoopFlow::Deny => {
                                    return PolicyDecision::Deny {
                                        term_index: Some(term_index),
                                    };
                                }
                            },
                            Err((kind, _)) => return PolicyDecision::Error { kind, term_index },
                        }
                    }
                    // Loop control at policy level is confined to loop
                    // bodies by the typechecker; fail closed on the
                    // compiler-bug rail rather than misinterpret it.
                    TermActionView::Break | TermActionView::ContinueLoop => {
                        return PolicyDecision::Error {
                            kind: EvalErrorKind::StrayLoopControl,
                            term_index,
                        };
                    }
                    // LAN-303: stage the binding's value as a standard
                    // community add/remove; accumulates like Continue.
                    TermActionView::CommunityVar {
                        add,
                        slot,
                        name: _name,
                    } => {
                        if let Err(kind) =
                            exec_community_var(add, slot, locals.as_ref(), &mut continued, fuel)
                        {
                            return PolicyDecision::Error { kind, term_index };
                        }
                    }
                    TermActionView::RemoveLargeCommunityAdmin { global_admin } => {
                        match exec_remove_large_community_admin(
                            global_admin,
                            ctx,
                            &mut continued,
                            fuel,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                return PolicyDecision::Deny {
                                    term_index: Some(term_index),
                                };
                            }
                            Err(kind) => return PolicyDecision::Error { kind, term_index },
                        }
                    }
                    TermActionView::RemoveAllCommunities { attributes } => {
                        match exec_remove_all_communities(attributes, ctx, &mut continued, fuel) {
                            Ok(true) => {}
                            Ok(false) => {
                                return PolicyDecision::Deny {
                                    term_index: Some(term_index),
                                };
                            }
                            Err(kind) => return PolicyDecision::Error { kind, term_index },
                        }
                    }
                    TermActionView::RemoveCommunitiesInSet {
                        attribute,
                        set,
                        negate,
                    } => {
                        match self.removal_set(set, pinned).and_then(|set| {
                            exec_remove_communities_in_set(
                                attribute,
                                set,
                                negate,
                                ctx,
                                &mut continued,
                                fuel,
                            )
                        }) {
                            Ok(true) => {}
                            Ok(false) => {
                                return PolicyDecision::Deny {
                                    term_index: Some(term_index),
                                };
                            }
                            Err(kind) => return PolicyDecision::Error { kind, term_index },
                        }
                    }
                }
            }
        }
        match (policy.default_action, continued) {
            (PolicyAction::Permit, Some(acc)) => PolicyDecision::PermitOwned(acc),
            (PolicyAction::Permit, None) => PolicyDecision::Permit(None),
            (PolicyAction::Deny, _) => PolicyDecision::Deny { term_index: None },
        }
    }

    /// Evaluate one compiled `for` loop (LAN-303): bind each source
    /// element into the loop variable's frame slot and walk the body
    /// terms per iteration, with the enclosing policy's `continued`
    /// accumulator and `let` frame — a body verdict decides the whole
    /// policy, staged body modifications accumulate policy-locally,
    /// `break`/`continue` are loop-local control.
    ///
    /// Metering (ADR-0103 Decision 3): every iteration decrements
    /// `fuel` by exactly one (the back-edge charge — body straight-line
    /// cost is pre-paid by the compile-time DP) and counts against the
    /// hard per-loop cap [`MAX_LOOP_ITERATIONS`]; exhausting either
    /// fails closed. The iterated collection is the arrived route
    /// (conditions and loop sources never read staged modifications back —
    /// Decision 2; only a community scan consults the staged adds it
    /// cancels), so a body `add community` cannot extend its own
    /// iteration source.
    ///
    /// `Err` carries the iteration index at which evaluation failed,
    /// for explain rendering; the live walk uses only the kind.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per body term action; splitting would scatter the loop semantics"
    )]
    pub(crate) fn eval_for_each(
        &self,
        node: &ForEachNode,
        ctx: &RouteContext<'_>,
        locals: &mut Option<LocalFrame>,
        continued: &mut Option<RouteModifications>,
        fuel: &mut u64,
        pinned: &PinnedDatasets,
    ) -> Result<LoopOutcome, (EvalErrorKind, u32)> {
        let elements: ElementIter<'_> = match node.source {
            LoopSource::Communities => ElementIter::Slice(ctx.communities.iter()),
            LoopSource::AsPath => match ctx.as_path {
                // Wire order, prepend duplicates and AS_SET members
                // included (`AsPath::asns`); an absent path iterates
                // zero times, like an empty one.
                Some(path) => ElementIter::Path(Box::new(path.asns())),
                None => ElementIter::Slice([].iter()),
            },
            LoopSource::AsnSet(id) => {
                // Canonical (sorted, deduplicated) member order — the
                // interned representation — so iteration order is
                // deterministic across compiles and insertion orders.
                ElementIter::Slice(self.asn_sets[id.0 as usize].asns().iter())
            }
        };
        let mut iterations: u32 = 0;
        for element in elements {
            // Cap-then-error: the 4097th element is an evaluation
            // error, never a silent truncation (fail closed).
            if iterations == MAX_LOOP_ITERATIONS {
                return Err((EvalErrorKind::LoopLimitExceeded, iterations));
            }
            // The back-edge fuel charge: exactly one per iteration.
            *fuel = fuel
                .checked_sub(1)
                .ok_or((EvalErrorKind::FuelExhausted, iterations))?;
            iterations += 1;
            // The loop variable is a fresh immutable binding per
            // iteration (the LAN-302 slot model).
            locals.get_or_insert(EMPTY_LOCAL_FRAME)[usize::from(node.slot)] = Ok(element);
            let mut continue_iter = false;
            for term in &node.body {
                let mut err = None;
                let matched = self.eval_expr(
                    &term.guard,
                    ctx,
                    locals_slice(locals.as_ref()),
                    pinned,
                    &mut err,
                );
                if let Some(kind) = err {
                    return Err((kind, iterations - 1));
                }
                if !matched {
                    continue;
                }
                #[cfg(test)]
                CORPUS_TRACE.with(|trace| {
                    if let Some(trace) = trace.borrow_mut().as_mut() {
                        trace.loop_terms.insert(std::ptr::from_ref(term).addr());
                    }
                });
                match &term.action {
                    TermAction::Permit(mods) | TermAction::Done(mods) => {
                        let resolved = self
                            .resolve_computed(
                                mods,
                                ctx,
                                locals_slice(locals.as_ref()),
                                continued.as_ref(),
                            )
                            .map_err(|kind| (kind, iterations - 1))?;
                        return Ok(LoopOutcome {
                            iterations,
                            decided_at: Some(iterations - 1),
                            flow: LoopFlow::Permit(
                                resolved.unwrap_or_else(|| mods.clone()),
                                matches!(term.action, TermAction::Done(_)),
                            ),
                        });
                    }
                    TermAction::Deny => {
                        return Ok(LoopOutcome {
                            iterations,
                            decided_at: Some(iterations - 1),
                            flow: LoopFlow::Deny,
                        });
                    }
                    TermAction::Continue(mods) => {
                        let resolved = self
                            .resolve_computed(
                                mods,
                                ctx,
                                locals_slice(locals.as_ref()),
                                continued.as_ref(),
                            )
                            .map_err(|kind| (kind, iterations - 1))?;
                        let mods = resolved.unwrap_or_else(|| mods.clone());
                        charge_merge(fuel, continued.as_ref(), &mods)
                            .map_err(|kind| (kind, iterations - 1))?;
                        continued
                            .get_or_insert_with(RouteModifications::default)
                            .merge_applicable(mods, ctx);
                    }
                    TermAction::Bind { slot, expr, .. } => {
                        exec_bind(*slot, expr, ctx, locals)
                            .map_err(|kind| (kind, iterations - 1))?;
                    }
                    TermAction::CommunityVar { add, slot, .. } => {
                        exec_community_var(*add, *slot, locals.as_ref(), continued, fuel)
                            .map_err(|kind| (kind, iterations - 1))?;
                    }
                    TermAction::RemoveLargeCommunityAdmin { global_admin } => {
                        if !exec_remove_large_community_admin(*global_admin, ctx, continued, fuel)
                            .map_err(|kind| (kind, iterations - 1))?
                        {
                            return Ok(LoopOutcome {
                                iterations,
                                decided_at: Some(iterations - 1),
                                flow: LoopFlow::Deny,
                            });
                        }
                    }
                    TermAction::RemoveAllCommunities { attributes } => {
                        if !exec_remove_all_communities(*attributes, ctx, continued, fuel)
                            .map_err(|kind| (kind, iterations - 1))?
                        {
                            return Ok(LoopOutcome {
                                iterations,
                                decided_at: Some(iterations - 1),
                                flow: LoopFlow::Deny,
                            });
                        }
                    }
                    TermAction::RemoveCommunitiesInSet {
                        attribute,
                        set,
                        negate,
                    } => {
                        #[cfg(test)]
                        record_removal_staged_probes(*set, *attribute, continued.as_ref());
                        if !self
                            .removal_set(*set, pinned)
                            .and_then(|set| {
                                exec_remove_communities_in_set(
                                    *attribute, set, *negate, ctx, continued, fuel,
                                )
                            })
                            .map_err(|kind| (kind, iterations - 1))?
                        {
                            return Ok(LoopOutcome {
                                iterations,
                                decided_at: Some(iterations - 1),
                                flow: LoopFlow::Deny,
                            });
                        }
                    }
                    // `break` exits the innermost loop: the enclosing
                    // walk continues after it.
                    TermAction::Break => {
                        return Ok(LoopOutcome {
                            iterations,
                            decided_at: None,
                            flow: LoopFlow::Completed,
                        });
                    }
                    // `continue` skips the rest of this iteration.
                    TermAction::ContinueLoop => {
                        continue_iter = true;
                    }
                    // Nested loop: verdicts and errors propagate; a
                    // completed (or broken) inner loop resumes this
                    // body.
                    TermAction::ForEach(inner) => {
                        let outcome = self
                            .eval_for_each(inner, ctx, locals, continued, fuel, pinned)
                            .map_err(|(kind, _)| (kind, iterations - 1))?;
                        match outcome.flow {
                            LoopFlow::Completed => {}
                            flow @ (LoopFlow::Permit(..) | LoopFlow::Deny) => {
                                return Ok(LoopOutcome {
                                    iterations,
                                    decided_at: Some(iterations - 1),
                                    flow,
                                });
                            }
                        }
                    }
                }
                if continue_iter {
                    break;
                }
            }
        }
        Ok(LoopOutcome {
            iterations,
            decided_at: None,
            flow: LoopFlow::Completed,
        })
    }

    /// Resolve a matched term's computed operands — the LAN-296
    /// prepend operand and the LAN-299 computed `set` values — against
    /// the evaluation context, at action-execution time.
    ///
    /// - `Ok(None)` — nothing computed (the hot path; no clone).
    /// - `Ok(Some(owned))` — a clone with every operand folded into
    ///   its literal field, so downstream consumers (merge, apply,
    ///   memoization, API surfaces) only ever see concrete values.
    /// - `Err(kind)` — an operand is unresolvable (an absent context
    ///   value): the caller fails the
    ///   route **closed** on the eval-error rail (uniform Deny +
    ///   counter + rate-limited WARN + explain error trace, ADR-0103
    ///   Decision 4). ASN 0 is never prepended (RFC 7607).
    ///
    /// A computed prepend operand resolves sequentially, against the path
    /// with the prepends `staged` before this term (earlier terms and chain
    /// members) and earlier in this term already applied
    /// ([`PrependAs::resolve_after`]).
    pub(crate) fn resolve_computed(
        &self,
        mods: &RouteModifications,
        ctx: &RouteContext<'_>,
        locals: &[LocalSlot],
        staged: Option<&RouteModifications>,
    ) -> Result<Option<RouteModifications>, EvalErrorKind> {
        let computed_prepend = |prepend: &AsPathPrepend| match prepend.asn {
            PrependAsn::Computed(operand) => Some(operand),
            PrependAsn::Asn(_) => None,
        };
        if !mods
            .as_path_prepend
            .iter()
            .any(|p| computed_prepend(p).is_some())
            && mods.set_local_pref_computed.is_none()
            && mods.set_med_computed.is_none()
        {
            return Ok(None);
        }
        let mut resolved = mods.clone();
        // The ASNs the prepends so far placed leftmost and first; staged
        // prepends are already resolved.
        let placed = |prepend: &AsPathPrepend| match prepend.asn {
            PrependAsn::Asn(asn) if prepend.count > 0 => Some(asn),
            _ => None,
        };
        let staged = staged.map_or(&[][..], |mods| mods.as_path_prepend.as_slice());
        let mut leftmost = staged.iter().rev().find_map(placed);
        let mut earliest = staged.iter().find_map(placed);
        for prepend in &mut resolved.as_path_prepend {
            if let Some(operand) = computed_prepend(prepend) {
                let asn = operand
                    .resolve_after(self.local_asn, ctx, leftmost, earliest)
                    .ok_or(EvalErrorKind::AbsentPrependOperand(operand))?;
                prepend.asn = PrependAsn::Asn(asn);
            }
            if let Some(asn) = placed(prepend) {
                leftmost = Some(asn);
                earliest = earliest.or(Some(asn));
            }
        }
        if let Some(expr) = &mods.set_local_pref_computed {
            resolved.set_local_pref = Some(eval_value(expr, ctx, locals)?);
            resolved.set_local_pref_computed = None;
        }
        if let Some(expr) = &mods.set_med_computed {
            resolved.set_med = Some(eval_value(expr, ctx, locals)?);
            resolved.set_med_computed = None;
        }
        Ok(Some(resolved))
    }

    /// Evaluate a single guard against this chain's set tables — the
    /// explain walk's window into the live matcher, so explain and
    /// evaluation cannot disagree about whether a guard fires (the
    /// same discipline as the legacy walk sharing
    /// `PolicyStatement::matches`). `Err` only for a compiler-bug rail —
    /// a condition never fails (LAN-2790): a value that cannot be
    /// computed makes its comparison false — and explain renders the
    /// same.
    /// `locals` is the caller's `let` frame (LAN-302): the explain
    /// trace walk re-derives bindings term by term and passes its own
    /// frame here, so guard evaluation stays shared. `pinned` is the
    /// caller's dataset pin frame (LAN-305): explain pins once per
    /// trace walk — [`pin_datasets`](Self::pin_datasets) — so its
    /// probes see one generation, exactly like the live walk.
    pub(crate) fn guard_matches(
        &self,
        expr: &MatchExpr,
        ctx: &RouteContext<'_>,
        locals: &[LocalSlot],
        pinned: &PinnedDatasets,
    ) -> Result<bool, EvalErrorKind> {
        let mut err = None;
        let matched = self.eval_expr(expr, ctx, locals, pinned, &mut err);
        match err {
            Some(kind) => Err(kind),
            None => Ok(matched),
        }
    }

    /// Evaluate one guard node. Pure and allocation-free; set/regex
    /// ids index this chain's tables directly (out-of-range ids are a
    /// compiler bug, not reachable from operator input). Evaluation is
    /// flat: rpol `apply` is inlined into the guard tree at lower time
    /// (never a runtime call into another policy), and the tree's depth
    /// is capped by the frontend (`MAX_EXPR_DEPTH` at parse,
    /// `MAX_APPLY_DEPTH`/`MAX_APPLY_EXPANSION` at typecheck — LAN-184 /
    /// LAN-290), so this recursion is statically bounded. An `if` path
    /// joins its conditions in one flat `And` per term, so an `else if`
    /// chain adds no depth and each nested `if` at most its own guard's.
    ///
    /// `err` is the eval-error slot for compiler-bug rails only (an
    /// unbound frame, an unpinned dataset): it is set (first error wins)
    /// and the node yields `false`; callers treat a set slot as terminal
    /// for the route. A value that cannot be computed is not an error
    /// here — its comparison is false (LAN-2790) — so `&&`, `||` and `!`
    /// combine plain booleans and evaluation order never decides.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per MatchExpr node; splitting would scatter the evaluation table"
    )]
    fn eval_expr(
        &self,
        expr: &MatchExpr,
        ctx: &RouteContext<'_>,
        locals: &[LocalSlot],
        pinned: &PinnedDatasets,
        err: &mut Option<EvalErrorKind>,
    ) -> bool {
        #[cfg(test)]
        CORPUS_TRACE.with(|trace| {
            if let Some(trace) = trace.borrow_mut().as_mut() {
                trace.guards.insert(std::ptr::from_ref(expr).addr());
            }
        });
        match expr {
            MatchExpr::True => true,
            MatchExpr::And(children) => children
                .iter()
                .all(|child| self.eval_expr(child, ctx, locals, pinned, err)),
            MatchExpr::Or(children) => children
                .iter()
                .any(|child| self.eval_expr(child, ctx, locals, pinned, err)),
            MatchExpr::Not(inner) => !self.eval_expr(inner, ctx, locals, pinned, err),
            // LAN-305: probe the snapshot pinned at walk start — the
            // same indexed structures as the `*InSet` nodes, at the
            // same cost. An unpinned slot or kind mismatch is the
            // fail-closed compiler-bug rail.
            MatchExpr::InDataset { probe, id } => {
                let Some(snapshot) = pinned.get(id.0 as usize).and_then(Option::as_ref) else {
                    err.get_or_insert(EvalErrorKind::DatasetUnpinned);
                    return false;
                };
                match (probe, &snapshot.data) {
                    (DatasetProbe::Address(field), DatasetData::Prefix(set)) => {
                        field.matches(ctx, set)
                    }
                    (DatasetProbe::Prefix, DatasetData::Prefix(set)) => {
                        ctx.prefix.is_some_and(|candidate| set.matches(candidate))
                    }
                    (DatasetProbe::AsPath(field), DatasetData::Asn(set)) => {
                        field.read(ctx).is_some_and(|value| set.contains(value))
                    }
                    (DatasetProbe::OriginAs, DatasetData::Asn(set)) => {
                        ctx.origin_asn.is_some_and(|origin| set.contains(origin))
                    }
                    (DatasetProbe::PeerAs, DatasetData::Asn(set)) => {
                        ctx.peer_asn.is_some_and(|asn| set.contains(asn))
                    }
                    (DatasetProbe::Community, DatasetData::Community(set)) => set.matches(ctx),
                    (DatasetProbe::CommunityKind(kind), DatasetData::Community(set)) => {
                        set.matches_kind(ctx, *kind)
                    }
                    (DatasetProbe::LocalAsn { slot, .. }, DatasetData::Asn(set)) => {
                        local_probe(locals, *slot, err, |value| {
                            #[cfg(test)]
                            CORPUS_TRACE.with(|trace| {
                                if let Some(trace) = trace.borrow_mut().as_mut() {
                                    trace.dataset_asn_probes.push((*id, value));
                                }
                            });
                            set.contains(value)
                        })
                    }
                    (DatasetProbe::LocalCommunity { slot, .. }, DatasetData::Community(set)) => {
                        local_probe(locals, *slot, err, |value| {
                            #[cfg(test)]
                            CORPUS_TRACE.with(|trace| {
                                if let Some(trace) = trace.borrow_mut().as_mut() {
                                    trace.dataset_community_probes.push((*id, value));
                                }
                            });
                            set.contains_standard(value)
                        })
                    }
                    (DatasetProbe::ConstAsn(value), DatasetData::Asn(set)) => {
                        #[cfg(test)]
                        CORPUS_TRACE.with(|trace| {
                            if let Some(trace) = trace.borrow_mut().as_mut() {
                                trace.dataset_asn_probes.push((*id, *value));
                            }
                        });
                        set.contains(*value)
                    }
                    (DatasetProbe::ConstCommunity(value), DatasetData::Community(set)) => {
                        #[cfg(test)]
                        CORPUS_TRACE.with(|trace| {
                            if let Some(trace) = trace.borrow_mut().as_mut() {
                                trace.dataset_community_probes.push((*id, *value));
                            }
                        });
                        set.contains_standard(*value)
                    }
                    // Kind mismatch: unreachable through the compiler
                    // (typecheck pins probe/kind agreement); fail
                    // closed rather than misread the data.
                    _ => {
                        err.get_or_insert(EvalErrorKind::DatasetUnpinned);
                        false
                    }
                }
            }
            // LAN-2790: a condition never fails. An operand that is
            // missing or cannot be computed makes the comparison false,
            // exactly like the plain scalar nodes, so `&&`, `||` and `!`
            // combine plain values in any order. Only a fail-closed kind
            // (a compiler-bug rail) sets the error slot, from either
            // operand.
            MatchExpr::ValueCmp(node) => {
                match both(
                    eval_value(&node.lhs, ctx, locals),
                    eval_value(&node.rhs, ctx, locals),
                ) {
                    Ok((lhs, rhs)) => match node.op {
                        ValueCmpOp::Eq => lhs == rhs,
                        ValueCmpOp::Ne => lhs != rhs,
                        ValueCmpOp::Ge => lhs >= rhs,
                        ValueCmpOp::Le => lhs <= rhs,
                    },
                    Err(kind) => {
                        if kind.fails_closed() {
                            err.get_or_insert(kind);
                        }
                        false
                    }
                }
            }
            // LAN-303: one frame load + one hash probe. A missing
            // frame is the fail-closed compiler-bug rail, like every
            // `Local` read.
            MatchExpr::LocalInAsnSet { slot, set, .. } => {
                local_probe(locals, *slot, err, |value| {
                    #[cfg(test)]
                    CORPUS_TRACE.with(|trace| {
                        if let Some(trace) = trace.borrow_mut().as_mut() {
                            trace.local_asn_probes.push((*set, value));
                        }
                    });
                    self.asn_sets[set.0 as usize].contains(value)
                })
            }
            // LAN-303: probe the community set's standard partition by
            // raw u32 value (large/ext members are not u32-comparable
            // and never match a binding).
            MatchExpr::LocalInCommunitySet { slot, set, .. } => {
                local_probe(locals, *slot, err, |value| {
                    #[cfg(test)]
                    CORPUS_TRACE.with(|trace| {
                        if let Some(trace) = trace.borrow_mut().as_mut() {
                            trace.local_community_probes.push((*set, value));
                        }
                    });
                    self.community_sets[set.0 as usize].contains_standard(value)
                })
            }
            MatchExpr::PrefixEq { prefix, ge, le } => ctx
                .prefix
                .is_some_and(|candidate| prefix_entry_matches(*prefix, *ge, *le, candidate)),
            // `!=` mirrors `==`: a prefixless route (BGP-LS / RTC NLRIs)
            // matches neither, so require the prefix present before
            // testing non-containment.
            MatchExpr::PrefixNe { prefix, ge, le } => ctx
                .prefix
                .is_some_and(|candidate| !prefix_entry_matches(*prefix, *ge, *le, candidate)),
            MatchExpr::AddressInSet(field, id) => {
                field.matches(ctx, &self.prefix_sets[id.0 as usize])
            }
            MatchExpr::PrefixInSet(id) => ctx
                .prefix
                .is_some_and(|candidate| self.prefix_sets[id.0 as usize].matches(candidate)),
            MatchExpr::CommunityContains(cm) => cm.matches_route_communities(ctx),
            MatchExpr::CommunityInSet(id) => self.community_sets[id.0 as usize].matches(ctx),
            MatchExpr::CommunityKindInSet(id, kind) => {
                self.community_sets[id.0 as usize].matches_kind(ctx, *kind)
            }
            MatchExpr::AsPathMatchesSet(id) => {
                self.as_path_sets[id.0 as usize].is_match(ctx.as_path_str)
            }
            MatchExpr::AsPathMatches(id) => {
                self.as_path_regexes[id.0 as usize].is_match(ctx.as_path_str)
            }
            MatchExpr::AsPathLen(cmp) => cmp_len(*cmp, ctx.as_path_len),
            MatchExpr::OriginAsEq(asn) => ctx.origin_asn == Some(*asn),
            // `!=` mirrors `==`: an absent origin (empty or AS_SET-only
            // path) matches neither, so require it present first.
            MatchExpr::OriginAsNe(asn) => ctx.origin_asn.is_some_and(|origin| origin != *asn),
            MatchExpr::AsPathInSet(field, id) => field
                .read(ctx)
                .is_some_and(|value| self.asn_sets[id.0 as usize].contains(value)),
            MatchExpr::OriginAsInSet(id) => ctx
                .origin_asn
                .is_some_and(|origin| self.asn_sets[id.0 as usize].contains(origin)),
            MatchExpr::PeerAsInSet(id) => ctx
                .peer_asn
                .is_some_and(|asn| self.asn_sets[id.0 as usize].contains(asn)),
            MatchExpr::LocalPref(cmp) => {
                cmp_value(*cmp, ctx.local_pref.unwrap_or(IMPLICIT_LOCAL_PREF))
            }
            MatchExpr::Med(cmp) => cmp_value(*cmp, ctx.med.unwrap_or(IMPLICIT_MED)),
            MatchExpr::NextHopEq(next_hop) => ctx.next_hop == Some(*next_hop),
            // `!=` mirrors `==`: an absent next-hop matches neither, so
            // require the attribute to be present before comparing.
            MatchExpr::NextHopNe(next_hop) => ctx.next_hop.is_some_and(|nh| nh != *next_hop),
            // Strict next-hop: both sides must be known; two unknowns
            // are not a match.
            MatchExpr::NextHopEqPeer => match (ctx.next_hop, ctx.peer_address) {
                (Some(next_hop), Some(peer)) => next_hop == peer,
                _ => false,
            },
            // Strict next-hop `!=`: like `==`, both sides must be known;
            // an absent next-hop or peer never matches.
            MatchExpr::NextHopNePeer => match (ctx.next_hop, ctx.peer_address) {
                (Some(next_hop), Some(peer)) => next_hop != peer,
                _ => false,
            },
            MatchExpr::NeighborIn(set) => {
                set.matches(ctx.peer_address, ctx.peer_asn, ctx.peer_group)
            }
            // `!=` mirrors `==`: an absent peer field matches neither.
            MatchExpr::NeighborNe(set) => {
                set.matches_ne(ctx.peer_address, ctx.peer_asn, ctx.peer_group)
            }
            MatchExpr::RouteTypeIs(route_type) => ctx.route_type == Some(*route_type),
            // `!=` mirrors `==`: an absent route-type matches neither.
            MatchExpr::RouteTypeNe(route_type) => ctx.route_type.is_some_and(|t| t != *route_type),
            MatchExpr::EvpnRouteTypeIs(evpn_type) => ctx.evpn_route_type == Some(*evpn_type),
            // `!=` mirrors `==`: a non-EVPN route (absent
            // evpn-route-type) matches neither.
            MatchExpr::EvpnRouteTypeNe(evpn_type) => {
                ctx.evpn_route_type.is_some_and(|t| t != *evpn_type)
            }
            MatchExpr::FamilyIs(family) => ctx.family == Some(*family),
            // `!=` mirrors `==`: a context without typed family
            // knowledge matches neither.
            MatchExpr::FamilyNe(family) => ctx.family.is_some_and(|f| f != *family),
            MatchExpr::RpkiIs(state) => ctx.validation_state == *state,
            MatchExpr::AspaIs(state) => ctx.aspa_state == *state,
            MatchExpr::Exists(field) => match field {
                OptionalField::OriginAs => ctx.origin_asn.is_some(),
                OptionalField::AsPath(AsPathField::UniqueLen) => ctx.as_path.is_some(),
                OptionalField::AsPath(field) => field.read(ctx).is_some(),
                OptionalField::PeerAsn => ctx.peer_asn.is_some(),
                OptionalField::Med => ctx.med.is_some(),
                OptionalField::LocalPref => ctx.local_pref.is_some(),
                OptionalField::NextHop => ctx.next_hop.is_some(),
            },
        }
    }
}

/// A binding probe's slot read (LAN-303, LAN-2790): a bound value runs
/// `probe`, a binding whose value could not be computed is false, and a
/// missing frame is the fail-closed compiler-bug rail.
#[inline]
fn local_probe(
    locals: &[LocalSlot],
    slot: u8,
    err: &mut Option<EvalErrorKind>,
    probe: impl FnOnce(u32) -> bool,
) -> bool {
    match locals.get(usize::from(slot)) {
        Some(Ok(value)) => probe(*value),
        Some(Err(_)) => false,
        None => {
            err.get_or_insert(EvalErrorKind::UnboundLocal);
            false
        }
    }
}

#[inline]
fn cmp_value(cmp: Cmp, value: u32) -> bool {
    match cmp {
        Cmp::Ge(bound) => value >= bound,
        Cmp::Le(bound) => value <= bound,
    }
}

/// `AS_PATH` length comparison — mirrors the legacy `v as usize`
/// widening against the context's `usize` count.
#[inline]
fn cmp_len(cmp: Cmp, len: usize) -> bool {
    match cmp {
        Cmp::Ge(bound) => len >= bound as usize,
        Cmp::Le(bound) => len <= bound as usize,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use rustbgpd_wire::{AspaValidation, Ipv4Prefix, Prefix, RpkiValidation};

    use crate::engine::{PolicyAction, RouteContext, RouteModifications};
    use crate::ir::{
        CompiledChain, CompiledPolicy, MatchExpr, PolicySource, SetId, Term, TermAction,
    };
    use crate::sets::{PrefixSet, PrefixSetEntry};

    #[test]
    fn import_counter_error_snapshot_is_nonblocking_and_poison_is_explicit() {
        use std::sync::{TryLockError, mpsc};
        use std::time::Duration;

        let counters = Arc::new(super::PolicyHitCounters::for_chain(&CompiledChain::empty()));
        let held = counters.last_error.lock().unwrap();
        let (reply, response) = mpsc::channel();
        let reader_counters = Arc::clone(&counters);
        let reader = std::thread::spawn(move || {
            reply.send(reader_counters.try_snapshot_error()).unwrap();
        });
        let observed = response.recv_timeout(Duration::from_millis(100));
        drop(held);
        reader.join().unwrap();
        assert!(matches!(observed, Ok(Err(TryLockError::WouldBlock))));

        let poisoned = Arc::clone(&counters);
        assert!(
            std::thread::spawn(move || {
                let _held = poisoned.last_error.lock().unwrap();
                panic!("test: interrupted cold error writer");
            })
            .join()
            .is_err()
        );
        let error = super::EvalError {
            kind: super::EvalErrorKind::DivideByZero,
            policy: Some("failure".to_string()),
            term: None,
        };
        counters.record_eval_error(&error);
        counters.record_eval_error(&error);
        assert_eq!(
            counters.eval_errors(),
            2,
            "poison must never discard increments"
        );
        assert!(matches!(
            counters.try_snapshot_error(),
            Err(TryLockError::Poisoned(_))
        ));
        assert_eq!(
            *counters.last_error.lock().unwrap_err().into_inner(),
            Some(error)
        );
    }

    #[test]
    fn import_counter_error_snapshot_keeps_count_and_detail_coherent() {
        let counters = Arc::new(super::PolicyHitCounters::for_chain(&CompiledChain::empty()));
        let writer_counters = Arc::clone(&counters);
        let writer = std::thread::spawn(move || {
            for sequence in 1..=10_000 {
                writer_counters.record_eval_error(&super::EvalError {
                    kind: super::EvalErrorKind::DivideByZero,
                    policy: Some(sequence.to_string()),
                    term: None,
                });
            }
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !writer.is_finished() && std::time::Instant::now() < deadline {
            if let Ok((count, detail)) = counters.try_snapshot_error() {
                assert_eq!(
                    detail.and_then(|error| error.policy),
                    (count > 0).then(|| count.to_string())
                );
            }
            std::thread::yield_now();
        }
        assert!(
            writer.is_finished(),
            "error writer did not complete within five seconds"
        );
        writer.join().unwrap();
        let (count, detail) = counters.try_snapshot_error().unwrap();
        assert_eq!(count, 10_000);
        assert_eq!(detail.unwrap().policy.as_deref(), Some("10000"));
    }

    #[test]
    fn merged_errors_change_count_and_detail_together() {
        use std::sync::{TryLockError, mpsc};
        use std::time::Duration;

        let counters = || super::PolicyHitCounters::for_chain(&CompiledChain::empty());
        let error = |policy: &str| super::EvalError {
            kind: super::EvalErrorKind::DivideByZero,
            policy: Some(policy.to_string()),
            term: None,
        };
        let target = Arc::new(counters());
        target.record_eval_error(&error("installed"));

        // Counts without an error do not wait for an error writer.
        let clean = counters();
        clean.evals.store(5, std::sync::atomic::Ordering::Relaxed);
        let staged = counters();
        staged.record_eval_error(&error("first"));
        staged.record_eval_error(&error("staged"));
        let held = target.last_error.lock().unwrap();
        let into = Arc::clone(&target);
        let (merged, clean_merged) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            merged.send(clean.merge_into(&into)).unwrap();
            assert!(staged.merge_into(&into));
        });
        assert_eq!(clean_merged.recv_timeout(Duration::from_secs(5)), Ok(true));
        assert_eq!(target.evals(), 5);
        // The second merge has errors, so it keeps its count back and waits.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(target.eval_errors(), 1, "count published without detail");
        assert_eq!(held.as_ref(), Some(&error("installed")));
        drop(held);
        writer.join().unwrap();
        assert_eq!(
            target.try_snapshot_error().unwrap(),
            (3, Some(error("staged")))
        );

        // A poisoned lock loses neither the count nor the detail.
        let poisoned = Arc::clone(&target);
        let writer = std::thread::spawn(move || {
            let _held = poisoned.last_error.lock().unwrap();
            panic!("test: interrupted cold error writer");
        });
        assert!(writer.join().is_err());
        let late = counters();
        late.record_eval_error(&error("late"));
        assert!(late.merge_into(&target));
        assert_eq!(target.eval_errors(), 4);
        assert!(matches!(
            target.try_snapshot_error(),
            Err(TryLockError::Poisoned(_))
        ));
        assert_eq!(
            *target.last_error.lock().unwrap_err().into_inner(),
            Some(error("late"))
        );
    }

    fn ctx(prefix: Option<Prefix>) -> RouteContext<'static> {
        RouteContext {
            prefix,
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: RpkiValidation::NotFound,
            aspa_state: AspaValidation::Unknown,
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

    fn single_term_chain(guard: MatchExpr, prefix_sets: Vec<Arc<PrefixSet>>) -> CompiledChain {
        CompiledChain {
            policies: vec![CompiledPolicy {
                name: None,
                terms: vec![Term {
                    name: None,
                    guard,
                    action: TermAction::Permit(RouteModifications::default()),
                }],
                default_action: PolicyAction::Deny,
                source: PolicySource::Toml,
                prepend_bound: 0,
                static_loop_iterations: 0,
            }],
            prefix_sets,
            ..CompiledChain::empty()
        }
    }

    /// A value that cannot be computed on one operand never hides a
    /// compiler-bug rail on the other: an absent origin AS beside an
    /// unbound local fails the guard closed in either order, as a
    /// comparison operand or inside arithmetic, `min`, `max` and `clamp`.
    #[test]
    fn a_missing_operand_never_masks_a_rail_on_the_other_operand() {
        use super::EvalErrorKind;
        use crate::ir::{ArithOp, ValueCmpNode, ValueCmpOp, ValueExpr, ValueField};

        let absent = || ValueExpr::Field(ValueField::OriginAs);
        let unbound = || ValueExpr::Local {
            slot: 0,
            name: "x".into(),
        };
        let cmp = |lhs, rhs| {
            MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                op: ValueCmpOp::Eq,
                lhs,
                rhs,
            }))
        };
        let of = |value| cmp(value, ValueExpr::Const(1));
        let add = |lhs, rhs| ValueExpr::Binary {
            op: ArithOp::Add,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        };
        let boxed = |value| Box::new(value);
        let guards = [
            cmp(absent(), unbound()),
            cmp(unbound(), absent()),
            of(add(absent(), unbound())),
            of(add(unbound(), absent())),
            of(ValueExpr::Min(boxed(absent()), boxed(unbound()))),
            of(ValueExpr::Max(boxed(absent()), boxed(unbound()))),
            of(ValueExpr::Clamp(
                boxed(absent()),
                boxed(ValueExpr::Const(0)),
                boxed(unbound()),
            )),
            of(ValueExpr::Clamp(
                boxed(absent()),
                boxed(unbound()),
                boxed(ValueExpr::Const(9)),
            )),
        ];
        for guard in guards {
            let chain = single_term_chain(guard.clone(), Vec::new());
            let (result, evaluation) = chain.evaluate_with_attribution(&ctx(None));
            assert_eq!(result.action, PolicyAction::Deny, "{guard:?}");
            assert_eq!(
                evaluation.eval_error.map(|error| error.kind),
                Some(EvalErrorKind::UnboundLocal),
                "{guard:?}"
            );
        }
        // Control: the missing operand alone is a clean miss.
        let chain = single_term_chain(of(add(absent(), ValueExpr::Const(1))), Vec::new());
        let (result, evaluation) = chain.evaluate_with_attribution(&ctx(None));
        assert_eq!(result.action, PolicyAction::Deny);
        assert_eq!(evaluation.eval_error, None);
    }

    /// The compiler never emits a zero divisor (divisors are non-zero
    /// constants or `max(e, k)` with `k >= 1`), so one in hand-built IR is
    /// a compiler bug: it fails the route closed in a guard, a `set` and a
    /// `let`, and explain agrees.
    #[test]
    fn a_zero_divisor_fails_closed_in_every_position() {
        use super::EvalErrorKind;
        use crate::engine::PolicyChain;
        use crate::engine::explain::explain_chain_statements;
        use crate::ir::{ArithOp, ValueCmpNode, ValueCmpOp, ValueExpr, ValueField};

        let chain_of = |terms: Vec<(MatchExpr, TermAction)>| CompiledChain {
            policies: vec![CompiledPolicy {
                name: None,
                terms: terms
                    .into_iter()
                    .map(|(guard, action)| Term {
                        name: None,
                        guard,
                        action,
                    })
                    .collect(),
                default_action: PolicyAction::Permit,
                source: PolicySource::Rpol,
                prepend_bound: 0,
                static_loop_iterations: 0,
            }],
            ..CompiledChain::empty()
        };
        for (op, kind) in [
            (ArithOp::Div, EvalErrorKind::DivideByZero),
            (ArithOp::Rem, EvalErrorKind::RemainderByZero),
        ] {
            let zero = || ValueExpr::Binary {
                op,
                lhs: Box::new(ValueExpr::Field(ValueField::Med)),
                rhs: Box::new(ValueExpr::Const(0)),
            };
            let accept = || TermAction::Permit(RouteModifications::default());
            let guard = MatchExpr::ValueCmp(Box::new(ValueCmpNode {
                op: ValueCmpOp::Ge,
                lhs: zero(),
                rhs: ValueExpr::Const(0),
            }));
            let set = TermAction::Permit(RouteModifications {
                set_med_computed: Some(Arc::new(zero())),
                ..RouteModifications::default()
            });
            let bind = TermAction::Bind {
                slot: 0,
                name: "x".into(),
                expr: zero(),
            };
            for (position, chain) in [
                ("guard", chain_of(vec![(guard, accept())])),
                ("set", chain_of(vec![(MatchExpr::True, set)])),
                (
                    "let",
                    chain_of(vec![(MatchExpr::True, bind), (MatchExpr::True, accept())]),
                ),
            ] {
                let mut route = ctx(None);
                route.med = Some(7);
                let (result, evaluation) = chain.evaluate_with_attribution(&route);
                assert_eq!(result.action, PolicyAction::Deny, "{kind:?} in {position}");
                let error = evaluation.eval_error.expect(position);
                assert_eq!(error.kind, kind, "{position}");
                // A failing binding is named beside its term.
                assert_eq!(
                    error.term.is_some_and(|term| term.ends_with("(let x)")),
                    position == "let",
                    "{position}"
                );
                let policy = PolicyChain::from_named(vec![crate::NamedPolicy::from_rpol(
                    "p".to_string(),
                    Arc::new(chain),
                )]);
                let trace = explain_chain_statements(Some(&policy), &route);
                assert_eq!(trace.action, PolicyAction::Deny, "explain, {position}");
                assert!(
                    trace
                        .steps
                        .iter()
                        .flat_map(|step| &step.term_traces)
                        .any(|line| line.contains(&format!("evaluation error: {kind}"))),
                    "explain renders {kind} in {position}: {:?}",
                    trace.steps
                );
            }
        }
    }

    /// Only the listed value kinds make a condition false; everything else,
    /// including a kind added later, fails closed.
    #[test]
    fn only_value_kinds_leave_a_condition_false() {
        use super::EvalErrorKind as Kind;
        use crate::ir::ValueField;
        for kind in [
            Kind::AbsentField(ValueField::OriginAs),
            Kind::AbsentPrependOperand(crate::engine::PrependAs::OriginAs),
        ] {
            assert!(!kind.fails_closed(), "{kind:?}");
        }
        // A zero divisor would be a compiler bug.
        for kind in [
            Kind::DivideByZero,
            Kind::RemainderByZero,
            Kind::UnboundLocal,
            Kind::DatasetUnpinned,
            Kind::StrayLoopControl,
            Kind::FuelExhausted,
            Kind::LoopLimitExceeded,
        ] {
            assert!(kind.fails_closed(), "{kind:?}");
        }
    }

    /// Attribution is requested for the live metrics path. A default Permit
    /// must share the process label rather than reconstructing an owned label
    /// for every evaluated route.
    #[test]
    fn attributed_default_permit_shares_process_allocation() {
        let chain = CompiledChain {
            policies: vec![CompiledPolicy {
                name: Some(Arc::from("customer-import")),
                terms: vec![Term {
                    name: None,
                    guard: MatchExpr::True,
                    action: TermAction::Permit(RouteModifications::default()),
                }],
                default_action: PolicyAction::Deny,
                source: PolicySource::Toml,
                prepend_bound: 0,
                static_loop_iterations: 0,
            }],
            ..CompiledChain::empty()
        };

        let (result, evaluation) = chain.evaluate_with_attribution(&ctx(None));
        assert_eq!(result.action, PolicyAction::Permit);
        let attributed = evaluation.matched_policy.expect("nonempty chain Permit");
        assert_eq!(
            attributed.as_ref(),
            crate::engine::CHAIN_DEFAULT_PERMIT_ATTRIBUTION
        );
        let repeated = chain
            .evaluate_with_attribution(&ctx(None))
            .1
            .matched_policy
            .expect("repeated nonempty chain Permit");
        assert!(
            Arc::ptr_eq(&attributed, &repeated),
            "attribution must reuse the process-shared allocation"
        );
    }

    #[test]
    fn deny_attribution_preserves_member_identity_and_error_state() {
        let evaluate = |name: Option<&str>, action: TermAction, source: PolicySource| {
            let chain = CompiledChain {
                policies: vec![CompiledPolicy {
                    name: name.map(Arc::from),
                    terms: vec![Term {
                        name: Some("decide".to_string()),
                        guard: MatchExpr::True,
                        action,
                    }],
                    default_action: PolicyAction::Permit,
                    source,
                    prepend_bound: 0,
                    static_loop_iterations: 0,
                }],
                ..CompiledChain::empty()
            };
            chain.evaluate_with_attribution(&ctx(None)).1
        };

        let literal_sentinel = evaluate(
            Some(crate::engine::CHAIN_DEFAULT_PERMIT_ATTRIBUTION),
            TermAction::Deny,
            PolicySource::Toml,
        );
        assert_eq!(
            literal_sentinel.matched_policy.as_deref(),
            Some(crate::engine::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
        );
        assert!(literal_sentinel.eval_error.is_none());

        let anonymous = evaluate(None, TermAction::Deny, PolicySource::Toml);
        assert!(anonymous.matched_policy.is_none());
        assert!(anonymous.eval_error.is_none());

        let error = evaluate(
            Some("erroring-member"),
            TermAction::Break,
            PolicySource::Rpol,
        );
        assert_eq!(error.matched_policy.as_deref(), Some("erroring-member"));
        assert!(error.eval_error.is_some());
    }

    fn v4(addr: [u8; 4], len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]),
            len,
        ))
    }

    /// Or / Not / True have no TOML frontend yet, so the golden corpus
    /// cannot reach them — pin their truth tables directly.
    #[test]
    fn or_not_true_semantics() {
        let route = ctx(Some(v4([10, 0, 0, 0], 24)));
        let hit = MatchExpr::PrefixEq {
            prefix: v4([10, 0, 0, 0], 24),
            ge: None,
            le: None,
        };
        let miss = MatchExpr::PrefixEq {
            prefix: v4([192, 0, 2, 0], 24),
            ge: None,
            le: None,
        };

        for (guard, expect) in [
            (MatchExpr::True, true),
            (MatchExpr::Or(vec![miss.clone(), hit.clone()]), true),
            (MatchExpr::Or(vec![miss.clone(), miss.clone()]), false),
            (MatchExpr::Or(vec![]), false),
            (MatchExpr::And(vec![]), true),
            (MatchExpr::Not(Box::new(miss.clone())), true),
            (MatchExpr::Not(Box::new(hit.clone())), false),
        ] {
            let chain = single_term_chain(guard.clone(), Vec::new());
            let (result, _) = chain.evaluate_with_attribution(&route);
            assert_eq!(
                result.action,
                if expect {
                    PolicyAction::Permit
                } else {
                    PolicyAction::Deny
                },
                "guard {guard:?}"
            );
        }
    }

    /// `evaluate_recording_hits` must be decision-identical to
    /// `evaluate_with_attribution` while counting matched guards —
    /// including Continue terms and terms skipped after the decider.
    #[test]
    fn recording_hits_matches_plain_evaluation_and_counts() {
        use crate::ir::CompiledPolicy;

        let hit = MatchExpr::PrefixEq {
            prefix: v4([10, 0, 0, 0], 8),
            ge: Some(8),
            le: Some(32),
        };
        let chain = CompiledChain {
            policies: vec![CompiledPolicy {
                name: Some(Arc::from("p")),
                terms: vec![
                    Term {
                        name: Some("tag".to_string()),
                        guard: hit.clone(),
                        action: TermAction::Continue(RouteModifications {
                            set_med: Some(5),
                            ..RouteModifications::default()
                        }),
                    },
                    Term {
                        name: Some("accept-10".to_string()),
                        guard: hit.clone(),
                        action: TermAction::Permit(RouteModifications {
                            set_local_pref: Some(200),
                            ..RouteModifications::default()
                        }),
                    },
                    Term {
                        name: Some("unreached".to_string()),
                        guard: MatchExpr::True,
                        action: TermAction::Deny,
                    },
                ],
                default_action: PolicyAction::Deny,
                source: PolicySource::Toml,
                prepend_bound: 0,
                static_loop_iterations: 0,
            }],
            ..CompiledChain::empty()
        };

        let mut hits = chain.zero_term_hits();
        assert_eq!(hits, vec![vec![0, 0, 0]]);
        for (route, expect_permit) in [
            (ctx(Some(v4([10, 1, 0, 0], 24))), true),
            (ctx(Some(v4([10, 2, 0, 0], 24))), true),
            (ctx(Some(v4([192, 0, 2, 0], 24))), false),
        ] {
            let recorded = chain.evaluate_recording_hits(&route, &mut hits);
            let (plain, _) = chain.evaluate_with_attribution(&route);
            assert_eq!(recorded, plain);
            assert_eq!(
                recorded.action,
                if expect_permit {
                    PolicyAction::Permit
                } else {
                    PolicyAction::Deny
                }
            );
            if expect_permit {
                // Continue mods merged under the deciding permit.
                assert_eq!(recorded.modifications.set_med, Some(5));
                assert_eq!(recorded.modifications.set_local_pref, Some(200));
            }
        }
        // Two 10/8 routes hit tag + accept-10; the miss hits only the
        // unconditional deny (terms after a decider are not evaluated).
        assert_eq!(hits, vec![vec![2, 2, 1]]);

        // LAN-323: the coverage walk distinguishes evaluated from
        // matched. Same three walks: the 10/8 routes evaluate tag +
        // accept-10 and stop (accept-10 decides); the miss evaluates
        // all three guards. Matched equals the recording-hits grid.
        let mut evaluated = chain.zero_term_hits();
        let mut matched = chain.zero_term_hits();
        for route in [
            ctx(Some(v4([10, 1, 0, 0], 24))),
            ctx(Some(v4([10, 2, 0, 0], 24))),
            ctx(Some(v4([192, 0, 2, 0], 24))),
        ] {
            let recorded = chain.evaluate_recording_coverage(&route, &mut evaluated, &mut matched);
            let (plain, _) = chain.evaluate_with_attribution(&route);
            assert_eq!(recorded, plain);
        }
        assert_eq!(evaluated, vec![vec![3, 3, 1]]);
        assert_eq!(matched, vec![vec![2, 2, 1]]);
    }

    #[test]
    fn prefix_in_set_respects_prefixless_routes() {
        let set = Arc::new(PrefixSet::new([PrefixSetEntry {
            prefix: v4([10, 0, 0, 0], 8),
            ge: Some(8),
            le: Some(32),
        }]));
        let chain = single_term_chain(MatchExpr::PrefixInSet(SetId(0)), vec![set]);

        let (result, _) = chain.evaluate_with_attribution(&ctx(Some(v4([10, 1, 2, 0], 24))));
        assert_eq!(result.action, PolicyAction::Permit);

        // A prefixless route (e.g. BGP-LS) never matches prefix nodes.
        let (result, _) = chain.evaluate_with_attribution(&ctx(None));
        assert_eq!(result.action, PolicyAction::Deny);
    }

    /// LAN-303: loop control reaching the policy-level walk is a
    /// compiler bug — it must fail closed on the eval-error rail, not
    /// be misread as a verdict or skipped.
    #[test]
    fn stray_loop_control_fails_closed() {
        for action in [TermAction::Break, TermAction::ContinueLoop] {
            let chain = CompiledChain {
                policies: vec![CompiledPolicy {
                    name: None,
                    terms: vec![
                        Term {
                            name: None,
                            guard: MatchExpr::True,
                            action: action.clone(),
                        },
                        Term {
                            name: None,
                            guard: MatchExpr::True,
                            action: TermAction::Permit(RouteModifications::default()),
                        },
                    ],
                    default_action: PolicyAction::Permit,
                    source: PolicySource::Rpol,
                    prepend_bound: 0,
                    static_loop_iterations: 0,
                }],
                ..CompiledChain::empty()
            };
            let (result, _) = chain.evaluate_with_attribution(&ctx(None));
            assert_eq!(result.action, PolicyAction::Deny, "{action:?}");
        }
    }

    /// LAN-192: a counter set shorter than the chain (a stale hot-reload
    /// leftover) must degrade to skipped increments, not an index panic
    /// on the production evaluation path.
    #[test]
    fn stale_short_counter_set_does_not_panic() {
        use super::PolicyHitCounters;

        // Counters shaped for a 1-policy / 1-term chain…
        let small = single_term_chain(MatchExpr::True, Vec::new());
        let counters = PolicyHitCounters::for_chain(&small);

        // …applied to a larger chain: policy 0 visits two terms (the
        // second is out of the 1-term counter row) and policy 1 is out
        // of the 1-policy counter set entirely.
        let big = CompiledChain {
            policies: vec![
                CompiledPolicy {
                    name: Some(Arc::from("p0")),
                    terms: vec![
                        Term {
                            name: None,
                            guard: MatchExpr::True,
                            action: TermAction::Continue(RouteModifications::default()),
                        },
                        Term {
                            name: None,
                            guard: MatchExpr::True,
                            action: TermAction::Permit(RouteModifications::default()),
                        },
                    ],
                    default_action: PolicyAction::Deny,
                    source: PolicySource::Toml,
                    prepend_bound: 0,
                    static_loop_iterations: 0,
                },
                CompiledPolicy {
                    name: Some(Arc::from("p1")),
                    terms: vec![Term {
                        name: None,
                        guard: MatchExpr::True,
                        action: TermAction::Permit(RouteModifications::default()),
                    }],
                    default_action: PolicyAction::Deny,
                    source: PolicySource::Toml,
                    prepend_bound: 0,
                    static_loop_iterations: 0,
                },
            ],
            ..CompiledChain::empty()
        };

        let (result, _) = big.evaluate_with_attribution_counting(&ctx(None), &counters);
        assert_eq!(result.action, PolicyAction::Permit);
        // In-range term still counted; out-of-range slots skipped.
        assert_eq!(counters.snapshot(), vec![vec![1]]);
        assert_eq!(counters.evals(), 1);
    }

    #[test]
    fn prometheus_alert_fixture_uses_production_eval_error_labels() {
        let fixture = include_str!("../../../examples/prometheus/rustbgpd-alerts_test.yml");
        let mut found = 0;
        for series in fixture
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("- series: 'bgp_policy_eval_errors_total{"))
        {
            found += 1;
            let kind = series
                .split_once("kind=\"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .map(|(kind, _)| kind)
                .expect("policy eval-error fixture series has a kind label");
            assert!(super::EvalErrorKind::LABELS.contains(&kind), "{kind}");
        }
        assert!(found > 0, "policy eval-error fixture has input series");
    }

    /// Merging into the staged modifications pays one step per staged entry
    /// of the opposite operation, for each community kind the merge touches,
    /// and fails one step short of that.
    #[test]
    fn merges_charge_the_opposite_staged_entries_of_every_kind() {
        use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};

        use super::{EvalErrorKind, charge_merge};

        // `[additions, removals]` of each kind.
        let mods = |standard: [usize; 2], extended: [usize; 2], large: [usize; 2]| {
            let ext = ExtendedCommunity::new(1);
            let lc = LargeCommunity::new(1, 1, 1);
            RouteModifications {
                communities_add: vec![1; standard[0]],
                communities_remove: vec![1; standard[1]],
                extended_communities_add: vec![ext; extended[0]],
                extended_communities_remove: vec![ext; extended[1]],
                large_communities_add: vec![lc; large[0]],
                large_communities_remove: vec![lc; large[1]],
                ..RouteModifications::default()
            }
        };
        let none = [0, 0];
        let staged = mods([1, 2], [4, 8], [16, 32]);
        for (new, steps) in [
            (mods([0, 1], none, none), 1),
            (mods([1, 0], none, none), 2),
            (mods(none, [0, 1], none), 4),
            (mods(none, [1, 0], none), 8),
            (mods(none, none, [0, 1]), 16),
            (mods(none, none, [1, 0]), 32),
            (mods([1, 1], [1, 1], [1, 1]), 63),
        ] {
            let mut fuel = steps;
            assert_eq!(charge_merge(&mut fuel, Some(&staged), &new), Ok(()));
            assert_eq!(fuel, 0, "{new:?}");
            let mut short = steps - 1;
            assert_eq!(
                charge_merge(&mut short, Some(&staged), &new),
                Err(EvalErrorKind::FuelExhausted),
                "{new:?}"
            );
        }
    }

    #[test]
    fn wildcard_removal_helpers_report_fuel_exhaustion_without_staging() {
        use rustbgpd_wire::LargeCommunity;

        use crate::ir::CommunityAttributes;

        let large = [LargeCommunity::new(65000, 1, 1)];
        let route = RouteContext {
            large_communities: &large,
            ..ctx(None)
        };
        let mut continued = Some(RouteModifications {
            large_communities_add: vec![large[0]],
            ..RouteModifications::default()
        });
        let mut fuel = 0;
        assert_eq!(
            super::exec_remove_large_community_admin(65000, &route, &mut continued, &mut fuel),
            Err(super::EvalErrorKind::FuelExhausted)
        );
        assert_eq!(
            continued.as_ref().unwrap().large_communities_add,
            vec![large[0]]
        );

        let communities = [1u32];
        let route = RouteContext {
            communities: &communities,
            ..ctx(None)
        };
        let mut continued = Some(RouteModifications {
            communities_add: vec![1],
            ..RouteModifications::default()
        });
        let mut fuel = 0;
        let attributes = CommunityAttributes {
            standard: true,
            extended: false,
            large: false,
        };
        assert_eq!(
            super::exec_remove_all_communities(attributes, &route, &mut continued, &mut fuel),
            Err(super::EvalErrorKind::FuelExhausted)
        );
        assert_eq!(continued.as_ref().unwrap().communities_add, vec![1]);
    }

    #[test]
    fn applicable_drops_a_next_hop_action_the_family_cannot_carry() {
        use std::net::IpAddr;

        use crate::engine::{NextHopAction, RouteFamily};

        let action = NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let mods = RouteModifications {
            set_next_hop: Some(action.clone()),
            ..RouteModifications::default()
        };
        let v6 = RouteContext {
            family: Some(RouteFamily::Ipv6Unicast),
            ..ctx(None)
        };
        assert!(super::applicable(mods.clone(), &v6).set_next_hop.is_none());
        let v4 = RouteContext {
            family: Some(RouteFamily::Ipv4Unicast),
            ..ctx(None)
        };
        assert_eq!(super::applicable(mods, &v4).set_next_hop, Some(action));
    }

    fn one_term_policy(action: TermAction) -> CompiledPolicy {
        CompiledPolicy {
            name: Some(Arc::from("p")),
            terms: vec![Term {
                name: Some("t".to_string()),
                guard: MatchExpr::True,
                action,
            }],
            default_action: PolicyAction::Permit,
            source: PolicySource::Rpol,
            prepend_bound: 0,
            static_loop_iterations: 0,
        }
    }

    fn body_term(action: TermAction) -> Term {
        Term {
            name: Some("body".to_string()),
            guard: MatchExpr::True,
            action,
        }
    }

    #[test]
    fn evaluate_policy_reports_fuel_exhaustion_for_wildcard_removal_errors() {
        use rustbgpd_wire::LargeCommunity;

        use crate::ir::CommunityAttributes;

        let chain = CompiledChain::empty();
        let route = ctx(None);
        let policy = one_term_policy(TermAction::RemoveLargeCommunityAdmin {
            global_admin: 65000,
        });
        let mut fuel = 0;
        let seed = Some(RouteModifications {
            large_communities_add: vec![LargeCommunity::new(65000, 1, 1)],
            ..RouteModifications::default()
        });
        assert!(matches!(
            chain.evaluate_policy::<false>(
                &policy,
                &route,
                None,
                &mut fuel,
                &super::NO_DATASETS,
                seed
            ),
            super::PolicyDecision::Error {
                kind: super::EvalErrorKind::FuelExhausted,
                term_index: 0,
            }
        ));

        let policy = one_term_policy(TermAction::RemoveAllCommunities {
            attributes: CommunityAttributes {
                standard: true,
                extended: false,
                large: false,
            },
        });
        let mut fuel = 0;
        let seed = Some(RouteModifications {
            communities_add: vec![1],
            ..RouteModifications::default()
        });
        assert!(matches!(
            chain.evaluate_policy::<false>(
                &policy,
                &route,
                None,
                &mut fuel,
                &super::NO_DATASETS,
                seed
            ),
            super::PolicyDecision::Error {
                kind: super::EvalErrorKind::FuelExhausted,
                term_index: 0,
            }
        ));
    }

    #[test]
    fn eval_for_each_denies_oversized_large_community_scan() {
        use rustbgpd_wire::LargeCommunity;

        use crate::ir::{ForEachNode, LoopSource};

        let communities = [1u32];
        let route = RouteContext {
            communities: &communities,
            ..ctx(None)
        };
        let chain = CompiledChain::empty();

        // Large-community admin scan: fuel exhaustion and oversized arrival.
        let large_scan = ForEachNode {
            source: LoopSource::Communities,
            slot: 0,
            var: "c".into(),
            body: vec![body_term(TermAction::RemoveLargeCommunityAdmin {
                global_admin: 65000,
            })],
        };
        let mut continued = Some(RouteModifications {
            large_communities_add: vec![LargeCommunity::new(65000, 1, 1)],
            ..RouteModifications::default()
        });
        let mut locals = None;
        let mut fuel = 1;
        assert!(matches!(
            chain.eval_for_each(
                &large_scan,
                &route,
                &mut locals,
                &mut continued,
                &mut fuel,
                &super::NO_DATASETS
            ),
            Err((super::EvalErrorKind::FuelExhausted, 0))
        ));
        let large_bound = usize::try_from(super::MAX_LARGE_COMMUNITIES_PER_ROUTE).unwrap();
        let oversized_large = vec![LargeCommunity::new(1, 1, 1); large_bound + 1];
        let oversized_route = RouteContext {
            communities: &communities,
            large_communities: &oversized_large,
            ..ctx(None)
        };
        let mut continued = None;
        let mut locals = None;
        let mut fuel = 100;
        let outcome = chain
            .eval_for_each(
                &large_scan,
                &oversized_route,
                &mut locals,
                &mut continued,
                &mut fuel,
                &super::NO_DATASETS,
            )
            .expect("oversized scan denies");
        assert_eq!(outcome.iterations, 1);
        assert_eq!(outcome.decided_at, Some(0));
        assert!(matches!(outcome.flow, super::LoopFlow::Deny));
    }
}
