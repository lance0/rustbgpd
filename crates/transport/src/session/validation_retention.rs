//! RFC 9324 local re-evaluation store for validation-dependent sessions.
//!
//! With `[rpki] local_revalidation` enabled, a session whose import chain
//! matches RPKI or ASPA state keeps the decoded pre-policy input of every
//! accepted IPv4/IPv6-unicast route, plus every rejected one that some other
//! validation outcome would have admitted. A VRP or ASPA change queues only
//! the covered identities; the run loop replays them in bounded chunks through
//! the ordinary inbound path, so the peer is not asked for Route Refresh.
//!
//! The store is updated synchronously by every UPDATE, withdrawal, refresh
//! window and session reset. A queued identity is looked up again when its
//! chunk runs, so a route withdrawn or replaced after the delta is never
//! replayed from stale input.
//!
//! A store started mid-session is incomplete: it never saw the routes already
//! received. An RFC 7313 window opened after it started re-sends that family's
//! table and sweeps the rest, so once every negotiated unicast family has had
//! one, the store is complete again.
//!
//! Retained rejects are bounded per session. Crossing the bound empties the
//! store and marks it incomplete; later deltas fall back to Route Refresh for
//! this session until it resets, and queued work is replaced by an immediate
//! refresh. The diagnostic `[policy.reject_retention]` LRU is separate: it is
//! lossy by design and never feeds this store.
//!
//! The same store backs `retain_pre_policy` ([`RetentionRule::All`]), which
//! keeps every IPv4/IPv6-unicast route given to import policy, accepted or
//! rejected. Coverage is tracked per family ([`Coverage`]). Under that rule a
//! route import policy evaluated but a received-prefix limit then withheld is
//! a gap, a refresh window ended by its timeout proves nothing, and the bound
//! is a per-family ceiling on all identities instead of one on rejects. A route
//! only an accepted-prefix limit withholds is kept like a rejected one
//! ([`RetainedVerdict::Withheld`]), as is one over the path limit
//! ([`RetainedVerdict::Capped`]), and evaluated again when the limit has room.
//! With a received-prefix limit, a path over the path limit is a gap too:
//! together they are the ceiling. Routes stopped before
//! import policy (loops, OTC, next-hop ownership, treat-as-withdraw) are in
//! neither rule's scope. The store belongs to one connection: routes the RIB
//! keeps across a graceful restart are never in it.
//!
//! Both rules open and close refresh windows without walking the retained
//! routes. [`RefreshSweep`] reclaims the expired input in pages.
//!
//! # Prefix limits during a re-evaluation
//!
//! Kept routes run through a changed policy, table or dataset in an order of
//! our own, so accepted routes can be old and new results at once. Under
//! `max_prefix_action = "shutdown"` that time is one episode, in which the
//! accepted-prefix limits and the path limit allow for both.
//!
//! | Episode | |
//! |---|---|
//! | Opens | Kept routes are queued (`hold_limits_for_queued_replay`). Or a limit is crossed and a family was not judged with the current inputs, which queues it (`hold_limits_for_replay`) |
//! | Waits for | Work queued here (`revalidation_pending`), never for the peer, whatever it owes in any family |
//! | Settled | Nothing is queued: `settle_import_replay` applies the configured limits |
//! | Deadline | Five minutes after the allowance began, `expire_import_allowance` applies them, also to the work that is left. A path over the path limit is not accepted, so it closes the session only when that work is done |
//! | Disconnect | `clear_known_routes` drops the allowance, and the store goes with its connection |
//! | Refused | While the action is not `shutdown`, or the deadline passed with work still queued |
//!
//! | Value | Means | Set | Cleared |
//! |---|---|---|---|
//! | `judged`, per family | What the kept routes were evaluated with, or will be: they are queued or the peer was asked | First route of a family, `judge_again`, a replay of the family. A validation change that is queued here sets its table, if that is the one in use. A request to the peer sets the datasets, and queues the family for a change during an episode if a limit can close the session. It sets the tables only if a limit can close the session and the family is queued here for them, and so does a refresh that ends and makes the kept input complete | Marked `unasked` by a change that is not queued here, until the request for it |
//! | `left`, in `judged` | The peer was asked for a change, and the kept routes did not go through it here. A leak then still closes the session at once | By a request that does not queue the family, whatever the limits are at that time | When `judged` is replaced, so by any evaluation of the whole family, and with the store. At the end of an episode the family is queued if a limit can close the session. The end of a refresh does not clear it: that costs one more evaluation at most |
//! | `held` | The bounds of the open episode: each limit plus what was accepted | Raised by each change | When settled; zero after the deadline |
//! | `inherited` | What was accepted, if over a limit, when a policy change came with new limits or during an episode; the peer may be the one to replay it | By that change | Shrinks with the count. When settled, unless the peer owes a family of that limit, and at the deadline. The end of the peer's refresh alone does not clear it: a session still over the limit then closes at the deadline |
//! | `deadline` | When both bounds end | With the allowance, never moved | With the allowance, which stays while the count is over an accepted limit |
//! | `expired` | The deadline passed with work queued here | At the deadline | When that work is done: the next change has its own allowance |
//! | `LimitWithheld` | The family lacks input a received-prefix limit withheld. It neither opens nor extends an episode | When a route is withheld | By a complete refresh, or with the session |
//!
//! An overflow in the middle of an episode ends it before the peer has sent its
//! routes again. In one family without Add-Path this closes no session over
//! kept routes alone: the count only goes over a limit if more of them are
//! admitted than refused, and the rejects only over their bound if more are
//! refused than admitted. It takes new routes meanwhile, or refused ones in the
//! other family or of further paths. How many depends on the room below the limit
//! and below the bound on rejects: two new routes are enough if both are full.
//! Under [`RetentionRule::All`] an evaluation adds no route, so only new ones
//! reach the ceiling.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use rustbgpd_fsm::{Event, SessionState};
use rustbgpd_policy::{PolicyAction, PolicyChain, RouteContext};
use rustbgpd_rib::AttrInternTable;
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::route::ReceivedAt;
use rustbgpd_wire::{
    Afi, Ipv4NlriEntry, Ipv4Prefix, Ipv6Prefix, MpReachNlri, NlriEntry, ParsedUpdate,
    PathAttribute, Prefix, Safi,
};
use tracing::{info, warn};

use super::pre_policy::{PrePolicyAction, PrePolicyGap};
use super::{
    DEFAULT_ADD_PATH_RECEIVE_MAX, ExceededPath, MaxPrefixAction, PathCapKey, PeerSession,
    is_ipv6_link_local,
};
use crate::{ImportRevalidation, ValidationDelta};

/// Retained validation rejects per session before the store gives up and the
/// peer falls back to Route Refresh.
// Fixed bound, add a knob if a real table needs more retained rejects.
pub const VALIDATION_REJECT_LIMIT: usize = 65_536;

/// Identities retained per family under [`RetentionRule::All`] when no received
/// limit bounds them: about twice a full IPv4 table.
const PRE_POLICY_CEILING: usize = 1 << 21;

/// Routes per replay turn or refresh sweep page. A large incoming UPDATE
/// can pay for more than one page before adding its own rows.
pub(super) const REPLAY_CHUNK: usize = 4096;

/// Retained route identity: `(prefix, path_id)`; `path_id` is 0 without
/// Add-Path receive.
pub(super) type RetainedKey = (Prefix, u32);

/// Receive timestamps for the identities of one local replay group.
pub(super) type RetainedTimes = HashMap<RetainedKey, ReceivedAt>;

/// An identity one UPDATE gave to import policy: how to retain it, or `None`
/// when it is not kept.
pub(super) type EvaluatedRoute = (RetainedKey, Option<(RetainedReach, RetainedVerdict)>);

type Routes = BTreeMap<RetainedKey, RetainedRoute>;
type ReplayKeys = Vec<(RetainedKey, ReceivedAt)>;
type ReplayGroup = (RetainedReach, Arc<AttrSet>, ReplayKeys);

/// Where the NLRI was carried, so a replay rebuilds the same UPDATE shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum RetainedReach {
    /// IPv4 body NLRI; `NEXT_HOP` is in the retained attributes.
    Body,
    /// Unicast `MP_REACH_NLRI` with its normalized next hops; replay
    /// re-expands a link-local alone to `[::, LL]`.
    Mp {
        afi: Afi,
        next_hop: IpAddr,
        link_local_next_hop: Option<Ipv6Addr>,
    },
}

/// Import policy's verdict on a retained route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetainedVerdict {
    Accepted,
    /// Denied, but another validation outcome would admit it.
    DeniedByValidation,
    /// Denied under every validation outcome. Only [`RetentionRule::All`]
    /// keeps these.
    Denied,
    /// Accepted, but an accepted-prefix limit has no room under
    /// `max_prefix_action = "block"`. Only [`RetentionRule::All`] keeps these.
    Withheld,
    /// Accepted, but its prefix has as many paths as `receive_max` admits.
    Capped,
}

pub(super) struct RetainedRoute {
    /// Decoded UPDATE attributes without `MP_REACH_NLRI`/`MP_UNREACH_NLRI`.
    attrs: Arc<AttrSet>,
    reach: RetainedReach,
    verdict: RetainedVerdict,
    /// Peer receive time of the retained advertisement; local replay reuses it.
    received_at: ReceivedAt,
    /// [`RefreshSweep::window`] when it arrived. Fits in what was padding.
    window: u32,
}

impl RetainedRoute {
    /// The route is in the Adj-RIB-In.
    fn accepted(&self) -> bool {
        self.verdict == RetainedVerdict::Accepted
    }

    /// Import policy accepted the route, whether or not a limit withholds it.
    pub(super) fn permitted(&self) -> bool {
        matches!(
            self.verdict,
            RetainedVerdict::Accepted | RetainedVerdict::Withheld | RetainedVerdict::Capped
        )
    }

    pub(super) fn input(&self) -> (&Arc<AttrSet>, RetainedReach) {
        (&self.attrs, self.reach)
    }

    pub(super) fn received_at(&self) -> ReceivedAt {
        self.received_at
    }
}

/// Which import-policy input a store keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetentionRule {
    /// `[rpki] local_revalidation`: accepted routes, and rejects another
    /// validation outcome would admit.
    ValidationDependent,
    /// `retain_pre_policy`: every route given to import policy.
    All,
}

/// How much of one family's current import-policy input the store holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Coverage {
    /// Nothing is kept: retention started after routes may have arrived, and
    /// no RFC 7313 window has opened since.
    Missing,
    /// A window opened after retention started is re-sending the family.
    Refilling,
    /// Kept routes are current once any sweep is done, but at least one
    /// evaluated route is not kept. Only [`RetentionRule::All`] gets here; the next window refills.
    Partial(PrePolicyGap),
    /// Every route the rule covers is kept.
    Complete,
    /// The bound was exceeded and the input dropped. The next window refills
    /// [`RetentionRule::All`]; the other rule waits for the session to reset.
    Overflowed,
}

/// One family's RFC 7313 windows under either rule. A route carries
/// the number of the window it last arrived in, so opening a window is an
/// increment. Ending one makes the routes that did not arrive in it dead; the
/// run loop removes those a page at a time.
///
/// What each event does while dead routes remain:
/// - a withdrawal or re-announcement settles its own identity at once;
/// - a new window opens as usual, and its end adds to the same sweep;
/// - a session reset, an overflow or the setting turned off drops the store;
///   switching to the validation rule keeps the sweep going.
///
/// The cursor only moves forward and wraps, and a dead route never becomes
/// live, so a peer that keeps opening and ending windows cannot hold it back.
#[derive(Debug, Default)]
struct RefreshSweep {
    /// Windows opened so far.
    window: u32,
    /// The last window that ended; one is open while `window` is ahead.
    ended: u32,
    /// Routes that arrived in `window`.
    current: usize,
    /// Rejects charged to the session, and the subset re-sent this window.
    rejected: usize,
    current_rejected: usize,
    /// Routes older than `ended`: gone from the peer, not yet removed.
    dead: usize,
    /// Where the next page starts.
    cursor: Option<RetainedKey>,
}

impl RefreshSweep {
    fn open(&mut self) {
        self.window += 1;
        self.current = 0;
        self.current_rejected = 0;
    }

    fn is_open(&self) -> bool {
        self.window != self.ended
    }

    /// The peer has not re-sent the route in the open window, or in one that
    /// ended.
    fn is_stale(&self, route: &RetainedRoute) -> bool {
        route.window != self.window
    }

    fn is_dead(&self, route: &RetainedRoute) -> bool {
        route.window < self.ended
    }

    /// A held route is leaving the store.
    fn forget(&mut self, route: &RetainedRoute) {
        if self.is_dead(route) {
            self.dead -= 1;
            return;
        }
        let rejected = usize::from(!route.accepted());
        self.rejected -= rejected;
        if !self.is_stale(route) {
            self.current -= 1;
            self.current_rejected -= rejected;
        }
    }
}

/// One family's whole re-evaluation, in key order. It needs no memory per
/// route, and nothing but a new import chain moves it back.
#[derive(Debug, Clone, Copy)]
struct Walk {
    /// Where the next page starts.
    next: Bound<RetainedKey>,
    /// Something changed after the walk had passed routes: run once more.
    again: bool,
}

impl Walk {
    const START: Self = Self {
        next: Bound::Unbounded,
        again: false,
    };
}

/// A validation delta whose routes are still being looked up.
#[derive(Debug)]
struct DeltaScan {
    delta: ValidationDelta,
    /// VRPs looked up so far.
    entry: usize,
    /// The last route found under the current VRP, or checked for ASPA.
    after: Option<RetainedKey>,
    /// Routes and VRPs visited so far.
    visited: usize,
}

impl DeltaScan {
    /// Whether the rest of the lookup can still find routes of `afi`.
    fn reaches(&self, afi: Afi) -> bool {
        match &self.delta {
            ValidationDelta::Rpki(Some((vrps, _))) => vrps[self.entry..]
                .iter()
                .filter_map(vrp_covering_prefix)
                .any(|covering| prefix_afi(covering) == afi),
            // Both families in turn, IPv4 first.
            _ => afi == Afi::Ipv6 || self.after.is_none_or(|(last, _)| prefix_afi(last) == afi),
        }
    }
}

/// What import policy reads besides the route and the chain itself. Both the
/// validation tables and a dataset's contents change under an installed chain.
/// Tables are compared by address, and an absent one is a dangling `Weak`.
#[derive(Clone, Debug, Default)]
pub(super) struct ImportInputs {
    vrps: Weak<rustbgpd_rpki::VrpTable>,
    aspas: Weak<rustbgpd_rpki::AspaTable>,
    datasets: Vec<u64>,
    /// Another change came, and neither happened for it yet.
    unasked: bool,
    /// The peer was asked for a change that the kept routes did not go through.
    /// Nothing shows when it has answered: without RFC 7313 there is no end.
    left: bool,
}

impl PartialEq for ImportInputs {
    fn eq(&self, other: &Self) -> bool {
        self.vrps.ptr_eq(&other.vrps)
            && self.aspas.ptr_eq(&other.aspas)
            && self.datasets == other.datasets
            && self.unasked == other.unasked
    }
}

/// The overflow that just emptied the store, or one family of it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RetentionOverflow {
    /// Families whose queued re-evaluation, or a path that waited for room,
    /// went with the input: only the peer can still send it.
    owed: Vec<Afi>,
}

/// [`ValidationRetention::version`] epoch of the next store.
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    /// Retained routes visited by refresh windows on this thread.
    pub(super) static REFRESH_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Withheld paths looked at for a prefix that changed.
    pub(super) static SIBLING_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static ROOM_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) struct ValidationRetention {
    rule: RetentionRule,
    /// Unique to this store, so a version never matches another store's.
    epoch: u64,
    /// Moves whenever the retained input changes.
    generation: u64,
    /// Per-family state, indexed by [`family_index`].
    coverage: [Coverage; 2],
    /// Per-family input, indexed by [`family_index`].
    routes: [Routes; 2],
    /// [`RetentionRule::All`] bound on `routes`, refreshed by each UPDATE.
    ceilings: [usize; 2],
    /// Prefixes the accepted limits have room for, refreshed with `ceilings`.
    free: [usize; 2],
    /// [`RetentionRule::ValidationDependent`] bound on live rejects across families.
    reject_limit: usize,
    attrs: AttrInternTable,
    /// RFC 7313 windows indexed by [`family_index`].
    sweeps: [RefreshSweep; 2],
    /// Queued re-evaluation had the last turn, so a sweep has the next.
    sweep_next: bool,
    /// The family the last sweep page visited; the other goes first.
    swept: usize,
    /// Whole-family re-evaluation, indexed by [`family_index`].
    walks: [Option<Walk>; 2],
    /// The family the last walk page visited; the other goes first.
    walked: usize,
    scan: Option<DeltaScan>,
    /// Identities a delta covered and the run loop has not replayed yet.
    pending: VecDeque<RetainedKey>,
    queued: HashSet<RetainedKey>,
    /// Routes an accepted-prefix limit withholds, indexed by
    /// [`family_index`]. One that waits to be re-sent in an open refresh is
    /// not listed.
    withheld: [BTreeSet<RetainedKey>; 2],
    /// The same for the Add-Path receive limit.
    capped: [BTreeSet<RetainedKey>; 2],
    /// Prefixes with a path listed in either that has room now.
    offered: [BTreeSet<Prefix>; 2],
    /// What each family's kept routes went through import policy with, or will:
    /// their re-evaluation is queued, or the peer was asked for them. `None`
    /// before the first route. Compared only when a limit is crossed.
    pub(super) judged: [Option<ImportInputs>; 2],
    /// Since the whole store overflowed, the peer was asked for the family.
    asked: [bool; 2],
    /// Input went before its re-evaluation and nobody can send it again: only
    /// a new session puts its routes under the current policy.
    replay_lost: bool,
}

impl ValidationRetention {
    /// `complete` is false when retention starts after routes may already
    /// have been received on this session.
    pub(super) fn new(rule: RetentionRule, complete: bool) -> Self {
        let coverage = if complete {
            Coverage::Complete
        } else {
            Coverage::Missing
        };
        Self {
            rule,
            epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
            generation: 0,
            coverage: [coverage; 2],
            routes: Default::default(),
            ceilings: [PRE_POLICY_CEILING; 2],
            free: [0; 2],
            reject_limit: VALIDATION_REJECT_LIMIT,
            attrs: AttrInternTable::new(),
            sweeps: Default::default(),
            sweep_next: false,
            swept: 1,
            walks: [None; 2],
            walked: 1,
            scan: None,
            pending: VecDeque::new(),
            queued: HashSet::new(),
            withheld: Default::default(),
            capped: Default::default(),
            offered: Default::default(),
            judged: [None, None],
            asked: [false; 2],
            replay_lost: false,
        }
    }

    /// Whether every route the rule covers is represented.
    #[cfg(test)]
    pub(super) fn is_complete(&self) -> bool {
        self.coverage == [Coverage::Complete; 2]
    }

    /// Whether a family lacks only routes a received-prefix limit, or the path
    /// limit together with one, withheld. All others are kept, accepted or not,
    /// so import policy can run over them again.
    fn lacks_only_withheld(&self, afi: Afi) -> bool {
        let family = family_index(afi);
        self.coverage[family] == Coverage::Partial(PrePolicyGap::LimitWithheld)
            && !self.sweeps[family].is_open()
    }

    /// Whether a new import chain can run over the kept input without the peer.
    fn covers_policy(&self, afi: Afi) -> bool {
        self.coverage[family_index(afi)] == Coverage::Complete || self.lacks_only_withheld(afi)
    }

    /// Whether a validation change can run over the kept input. The rejects
    /// that a late switch to [`RetentionRule::All`] lacks hold under every
    /// validation outcome.
    pub(super) fn covers_validation(&self) -> bool {
        [Afi::Ipv4, Afi::Ipv6].into_iter().all(|afi| {
            let family = family_index(afi);
            self.covers_policy(afi)
                || self.coverage[family] == Coverage::Partial(PrePolicyGap::StartedLate)
                    && !self.sweeps[family].is_open()
        })
    }

    /// Whether UPDATEs feed the store: a family is held or being rebuilt.
    pub(super) fn retains_input(&self) -> bool {
        self.retains(Afi::Ipv4) || self.retains(Afi::Ipv6)
    }

    fn retains(&self, afi: Afi) -> bool {
        !matches!(
            self.coverage[family_index(afi)],
            Coverage::Missing | Coverage::Overflowed
        )
    }

    /// Switch rules on a live store, keeping the input the new rule covers and
    /// its queued work. Input kept for validation alone lacks the rejects that
    /// hold under every outcome, so on an Established session it is only
    /// partial for `All`; in the other direction those rejects are dropped,
    /// and withheld routes too.
    fn set_rule(
        &mut self,
        rule: RetentionRule,
        may_have_input: bool,
    ) -> Result<(), RetentionOverflow> {
        if self.rule == rule {
            return Ok(());
        }
        self.rule = rule;
        for coverage in &mut self.coverage {
            *coverage = match *coverage {
                // The other rule's bound says nothing about this one.
                Coverage::Overflowed => Coverage::Missing,
                Coverage::Complete
                | Coverage::Refilling
                | Coverage::Partial(PrePolicyGap::LimitWithheld)
                    if may_have_input && rule == RetentionRule::All =>
                {
                    Coverage::Partial(PrePolicyGap::StartedLate)
                }
                kept => kept,
            };
        }
        if rule == RetentionRule::ValidationDependent {
            for (routes, sweep) in self.routes.iter_mut().zip(&mut self.sweeps) {
                routes.retain(|_, route| {
                    if matches!(
                        route.verdict,
                        RetainedVerdict::Denied
                            | RetainedVerdict::Withheld
                            | RetainedVerdict::Capped
                    ) {
                        sweep.forget(route);
                        return false;
                    }
                    true
                });
            }
            self.withheld = Default::default();
            self.capped = Default::default();
            self.attrs.gc();
            if self.len().1 > self.reject_limit {
                return Err(self.overflow_all());
            }
        }
        Ok(())
    }

    fn overflow_all(&mut self) -> RetentionOverflow {
        let pending = self.has_pending();
        let mut owed = vec![Afi::Ipv4, Afi::Ipv6];
        owed.retain(|&afi| pending || !self.capped[family_index(afi)].is_empty());
        *self = Self::new(self.rule, false);
        self.coverage = [Coverage::Overflowed; 2];
        self.asked = [Afi::Ipv4, Afi::Ipv6].map(|afi| owed.contains(&afi));
        RetentionOverflow { owed }
    }

    /// Drop one family's input and queued work. A withheld route counts as queued
    /// once the accepted limit has room for it. A path that still waits over the
    /// path limit with none of that work left has no room, so the peer owes
    /// nothing for it.
    fn overflow_family(&mut self, afi: Afi) -> RetentionOverflow {
        let family = family_index(afi);
        self.coverage[family] = Coverage::Overflowed;
        self.sweeps[family] = RefreshSweep::default();
        self.generation += 1;
        let routes = std::mem::take(&mut self.routes[family]);
        let withheld = std::mem::take(&mut self.withheld[family]);
        let capped = std::mem::take(&mut self.capped[family]);
        let fits = self.free[family] > 0 && !withheld.is_empty();
        // The intern table goes too, or the family's attribute sets would
        // outlive it. The other family's routes keep the sets they hold.
        free_off_task(
            routes.len(),
            (routes, withheld, capped, std::mem::take(&mut self.attrs)),
        );
        let offered = !self.offered[family].is_empty();
        let walk = self.walks[family].take();
        let looked_up = self.scan.as_ref().is_some_and(|scan| scan.reaches(afi));
        let queued = self.pending.len();
        self.drop_queued(afi);
        RetentionOverflow {
            owed: (walk.is_some() || looked_up || offered || fits || self.pending.len() < queued)
                .then_some(afi)
                .into_iter()
                .collect(),
        }
    }

    /// The queue holds two pages at most: a page is added to one or less, and one
    /// per family only to an empty queue.
    fn drop_queued(&mut self, afi: Afi) {
        self.pending.retain(|key| prefix_afi(key.0) != afi);
        self.queued.retain(|key| prefix_afi(key.0) != afi);
        let offered = std::mem::take(&mut self.offered[family_index(afi)]);
        free_off_task(offered.len(), offered);
    }

    /// Equal versions hold the same input.
    pub(super) fn version(&self) -> (u64, u64) {
        (self.epoch, self.generation)
    }

    /// Whether this store keeps every route given to import policy.
    pub(super) fn holds_pre_policy(&self) -> bool {
        self.rule == RetentionRule::All
    }

    /// Why a family does not hold exactly what the peer announces, or `None`
    /// when it does. Replay asks less ([`Self::covers_policy`]): it skips the
    /// routes a refresh has not confirmed, and the peer's own replay
    /// evaluates those that arrive.
    pub(super) fn gap(&self, afi: Afi) -> Option<PrePolicyGap> {
        let sweep = &self.sweeps[family_index(afi)];
        match self.coverage[family_index(afi)] {
            Coverage::Complete if sweep.is_open() => Some(PrePolicyGap::Refreshing),
            Coverage::Complete if sweep.dead > 0 => Some(PrePolicyGap::Sweeping),
            Coverage::Missing => Some(PrePolicyGap::StartedLate),
            Coverage::Refilling => Some(PrePolicyGap::Refreshing),
            Coverage::Partial(gap) => Some(gap),
            Coverage::Complete => None,
            Coverage::Overflowed => Some(PrePolicyGap::CeilingExceeded),
        }
    }

    /// Routes held for one family, without those a finished refresh ended.
    pub(super) fn held(&self, afi: Afi) -> usize {
        self.routes[family_index(afi)].len() - self.sweeps[family_index(afi)].dead
    }

    /// Retained routes after `after` in key order, of `afi` or of both
    /// families.
    pub(super) fn rows(
        &self,
        afi: Option<Afi>,
        after: Option<&RetainedKey>,
    ) -> impl Iterator<Item = (&RetainedKey, &RetainedRoute)> {
        let start = after.map_or(Bound::Unbounded, |key| Bound::Excluded(*key));
        [Afi::Ipv4, Afi::Ipv6]
            .into_iter()
            .filter(move |&family| afi.is_none_or(|afi| afi == family))
            .flat_map(move |family| {
                self.routes[family_index(family)].range((start, Bound::Unbounded))
            })
    }

    /// Whether queued re-evaluation work remains.
    pub(super) fn has_pending(&self) -> bool {
        self.replay_lost
            || self.evaluating()
            || self.offered.iter().any(|offered| !offered.is_empty())
    }

    /// Whether routes are queued by name, or still to be looked up.
    fn evaluating(&self) -> bool {
        !self.pending.is_empty() || self.scan.is_some() || self.walks.iter().any(Option::is_some)
    }

    /// Whether an ended refresh window left routes to remove.
    pub(super) fn sweeping(&self) -> bool {
        self.sweeps.iter().any(|sweep| sweep.dead > 0)
    }

    /// Give this turn to the sweep if it has work. Queued re-evaluation, when
    /// `replayable`, gets every other turn.
    fn take_sweep_turn(&mut self, replayable: bool) -> bool {
        let sweep = self.sweeping() && (self.sweep_next || !replayable);
        self.sweep_next = !sweep;
        sweep
    }

    /// Remove the dead routes among the next `limit` routes of one family.
    pub(super) fn sweep_page(&mut self, limit: usize) {
        let Some(family) = [1 - self.swept, self.swept]
            .into_iter()
            .find(|&family| self.sweeps[family].dead > 0)
        else {
            return;
        };
        self.swept = family;
        self.sweep_family_page(family, limit);
    }

    /// Even if peer input wins every turn, a family holds at most twice its
    /// peak live rows P, including the dead rows awaiting reclamation. Three
    /// visits per addition are enough for that, so an UPDATE pays no more:
    /// one socket read can hold many small ones.
    ///
    /// By induction over the refreshes that ended: when the oldest remaining
    /// dead row expired, the table, which may already have held dead rows, had
    /// at most 2P. The cursor has not made a lap since. For A additions it
    /// visited at least 3A rows, at most that table plus A, so A <= P. Only
    /// rows live just before that expiry and these additions are still present.
    pub(super) fn sweep_before_update(&mut self, evaluated: &[EvaluatedRoute]) {
        if !self.sweeping() {
            return;
        }
        let mut counts = [0_usize; 2];
        for (key, retain) in evaluated {
            let family = family_index(prefix_afi(key.0));
            // A revival adds a live row, but a buffer of replacements for
            // one live key must not drain the table before the next command.
            let sweep = &self.sweeps[family];
            if retain.is_some()
                && sweep.dead > 0
                && self.routes[family]
                    .get(key)
                    .is_none_or(|route| sweep.is_dead(route))
            {
                counts[family] += 1;
            }
        }
        for (family, count) in counts.into_iter().enumerate() {
            let mut budget = 3 * count;
            while budget > 0 && self.sweeps[family].dead > 0 {
                // A short page wraps the cursor; spend the balance at the start.
                budget -= self.sweep_family_page(family, budget.min(REPLAY_CHUNK));
            }
        }
    }

    fn sweep_family_page(&mut self, family: usize, limit: usize) -> usize {
        let sweep = &self.sweeps[family];
        let start = sweep.cursor.map_or(Bound::Unbounded, Bound::Excluded);
        let mut visited = 0;
        let mut last = None;
        let mut dead = Vec::new();
        for (key, route) in self.routes[family]
            .range((start, Bound::Unbounded))
            .take(limit)
        {
            visited += 1;
            last = Some(*key);
            if sweep.is_dead(route) {
                dead.push(*key);
            }
        }
        #[cfg(test)]
        REFRESH_VISITS.set(REFRESH_VISITS.get() + visited);
        // A short page reached the end: the next one starts over.
        self.sweeps[family].cursor = last.filter(|_| visited == limit);
        for key in dead {
            self.remove(&key);
        }
        visited
    }

    /// Physical identities (including sweep work) and live, charged rejects.
    pub(super) fn len(&self) -> (usize, usize) {
        (
            self.routes.iter().map(Routes::len).sum(),
            self.sweeps.iter().map(|sweep| sweep.rejected).sum(),
        )
    }

    /// `Some(accepted)` for a retained identity.
    #[cfg(test)]
    pub(super) fn retained(&self, key: &RetainedKey) -> Option<bool> {
        self.family(key)
            .get(key)
            .map(|route| route.verdict == RetainedVerdict::Accepted)
    }

    /// The attributes kept for a retained identity.
    #[cfg(test)]
    pub(super) fn retained_attrs(&self, key: &RetainedKey) -> Option<&Arc<AttrSet>> {
        self.family(key).get(key).map(|route| &route.attrs)
    }

    #[cfg(test)]
    pub(super) fn coverage(&self, afi: Afi) -> Coverage {
        self.coverage[family_index(afi)]
    }

    #[cfg(test)]
    pub(super) fn start_at_last_window(&mut self) {
        for (sweep, routes) in self.sweeps.iter_mut().zip(&self.routes) {
            assert!(routes.is_empty() && !sweep.is_open());
            sweep.window = u32::MAX;
            sweep.ended = u32::MAX;
        }
    }

    #[cfg(test)]
    pub(super) fn set_reject_limit(&mut self, limit: usize) {
        self.reject_limit = limit;
    }

    /// Reset for a new session.
    pub(super) fn clear(&mut self) {
        *self = Self::new(self.rule, true);
    }

    fn family(&self, key: &RetainedKey) -> &Routes {
        &self.routes[family_index(prefix_afi(key.0))]
    }

    /// Share one allocation per distinct attribute set.
    pub(super) fn intern(&mut self, mut attrs: Arc<AttrSet>) -> Arc<AttrSet> {
        self.attrs.intern(&mut attrs);
        attrs
    }

    /// Forget an identity: withdrawn, re-announced, or rejected for a reason
    /// no validation change can reverse. Returns whether it was retained.
    pub(super) fn remove(&mut self, key: &RetainedKey) -> bool {
        let family = family_index(prefix_afi(key.0));
        let Some(route) = self.routes[family].remove(key) else {
            return false;
        };
        self.generation += 1;
        self.withheld[family].remove(key);
        self.capped[family].remove(key);
        self.sweeps[family].forget(&route);
        self.attrs.release(&route.attrs);
        true
    }

    /// Forget an evaluated route that is not kept. Under
    /// [`RetentionRule::All`] only a route a received-prefix limit, or the path
    /// limit together with one, withheld gets here, and it is a gap in the
    /// family's input. Those limits also bound the store, so it has no room for
    /// the route.
    fn omit(&mut self, key: &RetainedKey) {
        self.remove(key);
        let coverage = &mut self.coverage[family_index(prefix_afi(key.0))];
        if self.rule == RetentionRule::All
            && matches!(coverage, Coverage::Complete | Coverage::Refilling)
        {
            *coverage = Coverage::Partial(PrePolicyGap::LimitWithheld);
        }
    }

    /// Retain one route. A reject beyond [`VALIDATION_REJECT_LIMIT`] empties
    /// the store (and its queue) and leaves it incomplete until the session
    /// resets. Under [`RetentionRule::All`] a new identity past the family's
    /// ceiling empties that family; a replacement never does, so a limit
    /// lowered below the current table keeps it.
    pub(super) fn insert(
        &mut self,
        key: RetainedKey,
        attrs: Arc<AttrSet>,
        reach: RetainedReach,
        verdict: RetainedVerdict,
        received_at: ReceivedAt,
    ) -> Result<(), RetentionOverflow> {
        let afi = prefix_afi(key.0);
        let family = family_index(afi);
        if !self.retains(afi) {
            return Ok(());
        }
        let generation = self.generation;
        // A dead route is not one to replace: the peer's announcement is new.
        let live = self.routes[family]
            .get(&key)
            .filter(|held| !self.sweeps[family].is_dead(held));
        let replaced = live.is_some();
        let unchanged = live.is_some_and(|held| {
            Arc::ptr_eq(&held.attrs, &attrs) && held.reach == reach && held.verdict == verdict
        });
        self.remove(&key);
        let accepted = verdict == RetainedVerdict::Accepted;
        match self.rule {
            RetentionRule::ValidationDependent
                if !accepted && self.len().1 >= self.reject_limit =>
            {
                return Err(self.overflow_all());
            }
            RetentionRule::All if !replaced && self.held(afi) >= self.ceilings[family] => {
                return Err(self.overflow_family(afi));
            }
            _ => {}
        }
        // The same announcement again is no change to a reader.
        self.generation = generation + u64::from(!unchanged);
        let sweep = &mut self.sweeps[family];
        sweep.current += 1;
        if !accepted {
            sweep.rejected += 1;
            sweep.current_rejected += 1;
        }
        let window = sweep.window;
        self.routes[family].insert(
            key,
            RetainedRoute {
                attrs,
                reach,
                verdict,
                received_at,
                window,
            },
        );
        if verdict == RetainedVerdict::Withheld {
            self.withheld[family].insert(key);
        } else if verdict == RetainedVerdict::Capped {
            self.capped[family].insert(key);
        }
        Ok(())
    }

    /// Whether a limit withholds a route. `None` when the store cannot say:
    /// input is being re-sent, or is missing and none that is kept is withheld.
    pub(super) fn withholds(&self, afi: Afi) -> Option<bool> {
        let family = family_index(afi);
        let withholds = !self.withheld[family].is_empty();
        (!self.sweeps[family].is_open() && (withholds || self.holds_family(afi)))
            .then_some(withholds)
    }

    /// Whether everything a limit withholds from the family is kept, or being
    /// re-sent.
    pub(super) fn holds_family(&self, afi: Afi) -> bool {
        self.rule == RetentionRule::All && self.coverage[family_index(afi)] == Coverage::Complete
    }

    /// Whether [`Self::queue_withheld`] has something to queue.
    fn withheld_fits(&self, free: [usize; 2]) -> bool {
        self.withheld
            .iter()
            .zip(free)
            .any(|(withheld, free)| free > 0 && !withheld.is_empty())
    }

    /// Look at withheld routes again, one path of as many prefixes as the
    /// accepted limits have room for. Evaluation takes a route off the list or
    /// uses up the room, so this ends.
    fn queue_withheld(&mut self, free: [usize; 2]) {
        if self.has_pending() {
            return;
        }
        for (withheld, free) in self.withheld.iter().zip(free) {
            let mut left = free;
            let mut last = None;
            for key in withheld.iter().take(REPLAY_CHUNK) {
                if last == Some(key.0) {
                    continue;
                }
                if left == 0 {
                    break;
                }
                left -= 1;
                last = Some(key.0);
                if self.queued.insert(*key) {
                    self.pending.push_back(*key);
                }
            }
        }
    }

    /// Up to `limit` paths of `prefix` that a limit no longer withholds: those
    /// that waited for the prefix to be `accepted`, and as many as it has room
    /// for of those over the path limit.
    fn siblings(
        &self,
        prefix: Prefix,
        (accepted, free): (bool, usize),
        limit: usize,
    ) -> Vec<RetainedKey> {
        let family = family_index(prefix_afi(prefix));
        let paths = (prefix, 0)..=(prefix, u32::MAX);
        let withheld = self.withheld[family].range(paths.clone());
        let siblings: Vec<_> = withheld
            .take(if accepted { limit } else { 0 })
            .chain(self.capped[family].range(paths).take(free))
            .take(limit)
            .copied()
            .collect();
        #[cfg(test)]
        SIBLING_VISITS.set(SIBLING_VISITS.get() + siblings.len());
        siblings
    }

    /// Whether a limit withholds a route that is kept.
    pub(super) fn lists_withheld(&self) -> bool {
        let mut lists = self.withheld.iter().chain(&self.capped);
        lists.any(|listed| !listed.is_empty())
    }

    /// Whether the path limit withholds a route that is kept.
    pub(super) fn is_capped(&self, key: &RetainedKey) -> bool {
        self.capped[family_index(prefix_afi(key.0))].contains(key)
    }

    /// Prefixes with a kept path over the path limit, which may have room again.
    pub(super) fn capped_prefixes(&self) -> impl Iterator<Item = Prefix> {
        self.capped.iter().flatten().map(|key| key.0)
    }

    /// Whether a refresh is open and the peer has yet to re-send the route.
    pub(super) fn awaits_refresh(&self, key: &RetainedKey) -> bool {
        let sweep = &self.sweeps[family_index(prefix_afi(key.0))];
        sweep.is_open()
            && self
                .family(key)
                .get(key)
                .is_some_and(|route| sweep.is_stale(route) && !sweep.is_dead(route))
    }

    /// Import policy now refuses an accepted route the peer has yet to
    /// re-send. It stays, still waiting, unless the rule does not keep it. A
    /// reject beyond [`VALIDATION_REJECT_LIMIT`] is as in [`Self::insert`].
    pub(super) fn refuse_awaited(
        &mut self,
        key: &RetainedKey,
        verdict: Option<RetainedVerdict>,
    ) -> Result<(), RetentionOverflow> {
        let Some(verdict) = verdict else {
            self.remove(key);
            return Ok(());
        };
        let family = family_index(prefix_afi(key.0));
        if self.rule == RetentionRule::ValidationDependent
            && self.routes[family]
                .get(key)
                .is_some_and(RetainedRoute::accepted)
            && self.len().1 >= self.reject_limit
        {
            return Err(self.overflow_all());
        }
        if let Some(route) = self.routes[family].get_mut(key) {
            self.sweeps[family].rejected += usize::from(route.accepted());
            route.verdict = verdict;
            self.generation += 1;
        }
        Ok(())
    }

    /// Queue the families whose routes did not all go through import policy
    /// with `inputs`, and will not either. Returns whether there was one.
    fn judge_again(&mut self, inputs: &ImportInputs) -> bool {
        let mut queued = false;
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let family = family_index(afi);
            if self.held(afi) > 0 && self.judged[family].as_ref() != Some(inputs) {
                self.judged[family] = Some(inputs.clone());
                self.start_walk(afi);
                queued = true;
            }
        }
        queued
    }

    /// The session was told of the table `delta` leads to. Only the one in use
    /// counts: for a newer one another change is yet to come, and the kept
    /// routes may have gone through that one already.
    fn judge_table(&mut self, delta: &ValidationDelta, now: &ImportInputs) {
        for judged in self.judged.iter_mut().flatten() {
            match delta {
                ValidationDelta::Rpki(Some((_, table))) if table.ptr_eq(&now.vrps) => {
                    judged.vrps.clone_from(table);
                }
                ValidationDelta::Aspa(Some((_, table))) if table.ptr_eq(&now.aspas) => {
                    judged.aspas.clone_from(table);
                }
                _ => {}
            }
        }
    }

    /// Every retained identity whose prefix equals or is more specific than
    /// `covering`: exactly the routes an RFC 6811 outcome change under a VRP
    /// for `covering` can reach. One ordered range, never a store scan; it
    /// starts behind `after`, one of its routes.
    fn covered(
        &self,
        covering: Prefix,
        after: Option<RetainedKey>,
    ) -> impl Iterator<Item = &RetainedKey> {
        // Derived `Prefix` order is (family, address, length), so every
        // contained prefix lies between the covering prefix and the last
        // host route inside it; nothing else does.
        let last = match covering {
            Prefix::V4(prefix) => {
                let host = u32::MAX.checked_shr(u32::from(prefix.len)).unwrap_or(0);
                Prefix::V4(Ipv4Prefix {
                    addr: Ipv4Addr::from(u32::from(prefix.addr) | host),
                    len: 32,
                })
            }
            Prefix::V6(prefix) => {
                let host = u128::MAX.checked_shr(u32::from(prefix.len)).unwrap_or(0);
                Prefix::V6(Ipv6Prefix {
                    addr: Ipv6Addr::from(u128::from(prefix.addr) | host),
                    len: 128,
                })
            }
        };
        self.routes[family_index(prefix_afi(covering))]
            .range((
                after.map_or(Bound::Included((covering, 0)), Bound::Excluded),
                Bound::Included((last, u32::MAX)),
            ))
            .map(|(key, _)| key)
    }

    /// Re-evaluate every retained identity `delta` can affect. A full change
    /// covers all of them. The routes of any other are looked up in pages, the
    /// first at once; a second one before that ends covers them all too.
    pub(super) fn enqueue(&mut self, delta: &ValidationDelta) {
        let full = matches!(
            delta,
            ValidationDelta::Rpki(None) | ValidationDelta::Aspa(None)
        );
        if full || self.scan.is_some() {
            self.walk_all();
            return;
        }
        self.scan = Some(DeltaScan {
            delta: delta.clone(),
            entry: 0,
            after: None,
            visited: 0,
        });
        self.scan_page(REPLAY_CHUNK);
    }

    /// Every route is re-evaluated, so none needs to be looked up.
    fn walk_all(&mut self) {
        self.scan = None;
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            self.start_walk(afi);
        }
    }

    /// Queue what the delta covers among the next `limit` routes and VRPs,
    /// unless more are waiting: a walk goes first, and a queue that grew behind
    /// it would be scanned whole when the next one starts.
    fn scan_page(&mut self, limit: usize) {
        if self.pending.len() > limit {
            return;
        }
        let Some(mut scan) = self.scan.take() else {
            return;
        };
        let mut hits = Vec::new();
        let mut visited = 0;
        let mut entries = 0;
        let done = match &scan.delta {
            ValidationDelta::Rpki(Some((vrps, _))) => {
                entries = vrps.len();
                while visited < limit
                    && let Some(vrp) = vrps.get(scan.entry)
                {
                    let left = limit - visited;
                    let found = hits.len();
                    if let Some(covering) = vrp_covering_prefix(vrp) {
                        hits.extend(self.covered(covering, scan.after).take(left));
                    }
                    let found = hits.len() - found;
                    if found == left {
                        scan.after = hits.last().copied();
                    } else {
                        scan.after = None;
                        scan.entry += 1;
                    }
                    visited += found.max(1);
                }
                scan.entry == vrps.len()
            }
            ValidationDelta::Aspa(Some((changed, _))) => {
                // One AS_PATH check per distinct attribute set of the page.
                let mut affected: HashMap<*const AttrSet, bool> = HashMap::new();
                let after = scan.after;
                for (key, route) in self.rows(None, after.as_ref()).take(limit) {
                    visited += 1;
                    scan.after = Some(*key);
                    if *affected
                        .entry(Arc::as_ptr(&route.attrs))
                        .or_insert_with(|| {
                            route.attrs.iter().any(|attr| match attr {
                                PathAttribute::AsPath(path) => {
                                    path.asns().any(|asn| changed.contains(&asn))
                                }
                                _ => false,
                            })
                        })
                    {
                        hits.push(*key);
                    }
                }
                visited < limit
            }
            ValidationDelta::Rpki(None) | ValidationDelta::Aspa(None) => true,
        };
        for key in hits {
            // One that only waits to be removed is not work for the limits.
            if !self.is_dead(&key) && self.queued.insert(key) {
                self.pending.push_back(key);
            }
        }
        scan.visited += visited;
        if done {
            return;
        }
        if scan.visited > self.len().0 + entries {
            // VRPs that overlap this much cost more to look up than to replay.
            self.walk_all();
        } else {
            self.scan = Some(scan);
        }
    }

    /// Re-evaluate one family, from its first route on. A walk under way goes
    /// on, and runs once more for what it has passed already. Either way it
    /// comes past everything queued.
    /// Without a route it is done at once: work that changes nothing must not
    /// open an allowance for the other family.
    fn start_walk(&mut self, afi: Afi) {
        self.drop_queued(afi);
        if self.held(afi) == 0 {
            return;
        }
        let walk = self.walks[family_index(afi)].get_or_insert(Walk::START);
        walk.again |= walk.next != Bound::Unbounded;
    }

    /// The path limit went up: a walk gives the room to the paths over it.
    pub(super) fn walk_capped(&mut self) {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            if !self.capped[family_index(afi)].is_empty() {
                self.start_walk(afi);
            }
        }
    }

    /// The import chain changed: what a walk passed went through the older one.
    fn restart_walks(&mut self) {
        for walk in self.walks.iter_mut().flatten() {
            *walk = Walk::START;
        }
    }

    /// The next `limit` identities of the family walks, and the families whose
    /// pass they end. The family that did not fill the last page goes first,
    /// so a walk that is always asked to run again leaves room for the other.
    fn walk_page(&mut self, limit: usize) -> (Vec<RetainedKey>, Vec<Afi>) {
        let mut page = Vec::new();
        let mut ended = Vec::new();
        for family in [1 - self.walked, self.walked] {
            let Some(walk) = self.walks[family] else {
                continue;
            };
            let before = page.len();
            page.extend(
                self.routes[family]
                    .range((walk.next, Bound::Unbounded))
                    .take(limit - before)
                    .map(|(key, _)| *key),
            );
            if page.len() == limit {
                if let Some(last) = page[before..].last() {
                    self.walks[family] = Some(Walk {
                        next: Bound::Excluded(*last),
                        ..walk
                    });
                }
                self.walked = family;
                break;
            }
            self.walks[family] = walk.again.then_some(Walk::START);
            ended.push([Afi::Ipv4, Afi::Ipv6][family]);
        }
        (page, ended)
    }

    /// Take up to `limit` identities, those of a walk first and queued ones
    /// after; those still retained are grouped
    /// into one synthetic UPDATE per (attribute set, reach). An identity
    /// withdrawn or replaced since it was queued replays its current input or
    /// nothing. One still awaiting the peer's refresh replay is skipped, unless
    /// it is accepted: import policy may refuse it now, and until the refresh
    /// ends it would count against the limits. Also returns the families whose
    /// walk ends with this chunk.
    fn take_chunk(&mut self, limit: usize) -> (Vec<ReplayGroup>, Vec<Afi>) {
        self.scan_page(limit);
        let mut groups: Vec<ReplayGroup> = Vec::new();
        let mut index: HashMap<(*const AttrSet, RetainedReach), usize> = HashMap::new();
        // Every identity taken counts, replayed or skipped, so one turn stays
        // bounded even when most of the queue is skipped.
        let (mut keys, walked) = self.walk_page(limit);
        let queued = self.pending.len().min(limit - keys.len());
        // A lookup may queue what the walk of this page comes to as well.
        let walking: HashSet<RetainedKey> = if queued > 0 {
            keys.iter().copied().collect()
        } else {
            HashSet::new()
        };
        for key in self.pending.drain(..queued) {
            self.queued.remove(&key);
            if !walking.contains(&key) {
                keys.push(key);
            }
        }
        for key in keys {
            let sweep = &self.sweeps[family_index(prefix_afi(key.0))];
            let Some(route) = self.family(&key).get(&key).filter(|route| {
                !sweep.is_stale(route) || route.accepted() && !sweep.is_dead(route)
            }) else {
                continue;
            };
            match index.entry((Arc::as_ptr(&route.attrs), route.reach)) {
                std::collections::hash_map::Entry::Occupied(slot) => {
                    groups[*slot.get()].2.push((key, route.received_at));
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(groups.len());
                    groups.push((
                        route.reach,
                        Arc::clone(&route.attrs),
                        vec![(key, route.received_at)],
                    ));
                }
            }
        }
        (groups, walked)
    }

    /// Open an RFC 7313 window. An incomplete family starts rebuilding,
    /// except that validation-reject overflow lasts until session reset.
    pub(super) fn begin_refresh(&mut self, afi: Afi) {
        let family = family_index(afi);
        if self.coverage[family] == Coverage::Overflowed
            && self.rule == RetentionRule::ValidationDependent
        {
            return;
        }
        // Out of numbers, start empty: the peer is re-sending this family,
        // which also answers for any queued re-evaluation.
        if self.sweeps[family].window == u32::MAX {
            self.overflow_family(afi);
        }
        self.sweeps[family].open();
        // The peer's replay evaluates them again.
        let withheld = std::mem::take(&mut self.withheld[family]);
        let capped = std::mem::take(&mut self.capped[family]);
        free_off_task(withheld.len() + capped.len(), (withheld, capped));
        if self.coverage[family] != Coverage::Complete {
            self.coverage[family] = Coverage::Refilling;
        }
    }

    /// Close the window: identities the peer did not re-send are gone, and
    /// a rebuilt family is complete. `unicast`: the negotiated unicast
    /// families. `timed_out`: the deadline closed it, not the peer's `EoRR`.
    ///
    /// A timeout sweeps the Adj-RIB-In exactly as an `EoRR` does, so a family
    /// that was complete when the window opened still holds what stands there
    /// and stays complete. `All` only refuses to start coverage on a refresh
    /// the peer did not finish.
    pub(super) fn end_refresh(&mut self, afi: Afi, unicast: &[Afi], timed_out: bool) {
        let family = family_index(afi);
        let sweep = &mut self.sweeps[family];
        if !sweep.is_open() {
            return;
        }
        sweep.ended = sweep.window;
        sweep.dead = self.routes[family].len() - sweep.current;
        sweep.rejected = sweep.current_rejected;
        // A family this session did not negotiate has no input to miss, even
        // if this window leaves `afi` incomplete.
        for other in [Afi::Ipv4, Afi::Ipv6] {
            if other != afi && !unicast.contains(&other) {
                self.coverage[family_index(other)] = Coverage::Complete;
            }
        }
        if timed_out
            && self.rule == RetentionRule::All
            && self.coverage[family] != Coverage::Complete
        {
            self.coverage[family] = Coverage::Partial(PrePolicyGap::RefreshTimedOut);
            return;
        }
        if self.coverage[family] != Coverage::Refilling {
            return;
        }
        self.coverage[family] = Coverage::Complete;
    }

    /// Rows one family occupies, dead ones included.
    #[cfg(test)]
    pub(super) fn family_rows(&self, afi: Afi) -> usize {
        self.routes[family_index(afi)].len()
    }

    /// Whether an ended refresh left this retained identity to be removed.
    pub(super) fn is_dead(&self, key: &RetainedKey) -> bool {
        let sweep = &self.sweeps[family_index(prefix_afi(key.0))];
        sweep.dead > 0
            && self
                .family(key)
                .get(key)
                .is_some_and(|route| sweep.is_dead(route))
    }
}

/// Every way to drop a store ends here: a session reset or end, the setting
/// turned off, and an overflow of the whole store.
impl Drop for ValidationRetention {
    fn drop(&mut self) {
        free_off_task(
            self.len().0,
            (
                std::mem::take(&mut self.routes),
                std::mem::take(&mut self.attrs),
                std::mem::take(&mut self.pending),
                std::mem::take(&mut self.queued),
                std::mem::take(&mut self.withheld),
                std::mem::take(&mut self.capped),
                std::mem::take(&mut self.offered),
            ),
        );
    }
}

/// Free retained input holding `routes` routes. A full table takes longer
/// than a session may stall, so more than one replay chunk goes to the
/// blocking pool.
fn free_off_task(routes: usize, input: impl Send + 'static) {
    if routes > REPLAY_CHUNK
        && let Ok(runtime) = tokio::runtime::Handle::try_current()
    {
        drop(runtime.spawn_blocking(move || drop(input)));
    }
}

/// Whether a denied route could be admitted under some other validation
/// outcome, so a later VRP or ASPA change may reverse the deny. A reject that
/// holds for every outcome is not retained.
fn reject_depends_on_validation(chain: Option<&PolicyChain>, ctx: &RouteContext<'_>) -> bool {
    use rustbgpd_wire::{AspaValidation, RpkiValidation};
    let Some(chain) = chain else {
        return false;
    };
    let rpki: &[RpkiValidation] = if chain.requires_rpki_validation() {
        &[
            RpkiValidation::Valid,
            RpkiValidation::Invalid,
            RpkiValidation::NotFound,
        ]
    } else {
        &[ctx.validation_state]
    };
    let aspa: &[AspaValidation] = if chain.requires_aspa_validation() {
        &[
            AspaValidation::Valid,
            AspaValidation::Invalid,
            AspaValidation::Unknown,
        ]
    } else {
        &[ctx.aspa_state]
    };
    rpki.iter().any(|&validation_state| {
        aspa.iter().any(|&aspa_state| {
            let alternative = RouteContext {
                validation_state,
                aspa_state,
                ..*ctx
            };
            // Hypothetical outcomes: the compiled IR's non-counting evaluator
            // keeps them out of the policy hit counters.
            chain.compiled().evaluate(&alternative).action == PolicyAction::Permit
        })
    })
}

/// The prefix a VRP covers (its `max_len` gates only `Valid`).
fn vrp_covering_prefix(entry: &rustbgpd_rpki::VrpEntry) -> Option<Prefix> {
    match entry.prefix {
        IpAddr::V4(addr) if entry.prefix_len <= 32 => {
            Some(Prefix::V4(Ipv4Prefix::new(addr, entry.prefix_len)))
        }
        IpAddr::V6(addr) if entry.prefix_len <= 128 => {
            Some(Prefix::V6(Ipv6Prefix::new(addr, entry.prefix_len)))
        }
        _ => None,
    }
}

impl PeerSession {
    /// Answer [`crate::PeerCommand::RevalidateImport`] and queue the covered
    /// work. The answer is final before any route is re-evaluated.
    pub(super) fn revalidate_import(&mut self, delta: &ValidationDelta) -> ImportRevalidation {
        if self.fsm.state() != SessionState::Established {
            return ImportRevalidation::NotEstablished;
        }
        let inputs = self.import_inputs();
        let Some(store) = self
            .validation_retention
            .as_mut()
            .filter(|store| store.covers_validation())
        else {
            // The peer will be asked: what is kept has not been evaluated with
            // this change.
            self.await_replay_request();
            return ImportRevalidation::Incomplete;
        };
        store.enqueue(delta);
        if matches!(
            delta,
            ValidationDelta::Rpki(None) | ValidationDelta::Aspa(None)
        ) {
            store.judged = [Some(inputs.clone()), Some(inputs)];
        } else {
            store.judge_table(delta, &inputs);
        }
        self.hold_limits_for_queued_replay();
        let Some(store) = self.validation_retention.as_ref() else {
            return ImportRevalidation::Incomplete;
        };
        let (retained, retained_rejects) = store.len();
        info!(
            peer = %self.peer_label,
            queued = store.pending.len(),
            looking_up = store.scan.is_some(),
            whole_table = store.walks.iter().any(Option::is_some),
            retained,
            retained_rejects,
            "RFC 9324 local import re-evaluation queued"
        );
        // FlowSpec import sees the destination prefix's RPKI state but is not
        // retained; those families keep Route Refresh.
        let refresh_families = match delta {
            ValidationDelta::Rpki(_) => self
                .negotiated_families()
                .iter()
                .copied()
                .filter(|&(_, safi)| safi == Safi::FlowSpec)
                .collect(),
            ValidationDelta::Aspa(_) => Vec::new(),
        };
        ImportRevalidation::Local { refresh_families }
    }

    /// Settle what the last run-loop turn left, wherever queued work ended:
    /// the setting may have been turned off while it was waited for. Returns
    /// whether re-evaluation and a refresh sweep have work.
    pub(super) fn begin_retention_turn(&mut self) -> (bool, bool) {
        let replaying = self.revalidation_pending();
        if !self.config.retain_pre_policy
            && !replaying
            && self
                .validation_retention
                .as_ref()
                .is_some_and(|store| store.rule == RetentionRule::All)
        {
            self.apply_configured_retention();
        }
        self.publish_retained_routes();
        (replaying, self.retention_sweeping())
    }

    /// An ordinary turn before the first establishment must not claim the
    /// label of a session this actor may replace.
    pub(super) fn publish_retained_routes(&mut self) {
        if self.retained_routes_published.is_some()
            || (self.config.retain_pre_policy && self.fsm.state() == SessionState::Established)
        {
            self.sync_owned_retained_routes();
        }
    }

    /// The manager's ownership handoff and a live setting change also
    /// publish the empty store before the first connection. Collision
    /// candidates receive setting changes too, but do not own the gauge.
    pub(super) fn sync_owned_retained_routes(&mut self) {
        if !self.session_telemetry_metric_lease.active
            && !self.established.registration().promotion_committed()
        {
            return;
        }
        if self.config.retain_pre_policy {
            let count = self
                .validation_retention
                .as_ref()
                .map_or(0, |store| store.held(Afi::Ipv4) + store.held(Afi::Ipv6));
            let gauge = self
                .retained_routes_published
                .get_or_insert_with(|| self.metrics.claim_import_retained_routes(&self.peer_label));
            let count = i64::try_from(count).unwrap_or(i64::MAX);
            if gauge.get() != count {
                gauge.set(count);
            }
        } else {
            self.retained_routes_published = None;
            self.metrics
                .set_import_retained_routes(&self.peer_label, None);
        }
    }

    /// Whether the run loop has a refresh sweep to advance. It sends nothing,
    /// so it also runs while input is parked.
    pub(super) fn retention_sweeping(&self) -> bool {
        self.validation_retention
            .as_ref()
            .is_some_and(ValidationRetention::sweeping)
    }

    /// Whether the run loop has re-evaluation work to advance: queued, or
    /// withheld routes the accepted limits now have room for.
    pub(super) fn revalidation_pending(&self) -> bool {
        self.fsm.state() == SessionState::Established
            && self.validation_retention.as_ref().is_some_and(|store| {
                store.has_pending() || store.withheld_fits(self.free_accepted_slots())
            })
    }

    /// What import policy reads now besides the chain.
    fn import_inputs(&self) -> ImportInputs {
        let mut inputs = ImportInputs::default();
        let Some(policy) = &self.import_policy else {
            return inputs;
        };
        // ASPA is always unknown for iBGP, so the session is not told of it.
        let ibgp = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_asn == self.config.peer.local_asn);
        if let Some(tables) = self.validation_rx.as_ref().map(|rx| rx.borrow()) {
            if policy.requires_rpki_validation() {
                inputs.vrps = tables
                    .vrp_table
                    .as_ref()
                    .map_or_else(Weak::new, Arc::downgrade);
            }
            if policy.requires_aspa_validation() && !ibgp {
                inputs.aspas = tables
                    .aspa_table
                    .as_ref()
                    .map_or_else(Weak::new, Arc::downgrade);
            }
        }
        let datasets = policy.compiled().referenced_datasets();
        inputs
            .datasets
            .extend(datasets.map(|slot| slot.handle.pin().generation));
        inputs
    }

    /// What import policy reads now, if `parsed` can bring a family its first
    /// kept route. Taken before that route is evaluated: with data that changes
    /// meanwhile, the family counts as evaluated with the older, and not with
    /// what its routes never saw.
    pub(super) fn inputs_before_first_route(&self, parsed: &ParsedUpdate) -> Option<ImportInputs> {
        let store = self.validation_retention.as_ref()?;
        // Withdrawals in the same UPDATE go first and can take the last ones.
        let first = |afi| {
            let unreach = parsed.attributes.iter().map(|attr| match attr {
                PathAttribute::MpUnreachNlri(mp) if mp.afi == afi && mp.safi == Safi::Unicast => {
                    mp.withdrawn.len()
                }
                _ => 0,
            });
            let body = usize::from(afi == Afi::Ipv4) * parsed.withdrawn.len();
            store.retains(afi) && store.held(afi) <= body + unreach.sum::<usize>()
        };
        let mut announced = parsed.attributes.iter().filter_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) if mp.safi == Safi::Unicast => Some(mp.afi),
            _ => None,
        });
        (!parsed.announced.is_empty() && first(Afi::Ipv4) || announced.any(first))
            .then(|| self.import_inputs())
    }

    /// Kept routes are queued to be evaluated again: until that is done,
    /// accepted routes count under old and new results together.
    pub(super) fn hold_limits_for_queued_replay(&mut self) {
        let store = self.validation_retention.as_ref();
        if store.is_some_and(ValidationRetention::has_pending) {
            self.hold_import_limits();
        }
    }

    /// Whether accepted routes of the family, or too many paths of one of its
    /// prefixes, can close the session.
    fn accepted_routes_can_close(&self, afi: Afi) -> bool {
        let config = &self.config;
        let family = match afi {
            Afi::Ipv4 => config.max_prefixes_ipv4,
            _ => config.max_prefixes_ipv6,
        };
        config.max_prefix_action == MaxPrefixAction::Shutdown
            && (config.max_prefixes.or(family).is_some()
                || config.peer.paths_limit_receive_max != 0
                    && self.receives_add_path_for_family((afi, Safi::Unicast)))
    }

    /// If a limit can close the session, queue the family's kept routes unless
    /// they were evaluated with the tables in use: the next route may cross the
    /// limit before the peer sends them again. Returns whether it did.
    pub(super) fn evaluate_with_tables_in_use(&mut self, afi: Afi) -> bool {
        let inputs = self.import_inputs();
        let can_close = self.accepted_routes_can_close(afi);
        let Some(store) = self
            .validation_retention
            .as_mut()
            .filter(|store| can_close && store.covers_validation())
        else {
            return false;
        };
        // One without an address is not there, or not read.
        let unseen = |judged: &ImportInputs| {
            !inputs.vrps.ptr_eq(&Weak::new()) && !inputs.vrps.ptr_eq(&judged.vrps)
                || !inputs.aspas.ptr_eq(&Weak::new()) && !inputs.aspas.ptr_eq(&judged.aspas)
        };
        let queued = store.judged[family_index(afi)].as_ref().is_some_and(unseen);
        if queued {
            store.judged[family_index(afi)] = Some(inputs);
            store.start_walk(afi);
            self.hold_limits_for_queued_replay();
        }
        queued
    }

    /// The peer was asked for the family. For a policy or a dataset, the kept
    /// routes count as evaluated from here on. For a table they do only when
    /// they are evaluated here. All are, if a limit can close the session and the
    /// limits are held or a path is over the path limit: it may close over the
    /// result before the peer has answered. Otherwise they are `left`, and the end
    /// of the next hold evaluates them. A request without a change queues nothing
    /// and leaves nothing, or repeating it would raise what the limits allow.
    pub(super) fn import_replay_left_to_peer(&mut self, afi: Afi) {
        if self.evaluate_with_tables_in_use(afi) {
            return;
        }
        let can_close = self.accepted_routes_can_close(afi);
        let holding = self.holds_import_limits();
        let mut inputs = self.import_inputs();
        let mut queued = false;
        if let Some(store) = self.validation_retention.as_mut()
            && let Some(judged) = &mut store.judged[family_index(afi)]
        {
            // One without an address is not there, or not read.
            if !inputs.vrps.ptr_eq(&Weak::new()) {
                inputs.vrps.clone_from(&judged.vrps);
            }
            if !inputs.aspas.ptr_eq(&Weak::new()) {
                inputs.aspas.clone_from(&judged.aspas);
            }
            let changed = *judged != inputs;
            queued =
                changed && can_close && (holding || !store.capped[family_index(afi)].is_empty());
            inputs.left = !queued && (changed || judged.left);
            *judged = inputs;
            if queued {
                store.start_walk(afi);
            }
        }
        if queued {
            self.hold_limits_for_queued_replay();
        }
    }

    /// More routes are accepted than a limit allows. Some of them may only
    /// wait to be evaluated again, for a change whose re-evaluation is queued
    /// or that this session has yet to be told of. Returns whether that is so
    /// and the limits now allow for it.
    pub(super) fn hold_limits_for_replay(&mut self) -> bool {
        let inputs = self.import_inputs();
        let holding = self.holds_import_limits();
        let Some(store) = self
            .validation_retention
            .as_mut()
            .filter(|store| store.covers_validation())
        else {
            return false;
        };
        let waits = store.judge_again(&inputs) || !holding && store.has_pending();
        if waits {
            self.hold_import_limits();
        }
        waits
    }

    /// End the hold once nothing is left to evaluate again here. What the peer
    /// was asked for does not count: it may never send it, nor say that it did.
    pub(super) async fn settle_import_replay(&mut self) {
        if self.holds_import_limits()
            && !self.revalidation_pending()
            && !self.evaluate_left_to_peer()
        {
            self.settle_import_allowance().await;
        }
    }

    /// The hold is about to end. It covered evaluations in an order of our own,
    /// so the limits must not apply to routes that wait for the peer since
    /// before: queue those too, where they can close the session. Returns
    /// whether that left work.
    fn evaluate_left_to_peer(&mut self) -> bool {
        let families = [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, self.accepted_routes_can_close(afi)));
        let inputs = self.import_inputs();
        let Some(store) = self
            .validation_retention
            .as_mut()
            .filter(|store| store.covers_validation())
        else {
            return false;
        };
        for (afi, can_close) in families {
            let judged = &mut store.judged[family_index(afi)];
            if can_close && judged.as_ref().is_some_and(|judged| judged.left) {
                *judged = Some(inputs.clone());
                store.start_walk(afi);
            }
        }
        self.hold_limits_for_queued_replay();
        self.revalidation_pending()
    }

    /// Spend one run-loop turn on the store: a page of a refresh sweep, or a
    /// chunk of queued re-evaluation when `replayable`.
    pub(super) async fn advance_retention(&mut self, replayable: bool) {
        let Some(store) = self.validation_retention.as_mut() else {
            return;
        };
        if store.take_sweep_turn(replayable) {
            store.sweep_page(REPLAY_CHUNK);
        } else if replayable {
            self.advance_revalidation().await;
        }
    }

    /// Replay one bounded chunk of queued identities through the ordinary
    /// inbound path, against the current snapshot.
    pub(super) async fn advance_revalidation(&mut self) {
        let Some(store) = self.validation_retention.as_mut() else {
            return;
        };
        if store.replay_lost {
            self.reset_for_lost_replay().await;
            return;
        }
        self.queue_offered();
        let free = self.free_accepted_slots();
        let Some(store) = self.validation_retention.as_mut() else {
            return;
        };
        store.queue_withheld(free);
        // The last page of a walk ends it before the routes on it are evaluated.
        debug_assert!(
            self.config.max_prefix_action != MaxPrefixAction::Shutdown
                || !store.walks.iter().any(Option::is_some)
                || self
                    .import_allowance
                    .as_ref()
                    .is_some_and(|allowance| allowance.held.is_some()),
            "a walk under \"shutdown\" that does not hold the limits"
        );
        let (groups, walked) = store.take_chunk(REPLAY_CHUNK);
        let mut prefixes: Vec<_> = groups
            .iter()
            .flat_map(|(_, _, keys)| keys)
            .map(|&((prefix, _), _)| prefix)
            .collect();
        for (reach, attrs, keys) in groups {
            let times: RetainedTimes = keys.iter().copied().collect();
            let mut attributes = attrs.to_vec();
            let announced = match reach {
                RetainedReach::Body => keys
                    .iter()
                    .filter_map(|&((prefix, path_id), _)| match prefix {
                        Prefix::V4(prefix) => Some(Ipv4NlriEntry { path_id, prefix }),
                        Prefix::V6(_) => None,
                    })
                    .collect(),
                RetainedReach::Mp {
                    afi,
                    next_hop,
                    link_local_next_hop,
                } => {
                    // Retention holds the imported next hop, so a link-local
                    // alone was normalized from `[::, LL]`, or arrived bare
                    // with capability 77. Replay the 32-octet form, which a
                    // scoped session validates with or without the
                    // capability and normalizes back to the same route.
                    let (next_hop, link_local_next_hop) = match (next_hop, link_local_next_hop) {
                        (IpAddr::V6(link_local), None) if is_ipv6_link_local(&link_local) => {
                            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), Some(link_local))
                        }
                        unchanged => unchanged,
                    };
                    attributes.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                        afi,
                        safi: Safi::Unicast,
                        next_hop,
                        link_local_next_hop,
                        announced: keys
                            .iter()
                            .map(|&((prefix, path_id), _)| NlriEntry { path_id, prefix })
                            .collect(),
                        flowspec_announced: Vec::new(),
                        evpn_announced: Vec::new(),
                        bgpls_announced: Vec::new(),
                        vpn_announced: Vec::new(),
                        labeled_announced: Vec::new(),
                        rtc_announced: Vec::new(),
                        vpn_flowspec_announced: vec![],
                    })));
                    Vec::new()
                }
            };
            let mut parsed = ParsedUpdate::default();
            parsed.attributes = attributes;
            parsed.announced = announced;
            self.process_local_replay(parsed, &times).await;
            // The replay may have dropped the last route with this set.
            if let Some(store) = self.validation_retention.as_mut() {
                store.attrs.release(&attrs);
            }
            if self.fsm.state() != SessionState::Established {
                return;
            }
        }
        prefixes.dedup();
        self.offer_siblings(prefixes);
        for afi in walked {
            self.gr_retained_connection
                .end_local_import_replay(afi, Safi::Unicast);
        }
    }

    /// The paths a prefix can have before a further one is withheld.
    pub(super) fn path_cap(&self) -> u16 {
        match self.path_receive_limit() {
            (cap, MaxPrefixAction::Warning) => cap.max(DEFAULT_ADD_PATH_RECEIVE_MAX),
            (cap, _) => cap,
        }
    }

    /// Whether `prefix` is accepted, and how many of its kept paths can be, too.
    /// Rejected ones take up no room of theirs: either they do not count, or
    /// the kept paths count with them.
    fn path_room(&self, prefix: Prefix) -> (bool, usize) {
        #[cfg(test)]
        ROOM_PROBES.set(ROOM_PROBES.get() + 1);
        let free = usize::from(self.path_cap()).saturating_sub(self.accepted_paths(prefix));
        (self.has_accepted_identity(prefix), free)
    }

    /// Offer the limits the kept paths of `prefixes`, which just changed.
    pub(super) fn offer_siblings(&mut self, prefixes: impl IntoIterator<Item = Prefix>) {
        for prefix in prefixes {
            let room = self.path_room(prefix);
            let Some(store) = self
                .validation_retention
                .as_mut()
                .filter(|store| store.lists_withheld())
            else {
                return;
            };
            if !store.siblings(prefix, room, 1).is_empty() {
                store.offered[family_index(prefix_afi(prefix))].insert(prefix);
            }
        }
    }

    /// Queue a page of offered paths, once all other work is done: a walk may
    /// still come past them. Evaluation takes each off its list, and offers its
    /// prefix again for the rest.
    fn queue_offered(&mut self) {
        let mut left = REPLAY_CHUNK;
        while left > 0
            && let Some(store) = self.validation_retention.as_mut()
            && (left < REPLAY_CHUNK || !store.evaluating())
            && let Some(prefix) = store.offered.iter_mut().find_map(BTreeSet::pop_first)
        {
            let room = self.path_room(prefix);
            if let Some(store) = self.validation_retention.as_mut() {
                let paths = store.siblings(prefix, room, left);
                left -= paths.len().max(1);
                store.queued.extend(&paths);
                store.pending.extend(paths);
            }
        }
    }

    /// The family of a prefix that is full while a further path of it is kept.
    /// Paths that have room again only wait for their turn: with nothing queued
    /// there are none, and the first prefix answers this.
    pub(super) fn capped_family(&self) -> Option<Afi> {
        let store = self.validation_retention.as_ref()?;
        store
            .capped_prefixes()
            .find(|&prefix| self.path_room(prefix).1 == 0)
            .map(prefix_afi)
    }

    /// Whether a path over the path limit is kept, as import policy may still
    /// refuse another path of its prefix. With a received-prefix limit refused
    /// paths count too, and both limits together bound the store.
    /// Then only one that is counted stays: it was kept before that limit.
    pub(super) fn keeps_capped(&self, key: RetainedKey) -> bool {
        (!self.tracks_received(key.0) || self.rejected_paths.contains(&key))
            && (self.keeps_withheld()
                || self.config.max_prefix_action == MaxPrefixAction::Shutdown
                    && self.validation_retention.is_some())
    }

    /// A received-prefix limit was added. While there is one, each kept route
    /// that is not accepted counts as a rejected path, and leaves that count
    /// when the peer withdraws it or a refresh ends without it. The peer
    /// announced these before the limit, so all count, also those over the path
    /// limit: a prefix must not leave the count, or be new to an evaluation,
    /// while one of its routes is kept.
    ///
    /// One turn walks the kept routes, as the start of a refresh does.
    pub(super) fn count_kept_rejects(&mut self, afi: Afi) {
        let Some(store) = &self.validation_retention else {
            return;
        };
        let kept: Vec<_> = store
            .rows(Some(afi), None)
            .filter(|(key, route)| !route.accepted() && !store.is_dead(key))
            .map(|(key, _)| (*key, store.awaits_refresh(key)))
            .collect();
        for ((prefix, path_id), awaits_refresh) in kept {
            self.count_rejected_path(prefix, path_id);
            if awaits_refresh {
                self.refresh_accounting_await_rejected(prefix, path_id);
            }
            self.log_counted_excess(prefix, path_id);
        }
    }

    /// Whether a unicast path over the path limit is kept, to be judged later.
    pub(super) fn waits_over_path_limit(&self, path: &ExceededPath) -> bool {
        let PathCapKey::Prefix(prefix) = path.key else {
            return false;
        };
        self.validation_retention
            .as_ref()
            .is_some_and(|store| store.is_capped(&(prefix, path.path_id)))
    }

    /// Whether a route of this replay took the rejects over their bound: a path
    /// over the path limit cannot wait here any more. One behind it may still
    /// make room, so it is up to the peer to send it again.
    pub(super) fn asks_for_lost_paths(&self) -> bool {
        self.config.max_prefix_action == MaxPrefixAction::Shutdown
            && self.validation_retention.as_ref().is_some_and(|store| {
                store.rule == RetentionRule::ValidationDependent
                    && store.coverage == [Coverage::Overflowed; 2]
            })
    }

    /// Leave these paths of a replay, over the path limit and not kept, to the
    /// peer if [`Self::asks_for_lost_paths`]. It is asked once for each family.
    pub(super) fn ask_for_lost_paths(&mut self, lost: &mut Vec<ExceededPath>) {
        if !self.asks_for_lost_paths() {
            return;
        }
        let Some(store) = self.validation_retention.as_mut() else {
            return;
        };
        let mut owed = Vec::new();
        for path in lost.drain(..) {
            let afi = path.family.0;
            if !std::mem::replace(&mut store.asked[family_index(afi)], true) {
                owed.push(afi);
            }
        }
        self.refresh_unicast_after_overflow(&owed);
    }

    /// Whether paths over the path limit may only be so until a replay is done.
    /// After the deadline that holds for the kept ones in it, which are judged
    /// at its end, and no longer for what the peer sends.
    pub(super) fn capped_during_replay(&mut self, from_wire: bool) -> bool {
        self.config.max_prefix_action == MaxPrefixAction::Shutdown
            && (self.holds_import_limits() || self.hold_limits_for_replay())
            && (!from_wire || self.import_allowance.as_ref().is_some_and(|a| !a.expired))
    }

    /// End a session that holds routes an older policy accepted and cannot get
    /// them again. An automated reset keeps the reconnect backoff.
    async fn reset_for_lost_replay(&mut self) {
        warn!(
            peer = %self.peer_label,
            "retained routes were dropped before the current import policy ran over them, and the \
             peer cannot send them again; resetting the session"
        );
        self.local_notification_teardown = true;
        let reason = rustbgpd_wire::notification::encode_shutdown_communication(
            "import policy change needs the routes again",
        );
        self.drive_fsm(Event::AdministrativeReset {
            reason: Some(reason),
        })
        .await;
    }

    /// The import chain changed under replay that is still running.
    pub(super) fn restart_retained_replay(&mut self) {
        if let Some(store) = self.validation_retention.as_mut() {
            store.restart_walks();
        }
        self.await_replay_request();
    }

    /// A change that may be left to the peer. Until a request for it, no kept
    /// route counts as evaluated.
    fn await_replay_request(&mut self) {
        if let Some(store) = self.validation_retention.as_mut() {
            for judged in store.judged.iter_mut().flatten() {
                judged.unasked = true;
            }
        }
    }

    /// Apply one UPDATE's effect on the store: forget `forget`, then retain or
    /// forget each evaluated identity (`Some((reach, verdict))` = retain).
    /// `inputs` is from [`Self::inputs_before_first_route`].
    pub(super) fn update_validation_retention(
        &mut self,
        forget: impl IntoIterator<Item = RetainedKey>,
        evaluated: Vec<EvaluatedRoute>,
        inputs: Option<&ImportInputs>,
        received_at: impl Fn(RetainedKey) -> ReceivedAt,
        attrs: impl FnOnce() -> Arc<AttrSet>,
    ) {
        // Kept again, whatever the reason that it is not accepted: it counts
        // as received beyond the refresh that is open.
        for (key, retain) in &evaluated {
            if retain.is_some_and(|(_, verdict)| verdict != RetainedVerdict::Accepted) {
                self.refresh_accounting_replay_rejected(key.0, key.1);
            }
        }
        let Some(store) = self.validation_retention.as_mut() else {
            return;
        };
        // An identity both withdrawn and announced is a replacement, not a
        // removal and a new route: its evaluation below settles it.
        let mut replaced: Option<HashSet<RetainedKey>> = None;
        for key in forget {
            let replaced =
                replaced.get_or_insert_with(|| evaluated.iter().map(|(key, _)| *key).collect());
            if !replaced.contains(&key) {
                store.remove(&key);
            }
        }
        if evaluated.is_empty() {
            return;
        }
        let first = [Afi::Ipv4, Afi::Ipv6].map(|afi| {
            store.held(afi) == 0 && evaluated.iter().any(|(key, _)| prefix_afi(key.0) == afi)
        });
        let bounds = (store.rule == RetentionRule::All)
            .then(|| (self.insert_ceilings(), self.free_accepted_slots()));
        let Some(store) = self.validation_retention.as_mut() else {
            return;
        };
        if let Some(bounds) = bounds {
            (store.ceilings, store.free) = bounds;
        }
        for (judged, first) in store.judged.iter_mut().zip(first) {
            if first && let Some(inputs) = inputs {
                *judged = Some(inputs.clone());
            }
        }
        // Intern only what will be held: a set no route references is never
        // counted as removed, so nothing would sweep it.
        let attrs = evaluated
            .iter()
            .any(|(key, retain)| retain.is_some() && store.retains(prefix_afi(key.0)))
            .then(|| store.intern(attrs()));
        let mut overflows = Vec::new();
        for (key, retain) in evaluated {
            match (retain, attrs.as_ref()) {
                (Some((reach, verdict)), Some(shared)) => {
                    if let Err(overflow) =
                        store.insert(key, Arc::clone(shared), reach, verdict, received_at(key))
                    {
                        overflows.push((prefix_afi(key.0), overflow));
                    }
                }
                (Some(_), None) => {}
                (None, _) => store.omit(&key),
            }
        }
        for (afi, overflow) in overflows {
            self.note_retention_overflow(afi, &overflow);
        }
    }

    /// Report an overflow, and owe the peer's replay for queued re-evaluation
    /// that went with the input. Nothing else asks for a refresh here: a table
    /// above its ceiling would refill and overflow without end.
    pub(super) fn note_retention_overflow(&mut self, afi: Afi, overflow: &RetentionOverflow) {
        let all = self
            .validation_retention
            .as_ref()
            .is_some_and(|store| store.rule == RetentionRule::All);
        if all {
            warn!(
                peer = %self.peer_label,
                ?afi,
                recovery = self.retention_recovery(),
                "retained pre-policy routes exceeded the family's bound and were dropped"
            );
        } else {
            warn!(
                peer = %self.peer_label,
                limit = VALIDATION_REJECT_LIMIT,
                "RFC 9324 retained validation rejects exceeded the per-session bound; \
                 this session falls back to Route Refresh until it resets"
            );
        }
        self.refresh_unicast_after_overflow(&overflow.owed);
    }

    /// Whether a route refresh makes incomplete pre-policy input whole again.
    /// Only RFC 7313 marks where a peer's replay ends; without it the session
    /// has to reset.
    pub(super) fn refresh_completes_retention(&self) -> bool {
        self.negotiated
            .as_ref()
            .is_some_and(|n| n.peer_route_refresh && n.peer_enhanced_route_refresh)
    }

    fn retention_recovery(&self) -> &'static str {
        if self.refresh_completes_retention() {
            PrePolicyAction::RouteRefresh.as_str()
        } else {
            PrePolicyAction::SessionReset.as_str()
        }
    }

    /// Per-family bound under `retain_pre_policy`: what the received-prefix
    /// limit admits, times the configured Add-Path receive limit when the
    /// family receives Add-Path, else [`PRE_POLICY_CEILING`].
    pub(super) fn pre_policy_ceilings(&self) -> [usize; 2] {
        [
            (Afi::Ipv4, self.config.max_prefixes_received_ipv4),
            (Afi::Ipv6, self.config.max_prefixes_received_ipv6),
        ]
        .map(|(afi, bound)| {
            let Some(bound) = bound.map(|bound| bound as usize) else {
                return PRE_POLICY_CEILING;
            };
            if !self.receives_add_path_for_family((afi, Safi::Unicast)) {
                return bound;
            }
            match self.config.peer.paths_limit_receive_max {
                0 => bound.max(PRE_POLICY_CEILING),
                paths => bound.saturating_mul(usize::from(paths)),
            }
        })
    }

    /// The bound at which a new route costs the family its kept routes. Where
    /// `block` limits both prefixes and paths, only routes kept from before a
    /// limit was set or lowered are above [`Self::pre_policy_ceilings`], and a
    /// route the limits still admit must not drop them.
    fn insert_ceilings(&self) -> [usize; 2] {
        self.pre_policy_ceilings().map(|ceiling| {
            if self.blocks_over_limit() {
                ceiling.max(PRE_POLICY_CEILING)
            } else {
                ceiling
            }
        })
    }

    /// The rule this configuration and import chain call for, if any.
    pub(super) fn retention_rule(
        retain_pre_policy: bool,
        local_revalidation: bool,
        policy: Option<&PolicyChain>,
    ) -> Option<RetentionRule> {
        if retain_pre_policy {
            Some(RetentionRule::All)
        } else {
            (local_revalidation && Self::import_chain_needs_validation(policy))
                .then_some(RetentionRule::ValidationDependent)
        }
    }

    /// Only negotiated IPv4 or IPv6 unicast can have input that predates
    /// retention. With neither, no refresh window can ever rebuild the store.
    fn may_have_unicast_input(&self) -> bool {
        self.fsm.state() == SessionState::Established
            && self
                .negotiated_families()
                .iter()
                .any(|family| matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)))
    }

    /// Start, stop or switch retention. Starting mid-session cannot see routes
    /// already received: the store stays incomplete (Route Refresh fallback)
    /// until an RFC 7313 window has rebuilt every unicast family, or the
    /// session resets.
    ///
    /// The setting turned off lets queued re-evaluation finish first: a peer
    /// without Route Refresh cannot send the input again.
    pub(super) fn apply_retention_rule(&mut self, rule: Option<RetentionRule>) {
        let leaves_all = rule != Some(RetentionRule::All)
            && self
                .validation_retention
                .as_ref()
                .is_some_and(|store| store.rule == RetentionRule::All);
        if leaves_all && self.revalidation_pending() {
            return;
        }
        let Some(rule) = rule else {
            self.validation_retention = None;
            return;
        };
        let may_have_input = self.may_have_unicast_input();
        let Some(store) = self.validation_retention.as_mut() else {
            self.validation_retention = Some(ValidationRetention::new(rule, !may_have_input));
            return;
        };
        if let Err(overflow) = store.set_rule(rule, may_have_input) {
            // Only the validation rule's store-wide bound can trip here.
            self.note_retention_overflow(Afi::Ipv4, &overflow);
        }
    }

    pub(super) fn apply_configured_retention(&mut self) {
        self.apply_retention_rule(Self::retention_rule(
            self.config.retain_pre_policy,
            self.local_revalidation,
            self.import_policy.as_ref(),
        ));
    }

    /// Apply a live `retain_pre_policy` change. On an Established session only
    /// a completed RFC 7313 window makes the input whole, so ask for one; a
    /// peer without it cannot prove where a replay ends.
    pub(super) fn set_retain_pre_policy(&mut self, retain: bool) {
        if std::mem::replace(&mut self.config.retain_pre_policy, retain) == retain {
            return;
        }
        self.apply_configured_retention();
        self.sync_owned_retained_routes();
        if let Some(store) = self.validation_retention.as_mut().filter(|_| retain) {
            // The RPKI rule may have kept the store, but readers see the
            // setting start over.
            store.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(epoch) = self.bmp_epoch.as_ref() {
            self.attach_bmp_pre_source(epoch);
        }
        if !retain || !self.may_have_unicast_input() {
            return;
        }
        let recovery = self.retention_recovery();
        info!(
            peer = %self.peer_label,
            recovery,
            "pre-policy retention started on a live session and is incomplete"
        );
        if !self.refresh_completes_retention() {
            return;
        }
        for (afi, safi) in self.negotiated_unicast() {
            if let Err(error) = self.send_route_refresh(afi, safi) {
                warn!(
                    peer = %self.peer_label,
                    ?afi,
                    %error,
                    "could not request the refresh that completes pre-policy retention"
                );
            }
        }
    }

    /// Whether a route an accepted-prefix limit withholds is kept.
    pub(super) fn keeps_withheld(&self) -> bool {
        self.validation_retention
            .as_ref()
            .is_some_and(|store| store.rule == RetentionRule::All)
    }

    /// How the store keeps a route import policy denied, or `None` if it does
    /// not. The verdict matters under [`RetentionRule::All`] only for a later
    /// return to the validation rule.
    pub(super) fn denied_verdict(&self, ctx: &RouteContext<'_>) -> Option<RetainedVerdict> {
        let all = self.keeps_withheld();
        if (!all || self.local_revalidation)
            && reject_depends_on_validation(self.import_policy.as_ref(), ctx)
        {
            return Some(RetainedVerdict::DeniedByValidation);
        }
        all.then_some(RetainedVerdict::Denied)
    }

    /// Whether the kept input of one family is everything its Adj-RIB-In was
    /// made from, so import policy can run over it again without the peer.
    /// Anything less would leave routes on an older chain's result, or, for
    /// those a limit withheld, needs a peer that can send them again.
    pub(super) fn retained_input_covers(&self, family: (Afi, Safi)) -> bool {
        self.retained_input_covers_session(family) && !self.rib_may_retain(family)
    }

    /// The same for the routes of this session alone. Until End-of-RIB the RIB
    /// may also hold routes from before a graceful restart.
    fn retained_input_covers_session(&self, family: (Afi, Safi)) -> bool {
        let refreshes = self
            .negotiated
            .as_ref()
            .is_some_and(|negotiated| negotiated.peer_route_refresh);
        self.config.retain_pre_policy
            && self.fsm.state() == SessionState::Established
            && self.negotiated_unicast().contains(&family)
            && self.validation_retention.as_ref().is_some_and(|store| {
                store.gap(family.0).is_none() || !refreshes && store.lacks_only_withheld(family.0)
            })
    }

    /// Whether running the kept input again settles what the family is asked
    /// for now. A changed chain needs every row of the RIB evaluated. Changed
    /// data does not: rows from before a graceful restart keep their result
    /// until End-of-RIB, as they do while the peer is away.
    fn retained_input_settles(&self, family: (Afi, Safi)) -> bool {
        self.retained_input_covers(family)
            || self.retained_input_covers_session(family)
                && !self
                    .gr_retained_connection
                    .import_replay_owed(|owed| owed == family)
    }

    /// Whether every accepted route can be evaluated again under a new import
    /// chain: the peer can send it again, or it is kept.
    pub(super) fn import_replay_available(&self) -> bool {
        self.replay_available(Self::retained_input_covers)
    }

    /// Whether a new import chain has to wait only for the peer's End-of-RIB:
    /// the session keeps every route the peer sent on this connection.
    pub(super) fn import_replay_awaits_end_of_rib(&self) -> bool {
        !self.import_replay_available()
            && self.replay_available(Self::retained_input_covers_session)
    }

    /// Whether every route of this session can be evaluated again with new
    /// data: a dataset, or RPKI or ASPA tables.
    pub(super) fn import_data_replay_available(&self) -> bool {
        self.replay_available(Self::retained_input_settles)
    }

    fn replay_available(&self, kept: impl Fn(&Self, (Afi, Safi)) -> bool) -> bool {
        self.negotiated.as_ref().is_some_and(|n| {
            n.peer_route_refresh
                || self.config.retain_pre_policy
                    && self
                        .negotiated_families()
                        .iter()
                        .filter(|&&family| super::commands::requests_route_refresh(family))
                        .all(|&family| kept(self, family))
        })
    }

    /// Run the kept input of one family through import policy again, in
    /// chunks from the run loop. Returns false, with nothing queued, when that
    /// does not settle the family: only the peer can replay it then.
    pub(super) fn replay_retained_family(&mut self, family: (Afi, Safi)) -> bool {
        if !self.retained_input_settles(family) {
            return false;
        }
        let (afi, safi) = family;
        let inputs = self.import_inputs();
        if let Some(store) = self.validation_retention.as_mut() {
            store.start_walk(afi);
            store.judged[family_index(afi)] = Some(inputs);
        }
        self.gr_retained_connection
            .begin_local_import_replay(afi, safi);
        let store = self.validation_retention.as_ref();
        if store.is_some_and(|store| store.walks[family_index(afi)].is_none()) {
            self.gr_retained_connection
                .end_local_import_replay(afi, safi);
            if self.import_allowance.is_some() {
                // The next turn settles what this family may have been last for.
                self.hold_import_limits();
            }
        }
        self.hold_limits_for_queued_replay();
        info!(peer = %self.peer_label, ?afi, "re-evaluating retained routes instead of a route refresh");
        true
    }

    pub(super) fn negotiated_unicast(&self) -> Vec<(Afi, Safi)> {
        self.negotiated_families()
            .iter()
            .copied()
            .filter(|&(afi, safi)| safi == Safi::Unicast && matches!(afi, Afi::Ipv4 | Afi::Ipv6))
            .collect()
    }

    /// Ask the peer to replay the unicast families in `owed`, whose queued
    /// re-evaluation was dropped.
    fn refresh_unicast_after_overflow(&mut self, owed: &[Afi]) {
        let mut families = self.negotiated_unicast();
        families.retain(|(afi, _)| owed.contains(afi));
        for &(afi, safi) in &families {
            self.gr_retained_connection
                .abandon_local_import_replay(afi, safi);
        }
        let refresh_capable = self
            .negotiated
            .as_ref()
            .is_some_and(|negotiated| negotiated.peer_route_refresh);
        let mut lost = false;
        for (afi, safi) in families {
            let result = if refresh_capable {
                self.send_route_refresh(afi, safi)
            } else {
                Err("peer did not negotiate Route Refresh".to_owned())
            };
            if let Err(error) = result {
                lost = true;
                warn!(
                    peer = %self.peer_label,
                    ?afi,
                    %error,
                    "RFC 9324 overflow fallback could not request Route Refresh; \
                     queued re-evaluation for this family is lost"
                );
            }
        }
        if let Some(store) = self
            .validation_retention
            .as_mut()
            .filter(|store| store.rule == RetentionRule::All)
        {
            // The run loop resets the session: this is the middle of an UPDATE.
            store.replay_lost |= lost;
        }
    }
}

/// Index into the store's per-family arrays.
pub(super) fn family_index(afi: Afi) -> usize {
    usize::from(afi != Afi::Ipv4)
}

pub(super) fn prefix_afi(prefix: Prefix) -> Afi {
    match prefix {
        Prefix::V4(_) => Afi::Ipv4,
        Prefix::V6(_) => Afi::Ipv6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(addr: [u8; 4], len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(addr), len))
    }

    fn v6(addr: &str, len: u8) -> Prefix {
        Prefix::V6(Ipv6Prefix::new(addr.parse().unwrap(), len))
    }

    fn store(prefixes: &[Prefix]) -> ValidationRetention {
        let mut store = ValidationRetention::new(RetentionRule::ValidationDependent, true);
        let attrs = AttrSet::new(Vec::new());
        for &prefix in prefixes {
            store
                .insert(
                    (prefix, 0),
                    Arc::clone(&attrs),
                    RetainedReach::Body,
                    RetainedVerdict::Accepted,
                    ReceivedAt::now(),
                )
                .unwrap();
        }
        store
    }

    #[test]
    fn covered_returns_exactly_the_contained_prefixes() {
        let inside = [
            v4([10, 0, 0, 0], 16),
            v4([10, 0, 128, 0], 17),
            v4([10, 0, 255, 255], 32),
        ];
        let outside = [
            v4([10, 0, 0, 0], 8),
            v4([10, 1, 0, 0], 16),
            v4([9, 255, 255, 255], 32),
            v6("::", 0),
        ];
        let all: Vec<_> = inside.iter().chain(&outside).copied().collect();
        let store = store(&all);
        let mut got: Vec<_> = store
            .covered(v4([10, 0, 0, 0], 16), None)
            .map(|(prefix, _)| *prefix)
            .collect();
        got.sort();
        let mut want = inside.to_vec();
        want.sort();
        assert_eq!(got, want);

        let store = store_v6();
        let got: Vec<_> = store
            .covered(v6("2001:db8::", 32), None)
            .map(|(prefix, _)| *prefix)
            .collect();
        assert_eq!(got, vec![v6("2001:db8::", 32), v6("2001:db8:ffff::", 48)]);
        assert_eq!(store.covered(v6("::", 0), None).count(), 3);
        assert_eq!(store.covered(v4([0, 0, 0, 0], 0), None).count(), 0);
    }

    fn store_v6() -> ValidationRetention {
        store(&[
            v6("2001:db8::", 32),
            v6("2001:db8:ffff::", 48),
            v6("2001:db9::", 32),
        ])
    }

    #[test]
    fn reject_overflow_empties_and_stays_incomplete() {
        let mut store = ValidationRetention::new(RetentionRule::ValidationDependent, true);
        store.set_reject_limit(2);
        let attrs = AttrSet::new(Vec::new());
        let reject = |store: &mut ValidationRetention, last: u8| {
            store.insert(
                (v4([192, 0, 2, last], 32), 0),
                AttrSet::new(Vec::new()),
                RetainedReach::Body,
                RetainedVerdict::DeniedByValidation,
                ReceivedAt::now(),
            )
        };
        reject(&mut store, 1).unwrap();
        reject(&mut store, 2).unwrap();
        // Replacing an existing reject does not count twice; accepts never count.
        reject(&mut store, 2).unwrap();
        store
            .insert(
                (v4([10, 0, 0, 0], 8), 0),
                Arc::clone(&attrs),
                RetainedReach::Body,
                RetainedVerdict::Accepted,
                ReceivedAt::now(),
            )
            .unwrap();
        store.enqueue(&ValidationDelta::Rpki(None));
        assert!(store.has_pending());
        assert_eq!(
            reject(&mut store, 3),
            Err(RetentionOverflow {
                owed: vec![Afi::Ipv4, Afi::Ipv6]
            })
        );
        assert!(!store.is_complete());
        assert_eq!(store.len(), (0, 0));
        assert!(!store.has_pending(), "queued work goes with the store");
        // Not even a refresh window rebuilds it before the session resets.
        store.begin_refresh(Afi::Ipv4);
        assert!(!store.retains_input());
        store
            .insert(
                (v4([1, 1, 1, 1], 32), 0),
                attrs,
                RetainedReach::Body,
                RetainedVerdict::Accepted,
                ReceivedAt::now(),
            )
            .unwrap();
        assert_eq!(store.len(), (0, 0), "an incomplete store retains nothing");
        store.clear();
        assert!(store.is_complete());
    }

    /// A path that waits over the path limit goes with the store. Only its own
    /// family is owed, and nothing is where no path waits.
    #[test]
    fn a_reject_overflow_owes_the_family_of_a_waiting_path() {
        for (verdict, owed) in [
            (RetainedVerdict::Capped, vec![Afi::Ipv6]),
            (RetainedVerdict::DeniedByValidation, vec![]),
        ] {
            let mut store = ValidationRetention::new(RetentionRule::ValidationDependent, true);
            store.reject_limit = 1;
            let mut insert = |prefix, verdict| {
                store.insert(
                    (prefix, 1),
                    AttrSet::new(Vec::new()),
                    RetainedReach::Body,
                    verdict,
                    ReceivedAt::now(),
                )
            };
            insert(v6("2001:db8::", 32), verdict).unwrap();
            assert_eq!(
                insert(v4([192, 0, 2, 0], 24), RetainedVerdict::DeniedByValidation),
                Err(RetentionOverflow { owed })
            );
        }
    }

    #[test]
    fn refresh_window_drops_unreplayed_identities() {
        let a = v4([192, 0, 2, 0], 24);
        let b = v4([198, 51, 100, 0], 24);
        let c = v6("2001:db8::", 32);
        let mut store = store(&[a, b, c]);
        store.begin_refresh(Afi::Ipv4);
        assert!(store.awaits_refresh(&(a, 0)));
        assert!(!store.awaits_refresh(&(c, 0)));
        // The peer re-sends `a`; `b` never comes back.
        let attrs = AttrSet::new(Vec::new());
        store
            .insert(
                (a, 0),
                attrs,
                RetainedReach::Body,
                RetainedVerdict::Accepted,
                ReceivedAt::now(),
            )
            .unwrap();
        assert!(!store.awaits_refresh(&(a, 0)));
        store.end_refresh(Afi::Ipv4, &[Afi::Ipv4, Afi::Ipv6], false);
        assert!(store.is_dead(&(b, 0)));
        store.sweep_page(REPLAY_CHUNK);
        assert!(store.retained(&(a, 0)).is_some());
        assert!(store.retained(&(b, 0)).is_none());
        assert!(store.retained(&(c, 0)).is_some());
    }

    /// Marking a route for a refresh must not cost memory.
    #[test]
    fn the_window_number_fits_in_padding() {
        #[expect(dead_code, reason = "only its size matters")]
        struct WithoutWindow {
            attrs: Arc<AttrSet>,
            reach: RetainedReach,
            verdict: RetainedVerdict,
            received_at: ReceivedAt,
        }
        assert_eq!(size_of::<RetainedRoute>(), size_of::<WithoutWindow>());
    }

    /// The numbering starts over with an empty family that the window refills,
    /// so no old route can pass for one the peer just sent.
    #[test]
    fn a_family_out_of_window_numbers_refills() {
        let mut store = ValidationRetention::new(RetentionRule::All, true);
        let put = |store: &mut ValidationRetention, prefix| {
            store
                .insert(
                    (prefix, 0),
                    AttrSet::new(Vec::new()),
                    RetainedReach::Body,
                    RetainedVerdict::Accepted,
                    ReceivedAt::now(),
                )
                .unwrap();
        };
        let (a, b) = (v4([192, 0, 2, 0], 24), v4([198, 51, 100, 0], 24));
        store.sweeps[0].window = u32::MAX;
        store.sweeps[0].ended = u32::MAX;
        put(&mut store, a);
        put(&mut store, b);
        store.begin_refresh(Afi::Ipv4);
        assert_eq!(store.coverage(Afi::Ipv4), Coverage::Refilling);
        put(&mut store, a);
        store.end_refresh(Afi::Ipv4, &[Afi::Ipv4], false);
        assert_eq!(store.gap(Afi::Ipv4), None);
        assert_eq!(store.held(Afi::Ipv4), 1);
        assert!(store.retained(&(a, 0)).is_some());
    }

    /// A rule change inside the first window after rollover does not prove
    /// full pre-policy coverage.
    #[test]
    fn taking_over_an_open_window_respects_the_last_window_number() {
        let mut store = store(&[v4([192, 0, 2, 0], 24)]);
        store.sweeps[0].window = u32::MAX;
        store.sweeps[0].ended = u32::MAX;
        store.begin_refresh(Afi::Ipv4);
        store.set_rule(RetentionRule::All, true).unwrap();
        assert!(store.gap(Afi::Ipv4).is_some());
        store.end_refresh(Afi::Ipv4, &[Afi::Ipv4], false);
        assert_eq!(store.len(), (0, 0));
        assert!(store.gap(Afi::Ipv4).is_some(), "started late");
        store.begin_refresh(Afi::Ipv4);
        store.end_refresh(Afi::Ipv4, &[Afi::Ipv4], false);
        assert_eq!(store.gap(Afi::Ipv4), None);
    }

    /// A dead route the peer announces again is a new route: it needs room,
    /// where the replacement of a live one does not. Each path counts.
    ///
    /// Mutant: a route still in the map taken for a replacement.
    #[test]
    fn a_revived_route_needs_room_under_the_ceiling() {
        let put = |store: &mut ValidationRetention, path_id, verdict| {
            let attrs = store.intern(AttrSet::new(Vec::new()));
            store.insert(
                (v4([192, 0, 2, 0], 24), path_id),
                attrs,
                RetainedReach::Body,
                verdict,
                ReceivedAt::now(),
            )
        };
        let (accepted, denied) = (RetainedVerdict::Accepted, RetainedVerdict::Denied);
        let dead_pair = || {
            let mut store = ValidationRetention::new(RetentionRule::All, true);
            store.ceilings = [2; 2];
            put(&mut store, 1, denied).unwrap();
            put(&mut store, 2, accepted).unwrap();
            store.begin_refresh(Afi::Ipv4);
            store.end_refresh(Afi::Ipv4, &[Afi::Ipv4], false);
            assert_eq!((store.held(Afi::Ipv4), store.len()), (0, (2, 0)));
            store
        };

        let mut full = dead_pair();
        put(&mut full, 3, accepted).unwrap();
        put(&mut full, 4, accepted).unwrap();
        put(&mut full, 4, denied).expect("a live route is replaced in place");
        assert!(put(&mut full, 1, accepted).is_err(), "a third live path");
        assert_eq!(full.gap(Afi::Ipv4), Some(PrePolicyGap::CeilingExceeded));

        // With room, the revived route counts once and the sweep spares it.
        let mut room = dead_pair();
        put(&mut room, 1, accepted).unwrap();
        assert_eq!((room.held(Afi::Ipv4), room.len()), (1, (2, 0)));
        put(&mut room, 3, denied).unwrap();
        assert_eq!((room.held(Afi::Ipv4), room.len()), (2, (3, 1)));
        while room.sweeping() {
            room.sweep_page(1);
        }
        assert_eq!((room.held(Afi::Ipv4), room.len()), (2, (2, 1)));
        assert_eq!((room.gap(Afi::Ipv4), room.attrs.len()), (None, 1));
    }

    /// A walk visits each route once, a page a turn, and queues nothing,
    /// whatever the size of the table.
    #[test]
    fn a_walk_is_paged_and_needs_no_queue() {
        for routes in [10_000_u32, 100_000] {
            let mut store = ValidationRetention::new(RetentionRule::All, true);
            for index in 0..routes {
                let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32));
                let attrs = store.intern(AttrSet::new(Vec::new()));
                store
                    .insert(
                        (prefix, 0),
                        attrs,
                        RetainedReach::Body,
                        RetainedVerdict::Denied,
                        ReceivedAt::now(),
                    )
                    .unwrap();
            }
            for afi in [Afi::Ipv4, Afi::Ipv6] {
                store.start_walk(afi);
            }
            assert_eq!((store.pending.len(), store.queued.len()), (0, 0));
            let mut seen = Vec::new();
            let mut turns = 0;
            while store.has_pending() {
                let page: Vec<_> = store
                    .take_chunk(REPLAY_CHUNK)
                    .0
                    .into_iter()
                    .flat_map(|(_, _, keys)| keys)
                    .map(|(key, _)| key)
                    .collect();
                assert!(page.len() <= REPLAY_CHUNK);
                seen.extend(page);
                turns += 1;
            }
            assert_eq!(turns, routes as usize / REPLAY_CHUNK + 1);
            assert!(seen.is_sorted_by(|a, b| a < b), "each once, in order");
            assert_eq!(seen.len(), routes as usize);
        }
    }

    /// While a whole-family replay fills every turn, the routes a lookup finds
    /// wait for it. The lookup waits too, or the queue would grow to the size
    /// of the table, and the next whole-family replay scans the queue.
    ///
    /// Mutant: a lookup that goes on while a page of its routes waits.
    #[test]
    fn a_lookup_during_a_replay_queues_at_most_two_pages() {
        const PAGES: usize = 8;
        let mut store = both_families(PAGES);
        store.enqueue(&ValidationDelta::Rpki(None));
        let vrp = |addr: IpAddr| rustbgpd_rpki::VrpEntry {
            prefix: addr,
            prefix_len: 0,
            max_len: 32,
            origin_asn: 1,
        };
        let tables = [
            vrp(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            vrp("::".parse().unwrap()),
        ];
        store.enqueue(&ValidationDelta::Rpki(Some((
            Arc::from(tables),
            Weak::new(),
        ))));
        let mut replays: HashMap<RetainedKey, usize> = HashMap::new();
        let mut peak = 0;
        while store.has_pending() {
            for (_, _, keys) in store.take_chunk(REPLAY_CHUNK).0 {
                for (key, _) in keys {
                    *replays.entry(key).or_default() += 1;
                }
            }
            peak = peak.max(store.pending.len());
        }
        assert!(peak <= 2 * REPLAY_CHUNK, "{peak} routes queued");
        // The change arrived after the replay started, so it runs in full.
        assert_eq!(replays.len(), 2 * PAGES * REPLAY_CHUNK);
        assert!(replays.values().all(|&replays| replays == 2));
    }

    /// `pages` full pages of routes in each family.
    fn both_families(pages: usize) -> ValidationRetention {
        let prefixes: Vec<_> = (0..u32::try_from(pages * REPLAY_CHUNK).unwrap())
            .flat_map(|index| {
                [
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32)),
                    Prefix::V6(Ipv6Prefix::new(
                        std::net::Ipv6Addr::from(u128::from(index)),
                        128,
                    )),
                ]
            })
            .collect();
        store(&prefixes)
    }

    /// Two families that are asked for again and again share the turns.
    ///
    /// Mutant: IPv4 first in every turn, which leaves IPv6 one page per pass.
    #[test]
    fn the_families_take_turns() {
        const PAGES: usize = 3;
        let mut store = both_families(PAGES);
        let mut ended = HashSet::new();
        for _ in 0..2 * PAGES + 2 {
            store.start_walk(Afi::Ipv4);
            store.start_walk(Afi::Ipv6);
            ended.extend(store.take_chunk(REPLAY_CHUNK).1);
        }
        assert_eq!(ended.len(), 2);
    }

    /// A lookup under way is owed work: a second change adds to it, and a
    /// family that overflows asks the peer for its routes again.
    ///
    /// Mutants: the second change dropped; an unfinished lookup not counted.
    #[test]
    fn a_change_during_a_lookup_loses_nothing() {
        let vrp = |addr: IpAddr, prefix_len| {
            ValidationDelta::Rpki(Some((
                vec![rustbgpd_rpki::VrpEntry {
                    prefix: addr,
                    prefix_len,
                    max_len: 32,
                    origin_asn: 1,
                }]
                .into(),
                Weak::new(),
            )))
        };
        let v4_table = vrp(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut twice = both_families(2);
        twice.enqueue(&v4_table);
        assert!(twice.scan.is_some());
        twice.enqueue(&vrp("::".parse().unwrap(), 0));
        let mut seen = HashSet::new();
        let mut replayed = 0;
        while twice.has_pending() {
            for (_, _, keys) in twice.take_chunk(REPLAY_CHUNK).0 {
                replayed += keys.len();
                seen.extend(keys.into_iter().map(|(key, _)| key));
            }
        }
        assert_eq!(seen.len(), 4 * REPLAY_CHUNK);
        assert_eq!(replayed, seen.len(), "the walk covers what was queued");

        let mut dropped = both_families(2);
        dropped.enqueue(&v4_table);
        // The routes found so far have been replayed; the rest have not.
        dropped.pending.clear();
        dropped.queued.clear();
        assert_eq!(dropped.overflow_family(Afi::Ipv4).owed, [Afi::Ipv4]);
    }

    /// A family owes nothing for a lookup that cannot reach it, or has passed
    /// it.
    ///
    /// Mutant: any unfinished lookup counted for both families.
    #[test]
    fn a_lookup_is_owed_only_where_it_can_still_reach() {
        let vrp = |addr: IpAddr| rustbgpd_rpki::VrpEntry {
            prefix: addr,
            prefix_len: 0,
            max_len: 32,
            origin_asn: 1,
        };
        let v4 = vrp(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let v6 = vrp("::".parse().unwrap());
        let rpki = |vrps: Vec<_>| ValidationDelta::Rpki(Some((vrps.into(), Weak::new())));
        // No route has an AS_PATH, so an ASPA lookup visits and queues nothing.
        let aspa =
            || ValidationDelta::Aspa(Some((Arc::new([1].into_iter().collect()), Weak::new())));
        for (name, delta, pages, afi, owed) in [
            ("IPv4 VRP", rpki(vec![v4.clone()]), 0, Afi::Ipv4, true),
            ("IPv4 VRP", rpki(vec![v4.clone()]), 0, Afi::Ipv6, false),
            (
                "both",
                rpki(vec![v4.clone(), v6.clone()]),
                0,
                Afi::Ipv6,
                true,
            ),
            ("past IPv4", rpki(vec![v4, v6]), 2, Afi::Ipv4, false),
            ("ASPA", aspa(), 0, Afi::Ipv4, true),
            ("ASPA", aspa(), 0, Afi::Ipv6, true),
            ("ASPA past IPv4", aspa(), 2, Afi::Ipv4, false),
        ] {
            let mut store = both_families(2);
            store.enqueue(&delta);
            for _ in 0..pages {
                store.take_chunk(REPLAY_CHUNK);
            }
            assert!(store.scan.is_some(), "{name}");
            store.pending.clear();
            store.queued.clear();
            let expected: &[Afi] = if owed { &[afi] } else { &[] };
            assert_eq!(store.overflow_family(afi).owed, expected, "{name} {afi:?}");
        }
    }

    /// Finding what a validation change covers is bounded per turn like the
    /// replay itself, whatever the change and however much of the table it
    /// covers. Everything covered is replayed in the end.
    ///
    /// Mutant: collecting the covered routes when the change arrives.
    #[test]
    fn a_validation_change_is_looked_up_in_pages() {
        use rustbgpd_wire::{AsPath, AsPathSegment};
        const PAGES: usize = 3;
        let vrp = |addr: u32, len, origin_asn| rustbgpd_rpki::VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::from(addr)),
            prefix_len: len,
            max_len: 32,
            origin_asn,
        };
        let routes = u32::try_from(PAGES * REPLAY_CHUNK).unwrap();
        let mut store = ValidationRetention::new(RetentionRule::All, true);
        for index in 0..routes {
            let attrs = store.intern(AttrSet::new(vec![PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![64500, 64501 + index % 2])],
            })]));
            store
                .insert(
                    (Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32)), 0),
                    attrs,
                    RetainedReach::Body,
                    RetainedVerdict::Accepted,
                    ReceivedAt::now(),
                )
                .unwrap();
        }
        let aspa = |asn: u32| {
            ValidationDelta::Aspa(Some((Arc::new([asn].into_iter().collect()), Weak::new())))
        };
        let rpki = |entries: Vec<_>| ValidationDelta::Rpki(Some((entries.into(), Weak::new())));
        let all = routes as usize;
        for (name, delta, covered, most_turns) in [
            ("full VRP", ValidationDelta::Rpki(None), all, PAGES + 2),
            ("full ASPA", ValidationDelta::Aspa(None), all, PAGES + 2),
            ("ASPA, every route", aspa(64500), all, 2 * PAGES + 2),
            ("ASPA, half", aspa(64501), all / 2, 2 * PAGES + 2),
            ("ASPA, no route", aspa(64999), 0, PAGES + 2),
            (
                "one short VRP",
                rpki(vec![vrp(0, 0, 1)]),
                all,
                2 * PAGES + 2,
            ),
            (
                "a VRP per route",
                rpki((0..routes).map(|addr| vrp(addr, 32, 1)).collect()),
                all,
                2 * PAGES + 2,
            ),
            // Looking the same routes up again and again costs more than
            // replaying them all.
            (
                "a hundred VRPs for one prefix",
                rpki((0..100).map(|asn| vrp(0, 0, asn)).collect()),
                all,
                4 * PAGES + 2,
            ),
        ] {
            store.enqueue(&delta);
            assert!(store.pending.len() <= REPLAY_CHUNK, "{name}");
            let mut seen = HashSet::new();
            let mut total = 0;
            let mut turns = 0;
            while store.has_pending() {
                let before = store.pending.len();
                let replayed: usize = store
                    .take_chunk(REPLAY_CHUNK)
                    .0
                    .into_iter()
                    .map(|(_, _, keys)| {
                        let count = keys.len();
                        seen.extend(keys.into_iter().map(|(key, _)| key));
                        count
                    })
                    .sum();
                assert!(replayed <= REPLAY_CHUNK, "{name}");
                total += replayed;
                assert!(store.pending.len() <= before + REPLAY_CHUNK, "{name}");
                turns += 1;
                assert!(turns <= most_turns, "{name}");
            }
            assert_eq!(seen.len(), covered, "{name}");
            // Overlapping VRPs repeat a route until the lookup has visited as
            // many routes as the table holds; one walk follows.
            let most = if name.starts_with("a hundred") {
                2 * covered + REPLAY_CHUNK
            } else {
                covered
            };
            assert!(total <= most, "{name}: {total} replays");
        }
    }

    /// A route leaving takes its attribute set along unless a sibling uses it.
    #[test]
    fn a_shared_attribute_set_leaves_with_its_last_route() {
        let (a, b) = (v4([192, 0, 2, 0], 24), v4([198, 51, 100, 0], 24));
        let mut store = store(&[]);
        for prefix in [a, b] {
            let attrs = store.intern(AttrSet::new(Vec::new()));
            store
                .insert(
                    (prefix, 0),
                    attrs,
                    RetainedReach::Body,
                    RetainedVerdict::Accepted,
                    ReceivedAt::now(),
                )
                .unwrap();
        }
        assert_eq!(store.attrs.len(), 1);
        store.remove(&(a, 0));
        assert_eq!(store.attrs.len(), 1);
        store.remove(&(b, 0));
        assert_eq!(store.attrs.len(), 0);
    }

    #[test]
    fn unique_attribute_churn_keeps_the_intern_table_bounded() {
        let mut store = ValidationRetention::new(RetentionRule::ValidationDependent, true);
        let key = (v4([192, 0, 2, 0], 24), 0);
        for med in 0..1_000 {
            let attrs = store.intern(AttrSet::new(vec![PathAttribute::Med(med)]));
            store
                .insert(
                    key,
                    attrs,
                    RetainedReach::Body,
                    RetainedVerdict::Accepted,
                    ReceivedAt::now(),
                )
                .unwrap();
            assert!(
                store.attrs.len() <= store.len().0,
                "dead attribute sets accumulate: {} interned for {} routes",
                store.attrs.len(),
                store.len().0
            );
        }
    }

    #[test]
    fn replay_chunk_counts_skipped_identities() {
        let prefixes: Vec<Prefix> = (0..2 * REPLAY_CHUNK)
            .map(|index| {
                let index = u32::try_from(index).unwrap();
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + index), 32))
            })
            .collect();
        let mut store = store(&prefixes);
        for &prefix in &prefixes {
            store
                .insert(
                    (prefix, 0),
                    AttrSet::new(Vec::new()),
                    RetainedReach::Body,
                    RetainedVerdict::DeniedByValidation,
                    ReceivedAt::now(),
                )
                .unwrap();
        }
        // Every reject awaits the peer's refresh replay, so each is skipped.
        store.begin_refresh(Afi::Ipv4);
        store.enqueue(&ValidationDelta::Rpki(None));
        assert_eq!(
            store.take_chunk(REPLAY_CHUNK).0.len(),
            0,
            "nothing replayable"
        );
        assert!(
            store.has_pending(),
            "one chunk pops at most REPLAY_CHUNK identities"
        );
    }

    /// Mutant: freeing on the session task, which takes over 100 ms for a
    /// million routes.
    #[test]
    fn a_large_store_is_freed_on_the_blocking_pool() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            // Hold the only blocking thread, so freeing there cannot start.
            let (release, held) = std::sync::mpsc::channel::<()>();
            let blocked = tokio::task::spawn_blocking(move || held.recv());
            let large = |octet: u8| {
                let prefixes: Vec<_> = (0..=REPLAY_CHUNK)
                    .map(|i| {
                        let [_, _, high, low] = u32::try_from(i).unwrap().to_be_bytes();
                        v4([octet, high, low, 0], 24)
                    })
                    .collect();
                let store = store(&prefixes);
                let attrs = Arc::downgrade(store.retained_attrs(&(prefixes[0], 0)).unwrap());
                (store, attrs)
            };
            let (dropped, dropped_attrs) = large(10);
            drop(dropped);
            let (mut cleared, cleared_attrs) = large(11);
            cleared.clear();
            assert_eq!(cleared.len(), (0, 0));
            let (mut overflowed, overflowed_attrs) = large(12);
            overflowed.overflow_family(Afi::Ipv4);
            assert_eq!(overflowed.len(), (0, 0));
            let freed = [dropped_attrs, cleared_attrs, overflowed_attrs];
            assert!(freed.iter().all(|attrs| attrs.strong_count() > 0));
            release.send(()).unwrap();
            blocked.await.unwrap().unwrap();
            // The pool runs in order, so this ends after all three.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(freed.iter().all(|attrs| attrs.strong_count() == 0));
        });
    }

    /// The rejected-route bound also applies when a policy change makes the
    /// store hold rejects that did not count before.
    #[test]
    fn switching_to_the_validation_rule_applies_the_reject_bound() {
        let mut store = ValidationRetention::new(RetentionRule::All, true);
        store.reject_limit = 1;
        for last in 1..=2u8 {
            store
                .insert(
                    (v4([192, 0, 2, last], 32), 0),
                    AttrSet::new(Vec::new()),
                    RetainedReach::Body,
                    RetainedVerdict::DeniedByValidation,
                    ReceivedAt::now(),
                )
                .unwrap();
        }
        store
            .set_rule(RetentionRule::ValidationDependent, true)
            .expect_err("two live rejects exceed the bound of one");
        assert_eq!(store.coverage, [Coverage::Overflowed; 2]);
        assert_eq!(store.len(), (0, 0));
    }
}
