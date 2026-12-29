//! Primary updates the actor has received from its channel and not yet
//! admitted, in FIFO order, with the bounded overtake lane.
//!
//! Every ordinary consumer sees only the head ([`ParkedPrimaries::peek`],
//! [`ParkedPrimaries::take`], [`ParkedPrimaries::put`]), exactly as it saw
//! the single held message this replaces: strict FIFO.
//!
//! The lane lets one small unicast UPDATE pass the session bring-up and
//! teardown work queued ahead of it, so an unrelated peer's change does not
//! wait for a flap's whole fan-out. A message is marked a candidate once,
//! when it is parked, and only if all of these hold for what is parked ahead
//! of it at that moment:
//!
//! - it is unicast-only route input of at most [`OVERTAKE_ROWS`] rows;
//! - nothing from its own session is ahead, so per-session order holds;
//! - everything ahead is on the passable allowlist ([`classify`]): another
//!   session's `PeerUp`, `PeerDown`, unicast End-of-RIB, a deleted neighbor's
//!   final cleanup (`PeerDeleted`, `ReleasePeer`), unicast-only route input,
//!   VPN, EVPN or `FlowSpec` input without unicast rows, or context staged
//!   for a session that has not registered. Any other kind
//!   is a barrier, and a new kind is a barrier until it is listed. Context
//!   of a live session is a barrier too: it changes what later exports see
//!   without resyncing earlier ones, or resends a table;
//! - on a large table the message may instead pass queued unicast refresh
//!   requests and independent routes, but not session changes as well. The
//!   original request and its coalescing flag stay parked until dispatch;
//! - none of its prefixes appears in a route message ahead, so cross-source
//!   order on a shared prefix holds;
//! - no reset ahead belongs to a peer whose Adj-RIB-In holds one of its
//!   prefixes. Even a partial reset (the stale sweep at End-of-RIB) can
//!   withdraw the winning path for the prefix without naming it, and a
//!   receiver would then see a different UPDATE sequence. The table must hold
//!   no BGP-LS routes either: they can rank any prefix for a client with
//!   optimal route reflection.
//!
//! The set ahead of a parked message only shrinks (the head leaves, or
//! returns unchanged), and a session's table gains a prefix only through its
//! own route messages, which are parked ahead and indexed, or already
//! applied. So a candidate stays valid until it is admitted. A message that
//! is not a candidate when parked keeps FIFO.
//!
//! Cost. Receiving and counting a message is a few map operations, and at
//! most [`INSPECT_MESSAGES_PER_SEAM`] are received per seam. A parked route
//! message's rows are hashed only when a message that could pass arrives
//! behind it, at most once, and a seam spends at most
//! [`INSPECT_WORK_PER_SEAM`] row hashes and table lookups; a message whose
//! rows do not fit what is left waits for the next seam. Admission is one
//! binary search and one removal from a deque of at most [`PARK_LIMIT`]
//! entries. Nothing is read while the head is itself a small UPDATE, unless
//! it must wait for the running departure, so a
//! stream of small UPDATEs, and a burst of tables with none behind it, pay
//! no hashing at all.

use super::intake::{RouteInput, operation};
use std::collections::{HashMap, VecDeque};

use tokio::sync::mpsc;

use super::source_departure::{KEYS_PER_PAGE, SourceDeparture};
use crate::PeerId;
use crate::adj_rib_in::AdjRibIn;
use crate::fast_hash::FastMap;
use crate::route::Route;
use crate::update::{RibUpdate, WireRoutesReceived};
use rustbgpd_wire::Prefix;

/// Rows a message may carry and still overtake: the width one departure seam
/// already checks before it dispatches an independent UPDATE.
pub(super) const OVERTAKE_ROWS: usize = KEYS_PER_PAGE;
/// Messages one seam classifies at most. A flap of 50 sessions queues about
/// 500 bring-up messages, so a small UPDATE behind them is found in one
/// seam; a session message costs a few map operations.
pub(super) const INSPECT_MESSAGES_PER_SEAM: usize = 512;
/// Row hashes plus Adj-RIB-In lookups one seam spends: about a millisecond,
/// and the tables of 50 rejoining members of 572 routes each. A route
/// message whose rows do not fit what is left of it waits for the next seam;
/// one with more rows than this is a barrier and is never hashed.
pub(super) const INSPECT_WORK_PER_SEAM: usize = 32_768;
/// Messages buffered here beyond the channel's own bound: a quarter of the
/// default channel capacity, and twice the bring-up backlog of a 50-session
/// flap. Beyond it the lane sees nothing new until the head drains.
pub(super) const PARK_LIMIT: usize = 1024;
/// Unicast rows parked here before reading ahead stops: 64 full pages of
/// the largest route chunk. The message that crosses it is parked, so at
/// most one message's rows are buffered beyond it. The prefix index holds a
/// subset of the parked rows.
pub(super) const PARK_ROW_LIMIT: usize = 65_536;

// Sessions bypass the fleet bound with exactly the messages this lane
// passes, and the bound keeps bulk input within one seam's reach. Bypassing
// messages add at most FLEET_BYPASS_ROWS per session outside the bound
// (about 11,200 rows at 700 sessions), which the lane's 65,536-row reach
// still covers together with the bound.
const _: () = assert!(
    OVERTAKE_ROWS == crate::ingest_budget::FLEET_BYPASS_ROWS
        && crate::ingest_budget::FLEET_INGEST_ROUTES <= INSPECT_WORK_PER_SEAM
        && crate::ingest_budget::FLEET_INGEST_ROUTES <= PARK_ROW_LIMIT
);

// The last message may need to probe every preceding peer plus a running
// departure. Even that reservation must fit a fresh seam.
const _: () = assert!(PARK_LIMIT - 1 + PARK_LIMIT * OVERTAKE_ROWS <= INSPECT_WORK_PER_SEAM);

/// What a parked message is to the messages behind it.
enum Parked<'a> {
    /// Route input: its unicast rows, or none for VPN, EVPN and `FlowSpec`
    /// routes, which only their own session's messages may not pass.
    Routes {
        peer: PeerId,
        announced: &'a [Route],
        withdrawn: &'a [(Prefix, u32)],
    },
    /// May remove routes from this peer's Adj-RIB-In without naming them.
    Reset(PeerId),
    /// Session context, naming the session it belongs to.
    Context(PeerId, u64),
    Refresh(PeerId),
    /// Everything else: nothing behind it may pass.
    Barrier,
}

/// The passable allowlist. A kind not named here is a barrier.
fn classify(update: &RibUpdate, shape: RouteInput) -> Parked<'_> {
    let op = update.unmetered();
    if let Some((peer, announced, withdrawn)) = shape.unicast_rows(op) {
        return Parked::Routes {
            peer,
            announced,
            withdrawn,
        };
    }
    match op {
        // No unicast best path or export depends on these: the lane is closed
        // while a `FlowSpec` rule's validity depends on unicast routes.
        RibUpdate::VpnRoutesReceived { peer, .. } => Parked::Routes {
            peer: *peer,
            announced: &[],
            withdrawn: &[],
        },
        RibUpdate::RoutesReceived {
            peer,
            announced,
            withdrawn,
            ..
        }
        | RibUpdate::WireRoutesReceived(WireRoutesReceived {
            peer,
            announced,
            withdrawn,
            ..
        }) if announced.is_empty() && withdrawn.is_empty() => Parked::Routes {
            peer: *peer,
            announced: &[],
            withdrawn: &[],
        },
        RibUpdate::PeerUp { peer, .. }
        | RibUpdate::PeerDown { peer, .. }
        | RibUpdate::PeerDeleted { peer, .. }
        | RibUpdate::ReleasePeer { peer }
        // The lane is closed while any selection gate can arm or release.
        // Otherwise unicast End-of-RIB can sweep only this peer's stale paths.
        | RibUpdate::EndOfRib {
            peer,
            afi: rustbgpd_wire::Afi::Ipv4 | rustbgpd_wire::Afi::Ipv6,
            safi: rustbgpd_wire::Safi::Unicast,
            ..
        } => Parked::Reset(*peer),
        RibUpdate::RouteRefreshRequest {
            peer,
            afi: rustbgpd_wire::Afi::Ipv4 | rustbgpd_wire::Afi::Ipv6,
            safi: rustbgpd_wire::Safi::Unicast,
            ..
        } => Parked::Refresh(*peer),
        RibUpdate::PeerFamilySendable {
            peer, session_id, ..
        }
        | RibUpdate::PeerSlowState {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerSessionExportPolicy {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerSourceContext {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerPolicyContext {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerExportPolicyCounters {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerExportContext {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerWithheldFamilies {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerRsControl {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerExportEncoder {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerGracefulRestartContext {
            peer, session_id, ..
        }
        | RibUpdate::SetPeerEnhancedRouteRefresh {
            peer, session_id, ..
        } => Parked::Context(*peer, *session_id),
        _ => Parked::Barrier,
    }
}

fn prefixes<'a>(
    announced: &'a [Route],
    withdrawn: &'a [(Prefix, u32)],
) -> impl Iterator<Item = Prefix> + 'a {
    announced
        .iter()
        .map(|route| route.prefix)
        .chain(withdrawn.iter().map(|&(prefix, _)| prefix))
}

/// How far [`Ahead`] has taken a parked entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Indexed {
    /// Not at all: the head returned by [`ParkedPrimaries::put`], or the
    /// tail, which is counted only when another message arrives behind it.
    No,
    /// Its session, kind and row count are counted. Its rows are not hashed.
    Counted,
    /// Counted, and its rows are in the prefix index.
    Hashed,
    /// Counted as a barrier and nothing else: a kind off the allowlist, a
    /// context change of a live session, or a route message with more rows
    /// than one seam may hash.
    Barrier,
}

struct Entry {
    /// Strictly increasing from head to tail.
    seq: u64,
    update: RibUpdate,
    shape: RouteInput,
    indexed: Indexed,
}

/// Unicast rows of a passable route message; zero for any other message.
fn route_rows(update: &RibUpdate, shape: RouteInput) -> usize {
    match classify(update, shape) {
        Parked::Routes {
            announced,
            withdrawn,
            ..
        } => announced.len() + withdrawn.len(),
        _ => 0,
    }
}

/// What the parked messages hold, for the messages behind them.
///
/// Counting a message is a few map operations. Hashing its rows is the
/// expensive part and is done only when a message that could pass arrives
/// behind it, so a burst of tables with no small UPDATE behind is never
/// hashed.
#[derive(Default)]
struct Ahead {
    /// Counted session and route messages, by session.
    sessions: FastMap<PeerId, usize>,
    /// Counted resets, including unicast End-of-RIB, by peer.
    resets: FastMap<PeerId, usize>,
    /// Refreshes can mix with independent route input, not with the
    /// bring-up/teardown lane. Both still count against their own session.
    refreshes: usize,
    session_changes: usize,
    /// Counted messages off the allowlist, and oversized route messages.
    barriers: usize,
    /// Rows of counted route messages.
    parked_rows: usize,
    /// Rows of hashed route messages, by prefix.
    prefixes: FastMap<Prefix, usize>,
    hashed_rows: usize,
}

fn forget<K: std::hash::Hash + Eq>(counts: &mut FastMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

impl Ahead {
    /// Count `update` for the messages behind it. Returns `false` when it
    /// is a barrier, which is counted as nothing else.
    ///
    /// Session context is passable only as staging for a session that has
    /// not registered: `live` says whether the session it names is
    /// registered now, and a parked `PeerUp` ahead says it soon will be. A
    /// context change of a live session takes effect for later exports
    /// without resyncing earlier ones, so nothing may pass it.
    fn count(
        &mut self,
        update: &RibUpdate,
        shape: RouteInput,
        live: &impl Fn(PeerId, u64) -> bool,
    ) -> bool {
        match classify(update, shape) {
            Parked::Routes {
                peer,
                announced,
                withdrawn,
            } => {
                *self.sessions.entry(peer).or_default() += 1;
                self.parked_rows += announced.len() + withdrawn.len();
            }
            Parked::Refresh(peer) => {
                self.refreshes += 1;
                *self.sessions.entry(peer).or_default() += 1;
            }
            Parked::Reset(peer) => {
                self.session_changes += 1;
                *self.sessions.entry(peer).or_default() += 1;
                *self.resets.entry(peer).or_default() += 1;
            }
            Parked::Context(peer, session)
                if !live(peer, session) && !self.resets.contains_key(&peer) =>
            {
                self.session_changes += 1;
                *self.sessions.entry(peer).or_default() += 1;
            }
            Parked::Context(..) | Parked::Barrier => {
                self.barriers += 1;
                return false;
            }
        }
        true
    }

    /// The tables the parked resets may change. A peer without one has
    /// nothing to check: routes that would give it one are parked ahead and
    /// indexed, or are its own behind the reset.
    fn tables<'a>(
        &'a self,
        ribs: &'a HashMap<PeerId, AdjRibIn>,
    ) -> impl Iterator<Item = &'a AdjRibIn> {
        self.resets.keys().filter_map(|peer| ribs.get(peer))
    }

    /// Undo [`Self::count`] of a message that was not a barrier.
    fn uncount(&mut self, update: &RibUpdate, shape: RouteInput) {
        match classify(update, shape) {
            Parked::Routes {
                peer,
                announced,
                withdrawn,
            } => {
                forget(&mut self.sessions, &peer);
                self.parked_rows -= announced.len() + withdrawn.len();
            }
            Parked::Refresh(peer) => {
                self.refreshes -= 1;
                forget(&mut self.sessions, &peer);
            }
            Parked::Reset(peer) => {
                self.session_changes -= 1;
                forget(&mut self.sessions, &peer);
                forget(&mut self.resets, &peer);
            }
            Parked::Context(peer, _) => {
                self.session_changes -= 1;
                forget(&mut self.sessions, &peer);
            }
            Parked::Barrier => {}
        }
    }

    /// Put a counted route message's rows in the prefix index.
    fn hash(&mut self, update: &RibUpdate, shape: RouteInput) {
        if let Parked::Routes {
            announced,
            withdrawn,
            ..
        } = classify(update, shape)
        {
            for prefix in prefixes(announced, withdrawn) {
                *self.prefixes.entry(prefix).or_default() += 1;
            }
            self.hashed_rows += announced.len() + withdrawn.len();
        }
    }

    fn unhash(&mut self, update: &RibUpdate, shape: RouteInput) {
        if let Parked::Routes {
            announced,
            withdrawn,
            ..
        } = classify(update, shape)
        {
            for prefix in prefixes(announced, withdrawn) {
                forget(&mut self.prefixes, &prefix);
            }
            self.hashed_rows -= announced.len() + withdrawn.len();
        }
    }

    /// Whether `update` could pass by what is counted alone: its shape, its
    /// session and the kinds ahead. Decides whether hashing is worth it.
    fn could_pass(&self, update: &RibUpdate, shape: RouteInput) -> bool {
        let Parked::Routes {
            peer,
            announced,
            withdrawn,
        } = classify(update, shape)
        else {
            return false;
        };
        self.barriers == 0
            && (1..=OVERTAKE_ROWS).contains(&(announced.len() + withdrawn.len()))
            && !self.sessions.contains_key(&peer)
    }

    /// Whether `update`, which [`Self::could_pass`], shares no prefix with a
    /// route message ahead or with the table of a peer with a parked reset,
    /// and that table holds no BGP-LS routes. Charge prefix probes only for
    /// tables visited. Every route message ahead must be hashed.
    fn passes(
        &self,
        update: &RibUpdate,
        shape: RouteInput,
        ribs: &HashMap<PeerId, AdjRibIn>,
    ) -> (bool, usize) {
        let Parked::Routes {
            announced,
            withdrawn,
            ..
        } = classify(update, shape)
        else {
            return (false, 0);
        };
        if self.barriers != 0
            || prefixes(announced, withdrawn).any(|prefix| self.prefixes.contains_key(&prefix))
        {
            return (false, 0);
        }
        let mut probes = 0;
        let held = self.tables(ribs).any(|rib| {
            probes += announced.len() + withdrawn.len();
            // Optimal route reflection ranks every prefix by BGP-LS.
            rib.bgpls_len() > 0
                || prefixes(announced, withdrawn)
                    .any(|prefix| rib.iter_prefix(&prefix).next().is_some())
        });
        (!held, probes)
    }
}

#[cfg(test)]
thread_local! {
    /// Entries visited for counts or prefix indexing on this thread.
    static COUNT_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Entries visited on this thread since the last call.
#[cfg(test)]
pub(super) fn take_count_visits() -> usize {
    COUNT_VISITS.replace(0)
}

fn small_routes(update: &RibUpdate, shape: RouteInput) -> bool {
    matches!(
        classify(update, shape),
        Parked::Routes { announced, withdrawn, .. }
            if announced.len() + withdrawn.len() <= OVERTAKE_ROWS
    )
}

/// The actor's received, unadmitted primary updates.
pub(super) struct ParkedPrimaries {
    entries: VecDeque<Entry>,
    next_seq: u64,
    /// Entries [`Ahead`] does not count yet: a head parked by an ordinary
    /// peek or returned by [`Self::put`], and the tail.
    uncounted: usize,
    ahead: Ahead,
    /// The tail could pass by what is counted, and waits for the route
    /// messages ahead of it to be hashed before that is decided.
    tail_pending: bool,
    /// Sequence number of the first parked candidate. Read-ahead stops at
    /// it, so at most one is tracked.
    candidate: Option<u64>,
    /// The last admission passed the head. The next admission at an intake
    /// seam takes the head, so the lane cannot starve the queue.
    head_owed: bool,
    /// TEST ONLY: keep strict FIFO, as the reference arm of the ordering
    /// oracle and for cases that pin the FIFO path.
    #[cfg(test)]
    pub(super) strict_fifo: bool,
}

impl Default for ParkedPrimaries {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            // Leaves room below for returned heads.
            next_seq: 1 << 32,
            uncounted: 0,
            ahead: Ahead::default(),
            tail_pending: false,
            candidate: None,
            head_owed: false,
            #[cfg(test)]
            strict_fifo: false,
        }
    }
}

impl ParkedPrimaries {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn crosses_refresh(&self) -> bool {
        self.ahead.refreshes != 0
    }

    /// Whether the head must be admitted before another message passes it.
    pub(super) fn head_owed(&self) -> bool {
        self.head_owed
    }

    /// Record an admission: of the head, or of a message that passed it.
    pub(super) fn admitted(&mut self, passed_head: bool) {
        self.head_owed = passed_head;
    }

    /// The FIFO head, if one is parked.
    pub(super) fn head(&self) -> Option<&RibUpdate> {
        self.entries.front().map(|entry| &entry.update)
    }

    /// The FIFO head's admission sequence, if one is parked.
    pub(super) fn head_seq(&self) -> Option<u64> {
        self.entries.front().map(|entry| entry.seq)
    }

    pub(super) fn classified_head(&self) -> Option<(&RibUpdate, RouteInput)> {
        self.entries.front().map(|head| (&head.update, head.shape))
    }

    /// The FIFO head, receiving it without waiting when nothing is parked.
    pub(super) fn peek(&mut self, rx: &mut mpsc::Receiver<RibUpdate>) -> Option<&RibUpdate> {
        if self.entries.is_empty()
            && let Ok(update) = rx.try_recv()
        {
            self.put(update);
        }
        self.head()
    }

    /// Remove the FIFO head.
    pub(super) fn take(&mut self) -> Option<RibUpdate> {
        self.take_classified().map(|primary| primary.update)
    }

    pub(super) fn take_classified(&mut self) -> Option<super::intake::Primary> {
        let entry = self.entries.pop_front()?;
        if self.candidate == Some(entry.seq) {
            self.candidate = None;
        }
        if self.entries.is_empty() {
            self.tail_pending = false;
        }
        let seq = entry.seq;
        Some(super::intake::Primary {
            shape: Some(entry.shape),
            update: self.release(entry),
            seq: Some(seq),
        })
    }

    /// Park a message at the front: one just received with nothing parked,
    /// or a head just taken, which keeps its FIFO position.
    pub(super) fn put(&mut self, update: RibUpdate) {
        self.put_classified(update.into());
    }

    pub(super) fn put_classified(&mut self, primary: super::intake::Primary) {
        let super::intake::Primary { update, shape, seq } = primary;
        let seq = seq.unwrap_or_else(|| match self.entries.front() {
            Some(head) => head.seq - 1,
            None => self.take_seq(),
        });
        self.entries.push_front(Entry {
            seq,
            shape: shape.unwrap_or_else(|| RouteInput::inspect(operation(&update))),
            update,
            indexed: Indexed::No,
        });
        self.uncounted += 1;
    }

    fn take_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    /// Drop a removed entry from the counts and the index, and return its
    /// message.
    fn release(&mut self, entry: Entry) -> RibUpdate {
        match entry.indexed {
            Indexed::No => self.uncounted -= 1,
            Indexed::Counted => self.ahead.uncount(&entry.update, entry.shape),
            Indexed::Hashed => {
                self.ahead.unhash(&entry.update, entry.shape);
                self.ahead.uncount(&entry.update, entry.shape);
            }
            Indexed::Barrier => self.ahead.barriers -= 1,
        }
        entry.update
    }

    /// Count every parked entry that is not, except the last `keep`.
    ///
    /// Uncounted entries are a run at the head (returned heads) and a run
    /// at the tail (the newest messages), so only those two runs are
    /// visited: the cost is the entries counted, not the deque's length.
    fn count_parked(&mut self, keep: usize, live: &impl Fn(PeerId, u64) -> bool) {
        if self.uncounted <= keep {
            return;
        }
        let end = self.entries.len() - keep;
        let mut tail = end;
        while tail > 0 && self.entries[tail - 1].indexed == Indexed::No {
            tail -= 1;
        }
        let head = self
            .entries
            .iter()
            .take(tail)
            .take_while(|entry| entry.indexed == Indexed::No)
            .count();
        // FIFO order: a parked `PeerUp` must be counted before the context
        // messages behind it.
        for at in (0..head).chain(tail..end) {
            #[cfg(test)]
            COUNT_VISITS.set(COUNT_VISITS.get() + 1);
            let entry = &mut self.entries[at];
            entry.indexed = if self.ahead.count(&entry.update, entry.shape, live) {
                Indexed::Counted
            } else {
                Indexed::Barrier
            };
            self.uncounted -= 1;
        }
    }

    /// Decide the pending tail: hash the route messages ahead of it, within
    /// the seam's budget, then check its prefixes. Returns `false` when the
    /// budget ran out first; the next seam resumes.
    ///
    /// A route message with more rows than a whole seam may hash is counted
    /// as a barrier instead, and its rows are never hashed. The table probes
    /// of the final check are reserved against the budget before they run.
    fn decide_tail(
        &mut self,
        ribs: &HashMap<PeerId, AdjRibIn>,
        departure: Option<&SourceDeparture>,
        live: &impl Fn(PeerId, u64) -> bool,
        work: &mut usize,
    ) -> bool {
        self.count_parked(1, live);
        let ahead = self.entries.len() - 1;
        // The rows not hashed yet are a returned head's and the newest ones.
        for at in (0..ahead.min(1)).chain((1..ahead).rev()) {
            let entry = &mut self.entries[at];
            // A long run of refreshes needs no prefix checks. Once the
            // index covers every parked row, later candidates reuse it.
            if self.ahead.hashed_rows == self.ahead.parked_rows {
                break;
            }
            #[cfg(test)]
            COUNT_VISITS.set(COUNT_VISITS.get() + 1);
            if entry.indexed != Indexed::Counted {
                continue;
            }
            let rows = route_rows(&entry.update, entry.shape);
            if rows == 0 {
                continue;
            }
            if rows > INSPECT_WORK_PER_SEAM {
                self.ahead.uncount(&entry.update, entry.shape);
                self.ahead.barriers += 1;
                entry.indexed = Indexed::Barrier;
            } else if *work > 0 && *work + rows > INSPECT_WORK_PER_SEAM {
                return false;
            } else {
                self.ahead.hash(&entry.update, entry.shape);
                entry.indexed = Indexed::Hashed;
                *work += rows;
            }
        }
        let Some(tail) = self.entries.back() else {
            self.tail_pending = false;
            return true;
        };
        // Reserve before the first lookup. Each distinct reset peer may
        // have a table, even if most reconnecting peers have none.
        let resets = self.ahead.resets.len();
        let tables = resets + usize::from(departure.is_some());
        let probes = resets + tables * route_rows(&tail.update, tail.shape);
        if *work + probes > INSPECT_WORK_PER_SEAM {
            return false;
        }
        self.tail_pending = false;
        // A candidate blocks later ones until it is admitted, so one that
        // must wait for the departure is not chosen.
        let commutes =
            departure.is_none_or(|work| work.independent(ribs, &tail.update, tail.shape));
        let (passes, lookups) = self.ahead.passes(&tail.update, tail.shape, ribs);
        *work += resets + lookups;
        if departure.is_some() {
            *work += route_rows(&tail.update, tail.shape);
        }
        if passes && commutes {
            self.candidate = Some(tail.seq);
        }
        true
    }

    /// Receive queued messages behind the parked ones until one is a
    /// candidate, a barrier is parked, a bound is reached or the channel is
    /// empty. Never waits. Returns the row hashes and table lookups spent.
    ///
    /// That is zero unless a message that could pass arrived: a parked
    /// message is only counted, and its rows are hashed when a small UPDATE
    /// from a session with nothing parked arrives behind it. Nothing is read
    /// while the head is itself a small UPDATE, which is not worth passing.
    /// `live` says whether a session is registered now; `departure` is the
    /// running one, whose table leaves `ribs` unless a restart keeps it. On
    /// small tables a refresh stops the search before we hash any routes on
    /// its account.
    pub(super) fn read_ahead(
        &mut self,
        rx: &mut mpsc::Receiver<RibUpdate>,
        ribs: &HashMap<PeerId, AdjRibIn>,
        large_table: bool,
        departure: Option<&SourceDeparture>,
        live: &impl Fn(PeerId, u64) -> bool,
    ) -> usize {
        self.peek(rx);
        if self.entries.is_empty() || self.small_head(ribs, departure) {
            return 0;
        }
        // A previously admitted owner can return a head while a candidate
        // waits. Restore the head's counts before checking which lane applies.
        if self.candidate.is_some() || self.tail_pending {
            self.count_parked(1, live);
            if !large_table && self.crosses_refresh() {
                return 0;
            }
        }
        let (mut messages, mut work) = (0, 0);
        while self.candidate.is_none()
            && messages < INSPECT_MESSAGES_PER_SEAM
            && work < INSPECT_WORK_PER_SEAM
        {
            if self.tail_pending {
                if !self.decide_tail(ribs, departure, live, &mut work) {
                    break;
                }
                continue;
            }
            if self.entries.len() >= PARK_LIMIT || rx.is_empty() {
                break;
            }
            self.count_parked(0, live);
            if self.ahead.barriers > 0
                || (self.crosses_refresh() && (!large_table || self.ahead.session_changes != 0))
                || self.ahead.parked_rows >= PARK_ROW_LIMIT
            {
                break;
            }
            let Ok(update) = rx.try_recv() else {
                break;
            };
            messages += 1;
            let shape = RouteInput::inspect(operation(&update));
            self.tail_pending = self.ahead.could_pass(&update, shape);
            let seq = self.take_seq();
            self.entries.push_back(Entry {
                seq,
                shape,
                update,
                indexed: Indexed::No,
            });
            self.uncounted += 1;
        }
        work
    }

    /// Rows in the prefix index.
    pub(super) fn indexed_rows(&self) -> usize {
        self.ahead.hashed_rows
    }

    /// Rows of the counted route messages.
    #[cfg(test)]
    pub(super) fn parked_rows(&self) -> usize {
        self.ahead.parked_rows
    }

    /// The head is a small UPDATE that the ordinary FIFO path can admit. It
    /// is not worth passing: it costs what the candidate costs. One that must
    /// wait for the departure, or that is parked behind the head, is passed
    /// like any other route message, when its session and prefixes differ.
    /// Rows of every family count: a full VPN message is not small.
    fn small_head(
        &self,
        ribs: &HashMap<PeerId, AdjRibIn>,
        departure: Option<&SourceDeparture>,
    ) -> bool {
        self.entries.front().is_some_and(|head| {
            small_routes(&head.update, head.shape)
                && (head.update.unmetered().route_rows()).is_some_and(|rows| rows <= OVERTAKE_ROWS)
                && departure.is_none_or(|work| work.independent(ribs, &head.update, head.shape))
        })
    }

    fn candidate_at(&self) -> Option<usize> {
        let seq = self.candidate?;
        let at = self
            .entries
            .binary_search_by_key(&seq, |entry| entry.seq)
            .expect("a candidate is parked until it leaves");
        // The head is admitted by the ordinary FIFO path.
        (at > 0).then_some(at)
    }

    /// The first parked message that may pass what is ahead of it. `None`
    /// when it is the head itself, or the head is as cheap.
    pub(super) fn candidate(
        &self,
        ribs: &HashMap<PeerId, AdjRibIn>,
        departure: Option<&SourceDeparture>,
    ) -> Option<(&RibUpdate, RouteInput)> {
        self.candidate_at()
            .filter(|_| !self.small_head(ribs, departure))
            .map(|at| (&self.entries[at].update, self.entries[at].shape))
    }

    /// Remove the message [`Self::candidate`] returned.
    pub(super) fn take_candidate(&mut self) -> Option<RibUpdate> {
        let at = self.candidate_at()?;
        self.candidate = None;
        let entry = self.entries.remove(at)?;
        Some(self.release(entry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_wire::{Afi, Safi};
    use std::net::Ipv4Addr;

    #[test]
    fn reparking_a_taken_sole_head_keeps_its_sequence() {
        let mut parked = ParkedPrimaries::default();
        parked.put(RibUpdate::EndOfRib {
            peer: PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        let seq = parked.head_seq().unwrap();
        let held = parked.take_classified().unwrap();
        parked.put_classified(held);
        assert_eq!(parked.head_seq(), Some(seq));
    }

    /// An update with more rows than one look-ahead may inspect blocks
    /// overtaking without being read.
    #[test]
    fn an_oversized_update_blocks_overtaking_unread() {
        let ordinary = |host, rows: u32| {
            let withdrawn = (0..rows).map(|index| {
                let address = Ipv4Addr::from(0x0a00_0000 + index);
                (Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(address, 32)), 0)
            });
            RibUpdate::RoutesReceived {
                peer: PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, host)),
                session_id: 0,
                announced: vec![],
                withdrawn: withdrawn.collect(),
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            }
        };
        let oversized = u32::try_from(INSPECT_WORK_PER_SEAM).unwrap() + 1;
        let (tx, mut rx) = mpsc::channel(2);
        tx.try_send(ordinary(1, oversized)).unwrap();
        tx.try_send(ordinary(2, 1)).unwrap();
        let ribs = HashMap::new();
        let mut parked = ParkedPrimaries::default();
        let live = |_: PeerId, _: u64| false;
        assert_eq!(parked.read_ahead(&mut rx, &ribs, false, None, &live), 0);
        assert_eq!((parked.len(), parked.indexed_rows()), (2, 0));
        assert!(parked.candidate(&ribs, None).is_none());
    }
}
