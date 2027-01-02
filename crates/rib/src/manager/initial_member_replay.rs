//! Replay a published single-best group through the registration lane. A full
//! writer parks with its exact admitted-key proof and its scan position intact.
//!
//! Members that join one group table under the same view ride one scan: the
//! table in prefix order, then the Loc-RIB for the keys without a row in it
//! that a member needs. The cohort keeps the pages it took in a log, and each
//! member works through that log at its own writer's pace. A member that falls
//! a whole log behind leaves the scan and reconciles on its own.

mod changes;

#[cfg(feature = "bench-internals")]
mod observation;
#[cfg(feature = "bench-internals")]
pub use observation::BenchReplayEvent;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use changes::ReplayChanges;
use tokio::sync::{mpsc, oneshot};

use super::distribution::{
    FreshUnicast, LazyCleanGroupPrior, OutboundCommitBatch, SharedUnicastPrecommit,
    SharedUnicastProbeCache,
};
use super::outbound_prefix_limits::OutboundPrefixLimits;
use super::update_groups::admitted_recovery::{
    AdmittedKeyView, Failure, Key, OnReservationRefusal, ReplayRoom, SnapshotHandle,
};
use super::{PeerId, RibManager};
use crate::fast_hash::FastSet;
use crate::loc_rib::{
    REGISTRATION_REPAIR_LIMIT, RegistrationScanStatus, ScanBoundary, registration_page_rows,
};
use crate::outbound_credit::OutboundOperation;
use crate::route::Route;
use crate::update::{ExactExportCandidate, ExactExportKey, OutboundRouteUpdate};
use rustbgpd_wire::{Afi, Prefix, Safi};

pub(super) use rustbgpd_telemetry::reason_labels::{PacedFallbackCause, PacedJob};

enum Phase {
    /// The member's cohort has not walked its whole group table yet.
    PrepareProof,
    Send,
}

/// Members replaying one group table under the same view share one key
/// universe: the table's keys, walked once. Each member's proof is its own
/// mask over that universe plus its own sparse overlay, so one member's
/// admissions and withdrawals never show in another's. The ledger counts the
/// members; the last reference retires the universe.
///
/// They also share one scan. The pages the cohort took from it stay in a log
/// until every rider has worked through them, so the scan reads each table
/// row, and each Loc-RIB bucket if a rider needs them, once per pass however
/// many members ride it.
struct Cohort {
    handle: SnapshotHandle,
    key: CohortKey,
    // The shared walk of the group table: its next seek, and whether it has
    // reached the end.
    after: Option<Prefix>,
    walked: bool,
    // The largest overlay a member completed with: keys the table gained
    // after the walk passed them.
    overlay: usize,
    // Registered on the first send turn, not during the proof walk.
    scan: Option<u32>,
    riders: usize,
    // Pages taken from the scan that some rider has not worked through,
    // oldest first, and the sequence number of the first.
    log: VecDeque<LogPage>,
    base: u64,
}

/// A rider may fall this many pages behind the newest before it leaves the
/// scan for its own reconcile. A parked writer holds its member back while
/// the others advance; the log holds at most this many pages for it.
const COHORT_LOG_PAGES: usize = 64;

/// One page of the cohort's scan: discovered or changed keys.
struct LogPage {
    keys: Vec<Prefix>,
    // The repairs that the scan had taken with this page.
    served: u64,
    // Set by the first rider to take the page.
    shared: Option<SharedPage>,
}

/// What a page's keys resolve to once for every rider.
struct SharedPage {
    // Each page key's position in the cohort's universe. The universe is
    // complete before any rider sends, so these outlive the rows.
    positions: Vec<u32>,
    prefixes: Arc<HashSet<Prefix>>,
    // Resolved for the first rider that takes the page as a whole, and
    // dropped when the group table is written at one of them.
    rows: Option<SharedRows>,
}

/// What every rider's slot shares at a page's keys: the staged winner of
/// each key that RFC 7947 control leaves alone for the cohort's view. A
/// member takes these rows as they are, less the ones it sourced. `private`
/// keys carry a control community for the view's RS ASN, so each member
/// resolves its own slot there.
struct SharedRows {
    routes: Arc<Vec<Route>>,
    // Each route's position in the cohort's universe.
    positions: Arc<Vec<u32>>,
    actions: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    private: Vec<Prefix>,
    // Page keys without a winner, each with its position in the universe: a
    // member that holds one is owed its withdrawal.
    gone: Vec<(Prefix, u32)>,
    // Page keys whose row a selection hold keeps back, and the families that
    // waited then.
    held_back: Vec<(Prefix, u32)>,
    waiting: [bool; 2],
    // The group table's count of writes that these rows include.
    written: u64,
    encode: Arc<crate::update::SharedGroupEncode>,
    probes: SharedUnicastProbeCache,
}

impl SharedRows {
    /// The keys that only `peer` can resolve, and the withdrawals it is owed
    /// for rows that it holds.
    fn own_view(
        &self,
        peer: PeerId,
        admitted: Option<AdmittedKeyView<'_>>,
        per_client_best: bool,
    ) -> (Vec<Prefix>, Vec<(Prefix, u32)>) {
        let held = |position: u32, prefix| {
            admitted
                .as_ref()
                .is_some_and(|admitted| admitted.admitted_at(position, prefix))
        };
        // Where the member sourced the winner, a per-client-best group
        // serves it the runner-up, and any group owes it the withdrawal of
        // a row it held. Only the member's own slot tells.
        let sourced = self.routes.iter().zip(self.positions.iter());
        let sourced = sourced.filter(|(route, position)| {
            route.peer == peer && (per_client_best || held(**position, route.prefix))
        });
        let mut own = self.private.clone();
        own.extend(sourced.map(|(route, _)| route.prefix));
        // The member may hold the older row of a key that is kept back now.
        // Its own visit of the key then hands over to a resync.
        let held_back = self.held_back.iter();
        let held_back = held_back.filter(|(prefix, position)| held(*position, *prefix));
        own.extend(held_back.map(|(prefix, _)| *prefix));
        let gone = self.gone.iter();
        let gone = gone.filter(|(prefix, position)| held(*position, *prefix));
        (own, gone.map(|(prefix, _)| (*prefix, 0)).collect())
    }
}

/// A rider's place on its cohort's scan: the boundary at which the scan has
/// passed the whole table since the member joined, and the next log page the
/// member works through.
#[derive(Clone, Copy)]
struct Lap {
    end: ScanBoundary,
    seq: u64,
    // The repairs in the log up to the member's page.
    served: u64,
    // The member's pass must read the Loc-RIB buckets too: a key that it was
    // refused can have no row in the group table. Changes from here on are
    // repairs.
    refusals: bool,
}

/// The group, its table stamp at enrollment and the view class: the
/// route-server ASN under RFC 7947 control, or none.
type CohortKey = (usize, u64, Option<u32>);

/// A late joiner starts a new universe once a member's overlay passed one
/// key in this many of the universe: past that, the keys the old universe
/// lacks cost each member more than its mask.
const COHORT_OVERLAY_DIVISOR: usize = 16;

/// An initial replay sends a cold member its table. A reconcile repairs a
/// member whose replay lost track of its changes: it checks live group
/// rows and denials against admission (R1), then sweeps the admitted
/// proof for keys that lost their slot (R2). Both owe the
/// End-of-RIB the replay owed when it started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Initial,
    Reconcile,
}

/// Only a settled writer can still capture OLD. A dirty writer must
/// already have it, and a live replay also owns its slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReconcileEntry {
    Clean,
    Dirty,
    Live,
    /// Connected while a release ran, which is over: its record names what
    /// it got since then, and those rows are current.
    Late,
}

/// Rewinds a replay may take before it takes the dirty resync with cause
/// `lag`.
// Interim liveness bound: churn that overflows every rescan, or a member
// marked dirty again faster than its rescan finishes, would otherwise re-arm
// forever and hold the replay back. After this many rewinds the replay takes
// one counted dirty resync, trading a rare whole-table turn for a capped
// repair log and certain completion. A rewind still pending is not counted
// again. The shared lag bound replaces this with a forced bounded unit and a
// paced restart.
//
// Both jobs allow eight restarts. The replay counts the rewind request before
// checking it, so the ninth request is the fallback; the selection release
// counts finished discards, so its eighth discard ends restarts. Neither count
// resets on progress: steady changes could otherwise restart the job forever.
pub(super) const MAX_REARMS: u16 = 8;

/// How far a member's first table is. Changes that come after its pass are
/// not part of it: they follow as updates (RFC 4724, section 2).
#[derive(Default)]
struct FirstTable {
    // Set once the pass is finished. The changes queued then end at this page
    // of the cohort's log and this count of repairs.
    changes: Option<(u64, u64)>,
    // The families whose End-of-RIB nothing else held then.
    families: Vec<(Afi, Safi)>,
    // The families whose End-of-RIB waits for this replay no longer.
    complete: Vec<(Afi, Safi)>,
}

/// Pages of repairs a member sends one by one before it is owed a catch-up.
/// They empty the longest repair log, so only changes that go on use them up.
const REPAIR_PAGES_BEFORE_CATCH_UP: u8 = 4;

/// Pages one catch-up turn may send, and the pages a member may take in turns
/// it leaves unfinished. The last one hands it to the dirty resync, cause
/// `lag`. Pages, not turns: the time limit cuts turns short on a slow host.
const CATCH_UP_PAGES: usize = 8;
const MAX_UNFINISHED_PAGES: usize = 8 * CATCH_UP_PAGES;

#[expect(
    clippy::struct_excessive_bools,
    reason = "rewind, forced resync, sweep completion, the sweep's turn, the page's turn and denial completion are independent replay states"
)]
struct Replay {
    gid: usize,
    table_stamp: u64,
    session: u64,
    sender: mpsc::Sender<OutboundRouteUpdate>,
    // The cohort universe the member's proof references. An adopted proof
    // keeps its own form and has none.
    universe: Option<SnapshotHandle>,
    // The member rides its cohort's scan. Without one it reconciles on a
    // scan of its own.
    lap: Option<Lap>,
    phase: Phase,
    changes: ReplayChanges,
    // Page keys left when a poll spent its unit budget. An RS-control
    // member's slot may search the prefix's fallback rows.
    carry: VecDeque<Prefix>,
    mode: Mode,
    // A reconcile restarts its scan at its next turn. Until then the scan is
    // stopped: only changes to rows that the member already has matter.
    rewind: bool,
    // For IPv4 and IPv6: every admitted key has its current row, except the
    // keys that `changes` names. A reconcile resends only those and the
    // keys that lack a row.
    current: [bool; 2],
    // Rewinds this replay took after its scan had started.
    rearms: u16,
    // A page skipped a row of a held family. The group already has that row,
    // so its release changes nothing there: the member must keep its record
    // of sent routes until then, which alone names the rows it lacks.
    held_back: bool,
    // Turns that found only repairs left, up to the count that owes a
    // catch-up, and pages of catch-up turns that did not finish. Both are the
    // scan's.
    repair_pages: u8,
    unfinished: usize,
    first_table: FirstTable,
    // The reconcile consumed a forced resync, which holds until R1 has
    // resent every row. A fallback before then must force its resync.
    forced: bool,
    // Dropping this signal lets the background refresher move on. It is
    // independent of the command acknowledgement and never owns the job.
    refresh_done: Option<oneshot::Sender<()>>,
    // R2's position: the last proof key it visited, and whether it is done.
    swept: Option<Key>,
    sweep_done: bool,
    // Once R1 has visited every key, repair and sweep turns alternate, so a
    // change before every turn cannot hold R2 back.
    sweep_due: bool,
    // Owed rules took the last turn, so a page has the next one. Rules that
    // go on changing cannot hold the table back.
    page_due: bool,
    // A grouped resync (dirty retry or direct force) owes no End-of-RIB
    // of its own and counts fallbacks separately from initial joins.
    resync: bool,
    // The start of the dirty episode this replay took over, at enrollment
    // or from a later dirty mark or dataset update. The member counts as pending a resync
    // until the replay completes.
    dirty_since: Option<tokio::time::Instant>,
}

impl Replay {
    /// The first scan's join has nothing to withdraw.
    fn sweeps_done(&self) -> bool {
        self.mode == Mode::Initial || self.sweep_done
    }

    /// Successive batches of a release share one rewind. A release leaves a
    /// member's own changes on record, and so does a full scan log once each
    /// change is sent or named: any other recovery may have lost some.
    fn coalesce_rewind(&mut self, cause: PacedFallbackCause, resend: bool) -> bool {
        use PacedFallbackCause::{ReleaseFanout, ScanRepairLimit};
        match (cause, self.mode) {
            (ReleaseFanout, Mode::Initial) if !resend => self.current = [true; 2],
            (ReleaseFanout | ScanRepairLimit, Mode::Reconcile) if !resend => {}
            _ => self.current = [false; 2],
        }
        if !self.rewind {
            self.first_table = FirstTable::default();
            self.rearms += 1;
        }
        self.rewind
    }

    /// Whether the member's row at an admitted `prefix` is the current one.
    fn row_current(&self, prefix: &Prefix) -> bool {
        self.current[usize::from(matches!(prefix, Prefix::V6(_)))]
            && !self.changes.coalesced(prefix)
    }

    /// Name keys of `admitted` that changed ahead of a scan that will visit
    /// them, or resend every row when there are too many.
    fn note_changed_rows(
        &mut self,
        admitted: Option<AdmittedKeyView<'_>>,
        prefixes: impl IntoIterator<Item = Prefix>,
    ) {
        let Some(admitted) = admitted else { return };
        for prefix in prefixes {
            if self.row_current(&prefix)
                && admitted.locate_unicast(prefix).1
                && !self.changes.note(prefix)
            {
                self.current = [false; 2];
                self.changes = ReplayChanges::coalescing();
            }
        }
    }
}

/// What a paceable registration waits for before its replay can start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SlotWait {
    /// Every one of the `MAX_JOIN_COHORT` replay slots is taken.
    Cap,
    /// The live replays' proofs leave no room for this table, or an older
    /// registration waits for that room.
    Budget,
}

impl SlotWait {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Cap => "replay_cap",
            Self::Budget => "proof_budget",
        }
    }
}

#[derive(Default)]
pub(super) struct InitialMemberReplays {
    members: HashMap<PeerId, Replay>,
    // Live universes, oldest first. One whose last reference is gone is
    // dropped at the next enrollment.
    cohorts: Vec<Cohort>,
    next_scan: u32,
    ready: VecDeque<PeerId>,
    blocked: VecDeque<PeerId>,
    // Whether registration has the next turn: between route batches, and while
    // one is open. Batches can open and close in step with these turns, so one
    // alternation could give either side only the turns an open batch wastes.
    registration_due: [bool; 2],
    // Busy registration turns since one last walked the queue for a paged
    // join. The count is the queue's: a client that leaves does not reset it.
    pub(super) registration_behind_turns: u16,
    // The registration queue length when its every entry last waited for a
    // replay slot. A replay's end, or a queue change, makes it runnable.
    slot_wait: Option<usize>,
    // Registrations last seen waiting for a replay slot, each with its cause.
    // The queue walk and a completed registration update it; only the budget
    // lookahead and one debug line read it.
    waiters: HashMap<PeerId, SlotWait>,
    // Groups published for a founder that then waited for a slot. One no
    // queued registration claims is retired.
    pub(super) founder_groups: Vec<usize>,
    // An unclaimed table couldn't take the retirement slot. Other
    // registrations may all be parked, so no registration need wake us.
    pub(super) founder_retry: bool,
    // Members whose replay fell back to the dirty resync, by session, with
    // the start of the dirty episode the replay had taken over: that resync runs in one
    // turn, the fallback the replay counted. Enrolling it again could repeat
    // the refusal or the lag that ended the replay.
    one_turn: HashMap<PeerId, (u64, Option<tokio::time::Instant>)>,
    #[cfg(feature = "bench-internals")]
    observer: Option<observation::ReplayObserver>,
    #[cfg(any(test, feature = "history-pages"))]
    pub(super) min_routes: Option<usize>,
    // The synchronous reference arm of the resync oracles.
    #[cfg(test)]
    pub(super) resync_in_one_turn: bool,
    // A cohort log depth below [`COHORT_LOG_PAGES`], for tables of a few pages.
    #[cfg(test)]
    pub(super) cohort_log_pages: Option<usize>,
}

impl InitialMemberReplays {
    pub(super) fn require_one_turn(&mut self, peer: PeerId, session: u64) {
        self.one_turn.insert(peer, (session, None));
    }

    pub(super) fn settle_one_turn(&mut self, peer: PeerId) {
        self.one_turn.remove(&peer);
    }

    pub(super) fn note_founder_group(&mut self, gid: usize) {
        if !self.founder_groups.contains(&gid) {
            self.founder_groups.push(gid);
        }
    }

    pub(super) fn take_founder_groups(&mut self) -> Vec<usize> {
        self.founder_retry = false;
        std::mem::take(&mut self.founder_groups)
    }

    pub(super) fn runnable(&self) -> bool {
        !self.ready.is_empty()
    }

    pub(super) fn parked(&self) -> bool {
        !self.blocked.is_empty()
    }

    /// After the close flush, keep admission and ownership until teardown.
    /// Neither a free writer nor a late credit return may send another page.
    pub(super) fn stop_resyncs(&mut self) {
        for replay in self.members.values_mut().filter(|job| job.resync) {
            replay.refresh_done = None;
        }
        self.ready.retain(|peer| !self.members[peer].resync);
        self.blocked.retain(|peer| !self.members[peer].resync);
    }
}

/// Give back the slot of a turn that has sent nothing so far: the End-of-RIB or
/// the turn's next page may need it, since changes sent beside the pages can
/// take every other one. After its first envelope the operation has to stay.
fn free_unused_slot(held: &mut Option<OutboundOperation>) {
    if held
        .as_ref()
        .is_some_and(|operation| operation.reserved() != 0)
    {
        *held = None;
    }
}

impl RibManager {
    pub(super) fn is_initial_member_replay(&self, peer: PeerId) -> bool {
        self.initial_member_replays.members.contains_key(&peer)
    }

    /// Whether a paged replay still owes `peer` part of its first table of
    /// `family`.
    pub(super) fn owes_first_table(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        let replay = self.initial_member_replays.members.get(&peer);
        replay.is_some_and(|replay| !replay.first_table.complete.contains(&family))
    }

    /// Whether the close stopped `peer`'s resync. Its scan sends no repairs,
    /// so a later change goes straight to the writer.
    pub(super) fn resync_stopped(&self, peer: PeerId) -> bool {
        self.outbound_closing
            && self
                .initial_member_replays
                .members
                .get(&peer)
                .is_some_and(|job| job.resync)
    }

    /// A rider evicted from its cohort can be reconciling without a dirty
    /// episode, even while it still owes the initial End-of-RIB.
    pub(super) fn is_member_reconcile(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|replay| replay.mode == Mode::Reconcile)
    }

    /// Whether a member of a reconcile takes a route change as any other
    /// member does: its other rows are current, and its writer has room.
    /// Naming the changed keys instead has a limit, and the scan may wait for
    /// the whole release. The scan then skips the row as a current one.
    pub(super) fn replay_takes_change(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|replay| {
                replay.mode == Mode::Reconcile
                    && replay.current == [true; 2]
                    && replay.sender.capacity() >= 2
            })
            && !self.dirty_peers.contains(&peer)
            && !self.force_outbound_peers.contains(&peer)
            && !self.outbound_operation_live(peer)
    }

    /// A release filled `afi` from zero admissions.
    pub(super) fn note_replay_release(&mut self, peer: PeerId, afi: Afi) {
        if let Some(replay) = self.initial_member_replays.members.get_mut(&peer)
            && replay.rewind
            && !replay.resync
            && !replay.forced
        {
            replay.current[usize::from(afi == Afi::Ipv6)] = true;
        }
    }

    /// A queued change is already in the group table but not yet accepted by
    /// the member's writer, so its admission proof no longer describes the
    /// advertised attributes of that key.
    pub(super) fn initial_member_replay_changes_pending(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|replay| replay.mode == Mode::Reconcile || replay.changes.unsent())
    }

    #[cfg(test)]
    pub(super) fn replay_held_back_rows(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|replay| replay.held_back)
    }

    #[cfg(test)]
    pub(super) fn assert_initial_member_replay_queues(&self) {
        for &peer in self.initial_member_replays.members.keys() {
            let (rewind, ready, blocked) =
                self.initial_member_replay_owner(peer).expect("live replay");
            assert!(
                ready + blocked == 1,
                "{peer}: live replay (rewind={rewind}) in {ready} ready and {blocked} blocked queues"
            );
        }
    }

    #[cfg(test)]
    pub(super) fn initial_member_replay_owner(&self, peer: PeerId) -> Option<(bool, usize, usize)> {
        let replay = self.initial_member_replays.members.get(&peer)?;
        Some((
            replay.rewind,
            self.initial_member_replays
                .ready
                .iter()
                .filter(|&&p| p == peer)
                .count(),
            self.initial_member_replays
                .blocked
                .iter()
                .filter(|&&p| p == peer)
                .count(),
        ))
    }

    #[cfg(test)]
    pub(super) fn take_initial_member_replay_ready(&mut self, peer: PeerId) -> bool {
        if self.initial_member_replays.ready.front() == Some(&peer) {
            self.initial_member_replays.ready.pop_front();
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(super) fn set_initial_member_replay_body_room(&mut self, peer: PeerId, room: usize) {
        if let Some(replay) = self.initial_member_replays.members.get_mut(&peer) {
            replay.changes.set_body_room(room);
        }
    }

    #[cfg(test)]
    pub(super) fn initial_member_replay_has_ordered_change(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|replay| replay.changes.has_ordered_change())
    }

    #[cfg(test)]
    pub(super) fn initial_member_replay_body_charge(route: &crate::route::Route) -> Option<usize> {
        ReplayChanges::announcement_body_charge(route)
    }

    /// Whether `peer` owes a one-turn resync its replay's fallback counted.
    pub(super) fn one_turn_resync_owed(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .one_turn
            .get(&peer)
            .is_some_and(|(owner, _)| self.outbound_session_ids.get(&peer) == Some(owner))
    }

    /// Whether `peer`'s reconcile has passed every key (R1) and swept part
    /// of its proof (R2).
    #[cfg(test)]
    pub(super) fn initial_member_replay_sweeping(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|replay| replay.mode == Mode::Reconcile && replay.swept.is_some())
    }

    /// What `peer`'s paceable registration waits for, if anything: a slot
    /// while live replays hold every one, or proof budget while their
    /// proofs leave no room for its table (and always when `behind_budget`,
    /// an older registration waiting for that room, keeps the queue FIFO).
    /// It does not wait when no replay is live, when its table would not
    /// fit even once they end, or when its replay would be refused anyway.
    pub(super) fn replay_slot_wait(&self, peer: PeerId, behind_budget: bool) -> Option<SlotWait> {
        let replays = &self.initial_member_replays.members;
        if replays.is_empty() || replays.contains_key(&peer) {
            return None;
        }
        // Only resolve a pending group under pressure. The installed group
        // decides whether to page; the ledger still checks actual admission.
        if !behind_budget
            && replays.len() < super::peer_lifecycle::MAX_JOIN_COHORT
            && self.loc_rib.len() < self.initial_member_replay_min_routes()
            && self.pending_group_admitted.has_full_replay_room()
        {
            return None;
        }
        let room = self.paced_replay_room(peer)?;
        if replays.len() >= super::peer_lifecycle::MAX_JOIN_COHORT {
            return Some(SlotWait::Cap);
        }
        (behind_budget || room == ReplayRoom::AfterReplays).then_some(SlotWait::Budget)
    }

    /// The proof room for `peer`'s paced replay, or `None` when its
    /// registration cannot take one whatever ends: it is not eligible, peer
    /// state refuses it, or its table fits under neither limit. Such a
    /// registration sends its table in one turn.
    pub(super) fn paced_replay_room(&self, peer: PeerId) -> Option<ReplayRoom> {
        if !self.eligible_initial_member_replay(peer) || self.replay_peer_refusal(peer).is_some() {
            return None;
        }
        let (rows, gid) = self.pending_replay_rows(peer);
        if self.loc_rib.len() < self.initial_member_replay_min_routes()
            && !gid.is_some_and(|gid| self.sparse_replay_group(gid))
        {
            return None;
        }
        let shared = gid.and_then(|gid| self.replay_cohort(self.replay_cohort_key(peer, gid)?));
        let room = self
            .pending_group_admitted
            .initial_replay_room(peer, rows, shared, |p| self.is_initial_member_replay(p));
        (room != ReplayRoom::Never).then_some(room)
    }

    /// Whether `peer`'s waiting registration sends its table in pages, so
    /// completing it costs one bounded turn: either it joins a published
    /// group table, or its private Add-Path first table pages from the
    /// Loc-RIB.
    pub(super) fn joins_in_pages(&self, peer: PeerId) -> bool {
        let pending = self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .filter(|record| record.registration_wait_since.is_some());
        if pending.is_some_and(|record| self.first_table_walk_pages(peer, record)) {
            return true;
        }
        self.pending_replay_rows(peer).1.is_some() && self.paced_replay_room(peer).is_some()
    }

    /// The cohort `peer` would join in published group `gid`. A registration
    /// still waiting reads the RS-control setting its session will install.
    fn replay_cohort_key(&self, peer: PeerId, gid: usize) -> Option<CohortKey> {
        let stamp = self.group_ribs.get(&gid)?.evpn_table_stamp;
        // PeerUp has already moved the staged setting into its record.
        // Until registration installs it, the peer map may name an older view.
        let view = match self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
        {
            Some(record) if record.registration_wait_since.is_some() => record.rs_control_asn,
            _ => self.peer_rs_control.get(&peer).copied(),
        };
        Some((gid, stamp, view))
    }

    /// The largest overlay a member completed with, per universe.
    #[cfg(test)]
    pub(super) fn replay_cohort_overlays(&self) -> Vec<usize> {
        let cohorts = &self.initial_member_replays.cohorts;
        cohorts.iter().map(|cohort| cohort.overlay).collect()
    }

    /// The newest live universe of cohort `key` a joiner may share.
    fn replay_cohort(&self, key: CohortKey) -> Option<SnapshotHandle> {
        let cohort = self
            .initial_member_replays
            .cohorts
            .iter()
            .rev()
            .find(|cohort| cohort.key == key)?;
        let rows = self
            .pending_group_admitted
            .replay_universe_capacity(cohort.handle)?;
        (cohort.overlay.saturating_mul(COHORT_OVERLAY_DIVISOR) <= rows).then_some(cohort.handle)
    }

    /// [`Self::replay_slot_wait`] for a registration completed outside the
    /// queue walk: it also waits behind any queued registration that waits
    /// for proof budget.
    pub(super) fn registration_waits_for_replay_slot(&mut self, peer: PeerId) -> bool {
        let behind_budget = self
            .pending_initial_registrations
            .iter()
            .take_while(|queued| **queued != peer)
            .any(|queued| {
                self.initial_member_replays.waiters.get(queued) == Some(&SlotWait::Budget)
            });
        let wait = self.replay_slot_wait(peer, behind_budget);
        self.note_replay_slot_wait(peer, wait);
        wait.is_some()
    }

    /// Record the registration's wait, logging the first of each.
    pub(super) fn note_replay_slot_wait(&mut self, peer: PeerId, wait: Option<SlotWait>) {
        let Some(wait) = wait else {
            self.initial_member_replays.waiters.remove(&peer);
            return;
        };
        if self
            .initial_member_replays
            .waiters
            .insert(peer, wait)
            .is_none()
        {
            tracing::debug!(
                %peer,
                cause = wait.as_str(),
                replays = self.initial_member_replays.members.len(),
                "paced initial table waits for a replay slot"
            );
        }
    }

    /// Peer state that refuses a paced replay whatever the free slots, so
    /// waiting for one would not help.
    fn replay_peer_refusal(&self, peer: PeerId) -> Option<PacedFallbackCause> {
        if self.dirty_peers.contains(&peer) {
            Some(PacedFallbackCause::AlreadyDirty)
        } else if self.outbound_prefix_limits.contains_key(&peer)
            || self.configured_outbound_limit(peer)
        {
            // A waiting registration installs its configured limits only
            // when it registers.
            Some(PacedFallbackCause::PrefixLimit)
        } else if self.retain_initial_group_admitted(peer) {
            Some(PacedFallbackCause::RetainedProof)
        } else if self.peer_orf_pending.contains_key(&peer) {
            Some(PacedFallbackCause::OrfPending)
        } else {
            None
        }
    }

    /// Whether a queued registration can make progress. One whose every
    /// entry waits for a replay slot is not, until a replay ends, the queue
    /// changes, or a message other than a unicast receipt arrives (a session
    /// or profile change can end a wait).
    pub(super) fn registration_runnable(&self) -> bool {
        (!self.pending_initial_registrations.is_empty()
            && self.initial_member_replays.slot_wait
                != Some(self.pending_initial_registrations.len()))
            || self.founder_cleanup_due(false)
    }

    // Completing the last registration returns before the end-of-walk
    // sweep. Give it its own turn, but never poll a busy retirement slot
    // or wake a queue of replay waiters that still claim all their tables.
    // A busy walk that passed the whole queue (`walked`) sweeps as well.
    pub(super) fn founder_cleanup_due(&self, walked: bool) -> bool {
        !self.initial_member_replays.founder_groups.is_empty()
            && (walked
                || self.pending_initial_registrations.is_empty()
                || self.initial_member_replays.founder_retry)
            && self.first_group_slot_available()
    }

    pub(super) fn set_registration_slot_wait(&mut self, waiting: bool) {
        self.initial_member_replays.slot_wait =
            waiting.then_some(self.pending_initial_registrations.len());
    }

    pub(super) fn start_initial_member_replay(&mut self, peer: PeerId) -> bool {
        let Some(gid) = self.grouped_member_of(peer) else {
            return self.refuse_initial_member_replay(peer, PacedFallbackCause::Ungrouped);
        };
        let group = &self.group_ribs[&gid];
        let refusal = if self.initial_member_replays.members.len()
            >= super::peer_lifecycle::MAX_JOIN_COHORT
        {
            Some(PacedFallbackCause::ReplayCap)
        } else if group.evpn_table_stamp == 0 {
            Some(PacedFallbackCause::UnpublishedTable)
        } else {
            self.replay_peer_refusal(peer)
        };
        if let Some(cause) = refusal {
            return self.refuse_initial_member_replay(peer, cause);
        }
        let table_stamp = group.evpn_table_stamp;
        let changes = if group.per_client_best || self.rs_control_context(peer).is_some() {
            ReplayChanges::coalescing()
        } else {
            ReplayChanges::default()
        };
        let universe = match self.enroll_replay_proof(peer, gid) {
            Ok(Some(universe)) => universe,
            Ok(None) => {
                return self.refuse_initial_member_replay(peer, PacedFallbackCause::ProofState);
            }
            Err(error) => {
                // The registration sends its table in its own turn.
                let cause = error.cause;
                self.note_paced_fallback(PacedJob::InitialReplay, cause.into(), peer);
                #[cfg(feature = "bench-internals")]
                self.observe_initial_replay(
                    peer,
                    BenchReplayEvent::EnrollmentRefused(error.cause.as_str()),
                );
                return false;
            }
        };
        self.refresh_group_recovery_gauges();
        let lap = self.join_cohort_scan(peer, universe);
        let previous = self.initial_member_replays.members.insert(
            peer,
            Replay {
                gid,
                table_stamp,
                session: self.outbound_session_ids[&peer],
                sender: self.outbound_peers[&peer].clone(),
                universe: Some(universe),
                lap: Some(lap),
                // A late joiner whose cohort has walked the table sends at
                // its first turn.
                phase: Phase::PrepareProof,
                changes,
                carry: VecDeque::new(),
                mode: Mode::Initial,
                rewind: false,
                current: [false; 2],
                rearms: 0,
                held_back: false,
                repair_pages: 0,
                unfinished: 0,
                first_table: FirstTable::default(),
                forced: false,
                refresh_done: None,
                swept: None,
                sweep_done: false,
                sweep_due: false,
                page_due: false,
                resync: false,
                dirty_since: None,
            },
        );
        debug_assert!(previous.is_none(), "a live replay was overwritten");
        self.initial_member_replays.ready.push_back(peer);
        #[cfg(test)]
        super::slice_timing::record_work("paged_initial_replays", 1);
        self.set_initial_group_admitted_counts(peer, [0; 8]);
        self.with_ingest_readiness(|manager| manager.start_initial_replay_policy(peer, gid));
        #[cfg(feature = "bench-internals")]
        self.observe_initial_replay(peer, BenchReplayEvent::Enrolled);
        let families = self.peer_sendable_families[&peer]
            .iter()
            .copied()
            .chain(
                self.registered_withheld_families(peer)
                    .iter()
                    .map(|(family, _)| *family),
            )
            .collect::<Vec<_>>();
        for family in families {
            self.owe_eor(peer, family);
        }
        self.send_rules_beside_pages(peer);
        true
    }

    /// Start `peer`'s replay proof in group `gid`: a reference to its
    /// cohort's live universe, or a new universe the cohort's walk fills.
    /// `None` when the member's proof is not complete and empty.
    fn enroll_replay_proof(
        &mut self,
        peer: PeerId,
        gid: usize,
    ) -> Result<Option<SnapshotHandle>, Failure> {
        let table = &self.group_ribs[&gid].table;
        let rows = table.len() + table.vpn_len();
        let key = self.replay_cohort_key(peer, gid).expect("published group");
        let shared = self.replay_cohort(key);
        let Some(universe) = self
            .pending_group_admitted
            .begin_initial_replay(peer, rows, shared)?
        else {
            return Ok(None);
        };
        let ledger = &self.pending_group_admitted;
        let cohorts = &mut self.initial_member_replays.cohorts;
        // A rider whose proof was dropped still leaves its scan at its turn.
        cohorts.retain(|cohort| {
            cohort.riders != 0 || ledger.replay_universe_capacity(cohort.handle).is_some()
        });
        if !cohorts.iter().any(|cohort| cohort.handle == universe) {
            cohorts.push(Cohort {
                handle: universe,
                key,
                after: None,
                walked: false,
                overlay: 0,
                scan: None,
                riders: 0,
                log: VecDeque::new(),
                base: 0,
            });
        }
        Ok(Some(universe))
    }

    /// The registration sends its table in its own turn instead.
    fn refuse_initial_member_replay(&self, peer: PeerId, cause: PacedFallbackCause) -> bool {
        self.note_paced_fallback(PacedJob::InitialReplay, cause, peer);
        #[cfg(feature = "bench-internals")]
        self.observe_initial_replay(peer, BenchReplayEvent::Refused(cause.as_str()));
        false
    }

    /// Why a large initial table goes out in one turn when its pending
    /// registration cannot take a paced replay at all, read before the
    /// registration installs. A replay that starts and is refused counts its
    /// own cause, and so does a first-group build that fell back. Below the
    /// pacing threshold, one turn is the intended path, not a fallback.
    pub(super) fn unpaced_initial_table_cause(
        &self,
        peer: PeerId,
        eligible: bool,
    ) -> Option<PacedFallbackCause> {
        if self.loc_rib.len() < self.initial_member_replay_min_routes()
            || self
                .live_sessions
                .get(&peer)
                .and_then(|sessions| sessions.last())
                .is_some_and(|record| record.registration_policy_fallback)
        {
            return None;
        }
        Some(if eligible {
            self.replay_peer_refusal(peer)
                .unwrap_or(PacedFallbackCause::ProofBudget)
        } else {
            PacedFallbackCause::IneligibleShape
        })
    }

    /// Count an installed registration's unpaced initial table, read by
    /// [`Self::unpaced_initial_table_cause`], when that table carries
    /// unicast routes: a sendable unicast family that neither selection
    /// deferral nor the ORF gate holds, as the initial table filters them.
    /// An EVPN-only, VPN-only or selection-held registration sends no
    /// table-sized unicast dump.
    pub(super) fn note_unpaced_initial_table(
        &self,
        peer: PeerId,
        cause: Option<PacedFallbackCause>,
    ) {
        let Some(cause) = cause else {
            return;
        };
        let orf_gated = self.peer_orf_pending.get(&peer);
        let unicast = self
            .peer_sendable_families
            .get(&peer)
            .is_some_and(|families| {
                families.iter().any(|&family| {
                    matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))
                        && !self.initial_selection_deferred(family)
                        && orf_gated.is_none_or(|gated| !gated.contains(&family))
                })
            });
        if unicast {
            self.note_paced_fallback(PacedJob::InitialReplay, cause, peer);
        }
    }

    /// Count a refusal, restart or handoff once at the decision.
    pub(super) fn note_paced_fallback(
        &self,
        job: PacedJob,
        cause: PacedFallbackCause,
        peer: impl Into<Option<PeerId>>,
    ) {
        let peer = peer.into();
        self.metrics.record_rib_paced_fallback(job, cause);
        tracing::debug!(
            peer = peer.as_ref().map(tracing::field::display),
            job = job.as_str(),
            cause = cause.as_str(),
            "paced job fallback"
        );
    }

    pub(super) fn abort_initial_member_replay(&mut self, peer: PeerId) -> bool {
        // Teardown and replacement end any owed one-turn resync with the
        // session; a fallback records its own entry after this.
        self.initial_member_replays.settle_one_turn(peer);
        let Some(replay) = self.initial_member_replays.members.remove(&peer) else {
            return false;
        };
        // A forced resync the reconcile had not finished passes to the
        // owner that takes over this session's table.
        if replay.forced && self.outbound_session_ids.get(&peer) == Some(&replay.session) {
            self.force_outbound_peers.insert(peer);
        }
        // A released slot or proof budget may admit a waiting registration, or
        // a client that waits for the resync tick after a release.
        self.initial_member_replays.slot_wait = None;
        if self.held_policy_queue_active() {
            self.outbound_latch_released.notify_one();
        }
        self.initial_member_replays.ready.retain(|p| *p != peer);
        self.initial_member_replays.blocked.retain(|p| *p != peer);
        self.stop_replay_scan(peer, replay.lap.is_some(), replay.universe);
        self.refresh_eor_retry(peer);
        true
    }

    pub(super) fn wake_initial_member_replay(&mut self) -> bool {
        // The release notification is shared and coalesces releases that land
        // while the actor is busy. Check each parked member once and resume
        // every released writer, so none waits for a later resync tick.
        let mut woke = false;
        for _ in 0..self.initial_member_replays.blocked.len() {
            let peer = self
                .initial_member_replays
                .blocked
                .pop_front()
                .expect("parked replay");
            if self.outbound_channel_gone(peer)
                || (!self.outbound_channel_full(peer) && !self.outbound_operation_live(peer))
            {
                self.initial_member_replays.ready.push_back(peer);
                woke = true;
                continue;
            }
            self.initial_member_replays.blocked.push_back(peer);
        }
        woke
    }

    pub(super) fn service_initial_member_replay(&mut self) -> bool {
        let batch_open = usize::from(!self.pending_route_batches.is_empty());
        // A member owed a catch-up goes first wherever it stands: batches can
        // open and close in step with these turns, so the one in front may be
        // the one that only ever meets open batches.
        let owed = self
            .initial_member_replays
            .ready
            .iter()
            .position(|peer| self.catch_up_owed(*peer));
        if self.initial_member_replays.registration_due[batch_open]
            && (self.first_group_build.is_some() || self.registration_runnable())
        {
            self.initial_member_replays.registration_due[batch_open] = false;
            return false;
        }
        let Some(peer) = self
            .initial_member_replays
            .ready
            .remove(owed.unwrap_or_default())
        else {
            return false;
        };
        self.initial_member_replays.registration_due[batch_open] = true;
        if owed.is_some() {
            self.catch_up_initial_member(peer);
        } else {
            self.advance_initial_member_replay(peer, &mut None);
        }
        true
    }

    /// Whether changes that do not pause hold `peer` back, and it may send in
    /// this turn. Its scan has more than half a log of repairs, which take
    /// every page. Or nothing else is left, and repairs have taken their
    /// number of pages.
    fn catch_up_owed(&self, peer: PeerId) -> bool {
        let Some(replay) = self.initial_member_replays.members.get(&peer) else {
            return false;
        };
        if replay.rewind
            || (matches!(replay.phase, Phase::PrepareProof)
                && self
                    .group_ribs
                    .get(&replay.gid)
                    .is_some_and(super::update_groups::GroupRibOut::stages_vpn))
            || !self.pending_route_batches.is_empty()
            || self.unicast_distribution_pending()
        {
            return false;
        }
        let (offered, repairs, _) = self.replay_scan_view(peer);
        // Other riders can have walked the proof and offered this member
        // its whole table before it gets its first send turn.
        (offered || !matches!(replay.phase, Phase::PrepareProof))
            && (repairs > REGISTRATION_REPAIR_LIMIT / 2
                || replay.repair_pages == REPAIR_PAGES_BEFORE_CATCH_UP)
    }

    /// Count `peer`'s next page if only repairs are left.
    fn count_repair_page(&mut self, peer: PeerId) {
        let (offered, repairs, _) = self.replay_scan_view(peer);
        let replays = &mut self.initial_member_replays.members;
        let replay = replays.get_mut(&peer).expect("live replay");
        if offered && repairs != 0 && !replay.changes.has_pending() && replay.sweeps_done() {
            replay.repair_pages = REPAIR_PAGES_BEFORE_CATCH_UP.min(replay.repair_pages + 1);
        }
    }

    /// Borrow only the registration branch's intake slot, as
    /// [`Self::pcb_burst_due`] does, for a catch-up that has not finished.
    pub(super) fn catch_up_unfinished(&self) -> bool {
        let replays = &self.initial_member_replays;
        replays.ready.front().is_some_and(|peer| {
            replays
                .members
                .get(peer)
                .is_some_and(|replay| replay.unfinished != 0)
                && self.catch_up_owed(*peer)
        })
    }

    /// Send `peer` page after page, so that no input can add to its repairs
    /// before its replay ends, or before the scan moves on. A turn is
    /// unfinished if its scan had offered the whole table and it did not finish.
    /// The member then keeps its place and the next intake slot, and the
    /// number of its pages in these turns is limited. A full writer ends the
    /// turn uncounted, unless it filled on the last page that the turn allows.
    fn catch_up_initial_member(&mut self, peer: PeerId) {
        #[cfg(test)]
        super::slice_timing::record_work("initial_replay_catch_ups", 1);
        let start = std::time::Instant::now();
        let (offered, _, unread) = self.replay_scan_view(peer);
        let last = offered && self.initial_member_replays.members[&peer].sweeps_done();
        let mut operation = None;
        let mut pages = 0;
        while pages < CATCH_UP_PAGES {
            pages += 1;
            self.advance_initial_member_replay(peer, &mut operation);
            // Completed, parked, handed over, or about to start over.
            if self.initial_member_replays.ready.back() != Some(&peer)
                || self.initial_member_replays.members[&peer].rewind
            {
                return;
            }
            if pages == CATCH_UP_PAGES || start.elapsed() >= self.flush_poll_budget {
                break;
            }
            self.initial_member_replays.ready.pop_back();
        }
        // Sweeps take every second page, and the pass at least every fifth.
        if !last {
            return;
        }
        self.initial_member_replays.ready.pop_back();
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        // Pages that other riders took for this one are part of its pass, not a
        // stall on repairs. While it keeps its place nobody adds to them, so
        // they count one a turn: it has read them all after a few turns.
        replay.unfinished += pages.saturating_sub(unread).max(1);
        if replay.unfinished >= MAX_UNFINISHED_PAGES {
            self.recover_initial_member_replay(peer, PacedFallbackCause::Lag);
        } else {
            self.initial_member_replays.ready.push_front(peer);
        }
    }

    /// A caller does not requeue a live replay; a rewind that was pending
    /// must keep its one queue place across this turn. The replay takes over
    /// a `forced` resync. If it sends its table again (`resend`), the rules
    /// beside the pages go out again too.
    fn requeue_rewound_replay(&mut self, peer: PeerId, forced: bool, resend: bool) {
        let replays = &mut self.initial_member_replays;
        if !replays.ready.contains(&peer) && !replays.blocked.contains(&peer) {
            replays.ready.push_back(peer);
        }
        if forced {
            self.force_outbound_peers.remove(&peer);
            self.refresh_eor_retry(peer);
        }
        if resend {
            self.send_rules_beside_pages(peer);
        }
    }

    /// Rewind a replay that lost track of its member's table into a paced
    /// reconcile, or hand it to the dirty resync when it cannot reconcile:
    /// its proof is gone, another owner already marked it dirty, or the
    /// cause needs more than its unicast table (a regroup moves its
    /// withdrawal duties; an ORF change filters at the commit). `true` while
    /// the replay stays live.
    pub(super) fn recover_initial_member_replay(
        &mut self,
        peer: PeerId,
        cause: PacedFallbackCause,
    ) -> bool {
        use PacedFallbackCause as Cause;
        use ReconcileEntry::Live;
        // Another owner may have marked the member dirty. When the member
        // could reconcile a resync in pages, the reconcile is that resync.
        let dirty = self.dirty_peers.contains(&peer);
        // A rewind that sends the table again sends the rules beside its pages.
        let resends =
            dirty || cause == Cause::ForcedResync || self.force_outbound_peers.contains(&peer);
        let reconcilable = match cause {
            Cause::ScanRepairLimit
            | Cause::CohortLag
            | Cause::ChangeOutsideScan
            | Cause::ReleaseFanout
            | Cause::SelectionRelease
            // A removed outbound limit withheld rows from earlier pages.
            | Cause::PrefixLimit
            | Cause::AlreadyDirty => true,
            Cause::ForcedResync => !self.peer_orf_filters.contains_key(&peer),
            _ => false,
        } && self.vpn_grouped_member_of(peer).is_none()
            && (!resends || self.few_rules_beside_pages(peer))
            && (!dirty || self.resync_reconcile_refusal(peer, Live).is_ok());
        let mut cause = cause;
        if reconcilable
            && self
                .pending_group_admitted
                .initial_replay_sparse_len(peer)
                .is_some()
            && self.initial_member_replays.members.contains_key(&peer)
        {
            // The dirty mark's force bit holds as a forced resync's does.
            let marked_force =
                dirty && self.dirty_peers.remove(&peer) && self.force_outbound_peers.remove(&peer);
            let episode = dirty.then(|| {
                self.dirty_since
                    .get(&peer)
                    .map_or_else(tokio::time::Instant::now, |episode| episode.since)
            });
            if dirty {
                self.refresh_eor_retry(peer);
            }
            let replay = self
                .initial_member_replays
                .members
                .get_mut(&peer)
                .expect("live replay");
            replay.forced |= marked_force;
            // The replay now owes the member the resync that mark asked for.
            if let Some(since) = episode {
                replay.dirty_since.get_or_insert(since);
            }
            // A release skips a member that a waiting force will resend.
            let resend = dirty || self.force_outbound_peers.contains(&peer);
            if replay.coalesce_rewind(cause, resend) {
                let forced = cause == Cause::ForcedResync;
                replay.forced |= forced;
                self.requeue_rewound_replay(peer, forced, resend);
                return true;
            }
            if replay.rearms > MAX_REARMS {
                cause = Cause::Lag;
            } else {
                replay.mode = Mode::Reconcile;
                replay.rewind = true;
                (replay.repair_pages, replay.unfinished) = (0, 0);
                let changes = std::mem::replace(&mut replay.changes, ReplayChanges::coalescing());
                let admitted = self.pending_group_admitted.get(&peer);
                replay.note_changed_rows(admitted, changes.into_unsent());
                replay.carry.clear();
                replay.swept = None;
                replay.sweep_done = false;
                // A forced resync must resend even freshly released rows.
                replay.forced |= cause == Cause::ForcedResync;
                let job = if replay.resync {
                    PacedJob::GroupedResync
                } else {
                    PacedJob::InitialReplay
                };
                // A rider leaves its cohort's scan: the rescan is its own.
                let (rode, universe) = (replay.lap.take().is_some(), replay.universe);
                self.stop_replay_scan(peer, rode, universe);
                self.requeue_rewound_replay(peer, cause == Cause::ForcedResync, resend);
                self.note_paced_fallback(job, cause, peer);
                #[cfg(feature = "bench-internals")]
                self.observe_initial_replay(peer, BenchReplayEvent::Reconciled(cause.as_str()));
                #[cfg(test)]
                Self::count_reconcile(cause);
                return true;
            }
        }
        if !self.fall_back_initial_member_replay(peer, cause) {
            self.note_paced_fallback(PacedJob::InitialReplay, cause, peer);
        }
        let marked = self.mark_outbound_dirty(peer);
        if marked {
            self.restore_resync_episode(peer);
        }
        #[cfg(feature = "bench-internals")]
        if marked {
            self.observe_initial_replay(peer, BenchReplayEvent::Dirty(cause.as_str()));
        }
        false
    }

    /// Count a reconcile, in total and under its cause's label.
    #[cfg(test)]
    fn count_reconcile(cause: PacedFallbackCause) {
        super::slice_timing::record_work("initial_replay_reconciles", 1);
        super::slice_timing::record_work(cause.as_str(), 1);
    }

    /// End `peer`'s replay for a fallback to its dirty resync, counting the
    /// fallback for its job. That resync then runs in one turn: enrolling
    /// it again could repeat the refusal or the lag that ended the replay.
    /// `false` without a replay.
    pub(super) fn fall_back_initial_member_replay(
        &mut self,
        peer: PeerId,
        cause: PacedFallbackCause,
    ) -> bool {
        let Some(replay) = self.initial_member_replays.members.get(&peer) else {
            return false;
        };
        let (session, since) = (replay.session, replay.dirty_since);
        let job = if replay.resync {
            PacedJob::GroupedResync
        } else {
            PacedJob::InitialReplay
        };
        self.note_paced_fallback(job, cause, peer);
        self.abort_initial_member_replay(peer);
        self.initial_member_replays
            .one_turn
            .insert(peer, (session, since));
        true
    }

    /// A resync reconcile that fell back keeps its dirty episode's start
    /// once the member is marked dirty again.
    pub(super) fn restore_resync_episode(&mut self, peer: PeerId) {
        if let Some(&(_, Some(since))) = self.initial_member_replays.one_turn.get(&peer) {
            self.dirty_since.insert(
                peer,
                super::DirtyEpisode {
                    since,
                    counted_reconcile_refusal: true,
                    reload_released: false,
                },
            );
        }
    }

    /// Why `peer`'s resync cannot reconcile in pages, or its group
    /// when it can. `Err(None)` keeps the one-turn resync without counting
    /// a fallback: an ungrouped receiver (the owed row cursor paces it), a
    /// table below the pacing threshold, a selection hold, an owed-row cap
    /// eviction (counted as `owed_row_cap`), a selection-held rebuild, or a
    /// replay that already counted the fallback that made the member dirty.
    fn resync_reconcile_refusal(
        &self,
        peer: PeerId,
        entry: ReconcileEntry,
    ) -> Result<usize, Option<PacedFallbackCause>> {
        use PacedFallbackCause as Cause;
        let live = entry == ReconcileEntry::Live;
        let Some(gid) = self.grouped_member_of(peer) else {
            return Err(None);
        };
        let session = self.outbound_session_ids.get(&peer).copied();
        let Some(record) = session.and_then(|session| {
            self.live_sessions
                .get(&peer)?
                .iter()
                .rev()
                .find(|record| record.session_id == session)
        }) else {
            return Err(None);
        };
        #[cfg(test)]
        let reference = self.initial_member_replays.resync_in_one_turn;
        #[cfg(not(test))]
        let reference = false;
        let threshold = self.initial_member_replay_min_routes();
        // A clean force can use the scoped group walk instead of scanning an
        // unrelated AFI. Count holes, diagnostics and tombstones in that walk.
        let mut rows = self.loc_rib.len();
        if entry == ReconcileEntry::Clean
            && rows >= threshold
            && let Some(group) = self.group_ribs.get(&gid)
        {
            rows = group.table.unicast_slot_count()
                + group.diagnostic_prefix_bound()
                + group.tombstones.len();
        }
        // A small Loc-RIB can still owe a large admitted table's withdrawals.
        let large_table = rows >= threshold
            || self
                .pending_group_admitted
                .get(&peer)
                .is_some_and(|proof| proof.len() >= threshold)
            || self
                .pending_regroup_baseline
                .get(&peer)
                .is_some_and(|old| old.unicast.len().saturating_add(old.vpn.len()) >= threshold);
        // A running reconcile can rewind even after its admitted set shrinks.
        if reference
            || (!live && !large_table)
            || self.owed_row_evicted.contains(&peer)
            || self.held_rebuilds.iter().any(|peers| peers.contains(&peer))
            || (record.selection_initial_pending
                && matches!(entry, ReconcileEntry::Clean | ReconcileEntry::Dirty))
            || record.selection_partial_pending.contains(&true)
            || self.selection_resync_held(peer)
            || self.selection_release_resync_pending(peer)
            || (!live && self.one_turn_resync_owed(peer))
        {
            return Err(None);
        }
        let cause = if !self.paced_shape(record)
            || !self.few_rules_beside_pages(peer)
            || self
                .peer_otc_blocked
                .get(&peer)
                .is_some_and(|blocked| !blocked.is_empty())
        {
            Cause::IneligibleShape
        } else if self.pending_regroup_baseline.contains_key(&peer) {
            // The member still owes the withdrawals of the group it left.
            Cause::GroupChanged
        } else if self
            .group_ribs
            .get(&gid)
            .is_none_or(|group| group.evpn_table_stamp == 0)
        {
            Cause::UnpublishedTable
        } else if self
            .outbound_prefix_limits
            .get(&peer)
            .is_some_and(OutboundPrefixLimits::configured)
            || self.configured_outbound_limit(peer)
        {
            Cause::PrefixLimit
        } else if self.peer_orf_pending.contains_key(&peer) {
            Cause::OrfPending
        } else if let Some(fallback) = self.group_recovery_fallback(peer) {
            fallback.into()
        } else if entry != ReconcileEntry::Clean && !self.pending_group_admitted.contains_key(&peer)
        {
            Cause::MissingProof
        } else if !live
            && self.initial_member_replays.members.len()
                + usize::from(entry == ReconcileEntry::Clean)
                >= super::peer_lifecycle::MAX_JOIN_COHORT
        {
            // Stalled refresh writers can outlive the caller's timeout.
            // Leave the last slot available for an initial table.
            Cause::ReplayCap
        } else {
            return Ok(gid);
        };
        Err(large_table.then_some(cause))
    }

    /// Start a direct attribute refresh only where the whole OLD projection
    /// is still available. All other requests keep the scoped resync path.
    pub(super) fn try_paged_refresh(
        &mut self,
        peer: PeerId,
        done: Option<oneshot::Sender<()>>,
    ) -> bool {
        // Leave a second force to rewind the live job, not replace it.
        if self.is_initial_member_replay(peer)
            // Don't take a replay slot for a blocked channel, reload hold
            // or an earlier whole-table operation still with the writer.
            || self.outbound_channel_full(peer)
            || self.outbound_operation_live(peer)
            // The scoped pass owns any earlier force and its marker order.
            || self.force_outbound_peers.contains(&peer)
            || self.owes_non_held_eor(peer)
            || self.pending_refresh.contains_key(&peer)
            // A group capture alone cannot cover extra withdrawals.
            || self.pending_extra_withdraws.contains_key(&peer)
            // Shutdown drains withdrawals, not new scans.
            || self.outbound_closing
        {
            return false;
        }
        let gid = match self.resync_reconcile_refusal(peer, ReconcileEntry::Clean) {
            Ok(gid) => gid,
            Err(cause) => {
                // A direct force bypasses the dirty tick's fallback accounting.
                if let Some(PacedFallbackCause::ReplayCap) = cause
                    && self.group_capture_fresh(peer)
                {
                    self.note_paced_fallback(
                        PacedJob::GroupedResync,
                        PacedFallbackCause::ReplayCap,
                        peer,
                    );
                }
                return false;
            }
        };
        // As in the scoped pass, use the pooled single-member capture.
        // An empty join proof would lose withdrawals on exact-export refusal.
        if self.capture_group_admitted_keys_batch(&[peer]).is_empty()
            || !self.pending_group_admitted.begin_paged_reconcile(peer)
        {
            return false;
        }
        // A free slot alone is not enough: the join also needs proof
        // credit. Nothing has changed since this speculative capture.
        if !self.pending_group_admitted.has_full_replay_room() {
            self.release_group_admitted_keys(peer);
            self.note_paced_fallback(
                PacedJob::GroupedResync,
                PacedFallbackCause::ProofBudget,
                peer,
            );
            return false;
        }
        self.force_outbound_peers.insert(peer);
        let group = &self.group_ribs[&gid];
        // Existing denials are already current on a clean member. A change
        // to one during the walk is a repair, like a new announcement.
        let family = match group.sendable.as_slice() {
            [(afi @ (Afi::Ipv4 | Afi::Ipv6), Safi::Unicast)] => Some(*afi),
            _ => None,
        };
        self.enroll_grouped_reconcile(peer, gid, 0, None, done, family);
        #[cfg(test)]
        super::slice_timing::record_work("paged_forced_refreshes", 1);
        true
    }

    /// Whether the end of a replay has to free a slot before a client that
    /// connected during a release can go on.
    pub(super) fn late_join_waits_for_slot(&self, peer: PeerId) -> bool {
        self.resync_reconcile_refusal(peer, ReconcileEntry::Late)
            == Err(Some(PacedFallbackCause::ReplayCap))
    }

    /// Send a client that connected while a release ran the rows it lacks, in
    /// pages. With every replay slot taken it goes on waiting. `false` leaves
    /// it to the one-turn release replay, with a cause counted if its table is
    /// large.
    pub(super) fn reconcile_late_join(&mut self, peer: PeerId, index: usize) -> bool {
        if let Some(replay) = self.initial_member_replays.members.get(&peer) {
            // A replay for the client's other family covers this one too. Any
            // other live replay must start over: it does not know that the
            // routes already sent are current, or it had to skip some.
            return replay.mode == Mode::Reconcile
                && replay.current == [true; 2]
                && !replay.held_back;
        }
        let refusal = match self.resync_reconcile_refusal(peer, ReconcileEntry::Late) {
            Ok(gid) if self.pending_group_admitted.begin_paged_reconcile(peer) => {
                self.enroll_grouped_reconcile(peer, gid, 0, None, None, None);
                let replays = &mut self.initial_member_replays.members;
                let replay = replays.get_mut(&peer).expect("live replay");
                // The rest of a first table, not the resync of a dirty member.
                replay.resync = false;
                replay.dirty_since = None;
                replay.current = [true; 2];
                self.refresh_group_recovery_gauges();
                #[cfg(test)]
                super::slice_timing::record_work("paged_late_joins", 1);
                return true;
            }
            Ok(_) => Some(PacedFallbackCause::MissingProof),
            Err(Some(PacedFallbackCause::ReplayCap)) => {
                self.park_held_policy_release(peer, index);
                return true;
            }
            Err(cause) => cause,
        };
        if let Some(cause) = refusal {
            self.note_paced_fallback(PacedJob::InitialReplay, cause, peer);
        }
        false
    }

    /// The resync tick's unit for dirty `peer`. An eligible grouped member
    /// enrolls a paced reconcile of its table instead of building it whole
    /// in this turn: R1 rescans the Loc-RIB against the member's captured
    /// proof, which is what it was sent, and R2 sweeps that proof for keys
    /// that are gone. The reconcile owes no End-of-RIB of its own; a marker
    /// the member already owes follows R1, R2 and the changes queued by then
    /// ([`Self::settle_first_table`]). `Err` leaves the one-turn resync to
    /// run, with the cause [`Self::grouped_resync_ran`] counts once it is
    /// built.
    ///
    /// A member whose replay is already live (parked on a full writer, or
    /// its rewind held behind a source departure) keeps it: the replay takes
    /// the mark as it would at its next turn, rewinding with its proof and
    /// force bit, or falling back and counting why.
    pub(super) fn reconcile_grouped_resync(
        &mut self,
        peer: PeerId,
    ) -> Result<(), Option<PacedFallbackCause>> {
        if self.is_initial_member_replay(peer) {
            let cause = self
                .group_recovery_fallback(peer)
                .map_or(PacedFallbackCause::AlreadyDirty, Into::into);
            if self.recover_initial_member_replay(peer, cause) {
                return Ok(());
            }
        }
        let gid = self.resync_reconcile_refusal(peer, ReconcileEntry::Dirty)?;
        if !self.pending_group_admitted.begin_paged_reconcile(peer) {
            return Err(Some(PacedFallbackCause::MissingProof));
        }
        self.enroll_grouped_reconcile(peer, gid, 0, None, None, None);
        #[cfg(test)]
        super::slice_timing::record_work("paged_dirty_resyncs", 1);
        Ok(())
    }

    /// Take over a dirty writer or redirect a resync or partial join. The
    /// join's End-of-RIB follows the table that the new reconcile sends.
    pub(super) fn move_blocked_policy_member(&mut self, peer: PeerId, destination: usize) -> bool {
        let replay = self.initial_member_replays.members.get(&peer);
        let live = replay.is_some();
        if !live && !self.dirty_peers.contains(&peer) {
            return false;
        }
        let entry = if live {
            ReconcileEntry::Live
        } else {
            ReconcileEntry::Dirty
        };
        let Ok(source) = self.resync_reconcile_refusal(peer, entry) else {
            return false;
        };
        // Don't transfer an unfinished proof universe or another writer's
        // admissions. The first page can still be using this writer's credit.
        if let Some(job) = replay
            && (!matches!(job.phase, Phase::Send)
                || job.gid != source
                || job.table_stamp != self.group_ribs[&source].evpn_table_stamp
                || !self.replay_writer_current(peer, job))
        {
            return false;
        }
        if source == destination
            || self.outbound_channel_gone(peer)
            || !self.shared_policy_transition_ready_but_replay(peer, false)
            || !self.can_move_reconciling_member(peer, source, destination)
        {
            return false;
        }

        // A policy move discards the scan just like a repair overflow.
        // Redirecting a still-pending rewind costs no second restart.
        let rearms = replay.map_or(0, |job| job.rearms + u16::from(!job.rewind));
        if rearms > MAX_REARMS {
            self.recover_initial_member_replay(peer, PacedFallbackCause::Lag);
            return false;
        }

        // Only the writer's actual admissions cover keys absent from BOTH
        // tables. Adopt them before leaving OLD, including pages already sent
        // by an earlier reconcile. From here to enrollment nothing can refuse.
        if !self.pending_group_admitted.begin_paged_reconcile(peer) {
            return false;
        }
        let replay_since = replay.and_then(|job| job.dirty_since);
        let refresh_done = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .and_then(|job| job.refresh_done.take());
        if live {
            self.abort_initial_member_replay(peer);
        }
        self.drop_peer_owing(peer);
        self.set_selection_partial_caught_up(peer, false);
        self.move_reconciling_member(peer, source, destination);
        self.enroll_grouped_reconcile(peer, destination, rearms, replay_since, refresh_done, None);
        true
    }

    fn enroll_grouped_reconcile(
        &mut self,
        peer: PeerId,
        gid: usize,
        rearms: u16,
        replay_since: Option<tokio::time::Instant>,
        refresh_done: Option<oneshot::Sender<()>>,
        family: Option<Afi>,
    ) {
        let forced = self.force_outbound_peers.remove(&peer);
        self.initial_member_replays.settle_one_turn(peer);
        // The live replay predates any re-mark. The map outlives a dirty
        // episode, so only a current mark can supply a missing start.
        let marked_since = if self.dirty_peers.remove(&peer) {
            self.dirty_since.get(&peer).map(|episode| episode.since)
        } else {
            None
        };
        let since = replay_since
            .or(marked_since)
            .unwrap_or_else(tokio::time::Instant::now);
        if let Some(afi) = family {
            let slots = self.group_ribs[&gid].table.unicast_slot_count();
            self.loc_rib
                .start_member_replay_scan(peer, Some((afi, slots)));
        }
        let previous = self.initial_member_replays.members.insert(
            peer,
            Replay {
                gid,
                table_stamp: self.group_ribs[&gid].evpn_table_stamp,
                session: self.outbound_session_ids[&peer],
                sender: self.outbound_peers[&peer].clone(),
                // The captured proof is the member's admission: nothing to prepare.
                universe: None,
                lap: None,
                phase: Phase::Send,
                changes: ReplayChanges::coalescing(),
                carry: VecDeque::new(),
                mode: Mode::Reconcile,
                // Only clean single-family resends have already started a scan.
                rewind: family.is_none(),
                current: [false; 2],
                rearms,
                held_back: false,
                repair_pages: 0,
                unfinished: 0,
                first_table: FirstTable::default(),
                forced,
                refresh_done,
                swept: None,
                sweep_done: false,
                sweep_due: false,
                page_due: false,
                // R1 revisits every Loc-RIB key's denials; R3 pages through
                // the history for denied routes that left while the member
                // was dirty.
                resync: true,
                dirty_since: Some(since),
            },
        );
        debug_assert!(previous.is_none(), "a live replay was overwritten");
        self.initial_member_replays.ready.push_back(peer);
        // The export counters a one-turn resync replays, synthesized from
        // the group as a join's are.
        self.with_ingest_readiness(|manager| manager.start_initial_replay_policy(peer, gid));
        self.refresh_group_recovery_gauges();
        self.refresh_eor_retry(peer);
        self.send_rules_beside_pages(peer);
        tracing::debug!(%peer, forced, "grouped resync enrolls a paced reconcile");
        #[cfg(feature = "bench-internals")]
        self.observe_initial_replay(peer, BenchReplayEvent::ResyncReconcile);
        #[cfg(test)]
        super::slice_timing::record_work("grouped_resync_reconciles", 1);
    }

    /// Whether the rules that `peer` was sent, some of which can be gone from
    /// the Loc-RIB, and the rules there each fit in the one update beside its
    /// pages. A client without `FlowSpec` gets no such update.
    fn few_rules_beside_pages(&self, peer: PeerId) -> bool {
        let sent = self.adj_ribs_out.get(&peer);
        let few = |rules| rules <= crate::loc_rib::REGISTRATION_PAGE_SIZE;
        !self.takes_rules(peer)
            || (few(self.loc_rib.flowspec_len())
                && sent.is_none_or(|sent| few(sent.flowspec_len())))
    }

    fn takes_rules(&self, peer: PeerId) -> bool {
        let families = self.peer_sendable_families.get(&peer);
        families.is_some_and(|families| {
            let mut families = families.iter();
            families.any(|f| matches!(f.1, Safi::FlowSpec | Safi::FlowSpecVpn))
        })
    }

    /// The pages of a first table or a resync carry only unicast. Send
    /// `peer` its `FlowSpec` rules as they start, and withdraw those that are
    /// gone. From here on each later change of a rule uses ordinary delivery.
    /// Rules that its writer does not take become owed rows, and those hold
    /// the family's End-of-RIB.
    fn send_rules_beside_pages(&mut self, peer: PeerId) {
        if !self.takes_rules(peer) {
            return;
        }
        let sent = self.adj_ribs_out.get(&peer).into_iter();
        let keys: HashSet<_> = self
            .loc_rib
            .iter_flowspec()
            .chain(sent.flat_map(crate::adj_rib_out::AdjRibOut::iter_flowspec))
            .map(crate::route::FlowSpecRoute::selection_key)
            .collect();
        if keys.is_empty() {
            return;
        }
        self.distribute_flowspec_to_peers(&keys, &[peer], false, false);
        self.log_owed_flowspec_rows(&keys);
        // As in a one-turn resync, a new policy can bar a rule that a settled
        // carry still protects.
        if let Some(carried) = self.helper_stale_exempt.get_mut(&peer)
            && matches!(carried.keys.last(), Some(super::ExemptKey::FlowSpec(..)))
        {
            carried.settled = false;
        }
    }

    /// The resync tick's one-turn unit for `peer` ran. When it built the
    /// table, count `fallback`, the cause [`Self::reconcile_grouped_resync`]
    /// refused with; a unit refused before the build retries uncounted. A
    /// later resync of the member may reconcile again.
    pub(super) fn grouped_resync_ran(
        &mut self,
        peer: PeerId,
        built: bool,
        fallback: Option<PacedFallbackCause>,
    ) {
        if built && let Some(cause) = fallback {
            self.note_paced_fallback(PacedJob::GroupedResync, cause, peer);
        }
        #[cfg(feature = "bench-internals")]
        if built && self.grouped_member_of(peer).is_some() {
            self.observe_initial_replay(
                peer,
                BenchReplayEvent::ResyncOneTurn(fallback.map(PacedFallbackCause::as_str)),
            );
        }
        self.initial_member_replays.settle_one_turn(peer);
    }

    /// Each member whose replay took over a dirty episode, with its start:
    /// a resync reconcile, or a join that consumed a later dirty mark.
    pub(super) fn resync_reconciles(
        &self,
    ) -> impl Iterator<Item = (PeerId, tokio::time::Instant)> + '_ {
        self.initial_member_replays
            .members
            .iter()
            .filter_map(|(peer, replay)| Some((*peer, replay.dirty_since?)))
    }

    /// The start of the dirty episode `peer`'s replay took over, if any.
    pub(super) fn resync_reconcile_since(&self, peer: PeerId) -> Option<tokio::time::Instant> {
        self.initial_member_replays
            .members
            .get(&peer)
            .and_then(|replay| replay.dirty_since)
    }

    /// Count `peer` as pending until its live replay completes: a dataset
    /// update left it withdrawals to send, but no dirty mark.
    pub(super) fn pend_live_replay(&mut self, peer: PeerId, since: tokio::time::Instant) {
        if let Some(replay) = self.initial_member_replays.members.get_mut(&peer) {
            replay.dirty_since.get_or_insert(since);
        }
    }

    /// Restart a reconcile at the first group prefix. The proof stays.
    fn rewind_initial_member_replay(&mut self, peer: PeerId) {
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        replay.rewind = false;
        self.loc_rib.start_member_replay_scan(peer, None);
        self.begin_limit_recheck(peer);
    }

    fn replay_writer_current(&self, peer: PeerId, job: &Replay) -> bool {
        !job.sender.is_closed()
            && self.outbound_session_ids.get(&peer) == Some(&job.session)
            && self
                .outbound_peers
                .get(&peer)
                .is_some_and(|tx| tx.same_channel(&job.sender))
    }

    /// Send some of the rules that a full writer left owed: a table that goes
    /// on changing would hold them back for good. The next free slot belongs
    /// to a page. `true` ends the turn: no page fits behind the rules.
    fn owed_rules_end_turn(
        &mut self,
        peer: PeerId,
        operation: &mut Option<OutboundOperation>,
    ) -> bool {
        if self.initial_member_replays.members[&peer].page_due || self.owing(peer).is_none() {
            return false;
        }
        free_unused_slot(operation);
        let sent = self.owing_peer_step(peer);
        let full = sent && self.outbound_channel_full(peer);
        let replays = &mut self.initial_member_replays;
        let Some(replay) = replays.members.get_mut(&peer) else {
            return true;
        };
        replay.page_due = sent;
        if full {
            replays.blocked.push_back(peer);
        }
        full
    }

    /// One turn of `peer`. A catch-up keeps the `operation` of its pages.
    fn advance_initial_member_replay(
        &mut self,
        peer: PeerId,
        operation: &mut Option<OutboundOperation>,
    ) {
        // The ingest owner publishes accumulated Loc-RIB changes to the group at
        // its window boundary. Never consume their repairs against the old table.
        // Keep the place, so that a turn between batches comes to this member.
        if self.unicast_distribution_pending() {
            self.initial_member_replays.ready.push_front(peer);
            return;
        }
        let Some(job) = self.initial_member_replays.members.get(&peer) else {
            return;
        };
        if !self.replay_writer_current(peer, job) {
            self.abort_initial_member_replay(peer);
            return;
        }
        // A late rewind, regroup or dirty tick can put a stopped resync on the
        // queue. It sends no page, but a dirty tick took over a change that the
        // full writer missed: withdraw what the member lost, once there is room.
        if self.resync_stopped(peer) {
            if self.outbound_channel_full(peer) {
                self.initial_member_replays.blocked.push_back(peer);
            } else {
                self.flush_reconcile_withdrawals(peer);
            }
            return;
        }
        if self.owed_rules_end_turn(peer, operation) {
            return;
        }
        let job = &self.initial_member_replays.members[&peer];
        let (gid, rewind) = (job.gid, job.rewind);
        // The rescan covers a running departure's changes: rewinding before
        // it ends would only overflow again.
        if rewind && self.source_departure.is_some() {
            self.initial_member_replays.ready.push_back(peer);
            return;
        }
        let invalidation = if self.grouped_member_of(peer) != Some(gid)
            || self
                .group_ribs
                .get(&gid)
                .is_none_or(|g| g.evpn_table_stamp != job.table_stamp)
        {
            Some(PacedFallbackCause::GroupChanged)
        } else if self.dirty_peers.contains(&peer) {
            Some(
                self.group_recovery_fallback(peer)
                    .map_or(PacedFallbackCause::AlreadyDirty, Into::into),
            )
        } else if let Some(sparse) = self.pending_group_admitted.initial_replay_sparse_len(peer) {
            // A redirected join still owes End-of-RIB. Count actual admissions
            // outside its original mask, not the current tables: either group
            // can change while its writer waits. A page can shift the whole
            // sparse run, so don't start another over more than a page.
            // The End-of-RIB of a family that still waits does not count: new
            // routes of the live one may go past a page, as after the wait.
            // Once the other family is released, its routes may not.
            if sparse > registration_page_rows()
                && (self.group_ribs[&gid].stages_vpn()
                    || (job.resync && self.owes_non_held_eor(peer)))
            {
                Some(PacedFallbackCause::GroupChanged)
            } else {
                if rewind {
                    self.rewind_initial_member_replay(peer);
                }
                (self.replay_scan_status(peer) == RegistrationScanStatus::Overflow)
                    .then_some(PacedFallbackCause::ScanRepairLimit)
            }
        } else {
            Some(PacedFallbackCause::MissingProof)
        };
        if let Some(cause) = invalidation {
            // A reconcile is scheduled again and rewinds at its next turn.
            self.recover_initial_member_replay(peer, cause);
            return;
        }
        free_unused_slot(operation);
        let full = self.outbound_channel_full(peer);
        let waits = full || (operation.is_none() && self.outbound_operation_live(peer));
        let members = &mut self.initial_member_replays.members;
        let replay = members.get_mut(&peer).expect("live replay");
        if full {
            replay.refresh_done = None;
        }
        if waits {
            self.initial_member_replays.blocked.push_back(peer);
            return;
        }
        // Also a page of the walk below, which sends nothing.
        replay.page_due = false;
        if matches!(replay.phase, Phase::PrepareProof)
            && !self.prepare_initial_member_proof_page(peer, gid)
        {
            return;
        }
        if self.complete_initial_member_replay(peer) || self.vpn_marker_filled_writer(peer) {
            return;
        }
        let ready = self.replay_scan_status(peer) == RegistrationScanStatus::Ready;
        let discovered = self.loc_rib.member_replay_discovery_finished(peer);
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        if replay.mode == Mode::Reconcile
            && replay.carry.is_empty()
            && (ready || (discovered && replay.sweep_due && !replay.sweeps_done()))
        {
            // R1 has resent every row. Repairs queued since then reconcile
            // their keys against the current slot and admission, including
            // keys this sweep has already passed.
            replay.forced = false;
            replay.sweep_due = false;
            self.sweep_initial_member_page(peer, gid, operation);
        } else {
            replay.sweep_due = true;
            self.count_repair_page(peer);
            self.send_initial_member_page(peer, gid, operation);
        }
    }

    /// The VPN table can have taken the last slot of the writer. Its marker then
    /// goes before the next page, unless a hold still keeps it. True if the
    /// writer has no room for that page in this turn.
    fn vpn_marker_filled_writer(&mut self, peer: PeerId) -> bool {
        for family in [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::MplsVpn)) {
            if !self.eor.owes(peer, family) || !self.eor_retry_ready(peer, family) {
                continue;
            }
            #[cfg(test)]
            super::slice_timing::record_work("vpn_marker_offers", 1);
            self.settle_free_family_eor(peer, family, None);
            if self.outbound_channel_full(peer) {
                self.initial_member_replays.blocked.push_back(peer);
                return true;
            }
        }
        false
    }

    /// Complete once nothing is left to send. A page that drains the last
    /// repair completes in its own turn when the writer has room for a
    /// marker behind it: input that lands before the next turn would
    /// otherwise queue a repair again, so steady churn slower than the
    /// drain could keep the replay open indefinitely. End-of-RIB can go out
    /// earlier ([`Self::settle_first_table`]).
    fn complete_initial_member_replay(&mut self, peer: PeerId) -> bool {
        let job = &self.initial_member_replays.members[&peer];
        if job.changes.has_pending()
            || !job.carry.is_empty()
            || job.rewind
            || !job.sweeps_done()
            || self.dirty_peers.contains(&peer)
        {
            return false;
        }
        if self.replay_scan_status(peer) != RegistrationScanStatus::Ready {
            self.settle_first_table(peer);
            return false;
        }
        debug_assert!(!job.changes.unsent(), "a coalesced key outlived its repair");
        let job_gid = job.gid;
        let universe = job.universe;
        let held_back = job.held_back;
        // End-of-RIB waits for the rest of an UPDATE whose first chunks applied,
        // and goes out on this side's first turn after it.
        if !self.pending_route_batches.is_empty() {
            self.initial_member_replays.ready.push_front(peer);
            return true;
        }
        // What the member admitted outside its universe measures how far the
        // table has moved from it, for the next joiner.
        if let Some(overlay) = self.pending_group_admitted.initial_replay_sparse_len(peer)
            && let Some(cohort) = self
                .initial_member_replays
                .cohorts
                .iter_mut()
                .find(|cohort| Some(cohort.handle) == universe)
        {
            cohort.overlay = cohort.overlay.max(overlay);
        }
        self.abort_initial_member_replay(peer);
        #[cfg(feature = "bench-internals")]
        self.observe_initial_replay(peer, BenchReplayEvent::Completed);
        if held_back
            && let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
        {
            record.selection_initial_pending = true;
        }
        self.complete_initial_selection_replay(peer);
        // A reconcile that took over a dirty member's resync also retires
        // the residue the group kept for it, as a completed resync does.
        if self
            .group_ribs
            .get(&job_gid)
            .is_some_and(|group| group.dirty_members.contains(&peer))
        {
            self.clear_grouped_member_synced(peer);
        }
        self.settle_limit_inventory(peer, None);
        self.retire_completed_initial_group_admitted(peer);
        self.settle_free_eor(peer);
        true
    }

    /// One page of the cohort's walk of its group table, taken by whichever
    /// member's turn comes: the walk runs once however many members share
    /// the universe. `true` once the walk has ended and `peer` may send in
    /// this turn.
    fn prepare_initial_member_proof_page(&mut self, peer: PeerId, gid: usize) -> bool {
        let rtc = crate::route::RtcRibRouteKey::afi_safi();
        if self.group_ribs[&gid].rtc_negotiated() && self.eor.owes(peer, rtc) {
            if self.owes_first_table(peer, rtc) {
                self.with_ingest_readiness(|manager| manager.send_initial_rtc(peer));
                return false;
            }
            if self.eor_retry_ready(peer, rtc) {
                self.settle_free_family_eor(peer, rtc, None);
                self.initial_member_replays.ready.push_back(peer);
                return false;
            }
        }
        let replays = &mut self.initial_member_replays;
        let universe = replays.members[&peer].universe;
        let Some(cohort) = replays
            .cohorts
            .iter_mut()
            .find(|cohort| Some(cohort.handle) == universe)
        else {
            self.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof);
            return false;
        };
        if cohort.walked {
            if self.group_ribs[&gid].stages_vpn() {
                self.with_ingest_readiness(|manager| manager.send_initial_vpn(peer, gid));
                return false;
            }
            let replay = replays.members.get_mut(&peer).expect("live replay");
            replay.phase = Phase::Send;
            // No rider has sent anything before the first discovery page.
            // A scan registered earlier would log changes already covered by
            // that first pass and could overflow during proof preparation.
            // A member that left for a reconcile has its own scan instead.
            self.start_cohort_scan(peer);
            return true;
        }
        let table = &self.group_ribs[&gid].table;
        debug_assert_eq!(
            table.len(),
            table.unicast_prefix_count(Afi::Ipv4) + table.unicast_prefix_count(Afi::Ipv6),
            "a grouped single-best table has one path-0 unicast key per prefix"
        );
        let mut last = None;
        // A single-best group has one outbound key per prefix, with path ID
        // zero. Seek past it so even a one-row page can advance.
        let mut visits = 0;
        let limit = registration_page_rows();
        let keys = table
            .unicast_prefixes_after(cohort.after)
            .take(limit)
            .map(|prefix| {
                last = Some(prefix);
                visits += 1;
                Key::Unicast(prefix, 0)
            });
        if !self
            .pending_group_admitted
            .extend_initial_replay_universe(cohort.handle, keys)
        {
            self.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof);
            return false;
        }
        #[cfg(test)]
        {
            super::slice_timing::record_work("initial_member_replay_visits", visits);
            super::slice_timing::record_work("initial_member_proof_walk_rows", visits);
        }
        if visits == limit {
            cohort.after = last;
        } else {
            // The shared universe is ordered: VPN follows all unicast keys.
            // Build this suffix once, before any writer can admit a VPN row.
            cohort.walked = true;
            let handle = cohort.handle;
            if table.vpn_len() != 0
                && !self.with_ingest_readiness(|manager| {
                    let mut vpn: Vec<_> = manager.group_ribs[&gid]
                        .table
                        .iter_vpn()
                        .map(|row| {
                            manager.replacement_checkpoint(false);
                            Key::Vpn(row.nlri.key(), row.path_id)
                        })
                        .collect();
                    vpn.sort_unstable_by(|a, b| {
                        manager.replacement_checkpoint(false);
                        a.cmp(b)
                    });
                    vpn.chunks(registration_page_rows()).all(|page| {
                        super::counted_checkpoint(
                            &manager.replacement_readiness,
                            "vpn_universe_page",
                            true,
                        );
                        manager
                            .pending_group_admitted
                            .extend_initial_replay_universe(handle, page.iter().copied())
                    })
                })
            {
                self.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof);
                return false;
            }
        }
        self.initial_member_replays.ready.push_back(peer);
        false
    }

    // No VPN row has gone to this session yet. During the proof walk the
    // group takes live changes, so read its current table, not a saved dump.
    pub(super) fn preparing_initial_replay(&self, peer: PeerId) -> bool {
        self.initial_member_replays
            .members
            .get(&peer)
            .is_some_and(|job| matches!(job.phase, Phase::PrepareProof))
    }

    // RTC is private. Its live pass leaves changes to this snapshot until
    // the writer accepts it, including our locally originated default.
    fn send_initial_rtc(&mut self, peer: PeerId) {
        let family = crate::route::RtcRibRouteKey::afi_safi();
        if self.selection_deferred(family) {
            self.recover_initial_member_replay(peer, PacedFallbackCause::SelectionRelease);
            return;
        }
        let mut held = None;
        let Some(operation) = self.replay_operation(peer, &mut held) else {
            return;
        };
        let (batch, stale) = self.private_rtc_batch(peer);
        if let Some(mut batch) = batch {
            batch.slot = operation.slot();
            if !self.commit_initial_member_batch(peer, batch, FastSet::default(), None) {
                return;
            }
        }
        self.clear_exact_export_rejections(peer, stale);
        drop(held);
        let members = &mut self.initial_member_replays.members;
        let replay = members.get_mut(&peer).expect("live replay");
        replay.first_table.complete.push(family);
        self.settle_free_family_eor(peer, family, None);
        self.initial_member_replays.ready.push_back(peer);
    }

    pub(super) fn private_rtc_batch(
        &mut self,
        peer: PeerId,
    ) -> (Option<OutboundCommitBatch<'static>>, Vec<ExactExportKey>) {
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint =
            || super::replacement_readiness_checkpoint_at(&readiness, "initial_export", false);
        let mut keys = self
            .loc_rib
            .iter_rtc()
            .inspect(|_| checkpoint())
            .map(crate::route::RtcRibRoute::key)
            .collect();
        let mut tally = crate::update::NeighborPolicyStats::default();
        let mut batch = OutboundCommitBatch::default();
        let stale = Self::stage_rtc_routes_with_checkpoint(
            &self.loc_rib,
            &self.adj_ribs_out[&peer],
            &self.peer_is_rr_client,
            &keys,
            peer,
            self.peer_asn.get(&peer).copied(),
            self.peer_group.get(&peer).map(String::as_str),
            self.peer_is_ebgp[&peer],
            self.rfc1997_export(peer),
            self.peer_is_rr_client[&peer],
            self.cluster_id,
            self.peer_sendable_families.get(&peer),
            self.peer_advertised_llgr_families.get(&peer),
            self.export_chains.for_peer(peer),
            &self.metrics,
            &mut tally,
            &peer.label(),
            &mut batch.rtc_announce,
            &mut batch.rtc_withdraw,
            false,
            &mut self.export_intern,
            self.peer_unexportable.get(&peer),
            &mut checkpoint,
        );
        super::retire_hash_set(&mut keys, &mut checkpoint);
        super::add_export_tally(&mut self.export_policy_counters, peer, tally);
        let send = !batch.rtc_announce.is_empty() || !batch.rtc_withdraw.is_empty();
        (send.then_some(batch), stale)
    }

    fn send_initial_vpn(&mut self, peer: PeerId, gid: usize) {
        if !self.pending_route_batches.is_empty() {
            // Keep this writer first for the boundary, as for unicast EOR.
            self.initial_member_replays.ready.push_front(peer);
            return;
        }
        if self.peer_sendable_families[&peer]
            .iter()
            .any(|&family| self.selection_deferred(family))
        {
            self.recover_initial_member_replay(peer, PacedFallbackCause::SelectionRelease);
            return;
        }
        let mut held = None;
        let Some(operation) = self.replay_operation(peer, &mut held) else {
            return;
        };
        let group = &self.group_ribs[&gid];
        let filter = self.rtc_export_filter_ref(peer, self.peer_sendable_families.get(&peer));
        let mut checkpoint = || self.replacement_checkpoint(false);
        let mut routes = Vec::with_capacity(group.vpn_advertised_count_for(peer));
        routes.extend(
            group
                .table
                .iter_vpn()
                .filter(|route| {
                    checkpoint();
                    route.peer != peer
                        && filter.is_none_or(|m| {
                            m.matches_any_with_checkpoint(group.vpn_rt_ecs(route), &mut checkpoint)
                        })
                })
                .cloned(),
        );
        if !routes.is_empty() {
            let batch = OutboundCommitBatch {
                slot: operation.slot(),
                vpn_announce: routes.into(),
                ..OutboundCommitBatch::default()
            };
            if !self.commit_initial_member_batch(peer, batch, FastSet::default(), None) {
                return;
            }
        }
        drop(held);
        let job = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        job.phase = Phase::Send;
        job.first_table.complete.extend(
            self.peer_sendable_families[&peer]
                .iter()
                .copied()
                .filter(|f| f.1 == Safi::MplsVpn),
        );
        self.settle_free_eor(peer);
        self.start_cohort_scan(peer);
        self.initial_member_replays.ready.push_back(peer);
    }

    /// The operation of `peer`'s turn, begun by its first page. A refused one
    /// parks the member.
    fn replay_operation<'a>(
        &mut self,
        peer: PeerId,
        operation: &'a mut Option<OutboundOperation>,
    ) -> Option<&'a mut OutboundOperation> {
        if operation.is_none() {
            *operation = self.begin_outbound_operation(peer, 1).ok();
            if operation.is_none() {
                self.initial_member_replays.blocked.push_back(peer);
            }
        }
        operation.as_mut()
    }

    fn send_initial_member_page(
        &mut self,
        peer: PeerId,
        gid: usize,
        held: &mut Option<OutboundOperation>,
    ) {
        let Some(operation) = self.replay_operation(peer, held) else {
            return;
        };
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        if replay.changes.take_ordered_turn() {
            self.send_initial_replay_change(peer, operation);
            return;
        }
        if replay.carry.is_empty() && !self.fill_replay_carry(peer, gid, operation) {
            return;
        }
        let rs_control = self.rs_control_context(peer);
        let waiting = self.held_unicast();
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        let Some(admitted) = self.pending_group_admitted.get(&peer) else {
            self.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof);
            return;
        };
        let group = &self.group_ribs[&gid];
        let mut routes = Vec::new();
        let mut positions = Vec::new();
        let mut actions = Vec::new();
        let mut withdraw = Vec::new();
        let mut prior = FastSet::default();
        let mut reconciled = Vec::new();
        let mut keys = HashSet::new();
        let mut units = 0;
        while units < registration_page_rows()
            && let Some(prefix) = replay.carry.pop_front()
        {
            // One unit per key, plus each fallback row its slot searched.
            units += 1;
            keys.insert(prefix);
            // Grouped single-best outbound identities use path ID zero,
            // including when the received winner has its own Add-Path ID.
            let (position, sent) = admitted.locate_unicast(prefix);
            // A coalesced key reconciles its current row against admission,
            // and so does every key a reconcile visits.
            if replay.mode == Mode::Reconcile || replay.changes.coalesced(&prefix) {
                reconciled.push(prefix);
            } else if sent || replay.changes.owns_absent(&prefix) {
                continue;
            }
            let slot = group.replay_slot(peer, &prefix, rs_control);
            if rs_control.is_some() {
                units += group.rs_fallback_searched(&prefix, slot.as_ref());
            }
            let current = sent && replay.row_current(&prefix);
            match slot {
                Some(entry) if entry.held_back(waiting) => {
                    if sent && !current {
                        // The family waits again, and this row may have changed
                        // since it was sent. The record names keys only, so the
                        // release would take the old row for the current one. A
                        // resync sends the row then.
                        self.recover_initial_member_replay(peer, PacedFallbackCause::CommitRefused);
                        return;
                    }
                    replay.held_back = true;
                    continue;
                }
                Some(_) if current => continue,
                Some(entry) => {
                    routes.push(group.rewritten_entry_route(entry, rs_control));
                    positions.push(position);
                    actions.push(entry.nh.cloned());
                }
                // Still visit gaps and withdraw rows that lost their slot.
                None if sent => withdraw.push((prefix, 0)),
                None => continue,
            }
            if sent {
                prior.insert(ExactExportKey::Unicast(prefix, 0));
            }
        }
        #[cfg(test)]
        super::slice_timing::record_work("initial_member_replay_units", units);
        if !routes.is_empty() || !withdraw.is_empty() {
            let batch = OutboundCommitBatch {
                slot: operation.slot(),
                force_unicast_replay: true,
                unicast_otc_prechecked: true,
                fresh_unicast: FreshUnicast::page(replay.universe, withdraw.is_empty(), positions),
                withdraw,
                ..OutboundCommitBatch::with_unicast(routes.into(), actions.into())
            };
            if !self.commit_initial_member_batch(peer, batch, prior, None) {
                return;
            }
        }
        self.initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay")
            .changes
            .settle_coalesced(&reconciled);
        self.retire_unoffered_refusals(peer, gid, Some(&keys));
        free_unused_slot(held);
        if self.outbound_channel_full(peer) || !self.complete_initial_member_replay(peer) {
            self.initial_member_replays.ready.push_back(peer);
        }
    }

    /// Shutdown cannot rely on the scan's repairs: while a rewind is
    /// pending no changes are recorded. Compare actual admission
    /// with the current member slots, even if R1 has cleared `forced` and
    /// R2 is still sweeping.
    pub(super) fn flush_reconcile_withdrawals(&mut self, peer: PeerId) {
        let job = &self.initial_member_replays.members[&peer];
        if !job.resync
            || !self.replay_writer_current(peer, job)
            || self.grouped_member_of(peer) != Some(job.gid)
        {
            return;
        }
        let Some(group) = self
            .group_ribs
            .get(&job.gid)
            .filter(|group| group.evpn_table_stamp == job.table_stamp)
        else {
            return;
        };
        let Some(admitted) = self.pending_group_admitted.get(&peer) else {
            return;
        };
        let held = [Afi::Ipv4, Afi::Ipv6]
            .map(|afi| self.selection_peer_convergence_held(peer, (afi, Safi::Unicast)));
        let rs_control = self.rs_control_context(peer);
        // Until R1 finishes, adding GSHUT can make even an unchanged
        // slot too large, and a change that the member missed before R1
        // began, or whose record a restart dropped, is known only to R1.
        // After it, only a recorded change can be too large. A GR helper
        // can retain any of them across our Cease.
        let all = job.forced || (job.swept.is_none() && !job.sweep_done);
        let encoder = self
            .peer_export_encoders
            .get(&peer)
            .filter(|_| all || job.changes.unsent())
            .map(|e| e.snapshot());
        let mut withdraw = Vec::new();
        let mut prior = FastSet::default();
        let mut remove = |prefix, id| {
            withdraw.push((prefix, id));
            prior.insert(ExactExportKey::Unicast(prefix, id));
        };
        let mut keys = admitted.iter_with_checkpoint(|force| self.replacement_checkpoint(force));
        // Bound scratch space, not the turn. The transport reuses attribute
        // preparation and exact lengths within each batch. Only RS control
        // needs owned rows, kept alive through the probe.
        loop {
            let mut rewritten = Vec::new();
            let mut candidates = Vec::new();
            for key in keys.by_ref() {
                let ExactExportKey::Unicast(prefix, id) = key else {
                    continue;
                };
                if held[usize::from(matches!(prefix, Prefix::V6(_)))] {
                    continue;
                }
                if encoder.is_none() || !(all || job.changes.coalesced(&prefix)) {
                    if !group.member_retains(peer, &prefix, id, rs_control) {
                        remove(prefix, id);
                    }
                    continue;
                }
                let Some(entry) = group.adv_entry_post_backstop_for(peer, &prefix, id, rs_control)
                else {
                    remove(prefix, id);
                    continue;
                };
                if let Some(rs) = rs_control {
                    rewritten.push((group.rewritten_entry_route(entry, Some(rs)), entry.nh));
                } else {
                    candidates.push(ExactExportCandidate::Unicast {
                        route: entry.route,
                        next_hop_override: entry.nh,
                    });
                }
                if candidates.len() + rewritten.len() == registration_page_rows() {
                    break;
                }
            }
            candidates.extend(
                rewritten
                    .iter()
                    .map(|(route, nh)| ExactExportCandidate::Unicast {
                        route,
                        next_hop_override: *nh,
                    }),
            );
            if candidates.is_empty() {
                break;
            }
            let (results, _) = super::distribution::probe_exact_export_announcements(
                peer,
                encoder.as_deref().expect("only probed rows are candidates"),
                &candidates,
                &mut || self.replacement_checkpoint(false),
            );
            for (candidate, result) in candidates.iter().zip(results) {
                self.replacement_checkpoint(false);
                if result.is_err()
                    && let ExactExportKey::Unicast(prefix, id) = candidate.key()
                {
                    remove(prefix, id);
                }
            }
        }
        drop(keys);
        // Ordinary withdrawal admission can queue behind a still-live page.
        // Acquiring another operation latch here would refuse that writer.
        if !withdraw.is_empty() {
            self.commit_replay_withdrawals(peer, None, withdraw, prior);
        }
    }

    fn commit_replay_withdrawals(
        &mut self,
        peer: PeerId,
        slot: Option<crate::outbound_credit::OutboundSlot>,
        withdraw: Vec<(Prefix, u32)>,
        prior: FastSet<ExactExportKey>,
    ) -> bool {
        let batch = OutboundCommitBatch {
            slot,
            force_unicast_replay: true,
            unicast_otc_prechecked: true,
            withdraw,
            ..OutboundCommitBatch::default()
        };
        self.commit_initial_member_batch(peer, batch, prior, None)
    }

    /// R2: withdraw admitted keys whose current slot is gone, one page of
    /// proof positions at a time in key order. A row that disappeared while
    /// the replay had lost track of its changes has no scan repair and may
    /// be found only here.
    fn sweep_initial_member_page(
        &mut self,
        peer: PeerId,
        gid: usize,
        operation: &mut Option<OutboundOperation>,
    ) {
        let Some(operation) = self.replay_operation(peer, operation) else {
            return;
        };
        let rs_control = self.rs_control_context(peer);
        let Some(admitted) = self.pending_group_admitted.get(&peer) else {
            self.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof);
            return;
        };
        let replay = &self.initial_member_replays.members[&peer];
        let (keys, mut next, visited) =
            admitted.sweep_unicast(replay.swept, registration_page_rows());
        let mut checked = None;
        let group = &self.group_ribs[&gid];
        let mut units = 0;
        let mut withdraw = Vec::new();
        let mut prior = FastSet::default();
        for key in keys {
            // An RS-control slot may search the prefix's fallback rows: the
            // next page resumes after the last key this one checked.
            if units >= registration_page_rows() {
                next = checked;
                break;
            }
            checked = Some(key);
            let Key::Unicast(prefix, _) = key else {
                continue;
            };
            units += 1;
            let slot = group.replay_slot(peer, &prefix, rs_control);
            if rs_control.is_some() {
                units += group.rs_fallback_searched(&prefix, slot.as_ref());
            }
            if slot.is_none() {
                withdraw.push((prefix, 0));
                prior.insert(ExactExportKey::Unicast(prefix, 0));
            }
        }
        #[cfg(test)]
        {
            super::slice_timing::record_work("initial_member_replay_visits", visited);
            super::slice_timing::record_work("initial_member_replay_units", units);
            super::slice_timing::record_work("initial_member_replay_swept", withdraw.len());
        }
        #[cfg(not(test))]
        let _ = (units, visited);
        if !withdraw.is_empty()
            && !self.commit_replay_withdrawals(peer, operation.slot(), withdraw, prior)
        {
            return;
        }
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        if next.is_none() {
            // A named key that left the table before the scan has no visit.
            replay
                .changes
                .keep_repairs(|prefix| self.loc_rib.member_replay_change_recorded(peer, *prefix));
        }
        replay.sweep_done = next.is_none();
        replay.swept = next;
        if self.outbound_channel_full(peer) || !self.complete_initial_member_replay(peer) {
            self.initial_member_replays.ready.push_back(peer);
        }
    }

    fn commit_initial_member_batch(
        &mut self,
        peer: PeerId,
        mut batch: OutboundCommitBatch,
        prior: FastSet<ExactExportKey>,
        shared: Option<SharedUnicastPrecommit<'_>>,
    ) -> bool {
        // A resync page repeating held keys changes nothing visible unless
        // an exact-export refusal drops one from this member's admitted mask.
        let held = |manager: &Self| {
            manager
                .pending_group_admitted
                .get(&peer)
                .map(AdmittedKeyView::len)
        };
        let repeated = self.initial_member_replays.members[&peer].resync
            && batch.replay_page_unchanged(prior.len());
        let before = if repeated { held(self) } else { None };
        batch.on_proof_refusal = OnReservationRefusal::StopBeforeSend;
        let commit =
            self.try_send_and_commit_outbound_update_with_group_prior(peer, batch, prior, shared);
        if let Err(failure) = commit {
            self.recover_initial_member_replay(peer, failure.paced_fallback_cause());
            return false;
        }
        if let Some(failure) = self.group_recovery_fallback(peer) {
            self.recover_initial_member_replay(peer, failure.into());
            return false;
        }
        // Neither unicast nor VPN batches change the FlowSpec inventory.
        if before.is_none() || before != held(self) {
            self.advance_advertised_pages_except_flowspec();
        }
        true
    }

    /// Stop the scan `peer` read: its place on the scan of `universe`'s
    /// cohort when it `rode` one, else its own scan.
    fn stop_replay_scan(&mut self, peer: PeerId, rode: bool, universe: Option<SnapshotHandle>) {
        if rode {
            self.leave_cohort_scan(universe);
        } else {
            self.loc_rib.stop_member_replay_scan(peer);
        }
    }

    /// Take the next page of keys for `peer` to resolve one by one: from its
    /// own scan, or what its cohort's page leaves to it. `false` when the
    /// cohort's page was sent as shared rows, or the replay recovered.
    fn fill_replay_carry(
        &mut self,
        peer: PeerId,
        gid: usize,
        operation: &mut OutboundOperation,
    ) -> bool {
        let keys = if self.initial_member_replays.members[&peer].lap.is_some() {
            let Some(keys) = self.take_cohort_page(peer, gid, operation) else {
                return false;
            };
            keys
        } else {
            let refusals = self.replay_reconciles_refusals(peer);
            let group = &self.group_ribs[&gid];
            let page = self
                .loc_rib
                .take_member_replay_page(peer, &group.table, refusals, || {
                    let refused = self.peer_unexportable.get(&peer).into_iter().flatten();
                    refused
                        .filter_map(|key| match key {
                            ExactExportKey::Unicast(prefix, 0) => Some(*prefix),
                            _ => None,
                        })
                        .collect()
                });
            #[cfg(test)]
            super::slice_timing::record_work(
                "initial_member_replay_visits",
                page.bucket_visits + page.repairs,
            );
            page.keys
        };
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        replay.carry = keys.into();
        true
    }

    /// Reserve a place on the cohort scan. A late rider still needs a
    /// complete pass from the current cursor, not from its first send.
    fn join_cohort_scan(&mut self, peer: PeerId, universe: SnapshotHandle) -> Lap {
        let refusals = self.replay_reconciles_refusals(peer);
        let replays = &mut self.initial_member_replays;
        let cohort = replays
            .cohorts
            .iter_mut()
            .find(|cohort| cohort.handle == universe)
            .expect("enrolled cohort");
        cohort.riders += 1;
        Lap {
            end: cohort.scan.map_or(ScanBoundary::FIRST_LAP, |scan| {
                self.loc_rib.cohort_replay_lap_end(scan)
            }),
            seq: cohort.base + cohort.log.len() as u64,
            served: 0,
            refusals,
        }
    }

    /// Start the scan of `peer`'s cohort, once it has walked its table and a
    /// rider is about to send. Each rider's need for the keys without a row is
    /// read again: a refusal may have come or gone during the walk.
    fn start_cohort_scan(&mut self, peer: PeerId) {
        let Some((index, None, _)) = self.ride(peer) else {
            return;
        };
        let riders: Vec<_> = self.cohort_riders(index).map(|(peer, _)| peer).collect();
        for rider in riders {
            let refusals = self.replay_reconciles_refusals(rider);
            let replay = self.initial_member_replays.members.get_mut(&rider);
            replay
                .and_then(|replay| replay.lap.as_mut())
                .expect("rider")
                .refusals = refusals;
        }
        let replays = &mut self.initial_member_replays;
        let scan = replays.next_scan;
        replays.next_scan = scan.wrapping_add(1);
        self.loc_rib.start_cohort_replay_scan(scan);
        replays.cohorts[index].scan = Some(scan);
    }

    /// A rider of `universe`'s cohort left its scan. The last one stops the
    /// scan and drops its log; otherwise the log gives up the pages only
    /// that rider still needed.
    ///
    /// Either way the pages are dropped in this turn, up to
    /// [`COHORT_LOG_PAGES`] of them with their resolved rows. That drop is
    /// not paced. If it shows in a poll, the replacement is to move the
    /// pages to a list that each replay turn drops one page from.
    fn leave_cohort_scan(&mut self, universe: Option<SnapshotHandle>) {
        let cohorts = &mut self.initial_member_replays.cohorts;
        let Some(index) = cohorts
            .iter()
            .position(|cohort| Some(cohort.handle) == universe)
        else {
            return;
        };
        let cohort = &mut cohorts[index];
        cohort.riders = cohort.riders.saturating_sub(1);
        if cohort.riders == 0 {
            if let Some(scan) = cohort.scan.take() {
                self.loc_rib.stop_cohort_replay_scan(scan);
            }
            cohort.log.clear();
            cohort.base = 0;
            // No page of this table is left to keep current.
            let gid = cohort.key.0;
            if !cohorts
                .iter()
                .any(|cohort| cohort.key.0 == gid && cohort.scan.is_some())
                && let Some(group) = self.group_ribs.get_mut(&gid)
            {
                group.cohort_writes = None;
            }
        } else {
            self.trim_cohort_log(index);
        }
    }

    /// The riders of cohort `index` with the log page each works through next.
    fn cohort_riders(&self, index: usize) -> impl Iterator<Item = (PeerId, u64)> + '_ {
        let replays = &self.initial_member_replays;
        let handle = replays.cohorts[index].handle;
        // The live replays are bounded by the replay slots; the cohort's
        // enrollment list also keeps every peer that has since finished.
        replays.members.iter().filter_map(move |(peer, replay)| {
            (replay.universe == Some(handle)).then_some((*peer, replay.lap?.seq))
        })
    }

    /// Drop the log pages every rider has worked through, in this turn (see
    /// [`Self::leave_cohort_scan`] for the limit).
    fn trim_cohort_log(&mut self, index: usize) {
        let oldest = self.cohort_riders(index).map(|(_, seq)| seq).min();
        let cohort = &mut self.initial_member_replays.cohorts[index];
        while oldest.is_none_or(|oldest| cohort.base < oldest) && cohort.log.pop_front().is_some() {
            cohort.base += 1;
        }
    }

    /// A rider's cohort, its scan (once started) and its place on it.
    fn ride(&self, peer: PeerId) -> Option<(usize, Option<u32>, Lap)> {
        let replays = &self.initial_member_replays;
        let replay = replays.members.get(&peer)?;
        let lap = replay.lap?;
        let index = replays
            .cohorts
            .iter()
            .position(|cohort| Some(cohort.handle) == replay.universe)?;
        Some((index, replays.cohorts[index].scan, lap))
    }

    /// The state of the scan `peer` reads: its own, or its cohort's as the
    /// member sees it. A rider is ready once the scan has made a whole
    /// pass since it joined, it has worked through the whole log, and no
    /// changed key waits for a page.
    fn replay_scan_status(&self, peer: PeerId) -> RegistrationScanStatus {
        let replays = &self.initial_member_replays;
        if replays.members[&peer].lap.is_none() {
            return self.loc_rib.member_replay_scan_status(peer);
        }
        let Some((index, scan, lap)) = self.ride(peer) else {
            // The cohort is gone: the member reconciles on its own.
            return RegistrationScanStatus::Overflow;
        };
        let Some(scan) = scan else {
            return RegistrationScanStatus::Scanning;
        };
        let cohort = &replays.cohorts[index];
        if self.loc_rib.cohort_replay_overflowed(scan) {
            RegistrationScanStatus::Overflow
        } else if lap.seq == cohort.base + cohort.log.len() as u64
            && self.loc_rib.cohort_replay_repairs(scan) == 0
            && self.loc_rib.cohort_replay_lap_reached(scan, lap.end)
        {
            RegistrationScanStatus::Ready
        } else {
            RegistrationScanStatus::Scanning
        }
    }

    /// Send End-of-RIB once `peer` has every key of its pass and every change
    /// that was queued when the pass ended. Otherwise a member whose writer is
    /// slower than the input would never get one. A family that something
    /// else held at that moment can gain routes from the end of that hold, so
    /// it waits for the changes queued by then.
    fn settle_first_table(&mut self, peer: PeerId) {
        if !self.replay_scan_view(peer).0 {
            return;
        }
        let (page, newest, (taken, queued)) =
            if let Some((index, Some(scan), lap)) = self.ride(peer) {
                let cohort = &self.initial_member_replays.cohorts[index];
                let newest = cohort.base + cohort.log.len() as u64;
                let (_, queued) = self.loc_rib.cohort_replay_progress(scan);
                (lap.seq, newest, (lap.served, queued))
            } else if let Some(progress) = self.loc_rib.member_replay_progress(peer) {
                (0, 0, progress)
            } else {
                return;
            };
        let table = self.initial_member_replays.members.get_mut(&peer);
        let table = &mut table.expect("live replay").first_table;
        if let Some((end, served)) = table.changes {
            if page >= end && taken >= served {
                table.changes = None;
                table.complete.append(&mut table.families);
                self.settle_free_eor(peer);
            }
            return;
        }
        let families = self.eor_waiting_for_first_table(peer);
        if !families.is_empty() {
            let replay = self.initial_member_replays.members.get_mut(&peer);
            let table = &mut replay.expect("live replay").first_table;
            table.changes = Some((newest, queued));
            table.families = families;
        }
    }

    /// How far `peer` is on the scan it reads: whether it has been offered
    /// every key, the changed keys no page has taken, and the pages of its
    /// cohort's log that wait for it.
    fn replay_scan_view(&self, peer: PeerId) -> (bool, usize, usize) {
        if let Some((index, scan, lap)) = self.ride(peer) {
            let cohort = &self.initial_member_replays.cohorts[index];
            let newest = cohort.base + cohort.log.len() as u64;
            scan.map_or((false, 0, 0), |scan| {
                (
                    self.loc_rib.cohort_replay_lap_reached(scan, lap.end),
                    self.loc_rib.cohort_replay_repairs(scan),
                    usize::try_from(newest - lap.seq).expect("log length"),
                )
            })
        } else {
            (
                self.loc_rib.member_replay_discovery_finished(peer),
                self.loc_rib.member_replay_repairs(peer).unwrap_or_default(),
                0,
            )
        }
    }

    /// Whether the scan that `peer` reads has offered it every key.
    #[cfg(test)]
    pub(super) fn replay_table_read(&self, peer: PeerId) -> bool {
        self.is_initial_member_replay(peer) && self.replay_scan_view(peer).0
    }

    /// The peers and families whose pass over the first table has ended: what
    /// changes from then on may follow the End-of-RIB.
    #[cfg(test)]
    pub(super) fn first_tables_ended(&self) -> HashSet<(PeerId, (Afi, Safi))> {
        let replays = self.initial_member_replays.members.iter();
        replays
            .flat_map(|(&peer, replay)| {
                let table = &replay.first_table;
                let families = table.families.iter().chain(&table.complete);
                families.map(move |&family| (peer, family))
            })
            .collect()
    }

    /// Queue a repair at `prefix` on the scan `peer` reads. `false` once
    /// that scan's repair log has overflowed.
    pub(super) fn record_replay_scan_change(&mut self, peer: PeerId, prefix: Prefix) -> bool {
        if self.initial_member_replays.members[&peer].lap.is_none() {
            return self.loc_rib.record_member_replay_change(peer, prefix);
        }
        self.ride(peer)
            .and_then(|(_, scan, _)| scan)
            .is_some_and(|scan| self.loc_rib.record_cohort_replay_change(scan, prefix))
    }

    /// Whether the scan `peer` reads holds a queued repair at `prefix`.
    pub(super) fn replay_scan_change_recorded(&self, peer: PeerId, prefix: Prefix) -> bool {
        if self.initial_member_replays.members[&peer].lap.is_none() {
            return self.loc_rib.member_replay_change_recorded(peer, prefix);
        }
        self.ride(peer)
            .and_then(|(_, scan, _)| scan)
            .is_some_and(|scan| self.loc_rib.cohort_replay_change_recorded(scan, prefix))
    }

    pub(super) fn replay_scan_overflowed(&self, peer: PeerId) -> bool {
        self.replay_scan_status(peer) == RegistrationScanStatus::Overflow
    }

    /// The cohort scans `targets` ride.
    pub(in crate::manager) fn cohort_scans_of(&self, targets: &HashSet<PeerId>) -> Vec<u32> {
        let mut scans: Vec<u32> = targets
            .iter()
            .filter_map(|peer| self.ride(*peer)?.1)
            .collect();
        scans.sort_unstable();
        scans.dedup();
        scans
    }

    /// The enrolled riders of each cohort and the pages its log holds.
    #[cfg(test)]
    pub(super) fn cohort_scan_riders(&self) -> Vec<(usize, usize)> {
        let cohorts = &self.initial_member_replays.cohorts;
        cohorts
            .iter()
            .filter(|cohort| cohort.riders != 0)
            .map(|cohort| (cohort.riders, cohort.log.len()))
            .collect()
    }

    /// Whether `peer` rides its cohort's scan.
    #[cfg(test)]
    pub(super) fn rides_cohort_scan(&self, peer: PeerId) -> bool {
        self.ride(peer).is_some()
    }

    /// Advance rider `peer` to its next log page, taking one from the
    /// cohort's scan when it has worked through the log. Returns the
    /// cohort, its scan and the page's sequence number, or `None` when the
    /// scan had no keys for it this turn.
    fn next_cohort_page(&mut self, peer: PeerId) -> Option<(usize, u32, u64)> {
        let (index, scan, lap) = self.ride(peer).expect("rider");
        let scan = scan.expect("discovery starts before the first send");
        let cohort = &self.initial_member_replays.cohorts[index];
        let (handle, gid) = (cohort.handle, cohort.key.0);
        if lap.seq == cohort.base + cohort.log.len() as u64 {
            #[cfg(test)]
            let depth = self
                .initial_member_replays
                .cohort_log_pages
                .unwrap_or(COHORT_LOG_PAGES);
            #[cfg(not(test))]
            let depth = COHORT_LOG_PAGES;
            if cohort.log.len() >= depth {
                self.evict_cohort_laggards(index);
            }
            // The rider at the tail takes the next page for everyone. Its
            // own pass can end before a later rider's, and steady repairs
            // can keep that rider from ever taking the lead.
            let mut discover = false;
            let mut refusals = false;
            for replay in self.initial_member_replays.members.values() {
                if replay.universe == Some(handle)
                    && let Some(rider) = replay.lap
                    && (!discover || rider.refusals)
                    && !self.loc_rib.cohort_replay_lap_reached(scan, rider.end)
                {
                    discover = true;
                    if rider.refusals {
                        refusals = true;
                        break;
                    }
                }
            }
            let page = self.loc_rib.take_cohort_replay_page(
                scan,
                discover,
                &self.group_ribs[&gid].table,
                refusals,
            );
            #[cfg(test)]
            {
                let visits = page.bucket_visits + page.repairs;
                super::slice_timing::record_work("initial_member_replay_visits", visits);
                super::slice_timing::record_work("cohort_scan_pages", 1);
            }
            if page.keys.is_empty() {
                return None;
            }
            self.initial_member_replays.cohorts[index]
                .log
                .push_back(LogPage {
                    keys: page.keys,
                    served: self.loc_rib.cohort_replay_progress(scan).0,
                    shared: None,
                });
        }
        let cohort = &self.initial_member_replays.cohorts[index];
        let served = cohort.log[usize::try_from(lap.seq - cohort.base).expect("log index")].served;
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        let place = replay.lap.as_mut().expect("rider");
        place.seq += 1;
        place.served = served;
        Some((index, scan, lap.seq))
    }

    /// Rider `peer`'s next page of its cohort's log. A page with a changed key
    /// that the member is owed, or with no key that it holds, goes out as the
    /// rows the cohort resolved once, and `None` is returned: the page is
    /// sent, or the replay recovered. Rows of a changed page that the member
    /// has already are repeated: to leave them out, each member would have to
    /// resolve and encode the page on its own. Otherwise the keys the member
    /// must resolve one by one are returned: all of them when it holds some,
    /// none when it holds every one.
    fn take_cohort_page(
        &mut self,
        peer: PeerId,
        gid: usize,
        operation: &mut OutboundOperation,
    ) -> Option<Vec<Prefix>> {
        let Some((index, _, seq)) = self.next_cohort_page(peer) else {
            return Some(Vec::new());
        };
        let replays = &mut self.initial_member_replays;
        let cohort = &mut replays.cohorts[index];
        let at = usize::try_from(seq - cohort.base).expect("log index");
        let page = &mut cohort.log[at];
        if page.shared.is_none() {
            page.shared = Some(SharedPage {
                positions: self
                    .pending_group_admitted
                    .replay_universe_positions(cohort.handle, page.keys.iter().copied()),
                prefixes: Arc::new(page.keys.iter().copied().collect()),
                rows: None,
            });
        }
        let replays = &self.initial_member_replays;
        let page = &replays.cohorts[index].log[at];
        let shared = page.shared.as_ref().expect("resolved above");
        let Some(admitted) = self.pending_group_admitted.get(&peer) else {
            // The next step restarts a member without its proof.
            let keys = page.keys.clone();
            self.trim_cohort_log(index);
            return Some(keys);
        };
        let changes = &replays.members[&peer].changes;
        let held = |(position, prefix): (&u32, &Prefix)| admitted.admitted_at(*position, *prefix);
        let mut owed = false;
        let mut absent = false;
        for prefix in &page.keys {
            owed |= changes.coalesced(prefix);
            absent |= changes.owns_absent(prefix);
        }
        let held = shared
            .positions
            .iter()
            .zip(&page.keys)
            .filter(|key| held(*key))
            .count();
        if held == page.keys.len() && !owed {
            // A second pass over keys the member already holds, with no
            // change of its own to settle: nothing to send.
            #[cfg(test)]
            super::slice_timing::record_work("cohort_held_pages", 1);
            self.trim_cohort_log(index);
            return Some(Vec::new());
        }
        if absent || (held != 0 && !owed) {
            // The member needs no row at some of these keys, after an ordered
            // change or an earlier page: each key reconciles on its own.
            let keys = page.keys.clone();
            self.trim_cohort_log(index);
            return Some(keys);
        }
        self.send_shared_page(peer, gid, (index, at, seq), operation);
        None
    }

    /// Send rider `peer` the rows its cohort resolved for the log page at
    /// `at` (sequence `seq`) of cohort `index`, and leave it the keys only it
    /// can resolve. A row or a withdrawal replaces the row the member holds.
    fn send_shared_page(
        &mut self,
        peer: PeerId,
        gid: usize,
        (index, at, seq): (usize, usize, u64),
        operation: &mut OutboundOperation,
    ) {
        // Rows stay as resolved until the group table is written at one of
        // the page's keys, or a selection hold begins or ends.
        let waiting = self.held_unicast();
        let writes = self
            .group_ribs
            .get_mut(&gid)
            .expect("replayed group")
            .cohort_writes
            .get_or_insert_default();
        let count = writes.count();
        let page = &mut self.initial_member_replays.cohorts[index].log[at];
        let shared = page.shared.as_mut().expect("resolved page");
        match &mut shared.rows {
            Some(rows)
                if rows.waiting == waiting && !writes.touched(rows.written, &shared.prefixes) =>
            {
                rows.written = count;
            }
            _ => {
                let rows = self.resolve_cohort_rows(gid, index, at, count);
                let page = &mut self.initial_member_replays.cohorts[index].log[at];
                page.shared.as_mut().expect("resolved page").rows = Some(rows);
            }
        }
        let cohort = &mut self.initial_member_replays.cohorts[index];
        let universe = cohort.handle;
        let page = &mut cohort.log[at];
        let shared = page.shared.as_mut().expect("resolved page");
        let prefixes = Arc::clone(&shared.prefixes);
        let rows = shared.rows.as_mut().expect("resolved rows");
        let routes = Arc::clone(&rows.routes);
        let positions = Arc::clone(&rows.positions);
        let actions = Arc::clone(&rows.actions);
        let encode = Arc::clone(&rows.encode);
        let mut probes = std::mem::take(&mut rows.probes);
        let admitted = self.pending_group_admitted.get(&peer);
        let per_client_best = self.group_ribs[&gid].per_client_best;
        let (carry, withdraw) = rows.own_view(peer, admitted, per_client_best);
        if !rows.held_back.is_empty() {
            let replay = self.initial_member_replays.members.get_mut(&peer);
            replay.expect("live replay").held_back = true;
        }
        #[cfg(test)]
        {
            super::slice_timing::record_work("initial_member_replay_units", routes.len());
            super::slice_timing::record_work("cohort_shared_rows", routes.len());
        }
        // A page whose every row the member sourced would be an envelope
        // that carries nothing once transport drops them.
        if !withdraw.is_empty() || routes.iter().any(|route| route.peer != peer) {
            let batch = OutboundCommitBatch {
                slot: operation.slot(),
                force_unicast_replay: true,
                unicast_otc_prechecked: true,
                // Transport drops the rows this member sourced.
                announce_source_exclusion: Some(peer),
                shared_group_encode: Some(Arc::clone(&encode)),
                fresh_unicast: withdraw.is_empty().then_some(FreshUnicast {
                    universe,
                    positions,
                }),
                withdraw,
                ..OutboundCommitBatch::with_unicast(routes, actions)
            };
            let precommit = SharedUnicastPrecommit {
                group_id: gid,
                probe_cache: &mut probes,
                // The commit reads what the member holds from its proof.
                lazy_group_prior: Some(LazyCleanGroupPrior { peer, deltas: &[] }),
                paced_job: PacedJob::InitialReplay,
            };
            let sent =
                self.commit_initial_member_batch(peer, batch, FastSet::default(), Some(precommit));
            // The page keeps the first member's probes for the others.
            if let Some((index, ..)) = self.ride(peer)
                && let cohort = &mut self.initial_member_replays.cohorts[index]
                && let Some(page) = seq
                    .checked_sub(cohort.base)
                    .and_then(|at| cohort.log.get_mut(usize::try_from(at).ok()?))
                && let Some(shared) = &mut page.shared
                && let Some(rows) = &mut shared.rows
                && Arc::ptr_eq(&rows.encode, &encode)
            {
                rows.probes = probes;
            }
            if !sent {
                return;
            }
        }
        self.trim_cohort_log(index);
        self.retire_unoffered_refusals(peer, gid, Some(&prefixes));
        let replay = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("live replay");
        // The keys left to the member keep their changes until its next page.
        let left: FastSet<_> = carry.iter().collect();
        replay
            .changes
            .settle_coalesced(prefixes.iter().filter(|prefix| !left.contains(prefix)));
        replay.carry = carry.into();
        if self.outbound_channel_full(peer) || !self.complete_initial_member_replay(peer) {
            self.initial_member_replays.ready.push_back(peer);
        }
    }

    /// Resolve the rows every rider shares at log page `at` of cohort
    /// `index`: one winner per key, whatever the riders.
    fn resolve_cohort_rows(&self, gid: usize, index: usize, at: usize, written: u64) -> SharedRows {
        use super::distribution::rs_control::rs_control_route_tagged;

        let cohort = &self.initial_member_replays.cohorts[index];
        let page = &cohort.log[at];
        let keys = &page.keys;
        let resolved = &page.shared.as_ref().expect("resolved page").positions;
        let view = cohort.key.2;
        let group = &self.group_ribs[&gid];
        let mut routes = Vec::with_capacity(keys.len());
        let mut positions = Vec::with_capacity(keys.len());
        let mut actions = Vec::with_capacity(keys.len());
        let mut private = Vec::new();
        let mut gone = Vec::new();
        let mut held_back = Vec::new();
        let waiting = self.held_unicast();
        for (prefix, position) in keys.iter().zip(resolved) {
            let Some(entry) = group.replay_winner(prefix) else {
                gone.push((*prefix, *position));
                continue;
            };
            if entry.held_back(waiting) {
                held_back.push((*prefix, *position));
                continue;
            }
            // RFC 7947 decides on the source's control communities and
            // scrubs the post-policy route's. A winner that carries neither
            // for the view's RS ASN is the same row toward every member.
            let tagged = view.is_some_and(|rs_asn| {
                let (communities, large) =
                    group.source_control_for_route(entry.route, entry.source_attrs);
                rs_control_route_tagged(communities, large, rs_asn)
                    || rs_control_route_tagged(
                        entry.route.communities(),
                        entry.route.large_communities(),
                        rs_asn,
                    )
            });
            if tagged {
                private.push(*prefix);
            } else {
                routes.push(entry.route.clone());
                positions.push(*position);
                actions.push(entry.nh.cloned());
            }
        }
        #[cfg(test)]
        super::slice_timing::record_work("cohort_page_resolves", keys.len());
        SharedRows {
            routes: routes.into(),
            positions: positions.into(),
            actions: actions.into(),
            private,
            gone,
            held_back,
            waiting,
            written,
            encode: Arc::default(),
            probes: SharedUnicastProbeCache::default(),
        }
    }

    /// The log of cohort `index` is full: the riders still at its oldest
    /// page leave the scan, each into a reconcile of its own, so the scan
    /// can take its next page. No rider waits for another's writer longer
    /// than the log is deep.
    fn evict_cohort_laggards(&mut self, index: usize) {
        let base = self.initial_member_replays.cohorts[index].base;
        let mut laggards: Vec<PeerId> = self
            .cohort_riders(index)
            .filter(|(_, seq)| *seq == base)
            .map(|(peer, _)| peer)
            .collect();
        laggards.sort_unstable();
        for peer in laggards {
            #[cfg(test)]
            super::slice_timing::record_work("cohort_scan_evictions", 1);
            self.recover_initial_member_replay(peer, PacedFallbackCause::CohortLag);
        }
    }
}
