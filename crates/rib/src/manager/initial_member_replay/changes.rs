//! Preserve actual staged changes in publication order once replay begins
//! sending. Discovery owns the untouched rows. When the log runs out of space
//! or writer turns, later changes use scan repairs. Those repairs send the
//! current rows after the log drains.

use std::collections::{BTreeSet, VecDeque};

use rustbgpd_policy::NextHopAction;
use rustbgpd_wire::Prefix;

use super::{PacedFallbackCause, Phase, RibManager, registration_page_rows};
use crate::PeerId;
use crate::fast_hash::{FastMap, FastSet};
use crate::loc_rib::REGISTRATION_REPAIR_LIMIT;
use crate::manager::distribution::OutboundCommitBatch;
use crate::manager::outbound_prefix_limits::OutboundPrefixLimits;
use crate::manager::selection_deferral::retained_route_bytes;
use crate::manager::update_groups::{GroupDelta, GroupStageOutput};
use crate::outbound_credit::OutboundOperation;
use crate::route::Route;
use crate::update::{ExactExportKey, ExactExportSnapshot, OutboundRouteUpdate};

// After this many writer turns on the ordered log, leave new changes to their
// scan repairs. A repair page can complete the replay in its own turn. A log
// turn cannot, so input that never pauses would hold back End-of-RIB for good.
const MAX_ORDERED_TURNS: u8 = 8;
const MAX_BODY_BYTES: usize = 256 * 1024;

enum PreviousRoute {
    Different,
    Same(Option<NextHopAction>),
}

struct Announcement {
    route: Route,
    action: Option<NextHopAction>,
    previous: PreviousRoute,
    local_source: Option<crate::adj_rib_out::LocalExportSource>,
    charge: usize,
}

impl Announcement {
    fn suppresses_equivalent_wire(
        &self,
        manager: &RibManager,
        peer: PeerId,
        admitted: bool,
        snapshot: Option<&dyn ExactExportSnapshot>,
    ) -> bool {
        let PreviousRoute::Same(old) = &self.previous else {
            return false;
        };
        // The stage proved route equality. The receiver supplies the actual
        // prior and a single immutable profile for comparison and admission.
        admitted
            && (self.route.peer != PeerId::LOCAL
                || manager
                    .adj_ribs_out
                    .get(&peer)
                    .and_then(|rib| rib.local_export_source(&self.route.prefix, 0))
                    == self.local_source)
            && snapshot.is_some_and(|snapshot| {
                snapshot.unicast_next_hop_actions_equal(
                    &self.route,
                    old.as_ref(),
                    self.action.as_ref(),
                )
            })
    }
}

enum Change {
    Announce(Box<Announcement>),
    Withdraw(Prefix),
}

impl Change {
    fn prefix(&self) -> Prefix {
        match self {
            Self::Announce(row) => row.route.prefix,
            Self::Withdraw(prefix) => *prefix,
        }
    }
}

#[derive(Default)]
pub(super) struct ReplayChanges {
    pending: VecDeque<Change>,
    // Keys drained from the journal that are absent after a withdrawal or
    // exact-export rejection must not be rediscovered.
    absent: BTreeSet<Prefix>,
    // Changed keys the ordered log could not hold. Each still has its queued
    // scan repair, which sends the current group row once the log drains, or
    // is ahead of a scan that has yet to start.
    coalesced: BTreeSet<Prefix>,
    // Set by the first coalesced change for the rest of the replay.
    coalesce_new: bool,
    // Writer turns this replay has spent on the ordered log.
    ordered_turns: u8,
    body_bytes: usize,
}

impl ReplayChanges {
    /// A per-client-best slot also follows the runner-up, and an RS-control
    /// receiver's slot follows its own RFC 7947 view. The ordered log holds
    /// the shared row, so every change for such a member reconciles its
    /// current slot against admission instead.
    pub(super) fn coalescing() -> Self {
        Self {
            coalesce_new: true,
            ..Self::default()
        }
    }

    /// Charge a writer turn to the log if it holds anything.
    pub(super) fn take_ordered_turn(&mut self) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        self.ordered_turns = self.ordered_turns.saturating_add(1);
        true
    }

    pub(super) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Whether the group view holds a change this member has not accepted.
    pub(super) fn unsent(&self) -> bool {
        !self.pending.is_empty() || !self.coalesced.is_empty()
    }

    pub(super) fn owns_absent(&self, prefix: &Prefix) -> bool {
        self.absent.contains(prefix)
    }

    pub(super) fn coalesced(&self, prefix: &Prefix) -> bool {
        self.coalesced.contains(prefix)
    }

    /// Whether any of `prefixes` has a change this member has not settled:
    /// a coalesced repair, or a withdrawal it owns.
    pub(super) fn touches(&self, prefixes: &[Prefix]) -> bool {
        (!self.coalesced.is_empty() || !self.absent.is_empty())
            && prefixes
                .iter()
                .any(|prefix| self.coalesced.contains(prefix) || self.absent.contains(prefix))
    }

    /// Name a changed key that a reconcile will visit: ahead of its first
    /// page, or for a repair. `false` once the keys of a full repair log and
    /// of the page taken from it are named.
    pub(super) fn note(&mut self, prefix: Prefix) -> bool {
        if self.coalesced.len() == REGISTRATION_REPAIR_LIMIT + registration_page_rows() {
            return self.coalesced.contains(&prefix);
        }
        self.coalesced.insert(prefix);
        true
    }

    /// Drop the names of keys without a queued repair, once every key had its
    /// visit.
    pub(super) fn keep_repairs(&mut self, queued: impl FnMut(&Prefix) -> bool) {
        self.coalesced.retain(queued);
    }

    /// Every key whose current row the member may lack.
    pub(super) fn into_unsent(self) -> impl Iterator<Item = Prefix> {
        let pending = self.pending.into_iter().map(|change| change.prefix());
        pending.chain(self.coalesced)
    }

    pub(super) fn settle_coalesced(&mut self, prefixes: &[Prefix]) {
        for prefix in prefixes {
            self.coalesced.remove(prefix);
        }
    }

    /// Leave a change that does not fit to the key's repair. Repair pages run
    /// only after the log drains, so the repair follows every logged change
    /// for the key.
    fn coalesce(&mut self, prefix: Prefix) {
        self.absent.remove(&prefix);
        self.coalesced.insert(prefix);
        self.coalesce_new = true;
    }

    /// Log one change, or return `false` without side effects when it does not fit.
    fn push(&mut self, peer: PeerId, delta: &GroupDelta, stage: &GroupStageOutput) -> bool {
        let row = delta.new.as_ref().filter(|(row, _)| row.peer != peer);
        if row.is_none() && delta.old_source.is_none_or(|source| source == peer) {
            return true;
        }
        if self.ordered_turns >= MAX_ORDERED_TURNS || self.pending.len() >= registration_page_rows()
        {
            return false;
        }
        let change = if let Some((route, action)) = row {
            let Some(charge) = retained_route_bytes(route, size_of::<Announcement>())
                .filter(|charge| *charge <= MAX_BODY_BYTES - self.body_bytes)
            else {
                return false;
            };
            self.body_bytes += charge;
            Change::Announce(Box::new(Announcement {
                route: route.clone(),
                action: action.clone(),
                previous: stage
                    .prior_equal_actions
                    .get(&(delta.prefix, delta.path_id))
                    .map_or(PreviousRoute::Different, |old| {
                        PreviousRoute::Same(old.clone())
                    }),
                local_source: delta.local_source,
                charge,
            }))
        } else {
            Change::Withdraw(delta.prefix)
        };
        self.pending.push_back(change);
        true
    }

    /// Drain up to `limit` distinct-prefix entries in publication order.
    /// Stops before a repeated prefix so multiple versions of one key (for
    /// example withdraw then re-announce) travel in separate envelopes.
    fn take_distinct_page(&mut self, limit: usize) -> Vec<Change> {
        let mut seen = FastSet::default();
        let mut page = Vec::new();
        while page.len() < limit {
            let Some(prefix) = self.pending.front().map(Change::prefix) else {
                break;
            };
            if !seen.insert(prefix) {
                break;
            }
            let change = self.pending.pop_front().expect("peeked replay change");
            if let Change::Announce(row) = &change {
                self.body_bytes -= row.charge;
            }
            page.push(change);
        }
        page
    }
}

impl RibManager {
    /// `update` takes changed rows to `peer` beside the pages of its replay.
    /// The member then has their current form, so drop their names. A row that
    /// a gate or a comparison took out of the envelope keeps its name.
    pub(in crate::manager) fn settle_direct_rows(
        &mut self,
        peer: PeerId,
        update: &OutboundRouteUpdate,
    ) {
        let Some(replay) = self.initial_member_replays.members.get_mut(&peer) else {
            return;
        };
        let names = &mut replay.changes.coalesced;
        if names.is_empty() {
            return;
        }
        for (prefix, _) in update.unicast_withdrawals() {
            names.remove(prefix);
        }
        for (index, row) in update.announce.iter().enumerate() {
            if update.announces(index) {
                names.remove(&row.prefix);
            }
        }
    }

    pub(in crate::manager) fn record_initial_replay_changes(
        &mut self,
        peer: PeerId,
        stage: &GroupStageOutput,
    ) -> Result<(), PacedFallbackCause> {
        let rs_control = self.rs_control_context(peer).is_some();
        let replay = &self.initial_member_replays.members[&peer];
        // Before its first turn a member has sent nothing, so it only needs
        // the changes behind a scan that others already ride: the next page
        // may have been cut before the change and lack a key the table gained.
        let preparing = matches!(replay.phase, Phase::PrepareProof);
        let ahead = preparing && !matches!(self.ride(peer), Some((_, Some(_), _)));
        let rescan = ahead || replay.rewind;
        if rescan && replay.current == [false; 2] {
            return Ok(());
        }
        let gid = replay.gid;
        let reconcile = replay.mode == super::Mode::Reconcile;
        // A reconcile reconciles every key it visits, and a member that has
        // sent nothing has no order to keep, so each change is a repair
        // whatever the group's shape.
        if self.group_ribs[&gid].per_client_best || rs_control || reconcile || preparing {
            // The member's slot reads the winner, its runner-up and, toward
            // an RS-control receiver, the source tags and fallback rows. The
            // last three change without a Loc-RIB write, so record the keys
            // the live per-member emit reads as scan repairs. A single-best
            // group has no runner-up or fallback rows.
            let keys = stage
                .deltas
                .iter()
                .map(|delta| delta.prefix)
                .chain(
                    stage
                        .lane_deltas
                        .iter()
                        .filter(|delta| delta.emit_target == Some(peer))
                        .map(|delta| delta.prefix),
                )
                .chain(
                    stage
                        .rs_transitions
                        .iter()
                        .map(|transition| transition.prefix)
                        .chain(stage.rs_priors.iter().map(|(prefix, _)| *prefix))
                        .filter(|_| rs_control),
                );
            // The coming scan visits every key, but skips the rows that are
            // current. Its admission proof records no attributes.
            if rescan {
                let replay = self.initial_member_replays.members.get_mut(&peer);
                replay
                    .expect("active replay")
                    .note_changed_rows(self.pending_group_admitted.get(&peer), keys);
                return Ok(());
            }
            let mut recorded = true;
            for prefix in keys {
                recorded &= self.record_replay_scan_change(peer, prefix);
                // A restarted reconcile still needs the other names.
                if !recorded && !reconcile {
                    break;
                }
                // The repair sends a member that holds nothing the current row.
                if preparing {
                    continue;
                }
                let replay = self.initial_member_replays.members.get_mut(&peer);
                let replay = replay.expect("active replay");
                if !reconcile {
                    replay.changes.coalesce(prefix);
                } else if !replay.changes.note(prefix) {
                    replay.current = [false; 2];
                    recorded = false;
                    break;
                }
            }
            return if recorded {
                Ok(())
            } else {
                Err(PacedFallbackCause::ScanRepairLimit)
            };
        }
        // A stage larger than one page goes to the repairs whole, so the
        // log never holds part of one publication.
        let oversized = stage.deltas.len() > registration_page_rows();
        for delta in &stage.deltas {
            // A write outside the scan's repair scope must go to the normal
            // resync before the receiver can settle its initial table.
            if !self.replay_scan_change_recorded(peer, delta.prefix) {
                return Err(if self.replay_scan_overflowed(peer) {
                    PacedFallbackCause::ScanRepairLimit
                } else {
                    PacedFallbackCause::ChangeOutsideScan
                });
            }
            let replay = self
                .initial_member_replays
                .members
                .get_mut(&peer)
                .expect("active replay");
            // After the first coalesced change, drain the ordered entries
            // before repairing current rows, including later changes to them.
            if oversized || replay.changes.coalesce_new || !replay.changes.push(peer, delta, stage)
            {
                replay.changes.coalesce(delta.prefix);
            }
        }
        Ok(())
    }

    pub(super) fn send_initial_replay_change(
        &mut self,
        peer: PeerId,
        operation: &mut OutboundOperation,
    ) {
        // A peer with an outbound prefix limit installed mid-replay drains one
        // entry per turn so withdrawals do not free quota ahead of earlier
        // announcements in the same batch. A removed one withholds nothing.
        let limit = if self
            .outbound_prefix_limits
            .get(&peer)
            .is_some_and(OutboundPrefixLimits::configured)
        {
            1
        } else {
            registration_page_rows()
        };
        let page = self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("active replay")
            .changes
            .take_distinct_page(limit);
        #[cfg(test)]
        super::super::slice_timing::record_work("initial_member_replay_visits", page.len());
        let mut exact_export_snapshot = None;
        let mut routes = Vec::new();
        let mut actions = Vec::new();
        let mut withdraw = Vec::new();
        let mut local_sources = FastMap::default();
        let mut prior = FastSet::default();
        let mut processed = Vec::with_capacity(page.len());
        let admitted_view = self.pending_group_admitted.get(&peer);
        for change in page {
            let prefix = change.prefix();
            processed.push(prefix);
            let key = ExactExportKey::Unicast(prefix, 0);
            let admitted = admitted_view.is_some_and(|view| view.contains(&key));
            match change {
                Change::Announce(row) => {
                    if matches!(row.previous, PreviousRoute::Same(_))
                        && admitted
                        && exact_export_snapshot.is_none()
                        && let Some(encoder) = self.peer_export_encoders.get(&peer)
                    {
                        let snapshot = encoder.snapshot();
                        if snapshot.owner_id() == encoder.owner_id() {
                            exact_export_snapshot = Some(snapshot);
                        }
                    }
                    if row.suppresses_equivalent_wire(
                        self,
                        peer,
                        admitted,
                        exact_export_snapshot.as_deref(),
                    ) {
                        continue;
                    }
                    if admitted {
                        prior.insert(key);
                    }
                    if let Some(source) = row.local_source {
                        local_sources.insert((prefix, 0), source);
                    }
                    routes.push(row.route);
                    actions.push(row.action);
                }
                Change::Withdraw(prefix) => {
                    if admitted {
                        prior.insert(key);
                        withdraw.push((prefix, 0));
                    }
                }
            }
        }
        if !routes.is_empty() || !withdraw.is_empty() {
            let mut batch = OutboundCommitBatch {
                slot: operation.slot(),
                force_unicast_replay: true,
                unicast_otc_prechecked: true,
                withdraw,
                ..OutboundCommitBatch::with_unicast(routes.into(), actions.into())
            };
            batch.exact_export_snapshot = exact_export_snapshot;
            batch.local_sources = local_sources;
            if !self.commit_initial_member_batch(peer, batch, prior, None) {
                return;
            }
        }
        let changes = &mut self
            .initial_member_replays
            .members
            .get_mut(&peer)
            .expect("active replay")
            .changes;
        let admitted_view = self.pending_group_admitted.get(&peer);
        for prefix in processed {
            let key = ExactExportKey::Unicast(prefix, 0);
            if admitted_view.is_some_and(|view| view.contains(&key)) {
                changes.absent.remove(&prefix);
            } else if changes.absent.len() < registration_page_rows() {
                // Past the cap, a later page that reaches this key probes it
                // again and admits only what the current group row allows.
                changes.absent.insert(prefix);
            }
        }
        self.initial_member_replays.ready.push_back(peer);
    }
}

#[cfg(test)]
impl ReplayChanges {
    /// The body bytes `push` will charge for this route.
    pub(super) fn announcement_body_charge(route: &Route) -> Option<usize> {
        retained_route_bytes(route, size_of::<Announcement>())
    }

    /// Leave exactly `room` bytes of the body budget, so a change of that
    /// charge lands on the inclusive boundary.
    pub(super) fn set_body_room(&mut self, room: usize) {
        debug_assert!(room <= MAX_BODY_BYTES);
        self.body_bytes = MAX_BODY_BYTES - room;
    }

    pub(super) fn has_ordered_change(&self) -> bool {
        !self.pending.is_empty()
    }
}
