//! One startup release producer per unicast AFI. A bounded key batch owns
//! its group deltas through member admission; other batches reread live rows.

use super::super::initial_member_replay::{MAX_REARMS, PacedFallbackCause, PacedJob};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};
use std::task::Poll;

use rustbgpd_wire::{Afi, Prefix, Safi};

use super::rejections::{ReleaseRejections, RetireReleaseRejections};
use super::{
    RibManager, SelectionDeferralReleaseReason, SelectionDeferralTransition,
    UnicastReleaseInventory,
};
use crate::PeerId;
use crate::loc_rib::{REGISTRATION_PAGE_SIZE, registration_page_rows};
use crate::manager::distribution::{ReleaseDistribution, ReleaseSelection};
use crate::manager::outbound_owing::OwedFamily;
use crate::manager::update_groups::admitted_recovery::{AdmittedKeyView, Key, SnapshotHandle};
use crate::outbound_credit::CHUNK_ROWS;

// A release page goes out in one chunk.
const _: () = assert!(REGISTRATION_PAGE_SIZE <= CHUNK_ROWS);
const INVENTORY_STEPS: usize = 256;
const SELECTION_STEPS: usize = 1024;
pub(in crate::manager) const PEERS_PER_STEP: usize = 32;

#[derive(Default)]
pub(in crate::manager) struct UnicastReleases {
    jobs: VecDeque<Release>,
    // Only startup deferral needs ordered traversal of the registered sessions.
    peers: Option<BTreeSet<PeerId>>,
    retiring_peers: bool,
    // Sessions that omitted a partially published family from their initial dump.
    late_joins: [BTreeSet<LateJoin>; 2],
    /// Fast pages cannot advance either round-robin of parked writers.
    late_after: [[Option<PeerId>; 2]; 2],
    late_next: [usize; 2],
    /// Per AFI, the one key list for the records of all clients a release
    /// goes to. A walk that starts over after a cancel goes on with it. It
    /// goes with the last record that uses it.
    key_lists: [Option<SnapshotHandle>; 2],
    pub(in crate::manager) rejections: ReleaseRejections,
    // After the family gate opens, each unvisited peer still owns its marker.
    markers: HashMap<Afi, Option<PeerId>>,
}

// Ready entries sort first so an AFI with only evicted receivers needs no scan.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LateJoin {
    PolicyPage(PeerId),
    /// Range boundary only; never inserted.
    RetryStart,
    Ready(PeerId),
    // The cap's whole-table owner checks the writer and any EVPN hold.
    Evicted(PeerId),
}

struct Release {
    afi: Afi,
    terminal: Option<SelectionDeferralReleaseReason>,
    reason: &'static str,
    phase: Phase,
}

enum Phase {
    Enroll(Option<PeerId>),
    Walk(Box<Walk>),
    Markers,
}

struct Walk {
    inventory: UnicastReleaseInventory,
    exhausted: bool,
    keys: VecDeque<Prefix>,
    retry: Option<Prefix>,
    selection: Option<ReleaseSelection>,
    discards: u16,
    distribution: Option<ReleaseDistribution>,
    rejection_retirement: Option<RetireReleaseRejections>,
    covered: HashSet<Prefix>,
}

impl UnicastReleases {
    /// Start an unfinished selection again if its prefix `changed`.
    fn discard_selection(&mut self, changed: impl Fn(&Prefix) -> bool) {
        for job in &mut self.jobs {
            if let Phase::Walk(walk) = &mut job.phase
                && walk.selection.is_some()
                && walk.keys.front().is_some_and(&changed)
            {
                // Revisit a changing prefix after other queued and newly discovered work.
                walk.discards += 1;
                #[cfg(test)]
                tests::note_discard();
                walk.selection = None;
                walk.retry = walk.keys.pop_front();
            }
        }
    }
}

impl RibManager {
    pub(in crate::manager) fn initialize_release_peers(&mut self) {
        let needed = self.selection_deferral.as_ref().is_some_and(|gate| {
            [Afi::Ipv4, Afi::Ipv6]
                .into_iter()
                .any(|afi| gate.may_hold_family((afi, Safi::Unicast)))
        });
        self.unicast_release
            .rejections
            .initialize(self.selection_deferral.as_ref(), &self.peer_unexportable);
        if needed {
            self.unicast_release.retiring_peers = false;
            self.unicast_release.peers = Some(self.outbound_session_ids.keys().copied().collect());
        }
    }

    pub(in crate::manager) fn track_release_peer(&mut self, peer: PeerId) {
        self.forget_late_release_join(peer);
        if !self.unicast_release.retiring_peers
            && let Some(peers) = self.unicast_release.peers.as_mut()
        {
            peers.insert(peer);
        }
    }

    /// Until the walk has staged every key, neither a frozen group row nor
    /// the Loc-RIB inventory is an authoritative initial table for this AFI.
    pub(in crate::manager) fn initial_selection_deferred(&self, family: (Afi, Safi)) -> bool {
        self.selection_deferred(family) || self.owed_release_open(family)
    }

    pub(in crate::manager) fn late_release_join_pending(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
    ) -> bool {
        matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)) && {
            let joins = &self.unicast_release.late_joins[usize::from(family.0 == Afi::Ipv6)];
            joins.contains(&LateJoin::Ready(peer))
                || joins.contains(&LateJoin::Evicted(peer))
                || joins.contains(&LateJoin::PolicyPage(peer))
        }
    }

    pub(in crate::manager) fn next_late_release_join(&self) -> Option<(usize, PeerId)> {
        self.next_release_lane(false)
            .or_else(|| self.next_release_lane(true))
    }

    fn next_release_lane(&self, pages: bool) -> Option<(usize, PeerId)> {
        let lane = usize::from(pages);
        (0..2).find_map(|slot| {
            let index = (slot + self.unicast_release.late_next[lane]) % 2;
            let afi = [Afi::Ipv4, Afi::Ipv6][index];
            let joins = &self.unicast_release.late_joins[index];
            if self.initial_selection_deferred((afi, Safi::Unicast)) {
                return None;
            }
            if pages {
                let Some(&LateJoin::PolicyPage(first)) = joins.first() else {
                    return None;
                };
                if self.selection_convergence_held((afi, Safi::Unicast)) {
                    return None;
                }
                let next = self.unicast_release.late_after[lane][index].and_then(|p| {
                    joins
                        .range((Excluded(LateJoin::PolicyPage(p)), Unbounded))
                        .next()
                });
                return Some((
                    index,
                    match next {
                        Some(&LateJoin::PolicyPage(peer)) => peer,
                        _ => first,
                    },
                ));
            }
            let next = self.unicast_release.late_after[lane][index]
                .and_then(|after| {
                    joins
                        .range((Excluded(LateJoin::Ready(after)), Unbounded))
                        .next()
                })
                .filter(|next| matches!(next, LateJoin::Ready(_)))
                .or_else(|| {
                    joins
                        .range((Excluded(LateJoin::RetryStart), Unbounded))
                        .next()
                });
            let Some(&LateJoin::Ready(peer)) = next else {
                return None;
            };
            Some((index, peer))
        })
    }

    pub(in crate::manager) fn queue_held_policy_release(&mut self, peer: PeerId, index: usize) {
        let joins = &mut self.unicast_release.late_joins[index];
        joins.remove(&LateJoin::Ready(peer));
        joins.insert(LateJoin::PolicyPage(peer));
    }

    pub(in crate::manager) fn park_held_policy_release(&mut self, peer: PeerId, index: usize) {
        self.unicast_release.late_joins[index].insert(LateJoin::Ready(peer));
    }

    pub(in crate::manager) fn held_policy_queue_active(&self) -> bool {
        self.unicast_release
            .late_joins
            .iter()
            .any(|joins| !joins.is_empty())
    }

    /// Another operation took over or dropped the eviction. Recheck any
    /// initial-table duty that its whole-table resync had yet to admit.
    pub(in crate::manager) fn wake_evicted_late_join(&mut self, peer: PeerId) {
        for joins in &mut self.unicast_release.late_joins {
            if joins.remove(&LateJoin::Evicted(peer)) {
                joins.insert(LateJoin::Ready(peer));
            }
        }
    }

    pub(in crate::manager) fn take_late_joins_for_resync(&mut self, peer: PeerId) {
        for (index, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            let family = (afi, Safi::Unicast);
            if !self.initial_selection_deferred(family)
                && self.held_policy_page(peer, index).is_none()
            {
                let joins = &mut self.unicast_release.late_joins[index];
                if joins.remove(&LateJoin::Evicted(peer)) || joins.remove(&LateJoin::Ready(peer)) {
                    self.handoff_late_refresh(peer, family);
                }
            }
        }
    }

    fn handoff_late_refresh(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if !self.selection_peer_convergence_held(peer, family)
            && self.take_selection_refresh(peer, family)
        {
            self.defer_refresh_answer(peer, family, self.eor.owes(peer, family));
        }
    }

    /// Serve one waiting client. True if another one can be served soon.
    pub(in crate::manager) fn recover_late_release_join(&mut self) -> bool {
        if let Some((index, peer)) = self.next_late_release_join() {
            self.recover_selected_release(index, peer);
        }
        self.late_release_join_runnable()
    }

    /// Whether a waiting client can take its rows now. One that waits for its
    /// writer or for a replay slot must not keep the resync tick at its short
    /// interval, where every other failed resync would be tried again too.
    fn late_release_join_runnable(&self) -> bool {
        [Afi::Ipv4, Afi::Ipv6]
            .into_iter()
            .enumerate()
            .any(|(index, afi)| {
                !self.initial_selection_deferred((afi, Safi::Unicast))
                    && self.unicast_release.late_joins[index]
                        .range((Excluded(LateJoin::RetryStart), Unbounded))
                        .map_while(|join| match join {
                            LateJoin::Ready(peer) => Some(*peer),
                            _ => None,
                        })
                        .any(|peer| {
                            !self.outbound_channel_full(peer)
                                && !self.outbound_operation_live(peer)
                                && !self.late_join_waits_for_slot(peer)
                        })
            })
    }

    fn recover_selected_release(&mut self, index: usize, peer: PeerId) {
        use crate::manager::route_refresh::{FamilyReplayKind, FamilyReplayOutcome};
        let page = self.unicast_release.late_joins[index].remove(&LateJoin::PolicyPage(peer));
        let lane = usize::from(page);
        self.unicast_release.late_next[lane] = 1 - index;
        self.unicast_release.late_after[lane][index] = Some(peer);
        self.unicast_release.late_joins[index].remove(&LateJoin::Ready(peer));
        if self.outbound_channel_gone(peer) {
            return;
        }
        if let Some(page) = self.held_policy_page(peer, index) {
            self.advance_held_policy_page(peer, index, page);
            return;
        }
        if self.owed_row_evicted.contains(&peer) {
            // A waiting group member continues to receive ordinary deltas.
            // Only the evicted receiver's own admissible unit can promote it.
            self.unicast_release.late_joins[index].insert(LateJoin::Evicted(peer));
            if self.dirty_peers.contains(&peer) {
                self.set_selection_partial_caught_up(peer, false);
            }
            return;
        }
        let family = ([Afi::Ipv4, Afi::Ipv6][index], Safi::Unicast);
        self.handoff_late_refresh(peer, family);
        if self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer) {
            self.wake_unicast_release_resync(peer, family);
        } else if self.grouped_member_of(peer).is_none() {
            self.mark_release_resync(peer, PacedFallbackCause::Ungrouped);
        } else if !self.reconcile_late_join(peer, index) {
            match self.send_route_refresh_response_inner(
                peer,
                family.0,
                family.1,
                FamilyReplayKind::SelectionRelease,
            ) {
                FamilyReplayOutcome::Committed | FamilyReplayOutcome::NoReleaseRows => {
                    self.settle_eor_of(
                        peer,
                        &[family],
                        crate::manager::eor_hold::EorTrigger::Release,
                    );
                }
                FamilyReplayOutcome::Failed(cause) => self.mark_release_resync(peer, cause),
                FamilyReplayOutcome::Deferred => {
                    self.mark_release_resync(peer, PacedFallbackCause::SelectionRelease);
                }
            }
        }
    }

    /// An ordinary update from a source registered after inventory capture can
    /// already be in the group table, yet never occur in the rest of the walk.
    /// Reconcile from this session's actual admission once staging is complete.
    pub(in crate::manager) fn track_late_release_join(&mut self, peer: PeerId) -> bool {
        let mut pending = false;
        for (index, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            let family = (afi, Safi::Unicast);
            if self.late_release_join_pending(peer, family) {
                // A repeated initial dump keeps its earlier obligation, so a
                // refusal of this one cannot drop it.
                pending = true;
            } else if self.owed_release_open(family)
                && self
                    .peer_sendable_families
                    .get(&peer)
                    .is_some_and(|set| set.contains(&family))
                && !self
                    .peer_orf_pending
                    .get(&peer)
                    .is_some_and(|held| held.contains(&family))
            {
                self.unicast_release.late_joins[index].insert(LateJoin::Ready(peer));
                pending = true;
            }
        }
        // Before the initial dump can take a pool of the whole group table,
        // join the running list and the other family's list if still live.
        // All bits start clear, including the pages sent before this session.
        let ledger = &self.pending_group_admitted;
        if pending
            && self.grouped_unicast_only(peer)
            && ledger
                .get(&peer)
                .is_some_and(AdmittedKeyView::takes_group_pool)
        {
            let lists = ledger.live_release_lists(self.unicast_release.key_lists);
            // A table that goes out in this turn and has no list left needs the
            // pool, or each client would note all of its keys.
            let pool = [Afi::Ipv4, Afi::Ipv6].into_iter().any(|afi| {
                !lists.contains(&Some(afi))
                    && !self.initial_selection_deferred((afi, Safi::Unicast))
                    && self.indexed_prefixes(afi) > REGISTRATION_PAGE_SIZE
                    && self.peer_sendable_families[&peer].contains(&(afi, Safi::Unicast))
            });
            if !pool {
                for afi in lists.into_iter().flatten() {
                    self.join_release_key_list(&[peer], afi);
                }
            }
        }
        pending
    }

    fn forget_late_release_join(&mut self, peer: PeerId) {
        for joins in &mut self.unicast_release.late_joins {
            joins.remove(&LateJoin::Ready(peer));
            joins.remove(&LateJoin::Evicted(peer));
            joins.remove(&LateJoin::PolicyPage(peer));
        }
    }

    pub(in crate::manager) fn untrack_release_peer(&mut self, peer: PeerId) {
        self.forget_late_release_join(peer);
        if let Some(peers) = self.unicast_release.peers.as_mut() {
            peers.remove(&peer);
        }
    }

    pub(in crate::manager) fn release_peer_batch(
        &self,
        after: Option<PeerId>,
        limit: usize,
    ) -> Vec<PeerId> {
        self.unicast_release
            .peers
            .as_ref()
            .into_iter()
            .flat_map(|peers| peers.range((after.map_or(Unbounded, Excluded), Unbounded)))
            .take(limit)
            .copied()
            .collect()
    }

    pub(in crate::manager) fn unicast_release_in_progress(&self, afi: Afi) -> bool {
        self.owed_release_open((afi, Safi::Unicast))
    }

    pub(in crate::manager) fn unicast_release_partial(&self) -> bool {
        self.release_readiness_count.is_some()
    }

    pub(in crate::manager) fn release_markers_active(&self) -> bool {
        !self.unicast_release.markers.is_empty()
    }

    pub(in crate::manager) fn retire_release_peers_if_idle(&mut self) {
        self.unicast_release
            .rejections
            .update_tracking(self.selection_deferral.as_ref());
        if self.unicast_release.peers.is_some()
            && !self.release_markers_active()
            && !self.selection_deferral.as_ref().is_some_and(|state| {
                [Afi::Ipv4, Afi::Ipv6]
                    .into_iter()
                    .any(|afi| state.may_hold_family((afi, Safi::Unicast)))
            })
        {
            self.unicast_release.retiring_peers = true;
        }
    }

    pub(in crate::manager) fn release_marker_pending(
        &self,
        peer: PeerId,
        (afi, safi): (Afi, Safi),
    ) -> bool {
        safi == Safi::Unicast
            && self
                .unicast_release
                .markers
                .get(&afi)
                .is_some_and(|after| after.is_none_or(|after| peer > after))
    }

    pub(in crate::manager) fn release_resync_waits(&self, peer: PeerId) -> bool {
        self.unicast_release_partial()
            && self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|families| {
                    families.iter().any(|&family| {
                        self.owed_release_open(family) && !self.selection_deferred(family)
                    })
                })
    }

    pub(in crate::manager) fn release_owns_selection(&self) -> bool {
        !self.unicast_release.jobs.is_empty()
    }

    pub(in crate::manager) fn unicast_release_runnable(&self) -> bool {
        !self.unicast_release.jobs.is_empty()
            || self.unicast_release.retiring_peers
            || self.unicast_release.rejections.retirement_pending()
            || self.runnable_held_policy_page().is_some()
            || self.release_helper_retirement_pending()
    }

    fn runnable_held_policy_page(&self) -> Option<(usize, PeerId)> {
        if self.unicast_distribution_pending() {
            None
        } else {
            self.next_release_lane(true)
        }
    }

    /// A marker visit can release the member's proof of its actual admitted rows.
    pub(in crate::manager) fn marker_waits_for_distribution(&self) -> bool {
        if !self.unicast_distribution_pending() {
            return false;
        }
        debug_assert!(
            !self.pending_route_batches.is_empty()
                || self.pending_evpn_fanout.is_some()
                || self.distribution_window_open(),
            "marker wait requires a pending route batch, EVPN fanout, or open window"
        );
        self.unicast_release
            .jobs
            .front()
            .is_some_and(|job| matches!(job.phase, Phase::Markers))
    }

    pub(in crate::manager) fn release_delivery_pending(&self) -> bool {
        self.unicast_release.jobs.front().is_some_and(
            |job| matches!(&job.phase, Phase::Walk(walk) if walk.distribution.is_some()),
        )
    }

    // A transition can be dispatched from inside registration or teardown.
    // Only finish inline when the entire walk and its member fanout fit here;
    // a parked group delta may never survive the rest of that caller's work.
    pub(super) fn finish_small_unicast_release(&mut self) {
        if self.validation_walk.is_none() && self.small_unicast_release() {
            while !self.unicast_release.jobs.is_empty() && !self.marker_waits_for_distribution() {
                self.advance_unicast_release();
            }
        }
    }

    fn small_unicast_release(&self) -> bool {
        const LIMIT: usize = 16;
        let small = self.unicast_release.jobs.len() == 1
            && self.unicast_release.rejections.len() <= LIMIT
            && self.outbound_peers.len() <= LIMIT
            // The bounded ID walks below must cover even sparse live tables.
            && self.update_groups.allocated_groups() <= LIMIT
            && (0..LIMIT)
                .filter_map(|gid| self.group_ribs.get(&gid))
                .all(|group| group.table.len() <= LIMIT)
            && self.unicast_prefix_peers.next_epoch <= 32
            && self.deferred_selection_keys.unicast.len() <= LIMIT
            && self.loc_rib.len() <= LIMIT
            && self.ribs.capacity() <= 2 * LIMIT
            && self
                .ribs
                .values()
                .map(crate::adj_rib_in::AdjRibIn::len)
                .sum::<usize>()
                <= LIMIT;
        if !small {
            return false;
        }
        // Held withdrawals can leave much more history than there are current candidates.
        let afi = self.unicast_release.jobs[0].afi;
        let (keys, exhausted) = self
            .next_unicast_release_batch(&mut self.unicast_release_inventory(afi), INVENTORY_STEPS);
        if !exhausted || keys.len() > LIMIT {
            return false;
        }
        let groups = (0..LIMIT).filter_map(|gid| self.group_ribs.get(&gid));
        for group in groups {
            if keys
                .iter()
                .any(|key| !group.small_release_history(key, LIMIT))
            {
                return false;
            }
        }
        for peer in self.release_peer_batch(None, LIMIT) {
            if let Some(routes) = self.policy_filtered_routes.get(&peer) {
                for key in &keys {
                    if let Some(crate::manager::PolicyFilteredBucket::Many(paths)) = routes.get(key)
                        && paths.len() > LIMIT
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub(super) fn invalidate_release_selection(&mut self, affected: &HashSet<Prefix>) {
        self.unicast_release
            .discard_selection(|key| affected.contains(key));
    }

    /// The routes of `source` turn stale, which is not recorded as a change. A
    /// selection spread over several turns can hold a copy of one from before.
    pub(in crate::manager) fn restart_release_selection(&mut self, source: PeerId) {
        if let Some(rib) = self.ribs.get(&source) {
            self.unicast_release
                .discard_selection(|key| rib.iter_prefix(key).next().is_some());
        }
    }

    /// Whether a queued Stage now has a waiter that still owes its routes.
    pub(super) fn held_stage_is_blocked(&self, (afi, safi): (Afi, Safi)) -> bool {
        safi == Safi::Unicast
            && self
                .unicast_release
                .jobs
                .iter()
                .any(|job| job.afi == afi && job.terminal.is_none())
            && self
                .selection_deferral
                .as_ref()
                .and_then(|selection| selection.active.get(&(afi, safi)))
                .is_some_and(|gate| super::SelectionDeferral::selection_blocking_waiters(gate) != 0)
    }

    pub(super) fn cancel_rearmed_release(&mut self, family: (Afi, Safi)) {
        if family.1 == Safi::Unicast {
            self.deferred_selection_keys.cancel_unicast_release(family);
            // Coverage published before a Stage was interrupted remains visible.
            // Keep the read fence and the private cursor open for the next walk.
            self.unicast_release
                .jobs
                .retain(|job| job.afi != family.0 || job.terminal.is_some());
            // Members of one group share a walk of its table.
            let waiting = self.waiting_forced_resyncs(family);
            self.capture_group_admitted_keys_batch_for_send(&waiting);
            while self.wake_forced_resync(family) {}
        }
    }

    /// Clients of `family` with a forced resync that no resync tick will run.
    fn waiting_forced_resyncs(&self, family: (Afi, Safi)) -> Vec<PeerId> {
        self.force_outbound_peers
            .iter()
            .copied()
            .filter(|peer| {
                !self.dirty_peers.contains(peer) && !self.selection_partial_caught_up(*peer)
            })
            .filter(|peer| {
                self.peer_sendable_families
                    .get(peer)
                    .is_some_and(|families| families.contains(&family))
            })
            .collect()
    }

    /// A forced resync that began after its peer's enrollment waited for this
    /// Stage, and so did the peer's selected routes. No resync tick runs for a
    /// peer that is not dirty, and the next release can be as far away as the
    /// end of the hold.
    ///
    /// A group member that becomes dirty needs a record of what it was sent,
    /// which reads the table of its group. One call makes one record. Returns
    /// whether others can be left.
    fn wake_forced_resync(&mut self, family: (Afi, Safi)) -> bool {
        for peer in self.waiting_forced_resyncs(family) {
            let needs_record =
                self.grouped_member_of(peer).is_some() && self.group_capture_fresh(peer);
            self.wake_unicast_release_resync(peer, family);
            if needs_record && self.dirty_peers.contains(&peer) {
                return true;
            }
        }
        false
    }

    pub(super) fn start_unicast_release(
        &mut self,
        transition: SelectionDeferralTransition,
        reason: &'static str,
    ) -> bool {
        let (family, terminal, already_staged) = match transition {
            SelectionDeferralTransition::Stage { family } => (family, None, false),
            SelectionDeferralTransition::Release {
                family,
                release_reason,
                already_staged,
            } => (family, Some(release_reason), already_staged),
        };
        if !matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))
            || !self.selection_convergence_held(family)
        {
            return false;
        }
        let afi = family.0;
        let Some(gate) = self
            .selection_deferral
            .as_mut()
            .and_then(|s| s.active.get_mut(&family))
        else {
            return false;
        };
        if gate.finishing {
            return true;
        }
        if terminal.is_none() {
            tracing::info!(
                ?afi,
                safi = ?family.1,
                reason,
                "RFC 4724 route selection staged while collision-failback convergence remains held"
            );
        }
        gate.finishing = terminal.is_some();
        // Keep recording deferred changes until the older validation walk finishes.
        gate.selection_staged = already_staged || self.validation_walk.is_none();
        if let Some(pos) = self
            .unicast_release
            .jobs
            .iter()
            .position(|job| job.afi == afi)
        {
            if already_staged {
                self.unicast_release.jobs[pos].terminal = terminal;
                self.unicast_release.jobs[pos].reason = reason;
                return true;
            }
            // Timer fallback after a collision Stage walks again from the start.
            self.unicast_release.jobs.remove(pos);
        }
        let phase = if already_staged && !self.owed_release_open(family) {
            self.begin_release_markers(
                afi,
                terminal.expect("only a release consumes a completed Stage"),
                reason,
            );
            Phase::Markers
        } else {
            if !self.unicast_release_partial() {
                self.release_readiness_count = Some(self.loc_rib.total_best_routes());
            }
            let opened = !self.owed_release_open(family);
            self.set_owed_release_open(family, true);
            self.advance_all_route_pages_except_flowspec();
            if opened {
                self.stamp_release_edge(afi);
            }
            self.selection_readiness_checkpoint();
            self.release_conditional_advertisement_family(family);
            Phase::Enroll(None)
        };
        self.unicast_release.jobs.push_back(Release {
            afi,
            terminal,
            reason,
            phase,
        });
        true
    }

    fn begin_release_markers(
        &mut self,
        afi: Afi,
        release_reason: SelectionDeferralReleaseReason,
        reason: &'static str,
    ) {
        self.unicast_release.markers.insert(afi, None);
        if let Some(selection) = self.selection_deferral.as_mut() {
            selection.release((afi, Safi::Unicast), release_reason, &self.metrics);
        }
        self.publish_fib_restart();
        self.update_selection_inventory_index();
        self.unicast_release
            .rejections
            .update_tracking(self.selection_deferral.as_ref());
        let followers = self.eor_followers(&[(afi, Safi::Unicast)]);
        if !followers.is_empty() {
            self.eor.queue_released_markers(&followers);
            self.schedule_release_helper_retirement();
        }
        tracing::info!(?afi, safi = ?Safi::Unicast, reason, "RFC 4724 route-selection deferral released");
    }

    fn enroll_release_batch(&mut self, family: (Afi, Safi), after: &mut Option<PeerId>) -> bool {
        if after.is_none()
            && let Some(selection) = &mut self.selection_deferral
        {
            // A validation walk held the family past the start of this job, so
            // its conditions could not start to settle there.
            let held = selection.selection_deferred(family);
            selection.stage_for_release(family);
            if held {
                self.release_conditional_advertisement_family(family);
            }
        }
        let peers = self.release_peer_batch(*after, PEERS_PER_STEP);
        self.join_release_key_list(&peers, family.0);
        for &peer in &peers {
            self.enroll_release_peer(peer, family);
        }
        *after = peers.last().copied();
        peers.len() < PEERS_PER_STEP
    }

    /// Prefixes of `afi` that a neighbor sent. One that all its neighbors
    /// withdrew, or that left with them, counts until its page: a release
    /// selects for it too.
    fn indexed_prefixes(&self, afi: Afi) -> usize {
        self.unicast_prefix_peers.family_lens[usize::from(afi == Afi::Ipv6)]
    }

    /// No more prefixes of `afi` than this have a route. It is too high only
    /// if some left in the hold and others came from several neighbors.
    pub(in crate::manager) fn most_held_prefixes(&self, afi: Afi) -> usize {
        let index = usize::from(afi == Afi::Ipv6);
        let ribs = self.ribs.values();
        let held = ribs.map(|rib| rib.unicast_prefix_counts()[index]).sum();
        self.indexed_prefixes(afi).min(held)
    }

    /// Room for the best paths of every family that is being released, before
    /// the first of them. The pages of a source can select that one ahead of a
    /// release that has not had a turn yet.
    pub(in crate::manager) fn make_room_for_releases(&mut self) {
        let families = [Afi::Ipv4, Afi::Ipv6].into_iter();
        let released = families.filter(|&afi| self.unicast_release_in_progress(afi));
        let prefixes = released.map(|afi| self.most_held_prefixes(afi)).sum();
        if prefixes == 0 {
            return;
        }
        let readiness = &self.replacement_readiness;
        self.loc_rib.reserve_prefixes(prefixes, &mut || {
            super::super::replacement_readiness_checkpoint(readiness, false);
        });
    }

    /// Clients with an empty record, one with only the common list of the
    /// other family, or one with up to a page of own keys, note what the
    /// release sends them as one bit each in a common key list. Any other
    /// record, and one there is no room for, lists its own keys.
    fn join_release_key_list(&mut self, peers: &[PeerId], afi: Afi) {
        let index = usize::from(afi == Afi::Ipv6);
        let rows = self.indexed_prefixes(afi);
        if rows == 0 {
            return;
        }
        let mut list = self.unicast_release.key_lists[index];
        for &peer in peers {
            // An Add-Path client's rows have path IDs, which no listed key has.
            if self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|families| families.contains(&(afi, Safi::Unicast)))
                && self.add_path_send_max_for_family(peer, (afi, Safi::Unicast)) == 0
            {
                let joined = self.with_summary_recovery_ledger(None, |ledger, _, ready, live| {
                    ledger.join_key_list(peer, Some(afi), rows, list, &mut |force| {
                        crate::manager::checkpoint_with_summary_reader(ready, None, force, live);
                    })
                });
                list = joined.ok().flatten().or(list);
            }
        }
        self.unicast_release.key_lists[index] = list;
        self.refresh_group_recovery_gauges();
    }

    /// Before a page goes out, append its keys to the common list. A key the
    /// list lacks is noted by each client itself: one behind the last page,
    /// or one past the room the list was given.
    fn extend_release_key_list(&mut self, afi: Afi, page: &HashSet<Prefix>) {
        let Some(list) = self.unicast_release.key_lists[usize::from(afi == Afi::Ipv6)] else {
            return;
        };
        let mut keys: Vec<_> = page.iter().map(|&prefix| Key::Unicast(prefix, 0)).collect();
        keys.sort_unstable();
        #[cfg(test)]
        crate::manager::slice_timing::record_work("release_list_keys", keys.len());
        // Once its last client is gone, so is the list.
        self.pending_group_admitted
            .extend_initial_replay_universe(list, keys.into_iter());
    }

    fn enroll_release_peer(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if !self
            .peer_sendable_families
            .get(&peer)
            .is_some_and(|families| families.contains(&family))
        {
            return;
        }
        if self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer) {
            self.wake_unicast_release_resync(peer, family);
            return;
        }
        let owed = OwedFamily::of(family).expect("unicast family is oweable");
        if self.owing_peer_in_scope(peer)
            && self.owing_family_in_scope(peer, owed)
            && !self
                .peer_orf_pending
                .get(&peer)
                .is_some_and(|held| held.contains(&family))
        {
            self.restart_marker_walk(peer, family);
            self.owe_whole_family(peer, owed);
        }
    }

    pub(in crate::manager) fn advance_unicast_release(&mut self) {
        self.unicast_release.rejections.retire_index(PEERS_PER_STEP);
        let Some(mut job) = self.unicast_release.jobs.pop_front() else {
            if self.release_helper_retirement_pending() {
                self.advance_release_helper_retirement();
            }
            if let Some(peers) = self
                .unicast_release
                .peers
                .as_mut()
                .filter(|_| self.unicast_release.retiring_peers)
            {
                for _ in 0..PEERS_PER_STEP {
                    if peers.pop_first().is_none() {
                        self.unicast_release.peers = None;
                        self.unicast_release.retiring_peers = false;
                        break;
                    }
                }
            }
            if let Some((index, peer)) = self.runnable_held_policy_page() {
                self.recover_selected_release(index, peer);
            }
            return;
        };
        let family = (job.afi, Safi::Unicast);
        if let Phase::Enroll(after) = &mut job.phase {
            if !self.enroll_release_batch(family, after) {
                self.unicast_release.jobs.push_back(job);
                return;
            }
            self.make_room_for_releases();
            job.phase = Phase::Walk(Box::new(Walk {
                inventory: self.unicast_release_inventory(job.afi),
                exhausted: false,
                keys: VecDeque::new(),
                retry: None,
                selection: None,
                discards: 0,
                distribution: None,
                rejection_retirement: None,
                covered: HashSet::new(),
            }));
        }
        if let Phase::Walk(walk) = &mut job.phase {
            let complete = self.poll_unicast_walk(job.afi, walk);
            if !complete && walk.distribution.is_some() {
                self.unicast_release.jobs.push_front(job);
                return;
            }
            // No tick runs a waiting resync before it is woken. The walk stays
            // complete while more turns wake the others.
            if !complete || (job.terminal.is_none() && self.wake_forced_resync(family)) {
                self.unicast_release.jobs.push_back(job);
                return;
            }
            let readiness = &self.replacement_readiness;
            self.deferred_selection_keys
                .complete_family_release(family, &mut || {
                    super::super::replacement_readiness_checkpoint(readiness, false);
                });
            if let Some(reason) = job.terminal {
                self.begin_release_markers(job.afi, reason, job.reason);
                job.phase = Phase::Markers;
            }
            let closed = self.owed_release_open(family);
            self.set_owed_release_open(family, false);
            // Clients that connected during the walk wait for the resync tick.
            self.outbound_latch_released.notify_one();
            if ![Afi::Ipv4, Afi::Ipv6]
                .into_iter()
                .any(|afi| self.unicast_release_in_progress(afi))
            {
                self.release_readiness_count = None;
            }
            self.selection_readiness_checkpoint();
            self.publish_unicast_selection_counts();
            self.advance_all_route_pages_except_flowspec();
            if closed {
                self.stamp_release_edge(job.afi);
            }
            if job.terminal.is_none() {
                return;
            }
        }
        // A window can still owe a shared withdrawal filtered by each member's proof.
        if self.unicast_distribution_pending() {
            self.unicast_release.jobs.push_front(job);
            return;
        }
        let after = self.unicast_release.markers[&job.afi];
        let peers = self.release_peer_batch(after, PEERS_PER_STEP);
        for &peer in &peers {
            self.unicast_release.markers.insert(job.afi, Some(peer));
            self.finish_unicast_release_peer(peer, family);
        }
        if peers.len() == PEERS_PER_STEP {
            self.unicast_release.jobs.push_back(job);
        } else {
            self.unicast_release.markers.remove(&job.afi);
            self.retire_release_peers_if_idle();
            self.schedule_release_helper_retirement();
        }
    }

    fn poll_unicast_walk(&mut self, afi: Afi, walk: &mut Walk) -> bool {
        if walk.distribution.is_none() {
            let slots =
                registration_page_rows() - walk.keys.len() - usize::from(walk.retry.is_some());
            if slots > 0 && !walk.exhausted {
                let (keys, exhausted) = self
                    .next_unicast_release_batch(&mut walk.inventory, slots.min(INVENTORY_STEPS));
                walk.exhausted = exhausted;
                walk.keys.extend(keys);
            }
            walk.keys.extend(walk.retry.take());
            let mut committed = false;
            let mut removed_best = false;
            let mut budget = SELECTION_STEPS;
            #[cfg(test)]
            let mut charged = 0;
            while budget > 0
                && walk.covered.len() < registration_page_rows()
                && let Some(&key) = walk.keys.front()
            {
                let selection = walk
                    .selection
                    .get_or_insert_with(|| ReleaseSelection::new(key));
                // Once the walk has spent its restarts, finish this key against live inputs.
                let available = if walk.discards >= MAX_REARMS {
                    usize::MAX
                } else {
                    budget
                };
                let mut remaining = available;
                let result = self.poll_release_selection(selection, &mut remaining);
                let steps = available - remaining;
                #[cfg(test)]
                {
                    charged += steps;
                }
                let Poll::Ready(withdrawn) = result else {
                    break;
                };
                if steps > budget {
                    self.note_paced_fallback(
                        PacedJob::ReleaseSelection,
                        PacedFallbackCause::Lag,
                        None,
                    );
                }
                budget = budget.saturating_sub(steps);
                removed_best |= withdrawn;
                committed = true;
                walk.keys.pop_front();
                walk.selection = None;
                walk.covered.insert(key);
            }
            #[cfg(test)]
            tests::note_poll_steps(charged);
            if committed {
                self.advance_all_route_pages_except_flowspec();
            }
            // Inventory and selection have independent work budgets. Fill an ordinary
            // outbound envelope across polls; only prefix identities survive these seams.
            // An overflowed family can owe a withdrawal that only its frozen
            // Loc-RIB row identified. Hand it to the fenced batch before a
            // waiter re-arm or timer can restart this walk.
            let flush_withdrawals = removed_best
                && self
                    .deferred_selection_keys
                    .overflowed_families
                    .contains(&(afi, Safi::Unicast));
            if flush_withdrawals
                || walk.covered.len() == registration_page_rows()
                || (!walk.covered.is_empty()
                    && walk.exhausted
                    && (walk.keys.is_empty() || walk.selection.is_some()))
            {
                let page = std::mem::take(&mut walk.covered);
                self.extend_release_key_list(afi, &page);
                walk.distribution = Some(ReleaseDistribution::new(afi, page));
            }
        }
        if let Some(pass) = &mut walk.distribution {
            if walk.rejection_retirement.is_none() {
                self.selection_release_staging = Some(HashSet::new());
                let done = self.poll_unicast_release_distribution(pass, false);
                debug_assert!(
                    self.selection_release_staging
                        .as_ref()
                        .is_some_and(HashSet::is_empty)
                );
                self.selection_release_staging = None;
                if !done {
                    return false;
                }
                walk.rejection_retirement = self.release_rejections_for_batch(&pass.prefixes);
            }
            if let Some(retirement) = &mut walk.rejection_retirement
                && !self.retire_release_rejections(retirement, SELECTION_STEPS)
            {
                // Keep the delivery fence through rejection cleanup. A new source
                // must never race the liveness proof for this withdrawal.
                return false;
            }
            walk.rejection_retirement = None;
            walk.covered = std::mem::take(&mut pass.prefixes);
            walk.distribution = None;
            for key in walk.covered.drain() {
                self.retire_unicast_release_key(key);
            }
        }
        walk.exhausted && walk.keys.is_empty()
    }
}

#[cfg(test)]
mod tests;
