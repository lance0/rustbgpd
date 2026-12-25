//! Build a cold registration's unicast table privately, one actor turn at a time.

mod pcb;
#[cfg(test)]
pub(super) use pcb::RANK_DISCARDS_BEFORE_FORCED;

use super::intake::operation;
use std::collections::{BTreeSet, HashSet, VecDeque};

use rustbgpd_policy::{PolicyChain, PolicyHitCounters};
use smallvec::{SmallVec, smallvec};
use tokio::sync::mpsc;

use super::distribution::ExportMemo;
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::update_groups::{
    GroupRibOut, OptionalGroupRetirement, OptionalInventoryRetirement, RejectedBatchedInventory,
    ReloadComparison,
};
use super::{OutboundRouteUpdate, PeerId, RibManager};
use crate::loc_rib::{RegistrationScanStatus, registration_page_rows};
use crate::update::{DatasetSwap, RibUpdate};

/// Build turns in one attempt on which a build that keeps something waiting
/// may find its repair log more than half full. A claimed build with a
/// session end retained behind it then takes the actor's turns. A founder's
/// build whose slot another policy destination waits for gives the slot up,
/// as it does on overflow, and holds no input. The count is cumulative over
/// the attempt, because a steady feed of messages near two chunks holds the
/// log at half and dips under it every few turns. Separate bursts within one
/// attempt therefore add up. A larger budget lets a longer burst from
/// another peer pass without holding the other peers' input for the rest of
/// the build or discarding the founder's pages (an UPDATE of 16,378 routes,
/// 16 chunks, keeps the log past half for 13 turns; four of them back to back
/// fit the budget, five spend it). An Extended Message can withdraw enough
/// distinct prefixes for 22 chunks, which keeps the log past half for longer;
/// that shape is not measured. A smaller one replays the session end or
/// the waiting command sooner under input that does not stop.
pub(super) const BEHIND_TURNS_BEFORE_SEAL: u16 = 64;

/// Leave room for several peers finishing GR during a single-best build.
/// Per-client ranking can fall behind on ordinary ingest, so retry it once.
const SINGLE_BEST_OVERFLOW_RESTARTS: u8 = 3;
const PCB_OVERFLOW_RESTARTS: u8 = 1;

#[cfg(any(test, feature = "bench-internals"))]
thread_local! {
    static RELOAD_BUILD_PAGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Private destination pages that accepted authoritative reloads staged on
/// this thread. A synchronous reload stages none.
#[cfg(any(test, feature = "bench-internals"))]
#[must_use]
pub fn authoritative_reload_build_pages() -> usize {
    RELOAD_BUILD_PAGES.with(std::cell::Cell::get)
}

struct Waiter {
    session_id: u64,
    sender: mpsc::Sender<OutboundRouteUpdate>,
}

pub(super) struct FirstGroupBuild {
    pub(super) gid: usize,
    pub(super) peer: PeerId,
    phase: FirstGroupPhase,
    writer: Option<Box<RibUpdate>>,
    // An accepted reload retains ownership even if its acknowledgement closes.
    reload: Option<Box<ReloadSource>>,
    /// The shared move from the reload's old table to this one.
    pub(super) comparison: Option<Box<ReloadComparison>>,
    // The FIFO head needs a different cold table. The founder retains this
    // one until publication or the last physical retirement page.
    other_destination_waits: bool,
    // Optional prepare belongs to the exact source cohort and session that asked.
    prepare_source: Option<(usize, Waiter)>,
    // Turns behind a waiter, or with repairs after discovery for a lone
    // per-client founder. A new waiter never inherits the latter count.
    behind_turns: u16,
    policy: Option<Box<FirstGroupPolicy>>,
    pcb: Option<Box<pcb::FirstGroupPcb>>,
    table: GroupRibOut,
    /// A canceled per-client-best reload table while its pages retire.
    retiring: Option<Box<OptionalGroupRetirement>>,
    // Shares modified attributes across pages, as one synchronous build does.
    memo: ExportMemo,
}

/// Lives from acceptance to the terminal reply, even when the build must retire
/// before fallback. The destination leaves the scan slot only on the commit turn.
pub(super) struct AuthoritativeReload {
    pub(super) started: tokio::time::Instant,
    pub(super) summary: Option<super::replacement_summaries::SummaryProjection>,
    destination: Option<Box<FirstGroupBuild>>,
    // Sorted by peer. Only originally ready members can anchor the build.
    sessions: Vec<ReloadSession>,
}

struct ReloadSession {
    peer: PeerId,
    registration: Waiter,
    role: ReloadRole,
}

#[derive(PartialEq, Eq)]
enum ReloadRole {
    Ready,
    Lagging,
    Joining,
}

struct ReloadSource {
    gid: usize,
    vrp: Option<std::sync::Weak<rustbgpd_rpki::VrpTable>>,
    aspa: Option<std::sync::Weak<rustbgpd_rpki::AspaTable>>,
    /// Overflow restarts spent and whether this retirement restarts the scan.
    restarts: u8,
    restarting: bool,
}

pub(super) fn page_memo(memo: &mut ExportMemo) -> &mut ExportMemo {
    // Keep common modified attributes shared across discovery and repair.
    // Each single-best page can add at most one source and one outcome per
    // key. Policies with prefix-specific terms can yield multiple outcomes per
    // source. Resetting above one page of sources or two pages of outcomes
    // bounds retention, the per-route outcome scan and the drop at three
    // pages. A per-client-best poll adds at most one of each per candidate
    // unit it spends.
    if memo.len() > registration_page_rows() || memo.outcomes() > 2 * registration_page_rows() {
        *memo = ExportMemo::default();
    }
    memo
}

fn same_snapshot<T>(
    start: Option<&std::sync::Weak<T>>,
    current: Option<&std::sync::Arc<T>>,
) -> bool {
    match (start, current) {
        (Some(start), Some(current)) => {
            std::ptr::eq(start.as_ptr(), std::sync::Arc::as_ptr(current))
        }
        (None, None) => true,
        _ => false,
    }
}

fn authoritative_replacements(
    command: &RibUpdate,
) -> &[crate::update::PeerExportPolicyReplacement] {
    match command {
        RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. }
        | RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => replacements,
        _ => unreachable!("accepted authoritative replacement"),
    }
}

/// Per-policy state is proportional to chain size and the existing repair
/// limit. The table and denied-prefix sidecar already identify evaluated rows.
struct FirstGroupPolicy {
    datasets: Vec<u64>,
    superseded: Option<PolicyHitCounters>,
    retiring: VecDeque<Option<crate::route::Route>>,
}

impl FirstGroupPolicy {
    fn start(chain: &PolicyChain, loc_rib: &mut crate::loc_rib::LocRib) -> Box<Self> {
        // Per-client best evaluates more than the winner, so its repairs
        // count again, as the same UPDATE would after a one-turn reload.
        if !loc_rib.tracks_registration_candidates() {
            loc_rib.track_displaced_registration_winners();
        }
        Box::new(Self {
            datasets: chain
                .compiled()
                .referenced_datasets()
                .map(|slot| slot.handle.pin().generation)
                .collect(),
            superseded: None,
            retiring: VecDeque::new(),
        })
    }

    fn prepare_page(
        &mut self,
        table: &GroupRibOut,
        page: &mut crate::loc_rib::RegistrationPage,
    ) -> bool {
        let chain = table.export_chain.as_ref().expect("private policy build");
        if page.repairs == 0 {
            // A bucket rewind or an earlier repair can rediscover an
            // already-staged prefix without a corresponding displaced input.
            page.keys
                .retain(|prefix| !table.first_group_policy_evaluated(prefix));
        } else {
            let mut memo = super::distribution::ExportMemo::default();
            for old in &page.displaced {
                if table.first_group_policy_evaluated(&old.prefix) {
                    let hits = self
                        .superseded
                        .get_or_insert_with(|| PolicyHitCounters::for_chain(chain.compiled()));
                    if !RibManager::count_displaced_first_group_winner(old, chain, hits, &mut memo)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn datasets_current(&self, chain: &PolicyChain) -> bool {
        chain
            .compiled()
            .referenced_datasets()
            .map(|slot| slot.handle.pin().generation)
            .eq(self.datasets.iter().copied())
    }

    fn finish(&self, chain: &mut PolicyChain) -> bool {
        // Generation numbers are monotonic, so this also detects a swap
        // during a page or between an original and its inverse evaluation.
        // Two surviving errors can have different diagnoses. Only the
        // authoritative traversal determines which becomes last_error.
        chain.hit_counters().eval_errors() <= 1
            && self.datasets_current(chain)
            && self
                .superseded
                .as_ref()
                .is_none_or(|hits| chain.exclude_staged_evaluations(hits))
    }
}

impl FirstGroupBuild {
    /// A joining member has no published table yet. Its scan already
    /// repairs changes from live input. A writer or a different destination
    /// waiting for this slot must keep its original admission order.
    pub(super) fn allows_overtake(&self) -> bool {
        matches!(self.phase, FirstGroupPhase::Scanning(Some(_)))
            && self.pcb.is_none()
            && self.writer.is_none()
            && !self.other_destination_waits
    }

    pub(super) fn paced_job(&self) -> PacedJob {
        if self.reload.is_some() {
            PacedJob::ReloadBuild
        } else if self.pcb.is_some() {
            PacedJob::PerClientBestBuild
        } else {
            PacedJob::FirstGroupBuild
        }
    }

    pub(super) fn founded_by(&self, peer: PeerId, record: &super::LiveSessionRecord) -> bool {
        self.peer == peer
            && matches!(&self.phase, FirstGroupPhase::Scanning(Some(waiter))
            if waiter.session_id == record.session_id && waiter.sender.same_channel(&record.outbound_tx))
    }

    fn behind(&self, loc: &crate::loc_rib::LocRib, waiting_for_slot: bool) -> bool {
        // Two crowded prefixes can keep changing each other while neither
        // invalidates the active rank or fills the log.
        loc.registration_scan_behind()
            || (waiting_for_slot
                && loc.registration_discovery_finished()
                && loc.registration_scan_status() != RegistrationScanStatus::Ready)
            || self.pcb.as_ref().is_some_and(|pcb| pcb.active_changed(loc))
    }

    fn stop_scan(&mut self, loc_rib: &mut crate::loc_rib::LocRib) {
        self.memo = ExportMemo::default();
        let displaced = loc_rib.stop_registration_scan();
        if let Some(policy) = &mut self.policy {
            policy.retiring = displaced;
        }
    }
}

/// Owns the build slot until every detached preparation allocation is released.
#[derive(Default)]
pub(super) struct OptionalDestinationRetirement {
    inventories: SmallVec<[OptionalInventoryRetirement; 1]>,
    /// Empty for inventory alone. A source retires alone; a single batch
    /// can leave several unused destinations, all sharing one page budget.
    pub(super) detached: SmallVec<[DetachedDestination; 1]>,
}

pub(super) struct DetachedDestination {
    pub(super) gid: usize,
    group: OptionalGroupRetirement,
    pub(super) interned_policy: Option<rustbgpd_policy::PolicyChain>,
    withdrawn: BTreeSet<super::ExemptKey>,
    /// The old source of a committed policy transition. A later policy
    /// command waits until its remaining pages release the slot.
    transition_source: bool,
    /// The batch that emptied this source, even if a later operation finishes it.
    source_batch: Option<u64>,
}

enum FirstGroupPhase {
    // A policy claim can share a healthy scan. Keep the founding session
    // available if the claimant loses its authority before publication.
    Scanning(Option<Waiter>),
    Retiring,
}

impl RibManager {
    pub(super) fn start_first_group(
        &mut self,
        peer: PeerId,
        gid: usize,
        session_id: u64,
        sender: mpsc::Sender<OutboundRouteUpdate>,
    ) {
        let table = self.first_group_table(peer, gid);
        let job = self.open_first_group_scan(peer, gid, table);
        job.phase = FirstGroupPhase::Scanning(Some(Waiter { session_id, sender }));
    }

    fn open_first_group_scan(
        &mut self,
        peer: PeerId,
        gid: usize,
        table: GroupRibOut,
    ) -> &mut FirstGroupBuild {
        debug_assert!(self.first_group_slot_available());
        self.loc_rib.start_registration_scan();
        let pcb = table.per_client_best.then(|| {
            self.loc_rib.track_registration_candidates();
            Box::default()
        });
        let policy = table
            .export_chain
            .as_ref()
            .map(|chain| FirstGroupPolicy::start(chain, &mut self.loc_rib));
        self.first_group_build.insert(Box::new(FirstGroupBuild {
            gid,
            peer,
            phase: FirstGroupPhase::Scanning(None),
            writer: None,
            reload: None,
            comparison: None,
            other_destination_waits: false,
            prepare_source: None,
            behind_turns: 0,
            table,
            policy,
            pcb,
            retiring: None,
            memo: ExportMemo::default(),
        }))
    }

    pub(super) fn accept_authoritative_replacement(&mut self, command: RibUpdate) {
        let accepted = tokio::time::Instant::now();
        let replacements = authoritative_replacements(&command);
        #[cfg(test)]
        let threshold = self.first_group_build_min_routes;
        #[cfg(not(test))]
        let threshold = super::INITIAL_DUMP_DEFER_MIN_ROUTES;
        // Waiting for a stale prepared table to retire is still pre-acceptance:
        // replay rechecks a closed forward reply and skips the batch before
        // installing a reload build or any candidate policy.
        if self.loc_rib.len() >= threshold
            && self.pending_clean_policy_transition.is_none()
            && !self.unicast_release_partial()
            && self.first_group_slot_available_ignoring_prepared()
            && let Some(prepared) = self.completed_memberless_optional()
            && self.reload_build_pair(replacements, false).is_some()
        {
            self.prepared_clean_batch = None;
            self.retire_memberless_destination(prepared, None);
            self.first_group_deferred_intents.push_front(command);
            return;
        }
        if self.loc_rib.len() >= threshold
            && self.pending_clean_policy_transition.is_none()
            && !self.unicast_release_partial()
            && self.first_group_slot_available()
            && let Some((source, gid, exemplar)) = self.reload_build_pair(replacements, false)
        {
            let mut sessions: Vec<_> = replacements
                .iter()
                .filter(|r| {
                    !self.outbound_prefix_limits.contains_key(&r.peer)
                        && !self.is_member_reconcile(r.peer)
                })
                .filter_map(|r| {
                    let peer = r.peer;
                    Some(ReloadSession {
                        peer,
                        registration: Waiter {
                            session_id: *self.outbound_session_ids.get(&peer)?,
                            sender: self.outbound_peers.get(&peer)?.clone(),
                        },
                        role: if self.is_initial_member_replay(r.peer) {
                            ReloadRole::Joining
                        } else if self.policy_member_lagging(r.peer) {
                            ReloadRole::Lagging
                        } else {
                            ReloadRole::Ready
                        },
                    })
                })
                .collect();
            sessions.sort_unstable_by_key(|session| session.peer);
            self.authoritative_reload = Some(Box::new(AuthoritativeReload {
                started: accepted,
                summary: None,
                destination: None,
                sessions,
            }));
            self.capture_reload_summaries(replacements.iter().map(|r| r.peer), gid);
            let first = &replacements[exemplar];
            let table = self.reload_group_table(source, first.export_policy.as_ref());
            let comparison =
                self.begin_reload_comparison(source, replacements.iter().map(|r| r.peer));
            let source = Box::new(ReloadSource {
                gid: source,
                vrp: self.vrp_table.as_ref().map(std::sync::Arc::downgrade),
                aspa: self.aspa_table.as_ref().map(std::sync::Arc::downgrade),
                restarts: 0,
                restarting: false,
            });
            let job = self.open_first_group_scan(first.peer, gid, table);
            job.writer = Some(Box::new(command));
            job.reload = Some(source);
            job.comparison = comparison;
            // The staging kernel ranks whole prefixes under the reload policy;
            // the founder's candidate pager cannot evaluate one.
            job.pcb = None;
        } else {
            // Preserve the reason at admission. Only the terminal planner
            // knows whether this batch will actually build a missing table.
            let fallback = (self.loc_rib.len() >= threshold).then(|| {
                if self.pending_clean_policy_transition.is_some() {
                    PacedFallbackCause::CleanTransition
                } else if self.unicast_release_partial() {
                    PacedFallbackCause::SelectionRelease
                } else if !self.first_group_slot_available() {
                    PacedFallbackCause::SlotBusy
                } else {
                    PacedFallbackCause::IneligibleShape
                }
            });
            self.finish_authoritative_replacement(command, fallback);
        }
    }

    pub(super) fn accepted_reload_build(&self) -> bool {
        self.authoritative_reload.is_some()
    }

    /// `destination` is supplied only by a commit that can hand failed
    /// deliveries back before moving them, never by the exemplar search.
    pub(super) fn reload_session_member(&self, peer: PeerId, destination: Option<usize>) -> bool {
        let Some(reload) = &self.authoritative_reload else {
            return true;
        };
        let Ok(i) = reload.sessions.binary_search_by_key(&peer, |s| s.peer) else {
            return false;
        };
        let session = &reload.sessions[i];
        if session.role == ReloadRole::Joining {
            // Only the paged commit can retire the emptied source in pages.
            // Finishing the replay is not sufficient if OLD is still partial
            // or the session owes a marker, a refresh or individual changes.
            let Some(gid) = destination else {
                return false;
            };
            if reload.destination.as_ref().is_none_or(|job| job.gid != gid)
                || self.retain_initial_group_admitted(peer)
                || self.eor.owes_peer(peer)
                || self.pending_refresh.contains_key(&peer)
                || self.owing(peer).is_some()
                || self.peer_unexportable.contains_key(&peer)
                || self.force_outbound_peers.contains(&peer)
            {
                return false;
            }
        }
        let waiter = &session.registration;
        self.outbound_session_ids.get(&peer) == Some(&waiter.session_id)
            && self
                .outbound_peers
                .get(&peer)
                .is_some_and(|sender| sender.same_channel(&waiter.sender))
    }

    /// Whether `peer` was still in its initial replay when the reload began.
    pub(super) fn reload_joining(&self, peer: PeerId) -> bool {
        self.authoritative_reload.as_ref().is_some_and(|reload| {
            reload
                .sessions
                .binary_search_by_key(&peer, |s| s.peer)
                .is_ok_and(|i| reload.sessions[i].role == ReloadRole::Joining)
        })
    }

    fn reload_source_is_current(&mut self, job: &FirstGroupBuild, source: &ReloadSource) -> bool {
        // Pages use the group's inputs, not the original exemplar's session.
        // Re-pair with a surviving member; the FIFO then processes any
        // queued departure (including its withdrawals) against the new table.
        // A completed join must not qualify a move on its own while the
        // original member is dirty but has not started recovery yet.
        let completed_join = self.authoritative_reload.as_ref().is_some_and(|reload| {
            reload
                .sessions
                .iter()
                .any(|s| s.role == ReloadRole::Joining && !self.is_initial_member_replay(s.peer))
        });
        same_snapshot(source.vrp.as_ref(), self.vrp_table.as_ref())
            && same_snapshot(source.aspa.as_ref(), self.aspa_table.as_ref())
            && self
                .reload_build_pair(
                    authoritative_replacements(job.writer.as_deref().expect("accepted reload")),
                    completed_join,
                )
                .is_some_and(|(old, new, _)| (old, new) == (source.gid, job.gid))
    }

    /// Whether a restarted scan still has the old table and a client to move
    /// from it. One in a paced reconcile or a release can be ready again by
    /// the commit, which checks everything.
    fn reload_source_remains(&self, job: &FirstGroupBuild, source: &ReloadSource) -> bool {
        let writer = job.writer.as_deref().expect("accepted reload");
        self.group_ribs.contains_key(&source.gid)
            && authoritative_replacements(writer).iter().any(|r| {
                self.grouped_member_of(r.peer) == Some(source.gid)
                    && !self.outbound_prefix_limits.contains_key(&r.peer)
                    && !self.outbound_channel_gone(r.peer)
                    && self.reload_session_member(r.peer, None)
            })
    }

    pub(super) fn reload_destination_ready(&self) -> bool {
        self.authoritative_reload
            .as_ref()
            .is_some_and(|reload| reload.destination.is_some())
    }

    /// A last original mover can still fail the exact-export or writer
    /// reservation after re-pairing. Drop the joins' unsent permits before
    /// membership changes; the usual handback then keeps OLD authoritative.
    pub(super) fn release_unanchored_joins<T>(
        &self,
        prepared: &mut std::collections::HashMap<PeerId, T>,
    ) -> usize {
        let reload = self.authoritative_reload.as_ref().expect("paged commit");
        for s in &reload.sessions {
            if s.role == ReloadRole::Ready && prepared.contains_key(&s.peer) {
                return 0;
            }
            self.replacement_checkpoint(false);
        }
        let before = prepared.len();
        for s in &reload.sessions {
            self.replacement_checkpoint(false);
            if s.role == ReloadRole::Joining && prepared.remove(&s.peer).is_some() {
                self.note_paced_fallback(
                    PacedJob::AuthoritativeCohort,
                    PacedFallbackCause::SourceChanged,
                    s.peer,
                );
            }
        }
        before - prepared.len()
    }

    pub(super) fn take_authoritative_destination(
        &mut self,
        gid: usize,
    ) -> Option<(GroupRibOut, Option<Box<ReloadComparison>>)> {
        self.authoritative_reload
            .as_mut()?
            .destination
            .take_if(|job| job.gid == gid)
            .map(|job| (job.table, job.comparison))
    }

    pub(super) fn registration_waits_for_first_group(&self, peer: PeerId) -> bool {
        self.first_group_build.as_ref().is_some_and(|job| {
            job.peer == peer
                || (!self.outbound_peers.contains_key(&peer)
                    && self.pending_registration_matches_group(
                        peer,
                        job.gid,
                        job.table.export_chain.as_ref(),
                    ))
        })
    }

    #[cfg(test)]
    pub(super) fn first_group_targets(&self, gid: usize) -> bool {
        self.first_group_build
            .as_ref()
            .is_some_and(|job| job.gid == gid)
    }

    pub(super) fn policy_build_slot_occupied(&self, destination: usize) -> bool {
        self.first_group_build.is_some()
            || self.optional_destination_retirement_active()
            || self
                .paced_policy_destination
                .is_some_and(|gid| gid != destination)
    }

    pub(super) fn first_group_pending_writer(&self) -> Option<&RibUpdate> {
        match &self.first_group_build {
            Some(job) if !job.other_destination_waits && job.writer.is_some() => {
                job.writer.as_deref()
            }
            Some(job) if job.other_destination_waits => self.first_group_deferred_intents.front(),
            _ => self.held_for_denial_records(),
        }
    }

    /// The first retained command, if the build slot does not keep it and it
    /// waits for records of denied paths. Route input and reads pass it, and
    /// what must follow it is retained too.
    pub(super) fn held_for_denial_records(&self) -> Option<&RibUpdate> {
        let slot = self.first_group_build.as_ref();
        if self.awaited_denials.is_empty()
            || slot.is_some_and(|job| job.writer.is_some() || job.other_destination_waits)
        {
            return None;
        }
        self.first_group_deferred_intents.front()
    }

    /// The clients that `update` gives another policy while they lack part of
    /// their records. A rollback names clients that never moved, too.
    pub(super) fn clients_lacking_denials(&self, update: &RibUpdate) -> HashSet<PeerId> {
        let replacements = match operation(update) {
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } if !reply.is_closed() => replacements,
            RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. } => {
                replacements
            }
            _ => return HashSet::new(),
        };
        if !self.denial_records_runnable() {
            return HashSet::new();
        }
        let pending = self.pending_denial_clients();
        let moving = replacements.iter().filter(|replacement| {
            #[cfg(test)]
            super::slice_timing::record_work("awaited_client_checks", 1);
            pending.contains(&replacement.peer)
                && self.export_chains.get(&replacement.peer) != Some(&replacement.export_policy)
        });
        moving.map(|replacement| replacement.peer).collect()
    }

    fn writer_needs_group(&mut self, update: &RibUpdate, gid: usize) -> bool {
        if let RibUpdate::PrepareExportPolicyDestination {
            peer,
            export_policy,
            reply,
            ..
        } = operation(update)
        {
            return !reply.is_closed()
                && export_policy.is_none()
                && self
                    .clean_policy_transition_destination(*peer, None)
                    .is_some_and(|(_, destination)| destination == gid);
        }
        self.mutation_targets_first_group(update, gid)
    }

    /// Reserve the original command, including its reply, before changing an
    /// installed policy, membership, session projection or route-page version.
    pub(super) fn first_group_writer_claim(&mut self, update: &RibUpdate) -> bool {
        self.first_group_build
            .as_ref()
            .filter(|job| job.pcb.is_none())
            .map(|job| job.gid)
            .is_some_and(|gid| self.writer_needs_group(update, gid))
    }

    pub(super) fn reserve_other_policy_destination(&mut self, update: &RibUpdate) -> bool {
        let Some(held) = self
            .first_group_build
            .as_ref()
            .map(|job| job.gid)
            .or(self.paced_policy_destination)
        else {
            return false;
        };
        let needs_slot = match operation(update) {
            // Detaching a published founder needs the same retirement slot
            // as a discarded destination. Finish a competing build first.
            RibUpdate::ReevaluatePeerExportPolicies { swaps, .. } => {
                self.first_group_build.is_some()
                    && self
                        .dataset_destinations()
                        .any(|gid| self.dataset_table_affected(gid, swaps.as_deref()))
            }
            _ => self.policy_needs_other_build_slot(update, held),
        };
        if !needs_slot {
            return false;
        }
        if let Some(job) = self.first_group_build.as_mut() {
            debug_assert!(job.writer.is_none() && !job.other_destination_waits);
            job.other_destination_waits = true;
        } else if self.prestaging_destination(held) {
            // The walk reads the table this command displaces.
            self.discard_prepared_export_destination();
        } else if self.prepared_destination != Some(held) && self.keep_for_waiting_founder(held) {
            // Another cohort finished replay between reservation and publication.
            // As for other_destination_waits, leave the table with its founder
            // and replay the original command first. With the slot released and
            // no new build before replay, it cannot wait on this table again.
            self.paced_policy_destination = None;
        } else if !self.retire_prepared_first_group(held) {
            return false;
        }
        true
    }

    pub(super) fn reserve_first_group_writer(&mut self, update: RibUpdate) {
        let prepare_source = match operation(&update) {
            RibUpdate::PrepareExportPolicyDestination { peer, .. } => self
                .grouped_member_of(*peer)
                .zip(self.outbound_session_ids.get(peer))
                .zip(self.outbound_peers.get(peer))
                .map(|((gid, &session_id), sender)| {
                    (
                        gid,
                        Waiter {
                            session_id,
                            sender: sender.clone(),
                        },
                    )
                }),
            _ => None,
        };
        let job = self
            .first_group_build
            .as_mut()
            .expect("checked private owner");
        assert!(
            job.writer.is_none(),
            "overlapping writer passed primary admission"
        );
        job.writer = Some(Box::new(update));
        job.prepare_source = prepare_source;
    }

    /// A staged destination owns a private table and the Loc-RIB discovery
    /// cursor only while it builds one. A Borrowed walk against an occupied
    /// destination derives its proof from the incumbents' maintained table
    /// and logs: it starts no discovery scan, so a cold first-member build
    /// or a reload build can run beside it. An inventory-only retirement
    /// still holds the slot: it clears the first-group commit frontier when
    /// it drains and orders intake behind it.
    fn destination_prestage_holds_build_slot(&self) -> bool {
        self.pending_destination_prestage
            .as_ref()
            .is_some_and(|prestage| prestage.owned_destination().is_some())
    }

    pub(super) fn first_group_slot_available_ignoring_prepared(&self) -> bool {
        self.first_group_build.is_none()
            && self.paced_policy_destination.is_none()
            && !self.destination_prestage_holds_build_slot()
            && !self.optional_destination_retirement_active()
    }

    pub(super) fn first_group_slot_available(&self) -> bool {
        self.first_group_slot_available_ignoring_prepared()
            && self.completed_memberless_optional().is_none()
    }

    pub(super) fn completed_memberless_optional(&self) -> Option<usize> {
        self.prepared_destination.filter(|gid| {
            self.group_ribs
                .get(gid)
                .is_some_and(|group| group.members.is_empty())
        })
    }

    pub(super) fn settle_prepared_clean_batch(&mut self, batch: std::num::NonZeroU64) {
        if self
            .prepared_clean_batch
            .take_if(|owner| *owner == batch)
            .is_some()
        {
            if let Some(gid) = self.completed_memberless_optional() {
                self.retire_memberless_destination(gid, None);
            } else {
                self.retire_borrowed_destination_inventory();
            }
        }
    }

    /// An acknowledged Prepare is an optimization with no caller lifetime
    /// attached. A concrete cold waiter can reclaim its slot. A later policy
    /// transaction will use its ordinary authoritative preparation.
    pub(super) fn claim_registration_slot(&mut self, gid: Option<usize>) -> bool {
        if self.first_group_slot_available() {
            return true;
        }
        if let Some(prepared) = self.completed_memberless_optional()
            && Some(prepared) != gid
            && !self.destination_prestage_holds_build_slot()
            && self.first_group_build.is_none()
            && !self.optional_destination_retirement_active()
        {
            self.retire_memberless_destination(prepared, None);
        }
        false
    }

    pub(super) fn optional_destination_retirement_active(&self) -> bool {
        self.optional_destination_retirement.is_some()
    }

    /// Record the actual old group disposition. A live partial source remains
    /// usable. A detached source carries its batch to its last physical page.
    pub(super) fn record_policy_source_disposition(
        &self,
        batch_id: u64,
        source_group: usize,
        destination_group: usize,
        members: usize,
    ) {
        let remaining = self.group_ribs.get(&source_group).map(|g| g.members.len());
        let mode = if remaining.is_some() {
            "retained"
        } else if self
            .optional_destination_retirement
            .as_ref()
            .and_then(|owner| owner.detached.last())
            .is_some_and(|d| d.gid == source_group && d.source_batch == Some(batch_id))
        {
            "paged"
        } else {
            "synchronous"
        };
        tracing::info!(
            batch_id,
            source_group,
            destination_group,
            members,
            source_remaining = remaining.unwrap_or(0),
            mode,
            "policy source disposition"
        );
    }

    /// A retired source cannot be rebuilt. Its intake only orders policy commands
    /// waiting to reuse its slot and subsequent noncommuting input.
    pub(super) fn optional_retirement_orders_intake(&self) -> bool {
        self.optional_destination_retirement
            .as_ref()
            .is_some_and(|owner| {
                !owner
                    .detached
                    .last()
                    .is_some_and(|detached| detached.transition_source)
            })
    }

    /// Attach after the source or cancelled destination has claimed its slot.
    pub(super) fn retire_action_payload(&mut self, rows: Vec<crate::route::Route>) {
        self.optional_destination_retirement
            .get_or_insert_default()
            .inventories
            .push(OptionalInventoryRetirement::unsent(rows));
    }

    /// Charge all retained structures to the same physical page. Completing
    /// this page only releases the slot; another turn starts the next build.
    pub(super) fn advance_optional_destination_retirement(&mut self) -> usize {
        #[cfg(test)]
        super::slice_timing::record_work("optional_retirement_pages", 1);
        let retirement = self
            .optional_destination_retirement
            .as_mut()
            .expect("optional retirement");
        let mut budget = registration_page_rows();
        while let Some(inventory) = retirement.inventories.last_mut() {
            if !inventory.retire_page(&mut budget) {
                return registration_page_rows() - budget;
            }
            retirement.inventories.pop();
        }
        if retirement.detached.is_empty() {
            if budget == 0 {
                return registration_page_rows();
            }
            budget -= 1;
        }
        while let Some(table) = retirement.detached.last_mut() {
            while budget > 0 && table.withdrawn.pop_last().is_some() {
                budget -= 1;
            }
            if !table.withdrawn.is_empty() || !table.group.retire_page(&mut budget) {
                return registration_page_rows() - budget;
            }
            if table.interned_policy.is_some() {
                if budget == 0 {
                    return registration_page_rows();
                }
                budget -= 1;
                drop(table.interned_policy.take());
            }
            if budget == 0 {
                return registration_page_rows();
            }
            budget -= 1;
            if let Some(batch_id) = table.source_batch {
                tracing::info!(
                    batch_id,
                    source_group = table.gid,
                    "policy source retirement complete"
                );
            }
            retirement.detached.pop();
            if budget == 0 && !retirement.detached.is_empty() {
                return registration_page_rows();
            }
        }
        self.optional_destination_retirement = None;
        self.clear_first_group_commit_frontier();
        registration_page_rows() - budget
    }

    pub(super) fn registration_waits_for_optional_destination(&self, peer: PeerId) -> bool {
        self.optional_destination_retirement
            .as_ref()
            .into_iter()
            .flat_map(|owner| &owner.detached)
            .any(|retiring| {
                self.pending_registration_matches_group(
                    peer,
                    retiring.gid,
                    retiring.group.export_policy(),
                )
            })
    }

    // A completed preparation can outlive the policy command: its exact-id
    // discard may still be in the peer manager's deferred queue. A writer
    // can also leave its published destination with a waiting registration.
    fn dataset_destinations(&self) -> impl Iterator<Item = usize> + '_ {
        self.initial_member_replays
            .founder_groups
            .iter()
            .copied()
            .chain(self.prepared_destination)
            .chain(self.paced_policy_destination)
    }

    fn dataset_table_affected(&self, gid: usize, swaps: Option<&[DatasetSwap]>) -> bool {
        self.group_ribs
            .get(&gid)
            .is_some_and(|group| group.members.is_empty() && group.reads_swapped_dataset(swaps))
    }

    /// Remove every affected table from lookup before acknowledging the
    /// refresh. The waiters stay queued and rebuild from the live policy
    /// after the detached tables retire under one shared page budget.
    pub(super) fn retire_dataset_founders(&mut self, swaps: Option<&[DatasetSwap]>) {
        let affected: SmallVec<[usize; 1]> = self
            .dataset_destinations()
            .filter(|&gid| {
                self.replacement_checkpoint(false);
                self.dataset_table_affected(gid, swaps)
            })
            .collect();
        if affected.is_empty() {
            return;
        }
        for gid in affected {
            // A founder and a policy command may name the same table.
            if !self.group_ribs.contains_key(&gid) {
                continue;
            }
            if self.prepared_destination == Some(gid) {
                self.prepared_clean_batch = None;
            }
            self.queue_destination_inventory_retirement(gid);
            self.note_paced_fallback(
                PacedJob::FirstGroupBuild,
                PacedFallbackCause::PolicyEvaluation,
                None,
            );
            let table = self.detach_memberless_destination(gid, None);
            self.optional_destination_retirement
                .get_or_insert_default()
                .detached
                .push(table);
        }
        self.initial_member_replays
            .founder_groups
            .retain(|gid| self.group_ribs.contains_key(gid));
    }

    /// Retire a table published for a founder that waited for a replay slot
    /// once no queued registration would join it: its founder left or
    /// changed policy. A policy command's prepared table is also memberless
    /// and can be the same group, so wait until it gives up the slot too.
    /// Retry after the slot frees, rechecking every claim.
    pub(super) fn retire_unclaimed_founder_groups(&mut self) {
        let gids = self.initial_member_replays.take_founder_groups();
        for gid in gids {
            let Some(group) = self.group_ribs.get(&gid) else {
                continue;
            };
            if !group.members.is_empty() {
                continue;
            }
            let claimed = self.pending_initial_registrations.iter().any(|&peer| {
                self.pending_registration_matches_group(peer, gid, group.export_chain.as_ref())
            });
            if claimed || !self.first_group_slot_available() {
                self.initial_member_replays.founder_retry |= !claimed;
                self.initial_member_replays.note_founder_group(gid);
            } else {
                self.retire_memberless_destination(gid, None);
            }
        }
    }

    pub(super) fn retire_prepared_first_group(&mut self, gid: usize) -> bool {
        if self.paced_policy_destination != Some(gid)
            || !self
                .group_ribs
                .get(&gid)
                .is_some_and(|group| group.members.is_empty())
        {
            return false;
        }
        self.retire_memberless_destination(gid, None);
        true
    }

    #[cfg(test)]
    pub(super) fn refused_inventory_rows_remaining(&self) -> Option<usize> {
        self.optional_destination_retirement
            .as_ref()?
            .detached
            .last()?
            .group
            .refused_inventory_rows_remaining()
    }

    #[cfg(test)]
    pub(super) fn refused_rules_remaining(&self) -> usize {
        let owner = self.optional_destination_retirement.as_ref();
        let refused = owner.and_then(|owner| owner.detached.last());
        refused.map_or(0, |refused| refused.group.refused_rules_remaining())
    }

    /// A joining member takes the completed table. Its optional cohort proof
    /// has no consumer now. Unlink both logs before the next group write.
    pub(super) fn adopt_prepared_destination(&mut self, gid: usize) {
        self.prepared_destination = None;
        self.queue_destination_inventory_retirement(gid);
    }

    // A dataset refresh can detach a waiting founder without invalidating
    // this preparation. Its first member can join before retirement ends.
    fn queue_destination_inventory_retirement(&mut self, gid: usize) {
        if let Some(inventory) = self.take_destination_inventory_retirement(gid) {
            self.optional_destination_retirement
                .get_or_insert_default()
                .inventories
                .push(inventory);
        }
    }

    /// Unlink only the proof and its two live logs. Never claim the incumbent
    /// table, even if its original group disappeared while Prepare was pending.
    pub(super) fn retire_borrowed_destination_inventory(&mut self) -> bool {
        if self
            .prestaged_inventory
            .as_ref()
            .is_none_or(|state| state.memberless)
        {
            return false;
        }
        if self.first_group_build.is_none() && !self.optional_destination_retirement_active() {
            self.optional_destination_retirement = Some(Box::new(OptionalDestinationRetirement {
                inventories: smallvec![self.take_optional_inventory_retirement()],
                detached: SmallVec::new(),
            }));
        } else {
            // Do not displace another retirement or its builder.
            self.note_paced_fallback(
                PacedJob::DestinationPrestage,
                PacedFallbackCause::SlotBusy,
                None,
            );
            self.retire_prestaged_transition_inventory();
        }
        true
    }

    pub(super) fn retire_cancelled_optional_destination(
        &mut self,
        gid: usize,
        staging: Option<Box<super::distribution::PrestageBuffers>>,
    ) {
        self.retire_memberless_destination(gid, None);
        self.optional_destination_retirement
            .as_mut()
            .expect("detached destination")
            .inventories
            .last_mut()
            .expect("cancelled preparation")
            .staging = staging;
    }

    pub(super) fn retire_refused_authoritative_destination(
        &mut self,
        gid: usize,
        rejected: Option<Box<RejectedBatchedInventory>>,
    ) {
        debug_assert_eq!(self.paced_policy_destination, Some(gid));
        self.retire_memberless_destination(gid, rejected);
    }

    fn retire_memberless_destination(
        &mut self,
        gid: usize,
        rejected: Option<Box<RejectedBatchedInventory>>,
    ) {
        debug_assert!(self.first_group_build.is_none());
        let inventory = self
            .take_destination_inventory_retirement(gid)
            .unwrap_or_default();
        let table = self.detach_memberless_destination(gid, rejected);
        // A refused clean transition can leave its unsent payload here before
        // its closed reply releases the prepared table. Keep both.
        let owner = self.optional_destination_retirement.get_or_insert_default();
        debug_assert!(owner.detached.is_empty());
        owner.inventories.push(inventory);
        owner.detached.push(table);
    }

    /// A writer can defer its only mover. Give the complete table back to
    /// the registration queue, which also cleans it up if the waiter leaves.
    fn keep_for_waiting_founder(&mut self, gid: usize) -> bool {
        let group = &self.group_ribs[&gid];
        let claimed = self.pending_initial_registrations.iter().any(|&peer| {
            self.replacement_checkpoint(false);
            self.pending_registration_matches_group(peer, gid, group.export_chain.as_ref())
        });
        if claimed {
            self.initial_member_replays.note_founder_group(gid);
        }
        claimed
    }

    /// No other policy command can append: intake orders it behind this
    /// owner, and an occupied slot forbids a cold ensure even in a direct
    /// call. A speculative refusal in this command can already own the slot.
    pub(super) fn retire_unused_batch_destinations(&mut self, unused: Vec<usize>) {
        let mut unused = unused.into_iter();
        while let Some(gid) = unused.next() {
            self.replacement_checkpoint(false);
            if !self.group_ribs[&gid].members.is_empty() || self.keep_for_waiting_founder(gid) {
                continue;
            }
            // Newly ensured tables have no pre-stage inventory of their own.
            let table = self.detach_memberless_destination(gid, None);
            let owner = self.optional_destination_retirement.get_or_insert_default();
            owner.detached.reserve_exact(1 + unused.len());
            owner.detached.push(table);
        }
    }

    fn detach_memberless_destination(
        &mut self,
        gid: usize,
        rejected: Option<Box<RejectedBatchedInventory>>,
    ) -> DetachedDestination {
        let table = self
            .group_ribs
            .remove(&gid)
            .expect("checked memberless destination");
        let withdrawn = self
            .hold_exempt_withdrawn
            .remove(&super::HoldWithdrawOwner::Group(gid))
            .unwrap_or_default();
        self.prepared_destination
            .take_if(|prepared| *prepared == gid);
        self.paced_policy_destination.take_if(|paced| *paced == gid);
        DetachedDestination {
            gid,
            group: OptionalGroupRetirement::with_refusal(table, rejected),
            // A batch can create another live owner of this chain before
            // returning. Its final registry reconciliation decides exclusivity.
            interned_policy: if self.update_groups.reclamation_deferred {
                None
            } else {
                self.take_optional_registry_chain(gid)
            },
            withdrawn,
            transition_source: false,
            source_batch: None,
        }
    }

    /// Hand the source group a policy transition just emptied to the slot's
    /// paged retirement, after its logical removal: the table leaves
    /// `group_ribs` and its hold ledger here, so no reader can reach it.
    /// The commit installs the adopted destination's inventory in the same
    /// owner, which retires that first. Refuses, leaving the group in place
    /// for synchronous retirement, when the owner cannot take it.
    pub(super) fn detach_transition_source(
        &mut self,
        gid: usize,
        source_batch: Option<u64>,
    ) -> Result<(), PacedFallbackCause> {
        let group = self.group_ribs.get(&gid).expect("emptied source group");
        debug_assert!(group.members.is_empty());
        if !group.retires_in_pages() {
            return Err(PacedFallbackCause::IneligibleShape);
        }
        if self.first_group_build.is_some()
            || self
                .optional_destination_retirement
                .as_ref()
                .is_some_and(|owner| !owner.detached.is_empty())
        {
            return Err(PacedFallbackCause::SlotBusy);
        }
        let table = self.group_ribs.remove(&gid).expect("checked above");
        let withdrawn = self
            .hold_exempt_withdrawn
            .remove(&super::HoldWithdrawOwner::Group(gid))
            .unwrap_or_default();
        let detached = DetachedDestination {
            gid,
            group: OptionalGroupRetirement::with_refusal(table, None),
            // Registry reclamation moves the chain payload here once unused.
            interned_policy: None,
            withdrawn,
            transition_source: true,
            source_batch,
        };
        self.optional_destination_retirement
            .get_or_insert_default()
            .detached
            .push(detached);
        Ok(())
    }

    pub(super) fn transition_source_retiring(&self) -> Option<usize> {
        self.optional_destination_retirement
            .as_ref()?
            .detached
            .last()
            .filter(|detached| detached.transition_source)
            .map(|detached| detached.gid)
    }

    fn prepare_source_is_current(&self, job: &FirstGroupBuild) -> bool {
        let Some(RibUpdate::PrepareExportPolicyDestination { peer, .. }) =
            job.writer.as_deref().map(operation)
        else {
            return true;
        };
        job.prepare_source.as_ref().is_some_and(|(source, waiter)| {
            self.grouped_member_of(*peer) == Some(*source)
                && self.outbound_session_ids.get(peer) == Some(&waiter.session_id)
                && self.outbound_peers.get(peer).is_some_and(|sender| {
                    !sender.is_closed() && sender.same_channel(&waiter.sender)
                })
        })
    }

    fn settle_obsolete_first_group_writer(&mut self, writer: RibUpdate) {
        // Optional preparation names a particular cohort. Authoritative
        // writes and mandatory restores resolve against current registration.
        if let RibUpdate::PrepareExportPolicyDestination { peer, reply, .. } = operation(&writer) {
            if !reply.is_closed() {
                self.note_paced_fallback(
                    PacedJob::DestinationPrestage,
                    PacedFallbackCause::SourceChanged,
                    *peer,
                );
            }
            Self::reject_obsolete_prepare(writer);
        } else {
            self.handle_update(writer);
        }
    }

    fn reject_obsolete_prepare(writer: RibUpdate) {
        match writer {
            RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                let _ = reply.send(Err(
                    "source registration changed during destination preparation".into(),
                ));
            }
            RibUpdate::SessionRoutes { routes, .. } => Self::reject_obsolete_prepare(*routes),
            #[cfg(feature = "bench-internals")]
            RibUpdate::BenchVpnAdmissionWithCredit { update, .. } => {
                Self::reject_obsolete_prepare(*update);
            }
            _ => unreachable!("inspected preparation"),
        }
    }

    /// Look at one waiter per busy turn. A second cold group, or a retry after
    /// overflow, can start under steady ingress without reordering warm joins.
    /// Once per [`BEHIND_TURNS_BEFORE_SEAL`] turns, walk the queue for a client
    /// whose table goes out in pages: input that never pauses would otherwise
    /// hold it back for good.
    pub(super) fn advance_busy_first_group(&mut self, search: &mut usize) {
        let behind = &mut self.initial_member_replays.registration_behind_turns;
        *behind = behind.saturating_add(1);
        // A queue that all waits for replay slots keeps its count until one
        // frees.
        if *behind >= BEHIND_TURNS_BEFORE_SEAL
            && self.pending_route_batches.is_empty()
            && self.registration_runnable()
        {
            self.initial_member_replays.registration_behind_turns = 0;
            self.walk_pending_registrations(true);
            return;
        }
        if self.first_group_build.is_none() {
            // No cold build starts on a busy turn while any replay is due: a
            // retained intent or a held general head, with no writer and no
            // optional retirement pending. That covers a command the last
            // build made way for, which replays once the message in flight
            // has run. The founder's retry must not take the slot back
            // first: the command would wait for the retry again.
            if self.first_group_replay_due() {
                return;
            }
            // Busy turns neither drop a departed client's entry nor end in
            // the idle walk's sweep, so sweep once per pass over the queue.
            let walked = *search >= self.pending_initial_registrations.len();
            if walked {
                *search = 0;
            }
            if self.founder_cleanup_due(walked) {
                self.retire_unclaimed_founder_groups();
                return;
            }
            let Some(&peer) = self.pending_initial_registrations.get(*search) else {
                return;
            };
            if self.authoritative_registration_due(peer) {
                // Keep this position until the batch drains. Otherwise two
                // waiters can alternate forever on admission and completion,
                // with only the other waiter seeing a batch boundary.
                if !self.pending_route_batches.is_empty() {
                    return;
                }
                self.pending_initial_registrations
                    .retain(|&queued| queued != peer);
                self.complete_deferred_registration(peer);
                return;
            }
            *search += 1;
            self.defer_first_group_registration(peer);
            if self.first_group_build.is_none() {
                return;
            }
        }
        self.advance_first_group_build();
    }

    /// Borrow only the registration branch's intake slot, at a batch
    /// boundary. A higher-priority owner can have arrived since the last page.
    pub(super) fn pcb_burst_due(&self) -> bool {
        self.first_group_build.as_ref().is_some_and(|job| {
            job.pcb.as_ref().is_some_and(|pcb| pcb.boosting())
                && matches!(job.phase, FirstGroupPhase::Scanning(_))
                && !job.other_destination_waits
                && self.pending_route_batches.is_empty()
                && !self.slow_rejoin_waits_for(job.gid)
        })
    }

    // Keep the existing queue as the authority on pending registrations, even
    // while this job is building. GR and collision handling consult that queue.
    pub(super) fn advance_first_group_build(&mut self) {
        self.advance_first_group_build_inner(true);
    }

    /// One private discovery or repair page while a source departure owns the
    /// actor. It never registers, joins, publishes, or starts a replay. A
    /// completed scan stays unpublished with its repair scan active until the
    /// ordinary registration path runs after the departure.
    pub(super) fn advance_first_group_build_during_departure(&mut self) {
        let Some(job) = self.first_group_build.as_ref() else {
            return;
        };
        // A per-client-best build reads every candidate path; a departing
        // source's table is already detached, so keep those builds waiting
        // for the ordinary path.
        if !matches!(job.phase, FirstGroupPhase::Scanning(_)) || job.table.per_client_best {
            return;
        }
        self.advance_first_group_build_inner(false);
    }

    fn advance_first_group_build_inner(&mut self, allow_finish: bool) {
        let mut job = self.first_group_build.take().expect("active first group");
        let writer = job.writer.as_deref().map(operation);
        if job.reload.is_none()
            && writer.is_some_and(|writer| match writer {
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } => {
                    reply.is_closed()
                }
                RibUpdate::ApplyPacedExportPolicies { reply, .. } => reply.is_closed(),
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    reply.is_closed() || !self.prepare_source_is_current(&job)
                }
                _ => false,
            })
        {
            self.release_first_group_writer(job);
            return;
        }
        // Retirement still owns the build slot, not the replay queue.
        self.release_abandoned_reservation(&mut job);
        if matches!(job.phase, FirstGroupPhase::Retiring) {
            self.retire_first_group_page(job);
            return;
        }
        let current = job.writer.is_some()
            || self
                .current_first_group_record(job.peer, job.gid, job.table.export_chain.as_ref())
                .is_some_and(|record| {
                    job.founded_by(job.peer, record)
                        && job.table.first_founder_matches(
                            job.peer,
                            record.rs_control_asn.map(|rs| (rs, record.peer_asn)),
                        )
                });
        // Input can keep discovery waiting behind repairs for as long as it
        // lasts. A queued rejoin behind this destination needs the same
        // progress bound. A writer can seal; a founder alone can retire.
        let rejoin = self.slow_rejoin_waits_for(job.gid);
        let writer_wait = job.writer.is_some() && (rejoin || self.input_waits_beside_fifo());
        let founder_wait = job.other_destination_waits || (rejoin && job.writer.is_none());
        let keeps_waiting = job.reload.is_some() || founder_wait || writer_wait;
        let outrun = self.first_group_outrun(&mut job, allow_finish, rejoin, keeps_waiting);
        // Before repairs took every turn past half, such input overflowed
        // the log and the founder's build made way for the waiting command.
        // It still does once the attempt's budget is spent. Up to four
        // back-to-back UPDATEs of the largest size are over before that,
        // and no other peer's input is held.
        if !current
            || self.group_ribs.contains_key(&job.gid)
            || self.loc_rib.registration_scan_status() == RegistrationScanStatus::Overflow
            || (outrun && (job.reload.is_some() || founder_wait))
        {
            let cause = if !current {
                PacedFallbackCause::SourceChanged
            } else if self.group_ribs.contains_key(&job.gid) {
                PacedFallbackCause::GroupChanged
            } else if self.loc_rib.registration_scan_status() == RegistrationScanStatus::Overflow {
                match &job.reload {
                    Some(source) if !self.reload_source_remains(&job, source) => {
                        PacedFallbackCause::SourceChanged
                    }
                    _ => PacedFallbackCause::ScanRepairLimit,
                }
            } else {
                PacedFallbackCause::Lag
            };
            if job.reload.is_some() {
                if self.restart_reload_overflow(&mut job, cause) {
                    self.first_group_build = Some(job);
                    return;
                }
                self.retire_reload_build(job, cause);
                return;
            }
            // A policy mutation already counted its live founder's handoff. A
            // departed or replaced registration has no remaining work to retry.
            let retry = current
                || self
                    .live_sessions
                    .get(&job.peer)
                    .and_then(|records| records.last())
                    .is_some_and(|record| {
                        job.founded_by(job.peer, record)
                            && record.registration_wait_since.is_some()
                            && !record.registration_policy_fallback
                            && !record.outbound_tx.is_closed()
                    });
            let counted = cause == PacedFallbackCause::Lag
                && job.pcb.as_ref().is_some_and(|pcb| pcb.reported_lag());
            if retry && !counted {
                self.note_paced_fallback(job.paced_job(), cause, job.peer);
            }
            self.clear_first_group_commit_frontier();
            // Input that passed a retained session end or resend request can
            // overflow the repair log on every attempt. Give the retry every
            // turn so the writer commits and neither is postponed again.
            if writer_wait {
                self.seal_first_group_commit_frontier();
            }
            if current && job.writer.is_none() && cause == PacedFallbackCause::ScanRepairLimit {
                self.count_founder_overflow(&job);
            }
            job.stop_scan(&mut self.loc_rib);
            job.phase = FirstGroupPhase::Retiring;
            self.retire_first_group_page(job);
            return;
        }
        // A writer that input has outrun for the budget gets every turn, so
        // that it commits and the retained input replays.
        if outrun {
            self.seal_first_group_commit_frontier();
        }
        self.advance_first_group_page(job, allow_finish, keeps_waiting);
    }

    fn first_group_outrun(
        &self,
        job: &mut FirstGroupBuild,
        allow_finish: bool,
        rejoin: bool,
        keeps_waiting: bool,
    ) -> bool {
        if !allow_finish {
            return false;
        }
        if let Some(pcb) = &mut job.pcb {
            pcb.set_contention(keeps_waiting, &mut job.behind_turns);
        }
        if keeps_waiting && job.behind(&self.loc_rib, rejoin || job.other_destination_waits) {
            job.behind_turns = job.behind_turns.saturating_add(1);
        }
        job.behind_turns >= BEHIND_TURNS_BEFORE_SEAL
            // Repairs can keep up while shard growth repeatedly erases
            // discovery progress. Use the same seal or handoff as repair lag;
            // never seal a lone founder with no owner to release the lane.
            || (keeps_waiting
                && self.loc_rib.registration_rewound_pages()
                    >= usize::from(BEHIND_TURNS_BEFORE_SEAL))
            || ((rejoin || job.reload.is_some())
                && self.loc_rib.registration_scan_rewinds()
                    >= BEHIND_TURNS_BEFORE_SEAL)
    }

    fn job_datasets_current(job: &FirstGroupBuild) -> bool {
        job.policy.as_ref().is_none_or(|policy| {
            policy.datasets_current(
                job.table
                    .export_chain
                    .as_ref()
                    .expect("private policy build"),
            )
        })
    }

    fn stage_first_group_non_pcb_page(
        &mut self,
        mut job: Box<FirstGroupBuild>,
    ) -> Result<Box<FirstGroupBuild>, Box<FirstGroupBuild>> {
        if job.reload.is_some() && !Self::job_datasets_current(&job) {
            return Err(job);
        }
        let mut page =
            self.take_first_group_page(job.reload.is_some() && job.table.per_client_best);
        if let Some(policy) = &mut job.policy
            && !policy.prepare_page(&job.table, &mut page)
        {
            return Err(job);
        }
        if !page.keys.is_empty() {
            let prefixes = page.keys.into_iter().collect();
            if let Some(comparison) = &mut job.comparison {
                self.forget_reload_rows(comparison, &job.table, &prefixes);
            }
            let memo = page_memo(&mut job.memo);
            job.table = if job.reload.is_some() {
                #[cfg(any(test, feature = "bench-internals"))]
                RELOAD_BUILD_PAGES.with(|pages| pages.set(pages.get() + 1));
                self.stage_private_group_page(job.gid, job.table, &prefixes, true, memo)
            } else {
                self.stage_first_group_page(job.gid, job.table, &prefixes, memo)
            };
            if let Some(comparison) = &mut job.comparison {
                self.compare_reload_rows(comparison, &job.table, &prefixes);
            }
        }
        // Errors are never subtracted, so a second one already decides the
        // fallback at publication. Stop before staging the rest of the table.
        if job.policy.is_some()
            && job
                .table
                .export_chain
                .as_ref()
                .is_some_and(|chain| chain.hit_counters().eval_errors() > 1)
        {
            Err(job)
        } else {
            Ok(job)
        }
    }

    /// Stage one bounded page. A completed scan can publish only after all
    /// admitted routes and their distribution have reached the commit frontier.
    fn advance_first_group_page(
        &mut self,
        mut job: Box<FirstGroupBuild>,
        allow_finish: bool,
        keeps_waiting: bool,
    ) {
        #[cfg(test)]
        let work = super::slice_timing::GroupBuildWork::start();
        if let Some(pcb) = &mut job.pcb {
            let repairs = self.loc_rib.registration_discovery_finished()
                && self.loc_rib.registration_scan_status() == RegistrationScanStatus::Scanning;
            let complete = pcb.advance(self, &mut job.table, page_memo(&mut job.memo));
            if !keeps_waiting && pcb.finish_turn(&mut job.behind_turns, repairs) {
                self.note_paced_fallback(
                    PacedJob::PerClientBestBuild,
                    PacedFallbackCause::Lag,
                    job.peer,
                );
            }
            if !complete {
                self.first_group_build = Some(job);
                return;
            }
        } else {
            match self.stage_first_group_non_pcb_page(job) {
                Ok(staged) => job = staged,
                Err(aborted) => {
                    self.fallback_policy_first_group(aborted);
                    return;
                }
            }
        }
        let discovered = self.loc_rib.registration_discovery_finished();
        if let Some(comparison) = &mut job.comparison {
            self.advance_reload_comparison(comparison, &job.table);
        }
        let walked = job.comparison.as_ref().is_none_or(|c| c.walked());
        // Once discovery ends and the old table is read, drain a finite
        // ingress frontier. A steady stream can otherwise leave a small
        // repair backlog on *every* page.
        if job.reload.is_some() && discovered && walked {
            self.capture_first_group_commit_frontier();
        }
        if self.loc_rib.registration_scan_status() != RegistrationScanStatus::Ready
            || !self.pending_route_batches.is_empty()
            || !walked
        {
            self.first_group_build = Some(job);
            return;
        }
        if !allow_finish {
            self.first_group_build = Some(job);
            return;
        }
        if let Some(writer) = job.writer.as_deref() {
            self.capture_first_group_commit_frontier();
            let settled = job
                .comparison
                .as_ref()
                .is_none_or(|comparison| self.reload_comparison_settled(comparison));
            if !settled || !self.first_group_commit_frontier_reached() {
                self.first_group_build = Some(job);
                return;
            }
            self.clear_first_group_commit_frontier();
            // The command is still an intent. Classify against the *current*
            // registrations and effective inputs at this commit boundary.
            if let Some(source) = &job.reload {
                if !self.reload_source_is_current(&job, source) {
                    self.retire_reload_build(job, PacedFallbackCause::SourceChanged);
                    return;
                }
            } else if !self.prepare_source_is_current(&job)
                || !self.writer_needs_group(writer, job.gid)
            {
                self.release_first_group_writer(job);
                return;
            }
        }
        #[cfg(test)]
        drop(work);
        self.finish_first_group_build(job);
    }

    /// A founder whose paced build retired for good (overflow past the restart
    /// bound, or a policy fallback) can never start another one. Busy turns
    /// otherwise only retry the paced build, so under input that never drains
    /// it would wait forever. Complete it at a route-batch boundary.
    fn authoritative_registration_due(&self, peer: PeerId) -> bool {
        self.live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .is_some_and(|record| {
                record.registration_wait_since.is_some() && record.registration_policy_fallback
            })
            && !self.registration_waits_for_optional_destination(peer)
    }

    // Past the restart bound, sustained ingest completes the founder
    // through the one-turn `ensure_group_table`. LAN-3470 paces it instead.
    fn count_founder_overflow(&mut self, job: &FirstGroupBuild) {
        let Some(record) = self
            .live_sessions
            .get_mut(&job.peer)
            .and_then(|sessions| sessions.last_mut())
            .filter(|record| job.founded_by(job.peer, record))
        else {
            return;
        };
        record.registration_overflows = record.registration_overflows.saturating_add(1);
        let restarts = if job.pcb.is_some() {
            PCB_OVERFLOW_RESTARTS
        } else {
            SINGLE_BEST_OVERFLOW_RESTARTS
        };
        if record.registration_overflows > restarts {
            record.registration_policy_fallback = true;
            tracing::debug!(peer = %job.peer, "first group build overflowed again; using the synchronous build");
        }
    }

    fn take_first_group_page(
        &mut self,
        candidate_bounded: bool,
    ) -> crate::loc_rib::RegistrationPage {
        let page = if candidate_bounded {
            let multi_path = self.has_unicast_multi_path();
            let ribs = &self.ribs;
            let prefix_peers = &self.unicast_prefix_peers;
            self.loc_rib.take_registration_page_bounded(|prefix| {
                Self::unicast_candidate_count_in(ribs, prefix_peers, prefix, multi_path)
            })
        } else {
            self.loc_rib.take_registration_page()
        };
        #[cfg(test)]
        {
            super::slice_timing::record_work("first_group_discovery", page.bucket_visits);
            super::slice_timing::record_work("first_group_repairs", page.repairs);
        }
        debug_assert!(page.bucket_visits + page.repairs <= registration_page_rows());
        page
    }

    fn commit_authoritative_reload(
        &mut self,
        command: RibUpdate,
        destination: Option<Box<FirstGroupBuild>>,
    ) {
        self.authoritative_reload
            .as_mut()
            .expect("accepted reload")
            .destination = destination;
        self.advance_advertised_pages();
        // A canceled scan already counted its cause in retire_reload_build.
        self.finish_authoritative_replacement(command, None);
        if let Some(unused) = self
            .authoritative_reload
            .take()
            .expect("accepted reload")
            .destination
        {
            // The terminal planner declined the ensure. The command is
            // finished; only physical retirement can own this table now.
            self.retire_declined_reload_destination(unused);
        }
    }

    /// Never drop a declined table in the commit turn. A retirement that the
    /// terminal command started keeps its owner; the scan slot, which this
    /// command emptied and which nothing refills inside it, retires the
    /// declined table by page instead.
    fn retire_declined_reload_destination(&mut self, mut unused: Box<FirstGroupBuild>) {
        if self.optional_destination_retirement.is_none() {
            self.optional_destination_retirement = Some(Box::new(OptionalDestinationRetirement {
                inventories: SmallVec::new(),
                detached: smallvec![DetachedDestination {
                    gid: unused.gid,
                    group: OptionalGroupRetirement::with_refusal(
                        unused.table,
                        unused.comparison.map(ReloadComparison::into_rejected),
                    ),
                    interned_policy: None,
                    withdrawn: BTreeSet::new(),
                    transition_source: false,
                    source_batch: None,
                }],
            }));
            return;
        }
        debug_assert!(self.first_group_build.is_none());
        unused.reload = None;
        unused.writer = None;
        unused.phase = FirstGroupPhase::Retiring;
        self.first_group_build = Some(unused);
    }

    fn finish_first_group_build(&mut self, mut job: Box<FirstGroupBuild>) {
        #[cfg(test)]
        let work = super::slice_timing::GroupBuildWork::start();
        if !Self::job_datasets_current(&job)
            || job.policy.as_ref().is_some_and(|policy| {
                !policy.finish(
                    job.table
                        .export_chain
                        .as_mut()
                        .expect("private policy build"),
                )
            })
        {
            self.fallback_policy_first_group(job);
            return;
        }
        job.stop_scan(&mut self.loc_rib);
        if let Some(comparison) = &mut job.comparison {
            self.stop_reload_comparison(comparison);
        }
        if job.reload.is_some() {
            // Preserve the cold/uncertain inventory decision. Only the existing
            // cohort ensure may consume this table, in this exclusive turn.
            let writer = job.writer.take().expect("accepted reload");
            self.commit_authoritative_reload(*writer, Some(job));
            return;
        }
        let gid = job.gid;
        let peer = job.peer;
        if let Some(table) = self.publish_first_group(gid, job.table) {
            job.table = table;
            job.phase = FirstGroupPhase::Retiring;
            self.first_group_build = Some(job);
            return;
        }
        #[cfg(test)]
        drop(work);
        let wait = job.writer.is_none() && self.registration_waits_for_replay_slot(peer);
        if job.writer.is_some() || wait {
            self.group_ribs
                .get_mut(&gid)
                .expect("published group")
                .release_founder_count(peer);
        }
        if let Some(writer) = job.writer.take() {
            self.paced_policy_destination = Some(gid);
            self.handle_update(*writer);
            if self.paced_policy_destination == Some(gid)
                && self.pending_clean_policy_transition.is_none()
                && !self.prestaging_destination(gid)
                && self.prepared_destination != Some(gid)
            {
                if self.keep_for_waiting_founder(gid) {
                    self.paced_policy_destination = None;
                } else {
                    self.retire_prepared_first_group(gid);
                }
            }
        } else {
            if job.other_destination_waits {
                self.clear_first_group_commit_frontier();
            }
            // The table is published: a founder that must wait for a replay
            // slot stays queued, as a warm joiner would.
            if wait {
                self.initial_member_replays.note_founder_group(gid);
            } else {
                self.pending_initial_registrations
                    .retain(|queued| *queued != peer);
                self.complete_deferred_registration(peer);
            }
        }
    }

    /// An abandoned authoritative batch is skipped whole when it replays.
    /// Do not spend the budget or the partial table on it: release the
    /// reservation, as for a writer whose caller has gone. The replay is
    /// then due at once, in admission order: the batch is skipped, and a
    /// live command behind it reserves the slot again when it replays.
    /// A head held while the reservation stood sealed the frontier, and
    /// the build's exits clear it only for a standing reservation.
    fn release_abandoned_reservation(&mut self, job: &mut FirstGroupBuild) {
        if job.other_destination_waits
            && matches!(
                self.first_group_deferred_intents.front().map(operation),
                Some(RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. })
                    if reply.is_closed()
            )
        {
            job.other_destination_waits = false;
            job.behind_turns = 0;
            self.clear_first_group_commit_frontier();
        }
    }

    fn release_first_group_writer(&mut self, mut job: Box<FirstGroupBuild>) {
        self.clear_first_group_commit_frontier();
        let writer = job.writer.take().expect("reserved writer");
        job.prepare_source = None;
        job.behind_turns = 0;
        self.first_group_build = Some(job);
        self.settle_obsolete_first_group_writer(*writer);
    }

    /// The current policy inputs cannot reproduce a private evaluation.
    /// Retire its pages, then let the same session use ordinary registration.
    fn fallback_policy_first_group(&mut self, mut job: Box<FirstGroupBuild>) {
        if job.reload.is_some() {
            self.retire_reload_build(job, PacedFallbackCause::PolicyEvaluation);
            return;
        }
        debug_assert!(job.writer.is_none() && job.table.export_chain.is_some());
        if let FirstGroupPhase::Scanning(Some(founder)) = &job.phase
            && let Some(record) = self
                .live_sessions
                .get_mut(&job.peer)
                .and_then(|sessions| sessions.last_mut())
            && record.session_id == founder.session_id
            && record.outbound_tx.same_channel(&founder.sender)
        {
            record.registration_policy_fallback = true;
            self.note_paced_fallback(
                PacedJob::FirstGroupBuild,
                PacedFallbackCause::PolicyEvaluation,
                job.peer,
            );
        }
        self.clear_first_group_commit_frontier();
        job.stop_scan(&mut self.loc_rib);
        job.phase = FirstGroupPhase::Retiring;
        self.retire_first_group_page(job);
    }

    /// The accepted command's last attempt. Finish previously admitted route
    /// chunks, then dispose the uninstalled table before the exact fallback.
    fn retire_reload_build(&mut self, mut job: Box<FirstGroupBuild>, cause: PacedFallbackCause) {
        self.note_paced_fallback(PacedJob::ReloadBuild, cause, job.peer);
        self.seal_first_group_commit_frontier();
        job.stop_scan(&mut self.loc_rib);
        if let Some(comparison) = &mut job.comparison {
            self.stop_reload_comparison(comparison);
        }
        job.phase = FirstGroupPhase::Retiring;
        self.first_group_build = Some(job);
    }

    fn restart_reload_overflow(
        &mut self,
        job: &mut Box<FirstGroupBuild>,
        cause: PacedFallbackCause,
    ) -> bool {
        let Some(reload) = job.reload.as_mut() else {
            return false;
        };
        if cause != PacedFallbackCause::ScanRepairLimit
            || reload.restarts >= SINGLE_BEST_OVERFLOW_RESTARTS
        {
            return false;
        }
        reload.restarts = reload.restarts.saturating_add(1);
        reload.restarting = true;
        self.note_paced_fallback(PacedJob::ReloadBuild, cause, job.peer);
        self.seal_first_group_commit_frontier();
        job.stop_scan(&mut self.loc_rib);
        if let Some(comparison) = &mut job.comparison {
            self.stop_reload_comparison(comparison);
        }
        job.phase = FirstGroupPhase::Retiring;
        true
    }

    fn restart_reload_scan(&mut self, mut job: Box<FirstGroupBuild>) {
        let Some(reload) = job.reload.as_mut() else {
            unreachable!("reload restart without a reload");
        };
        reload.restarting = false;
        let source = reload.gid;
        let peers: Vec<_> =
            authoritative_replacements(job.writer.as_deref().expect("accepted reload"))
                .iter()
                .map(|replacement| replacement.peer)
                .collect();
        job.comparison = self.begin_reload_comparison(source, peers.into_iter());
        let table = self.reload_group_table(source, job.table.export_chain.as_ref());
        job.table = table;
        // The next overflow retires another table, so it needs a new owner.
        job.retiring = None;
        job.behind_turns = 0;
        self.loc_rib.start_registration_scan();
        if job.table.per_client_best {
            self.loc_rib.track_registration_candidates();
        }
        job.policy = job
            .table
            .export_chain
            .as_ref()
            .map(|chain| FirstGroupPolicy::start(chain, &mut self.loc_rib));
        job.phase = FirstGroupPhase::Scanning(None);
        self.first_group_build = Some(job);
        // Input that overflowed the log once can do so on every attempt. Do
        // not make a retained session end or resend request wait for them all.
        self.seal_behind_waiting_input();
    }

    fn retire_first_group_page(&mut self, mut job: Box<FirstGroupBuild>) {
        // A per-client-best build retires candidate rows, not page slots.
        let mut budget = if job.pcb.is_some() {
            super::distribution::release_pcb::CANDIDATES_PER_POLL
        } else {
            registration_page_rows()
        };
        if let Some(policy) = &mut job.policy {
            let count = budget.min(policy.retiring.len());
            let retired = policy.retiring.drain(..count);
            #[cfg(test)]
            super::slice_timing::record_work("first_group_retired_displaced", retired.len());
            drop(retired);
            budget -= count;
            if !policy.retiring.is_empty() {
                self.first_group_build = Some(job);
                return;
            }
        }
        if let Some(comparison) = &mut job.comparison {
            if !comparison.retire_page(&mut budget) {
                self.first_group_build = Some(job);
                return;
            }
            job.comparison = None;
        }
        let retired = if let Some(pcb) = &mut job.pcb {
            pcb.retire(&mut job.table, budget)
        } else if job.retiring.is_some() || job.table.per_client_best {
            if job.retiring.is_none() {
                let empty = job.table.empty_first_group_table();
                let table = std::mem::replace(&mut job.table, empty);
                job.retiring = Some(Box::new(OptionalGroupRetirement::with_refusal(table, None)));
            }
            let owner = job.retiring.as_mut().expect("just installed");
            owner.retire_page(&mut budget)
        } else {
            job.table.retire_first_group_page(budget)
        };
        if !retired {
            self.first_group_build = Some(job);
            return;
        }
        let Some(writer) = job.writer.as_deref() else {
            if job.table.export_chain.is_some() {
                self.reclaim_unused_update_group_policies();
            }
            if job.other_destination_waits {
                self.clear_first_group_commit_frontier();
            }
            return;
        };
        if job.reload.is_some() {
            if !self.first_group_commit_frontier_reached() {
                self.first_group_build = Some(job);
                return;
            }
            self.clear_first_group_commit_frontier();
            if let Some(source) = &job.reload
                && source.restarting
            {
                // The last client can have left while the pages retired.
                if self.reload_source_remains(&job, source) {
                    self.restart_reload_scan(job);
                    return;
                }
                let cause = PacedFallbackCause::SourceChanged;
                self.note_paced_fallback(PacedJob::ReloadBuild, cause, job.peer);
            }
            let writer = job.writer.take().expect("accepted reload");
            drop(job);
            self.commit_authoritative_reload(*writer, None);
            return;
        }
        if !self.prepare_source_is_current(&job)
            || !self.writer_needs_group(writer, job.gid)
            || self.group_ribs.contains_key(&job.gid)
        {
            self.clear_first_group_commit_frontier();
            self.settle_obsolete_first_group_writer(*job.writer.take().expect("reserved writer"));
            return;
        }
        // Retirement can discard slab handles and overflow can omit a
        // withdrawal. Restart with fresh storage even for the same group key.
        debug_assert!(
            job.pcb.is_none(),
            "a per-client-best build never holds a writer"
        );
        job.table = job.table.empty_first_group_table();
        job.behind_turns = 0;
        self.loc_rib.start_registration_scan();
        job.policy = job
            .table
            .export_chain
            .as_ref()
            .map(|chain| FirstGroupPolicy::start(chain, &mut self.loc_rib));
        let founder = self
            .current_first_group_record(job.peer, job.gid, job.table.export_chain.as_ref())
            .map(|record| Waiter {
                session_id: record.session_id,
                sender: record.outbound_tx.clone(),
            });
        job.phase = FirstGroupPhase::Scanning(founder);
        self.first_group_build = Some(job);
    }

    #[cfg(test)]
    pub(super) fn reload_memo_sources(&self) -> Option<usize> {
        let job = self.first_group_build.as_ref()?;
        job.reload.as_ref()?;
        Some(job.memo.len())
    }

    #[cfg(test)]
    pub(super) fn first_group_behind_turns(&self) -> Option<u16> {
        self.first_group_build.as_ref().map(|job| job.behind_turns)
    }

    #[cfg(test)]
    pub(super) fn first_group_retiring_slots(&self) -> Option<usize> {
        let job = self.first_group_build.as_ref()?;
        matches!(job.phase, FirstGroupPhase::Retiring).then(|| job.table.table.unicast_slot_count())
    }

    /// Rows that a retiring build still owns.
    #[cfg(test)]
    pub(super) fn first_group_retiring_rows(&self) -> Option<usize> {
        let job = self.first_group_build.as_ref()?;
        let owned = job.retiring.as_ref().map_or(0, |o| o.visible_entries());
        matches!(job.phase, FirstGroupPhase::Retiring).then(|| job.table.table.len() + owned)
    }

    #[cfg(test)]
    pub(super) fn first_group_contains(&self, prefix: rustbgpd_wire::Prefix) -> bool {
        self.first_group_build.as_ref().is_some_and(|job| {
            !matches!(job.phase, FirstGroupPhase::Retiring)
                && job.table.table.get(&prefix, 0).is_some()
        })
    }
}
