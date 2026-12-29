//! An idle `[[dynamic_neighbors]]` member keeps its RIB identity while
//! Graceful Restart may still hold routes on either side: the GR or LLGR
//! routes the RIB retains for it, and, while it may be our helper, ours it
//! retains (RFC 4724 §4.2). A reconnect from the address in that window
//! resumes the same RIB peer once its OPEN validates. The member is deleted
//! once both retentions lapse, or at once when no range admits it.
//!
//! The retained member keeps its slot under `dynamic_neighbor_limit`. One
//! kept only for the window in which it may hold our routes gives way to a
//! new address at the limit; one whose routes the RIB retains never does.
//! Checks never wait in the actor: due members whose routes the RIB may
//! retain share one batched query on the RIB's primary lane. It is sent
//! once the ended sessions have queued their teardown there, including what
//! a hand-off delivers after the session's task ended, and its answer is
//! handled as its own run-loop event.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustbgpd_api::peer_types::PeerKey;
use rustbgpd_policy::PolicyChain;
use rustbgpd_rib::{PeerId, PeerRetention, RibUpdate};
use rustbgpd_transport::handle::RibRegistrationState;
use rustbgpd_transport::{NeighborCounters, RibPeerSlot, SessionEndRetention};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::ManagedPeerState;
use super::PeerManager;
use super::dynamic::AcceptedDynamicRange;

/// How long a retention query waits for the RIB before backing off.
const RETENTION_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// The first retry after an unanswered retention query; it doubles up to
/// [`RETENTION_RECHECK`].
const RETENTION_RETRY: Duration = Duration::from_secs(1);
/// How soon retained routes with no RIB timer armed are checked again.
const RETENTION_RECHECK: Duration = Duration::from_secs(30);

/// A retained idle dynamic neighbor.
pub(super) struct RetainedDynamicPeer {
    /// The neighbor's resolved slot, handed back when a reconnect that never
    /// reached Established goes idle.
    pub(super) slot: RibPeerSlot,
    /// The last session of the neighbor that registered with the RIB, which
    /// its reconnect names as superseded when it registers in turn.
    pub(super) last_session: Option<u64>,
    /// The supplier can outlive a change to the range for future accepts.
    import_policy: Option<PolicyChain>,
    /// The retired primary's RIB registration and session id. The reconnect
    /// inherits it, so its `PeerUp` also waits for anything that session
    /// still delivers to the RIB after its task ended, such as its
    /// graceful-restart end.
    pub(super) retired: (RibRegistrationState, u64),
    /// The neighbor's counter block. A reconnect counts in a fresh block,
    /// which continues this one only once it proves the same neighbor.
    pub(super) counters: NeighborCounters,
    pub(super) accepted: AcceptedDynamicRange,
    pub(super) remote_asn: u32,
    pub(super) retained_at: Instant,
    /// Whether the RIB may still retain the neighbor's routes: from its
    /// session's end, then from each check.
    pub(super) theirs: bool,
    /// The RIB's next GR or LLGR deadline for its routes, from the last
    /// check that found them retained.
    pub(super) theirs_until: Option<Instant>,
    /// The ended session retired while the outer operation's
    /// `pending_import_retention` still named it, so rollback must withdraw
    /// its retained rows. Commit, rollback or a confirmed end clears it;
    /// rows from before the change keep their remaining time.
    pub(super) rollback_purge: bool,
    /// The latest the neighbor, as our helper, can still hold our routes:
    /// the window its session reported, plus a hold time. `None` when it
    /// cannot hold them.
    pub(super) ours_until: Option<Instant>,
    /// When it is checked next; `None` while a reconnect's session is live.
    pub(super) check_at: Option<Instant>,
    pub(super) logged: bool,
    /// A collision candidate beside the live reconnect. It has its own
    /// identity slot and counter block, so whichever session wins is judged
    /// by its own OPEN; promotion installs the winner's.
    pub(super) candidate: Option<CandidateIdentity>,
}

/// A collision candidate's own identity, beside a retained reconnect.
pub(super) struct CandidateIdentity {
    pub(super) session_id: u64,
    pub(super) slot: RibPeerSlot,
    pub(super) counters: NeighborCounters,
}

/// An unconfirmed withdrawal is due at any import commit. A refused
/// install is conditional on the same honor step running with the same
/// value after the supplier has gone down.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ImportRetry {
    Unconfirmed,
    GracefulShutdown(bool),
    Blackhole(bool),
}

impl ImportRetry {
    /// Both commands install a combined chain, but a refusal can be due
    /// solely to the other setting. Only the tail this step changes belongs
    /// to its retry. Check at refusal, while the supplier is still known.
    pub(super) fn applies_to(self, installed: Option<&PolicyChain>) -> bool {
        let (marker, enabled) = match self {
            Self::GracefulShutdown(enabled) => {
                (rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN, enabled)
            }
            Self::Blackhole(enabled) => (rustbgpd_wire::COMMUNITY_BLACKHOLE, enabled),
            Self::Unconfirmed => return true,
        };
        installed.is_some_and(|chain| chain.honors_community(marker)) != enabled
    }
}

#[derive(Clone, Copy)]
pub(super) enum ImportEdit<'a> {
    Policy { changed_datasets: &'a [String] },
    Snapshot,
    Honor(ImportRetry),
}

/// The checks that end each retention.
pub(super) struct RetentionChecks {
    /// Sessions still on the old policy between Stage and Apply, or between
    /// a commit and the reset it owes them, or ending with replay debt after
    /// Apply. Only their own retirement binds a claim.
    pub(super) claim_on_retirement: HashSet<u64>,
    /// A reconnect can replace the retention before commit. Keep the original
    /// handle and supplier watermark, never just the address or latest owner.
    pub(super) pending_imports: BTreeMap<PeerKey, (PeerId, u64)>,
    /// Independent steps can owe different supplier cutoffs at one address.
    pub(super) outstanding_imports: BTreeMap<(PeerKey, ImportRetry), (PeerId, u64)>,
    /// The one batched RIB retention query in flight.
    pub(super) pass: Option<RetentionPass>,
    /// The retry delay after an unanswered query; doubles to a cap.
    pub(super) backoff: Duration,
    /// The ranges changed: re-check which retained neighbors a range still
    /// admits, once no transaction snapshot is staged.
    pub(super) admission_dirty: bool,
    /// Identity slots of reconnects and collision candidates that no session
    /// owns any more. Read only from the run loop, after the handler that
    /// queued them has joined or aborted those sessions, since a session
    /// still resolves its slot while it stops; then a handle it resolved for
    /// itself is deleted and released.
    pub(super) orphaned: Vec<OrphanSlot>,
}

impl Default for RetentionChecks {
    fn default() -> Self {
        Self {
            pass: None,
            backoff: RETENTION_RETRY,
            claim_on_retirement: HashSet::new(),
            pending_imports: BTreeMap::new(),
            outstanding_imports: BTreeMap::new(),
            admission_dirty: false,
            orphaned: Vec::new(),
        }
    }
}

/// An identity slot no session owns any more, at `peer`. `keep` is the
/// retained handle, which its own deletion releases.
pub(super) struct OrphanSlot {
    pub(super) peer: PeerKey,
    pub(super) slot: RibPeerSlot,
    pub(super) keep: Option<PeerId>,
}

/// The batched retention query in flight, for these neighbors in order,
/// each with the `retained_at` of the retention it asked about.
pub(super) struct RetentionPass {
    pub(super) peers: Vec<(PeerKey, Instant)>,
    pub(super) answer: tokio::task::JoinHandle<Option<Vec<PeerRetention>>>,
    /// Set once every retired session's hand-off is delivered, as the query
    /// goes to the RIB: unset, an unanswered pass ran out waiting for one.
    pub(super) asked: Arc<AtomicBool>,
}

impl PeerManager {
    /// Keep an idle dynamic neighbor's identity when its session's end left
    /// routes retained on either side (`end`). `false` when there is nothing
    /// to keep: nothing retained, its OPEN never validated, or no current
    /// range admits it. Ranges a staged transaction provides do not reject
    /// it: the commit or rollback decides.
    pub(super) fn retain_dynamic_identity(
        &mut self,
        peer: &PeerKey,
        managed: &mut ManagedPeerState,
        last_session: Option<u64>,
        end: SessionEndRetention,
        retired: (RibRegistrationState, u64),
        import_claim_predates_change: bool,
    ) -> bool {
        let Some(accepted) = managed.carry_over_range().cloned() else {
            return false;
        };
        self.retain_dynamic_identity_inner(
            peer,
            accepted,
            managed.transport_config.rib_peer.clone(),
            managed.transport_config.neighbor_counters.clone(),
            managed.remote_asn,
            managed.transport_config.peer.hold_time,
            managed.import_policy.take(),
            last_session,
            end,
            retired,
            import_claim_predates_change,
            false,
        )
    }

    /// Record a retired Established dynamic primary's retention into the
    /// single `retained_dynamic` owner after an RFC 4724 §4.2 takeover. The
    /// record starts dormant (`check_at: None`) because the promoted candidate
    /// is already live; if that candidate fails before Established,
    /// [`Self::resume_retained_dynamic`] activates it without double-counting
    /// the slot or counter block. When the old session reported no retention
    /// (for example a zero peer Restart Time with no helper window), no record
    /// is created, unless the candidate has a slot of its own: then nothing
    /// else would release the old session's.
    pub(super) fn retain_dynamic_after_graceful_takeover(
        &mut self,
        peer: &PeerKey,
        old_session_id: u64,
        new_session_id: u64,
        registration: &RibRegistrationState,
        end: SessionEndRetention,
        import_claim_predates_change: bool,
    ) {
        let Some(managed) = self.peers.get(peer) else {
            return;
        };
        if !managed.is_dynamic || managed.session_id() != new_session_id {
            return;
        }
        let accepted = managed.accepted_dynamic_range.clone();
        let running = &managed.transport_config;
        let running = (running.rib_peer.clone(), running.neighbor_counters.clone());
        let remote_asn = managed.remote_asn;
        let hold_time = managed.transport_config.peer.hold_time;
        // Promotion reuses the primary's installed chain. The new actor
        // still needs it; unlike an idle retirement we cannot move it out.
        let import_policy = if end.theirs {
            managed.import_policy.clone()
        } else {
            None
        };
        // The retired primary had reached Established, so any older dormant
        // retention from a previous reconnect cycle is superseded by its end.
        // Its OPEN found the same neighbor, so they share handle and counts;
        // the promoted candidate may have a slot and a block of its own.
        let (slot, counters) = self
            .remove_retained_dynamic(peer)
            .map_or(running, |retained| (retained.slot, retained.counters));
        let Some(accepted) = accepted else {
            return;
        };
        let last_session = registration.owner(old_session_id);
        self.retain_dynamic_identity_inner(
            peer,
            accepted,
            slot,
            counters,
            remote_asn,
            hold_time,
            import_policy,
            last_session,
            end,
            (registration.clone(), old_session_id),
            import_claim_predates_change,
            true,
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared retained-dynamic constructor for idle teardown and graceful takeover"
    )]
    fn retain_dynamic_identity_inner(
        &mut self,
        peer: &PeerKey,
        accepted: AcceptedDynamicRange,
        slot: RibPeerSlot,
        counters: NeighborCounters,
        remote_asn: u32,
        hold_time: u16,
        import_policy: Option<PolicyChain>,
        last_session: Option<u64>,
        end: SessionEndRetention,
        retired: (RibRegistrationState, u64),
        import_claim_predates_change: bool,
        dormant: bool,
    ) -> bool {
        // A promoted candidate with a slot of its own leaves this one to the
        // record alone, whose next check releases it.
        let sole_owner =
            dormant && (self.rib_peers.get(peer)).is_some_and(|live| !live.is_same(&slot));
        if !(end.theirs || end.ours_for.is_some() || sole_owner) || slot.get().is_none() {
            return false;
        }
        if !self.dynamic_range_admits(&accepted, remote_asn) {
            if !self.config_snapshot_staged && !sole_owner {
                return false;
            }
            // The staged transaction's commit or rollback decides, or the
            // record's next check.
            self.retention.admission_dirty = true;
        }
        let now = Instant::now();
        let hold = Duration::from_secs(u64::from(hold_time));
        let ours_until = end.ours_for.map(|window| now + window + hold);
        let check_at = if dormant {
            None
        } else if end.theirs {
            Some(now)
        } else {
            ours_until
        };
        let mut retained = RetainedDynamicPeer {
            slot,
            last_session,
            import_policy: if end.theirs { import_policy } else { None },
            retired,
            counters,
            accepted,
            remote_asn,
            retained_at: now,
            theirs: end.theirs,
            theirs_until: None,
            rollback_purge: self.pending_import_retention.contains(peer)
                && end.theirs
                && !import_claim_predates_change,
            ours_until,
            // Its routes need the RIB's answer; its hold of ours ends at a
            // known time. Dormant records wait for their live reconnect.
            check_at,
            logged: false,
            candidate: None,
        };
        if !dormant && !end.theirs {
            log_retained(peer, &mut retained, None);
        }
        let claimed = self
            .retention
            .claim_on_retirement
            .remove(&retained.retired.1);
        if claimed
            && retained.theirs
            && let (Some(handle), Some(through)) = (retained.slot.get(), retained.last_session)
        {
            self.retention
                .pending_imports
                .insert(peer.clone(), (handle, through));
        }
        self.retained_dynamic.insert(peer.clone(), retained);
        self.publish_retained_dynamic(peer);
        true
    }

    /// Publish what an idle retained neighbor holds, and until when, for
    /// `rbgp doctor` and dashboards; nothing while its reconnect is live or
    /// once it is gone. Its routes carry the RIB's deadline from the last
    /// check that found them retained; until a check answers, their next
    /// check time.
    pub(super) fn publish_retained_dynamic(&self, peer: &PeerKey) {
        let Some(retained) = self.retained_dynamic.get(peer) else {
            return;
        };
        let (label, range) = (peer.label(), retained_range(retained));
        if retained.check_at.is_none() {
            self.metrics
                .clear_dynamic_neighbor_retention(&label, &range);
            return;
        }
        let now = Instant::now();
        let wall_now = std::time::SystemTime::now();
        // An overdue deadline stays in the past.
        let unix = |at: Instant| {
            let wall = if at >= now {
                wall_now + (at - now)
            } else {
                wall_now - (now - at)
            };
            wall.duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        };
        self.metrics.set_dynamic_neighbor_retention(
            &label,
            &range,
            retained
                .theirs_until
                .or(retained.check_at)
                .filter(|_| retained.theirs)
                .map(unix),
            retained.ours_until.filter(|&until| now < until).map(unix),
        );
    }

    /// The slot for a reconnect from a retained neighbor's address: its
    /// session takes the retained handle once an OPEN from the same AS
    /// validates.
    pub(super) fn retained_dynamic_reconnect_slot(&self, peer: &PeerKey) -> Option<RibPeerSlot> {
        let retained = self.retained_dynamic.get(peer)?;
        retained.slot.get().map(|handle| {
            RibPeerSlot::resume_after_open(handle, retained.remote_asn, retained.theirs)
        })
    }

    /// The reconnect's OPEN came from `peer_asn`. From another AS it is
    /// another speaker, whose session took a new handle: what was retained
    /// for the last one is purged and its identity released, as for a
    /// deleted neighbor. The live neighbor keeps the slot. Returns whether
    /// it released that identity.
    pub(super) fn retained_dynamic_open_from(&mut self, peer: &PeerKey, peer_asn: u32) -> bool {
        let Some(retained) = self
            .retained_dynamic
            .get_mut(peer)
            .filter(|retained| retained.check_at.is_none())
        else {
            return false;
        };
        if retained.remote_asn == peer_asn {
            // The same neighbor: its fresh counter block continues the old.
            if let Some(live) = self.neighbor_counters.get(peer) {
                live.absorb(&retained.counters);
                retained.counters = live.clone();
            }
            return false;
        }
        let previous_asn = retained.remote_asn;
        let handle = retained.slot.get();
        self.remove_retained_dynamic(peer);
        let Some(handle) = handle else {
            return false;
        };
        info!(peer = %peer, previous_asn, peer_asn, "a reconnect from another AS is another speaker: releasing the retained identity");
        self.release_side_handle(handle);
        true
    }

    /// Whether the session whose OPEN came from `peer_asn` is another speaker
    /// on the retained identity itself: it connected beside the last session,
    /// before either was bound to an AS, and shares its slot. The caller must
    /// end it; its next connection gets an identity of its own.
    pub(super) fn shares_another_as_identity(&self, peer: &PeerKey, peer_asn: u32) -> bool {
        self.retained_dynamic.get(peer).is_some_and(|retained| {
            retained.check_at.is_none()
                && retained.remote_asn != peer_asn
                && retained.slot.get() == Some(self.rib_peer_of(peer))
        })
    }

    /// Delete and release a handle the live neighbor does not use, keeping
    /// the series it shares their label with. Never waits for mailbox room:
    /// no session uses the handle, and the deletion reaps no label. The live
    /// neighbor may publish under the label before the RIB handles the
    /// deletion, so the handle is superseded at once and its teardown leaves
    /// the label's gauges to that neighbor.
    fn release_side_handle(&mut self, handle: PeerId) {
        handle.supersede();
        for update in [
            RibUpdate::PeerDeleted {
                peer: handle,
                label: None,
                keep_series: true,
            },
            RibUpdate::ReleasePeer { peer: handle },
        ] {
            let _ = self.defer_rib_update(None, update);
        }
    }

    /// The identity a collision candidate beside a retained reconnect starts
    /// with: its own resume slot and a fresh counter block. `None` when the
    /// address has no retention waiting on a reconnect.
    pub(super) fn retained_dynamic_candidate_identity(
        &self,
        peer: &PeerKey,
    ) -> Option<(RibPeerSlot, NeighborCounters)> {
        self.retained_dynamic
            .get(peer)
            .filter(|retained| retained.check_at.is_none())?;
        Some((
            self.retained_dynamic_reconnect_slot(peer)?,
            NeighborCounters::default(),
        ))
    }

    pub(super) fn note_retained_dynamic_candidate(
        &mut self,
        peer: &PeerKey,
        session_id: u64,
        slot: RibPeerSlot,
        counters: NeighborCounters,
    ) {
        if let Some(retained) = self.retained_dynamic.get_mut(peer) {
            let older = retained.candidate.replace(CandidateIdentity {
                session_id,
                slot,
                counters,
            });
            // An older one that ended in this same turn may have resolved a
            // handle: its OPEN can arrive while it is being closed.
            if let Some(older) = older {
                self.retention.orphaned.push(OrphanSlot {
                    peer: peer.clone(),
                    slot: older.slot,
                    keep: retained.slot.get(),
                });
            }
        }
    }

    /// Whether `peer`'s retention has a collision candidate beside its
    /// reconnect, whose verdict can move the neighbor to another RIB identity.
    pub(super) fn retained_dynamic_candidate_pending(&self, peer: &PeerKey) -> bool {
        self.retained_dynamic
            .get(peer)
            .is_some_and(|retained| retained.candidate.is_some())
    }

    /// The candidate `session_id` was promoted: the live neighbor now runs
    /// on its identity slot and counter block, and a handle the loser
    /// resolves for itself, as late as its own shutdown, is released.
    pub(super) fn promote_retained_dynamic_candidate(&mut self, peer: &PeerKey, session_id: u64) {
        let Some(retained) = self.retained_dynamic.get_mut(peer) else {
            return;
        };
        if retained
            .candidate
            .as_ref()
            .is_none_or(|candidate| candidate.session_id != session_id)
        {
            return;
        }
        let Some(candidate) = retained.candidate.take() else {
            return;
        };
        let keep = retained.slot.get();
        let Some(managed) = self.peers.get_mut(peer) else {
            return;
        };
        let loser = std::mem::replace(
            &mut managed.transport_config.rib_peer,
            candidate.slot.clone(),
        );
        managed.transport_config.neighbor_counters = candidate.counters.clone();
        self.rib_peers.insert(peer.clone(), candidate.slot.clone());
        self.neighbor_counters
            .insert(peer.clone(), candidate.counters);
        self.retention.orphaned.push(OrphanSlot {
            peer: peer.clone(),
            slot: loser,
            keep,
        });
    }

    /// A candidate that is neither pending nor the primary any more lost or
    /// went away: a handle it resolved for itself is released.
    pub(super) fn reconcile_retained_dynamic_candidates(&mut self) {
        let mut orphaned = Vec::new();
        for (peer, retained) in &mut self.retained_dynamic {
            let Some(candidate) = retained.candidate.as_ref() else {
                continue;
            };
            let live = self.peers.get(peer).is_some_and(|managed| {
                managed.session_id() == candidate.session_id
                    || managed
                        .pending_inbound
                        .as_ref()
                        .is_some_and(|pending| pending.session_id == candidate.session_id)
            });
            if live {
                continue;
            }
            orphaned.push(OrphanSlot {
                peer: peer.clone(),
                slot: candidate.slot.clone(),
                keep: retained.slot.get(),
            });
            retained.candidate = None;
        }
        self.retention.orphaned.extend(orphaned);
    }

    /// Release each handle an orphaned slot resolved for itself: not the
    /// retained handle, and not one the live neighbor at its address uses.
    pub(super) fn release_orphaned_retained_handles(&mut self) {
        let mut released = Vec::new();
        for orphan in std::mem::take(&mut self.retention.orphaned) {
            let Some(handle) = orphan.slot.get() else {
                continue;
            };
            if Some(handle) == orphan.keep
                || handle == self.rib_peer_of(&orphan.peer)
                || released.contains(&handle)
            {
                continue;
            }
            released.push(handle);
            self.release_side_handle(handle);
        }
    }

    /// Compare the accepting range in each snapshot, not today's longest
    /// match or the ASN learned at OPEN. A removed range has its own cleanup.
    pub(super) fn claim_retained_dynamic_imports(
        &mut self,
        previous: &crate::config::Config,
        edit: ImportEdit<'_>,
    ) {
        // Validation rejects duplicate effective prefixes in a snapshot.
        fn ranges(
            config: &crate::config::Config,
        ) -> HashMap<(std::net::IpAddr, u8), &crate::config::DynamicNeighborConfig> {
            config
                .dynamic_neighbors
                .iter()
                .filter_map(|range| {
                    let prefix = crate::config::effective_prefix_str(&range.prefix)?;
                    Some((prefix, range))
                })
                .collect()
        }
        let include_primaries = !matches!(edit, ImportEdit::Policy { .. });
        if self.retained_dynamic.is_empty() && (!include_primaries || self.dynamic_peer_count == 0)
        {
            return;
        }
        let current = &self.current_config;
        let old_ranges = ranges(previous);
        let new_ranges = ranges(current);
        let mut by_group = HashMap::new();
        let mut changed = |range: &AcceptedDynamicRange, installed: Option<&PolicyChain>| {
            let key = (range.addr, range.prefix_len);
            let (Some(old_range), Some(new_range)) = (old_ranges.get(&key), new_ranges.get(&key))
            else {
                return false;
            };
            if old_range.peer_group != range.peer_group || new_range.peer_group != range.peer_group
            {
                return false;
            }
            let name = new_range.peer_group.as_str();
            let (old_asn, new_asn) = (old_range.remote_asn, new_range.remote_asn);
            let Some((edited, next)) =
                by_group.entry((name, old_asn, new_asn)).or_insert_with(|| {
                    let old = previous
                        .retained_dynamic_import(range.addr, old_asn, name)
                        .ok()?;
                    let mut new = current
                        .retained_dynamic_import(range.addr, new_asn, name)
                        .ok()?;
                    super::generation::retain_installed_policy(old.as_ref(), &mut new);
                    Some((old != new, new))
                })
            else {
                // A sequential rename can temporarily break the winning reference.
                return true;
            };
            // A sequential honor step changes only one tail. The other can
            // still differ until the next command in this very reload.
            if let ImportEdit::Honor(step) = edit {
                return *edited && step.applies_to(installed);
            }
            // Dataset slots compare by name and kind, not by contents.
            if let ImportEdit::Policy { changed_datasets } = edit
                && !changed_datasets.is_empty()
                && installed.is_some_and(|chain| {
                    changed_datasets
                        .iter()
                        .any(|name| chain.references_dataset(name))
                })
            {
                return true;
            }
            // A range edit only changes future accepts. Do not end a
            // supplier for an unrelated publication or a return to the
            // import it actually ran.
            *edited
                && match (installed, next.as_ref()) {
                    (Some(old), Some(new)) => {
                        !old.same_policies(new) && !super::generation::equivalent_rpol(old, new)
                    }
                    (None, None) => false,
                    _ => true,
                }
        };
        for (peer, retained) in &self.retained_dynamic {
            if retained.theirs
                && let (Some(handle), Some(through)) = (retained.slot.get(), retained.last_session)
                && changed(&retained.accepted, retained.import_policy.as_ref())
            {
                self.retention
                    .pending_imports
                    .insert(peer.clone(), (handle, through));
            }
        }
        if include_primaries {
            for managed in self.peers.values() {
                if managed
                    .carry_over_range()
                    .is_some_and(|range| changed(range, managed.import_policy.as_ref()))
                {
                    self.retention
                        .claim_on_retirement
                        .insert(managed.session_id());
                }
            }
        }
    }

    /// An acknowledged end through the idle member's last registration
    /// settles all its suppliers. A narrower cutoff or a live reconnect
    /// still needs the usual retention check.
    pub(super) fn confirm_retained_end(&mut self, key: &PeerKey, peer: PeerId, through: u64) {
        let Some(retained) = self.retained_dynamic.get_mut(key) else {
            return;
        };
        if retained.slot.get() != Some(peer) || retained.last_session != Some(through) {
            return;
        }
        retained.rollback_purge = false;
        if retained.check_at.is_some() {
            retained.theirs = false;
            retained.theirs_until = None;
            self.publish_retained_dynamic(key);
        }
    }

    /// A range-only stage has no policy Apply. Resolve the stage markers
    /// before giving up ownership, including ends whose idle notice is still
    /// queued. Never transfer a marker to a different primary at that address.
    pub(super) fn claim_ended_staged_imports(&mut self) {
        for id in std::mem::take(&mut self.retention.claim_on_retirement) {
            if let Some(key) = self.peer_key_for_session(id)
                && let Some(managed) = self.peers.get(&key)
                && managed.session_id() == id
                && managed.handle().session_end_retention().theirs
                && let Some(peer) = managed.transport_config.rib_peer.get()
            {
                self.retention.pending_imports.insert(key, (peer, id));
            }
        }
    }

    /// A reconnect from a retained neighbor's address was installed: the
    /// retention waits, unchanged, for its session. `false` when the address
    /// has none.
    pub(super) fn retained_dynamic_reconnected(&mut self, peer: &PeerKey) -> bool {
        let reconnected = self
            .retained_dynamic
            .get_mut(peer)
            .map(|retained| retained.check_at = None)
            .is_some();
        self.publish_retained_dynamic(peer);
        reconnected
    }

    /// A reconnect from a retained neighbor's address went idle. If it never
    /// reached Established, as its session's own end report says, the
    /// retention it waited on stands unchanged and is checked again, and its
    /// counts join the neighbor's. If it did, its own end decides from here
    /// and the old retention is dropped. `false` when nothing was resumed.
    pub(super) fn resume_retained_dynamic(
        &mut self,
        peer: &PeerKey,
        end: SessionEndRetention,
    ) -> bool {
        let Some(retained) = self.retained_dynamic.get_mut(peer) else {
            return false;
        };
        if end.established {
            self.remove_retained_dynamic(peer);
            return false;
        }
        if let Some(live) = self.neighbor_counters.get(peer) {
            retained.counters.absorb(live);
        }
        self.neighbor_counters
            .insert(peer.clone(), retained.counters.clone());
        self.rib_peers.insert(peer.clone(), retained.slot.clone());
        retained.check_at = Some(Instant::now());
        self.publish_retained_dynamic(peer);
        true
    }

    /// The live reconnect itself is being deleted: give the retained slot
    /// back so its deletion releases the identity. The reconnect's slot
    /// (`live`) and a candidate's are queued: either session may still
    /// resolve a handle for itself, from another AS, until it has stopped.
    pub(super) fn take_dormant_retained_dynamic(&mut self, peer: &PeerKey, live: RibPeerSlot) {
        let Some(retained) = self.remove_retained_dynamic(peer) else {
            return;
        };
        self.retention.orphaned.push(OrphanSlot {
            peer: peer.clone(),
            slot: live,
            keep: retained.slot.get(),
        });
        self.rib_peers.insert(peer.clone(), retained.slot);
    }

    /// Remove a retention. Its collision candidate's slot is queued, since
    /// once the retention is gone nothing else would release a handle the
    /// candidate resolved for itself.
    pub(super) fn remove_retained_dynamic(
        &mut self,
        peer: &PeerKey,
    ) -> Option<RetainedDynamicPeer> {
        let mut retained = self.retained_dynamic.remove(peer)?;
        self.metrics
            .clear_dynamic_neighbor_retention(&peer.label(), &retained_range(&retained));
        if let Some(candidate) = retained.candidate.take() {
            self.retention.orphaned.push(OrphanSlot {
                peer: peer.clone(),
                slot: candidate.slot,
                keep: retained.slot.get(),
            });
        }
        Some(retained)
    }

    pub(super) fn next_retained_dynamic_check(&self) -> Option<Instant> {
        if self.retention.pass.is_some() {
            return None;
        }
        self.retained_dynamic
            .values()
            .filter_map(|retained| retained.check_at)
            .min()
    }

    /// Run every due check without waiting: delete what no range admits or
    /// whose hold of ours lapsed, and send one RIB query for the rest.
    pub(super) fn check_due_retained_dynamic(&mut self) {
        if self.retention.pass.is_some() {
            return;
        }
        let now = Instant::now();
        let due: Vec<PeerKey> = self
            .retained_dynamic
            .iter()
            .filter(|(_, retained)| retained.check_at.is_some_and(|at| at <= now))
            .map(|(peer, _)| peer.clone())
            .collect();
        let mut delete = Vec::new();
        let mut ask = Vec::new();
        for peer in due {
            let retained = &self.retained_dynamic[&peer];
            let admitted = self.dynamic_range_admits(&retained.accepted, retained.remote_asn);
            let (theirs, ours_until) = (retained.theirs, retained.ours_until);
            if !admitted && self.config_snapshot_staged {
                // The staged transaction's commit or rollback decides.
                self.retention.admission_dirty = true;
                self.set_retained_check(&peer, Some(now + RETENTION_RECHECK));
            } else if !admitted {
                delete.push(peer);
            } else if theirs {
                ask.push(peer);
            } else if let Some(until) = ours_until.filter(|&until| now < until) {
                self.set_retained_check(&peer, Some(until));
            } else {
                delete.push(peer);
            }
        }
        for peer in delete {
            self.delete_retained_dynamic(&peer);
        }
        if ask.is_empty() {
            return;
        }
        let handles = ask
            .iter()
            .map(|peer| self.retained_dynamic[peer].slot.current(peer.address))
            .collect();
        let retired: Vec<RibRegistrationState> = ask
            .iter()
            .map(|peer| self.retained_dynamic[peer].retired.0.clone())
            .collect();
        let ask = ask
            .into_iter()
            .map(|peer| {
                let retained_at = self.retained_dynamic[&peer].retained_at;
                (peer, retained_at)
            })
            .collect();
        let rib_tx = self.rib_tx.clone();
        let asked = Arc::new(AtomicBool::new(false));
        let sent = Arc::clone(&asked);
        let answer = tokio::spawn(async move {
            let (reply, response) = tokio::sync::oneshot::channel();
            let request = RibUpdate::QueryPeerRetentions {
                peers: handles,
                reply,
            };
            tokio::time::timeout(RETENTION_QUERY_TIMEOUT, async move {
                // Asked ahead of a restart end still held, the RIB would
                // report nothing retained.
                for registration in &retired {
                    registration.delivered().await;
                }
                sent.store(true, Ordering::Release);
                rib_tx.send(request).await.ok()?;
                response.await.ok()
            })
            .await
            .ok()
            .flatten()
        });
        self.retention.pass = Some(RetentionPass {
            peers: ask,
            answer,
            asked,
        });
    }

    pub(super) async fn receive_retention_pass(
        pass: &mut Option<RetentionPass>,
    ) -> Option<Vec<PeerRetention>> {
        match pass {
            Some(pass) => (&mut pass.answer).await.ok().flatten(),
            None => std::future::pending().await,
        }
    }

    /// Apply a retention query's answer: re-arm at the RIB's next timer
    /// while it retains a neighbor's routes, then at the end of the hold of
    /// ours, and delete the neighbor once neither holds. No answer backs off.
    pub(super) fn finish_retention_pass(&mut self, answer: Option<Vec<PeerRetention>>) {
        let Some(pass) = self.retention.pass.take() else {
            return;
        };
        let now = Instant::now();
        let Some(answer) = answer.filter(|answer| answer.len() == pass.peers.len()) else {
            let retry = self.retention.backoff;
            self.retention.backoff = (retry * 2).min(RETENTION_RECHECK);
            if pass.asked.load(Ordering::Acquire) {
                warn!(
                    neighbors = pass.peers.len(),
                    retry_secs = retry.as_secs(),
                    "the RIB did not answer a retained dynamic neighbor check; retrying"
                );
            } else {
                debug!(
                    neighbors = pass.peers.len(),
                    retry_secs = retry.as_secs(),
                    "a retired session's hand-off is still waiting for fleet rows; retrying the retained dynamic neighbor check"
                );
            }
            for (peer, retained_at) in pass.peers {
                if self.retained_dynamic.get(&peer).is_some_and(|retained| {
                    retained.check_at.is_some() && retained.retained_at == retained_at
                }) {
                    self.set_retained_check(&peer, Some(now + retry));
                }
            }
            return;
        };
        self.retention.backoff = RETENTION_RETRY;
        let mut delete = Vec::new();
        let mut publish = Vec::new();
        for ((peer, retained_at), retention) in pass.peers.into_iter().zip(answer) {
            // Gone, live again, or retained anew while the query was out:
            // the answer was about an earlier retention.
            let Some(retained) = self.retained_dynamic.get_mut(&peer).filter(|retained| {
                retained.check_at.is_some() && retained.retained_at == retained_at
            }) else {
                continue;
            };
            retained.theirs = retention.stale_routes > 0;
            let theirs_until = retained.theirs.then(|| {
                retention
                    .next_deadline
                    .unwrap_or(now + RETENTION_RECHECK)
                    .max(now + RETENTION_RETRY)
            });
            retained.theirs_until = theirs_until;
            let next = theirs_until.or(retained.ours_until.filter(|&until| now < until));
            if next.is_some() {
                log_retained(&peer, retained, theirs_until);
                retained.check_at = next;
                publish.push(peer);
            } else {
                delete.push(peer);
            }
        }
        for peer in delete {
            self.delete_retained_dynamic(&peer);
        }
        for peer in publish {
            self.publish_retained_dynamic(&peer);
        }
    }

    /// Delete every idle retained neighbor no current range admits.
    /// Returns how many went.
    pub(super) fn release_unadmitted_retained_dynamic(&mut self) -> usize {
        self.retention.admission_dirty = false;
        let unadmitted: Vec<PeerKey> = self
            .retained_dynamic
            .iter()
            .filter(|(_, retained)| {
                retained.check_at.is_some()
                    && !self.dynamic_range_admits(&retained.accepted, retained.remote_asn)
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in &unadmitted {
            self.delete_retained_dynamic(peer);
        }
        unadmitted.len()
    }

    /// At the limit, give a new address the slot of the oldest neighbor kept
    /// only because it may hold our routes. `false` when there is none: a
    /// neighbor whose routes the RIB retains keeps its slot.
    pub(super) fn evict_retained_dynamic_for_slot(&mut self) -> bool {
        let Some(peer) = self.oldest_evictable_retained_dynamic() else {
            return false;
        };
        info!(peer = %peer, "dynamic neighbor limit reached: evicting the oldest idle neighbor kept only while it may hold our routes");
        self.delete_retained_dynamic(&peer);
        true
    }

    pub(super) fn has_evictable_retained_dynamic(&self) -> bool {
        self.oldest_evictable_retained_dynamic().is_some()
    }

    fn oldest_evictable_retained_dynamic(&self) -> Option<PeerKey> {
        self.retained_dynamic
            .iter()
            .filter(|(_, retained)| retained.check_at.is_some() && !retained.theirs)
            .min_by_key(|(_, retained)| retained.retained_at)
            .map(|(peer, _)| peer.clone())
    }

    /// Delete an idle retained neighbor now, releasing its RIB identity. A
    /// neighbor whose reconnect is live is left to that session.
    pub(super) fn delete_retained_dynamic(&mut self, peer: &PeerKey) {
        if self
            .retained_dynamic
            .get(peer)
            .is_none_or(|retained| retained.check_at.is_none())
        {
            return;
        }
        self.remove_retained_dynamic(peer);
        self.dynamic_peer_count = self.dynamic_peer_count.saturating_sub(1);
        self.refresh_dynamic_neighbor_capacity_metrics();
        self.reap_deleted_peer_metric_series_for_key(peer);
        info!(peer = %peer, "retained dynamic peer deleted");
    }

    /// A static neighbor at an idle retained member's address has started
    /// its session: delete the member and release its identity. The member's
    /// peer-manager and session series were reaped before that session
    /// spawned; the label's are now the static neighbor's. The deletion keeps
    /// them, its handle is superseded, and it is queued under the label so
    /// the add admits it before completing, ahead of the new session's
    /// registration. The RIB then finds no successor and reaps the member's
    /// RIB series, so none of its counts carry over to the new neighbor.
    pub(super) fn retire_replaced_retained_dynamic(&mut self, peer: &PeerKey) {
        if self
            .retained_dynamic
            .get(peer)
            .is_none_or(|retained| retained.check_at.is_none())
        {
            return;
        }
        let Some(retained) = self.remove_retained_dynamic(peer) else {
            return;
        };
        self.dynamic_peer_count = self.dynamic_peer_count.saturating_sub(1);
        self.refresh_dynamic_neighbor_capacity_metrics();
        self.publish_peer_lifecycle_event(
            peer,
            rustbgpd_api::peer_types::SessionLifecycleEventType::PeerRemoved,
            format!("peer {peer} removed"),
        );
        if let Some(handle) = retained.slot.get() {
            handle.supersede();
            let label = self.peer_metric_label(peer);
            for update in [
                RibUpdate::PeerDeleted {
                    peer: handle,
                    label: None,
                    keep_series: true,
                },
                RibUpdate::ReleasePeer { peer: handle },
            ] {
                let _ = self.defer_rib_update(Some(label.clone()), update);
            }
        }
        info!(peer = %peer, "retained dynamic peer replaced by a static neighbor");
    }

    fn set_retained_check(&mut self, peer: &PeerKey, at: Option<Instant>) {
        if let Some(retained) = self.retained_dynamic.get_mut(peer) {
            retained.check_at = at;
        }
    }
}

/// The accepted range a retained neighbor's series name.
fn retained_range(retained: &RetainedDynamicPeer) -> String {
    format!(
        "{}/{}",
        retained.accepted.addr, retained.accepted.prefix_len
    )
}

/// Log a retention once, with what it holds and until when.
fn log_retained(peer: &PeerKey, retained: &mut RetainedDynamicPeer, theirs_until: Option<Instant>) {
    if retained.logged {
        return;
    }
    retained.logged = true;
    let now = Instant::now();
    let secs = |at: Option<Instant>| at.map(|at| at.saturating_duration_since(now).as_secs());
    info!(
        peer = %peer,
        retains_its_routes = retained.theirs,
        its_routes_next_timer_secs = secs(theirs_until),
        may_hold_ours_for_secs = secs(retained.ours_until),
        "idle dynamic neighbor keeps its identity while graceful restart retention lasts"
    );
}
