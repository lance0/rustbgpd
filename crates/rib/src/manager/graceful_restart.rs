use crate::PeerId;
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::ops::Deref;

use rustbgpd_wire::{Afi, Ipv4Prefix, Prefix, Safi};
use tracing::info;

use super::RibManager;
use super::helpers::{LlgrPeerConfig, gauge_val, prefix_family};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use crate::route::BgpLsFamily;
use crate::update::{GrRetentionFamilyState, GrRetentionPhase};

fn extend_llgr_affected<K: Eq + Hash>(
    affected: &mut HashSet<K>,
    keys: impl IntoIterator<Item = K>,
    checkpoint: &mut impl FnMut(),
) {
    #[cfg(test)]
    let capacity = affected.capacity();
    checkpoint();
    for key in keys {
        checkpoint();
        affected.insert(key);
    }
    checkpoint();
    #[cfg(test)]
    assert_eq!(
        affected.capacity(),
        capacity,
        "LLGR affected-key transfer must not grow"
    );
}

/// The mark, promotion, End-of-RIB sweep and re-selection a source's retained
/// unicast routes still owe. The departure job owns them, and no message or
/// timer of the source runs meanwhile, so only the job's pages change the
/// source's table.
pub(super) struct RetentionPages {
    /// How a page marks its routes stale. None if they are already.
    mark: Option<RetentionMark>,
    /// Prefixes the source left in a page: the mark, `NO_LLGR` or End-of-RIB
    /// deleted every path. Sorted, because the cursor moves in prefix order.
    left: Vec<Prefix>,
    /// The last prefix of the source's table that has had its page.
    after: Option<Prefix>,
    /// Families whose GR-stale routes enter the LLGR phase in their page.
    promote: Vec<(Afi, Safi)>,
    /// Set for an End-of-RIB, whose pages do nothing else.
    end_of_rib: Option<EndOfRibSweep>,
    /// Every prefix has had its page. The last one may still be publishing.
    pub(super) done: bool,
}

/// The mark of a restart: what happens to a route that is GR-stale already.
pub(super) struct RetentionMark {
    /// The families that keep it (RFC 8538 N bit, RFC 9494 §4.2), or have
    /// none. RFC 4724 §4.2 deletes it in the others.
    keep_gr_stale: Vec<(Afi, Safi)>,
    /// File it under this supplier generation.
    inherit: Option<u32>,
}

/// The unicast family whose stale routes end, at its End-of-RIB or because the
/// new OPEN did not preserve them.
#[derive(Clone, Copy)]
pub(super) struct EndOfRibSweep {
    pub(super) family: (Afi, Safi),
    /// GR-stale routes end.
    pub(super) gr: bool,
    /// LLGR-stale routes end. Only an OPEN can keep them.
    pub(super) llgr: bool,
    /// The original LLST ran out first. The wait for End-of-RIB goes on.
    pub(super) expiry: bool,
}

impl RetentionPages {
    pub(super) fn new(mark: Option<RetentionMark>, promote: Vec<(Afi, Safi)>) -> Self {
        Self {
            mark,
            left: Vec::new(),
            after: None,
            promote,
            end_of_rib: None,
            done: false,
        }
    }

    /// `owed` is whether the family has any route to resolve.
    pub(super) fn for_end_of_rib(sweep: EndOfRibSweep, owed: bool) -> Self {
        // IPv4 prefixes sort first.
        let last_ipv4 = Prefix::V4(Ipv4Prefix::new(std::net::Ipv4Addr::BROADCAST, 32));
        Self {
            after: (sweep.family.0 == Afi::Ipv6).then_some(last_ipv4),
            end_of_rib: Some(sweep),
            done: !owed,
            ..Self::new(None, Vec::new())
        }
    }

    pub(super) fn end_of_rib(&self) -> Option<EndOfRibSweep> {
        self.end_of_rib
    }

    #[cfg(test)]
    pub(super) fn left_capacity(&self) -> usize {
        self.left.capacity()
    }

    pub(super) fn source_left_any(&self) -> bool {
        !self.left.is_empty()
    }

    pub(super) fn source_left(&self, prefix: &Prefix) -> bool {
        self.left.binary_search(prefix).is_ok()
    }
}

/// A peer's configured End-of-RIB wait and the upper bound on routes that
/// have already survived a reset before End-of-RIB.
#[derive(Default)]
pub(super) struct GrStaleTimer {
    pub(super) seconds: u64,
    inherited_deadline: Option<tokio::time::Instant>,
}

/// Deadline registry with a cached minimum. The actor loop probes the
/// nearest refresh, ORF and grace deadlines on every iteration; with the
/// cache that probe is O(1) while the registry is untouched, and the only full
/// scan happens on the first probe after an entry whose deadline equals the
/// cached minimum is removed or overwritten — conservative on ties: any tied
/// entry invalidates, even when another entry still holds that deadline.
/// Inserts fold into the cache directly.
///
/// Reads go through `Deref`; every mutation goes through the methods below
/// so the cache can never be bypassed. Values are never handed out `&mut`.
#[derive(Debug)]
pub(super) struct DeadlineMap<K> {
    map: HashMap<K, tokio::time::Instant>,
    min: Option<tokio::time::Instant>,
    /// True when `min` may be wrong and the next probe must rescan.
    stale: bool,
}

impl<K> Default for DeadlineMap<K> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            min: None,
            stale: false,
        }
    }
}

impl<K: Eq + Hash> DeadlineMap<K> {
    pub(super) fn insert(
        &mut self,
        key: K,
        deadline: tokio::time::Instant,
    ) -> Option<tokio::time::Instant> {
        let prev = self.map.insert(key, deadline);
        if let Some(prev) = prev {
            self.note_removed(prev);
        }
        if !self.stale {
            self.min = Some(self.min.map_or(deadline, |min| min.min(deadline)));
        }
        prev
    }

    pub(super) fn remove<Q>(&mut self, key: &Q) -> Option<tokio::time::Instant>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let prev = self.map.remove(key);
        if let Some(prev) = prev {
            self.note_removed(prev);
        }
        prev
    }

    /// Keep only the entries whose key satisfies `keep`.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        let before = self.map.len();
        self.map.retain(|key, _| keep(key));
        if self.map.len() != before {
            // The dropped entries are not known here; rescan lazily.
            self.stale = !self.map.is_empty();
            if self.map.is_empty() {
                self.min = None;
            }
        }
    }

    /// Nearest deadline, or `None` when the registry is empty. O(1) unless
    /// the cached minimum was invalidated since the last probe.
    pub(super) fn min(&mut self) -> Option<tokio::time::Instant> {
        if self.stale {
            self.min = self.map.values().copied().min();
            self.stale = false;
        }
        self.min
    }

    #[cfg(test)]
    pub(super) fn is_stale(&self) -> bool {
        self.stale
    }

    /// Account for a removed or overwritten deadline. Invalidates on value
    /// equality with the cached minimum, so with tied minima removing any one
    /// of them forces a rescan (the cache never returns a stale answer, it
    /// just rescans more often than strictly necessary).
    fn note_removed(&mut self, removed: tokio::time::Instant) {
        if self.map.is_empty() {
            self.min = None;
            self.stale = false;
        } else if self.min == Some(removed) {
            self.stale = true;
        }
    }
}

impl<K> Deref for DeadlineMap<K> {
    type Target = HashMap<K, tokio::time::Instant>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<'a, K> IntoIterator for &'a DeadlineMap<K> {
    type Item = (&'a K, &'a tokio::time::Instant);
    type IntoIter = std::collections::hash_map::Iter<'a, K, tokio::time::Instant>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

#[derive(Clone, Copy)]
pub(super) enum StaleExpiry {
    Gr(tokio::time::Instant),
    Llgr(tokio::time::Instant),
}

impl StaleExpiry {
    pub(super) fn timer(self) -> super::ExpiryTimer {
        match self {
            Self::Gr(_) => super::ExpiryTimer::GrStale,
            Self::Llgr(_) => super::ExpiryTimer::LlgrStale,
        }
    }
}

impl RibManager {
    /// Publish `bgp_gr_stale_routes{peer}` from the peer's maintained stale
    /// counters: every route held GR- or LLGR-stale, across every family
    /// table. A partial-GR peer holds both kinds at once, so both count.
    pub(super) fn publish_gr_stale_routes(&self, peer: PeerId) {
        let Some(peer_label) = Self::owned_label(peer) else {
            return;
        };
        self.metrics.set_gr_stale_routes(
            &peer_label,
            i64::try_from(self.retained_stale_count(peer)).unwrap_or(i64::MAX),
        );
    }

    /// The `peer` label `peer`'s own gauge writes go under, or `None` for a
    /// superseded handle: a newer identity holds its label, and the handle's
    /// deletion publishes that identity's values there
    /// ([`crate::PeerId::supersede`]).
    pub(super) fn owned_label(peer: PeerId) -> Option<String> {
        (!peer.is_superseded()).then(|| peer.label())
    }

    /// Routes `peer` holds GR- or LLGR-stale, from maintained counters.
    pub(super) fn retained_stale_count(&self, peer: PeerId) -> u64 {
        self.ribs
            .get(&peer)
            .map_or(0, crate::adj_rib_in::AdjRibIn::retained_stale_count)
    }

    /// Republish `bgp_gr_stale_routes` after a route receipt changed the
    /// peer's count from `before`. Receipts re-advertise or withdraw stale
    /// routes without passing a retention transition, so they publish here;
    /// a peer whose count did not move (every peer with nothing retained)
    /// gains no series.
    pub(super) fn republish_gr_stale_routes_if_moved(&self, peer: PeerId, before: u64) {
        if self.retained_stale_count(peer) != before {
            self.publish_gr_stale_routes(peer);
        }
    }

    /// Every peer that may hold GR/LLGR retention, from the same three maps
    /// [`Self::gr_retention_snapshot`] reads. Map keys only: bounded by the
    /// retained peer-family count, never by routes. A superseded identity is
    /// among them until its deletion arrives.
    pub(super) fn gr_retention_peers(&self) -> std::collections::BTreeSet<PeerId> {
        self.gr_peers
            .keys()
            .chain(self.llgr_peers.keys())
            .chain(self.llgr_stale_deadlines.owners())
            .copied()
            .collect()
    }

    /// Helper-side retention rows for `peer`, read from the same deadline
    /// registries the GR/LLGR timer arms sweep from. A family in `gr_peers`
    /// reports the GR phase (restart while the session is absent, awaiting
    /// End-of-RIB once it is back); a family with only an LLGR deadline
    /// reports `llgr`. A GR-phase family that also kept its original LLGR
    /// deadline across a reconnect reports the earlier of the two.
    ///
    /// The phase and deadline reads are map lookups and the stale counts
    /// come from the Adj-RIB-In's maintained counters, so a row costs
    /// O(families) and a list or doctor read never scans routes.
    pub(super) fn gr_retention_snapshot(&self, peer: PeerId) -> Vec<GrRetentionFamilyState> {
        let gr_families = self.gr_peers.get(&peer);
        let llgr_families = self.llgr_peers.get(&peer);
        let mut rows: Vec<((Afi, Safi), GrRetentionPhase, Option<tokio::time::Instant>)> =
            Vec::new();
        if let Some(families) = gr_families {
            let present = self.outbound_peers.contains_key(&peer)
                || self.live_sessions.get(&peer).is_some_and(|s| !s.is_empty());
            let phase = if present {
                GrRetentionPhase::GrAwaitingEor
            } else {
                GrRetentionPhase::GrRestart
            };
            let deadline = self.gr_stale_deadlines.get(&peer).copied();
            rows.extend(families.iter().map(|&family| (family, phase, deadline)));
        }
        rows.extend(
            llgr_families
                .into_iter()
                .flatten()
                .filter(|family| gr_families.is_none_or(|gr| !gr.contains(family)))
                .map(|&family| (family, GrRetentionPhase::Llgr, None)),
        );
        // Keyed LLGR deadline lookups, never a walk of every peer's entries.
        // A deadline can outlive both family maps (an LLGR-stale family the
        // re-established session did not promote again), so every family the
        // RIB can hold routes in is probed too.
        for &(_, afi, safi) in rustbgpd_wire::CONFIGURED_FAMILIES {
            if !rows.iter().any(|row| row.0 == (afi, safi)) {
                rows.push(((afi, safi), GrRetentionPhase::Llgr, None));
            }
        }
        rows.retain_mut(|(family, phase, deadline)| {
            let llgr = self
                .llgr_stale_deadlines
                .get(&(peer, family.0, family.1))
                .copied();
            if let Some(llgr) = llgr {
                *deadline = Some(deadline.map_or(llgr, |d| d.min(llgr)));
            }
            // A probed family is kept only when it holds an LLGR deadline.
            llgr.is_some()
                || *phase != GrRetentionPhase::Llgr
                || llgr_families.is_some_and(|families| families.contains(family))
        });
        if rows.is_empty() {
            return Vec::new();
        }
        let rib = self.ribs.get(&peer);
        let now = tokio::time::Instant::now();
        let mut out: Vec<GrRetentionFamilyState> = rows
            .into_iter()
            .map(|((afi, safi), phase, deadline)| GrRetentionFamilyState {
                afi,
                safi,
                phase,
                remaining_secs: deadline.map(|d| {
                    let left = d.saturating_duration_since(now);
                    left.as_secs() + u64::from(left.subsec_nanos() > 0)
                }),
                stale_routes: rib.map_or(0, |rib| {
                    rib.stale_route_counts()
                        .find(|(family, _)| *family == (afi, safi))
                        .map_or(0, |(_, counts)| counts.total())
                }),
            })
            .collect();
        out.sort_by_key(|row| (row.afi as u16, row.safi as u8));
        out
    }

    pub(super) fn arm_gr_timer(&mut self, peer: PeerId, stale_routes_time: u64, wait: u64) {
        let timer = self.gr_stale_timers.entry(peer).or_default();
        timer.seconds = stale_routes_time;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
        self.gr_stale_deadlines.insert(
            peer,
            timer
                .inherited_deadline
                .map_or(deadline, |cap| cap.min(deadline)),
        );
    }

    /// Only the accepted end or a replacement naming the retired session
    /// consumes this restriction. Neither GR nor direct LLGR can renew it.
    pub(super) fn reset_retention_phases(
        &mut self,
        peer: PeerId,
        restart_time: u16,
        mut gr: Vec<(Afi, Safi)>,
        llgr: &mut Vec<rustbgpd_wire::LlgrFamily>,
        local_llst: u32,
    ) -> (
        crate::update::RetainedFamilies,
        crate::update::RetainedFamilies,
    ) {
        if let Some(expired) = self.llgr_expired_before_sync.remove(&peer) {
            gr.retain(|family| !expired.contains(family));
            llgr.retain(|entry| !expired.contains(&(entry.afi, entry.safi)));
        }
        crate::update::retention_phases(restart_time, gr, llgr, local_llst)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "GR peer-up carries negotiated restart and LLGR session state together"
    )]
    pub(super) fn handle_peer_graceful_restart(
        &mut self,
        peer: PeerId,
        session_id: u64,
        restart_time: u16,
        stale_routes_time: u64,
        gr_families: Vec<(Afi, Safi)>,
        peer_notification_gr: bool,
        peer_llgr_capable: bool,
        mut peer_llgr_families: Vec<rustbgpd_wire::LlgrFamily>,
        llgr_stale_time: u32,
    ) -> bool {
        // Same session-identity dispatch as `handle_peer_down`: a GR-down
        // from a superseded session (RFC 4271 §6.8 collision loser
        // processed after the winner's `PeerUp`) must not mark the
        // surviving session's routes stale or deregister its outbound
        // sender. A GR-down of the ACTIVE session while another live
        // session remains fails the registration over instead of entering
        // GR retention: stale-path retention exists to bridge a session
        // that is gone, but here an Established session for the address
        // is present and can be refreshed immediately — strictly better
        // than deadline-bounded staleness for a session that is not
        // coming back. When the id matches the registered session and no
        // other live session exists, GR stale-path retention proceeds
        // exactly as before stamping.
        use super::peer_lifecycle::SessionTeardownDisposition;
        if self.superseded_session.get(&peer) == Some(&session_id)
            && self.late_session_end_is_stale(peer, session_id, true)
        {
            return false;
        }
        match self.classify_session_teardown(peer, session_id, "PeerGracefulRestart") {
            SessionTeardownDisposition::DiscardStale => return false,
            SessionTeardownDisposition::FailOver => {
                self.fail_over_registration(peer, session_id, "PeerGracefulRestart");
                self.settle_selection_sessions();
                return true;
            }
            SessionTeardownDisposition::NoRegistration
            | SessionTeardownDisposition::TeardownActive => {}
        }

        // Families that skip the GR phase are retained too, and enter the
        // LLGR phase at once (RFC 9494 §4.2).
        let llgr_active = peer_llgr_capable && llgr_stale_time > 0;
        let (gr_families, llgr_only) = self.reset_retention_phases(
            peer,
            restart_time,
            gr_families,
            &mut peer_llgr_families,
            if llgr_active { llgr_stale_time } else { 0 },
        );
        if gr_families.is_empty() && llgr_only.is_empty() {
            self.peer_down_teardown_inner(peer, true);
            self.prune_after_peer_down();
            self.settle_selection_sessions();
            return true;
        }
        info!(%peer, restart_time, stale_routes_time, llgr_stale_time, "peer entered graceful restart");
        let inherit = self.record_retiring_supplier(peer, session_id);
        self.retention_owner.insert(peer, session_id);
        let retained: Vec<(Afi, Safi)> = gr_families.iter().chain(&llgr_only).copied().collect();
        let llgr_config = LlgrPeerConfig {
            peer_llgr_capable,
            peer_llgr_families,
            local_llgr_stale_time: llgr_stale_time,
            stale_routes_time,
        };
        let keep_gr_stale = if peer_notification_gr {
            retained.clone()
        } else {
            llgr_config.kept_across_restarts(&retained)
        };
        let large = self.needs_paged_retention(peer);
        let refused = large
            .then(|| {
                let flags_only = self.entry_only_flags(peer, &gr_families, &keep_gr_stale);
                self.paged_retention_refusal(peer, &retained, flags_only)
            })
            .flatten();
        let paged = large && refused.is_none();

        let original_rows = self.with_selection_readiness(|manager| {
            manager.mark_gr_retention_with_readiness(
                peer,
                &retained,
                &llgr_only,
                &keep_gr_stale,
                inherit,
                paged,
            )
        });
        // No RTC membership rebuild here even when routes were deleted:
        // `clear_outbound_peer_state` below drops this peer's
        // `peer_rt_membership` entry with the rest of the outbound state,
        // and the re-establish path (`register_active_session`) re-derives
        // membership from the preserved (stale) RTC Adj-RIB-In — which by
        // then reflects any deletions made above.

        // Shared per-session outbound teardown (Adj-RIB-Out, export
        // policies/stats, ORF filter + gate, refresh state, ...). Peer
        // identity maps survive — the peer is expected back under GR. A
        // paged entry's job is live by now, so it also frees these tables.
        self.clear_outbound_peer_state(peer);

        self.settle_ended_session_retention(
            peer,
            gr_families,
            &llgr_only,
            llgr_config,
            u64::from(restart_time),
        );

        self.metrics.set_gr_active(&peer.label(), true);
        // The last page does these. An emptied table starts none.
        if !paged || !self.paging_retention() {
            self.prune_stale_suppliers(peer);
            self.publish_gr_stale_routes(peer);
            self.finish_unpaged_retention(peer, refused, original_rows);
        }
        self.settle_selection_sessions();
        true
    }

    /// Record what an ended session retains, once its routes are marked:
    /// `gr` families wait in the GR phase for `wait` seconds and `llgr_only`
    /// families enter the LLGR phase. Used whether the end arrived before
    /// its replacement's `PeerUp` or that `PeerUp` applies it, so both
    /// orders leave the same waiters, timers and LLGR parameters. State from
    /// an earlier cycle survives only as the original LLST of a family that
    /// is still retained.
    pub(super) fn settle_ended_session_retention(
        &mut self,
        peer: PeerId,
        gr: Vec<(Afi, Safi)>,
        llgr_only: &[(Afi, Safi)],
        config: LlgrPeerConfig,
        wait: u64,
    ) {
        // The mark withdrew every other family.
        let ended: Vec<_> = self
            .llgr_stale_deadlines
            .for_peer(peer)
            .iter()
            .map(|&(key, _)| key)
            .filter(|&(_, afi, safi)| {
                !gr.contains(&(afi, safi)) && !llgr_only.contains(&(afi, safi))
            })
            .collect();
        for key in ended {
            self.llgr_stale_deadlines.remove(&key);
        }
        self.llgr_peers.remove(&peer);
        if gr.is_empty() {
            self.gr_peers.remove(&peer);
            self.gr_stale_deadlines.remove(&peer);
            self.gr_stale_timers.remove(&peer);
        } else {
            self.arm_gr_timer(peer, config.stale_routes_time, wait);
            self.gr_peers.insert(peer, gr.into_iter().collect());
        }
        if !llgr_only.is_empty() {
            info!(%peer, families = ?llgr_only, "families with zero Restart Time enter the LLGR stale phase");
            if self.paging_retention() {
                // The entry's pages promote them.
                self.arm_llgr_deadlines(peer, llgr_only.to_vec(), &[], &config);
            } else {
                self.enter_llgr_phase(peer, llgr_only, &config, None);
            }
        }
        self.llgr_peer_config.insert(peer, config);
    }

    /// GR entry's retention work under the changing-count readiness owner
    /// the caller holds: mark the retained families stale, withdraw the
    /// rest, and re-select every key whose result can change. Each walk
    /// checkpoints every visited route (vacant unicast slots included),
    /// removal and transfer; the affected sets are reserved from the table
    /// sizes they are drawn from.
    ///
    /// Ordinary GR changes only the retention flag, even for contested
    /// prefixes and receivers that rank every path. Keep the stored winner
    /// in sync without selecting again. Deletions and LLGR promotion still
    /// require selection; the caller promotes `llgr_only` families next.
    ///
    /// With `paged` all of this, and the promotion, is left to the pages of a
    /// departure job. Nothing reads the table's staleness meanwhile: the job
    /// holds its reads, its timers and every UPDATE that shares a prefix.
    #[expect(
        clippy::too_many_lines,
        reason = "one GR-entry owner covers all seven family tables, selection and cleanup"
    )]
    pub(super) fn mark_gr_retention_with_readiness(
        &mut self,
        peer: PeerId,
        retained: &[(Afi, Safi)],
        llgr_only: &[(Afi, Safi)],
        keep_gr_stale: &[(Afi, Safi)],
        inherit: Option<u32>,
        paged: bool,
    ) -> usize {
        const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
        // A second reset must not renew the End-of-RIB wait for previously
        // stale routes (RFC 8538 §§4.1, 9), or a peer that keeps dropping would
        // never reach the LLGR phase. All GR families use the peer timer.
        if let Some(timer) = self.gr_stale_timers.get_mut(&peer) {
            timer.inherited_deadline = if self.ribs.get(&peer).is_some_and(|rib| {
                keep_gr_stale
                    .iter()
                    .any(|&family| rib.gr_stale_family_len(family) != 0)
            }) {
                self.gr_stale_deadlines.get(&peer).copied()
            } else {
                None
            };
        }
        self.restart_release_selection(peer);
        if paged {
            self.stamp_received_write(peer);
            // The mark deletes nothing from a family without GR-stale routes.
            // Its pages then only set flags, and count no selection work.
            let mut keep_gr_stale = keep_gr_stale.to_vec();
            if let Some(rib) = self.ribs.get(&peer) {
                let unicast = [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::Unicast));
                let clean = |family: &_| rib.gr_stale_family_len(*family) == 0;
                keep_gr_stale.extend(unicast.into_iter().filter(clean));
            }
            let mark = RetentionMark {
                keep_gr_stale,
                inherit,
            };
            self.start_paged_retention(peer, Some(mark), llgr_only.to_vec());
            return 0;
        }
        let readiness = self.replacement_readiness.clone();
        let mut mark = || super::replacement_readiness_checkpoint_at(&readiness, "gr_mark", false);
        let mut inventory =
            || super::replacement_readiness_checkpoint_at(&readiness, "gr_inventory", false);
        let mut cleanup =
            || super::replacement_readiness_checkpoint_at(&readiness, "gr_intern_cleanup", false);
        inventory();
        // Every affected key is drawn from the table it was retained in.
        let bounds = self
            .ribs
            .get(&peer)
            .map_or([0; 7], crate::adj_rib_in::AdjRibIn::family_table_lengths);
        let mut affected = HashSet::with_capacity(bounds[0]);
        inventory();
        let mut fs_affected = HashSet::with_capacity(bounds[1]);
        inventory();
        let mut evpn_affected = HashSet::with_capacity(bounds[2]);
        inventory();
        let mut bgpls_affected = HashSet::with_capacity(bounds[3]);
        inventory();
        let mut vpn_affected = HashSet::with_capacity(bounds[4]);
        inventory();
        let mut labeled_affected = HashSet::with_capacity(bounds[5]);
        inventory();
        let mut rtc_affected = HashSet::with_capacity(bounds[6]);
        inventory();
        #[cfg(test)]
        let reserved = [
            affected.capacity(),
            fs_affected.capacity(),
            evpn_affected.capacity(),
            bgpls_affected.capacity(),
            vpn_affected.capacity(),
            labeled_affected.capacity(),
            rtc_affected.capacity(),
        ];

        let bmp_in_post_wanted = self.bmp_in_post_wanted();
        let mut bmp_in_post_unicast_keys: Vec<(Prefix, u32)> = Vec::new();
        if let Some(rib) = self.ribs.get_mut(&peer) {
            // Outside `keep_gr_stale`, withdraw keys already GR-stale at the
            // preceding restart (RFC 4724 §4.2). LLGR-stale ones keep their
            // own deadline in either case.
            for &family in retained {
                let retain_gr_stale = keep_gr_stale.contains(&family);
                let keys = rib.mark_stale_keys_with_checkpoint(
                    family,
                    retain_gr_stale,
                    inherit,
                    &mut mark,
                );
                if bmp_in_post_wanted {
                    bmp_in_post_unicast_keys.extend(keys.iter().copied());
                }
                extend_llgr_affected(
                    &mut affected,
                    keys.into_iter().map(|(prefix, _)| prefix),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut fs_affected,
                    rib.mark_stale_flowspec_with_checkpoint(family, retain_gr_stale, &mut mark),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut vpn_affected,
                    rib.mark_stale_vpn_with_checkpoint(family, retain_gr_stale, &mut mark),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut labeled_affected,
                    rib.mark_stale_labeled_with_checkpoint(family, retain_gr_stale, &mut mark),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut bgpls_affected,
                    rib.mark_stale_bgpls_with_checkpoint(family, retain_gr_stale, &mut mark),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut rtc_affected,
                    rib.mark_stale_rtc_with_checkpoint(family, retain_gr_stale, &mut mark),
                    &mut inventory,
                );
            }
            if retained.contains(&EVPN) {
                extend_llgr_affected(
                    &mut evpn_affected,
                    rib.mark_stale_evpn_with_checkpoint(
                        EVPN,
                        keep_gr_stale.contains(&EVPN),
                        &mut mark,
                    ),
                    &mut inventory,
                );
            }
            let withdrawn = rib.withdraw_families_except_keys_with_checkpoint(retained, &mut mark);
            if !withdrawn.is_empty() {
                info!(%peer, count = withdrawn.len(), "withdrew non-GR family routes");
            }
            if bmp_in_post_wanted {
                bmp_in_post_unicast_keys.extend(withdrawn.iter().copied());
            }
            extend_llgr_affected(
                &mut affected,
                withdrawn.into_iter().map(|(prefix, _)| prefix),
                &mut inventory,
            );
            // RFC 4724-critical negative: only families IN the peer's
            // advertised GR capability are retained. A negotiated typed
            // family whose tuple is absent from `retained` is withdrawn
            // outright — mirroring the EVPN not-in-gr arm below.
            if [
                (Afi::Ipv4, Safi::FlowSpec),
                (Afi::Ipv6, Safi::FlowSpec),
                (Afi::Ipv4, Safi::FlowSpecVpn),
                (Afi::Ipv6, Safi::FlowSpecVpn),
            ]
            .iter()
            .any(|family| !retained.contains(family))
            {
                let mut keys = Vec::with_capacity(rib.flowspec_len());
                mark();
                keys.extend(
                    rib.iter_flowspec()
                        .inspect(|_| mark())
                        .filter(|route| !retained.contains(&route.family()))
                        .map(crate::route::FlowSpecRoute::key),
                );
                for key in keys {
                    mark();
                    rib.withdraw_flowspec(&key);
                    fs_affected.insert(crate::route::FlowSpecKey {
                        afi: key.afi,
                        rd: key.rd,
                        rule: key.rule,
                    });
                    mark();
                }
            }
            for &family in &[(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)] {
                if !retained.contains(&family) {
                    let mut keys = Vec::with_capacity(rib.vpn_len());
                    mark();
                    keys.extend(
                        rib.iter_vpn_slots()
                            .inspect(|_| mark())
                            .flatten()
                            .filter(|r| r.afi_safi() == family)
                            .map(crate::route::VpnRibRoute::key),
                    );
                    for key in keys {
                        mark();
                        rib.withdraw_vpn(&key);
                        vpn_affected.insert(key);
                        mark();
                    }
                }
            }
            for &family in &[
                (Afi::Ipv4, Safi::LabeledUnicast),
                (Afi::Ipv6, Safi::LabeledUnicast),
            ] {
                if !retained.contains(&family) {
                    let mut keys = Vec::with_capacity(rib.labeled_len());
                    mark();
                    keys.extend(
                        rib.iter_labeled_slots()
                            .inspect(|_| mark())
                            .flatten()
                            .filter(|r| r.afi_safi() == family)
                            .map(crate::route::LabeledRibRoute::key),
                    );
                    for key in keys {
                        mark();
                        rib.withdraw_labeled(&key);
                        labeled_affected.insert(key);
                        mark();
                    }
                }
            }
            for &family in &[(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)] {
                if !retained.contains(&family)
                    && let Some(fam) = BgpLsFamily::from_afi_safi(family.0, family.1)
                {
                    let mut keys = Vec::with_capacity(rib.bgpls_len());
                    mark();
                    keys.extend(
                        rib.iter_bgpls()
                            .inspect(|_| mark())
                            .filter(|r| r.family == fam)
                            .map(crate::route::BgpLsRibRoute::key),
                    );
                    for key in keys {
                        mark();
                        rib.withdraw_bgpls(&key);
                        bgpls_affected.insert(key);
                        mark();
                    }
                }
            }
            // RTC has a single family tuple (AFI 1 / SAFI 132).
            if !retained.contains(&crate::route::RtcRibRouteKey::afi_safi()) {
                let mut keys = Vec::with_capacity(rib.rtc_len());
                mark();
                keys.extend(
                    rib.iter_rtc()
                        .inspect(|_| mark())
                        .map(crate::route::RtcRibRoute::key),
                );
                for key in keys {
                    mark();
                    rib.withdraw_rtc(&key);
                    rtc_affected.insert(key);
                    mark();
                }
            }
            // EVPN has a single family tuple; drop every EVPN route if the
            // peer didn't advertise GR for (L2Vpn, Evpn).
            if !retained.contains(&EVPN) {
                let mut keys = Vec::with_capacity(rib.evpn_len());
                mark();
                keys.extend(
                    rib.iter_evpn()
                        .inspect(|_| mark())
                        .map(crate::route::EvpnRibRoute::key),
                );
                for key in keys {
                    mark();
                    rib.withdraw_evpn(&key);
                    evpn_affected.insert(key);
                    mark();
                }
            }
        }

        let metadata_only = self.gr_metadata_only();
        let unicast_flags = self.gr_unicast_flags_only();
        let mut skipped = false;
        if let Some(rib) = self.ribs.get(&peer) {
            for route in rib.iter_slots().inspect(|_| inventory()).flatten() {
                if unicast_flags {
                    if !llgr_only.contains(&prefix_family(&route.prefix)) {
                        self.loc_rib.copy_winner_staleness(route);
                    }
                    skipped = true;
                } else {
                    affected.insert(route.prefix);
                }
            }
            for route in rib.iter_flowspec().inspect(|_| inventory()) {
                if retained.contains(&route.family()) {
                    if metadata_only {
                        self.loc_rib.copy_flowspec_staleness(route);
                    } else {
                        fs_affected.insert(route.selection_key());
                    }
                }
            }
            if retained.contains(&EVPN) {
                for route in rib.iter_evpn().inspect(|_| inventory()) {
                    evpn_affected.insert(route.key());
                }
            }
            // BGP-LS routes stay in the topology feed throughout GR.
            for route in rib.iter_vpn_slots().inspect(|_| inventory()).flatten() {
                if retained.contains(&route.afi_safi()) {
                    if metadata_only {
                        if self.loc_rib.copy_vpn_staleness(route) {
                            Self::publish_vpn_best_key(
                                &mut self.vpn_best_changes_tx,
                                route.nlri.key(),
                            );
                        }
                    } else {
                        vpn_affected.insert(route.key());
                    }
                }
            }
            for route in rib.iter_labeled_slots().inspect(|_| inventory()).flatten() {
                if retained.contains(&route.afi_safi()) {
                    if metadata_only {
                        self.loc_rib.copy_labeled_staleness(route);
                    } else {
                        labeled_affected.insert(route.key());
                    }
                }
            }
            for route in rib.iter_bgpls().inspect(|_| inventory()) {
                if retained.contains(&route.family.to_afi_safi()) {
                    if metadata_only {
                        self.loc_rib.copy_bgpls_staleness(route);
                    } else {
                        bgpls_affected.insert(route.key());
                    }
                }
            }
            if retained.contains(&crate::route::RtcRibRouteKey::afi_safi()) {
                for route in rib.iter_rtc().inspect(|_| inventory()) {
                    if metadata_only {
                        self.loc_rib.copy_rtc_staleness(route);
                    } else {
                        rtc_affected.insert(route.key());
                    }
                }
            }
            crate::manager::helpers::set_rib_prefixes(
                &self.metrics,
                &peer.label(),
                crate::manager::helpers::UNICAST_FAMILIES,
                rib.unicast_lens(),
            );
            crate::manager::helpers::set_rib_prefixes(
                &self.metrics,
                &peer.label(),
                crate::manager::helpers::FLOWSPEC_FAMILIES,
                rib.flowspec_lens(),
            );
            self.metrics
                .set_rib_prefixes(&peer.label(), "l2vpn_evpn", gauge_val(rib.evpn_len()));
        }
        #[cfg(test)]
        for (name, reserved, capacity) in [
            ("gr_entry_unicast", reserved[0], affected.capacity()),
            ("gr_entry_flowspec", reserved[1], fs_affected.capacity()),
            ("gr_entry_evpn", reserved[2], evpn_affected.capacity()),
            ("gr_entry_bgpls", reserved[3], bgpls_affected.capacity()),
            ("gr_entry_vpn", reserved[4], vpn_affected.capacity()),
            ("gr_entry_labeled", reserved[5], labeled_affected.capacity()),
            ("gr_entry_rtc", reserved[6], rtc_affected.capacity()),
        ] {
            crate::orr::rebuild_growth::record(name, reserved, capacity);
        }

        if metadata_only {
            evpn_affected.retain(|key| {
                inventory();
                // A second reset may have removed the old path instead.
                if self
                    .ribs
                    .get(&peer)
                    .and_then(|rib| rib.get_evpn(key))
                    .is_none()
                {
                    return true;
                }
                self.update_evpn_gr(key, peer, true);
                false
            });
        }
        if bmp_in_post_wanted {
            let vpn_keys: Vec<_> = vpn_affected.iter().cloned().collect();
            self.emit_bmp_in_post_changes(peer, &bmp_in_post_unicast_keys, &vpn_keys);
        }
        self.publish_unicast_write(peer, skipped, !affected.is_empty());
        let mut changed = self.recompute_best(&affected);
        self.distribute_changes(&changed, &affected);
        super::retire_hash_set(&mut changed, &mut inventory);
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
        }
        if !evpn_affected.is_empty() {
            self.recompute_and_distribute_evpn(&evpn_affected);
        }
        if !bgpls_affected.is_empty() {
            self.recompute_bgpls_keys(&bgpls_affected);
        }
        if !vpn_affected.is_empty() {
            self.recompute_vpn_keys(&vpn_affected);
        }
        if !labeled_affected.is_empty() {
            self.recompute_labeled_keys(&labeled_affected);
        }
        if !rtc_affected.is_empty() {
            self.recompute_rtc_keys(&rtc_affected);
        }
        if self.ribs.contains_key(&peer) {
            // GR entry can prune entire non-preserved families while keeping
            // the peer Adj-RIB-In shell alive for preserved families. Reclaim
            // the attribute sets those removals stranded now, once, after
            // every recompute: a selected route's Loc-RIB clone keeps its set
            // alive until its family is recomputed, and a sweep only frees a
            // set whose sole remaining holder is the intern table.
            self.gc_attr_intern_with_checkpoint(&mut cleanup);
        }
        super::retire_hash_set(&mut affected, &mut inventory);
        super::retire_hash_set(&mut fs_affected, &mut inventory);
        super::retire_hash_set(&mut evpn_affected, &mut inventory);
        super::retire_hash_set(&mut bgpls_affected, &mut inventory);
        super::retire_hash_set(&mut vpn_affected, &mut inventory);
        super::retire_hash_set(&mut labeled_affected, &mut inventory);
        super::retire_hash_set(&mut rtc_affected, &mut inventory);
        bounds.into_iter().sum()
    }

    /// Finish a restart entry that ran in one turn. Count it under the reason
    /// its large table was refused, or because it also removed rows. Removed
    /// rows can end a client's refusal, which no later turn has to look for.
    pub(super) fn finish_unpaged_retention(
        &mut self,
        peer: PeerId,
        refused: Option<PacedFallbackCause>,
        original_rows: usize,
    ) {
        let left: usize = self
            .ribs
            .get(&peer)
            .map_or(0, |rib| rib.family_table_lengths().into_iter().sum());
        let removed = left < original_rows;
        if let Some(cause) =
            refused.or_else(|| removed.then_some(PacedFallbackCause::IneligibleShape))
        {
            self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
        }
        if removed {
            self.prune_exact_export_rejections();
        }
    }

    /// BMP Loc-RIB monitoring reports each winner's staleness. A selection
    /// hold freezes the stored winner, and its release re-selects only the
    /// keys recorded during it.
    fn gr_metadata_only(&self) -> bool {
        self.gr_unicast_flags_only()
            && !self
                .selection_deferral
                .as_ref()
                .is_some_and(super::selection_deferral::SelectionDeferral::may_hold)
    }

    /// [`Self::gr_metadata_only`] for the unicast routes of a restarting
    /// source, which a selection hold doesn't change: the flag is copied to a
    /// frozen winner too, and a release reads each path's flag when it
    /// selects.
    fn gr_unicast_flags_only(&self) -> bool {
        #[cfg(test)]
        if self.full_restart_entry {
            return false;
        }
        self.bmp_tx.is_none()
    }

    /// Whether entry into graceful restart does nothing to `peer`'s unicast
    /// routes but set their stale flag. It then selects nothing, so its pages
    /// may run beside a selection hold or release.
    fn entry_only_flags(
        &self,
        peer: PeerId,
        gr_families: &[(Afi, Safi)],
        keep_gr_stale: &[(Afi, Safi)],
    ) -> bool {
        self.gr_unicast_flags_only()
            && self.ribs.get(&peer).is_some_and(|rib| {
                [Afi::Ipv4, Afi::Ipv6]
                    .into_iter()
                    .zip(rib.unicast_lens())
                    .all(|(afi, rows)| {
                        let family = (afi, Safi::Unicast);
                        rows == 0
                            || gr_families.contains(&family)
                                && (keep_gr_stale.contains(&family)
                                    || rib.gr_stale_family_len(family) == 0)
                    })
            })
    }

    pub(super) fn may_refresh_gr(&self, peer: PeerId) -> bool {
        self.gr_peers.contains_key(&peer) && self.gr_metadata_only()
    }

    /// A status-only write still invalidates received pages. If distribution
    /// has no keys to process, it won't wake readers of FIB candidates.
    pub(super) fn publish_unicast_write(&mut self, peer: PeerId, status: bool, affected: bool) {
        if status || affected {
            self.stamp_received_write(peer);
        }
        if status && !affected {
            self.wake_fib_candidates();
        }
    }

    /// A daemon without `[[fib_tables]]` never pays for the channel's slots.
    pub(super) fn subscribe_fib_candidate_changes(
        &mut self,
    ) -> tokio::sync::broadcast::Receiver<Option<Prefix>> {
        if self.fib_candidate_changes_tx.receiver_count() == 0 {
            self.fib_candidate_changes_tx =
                tokio::sync::broadcast::channel(super::FIB_CANDIDATE_CHANNEL_CAPACITY).0;
        }
        self.fib_candidate_changes_tx.subscribe()
    }

    pub(super) fn wake_fib_candidates(&self) {
        if self.fib_candidate_changes_tx.receiver_count() == 0 {
            return;
        }
        let _ = self.fib_candidate_changes_tx.send(None);
    }

    /// Publish dirty FIB candidate prefixes. A batch with more keys than the
    /// broadcast channel holds sends one `None` full-recovery signal instead of
    /// scanning or flooding the channel.
    pub(super) fn notify_fib_candidate_prefixes<'a>(
        &self,
        minimum_count: usize,
        prefixes: impl IntoIterator<Item = &'a Prefix>,
    ) {
        if minimum_count == 0 || self.fib_candidate_changes_tx.receiver_count() == 0 {
            return;
        }
        if minimum_count > super::FIB_CANDIDATE_CHANNEL_CAPACITY {
            let _ = self.fib_candidate_changes_tx.send(None);
            return;
        }
        for (index, prefix) in prefixes.into_iter().enumerate() {
            if index == super::FIB_CANDIDATE_CHANNEL_CAPACITY
                || self.selection_deferred(prefix_family(prefix))
            {
                self.wake_fib_candidates();
                return;
            }
            if self.fib_candidate_changes_tx.send(Some(*prefix)).is_err() {
                break;
            }
        }
    }

    /// Publish the union of best-changed and all-affected prefixes without
    /// scanning large batches. The best subset is sent once when it is also
    /// in `all_affected`.
    pub(super) fn notify_fib_candidate_sets(
        &self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
    ) {
        self.notify_fib_candidate_prefixes(
            best_changed.len().max(all_affected.len()),
            best_changed.union(all_affected),
        );
    }

    #[cfg_attr(
        not(any(test, feature = "history-pages")),
        expect(clippy::unused_self, reason = "tests shrink the page")
    )]
    pub(super) fn retention_page_rows(&self) -> usize {
        #[cfg(any(test, feature = "history-pages"))]
        return self.retention_page_rows;
        #[cfg(not(any(test, feature = "history-pages")))]
        super::ROUTES_RECEIVED_CHUNK_SIZE
    }

    /// Whether `peer`'s unicast table is too large to re-select in one turn
    /// when its routes turn stale.
    pub(super) fn needs_paged_retention(&self, peer: PeerId) -> bool {
        #[cfg(test)]
        if self.full_restart_entry {
            return false;
        }
        self.ribs
            .get(&peer)
            .is_some_and(|rib| rib.needs_paged_unicast_retirement(self.retention_page_rows()))
    }

    /// Why the pages cannot re-select `peer`'s retained `families`, or, with
    /// `flags_only`, mark them stale. The rows of any other family leave in
    /// the turn that marks the rest.
    fn paged_retention_refusal(
        &self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        flags_only: bool,
    ) -> Option<PacedFallbackCause> {
        let rib = self.ribs.get(&peer)?;
        let refusal = if flags_only {
            self.input_pages_refusal(rib)
        } else {
            self.detached_input_refusal(rib)
        };
        refusal.or_else(|| {
            let covered = [Afi::Ipv4, Afi::Ipv6]
                .into_iter()
                .zip(rib.unicast_lens())
                .all(|(afi, rows)| rows == 0 || families.contains(&(afi, Safi::Unicast)));
            (!covered || !rib.only_unicast_retirement())
                .then_some(PacedFallbackCause::IneligibleShape)
        })
    }

    /// Take one page of whole prefixes, mark them stale and promote those that
    /// enter the LLGR phase, or end those that End-of-RIB left stale, and
    /// return the ones to re-select.
    #[expect(
        clippy::too_many_lines,
        reason = "one page keeps candidate selection, stale marking, and BMP emission together"
    )]
    pub(super) fn retention_page(
        &mut self,
        peer: PeerId,
        work: &mut RetentionPages,
        visit: &mut impl FnMut(),
    ) -> HashSet<Prefix> {
        let rows = self.retention_page_rows();
        let candidate_budget = crate::loc_rib::page_candidate_budget();
        let multi_path = self.has_unicast_multi_path();
        let (mut taken, mut candidates) = (0usize, 0usize);
        // Selection reads a prefix whole, so the first one is taken at any
        // size.
        let mut fits = |paths: usize, cands: usize| {
            let fits = taken == 0
                || (taken + paths <= rows && candidates.saturating_add(cands) <= candidate_budget);
            if fits {
                taken += paths;
                candidates = candidates.saturating_add(cands);
            }
            fits
        };
        let metadata_only = self.gr_unicast_flags_only();
        let mut affected = HashSet::new();
        let Some(rib) = self.ribs.get(&peer) else {
            work.done = true;
            return affected;
        };
        let bmp_in_post_wanted = self.bmp_in_post_wanted();
        let mut bmp_in_post_unicast_keys = Vec::new();
        let mut page = Vec::new();
        work.done = true;
        for (prefix, paths, _) in rib.iter_prefix_groups_after(work.after) {
            visit();
            let family = prefix_family(&prefix);
            if work.end_of_rib.is_some_and(|sweep| sweep.family != family) {
                break;
            }
            let selects = !metadata_only
                || work.end_of_rib.is_some()
                || work.promote.contains(&family)
                || work
                    .mark
                    .as_ref()
                    .is_some_and(|m| !m.keep_gr_stale.contains(&family));
            let cands = if selects {
                Self::unicast_candidate_count_in(
                    &self.ribs,
                    &self.unicast_prefix_peers,
                    &prefix,
                    multi_path,
                )
            } else {
                0
            };
            if !fits(paths, cands) {
                work.done = false;
                break;
            }
            page.push(prefix);
        }
        let rib = self.ribs.get_mut(&peer).expect("peer rib");
        work.after = page.last().copied().or(work.after);
        let mut skipped = false;
        for prefix in page {
            visit();
            let mut note = |key| {
                if bmp_in_post_wanted {
                    bmp_in_post_unicast_keys.push(key);
                }
            };
            let deleted = match (work.end_of_rib, &work.mark) {
                (Some(sweep), _) => {
                    rib.finish_prefix_stale(&prefix, sweep.gr, sweep.llgr, &mut note, visit)
                }
                (None, Some(mark)) => {
                    let keep = mark.keep_gr_stale.contains(&prefix_family(&prefix));
                    rib.mark_prefix_stale(&prefix, keep, mark.inherit, &mut note, visit)
                }
                (None, None) => false,
            };
            let promoted = work.promote.contains(&prefix_family(&prefix))
                && rib.promote_prefix_to_llgr_stale(
                    &prefix,
                    &mut self.attr_intern,
                    &mut note,
                    visit,
                );
            if deleted || promoted {
                if !rib.has_departing_prefix(&prefix) {
                    if work.left.is_empty() {
                        // Reserve once so no later page moves these entries.
                        work.left.reserve_exact(rib.unicast_prefix_count() + 1);
                    }
                    work.left.push(prefix);
                }
                affected.insert(prefix);
                continue;
            }
            if work.end_of_rib.is_some() {
                // Its UPDATE already settled it.
                continue;
            }
            if metadata_only {
                if let Some(best) = self.loc_rib.get(&prefix)
                    && best.peer == peer
                    && let Some(route) = rib.get(&prefix, best.path_id)
                {
                    self.loc_rib.copy_winner_staleness(route);
                }
                skipped = true;
            } else {
                affected.insert(prefix);
            }
        }
        if let Some(sweep) = work.end_of_rib {
            work.done |= !rib.owes_end_of_rib(sweep.family, sweep.gr, sweep.llgr);
        }
        if skipped {
            self.wake_fib_candidates();
        }
        self.emit_bmp_in_post_changes(peer, &bmp_in_post_unicast_keys, &[]);
        affected
    }

    /// The last page of a paged retention change has reached every receiver.
    pub(super) fn finish_paged_retention(&mut self, peer: PeerId) {
        // The mark and the promotion delete routes.
        self.prune_stale_suppliers(peer);
        self.publish_unicast_rib_prefixes(peer);
        self.publish_gr_stale_routes(peer);
    }

    fn publish_unicast_rib_prefixes(&self, peer: PeerId) {
        if let Some(label) = Self::owned_label(peer)
            && let Some(rib) = self.ribs.get(&peer)
        {
            crate::manager::helpers::set_rib_prefixes(
                &self.metrics,
                &label,
                crate::manager::helpers::UNICAST_FAMILIES,
                rib.unicast_lens(),
            );
        }
    }

    /// Whether the session `peer` retains routes from has no successor yet.
    fn retained_source_absent(&self, peer: PeerId) -> bool {
        self.retention_owner.contains_key(&peer)
            && !self.outbound_peers.contains_key(&peer)
            // PeerUp installs its live record before deferring the writer.
            // A stale entry in the registration FIFO has no session to install.
            && self.live_sessions.get(&peer).is_none_or(Vec::is_empty)
            && !self.staged_peer_session_present(peer)
    }

    /// Sweep stale routes for a peer whose GR timer has expired.
    ///
    /// Two-phase timer (RFC 9494): if LLGR is configured for this peer,
    /// promote GR-stale routes to LLGR-stale instead of purging.
    pub(super) fn sweep_gr_stale(&mut self, peer: PeerId) {
        // Timer arms call this outside `handle_update`; invalidate Received,
        // Best, and Advertised continuations before stale promotion/purge.
        // The cached page topology leaves the readable slot first, so the
        // LLGR owner can retire it with checkpoints instead of the version
        // advance dropping it whole.
        let page_topology = self.orr_page_topology.take();
        self.advance_all_route_pages();
        let gr_families: Vec<(Afi, Safi)> = self
            .gr_peers
            .remove(&peer)
            .unwrap_or_default()
            .into_iter()
            .collect();
        self.gr_stale_deadlines.remove(&peer);
        self.gr_stale_timers.remove(&peer);
        let peer_label = Self::owned_label(peer);
        if let Some(peer_label) = &peer_label {
            self.metrics.record_gr_timer_expired(peer_label);
        }

        // Check if LLGR applies. Read — don't consume — the config: the
        // entry must survive the LLGR stale phase so that a peer
        // re-establishing during LLGR gets its captured stale_routes_time
        // (`handle_peer_up`) instead of the 360 s default, and so a second
        // GR-deadline expiry can re-promote. Terminal points remove it:
        // End-of-RIB completion, `sweep_llgr_stale`, the no-LLGR purge
        // below, and `handle_peer_down`.
        let llgr_config = self
            .llgr_peer_config
            .get(&peer)
            .filter(|c| c.peer_llgr_capable && c.local_llgr_stale_time > 0)
            .cloned();
        if let Some(llgr_config) = llgr_config {
            info!(%peer, "GR timer expired — promoting to LLGR stale phase");

            let promoted = llgr_config.promoted_families(&gr_families);
            // With nothing to promote the retention ends here, in one turn.
            let large = !promoted.is_empty() && self.needs_paged_retention(peer);
            let mut refused = if !large {
                None
            } else if self.retained_source_absent(peer) {
                self.paged_retention_refusal(peer, &promoted, false)
            } else {
                // The job's receivers leave out its source.
                Some(PacedFallbackCause::IneligibleShape)
            };
            if large && refused.is_none() {
                self.with_selection_readiness(|manager| {
                    manager.retire_page_topology(page_topology);
                    manager.stamp_received_write(peer);
                    manager.start_paged_retention(peer, None, promoted.clone());
                });
                self.arm_llgr_deadlines(peer, promoted, &[], &llgr_config);
            } else {
                let retained = self.retained_stale_count(peer);
                self.enter_llgr_phase(peer, &gr_families, &llgr_config, page_topology);
                // Promotion alone ends no prefix.
                if self.retained_stale_count(peer) < retained {
                    refused.get_or_insert(PacedFallbackCause::IneligibleShape);
                    self.prune_exact_export_rejections();
                }
            }
            if let Some(cause) = refused {
                self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
            }
            // A zero LLST can leave no family to promote. Only an actual
            // deadline (including one from an earlier restart) keeps LLGR alive.
            self.finish_llgr_expiry(peer, false);
            return;
        }

        // No LLGR — purge stale routes.
        info!(%peer, "graceful restart timer expired — sweeping stale routes");
        // LLGR-stale routes from a PREVIOUS retention cycle (their original
        // per-family deadlines survive reconnects) are not touched by the
        // GR-stale sweeps below; they stay until those deadlines fire, so
        // retention accounting stays active while any remain.
        let llgr_retention_remains = !self.llgr_stale_deadlines.for_peer(peer).is_empty();
        if !llgr_retention_remains {
            self.llgr_peer_config.remove(&peer);
        }
        if !llgr_retention_remains && let Some(peer_label) = &peer_label {
            self.metrics.set_gr_active(peer_label, false);
            self.metrics.set_gr_stale_routes(peer_label, 0);
        }

        if !llgr_retention_remains
            && page_topology.is_none()
            && self.can_detach_stale_input(peer, &gr_families, false)
        {
            self.detach_expired_peer(peer);
            return;
        }

        let cause = self.one_turn_sweep_cause(peer);
        self.with_selection_readiness(|manager| {
            manager.retire_page_topology(page_topology);
            manager.sweep_gr_stale_with_readiness(peer, cause);
        });

        if llgr_retention_remains {
            // LLGR-stale routes from an earlier cycle keep the series alive;
            // it must drop the GR-stale routes just swept.
            self.publish_gr_stale_routes(peer);
        } else {
            self.release_peer_state_if_departed(peer);
        }
        self.prune_exact_export_rejections();
    }

    /// Why a timer that ends sweeps the routes of `peer` in one turn.
    fn one_turn_sweep_cause(&self, peer: PeerId) -> PacedFallbackCause {
        (self.ribs.get(&peer))
            .and_then(|rib| self.detached_input_refusal(rib))
            .unwrap_or(PacedFallbackCause::IneligibleShape)
    }

    /// GR timer expiry without LLGR: purge every GR-stale route of every
    /// family, then re-select, distribute and clean up, under the
    /// changing-count readiness owner the caller holds. Each family purge
    /// is the checkpointed per-tuple sweep, so the unicast walk also
    /// visits vacant slab slots; the affected sets are reserved from the
    /// maintained GR-stale counts.
    #[expect(
        clippy::too_many_lines,
        reason = "family-scoped sweeps and recomputes across all seven route tables"
    )]
    fn sweep_gr_stale_with_readiness(&mut self, peer: PeerId, cause: PacedFallbackCause) {
        // Every tuple a GR-stale route can belong to, derived from the
        // wire crate's one family list: a family added there is swept
        // here without a hand-maintained copy to miss. Pinned equal to
        // the old hand-written list by a test.
        let tuples: Vec<(Afi, Safi)> = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|&(_, afi, safi)| (afi, safi))
            .collect();
        let peer_label = Self::owned_label(peer);
        let readiness = self.replacement_readiness.clone();
        let mut inventory =
            || super::replacement_readiness_checkpoint_at(&readiness, "gr_expiry_inventory", false);
        let mut purge =
            || super::replacement_readiness_checkpoint_at(&readiness, "gr_expiry_purge", false);
        let mut cleanup =
            || super::replacement_readiness_checkpoint_at(&readiness, "gr_intern_cleanup", false);
        inventory();
        let capacities = self.ribs.get(&peer).map_or([0; 7], |rib| {
            let mut capacities = [0; 7];
            for &family in &tuples {
                inventory();
                let index = match family.1 {
                    Safi::Unicast => 0,
                    Safi::FlowSpec | Safi::FlowSpecVpn => 1,
                    Safi::Evpn => 2,
                    Safi::BgpLs | Safi::BgpLsVpn => 3,
                    Safi::MplsVpn => 4,
                    Safi::LabeledUnicast => 5,
                    _ => 6,
                };
                capacities[index] += rib.gr_stale_family_len(family);
            }
            capacities
        });
        let mut affected = HashSet::with_capacity(capacities[0]);
        inventory();
        let mut fs_affected = HashSet::with_capacity(capacities[1]);
        inventory();
        let mut evpn_affected = HashSet::with_capacity(capacities[2]);
        inventory();
        let mut bgpls_affected = HashSet::with_capacity(capacities[3]);
        inventory();
        let mut vpn_affected = HashSet::with_capacity(capacities[4]);
        inventory();
        let mut labeled_affected = HashSet::with_capacity(capacities[5]);
        inventory();
        let mut rtc_affected = HashSet::with_capacity(capacities[6]);
        inventory();
        let mut rib_len = [0; 2];
        let mut evpn_len = 0;
        let bmp_in_post_wanted = self.bmp_in_post_wanted();
        let mut bmp_in_post_unicast_keys: Vec<(Prefix, u32)> = Vec::new();
        if let Some(rib) = self.ribs.get_mut(&peer) {
            // Each helper is a family-scoped no-op for non-matching tuples.
            for &family in &tuples {
                let keys = rib.sweep_stale_family_keys_with_checkpoint(family, false, &mut purge);
                if bmp_in_post_wanted {
                    bmp_in_post_unicast_keys.extend(keys.iter().copied());
                }
                extend_llgr_affected(
                    &mut affected,
                    keys.into_iter().map(|(prefix, _)| prefix),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut fs_affected,
                    rib.sweep_stale_flowspec_family_with_checkpoint(family, false, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut evpn_affected,
                    rib.sweep_stale_family_evpn_with_checkpoint(family, false, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut bgpls_affected,
                    rib.sweep_stale_family_bgpls_with_checkpoint(family, false, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut vpn_affected,
                    rib.sweep_stale_family_vpn_with_checkpoint(family, false, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut labeled_affected,
                    rib.sweep_stale_family_labeled_with_checkpoint(family, false, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut rtc_affected,
                    rib.sweep_stale_family_rtc_with_checkpoint(family, false, &mut purge),
                    &mut inventory,
                );
            }
            self.attr_intern.gc_with_checkpoint(&mut cleanup);
            self.metrics
                .set_rib_attr_intern_global_size(gauge_val(self.attr_intern.len()));
            if !fs_affected.is_empty()
                && let Some(peer_label) = &peer_label
            {
                crate::manager::helpers::set_rib_prefixes(
                    &self.metrics,
                    peer_label,
                    crate::manager::helpers::FLOWSPEC_FAMILIES,
                    rib.flowspec_lens(),
                );
            }
            rib_len = rib.unicast_lens();
            evpn_len = rib.evpn_len();
        }
        if bmp_in_post_wanted {
            let vpn_keys: Vec<_> = vpn_affected.iter().cloned().collect();
            self.emit_bmp_in_post_changes(peer, &bmp_in_post_unicast_keys, &vpn_keys);
        }
        let had_rtc_swept = !rtc_affected.is_empty();
        let had_any = !affected.is_empty()
            || !fs_affected.is_empty()
            || !evpn_affected.is_empty()
            || !bgpls_affected.is_empty()
            || !vpn_affected.is_empty()
            || !labeled_affected.is_empty()
            || had_rtc_swept;
        if !affected.is_empty() {
            info!(%peer, count = affected.len(), "swept stale routes");
            self.stamp_received_write(peer);
            if let Some(peer_label) = &peer_label {
                crate::manager::helpers::set_rib_prefixes(
                    &self.metrics,
                    peer_label,
                    crate::manager::helpers::UNICAST_FAMILIES,
                    rib_len,
                );
            }
            let mut changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
            super::retire_hash_set(&mut changed, &mut inventory);
        }
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
        }
        if !evpn_affected.is_empty() {
            if let Some(peer_label) = &peer_label {
                self.metrics
                    .set_rib_prefixes(peer_label, "l2vpn_evpn", gauge_val(evpn_len));
            }
            self.recompute_and_distribute_evpn(&evpn_affected);
        }
        if !bgpls_affected.is_empty() {
            // The sweep drops the stale entries from the topology feed, so
            // this recompute is also where ORR vantages resolved only by the
            // departed peer's links finally unresolve.
            self.recompute_bgpls_keys(&bgpls_affected);
        }
        if !vpn_affected.is_empty() {
            self.recompute_vpn_keys(&vpn_affected);
        }
        if !labeled_affected.is_empty() {
            self.recompute_labeled_keys(&labeled_affected);
        }
        if had_rtc_swept {
            self.recompute_rtc_keys(&rtc_affected);
        }
        if had_any {
            self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
            self.gc_attr_intern_with_checkpoint(&mut cleanup);
        }
        if had_rtc_swept {
            // Same obligation as the LLGR branch: a re-established peer whose
            // End-of-RIB never arrived just lost its preserved RT interest,
            // so its VPN Adj-RIB-Out must restage under the shrunk membership.
            self.rebuild_rtc_membership_and_restage_vpn(peer);
        }
        super::retire_hash_set(&mut affected, &mut inventory);
        super::retire_hash_set(&mut fs_affected, &mut inventory);
        super::retire_hash_set(&mut evpn_affected, &mut inventory);
        super::retire_hash_set(&mut bgpls_affected, &mut inventory);
        super::retire_hash_set(&mut vpn_affected, &mut inventory);
        super::retire_hash_set(&mut labeled_affected, &mut inventory);
        super::retire_hash_set(&mut rtc_affected, &mut inventory);
    }

    /// Enter the RFC 9494 LLGR stale phase for `families` of `peer`: promote
    /// the GR-stale routes of every family in the peer's LLGR capability to
    /// LLGR-stale, purge the stale routes of the others, and stamp each
    /// promoted family's Long-Lived Stale Time deadline.
    /// `page_topology` is a version-fenced paged-read topology the caller
    /// took out before advancing page versions; it is retired under the
    /// owner.
    pub(super) fn enter_llgr_phase(
        &mut self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        llgr_config: &LlgrPeerConfig,
        page_topology: Option<Box<(super::RoutePageVersion, crate::orr::OrrTopology)>>,
    ) {
        self.with_selection_readiness(|manager| {
            manager.retire_page_topology(page_topology);
            manager.enter_llgr_phase_with_readiness(peer, families, llgr_config);
        });
    }

    /// Retire a version-fenced paged-read topology a timer took out before
    /// advancing page versions, under the readiness owner the caller holds.
    fn retire_page_topology(
        &self,
        page_topology: Option<Box<(super::RoutePageVersion, crate::orr::OrrTopology)>>,
    ) {
        if let Some(page) = page_topology {
            let readiness = self.replacement_readiness.clone();
            let (_, topology) = *page;
            topology.retire_with(&mut || {
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "llgr_orr_page_retire",
                    false,
                );
            });
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one LLGR owner covers all family mutations, selection, cleanup and timer publication"
    )]
    fn enter_llgr_phase_with_readiness(
        &mut self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        llgr_config: &LlgrPeerConfig,
    ) {
        let peer_label = Self::owned_label(peer);
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint =
            || super::replacement_readiness_checkpoint_at(&readiness, "llgr_inventory", false);
        let mut promote =
            || super::replacement_readiness_checkpoint_at(&readiness, "llgr_promotion", false);
        let mut purge =
            || super::replacement_readiness_checkpoint_at(&readiness, "llgr_purge", false);
        let mut cleanup =
            || super::replacement_readiness_checkpoint_at(&readiness, "llgr_intern_cleanup", false);
        checkpoint();
        // Purge the families that are not promoted.
        let llgr_families = llgr_config.promoted_families(families);
        let non_llgr_families: Vec<(Afi, Safi)> = families
            .iter()
            .copied()
            .filter(|family| !llgr_families.contains(family))
            .collect();

        // Only GR-stale identities in this transition can become affected.
        let capacities = self.ribs.get(&peer).map_or([0; 7], |rib| {
            let mut capacities = [0; 7];
            for &family in families {
                checkpoint();
                let index = match family.1 {
                    Safi::Unicast => 0,
                    Safi::FlowSpec | Safi::FlowSpecVpn => 1,
                    Safi::Evpn => 2,
                    Safi::BgpLs | Safi::BgpLsVpn => 3,
                    Safi::MplsVpn => 4,
                    Safi::LabeledUnicast => 5,
                    Safi::RtConstrain => 6,
                    _ => continue,
                };
                capacities[index] += rib.gr_stale_family_len(family);
            }
            capacities
        });
        let mut affected = HashSet::with_capacity(capacities[0]);
        checkpoint();
        let mut fs_affected = HashSet::with_capacity(capacities[1]);
        checkpoint();
        let mut evpn_affected = HashSet::with_capacity(capacities[2]);
        checkpoint();
        let mut bgpls_affected = HashSet::with_capacity(capacities[3]);
        checkpoint();
        let mut vpn_affected = HashSet::with_capacity(capacities[4]);
        checkpoint();
        let mut labeled_affected = HashSet::with_capacity(capacities[5]);
        checkpoint();
        let mut rtc_affected = HashSet::with_capacity(capacities[6]);
        checkpoint();
        let mut rib_len = [0; 2];
        let mut evpn_len = 0;
        let bmp_in_post_wanted = self.bmp_in_post_wanted();
        let mut bmp_in_post_unicast_keys: Vec<(Prefix, u32)> = Vec::new();
        if let Some(rib) = self.ribs.get_mut(&peer) {
            for &family in &llgr_families {
                let keys = rib.promote_to_llgr_stale_keys_with_checkpoint(
                    family,
                    &mut self.attr_intern,
                    &mut promote,
                );
                if bmp_in_post_wanted {
                    bmp_in_post_unicast_keys.extend(keys.iter().copied());
                }
                extend_llgr_affected(
                    &mut affected,
                    keys.into_iter().map(|(prefix, _)| prefix),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut fs_affected,
                    rib.promote_to_llgr_stale_flowspec_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut evpn_affected,
                    rib.promote_to_llgr_stale_evpn_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut vpn_affected,
                    rib.promote_to_llgr_stale_vpn_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut labeled_affected,
                    rib.promote_to_llgr_stale_labeled_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut bgpls_affected,
                    rib.promote_to_llgr_stale_bgpls_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut rtc_affected,
                    rib.promote_to_llgr_stale_rtc_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
                    &mut checkpoint,
                );
            }
            for &family in &non_llgr_families {
                let keys = rib.sweep_stale_family_keys_with_checkpoint(family, false, &mut purge);
                if bmp_in_post_wanted {
                    bmp_in_post_unicast_keys.extend(keys.iter().copied());
                }
                extend_llgr_affected(
                    &mut affected,
                    keys.into_iter().map(|(prefix, _)| prefix),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut fs_affected,
                    rib.sweep_stale_flowspec_family_with_checkpoint(family, false, &mut purge),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut evpn_affected,
                    rib.sweep_stale_family_evpn_with_checkpoint(family, false, &mut purge),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut vpn_affected,
                    rib.sweep_stale_family_vpn_with_checkpoint(family, false, &mut purge),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut labeled_affected,
                    rib.sweep_stale_family_labeled_with_checkpoint(family, false, &mut purge),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut bgpls_affected,
                    rib.sweep_stale_family_bgpls_with_checkpoint(family, false, &mut purge),
                    &mut checkpoint,
                );
                extend_llgr_affected(
                    &mut rtc_affected,
                    rib.sweep_stale_family_rtc_with_checkpoint(family, false, &mut purge),
                    &mut checkpoint,
                );
            }
            if let Some(peer_label) = &peer_label {
                crate::manager::helpers::set_rib_prefixes(
                    &self.metrics,
                    peer_label,
                    crate::manager::helpers::FLOWSPEC_FAMILIES,
                    rib.flowspec_lens(),
                );
            }
            rib_len = rib.unicast_lens();
            evpn_len = rib.evpn_len();
            // First GC catches interned sets made unreachable by direct
            // Adj-RIB-In mutation (LLGR COW promotion or non-LLGR family
            // sweeps). A second GC below runs after Loc-RIB recompute
            // drops selected-route clones that were still holding old
            // Arcs alive here.
            self.attr_intern.gc_with_checkpoint(&mut cleanup);
            self.metrics
                .set_rib_attr_intern_global_size(gauge_val(self.attr_intern.len()));
        }
        if bmp_in_post_wanted {
            let vpn_keys: Vec<_> = vpn_affected.iter().cloned().collect();
            self.emit_bmp_in_post_changes(peer, &bmp_in_post_unicast_keys, &vpn_keys);
        }
        if !non_llgr_families.is_empty() {
            info!(%peer, families = ?non_llgr_families, "swept stale routes for non-LLGR families");
        }
        if !affected.is_empty() {
            info!(%peer, count = affected.len(), "promoted routes to LLGR stale");
            self.stamp_received_write(peer);
            let mut changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
            super::retire_hash_set(&mut changed, &mut checkpoint);
        }
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
        }
        if !evpn_affected.is_empty() {
            self.recompute_and_distribute_evpn(&evpn_affected);
        }
        if !bgpls_affected.is_empty() {
            self.recompute_bgpls_keys(&bgpls_affected);
        }
        if !vpn_affected.is_empty() {
            self.recompute_vpn_keys(&vpn_affected);
        }
        if !labeled_affected.is_empty() {
            self.recompute_labeled_keys(&labeled_affected);
        }
        let rtc_changed = !rtc_affected.is_empty();
        if rtc_changed {
            self.recompute_rtc_keys(&rtc_affected);
        }
        if !affected.is_empty()
            || !fs_affected.is_empty()
            || !evpn_affected.is_empty()
            || !bgpls_affected.is_empty()
            || !vpn_affected.is_empty()
            || !labeled_affected.is_empty()
            || rtc_changed
        {
            self.gc_attr_intern_with_checkpoint(&mut cleanup);
        }
        if rtc_changed {
            // A non-LLGR purge (or a NO_LLGR removal during promotion)
            // shrank this peer's RTC Adj-RIB-In; if the peer
            // re-established (only its End-of-RIB was late), its RT
            // membership must shrink with it so uncovered VPN routes are
            // withdrawn from its Adj-RIB-Out. A promotion-only change
            // leaves the derived membership equal and the rebuild
            // no-ops.
            self.rebuild_rtc_membership_and_restage_vpn(peer);
        }
        if let Some(peer_label) = &peer_label {
            crate::manager::helpers::set_rib_prefixes(
                &self.metrics,
                peer_label,
                crate::manager::helpers::UNICAST_FAMILIES,
                rib_len,
            );
            self.metrics
                .set_rib_prefixes(peer_label, "l2vpn_evpn", gauge_val(evpn_len));
        }

        self.arm_llgr_deadlines(peer, llgr_families, &non_llgr_families, llgr_config);
        super::retire_hash_set(&mut affected, &mut checkpoint);
        super::retire_hash_set(&mut fs_affected, &mut checkpoint);
        super::retire_hash_set(&mut evpn_affected, &mut checkpoint);
        super::retire_hash_set(&mut bgpls_affected, &mut checkpoint);
        super::retire_hash_set(&mut vpn_affected, &mut checkpoint);
        super::retire_hash_set(&mut labeled_affected, &mut checkpoint);
        super::retire_hash_set(&mut rtc_affected, &mut checkpoint);
    }

    /// Start the LLGR stale time of the promoted `llgr_families`.
    /// `non_llgr_families` left GR in the same transition without one.
    fn arm_llgr_deadlines(
        &mut self,
        peer: PeerId,
        llgr_families: Vec<(Afi, Safi)>,
        non_llgr_families: &[(Afi, Safi)],
        llgr_config: &LlgrPeerConfig,
    ) {
        // Set the LLGR timer per family (RFC 9494 §4.3: stale time is
        // negotiated per AFI/SAFI): min(local config, the peer's
        // advertised stale time for that family). `or_insert` is the
        // original-LLST rule — a deadline that survived a
        // reconnect-then-down is re-used, never restarted, so total
        // retention stays bounded by the FIRST promotion's deadline.
        let now = tokio::time::Instant::now();
        for &(afi, safi) in &llgr_families {
            let local = llgr_config.local_llgr_stale_time;
            let effective =
                crate::update::peer_stale_time(&llgr_config.peer_llgr_families, (afi, safi))
                    .map_or(local, |peer| peer.min(local));
            if !self.llgr_stale_deadlines.contains_key(&(peer, afi, safi)) {
                self.llgr_stale_deadlines.insert(
                    (peer, afi, safi),
                    now + std::time::Duration::from_secs(u64::from(effective)),
                );
            }
        }
        // Keep earlier LLSTs visible to replacement and collision failover.
        // A new zero LLST prevents promotion, not retention of paths already
        // LLGR-stale. finish_llgr_expiry drops the entry after the last timer.
        let mut awaiting = llgr_families;
        awaiting.extend(
            non_llgr_families
                .iter()
                .copied()
                .filter(|&(afi, safi)| self.llgr_stale_deadlines.contains_key(&(peer, afi, safi))),
        );
        if !awaiting.is_empty() {
            self.llgr_peers.entry(peer).or_default().extend(awaiting);
        }
    }

    /// Resume the same drained cutoff, never a new snapshot of the FIFO.
    /// The index finds the next peer without first collecting every due timer.
    pub(super) fn advance_stale_expiry(&mut self, expiry: StaleExpiry) {
        let more = match expiry {
            StaleExpiry::Gr(bound) => {
                if let Some((_, peer)) =
                    self.gr_stale_deadlines.first().filter(|(d, _)| *d <= bound)
                {
                    self.sweep_gr_stale(peer);
                    self.prune_stale_suppliers(peer);
                }
                self.next_gr_deadline().is_some_and(|d| d <= bound)
            }
            StaleExpiry::Llgr(bound) => {
                self.sweep_expired_llgr_stale(bound);
                self.next_llgr_deadline().is_some_and(|d| d <= bound)
            }
        };
        if more {
            self.stale_expiry = Some(expiry);
        }
    }

    pub(super) fn stale_expiry_covers(&self, expiry: StaleExpiry, peer: PeerId) -> bool {
        match expiry {
            StaleExpiry::Gr(bound) => self
                .gr_stale_deadlines
                .get(&peer)
                .is_some_and(|d| *d <= bound),
            StaleExpiry::Llgr(bound) => self
                .llgr_stale_deadlines
                .for_peer(peer)
                .iter()
                .any(|(_, d)| *d <= bound),
        }
    }

    /// All LLGR families of *one* peer due under this cutoff are one sweep
    /// (and, if needed, one counted fallback), even on tied deadlines.
    pub(super) fn sweep_expired_llgr_stale(&mut self, due: tokio::time::Instant) {
        if let Some((_, peer)) = self.llgr_stale_deadlines.first().filter(|(d, _)| *d <= due) {
            let families: Vec<_> = self
                .llgr_stale_deadlines
                .for_peer(peer)
                .iter()
                .filter(|(_, d)| *d <= due)
                .map(|&((_, afi, safi), _)| (afi, safi))
                .collect();
            // A family left out here is still due when the pages are done.
            if let Some(&family) =
                (families.iter()).find(|f| self.pages_live_expiry(peer, **f) == Some(Ok(())))
            {
                self.start_paged_llgr_expiry(peer, family);
                return;
            }
            self.sweep_llgr_stale(peer, &families);
            self.prune_stale_suppliers(peer);
        }
    }

    /// Whether the End-of-RIB pages can end the stale routes of `family`, whose
    /// LLST ran out while `peer` replays a large table, or why they cannot.
    /// `None` when the family has nothing for them.
    fn pages_live_expiry(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
    ) -> Option<Result<(), PacedFallbackCause>> {
        if family.1 != Safi::Unicast
            || self.current_session_id(peer).is_none()
            || !self.needs_paged_retention(peer)
        {
            return None;
        }
        let rib = self.ribs.get(&peer)?;
        rib.owes_end_of_rib(family, self.llst_ends_gr_stale(peer, family), true)
            .then(|| self.retained_input_refusal(rib).map_or(Ok(()), Err))
    }

    fn start_paged_llgr_expiry(&mut self, peer: PeerId, family: (Afi, Safi)) {
        let page_topology = self.orr_page_topology.take();
        self.advance_all_route_pages();
        info!(%peer, ?family, "LLGR timer expired during replay — sweeping stale routes");
        let sweep = EndOfRibSweep {
            family,
            gr: self.llst_ends_gr_stale(peer, family),
            llgr: true,
            expiry: true,
        };
        self.retire_expired_llst(peer, &[family], self.current_session_id(peer));
        self.with_selection_readiness(|manager| {
            manager.retire_page_topology(page_topology);
            manager.stamp_received_write(peer);
            manager.start_paged_end_of_rib(peer, sweep);
        });
    }

    /// Whether the end of `family`'s original LLST also ends GR-stale paths:
    /// those an earlier session sent and dropped before End-of-RIB. RFC 9494
    /// §4.2 removes every stale path, with the peer away or replaying. A
    /// family that the selection timer synchronized first keeps them.
    fn llst_ends_gr_stale(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.current_session_id(peer)
            .or_else(|| self.retention_owner.get(&peer).copied())
            .is_none_or(|session| !self.selection_timer_synchronized(peer, session, family))
    }

    /// Sweep LLGR-stale routes for the given families of a peer whose LLGR
    /// stale deadlines have expired (RFC 9494 §4.3: the stale time — and so
    /// the sweep — is per AFI/SAFI; longer-lived families keep their routes).
    ///
    /// Deadlines survive re-establishment while routes remain LLGR-stale,
    /// so this can fire for a peer that is back up and awaiting End-of-RIB
    /// (`gr_peers`): the original Long-Lived Stale Time bounds retention
    /// regardless — routes the peer has not re-advertised by then are purged.
    pub(super) fn sweep_llgr_stale(&mut self, peer: PeerId, families: &[(Afi, Safi)]) {
        let page_topology = if families.is_empty() {
            None
        } else {
            // Like GR expiry, LLGR expiry is a direct timer mutation seam.
            // The cached page topology leaves the readable slot first, so
            // the owner below retires it with checkpoints.
            let page_topology = self.orr_page_topology.take();
            self.advance_all_route_pages();
            page_topology
        };
        info!(%peer, ?families, "LLGR timer expired — sweeping stale routes");
        let ended: Vec<_> = families
            .iter()
            .copied()
            .filter(|&family| self.llst_ends_gr_stale(peer, family))
            .collect();
        // With no session left to finish replay, the original LLST ends the
        // family's GR wait too. Otherwise the next GR timeout could promote
        // its paths for another full LLST.
        if !ended.is_empty()
            && self.current_session_id(peer).is_none()
            && let Some(awaiting) = self.gr_peers.get_mut(&peer)
        {
            awaiting.retain(|family| !ended.contains(family));
            if awaiting.is_empty() {
                self.gr_peers.remove(&peer);
                self.gr_stale_deadlines.remove(&peer);
                self.gr_stale_timers.remove(&peer);
            }
        }
        if page_topology.is_none()
            && !self.gr_peers.contains_key(&peer)
            && self
                .llgr_stale_deadlines
                .for_peer(peer)
                .iter()
                .all(|&((_, afi, safi), _)| families.contains(&(afi, safi)))
            && self.can_detach_stale_input(peer, families, true)
        {
            self.llgr_stale_deadlines.remove_peer(peer);
            self.finish_llgr_expiry(peer, true);
            return;
        }
        let cause = (families.iter())
            .find_map(|&family| self.pages_live_expiry(peer, family)?.err())
            .unwrap_or_else(|| self.one_turn_sweep_cause(peer));
        self.with_selection_readiness(|manager| {
            manager.retire_page_topology(page_topology);
            let session = manager.current_session_id(peer);
            manager.sweep_llgr_stale_with_readiness(peer, families, &ended, session, cause);
        });

        self.prune_exact_export_rejections();
        self.finish_llgr_expiry(peer, false);
    }

    /// An earlier reconnect folded LLGR waiters into GR, but the original
    /// LLST still identifies paths subject to RFC 9494 §4.2. After resolving
    /// omitted waiter families, sweep only LLGR paths for any remaining
    /// omissions. The new session has neither synchronized nor timed out.
    pub(super) fn remove_unlisted_llgr_paths(
        &mut self,
        peer: PeerId,
        listed: impl Fn((Afi, Safi)) -> bool,
    ) {
        let omitted: Vec<_> = self
            .llgr_stale_deadlines
            .for_peer(peer)
            .iter()
            .map(|&((_, afi, safi), _)| (afi, safi))
            .filter(|family| !listed(*family))
            .collect();
        if omitted.is_empty() {
            return;
        }
        self.with_selection_readiness(|manager| {
            let cause = PacedFallbackCause::IneligibleShape;
            manager.sweep_llgr_stale_with_readiness(peer, &omitted, &[], None, cause);
        });
        self.prune_exact_export_rejections();
        self.finish_llgr_expiry(peer, false);
        self.prune_stale_suppliers(peer);
    }

    /// Forget the LLST of `families`. If it ran out in the replay of
    /// `expired_session`, that replay starts no other retention for them.
    fn retire_expired_llst(
        &mut self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        expired_session: Option<u64>,
    ) {
        for &(afi, safi) in families {
            if let Some(id) = expired_session
                && !self.selection_timer_synchronized(peer, id, (afi, safi))
            {
                self.llgr_expired_before_sync
                    .entry(peer)
                    .or_default()
                    .insert((afi, safi));
                // A later GR stale timer on this same session must not
                // re-promote a family whose original LLST has elapsed.
                if let Some(config) = self.llgr_peer_config.get_mut(&peer) {
                    config
                        .peer_llgr_families
                        .retain(|f| (f.afi, f.safi) != (afi, safi));
                }
            }
            self.llgr_stale_deadlines.remove(&(peer, afi, safi));
            if let Some(awaiting) = self.llgr_peers.get_mut(&peer) {
                awaiting.remove(&(afi, safi));
            }
        }
    }

    /// Purge, recompute, distribute and clean up under the changing-count
    /// readiness owner. Families in `ended` lose their GR-stale paths too.
    /// Only actual timer expiry can fence a replay before synchronization.
    /// `cause` is counted if this removes a route.
    #[expect(
        clippy::too_many_lines,
        reason = "family-scoped sweeps and recomputes across all seven route tables"
    )]
    fn sweep_llgr_stale_with_readiness(
        &mut self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        ended: &[(Afi, Safi)],
        expired_session: Option<u64>,
        cause: PacedFallbackCause,
    ) {
        let peer_label = Self::owned_label(peer);
        let readiness = self.replacement_readiness.clone();
        let mut inventory = || {
            super::replacement_readiness_checkpoint_at(&readiness, "llgr_expiry_inventory", false);
        };
        let mut purge =
            || super::replacement_readiness_checkpoint_at(&readiness, "llgr_expiry_purge", false);
        let mut cleanup =
            || super::replacement_readiness_checkpoint_at(&readiness, "llgr_intern_cleanup", false);
        inventory();

        self.retire_expired_llst(peer, families, expired_session);
        // Paths the current session sent are not stale. An unfinished replay
        // loses both kinds of stale path, only in the expired families.
        let sweeps = families.iter().flat_map(|&family| {
            std::iter::once((family, true))
                .chain(ended.contains(&family).then_some((family, false)))
        });
        let capacities = self.ribs.get(&peer).map_or([0; 7], |rib| {
            let mut capacities = [0; 7];
            for (family, llgr) in sweeps.clone() {
                inventory();
                let index = match family.1 {
                    Safi::Unicast => 0,
                    Safi::FlowSpec | Safi::FlowSpecVpn => 1,
                    Safi::Evpn => 2,
                    Safi::BgpLs | Safi::BgpLsVpn => 3,
                    Safi::MplsVpn => 4,
                    Safi::LabeledUnicast => 5,
                    Safi::RtConstrain => 6,
                    _ => continue,
                };
                capacities[index] += rib.retained_family_len(family, llgr);
            }
            capacities
        });
        let mut affected = HashSet::with_capacity(capacities[0]);
        inventory();
        let mut fs_affected = HashSet::with_capacity(capacities[1]);
        inventory();
        let mut evpn_affected = HashSet::with_capacity(capacities[2]);
        inventory();
        let mut bgpls_affected = HashSet::with_capacity(capacities[3]);
        inventory();
        let mut vpn_affected = HashSet::with_capacity(capacities[4]);
        inventory();
        let mut labeled_affected = HashSet::with_capacity(capacities[5]);
        inventory();
        let mut rtc_affected = HashSet::with_capacity(capacities[6]);
        inventory();
        let mut rib_len = [0; 2];
        let mut evpn_len = 0;
        let bmp_in_post_wanted = self.bmp_in_post_wanted();
        let mut bmp_in_post_unicast_keys: Vec<(Prefix, u32)> = Vec::new();
        if let Some(rib) = self.ribs.get_mut(&peer) {
            // Each helper is a family-scoped no-op for non-matching tuples.
            for (family, llgr) in sweeps {
                if rib.retained_family_len(family, llgr) == 0 {
                    continue;
                }
                let keys = rib.sweep_stale_family_keys_with_checkpoint(family, llgr, &mut purge);
                if bmp_in_post_wanted {
                    bmp_in_post_unicast_keys.extend(keys.iter().copied());
                }
                extend_llgr_affected(
                    &mut affected,
                    keys.into_iter().map(|(prefix, _)| prefix),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut fs_affected,
                    rib.sweep_stale_flowspec_family_with_checkpoint(family, llgr, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut evpn_affected,
                    rib.sweep_stale_family_evpn_with_checkpoint(family, llgr, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut bgpls_affected,
                    rib.sweep_stale_family_bgpls_with_checkpoint(family, llgr, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut vpn_affected,
                    rib.sweep_stale_family_vpn_with_checkpoint(family, llgr, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut labeled_affected,
                    rib.sweep_stale_family_labeled_with_checkpoint(family, llgr, &mut purge),
                    &mut inventory,
                );
                extend_llgr_affected(
                    &mut rtc_affected,
                    rib.sweep_stale_family_rtc_with_checkpoint(family, llgr, &mut purge),
                    &mut inventory,
                );
            }
            self.attr_intern.gc_with_checkpoint(&mut cleanup);
            self.metrics
                .set_rib_attr_intern_global_size(gauge_val(self.attr_intern.len()));
            if !fs_affected.is_empty()
                && let Some(peer_label) = &peer_label
            {
                crate::manager::helpers::set_rib_prefixes(
                    &self.metrics,
                    peer_label,
                    crate::manager::helpers::FLOWSPEC_FAMILIES,
                    rib.flowspec_lens(),
                );
            }
            rib_len = rib.unicast_lens();
            evpn_len = rib.evpn_len();
        }
        if bmp_in_post_wanted {
            let vpn_keys: Vec<_> = vpn_affected.iter().cloned().collect();
            self.emit_bmp_in_post_changes(peer, &bmp_in_post_unicast_keys, &vpn_keys);
        }
        let had_rtc_swept = !rtc_affected.is_empty();
        let had_any = !affected.is_empty()
            || !fs_affected.is_empty()
            || !evpn_affected.is_empty()
            || !bgpls_affected.is_empty()
            || !vpn_affected.is_empty()
            || !labeled_affected.is_empty()
            || had_rtc_swept;
        if !affected.is_empty() {
            info!(%peer, count = affected.len(), "swept stale routes at end of LLGR retention");
            self.stamp_received_write(peer);
            if let Some(peer_label) = &peer_label {
                crate::manager::helpers::set_rib_prefixes(
                    &self.metrics,
                    peer_label,
                    crate::manager::helpers::UNICAST_FAMILIES,
                    rib_len,
                );
            }
            let mut changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
            super::retire_hash_set(&mut changed, &mut inventory);
        }
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
        }
        if !evpn_affected.is_empty() {
            if let Some(peer_label) = &peer_label {
                self.metrics
                    .set_rib_prefixes(peer_label, "l2vpn_evpn", gauge_val(evpn_len));
            }
            self.recompute_and_distribute_evpn(&evpn_affected);
        }
        if !bgpls_affected.is_empty() {
            // The sweep drops the LLGR-stale entries from the topology feed,
            // so this recompute is also where ORR vantages that survived the
            // whole GR + LLGR retention on the departed peer's links finally
            // unresolve.
            self.recompute_bgpls_keys(&bgpls_affected);
        }
        if !vpn_affected.is_empty() {
            self.recompute_vpn_keys(&vpn_affected);
        }
        if !labeled_affected.is_empty() {
            self.recompute_labeled_keys(&labeled_affected);
        }
        if had_rtc_swept {
            self.recompute_rtc_keys(&rtc_affected);
        }
        if had_any {
            self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
            self.gc_attr_intern_with_checkpoint(&mut cleanup);
        }
        if had_rtc_swept {
            // Same obligation as the GR-expiry sweeps: the down peer's
            // preserved RT interest dies here, so `peer_rt_membership` must
            // shrink with the Adj-RIB-In to stay consistent for the
            // re-establish path (which re-derives membership from this RIB).
            self.rebuild_rtc_membership_and_restage_vpn(peer);
        }
        super::retire_hash_set(&mut affected, &mut inventory);
        super::retire_hash_set(&mut fs_affected, &mut inventory);
        super::retire_hash_set(&mut evpn_affected, &mut inventory);
        super::retire_hash_set(&mut bgpls_affected, &mut inventory);
        super::retire_hash_set(&mut vpn_affected, &mut inventory);
        super::retire_hash_set(&mut labeled_affected, &mut inventory);
        super::retire_hash_set(&mut rtc_affected, &mut inventory);
    }

    /// Publish the retention state after promotion or expiry, releasing
    /// the peer once no retention phase remains.
    pub(super) fn finish_llgr_expiry(&mut self, peer: PeerId, detached: bool) {
        // Terminal only when no family retains an LLGR deadline: other
        // families with longer stale times keep their retention (and the
        // peer's config, needed for a later re-promotion) alive.
        if !self.llgr_stale_deadlines.for_peer(peer).is_empty() {
            self.publish_gr_stale_routes(peer);
            return;
        }
        self.llgr_peers.remove(&peer);
        if self.gr_peers.contains_key(&peer) {
            // Re-established and awaiting End-of-RIB, or (partial GR) other
            // families still in the GR phase: the GR machinery owns the
            // remaining lifecycle (and still reads `llgr_peer_config`).
            self.publish_gr_stale_routes(peer);
            return;
        }
        // LLGR is the last retention phase — the per-peer LLGR config has
        // no further reader once the stale routes are swept.
        self.llgr_peer_config.remove(&peer);
        if let Some(peer_label) = Self::owned_label(peer) {
            self.metrics.set_gr_active(&peer_label, false);
            self.metrics.set_gr_stale_routes(&peer_label, 0);
        }
        if detached {
            self.detach_expired_peer(peer);
        } else {
            self.release_peer_state_if_departed(peer);
        }
    }

    /// Whole-table departure is equivalent to a selective purge only when
    /// the returning session cannot own fresh rows and every physical path
    /// in the live input is covered. GR expiry leaves LLGR paths alone;
    /// terminal LLGR expiry covers both kinds (including Add-Path siblings).
    fn can_detach_stale_input(
        &self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        include_llgr: bool,
    ) -> bool {
        self.retained_source_absent(peer)
            && self.can_detach_reset_input(peer)
            && self.ribs.get(&peer).is_some_and(|rib| {
                let expired: u64 = (rib.stale_route_counts())
                    .filter(|(family, _)| families.contains(family))
                    .map(|(_, counts)| {
                        counts.stale + if include_llgr { counts.llgr_stale } else { 0 }
                    })
                    .sum();
                let stored = rib.len()
                    + rib.evpn_len()
                    + rib.vpn_len()
                    + rib.flowspec_len()
                    + rib.labeled_len()
                    + rib.rtc_len()
                    + rib.bgpls_len();
                usize::try_from(expired) == Ok(stored)
            })
    }

    fn detach_expired_peer(&mut self, peer: PeerId) {
        self.peer_down_teardown_inner(peer, true);
        self.source_departure
            .as_mut()
            .expect("eligible detached input")
            .after = Some(super::peer_lifecycle::AfterDeparture::Expiry);
    }

    /// Release a departed peer's remaining per-peer state once GR/LLGR
    /// retention has expired.
    ///
    /// A GR flap routes session-down through `handle_peer_graceful_restart`,
    /// which deliberately keeps the Adj-RIB-In shell and the identity maps
    /// (`peer_asn` / `peer_bgp_id` / `peer_group` — the MRT `TABLE_DUMP_V2`
    /// peer index reads them) for the returning peer. If the peer never
    /// returns, the expiry sweeps remove only routes, so without this the
    /// empty shell and identity entries would leak forever.
    ///
    /// Re-using the full `PeerDown` teardown is safe here: the caller has
    /// already removed the GR/LLGR maps (its abort arms no-op), the ribs
    /// entry holds only swept-empty state, and the outbound state was
    /// cleared at GR entry (`clear_outbound_peer_state` no-ops). If the
    /// peer DID re-establish and only its End-of-RIB is late, identity and
    /// fresh RIB state must survive the sweep. A busy actor may defer its
    /// outbound registration, so a nonempty live-session record also proves
    /// the peer is present before that registration completes. Retention
    /// expiry is a timer decision without a session identity; once departure
    /// is established it can use unconditional teardown rather than the
    /// session-identity-gated `handle_peer_down`.
    fn release_peer_state_if_departed(&mut self, peer: PeerId) {
        if !self.outbound_peers.contains_key(&peer)
            && self.live_sessions.get(&peer).is_none_or(Vec::is_empty)
        {
            info!(%peer, "GR retention expired without re-establishment — releasing per-peer state");
            self.peer_down_teardown(peer);
        }
    }

    /// Find the nearest GR stale deadline, if any.
    pub(super) fn next_gr_deadline(&mut self) -> Option<tokio::time::Instant> {
        self.gr_stale_deadlines.first().map(|(d, _)| d)
    }

    /// Find the nearest LLGR stale deadline, if any.
    pub(super) fn next_llgr_deadline(&mut self) -> Option<tokio::time::Instant> {
        self.llgr_stale_deadlines.first().map(|(d, _)| d)
    }

    /// Find the nearest enhanced route refresh deadline, if any.
    pub(super) fn next_refresh_deadline(&mut self) -> Option<tokio::time::Instant> {
        self.refresh_deadlines.min()
    }

    /// Sweep any inbound enhanced route refresh windows whose deadline is at
    /// or before `due`. The run loop passes the time the timer's cutoff was
    /// captured, whose drained backlog covers every window due by then; a
    /// later window waits for its own cutoff.
    pub(super) fn expire_refresh_windows(&mut self, due: tokio::time::Instant) {
        let expired: Vec<(PeerId, Afi, Safi)> = self
            .refresh_deadlines
            .iter()
            .filter(|&(_, &deadline)| deadline <= due)
            .map(|(&(peer, afi, safi), _)| (peer, afi, safi))
            .collect();
        for (peer, afi, safi) in expired {
            let stale_before = self.retained_stale_count(peer);
            self.finish_route_refresh(peer, afi, safi, true);
            self.republish_gr_stale_routes_if_moved(peer, stale_before);
        }
    }
}
