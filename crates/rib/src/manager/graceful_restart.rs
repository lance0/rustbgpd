use crate::PeerId;
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::ops::Deref;
use std::sync::Arc;

use rustbgpd_rpki::VrpTable;
use rustbgpd_wire::{Afi, Safi};
use tracing::info;

use super::RibManager;
use super::helpers::{
    AspaInvalidHopSummary, LlgrPeerConfig, gauge_val, validate_route_aspa_detailed,
    validate_route_rpki,
};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use crate::route::BgpLsFamily;
use crate::update::{GrRetentionFamilyState, GrRetentionPhase};

fn extend_llgr_affected<K: Eq + Hash>(
    affected: &mut HashSet<K>,
    keys: Vec<K>,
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

/// A peer's configured End-of-RIB wait and the upper bound on routes that
/// have already survived a reset with the RFC 8538 N bit exchanged.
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
    /// retained peer-family count, never by routes.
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
            self.peer_down_teardown(peer);
            self.prune_exact_export_rejections();
            self.settle_selection_sessions();
            return true;
        }
        info!(%peer, restart_time, stale_routes_time, llgr_stale_time, "peer entered graceful restart");
        self.retention_owner.insert(peer, session_id);
        let retained: Vec<(Afi, Safi)> = gr_families.iter().chain(&llgr_only).copied().collect();

        let original_rows = self.with_selection_readiness(|manager| {
            manager.mark_gr_retention_with_readiness(peer, &retained, peer_notification_gr)
        });
        // No RTC membership rebuild here even when routes were deleted:
        // `clear_outbound_peer_state` below drops this peer's
        // `peer_rt_membership` entry with the rest of the outbound state,
        // and the re-establish path (`register_active_session`) re-derives
        // membership from the preserved (stale) RTC Adj-RIB-In — which by
        // then reflects any deletions made above.

        // Shared per-session outbound teardown (Adj-RIB-Out, export
        // policies/stats, ORF filter + gate, refresh state, ...). Peer
        // identity maps survive — the peer is expected back under GR.
        self.clear_outbound_peer_state(peer);

        if gr_families.is_empty() {
            // Every retained family skips the GR phase (LLGR-only peer), so
            // no GR timer runs. Drop GR state a previous cycle left behind.
            self.gr_peers.remove(&peer);
            self.gr_stale_deadlines.remove(&peer);
            self.gr_stale_timers.remove(&peer);
        } else {
            self.arm_gr_timer(peer, stale_routes_time, u64::from(restart_time));
            self.gr_peers
                .insert(peer, gr_families.into_iter().collect());
        }

        if llgr_active {
            let llgr_config = LlgrPeerConfig {
                peer_llgr_capable,
                peer_llgr_families,
                local_llgr_stale_time: llgr_stale_time,
                stale_routes_time,
            };
            if !llgr_only.is_empty() {
                info!(%peer, families = ?llgr_only, "families with zero Restart Time enter the LLGR stale phase");
                self.enter_llgr_phase(peer, &llgr_only, &llgr_config, None);
            }
            self.llgr_peer_config.insert(peer, llgr_config);
        }

        self.note_gr_departure_if_rows_removed(peer, original_rows);
        self.metrics.set_gr_active(&peer.label(), true);
        self.publish_gr_stale_routes(peer);
        self.settle_selection_sessions();
        true
    }

    /// GR entry's retention work under the changing-count readiness owner
    /// the caller holds: mark the retained families stale, withdraw the
    /// rest, and re-select every affected key. Each walk checkpoints every
    /// visited route (vacant unicast slots included), removal and transfer;
    /// the affected sets are reserved from the table sizes they are drawn
    /// from.
    #[expect(
        clippy::too_many_lines,
        reason = "one GR-entry owner covers all seven family tables, selection and cleanup"
    )]
    pub(super) fn mark_gr_retention_with_readiness(
        &mut self,
        peer: PeerId,
        retained: &[(Afi, Safi)],
        retain_gr_stale: bool,
    ) -> usize {
        const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
        // A second reset must not renew the End-of-RIB wait for previously
        // stale routes (RFC 8538 §§4.1, 9). All GR families use the peer timer.
        if let Some(timer) = self.gr_stale_timers.get_mut(&peer) {
            timer.inherited_deadline = if retain_gr_stale
                && self.ribs.get(&peer).is_some_and(|rib| {
                    retained
                        .iter()
                        .any(|&family| rib.gr_stale_family_len(family) != 0)
                }) {
                self.gr_stale_deadlines.get(&peer).copied()
            } else {
                None
            };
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

        if let Some(rib) = self.ribs.get_mut(&peer) {
            // Without N, withdraw keys already GR-stale at the preceding
            // restart (RFC 4724 §4.2). LLGR keeps its own deadline in either case.
            for &family in retained {
                extend_llgr_affected(
                    &mut affected,
                    rib.mark_stale_with_checkpoint(family, retain_gr_stale, &mut mark),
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
                    rib.mark_stale_evpn_with_checkpoint(EVPN, retain_gr_stale, &mut mark),
                    &mut inventory,
                );
            }
            let withdrawn = rib.withdraw_families_except_with_checkpoint(retained, &mut mark);
            if !withdrawn.is_empty() {
                info!(%peer, count = withdrawn.len(), "withdrew non-GR family routes");
            }
            extend_llgr_affected(&mut affected, withdrawn, &mut inventory);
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

        if let Some(rib) = self.ribs.get(&peer) {
            for route in rib.iter_slots().inspect(|_| inventory()).flatten() {
                affected.insert(route.prefix);
            }
            for route in rib.iter_flowspec().inspect(|_| inventory()) {
                if retained.contains(&route.family()) {
                    fs_affected.insert(route.selection_key());
                }
            }
            if retained.contains(&EVPN) {
                for route in rib.iter_evpn().inspect(|_| inventory()) {
                    evpn_affected.insert(route.key());
                }
            }
            // Stale marking demotes the tiebreak rank without removing the
            // route, so every RETAINED key of a GR-covered typed family must
            // be recomputed too — the same full re-add the unicast/EVPN
            // paths do above. (BGP-LS stale routes deliberately stay in the
            // topology feed: `iter_bgpls` includes them, which is what keeps
            // ORR vantages resolved through the restart window.)
            for route in rib.iter_vpn_slots().inspect(|_| inventory()).flatten() {
                if retained.contains(&route.afi_safi()) {
                    vpn_affected.insert(route.key());
                }
            }
            for route in rib.iter_labeled_slots().inspect(|_| inventory()).flatten() {
                if retained.contains(&route.afi_safi()) {
                    labeled_affected.insert(route.key());
                }
            }
            for route in rib.iter_bgpls().inspect(|_| inventory()) {
                if retained.contains(&route.family.to_afi_safi()) {
                    bgpls_affected.insert(route.key());
                }
            }
            if retained.contains(&crate::route::RtcRibRouteKey::afi_safi()) {
                for route in rib.iter_rtc().inspect(|_| inventory()) {
                    rtc_affected.insert(route.key());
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
                rib.flowspec_lens_with_checkpoint(&mut inventory),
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

        if !affected.is_empty() {
            // Retained rows turned stale or others were withdrawn. A
            // `PeerUp` advanced the versions first; `PeerGracefulRestart`
            // stamps again after its deferred advance.
            self.stamp_received_write(peer);
        }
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

    pub(super) fn note_gr_departure_if_rows_removed(&self, peer: PeerId, original: usize) {
        let remaining = self
            .ribs
            .get(&peer)
            .map_or(0, |rib| rib.family_table_lengths().into_iter().sum());
        if remaining < original {
            self.note_paced_fallback(
                PacedJob::SourceDeparture,
                PacedFallbackCause::IneligibleShape,
                peer,
            );
        }
    }

    /// Returns the work done: route revalidations and routes whose state
    /// changed.
    pub(super) fn handle_rpki_cache_update(
        &mut self,
        table: Arc<VrpTable>,
        delta: Option<Vec<rustbgpd_rpki::VrpEntry>>,
    ) -> (u64, u64) {
        let started = std::time::Instant::now();
        // The delta arm assumes every stored `validation_state` reflects the
        // previously distributed snapshot. Before the first table there is
        // no such baseline, so the first update always rescans fully.
        let delta = if self.vrp_table.is_some() {
            delta
        } else {
            None
        };
        let mode = if delta.is_some() { "delta" } else { "full" };
        self.vrp_table = Some(table);
        let Some(table) = self.vrp_table.as_ref().map(Arc::clone) else {
            return (0, 0);
        };
        let vrps = table.len();
        self.metrics
            .set_rpki_vrp_count("ipv4", gauge_val(table.v4_count()));
        self.metrics
            .set_rpki_vrp_count("ipv6", gauge_val(table.v6_count()));

        let mut affected = HashSet::new();
        let mut routes_revalidated = 0_u64;
        let mut changed_routes = 0_u64;
        // Dispatch advanced the table version for this update: a source
        // whose stored verdicts change takes it as its write stamp.
        let now = self.route_page_table_version;
        if let Some(delta) = delta {
            // A route's RFC 6811 outcome depends only on the VRPs covering
            // its prefix, and coverage is by VRP prefix length (max_len only
            // gates the Valid decision). Every entry that differs between
            // the previous and this snapshot is in `delta`, so the union of
            // the delta entries' covered sets is a superset of every route
            // whose outcome can change — including Valid→NotFound/Invalid
            // flips from withdrawals and overlap where a surviving VRP still
            // covers. Revalidating covered routes against the FULL new table
            // keeps outcomes identical to a full rescan; only the set of
            // routes revisited shrinks. Overlapping delta entries may visit
            // a route twice; revalidation is idempotent.
            for rib in self.ribs.values_mut() {
                let changed_before = changed_routes;
                for entry in &delta {
                    let Some(covering) = super::helpers::vrp_covering_prefix(entry) else {
                        continue;
                    };
                    routes_revalidated += rib.revalidate_rpki_covered(
                        &covering,
                        |route| validate_route_rpki(route, &table, self.local_as),
                        |prefix| {
                            changed_routes += 1;
                            affected.insert(prefix);
                        },
                    );
                }
                if changed_routes > changed_before {
                    rib.last_unicast_write = now;
                }
            }
        } else {
            for rib in self.ribs.values_mut() {
                let changed_before = changed_routes;
                routes_revalidated += rib.revalidate_rpki_all(
                    |route| validate_route_rpki(route, &table, self.local_as),
                    |prefix| {
                        changed_routes += 1;
                        affected.insert(prefix);
                    },
                );
                if changed_routes > changed_before {
                    rib.last_unicast_write = now;
                }
            }
        }

        if !affected.is_empty() {
            let changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
        }
        info!(
            vrps,
            mode,
            routes_revalidated,
            changed_routes,
            affected_prefixes = affected.len(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "RPKI cache update re-validation complete"
        );
        (routes_revalidated, changed_routes)
    }

    pub(super) fn handle_aspa_cache_update(
        &mut self,
        table: Arc<rustbgpd_rpki::AspaTable>,
        delta: Option<crate::fast_hash::AspaAsnSet>,
    ) {
        let started = std::time::Instant::now();
        // Delta filtering requires a previously distributed state baseline.
        // The first update must repair every route, even if tagged incremental.
        let delta = if self.aspa_table.is_some() {
            delta
        } else {
            None
        };
        let mode = if delta.is_some() { "delta" } else { "full" };
        self.aspa_table = Some(table);
        let Some(table) = self.aspa_table.as_ref() else {
            return;
        };
        let records = table.len();
        self.metrics.set_aspa_records(gauge_val(records));

        let mut affected = HashSet::new();
        let mut routes_scanned = 0_u64;
        let mut routes_revalidated = 0_u64;
        let mut changed_routes = 0_u64;
        let mut invalid_hops = AspaInvalidHopSummary::default();
        let contexts = crate::route::AspaContextId::snapshot();
        // Dispatch advanced the table version for this update: a source
        // whose stored verdicts change takes it as its write stamp.
        let now = self.route_page_table_version;
        for rib in self.ribs.values_mut() {
            let changed_before = changed_routes;
            rib.for_each_route_mut_accounting_rpki(|route| {
                routes_scanned += 1;
                // A table update can affect a verdict only when its customer
                // ASN occurs in the received AS_SEQUENCE or AS_SET. We still
                // scan every route; the delta avoids only detailed validation.
                if delta.as_ref().is_some_and(|changed| {
                    route
                        .validation_as_path()
                        .is_none_or(|path| path.asns().all(|asn| !changed.contains(&asn)))
                }) {
                    return;
                }
                routes_revalidated += 1;
                let result = validate_route_aspa_detailed(route, table, &contexts);
                if let Some(hop) = result.invalid_hop {
                    invalid_hops.observe(hop);
                }
                if route.aspa_state != result.state {
                    route.aspa_state = result.state;
                    changed_routes += 1;
                    affected.insert(route.prefix);
                }
            });
            if changed_routes > changed_before {
                rib.last_unicast_write = now;
            }
        }

        if !affected.is_empty() {
            let changed = self.recompute_best(&affected);
            self.distribute_changes(&changed, &affected);
        }
        info!(
            records,
            mode,
            routes_scanned,
            routes_revalidated,
            changed_routes,
            affected_prefixes = affected.len(),
            invalid_hop_routes = invalid_hops.routes,
            suppressed_routes = invalid_hops.suppressed_routes,
            invalid_hops = %invalid_hops.render(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "ASPA cache update re-validation complete"
        );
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

            let retained = self.retained_stale_count(peer);
            self.enter_llgr_phase(peer, &gr_families, &llgr_config, page_topology);
            if self.retained_stale_count(peer) < retained {
                self.note_paced_fallback(
                    PacedJob::SourceDeparture,
                    PacedFallbackCause::IneligibleShape,
                    peer,
                );
            }
            // GR remains "active" for metrics until LLGR completes. The
            // promotion purged non-LLGR families and NO_LLGR routes.
            self.publish_gr_stale_routes(peer);
            return;
        }

        // No LLGR — purge stale routes. Drop any LLGR config entry that
        // failed the promotion gate above (insertion is gated identically,
        // so this is defensive — but the map must not outlive GR).
        self.llgr_peer_config.remove(&peer);
        info!(%peer, "graceful restart timer expired — sweeping stale routes");
        // LLGR-stale routes from a PREVIOUS retention cycle (their original
        // per-family deadlines survive reconnects) are not touched by the
        // GR-stale sweeps below; they stay until those deadlines fire, so
        // retention accounting stays active while any remain.
        let llgr_retention_remains = !self.llgr_stale_deadlines.for_peer(peer).is_empty();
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

        self.with_selection_readiness(|manager| {
            manager.retire_page_topology(page_topology);
            manager.sweep_gr_stale_with_readiness(peer);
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
    fn sweep_gr_stale_with_readiness(&mut self, peer: PeerId) {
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
        if let Some(rib) = self.ribs.get_mut(&peer) {
            // Each helper is a family-scoped no-op for non-matching tuples.
            for &family in &tuples {
                extend_llgr_affected(
                    &mut affected,
                    rib.sweep_stale_family_with_checkpoint(family, false, &mut purge),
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
                    rib.flowspec_lens_with_checkpoint(&mut inventory),
                );
            }
            rib_len = rib.unicast_lens();
            evpn_len = rib.evpn_len();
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
            self.note_paced_fallback(
                PacedJob::SourceDeparture,
                PacedFallbackCause::IneligibleShape,
                peer,
            );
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
        // Only promote families that are in the LLGR capability with a
        // non-zero Long-Lived Stale Time; purge the rest. A zero LLST means
        // no LLGR period for the family (RFC 9494 §4.2), so its routes end
        // with the GR phase instead of being promoted and swept at once.
        let llgr_family_set: HashSet<(Afi, Safi)> = llgr_config
            .peer_llgr_families
            .iter()
            .filter(|f| f.stale_time > 0)
            .map(|f| (f.afi, f.safi))
            .collect();
        let llgr_families: Vec<(Afi, Safi)> = families
            .iter()
            .copied()
            .filter(|f| llgr_family_set.contains(f))
            .collect();
        let non_llgr_families: Vec<(Afi, Safi)> = families
            .iter()
            .copied()
            .filter(|f| !llgr_family_set.contains(f))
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
        if let Some(rib) = self.ribs.get_mut(&peer) {
            for &family in &llgr_families {
                extend_llgr_affected(
                    &mut affected,
                    rib.promote_to_llgr_stale_with_checkpoint(
                        family,
                        &mut self.attr_intern,
                        &mut promote,
                    ),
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
                extend_llgr_affected(
                    &mut affected,
                    rib.sweep_stale_family_with_checkpoint(family, false, &mut purge),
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

        // Set the LLGR timer per family (RFC 9494 §4.3: stale time is
        // negotiated per AFI/SAFI): min(local config, the peer's
        // advertised stale time for that family). `or_insert` is the
        // original-LLST rule — a deadline that survived a
        // reconnect-then-down is re-used, never restarted, so total
        // retention stays bounded by the FIRST promotion's deadline.
        let now = tokio::time::Instant::now();
        for &(afi, safi) in &llgr_families {
            let peer_family_stale = llgr_config
                .peer_llgr_families
                .iter()
                .filter(|f| (f.afi, f.safi) == (afi, safi))
                .map(|f| f.stale_time)
                .min()
                .unwrap_or(llgr_config.local_llgr_stale_time);
            let effective = peer_family_stale.min(llgr_config.local_llgr_stale_time);
            if !self.llgr_stale_deadlines.contains_key(&(peer, afi, safi)) {
                self.llgr_stale_deadlines.insert(
                    (peer, afi, safi),
                    now + std::time::Duration::from_secs(u64::from(effective)),
                );
            }
        }
        // Extend rather than replace: with partial GR, families absent from
        // the GR capability entered LLGR at session down.
        self.llgr_peers
            .entry(peer)
            .or_default()
            .extend(llgr_families);
        super::retire_hash_set(&mut affected, &mut checkpoint);
        super::retire_hash_set(&mut fs_affected, &mut checkpoint);
        super::retire_hash_set(&mut evpn_affected, &mut checkpoint);
        super::retire_hash_set(&mut bgpls_affected, &mut checkpoint);
        super::retire_hash_set(&mut vpn_affected, &mut checkpoint);
        super::retire_hash_set(&mut labeled_affected, &mut checkpoint);
        super::retire_hash_set(&mut rtc_affected, &mut checkpoint);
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
            self.sweep_llgr_stale(peer, &families);
        }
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
        // A second reset before End-of-RIB marked the refreshed paths
        // GR-stale. With no session left to finish replay, the original
        // LLST ends that family's GR wait too. Otherwise the next GR
        // timeout could promote those paths for another full LLST. A family
        // that the selection timer synchronized first keeps its GR wait.
        let ended: Vec<_> = families
            .iter()
            .copied()
            .filter(|&family| {
                self.current_session_id(peer).is_none()
                    && !self.retention_owner.get(&peer).is_some_and(|&retired| {
                        self.selection_timer_synchronized(peer, retired, family)
                    })
            })
            .collect();
        if !ended.is_empty()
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
        self.with_selection_readiness(|manager| {
            manager.retire_page_topology(page_topology);
            manager.sweep_llgr_stale_with_readiness(peer, families, &ended);
        });

        self.prune_exact_export_rejections();
        self.finish_llgr_expiry(peer, false);
    }

    /// Purge, recompute, distribute and clean up after LLGR expiry under
    /// the changing-count readiness owner the caller holds. Families in
    /// `ended` lose their GR-stale paths too.
    #[expect(
        clippy::too_many_lines,
        reason = "family-scoped sweeps and recomputes across all seven route tables"
    )]
    fn sweep_llgr_stale_with_readiness(
        &mut self,
        peer: PeerId,
        families: &[(Afi, Safi)],
        ended: &[(Afi, Safi)],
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

        let session = self.current_session_id(peer);
        for &(afi, safi) in families {
            inventory();
            if let Some(id) = session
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
                    if config.peer_llgr_families.is_empty() {
                        self.llgr_peer_config.remove(&peer);
                    }
                }
            }
            self.llgr_stale_deadlines.remove(&(peer, afi, safi));
            if let Some(awaiting) = self.llgr_peers.get_mut(&peer) {
                awaiting.remove(&(afi, safi));
            }
        }
        // A live or synchronized session keeps its refreshed paths. An
        // interrupted replay loses both kinds of stale path, only in the
        // expired families.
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
        if let Some(rib) = self.ribs.get_mut(&peer) {
            // Each helper is a family-scoped no-op for non-matching tuples.
            for (family, llgr) in sweeps {
                if rib.retained_family_len(family, llgr) == 0 {
                    continue;
                }
                extend_llgr_affected(
                    &mut affected,
                    rib.sweep_stale_family_with_checkpoint(family, llgr, &mut purge),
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
            // FlowSpec counts have no maintained per-AFI counter; recount
            // only when this expiry removed FlowSpec routes.
            if !fs_affected.is_empty() {
                let mut metrics = || {
                    super::replacement_readiness_checkpoint_at(
                        &readiness,
                        "llgr_expiry_metrics",
                        false,
                    );
                };
                if let Some(peer_label) = &peer_label {
                    crate::manager::helpers::set_rib_prefixes(
                        &self.metrics,
                        peer_label,
                        crate::manager::helpers::FLOWSPEC_FAMILIES,
                        rib.flowspec_lens_with_checkpoint(&mut metrics),
                    );
                }
            }
            rib_len = rib.unicast_lens();
            evpn_len = rib.evpn_len();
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
            info!(%peer, count = affected.len(), "swept stale routes at LLGR expiry");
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
            self.note_paced_fallback(
                PacedJob::SourceDeparture,
                PacedFallbackCause::IneligibleShape,
                peer,
            );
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

    /// Publish the retention state left by an LLGR expiry, releasing the
    /// peer once no retention phase remains.
    fn finish_llgr_expiry(&mut self, peer: PeerId, detached: bool) {
        let peer_label = Self::owned_label(peer);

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
        if let Some(peer_label) = &peer_label {
            self.metrics.set_gr_active(peer_label, false);
            self.metrics.set_gr_stale_routes(peer_label, 0);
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
        self.retention_owner.contains_key(&peer)
            && self.can_detach_reset_input(peer)
            // PeerUp installs its live record before deferring the writer.
            // A stale entry in the registration FIFO has no session to install.
            && self.live_sessions.get(&peer).is_none_or(Vec::is_empty)
            && !self.staged_peer_session_present(peer)
            && self.ribs.get(&peer).is_some_and(|rib| {
                [Afi::Ipv4, Afi::Ipv6].into_iter().zip(rib.unicast_lens()).all(|(afi, n)| {
                    if n == 0 {
                        return true;
                    }
                    let family = (afi, Safi::Unicast);
                    let mut retained = rib.gr_stale_family_len(family);
                    if include_llgr {
                        retained += rib.retained_family_len(family, true);
                    }
                    families.contains(&family) && retained == n
                })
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
        self.prune_exact_export_rejections();
    }
}
