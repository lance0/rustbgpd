use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use crate::PeerId;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use rustbgpd_wire::{Afi, EvpnRouteKey, Prefix, RouteRefreshSubtype, Safi};
use tracing::{debug, info, warn};

use super::distribution::{OutboundCommitBatch, OutboundCommitFailure};
use super::eor_hold::EorTrigger;
use super::graceful_restart::EndOfRibSweep;
use super::helpers::{afi_safi_label, gauge_val, prefix_family};
use super::peer_lifecycle::{GroupReplay, MAX_JOIN_COHORT, group_replay_rs_inert};
use super::{PolicyFilteredRouteKey, RibManager, RibUpdate};
use crate::ERR_REFRESH_TIMEOUT;
use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::AdjRibOut;
use crate::fast_hash::ShardedMap;
use crate::outbound_credit::OutboundOperation;
use crate::route::{BgpLsFamily, FlowSpecKey, FlowSpecRoute};
use crate::update::OutboundRouteUpdate;

/// How one family's stale paths are resolved at End-of-RIB or capability omission.
#[derive(Clone, Copy)]
enum StaleResolution {
    /// GR End-of-RIB: sweep GR- and LLGR-stale paths, then clear stale state.
    Gr,
    /// LLGR End-of-RIB: sweep LLGR-stale paths, then clear the LLGR state.
    Llgr,
    /// A GR-capability omission while the family remains LLGR-listed: sweep
    /// only GR-stale paths; LLGR-stale paths and their original deadline stay.
    GrOmissionKeepingLlgr,
}

/// Why one family is being re-derived through the shared replay body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FamilyReplayKind {
    /// A peer-requested RFC 2918/7313 response.
    PeerRefresh { suppress_eor: bool },
    /// Internal ADR-0113 capacity recovery.
    PrefixLimitRecovery,
    /// Explicit operator replay; observes gates and adds no protocol refresh markers.
    OperatorReplay,
    /// Fill missing initial slots after the ordinary selection-release
    /// pass; preserve its admitted-key proof and add no protocol markers.
    SelectionRelease,
}

/// Whether the shared family replay reached the outbound commit boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FamilyReplayOutcome {
    Committed,
    /// The release visit had no missing group rows to enqueue. Private
    /// families leave their outstanding rows with the owed-key drain.
    NoReleaseRows,
    Deferred,
    Failed(PacedFallbackCause),
}

/// Append to `withdraw` every `held` key the answer neither announces nor
/// already withdraws: the withdrawals a dirty peer still owes for the
/// refreshed family.
fn sweep_owed_withdrawals<K: Clone + Eq + std::hash::Hash>(
    announced: impl Iterator<Item = K>,
    withdraw: &mut Vec<K>,
    held: impl Iterator<Item = K>,
    checkpoint: &mut impl FnMut(bool),
) {
    let mut answered: HashSet<K> = announced
        .chain(withdraw.iter().cloned())
        .inspect(|_| checkpoint(false))
        .collect();
    for key in held {
        checkpoint(false);
        if answered.insert(key.clone()) {
            withdraw.push(key);
        }
    }
    super::retire_hash_set(&mut answered, &mut || checkpoint(false));
}

/// How many routes a refresh window notes as sent again. After more, a
/// repeated `BoRR` reads the table, which those routes have paid for.
pub(super) const RESENT_LIMIT: usize = 1024;

/// One peer's routes that its open refresh windows have not replaced yet.
pub(super) struct RefreshStale<K> {
    keys: ShardedMap<K, ()>,
    /// Per window, the routes sent since its last `BoRR`. There is no entry
    /// after more than [`RESENT_LIMIT`].
    pub(super) resent: HashMap<(Afi, Safi), Vec<K>>,
}

impl<K> Default for RefreshStale<K> {
    fn default() -> Self {
        Self {
            keys: ShardedMap::default(),
            resent: HashMap::new(),
        }
    }
}

impl<K> std::ops::Deref for RefreshStale<K> {
    type Target = ShardedMap<K, ()>;

    fn deref(&self) -> &Self::Target {
        &self.keys
    }
}

impl<K: Clone + Eq + std::hash::Hash> RefreshStale<K> {
    /// The peer withdrew `key`. Returns whether it was still to be replaced.
    pub(super) fn remove(&mut self, key: &K) -> bool {
        self.keys.remove(key).is_some()
    }

    /// The peer sent `key`. Returns whether it was still to be replaced.
    pub(super) fn resent(&mut self, family: (Afi, Safi), key: &K) -> bool {
        if let Some(resent) = self.resent.get_mut(&family) {
            if resent.len() < RESENT_LIMIT {
                resent.push(key.clone());
            } else {
                self.resent.remove(&family);
            }
        }
        self.remove(key)
    }

    /// A `BoRR` for `family`: its routes (`held`) are all to be replaced. If
    /// its window is open with `before` routes to be replaced, only those sent
    /// since the last `BoRR` are added, as far as they are still `live`.
    /// Returns how many routes of the family are to be replaced.
    fn begin(
        &mut self,
        family: (Afi, Safi),
        before: Option<usize>,
        held: impl Iterator<Item = K>,
        live: impl Fn(&K) -> bool,
        of_family: impl Fn(&K) -> bool,
        retire: impl Fn(),
    ) -> usize {
        let resent = self.resent.insert(family, Vec::new());
        if let Some((resent, before)) = resent.zip(before) {
            let resent = resent.into_iter().inspect(|_| retire());
            return before + self.add(resent.filter(live));
        }
        self.keys.retain(|key, ()| {
            retire();
            !of_family(key)
        });
        self.add(held)
    }

    /// Returns how many of `keys` are new.
    fn add(&mut self, keys: impl Iterator<Item = K>) -> usize {
        keys.map(|key| usize::from(self.keys.insert(key, ()).is_none()))
            .sum()
    }
}

/// End `family`'s window: take the keys `matches` accepts out of `peer`'s
/// refresh-stale inventory. The peer's entry goes once it is empty and no
/// other window needs it. Checkpoints per visited key; the result is reserved
/// from the inventory's size.
fn take_refresh_stale<K: Clone + Eq + std::hash::Hash>(
    inventory: &mut HashMap<PeerId, RefreshStale<K>>,
    peer: PeerId,
    family: (Afi, Safi),
    matches: impl Fn(&K) -> bool,
    checkpoint: &mut impl FnMut(),
) -> Vec<K> {
    let Some(stale) = inventory.get_mut(&peer) else {
        return Vec::new();
    };
    let mut keys = Vec::with_capacity(stale.len());
    checkpoint();
    stale.keys.retain(|key, ()| {
        checkpoint();
        let taken = matches(key);
        if taken {
            keys.push(key.clone());
        }
        !taken
    });
    stale.resent.remove(&family);
    if stale.is_empty() && stale.resent.is_empty() {
        inventory.remove(&peer);
    }
    keys
}

/// Remove one family from a per-peer family set, dropping the peer's entry
/// when the set empties and never creating one. Readers such as
/// `clean_policy_transition_peer_ready` check the key, so for these maps a
/// present key must mean a non-empty set. Returns whether `family` was
/// present.
pub(super) fn remove_family_drop_empty(
    map: &mut HashMap<PeerId, HashSet<(Afi, Safi)>>,
    peer: PeerId,
    family: (Afi, Safi),
) -> bool {
    let Some(families) = map.get_mut(&peer) else {
        return false;
    };
    let removed = families.remove(&family);
    if families.is_empty() {
        map.remove(&peer);
    }
    removed
}

impl RibManager {
    /// Take the session's queued response, retiring an empty family frontier.
    pub(super) fn take_selection_refresh(&mut self, peer: PeerId, family: (Afi, Safi)) -> bool {
        let Some(peers) = self.selection_deferred_refresh.get_mut(&family) else {
            return false;
        };
        let taken = peers.remove(&peer);
        if peers.is_empty() {
            self.selection_deferred_refresh.remove(&family);
        }
        if taken {
            // The resync tick answers it. Do not wait a whole interval for it.
            self.outbound_latch_released.notify_one();
        }
        taken
    }

    pub(super) fn update_peer_refresh_metrics(&self, peer: PeerId) {
        if let Some(families) = self.refresh_in_progress.get(&peer) {
            for &(afi, safi) in families {
                self.update_refresh_metrics(peer, afi, safi);
            }
        }
    }

    pub(super) fn clear_peer_refresh_metrics(&self, peer: PeerId) {
        if let Some(families) = self.refresh_in_progress.get(&peer) {
            let peer_label = peer.label();
            for &(afi, safi) in families {
                let family_label = afi_safi_label(afi, safi);
                self.metrics
                    .set_route_refresh_in_progress(&peer_label, family_label, false);
                self.metrics
                    .set_route_refresh_stale_entries(&peer_label, family_label, 0);
            }
        }
    }

    fn update_refresh_metrics(&self, peer: PeerId, afi: Afi, safi: Safi) {
        let active = self
            .refresh_in_progress
            .get(&peer)
            .is_some_and(|families| families.contains(&(afi, safi)));
        let stale_count = if active {
            self.refresh_stale_counts
                .get(&(peer, afi, safi))
                .copied()
                .unwrap_or(0)
        } else {
            0
        };
        let peer_label = peer.label();
        let family_label = afi_safi_label(afi, safi);
        self.metrics
            .set_route_refresh_in_progress(&peer_label, family_label, active);
        self.metrics.set_route_refresh_stale_entries(
            &peer_label,
            family_label,
            gauge_val(stale_count),
        );
    }

    pub(super) fn set_refresh_stale_count(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        count: usize,
    ) {
        if count == 0 {
            self.refresh_stale_counts.remove(&(peer, afi, safi));
        } else {
            self.refresh_stale_counts.insert((peer, afi, safi), count);
        }
    }

    pub(super) fn decrement_refresh_stale_count(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        count: usize,
    ) {
        if count == 0 {
            return;
        }
        let Some(stale_count) = self.refresh_stale_counts.get_mut(&(peer, afi, safi)) else {
            return;
        };
        *stale_count = stale_count.saturating_sub(count);
        if *stale_count == 0 {
            self.refresh_stale_counts.remove(&(peer, afi, safi));
        }
    }

    fn recompute_and_distribute_end_of_rib_unicast(&mut self, affected: &HashSet<Prefix>) {
        #[cfg(any(test, feature = "bench-internals"))]
        let started = std::time::Instant::now();
        let changed = self.recompute_best(affected);
        #[cfg(any(test, feature = "bench-internals"))]
        let recomputed = std::time::Instant::now();
        self.distribute_changes(&changed, affected);
        #[cfg(any(test, feature = "bench-internals"))]
        {
            let stats = &mut self.adj_rib_out_commit_stats;
            stats.eor_unicast_affected = affected.len();
            stats.eor_unicast_changed = changed.len();
            stats.eor_unicast_recompute_ns =
                u64::try_from((recomputed - started).as_nanos()).unwrap_or(u64::MAX);
            stats.eor_unicast_distribute_ns =
                u64::try_from(recomputed.elapsed().as_nanos()).unwrap_or(u64::MAX);
        }
    }

    pub(super) fn handle_end_of_rib(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        debug!(%peer, ?afi, ?safi, "received End-of-RIB");
        self.remove_unrefreshed_stale_family_with(peer, afi, safi, false, true);
    }

    /// End-of-RIB stale resolution for one family: remove every route still
    /// GR- or LLGR-stale, clear the stale state of the rest, and complete
    /// GR/LLGR once no waiter or original deadline remains. Also used at
    /// re-establishment for a family the new OPEN no longer lists.
    pub(super) fn remove_unrefreshed_stale_family(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        self.remove_unrefreshed_stale_family_with(peer, afi, safi, false, false);
    }

    /// Resolve a family the re-established session dropped from its GR
    /// capability while it still lists the family for LLGR. Its GR-stale
    /// paths end now; LLGR-stale paths and their original LLST deadline stay.
    pub(super) fn remove_unrefreshed_gr_family_keeping_llgr(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
    ) {
        self.remove_unrefreshed_stale_family_with(peer, afi, safi, true, false);
    }

    /// With `may_page` a large unicast table is left to the pages of a
    /// departure job. A registration reads the finished table, so it may not.
    fn remove_unrefreshed_stale_family_with(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        keep_llgr_stale: bool,
        may_page: bool,
    ) {
        if let Some(expired) = self.llgr_expired_before_sync.get_mut(&peer) {
            expired.remove(&(afi, safi));
            if expired.is_empty() {
                self.llgr_expired_before_sync.remove(&peer);
            }
        }
        let is_gr_peer = self.gr_peers.contains_key(&peer);
        let is_llgr_peer = self.llgr_peers.contains_key(&peer);
        // The original LLST can outlast both waiter sets: the GR stale timer
        // ended the wait on a session without LLGR. This End-of-RIB still
        // resolves the family, or that timer later fires on a synchronized
        // session.
        let has_llst = self.llgr_stale_deadlines.contains_key(&(peer, afi, safi));
        if !is_gr_peer && !is_llgr_peer && !has_llst {
            debug!(%peer, ?afi, ?safi, "End-of-RIB received without active GR/LLGR state, ignoring");
        } else {
            let resolution = if keep_llgr_stale && is_gr_peer {
                StaleResolution::GrOmissionKeepingLlgr
            } else if is_gr_peer {
                StaleResolution::Gr
            } else {
                StaleResolution::Llgr
            };
            if may_page && safi == Safi::Unicast && self.needs_paged_retention(peer) {
                let refusal =
                    (self.ribs.get(&peer)).and_then(|rib| self.retained_input_refusal(rib));
                let Some(cause) = refusal else {
                    // `EndOfRib` advanced the table version first.
                    self.stamp_received_write(peer);
                    let sweep = EndOfRibSweep {
                        family: (afi, safi),
                        gr: is_gr_peer,
                        llgr: true,
                        expiry: false,
                    };
                    self.start_paged_end_of_rib(peer, sweep);
                    return;
                };
                self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
            }
            self.with_selection_readiness(|manager| {
                manager.resolve_end_of_rib_with_readiness(peer, (afi, safi), resolution);
            });
            self.prune_stale_suppliers(peer);
            self.prune_exact_export_rejections();
        }
    }

    /// End-of-RIB stale resolution for one family under the changing-count
    /// readiness owner the caller holds. `StaleResolution::Gr` sweeps GR- and
    /// LLGR-stale routes and clears both flags; `Llgr` sweeps LLGR-stale
    /// routes and clears the LLGR flag. `GrOmissionKeepingLlgr` sweeps only
    /// GR-stale routes and keeps LLGR-stale paths and their deadline. Every
    /// walk checkpoints each visited route (vacant unicast slots included),
    /// removal and transfer; the affected sets are reserved from the table
    /// sizes they are drawn from.
    #[expect(
        clippy::too_many_lines,
        reason = "End-of-RIB handler covers GR and LLGR branches across the per-family stale lifecycles (unicast, FlowSpec, EVPN, VPN, BGP-LS, RTC)"
    )]
    fn resolve_end_of_rib_with_readiness(
        &mut self,
        peer: PeerId,
        family: (Afi, Safi),
        resolution: StaleResolution,
    ) {
        let (afi, safi) = family;
        let gr = matches!(
            resolution,
            StaleResolution::Gr | StaleResolution::GrOmissionKeepingLlgr
        );
        let keep_llgr_stale = matches!(resolution, StaleResolution::GrOmissionKeepingLlgr);
        let readiness = self.replacement_readiness.clone();
        let mut sweep =
            || super::replacement_readiness_checkpoint_at(&readiness, "eor_sweep", false);
        let mut inventory =
            || super::replacement_readiness_checkpoint_at(&readiness, "eor_inventory", false);
        let mut cleanup =
            || super::replacement_readiness_checkpoint_at(&readiness, "eor_intern_cleanup", false);
        inventory();
        let awaiting = if gr {
            self.gr_peers.get_mut(&peer)
        } else {
            self.llgr_peers.get_mut(&peer)
        };
        if let Some(awaiting) = awaiting {
            awaiting.remove(&family);
        }

        // A replay already replaced the received row. Only paths still
        // marked for this sweep can change selection at End-of-RIB.
        let swept = |stale: bool, long: bool| (gr && stale) || (!keep_llgr_stale && long);
        let rib = self.ribs.get(&peer);
        let bound = |len: fn(&AdjRibIn) -> usize, applies: bool| {
            if applies { rib.map_or(0, len) } else { 0 }
        };
        let mut fs_affected: HashSet<FlowSpecKey> =
            HashSet::with_capacity(bound(AdjRibIn::flowspec_len, true));
        inventory();
        let mut evpn_affected: HashSet<EvpnRouteKey> = HashSet::with_capacity(bound(
            AdjRibIn::evpn_len,
            family == (Afi::L2Vpn, Safi::Evpn),
        ));
        inventory();
        let mut vpn_affected: HashSet<crate::route::VpnRibRouteKey> =
            HashSet::with_capacity(bound(AdjRibIn::vpn_len, safi == Safi::MplsVpn));
        inventory();
        let mut labeled_affected: HashSet<crate::route::LabeledRibRouteKey> =
            HashSet::with_capacity(bound(AdjRibIn::labeled_len, safi == Safi::LabeledUnicast));
        inventory();
        let bgpls_family = BgpLsFamily::from_afi_safi(afi, safi);
        let mut bgpls_affected: HashSet<crate::route::BgpLsRouteKey> =
            HashSet::with_capacity(bound(AdjRibIn::bgpls_len, bgpls_family.is_some()));
        inventory();
        let mut rtc_affected: HashSet<crate::route::RtcRibRouteKey> =
            HashSet::with_capacity(bound(AdjRibIn::rtc_len, safi == Safi::RtConstrain));
        inventory();
        if let Some(rib) = rib {
            for route in rib.iter_flowspec().inspect(|_| inventory()) {
                if route.family() == family && swept(route.is_stale, route.is_llgr_stale) {
                    fs_affected.insert(route.selection_key());
                }
            }
            if family == (Afi::L2Vpn, Safi::Evpn) {
                for route in rib.iter_evpn().inspect(|_| inventory()) {
                    if swept(route.is_stale, route.is_llgr_stale) {
                        evpn_affected.insert(route.key());
                    }
                }
            }
            if safi == Safi::MplsVpn {
                for route in rib.iter_vpn_slots().inspect(|_| inventory()).flatten() {
                    if route.afi_safi() == family
                        && swept(route.is_stale, route.status.is_llgr_stale())
                    {
                        vpn_affected.insert(route.key());
                    }
                }
            }
            if safi == Safi::LabeledUnicast {
                for route in rib.iter_labeled_slots().inspect(|_| inventory()).flatten() {
                    if route.afi_safi() == family && swept(route.is_stale, route.is_llgr_stale) {
                        labeled_affected.insert(route.key());
                    }
                }
            }
            if let Some(bgpls_family) = bgpls_family {
                for route in rib.iter_bgpls().inspect(|_| inventory()) {
                    if route.family == bgpls_family && swept(route.is_stale, route.is_llgr_stale) {
                        bgpls_affected.insert(route.key());
                    }
                }
            }
            if safi == Safi::RtConstrain {
                for route in rib.iter_rtc().inspect(|_| inventory()) {
                    if swept(route.is_stale, route.is_llgr_stale) {
                        rtc_affected.insert(route.key());
                    }
                }
            }
        }

        let peer_label = peer.label();
        let mut rtc_swept = false;
        let bmp_in_post_wanted = self.bmp_in_post_wanted();
        let mut unicast_changed: Vec<(Prefix, u32)> = Vec::new();
        if let Some(rib) = self.ribs.get_mut(&peer) {
            // RFC 4724 §4.1 End-of-RIB removal for every family: a route
            // still marked stale here was not re-advertised during the
            // restart window and is deleted (re-advertised routes had their
            // flag cleared on insert). From the GR phase, routes still
            // LLGR-stale are swept too: a peer that re-established DURING
            // the LLGR phase moved back to `gr_peers` (`handle_peer_up`)
            // while its unrefreshed routes kept their LLGR-stale flag — they
            // were equally not re-advertised (RFC 9494 §4.2). From the LLGR
            // phase only LLGR-stale routes remain to sweep, and the trailing
            // clear is flag/LLGR-community hygiene for the retained routes.
            // Each helper is a family-scoped no-op for non-matching tuples.
            if gr {
                if keep_llgr_stale {
                    unicast_changed =
                        rib.sweep_stale_family_keys_with_checkpoint(family, false, &mut sweep);
                    let mut swept =
                        rib.sweep_stale_flowspec_family_with_checkpoint(family, false, &mut sweep);
                    super::retire_vec(&mut swept, &mut sweep);
                } else {
                    #[cfg(feature = "bench-internals")]
                    let stale_resolution_started = Instant::now();
                    unicast_changed = rib.finish_gr_family_keys_with_checkpoint(family, &mut sweep);
                    #[cfg(feature = "bench-internals")]
                    {
                        self.adj_rib_out_commit_stats.eor_stale_resolution_ns =
                            u64::try_from(stale_resolution_started.elapsed().as_nanos())
                                .unwrap_or(u64::MAX);
                    }
                    for llgr in [false, true] {
                        let mut swept = rib
                            .sweep_stale_flowspec_family_with_checkpoint(family, llgr, &mut sweep);
                        super::retire_vec(&mut swept, &mut sweep);
                    }
                    rib.clear_stale_flowspec_with_checkpoint(family, &mut sweep);
                }
            } else {
                unicast_changed =
                    rib.sweep_stale_family_keys_with_checkpoint(family, true, &mut sweep);
                unicast_changed
                    .extend(rib.clear_stale_keys_with_checkpoint(family, true, &mut sweep));
                let mut swept =
                    rib.sweep_stale_flowspec_family_with_checkpoint(family, true, &mut sweep);
                super::retire_vec(&mut swept, &mut sweep);
                rib.clear_llgr_stale_flowspec_with_checkpoint(
                    family,
                    &mut self.attr_intern,
                    &mut sweep,
                );
            }
            for llgr in [false, true] {
                // From the LLGR phase only the LLGR-stale sweep applies; a GR
                // omission that keeps LLGR-stale paths sweeps only GR-stale.
                if keep_llgr_stale && llgr {
                    continue;
                }
                if llgr || gr {
                    // The swept keys only feed the recomputes through the
                    // sets collected above; release them between checkpoints.
                    let mut evpn =
                        rib.sweep_stale_family_evpn_with_checkpoint(family, llgr, &mut sweep);
                    super::retire_vec(&mut evpn, &mut sweep);
                    let mut vpn =
                        rib.sweep_stale_family_vpn_with_checkpoint(family, llgr, &mut sweep);
                    super::retire_vec(&mut vpn, &mut sweep);
                    let mut labeled =
                        rib.sweep_stale_family_labeled_with_checkpoint(family, llgr, &mut sweep);
                    super::retire_vec(&mut labeled, &mut sweep);
                    let mut bgpls =
                        rib.sweep_stale_family_bgpls_with_checkpoint(family, llgr, &mut sweep);
                    super::retire_vec(&mut bgpls, &mut sweep);
                    let mut rtc =
                        rib.sweep_stale_family_rtc_with_checkpoint(family, llgr, &mut sweep);
                    rtc_swept |= !rtc.is_empty();
                    super::retire_vec(&mut rtc, &mut sweep);
                }
            }
            if !keep_llgr_stale {
                let llgr_only = !gr;
                rib.clear_stale_evpn_with_checkpoint(family, llgr_only, &mut sweep);
                vpn_affected
                    .extend(rib.clear_stale_vpn_with_checkpoint(family, llgr_only, &mut sweep));
                rib.clear_stale_labeled_with_checkpoint(family, llgr_only, &mut sweep);
                rib.clear_stale_bgpls_with_checkpoint(family, llgr_only, &mut sweep);
                rib.clear_stale_rtc_with_checkpoint(family, llgr_only, &mut sweep);
            }

            let received = match family {
                (Afi::Ipv4, Safi::Unicast) => Some(rib.unicast_lens()[0]),
                (Afi::Ipv6, Safi::Unicast) => Some(rib.unicast_lens()[1]),
                (Afi::Ipv4, Safi::FlowSpec) => Some(rib.flowspec_lens()[0]),
                (Afi::Ipv6, Safi::FlowSpec) => Some(rib.flowspec_lens()[1]),
                (Afi::L2Vpn, Safi::Evpn) => Some(rib.evpn_len()),
                _ => None,
            };
            if let Some(count) = received {
                self.metrics.set_rib_prefixes(
                    &peer_label,
                    afi_safi_label(afi, safi),
                    gauge_val(count),
                );
            }
        }
        if bmp_in_post_wanted {
            let vpn_keys: Vec<_> = vpn_affected.iter().cloned().collect();
            self.emit_bmp_in_post_changes(peer, &unicast_changed, &vpn_keys);
        }
        // FlowSpec/EVPN affected keys were collected BEFORE the sweep, so
        // removed keys are already in their sets. The unicast selection
        // inputs this EoR changes are exactly the routes the family-scoped
        // sweeps removed and the clear mutated: every other retained route
        // was recomputed when it was re-advertised (which cleared its stale
        // flag), and the peer's other families are untouched.
        if !unicast_changed.is_empty() {
            // `EndOfRib` and `PeerUp` advanced the table version first; a
            // failback restamps after its deferred advance.
            self.stamp_received_write(peer);
        }
        let mut affected: HashSet<Prefix> = HashSet::with_capacity(unicast_changed.len());
        inventory();
        for (prefix, _) in unicast_changed {
            inventory();
            affected.insert(prefix);
        }
        self.recompute_and_distribute_end_of_rib_unicast(&affected);
        if !fs_affected.is_empty() {
            self.recompute_and_distribute_flowspec(&fs_affected);
        }
        if !evpn_affected.is_empty() {
            self.recompute_and_distribute_evpn(&evpn_affected);
        }
        if !vpn_affected.is_empty() {
            self.recompute_vpn_keys(&vpn_affected);
        }
        if !labeled_affected.is_empty() {
            self.recompute_labeled_keys(&labeled_affected);
        }
        if !bgpls_affected.is_empty() {
            self.recompute_bgpls_keys(&bgpls_affected);
        }
        if !rtc_affected.is_empty() {
            self.recompute_rtc_keys(&rtc_affected);
        }
        #[cfg(feature = "bench-internals")]
        let gc_started = Instant::now();
        self.gc_attr_intern_with_checkpoint(&mut cleanup);
        #[cfg(feature = "bench-internals")]
        {
            self.adj_rib_out_commit_stats.eor_attr_gc_ns =
                u64::try_from(gc_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        }
        if rtc_swept {
            // The EoR sweep removed RT interest the peer did not
            // re-advertise: shrink its membership so no-longer-covered VPN
            // routes are withdrawn from its Adj-RIB-Out.
            self.rebuild_rtc_membership_and_restage_vpn(peer);
        }

        #[cfg(feature = "bench-internals")]
        let stale_count_started = Instant::now();
        self.publish_gr_stale_routes(peer);
        #[cfg(feature = "bench-internals")]
        {
            self.adj_rib_out_commit_stats.eor_stale_count_ns =
                u64::try_from(stale_count_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        }

        self.settle_resolved_family(peer, family, gr, keep_llgr_stale);
        super::retire_hash_set(&mut affected, &mut inventory);
        super::retire_hash_set(&mut fs_affected, &mut inventory);
        super::retire_hash_set(&mut evpn_affected, &mut inventory);
        super::retire_hash_set(&mut vpn_affected, &mut inventory);
        super::retire_hash_set(&mut labeled_affected, &mut inventory);
        super::retire_hash_set(&mut bgpls_affected, &mut inventory);
        super::retire_hash_set(&mut rtc_affected, &mut inventory);
    }

    /// End `family`'s wait for End-of-RIB once its routes are resolved, and
    /// the peer's GR or LLGR phase with the last such family.
    fn settle_resolved_family(
        &mut self,
        peer: PeerId,
        family: (Afi, Safi),
        gr: bool,
        keep_llgr_stale: bool,
    ) {
        let waiting = if gr {
            &mut self.gr_peers
        } else {
            &mut self.llgr_peers
        };
        remove_family_drop_empty(waiting, peer, family);
        if gr && !self.gr_peers.contains_key(&peer) {
            self.gr_stale_deadlines.remove(&peer);
            self.gr_stale_timers.remove(&peer);
        }
        // The family's LLGR routes were either re-advertised or swept, so its
        // surviving original-LLST deadline, kept across the
        // re-establishment, is retired here. A GR omission that keeps
        // LLGR-stale paths also keeps the deadline for their later expiry or
        // End-of-RIB.
        if !keep_llgr_stale {
            self.llgr_stale_deadlines
                .remove(&(peer, family.0, family.1));
        }
        // An original LLST can outlast a reconnect's GR wait.
        if !self.in_graceful_restart(peer) {
            if gr {
                info!(%peer, "graceful restart complete — all End-of-RIB received");
            } else {
                info!(%peer, "LLGR complete — all End-of-RIB received");
            }
            self.llgr_peer_config.remove(&peer);
            let peer_label = peer.label();
            self.metrics.set_gr_active(&peer_label, false);
            self.metrics.set_gr_stale_routes(&peer_label, 0);
        }
    }

    /// The last page of a paged End-of-RIB, or of an LLST that ran out before
    /// it, has reached every receiver.
    pub(super) fn finish_paged_end_of_rib(&mut self, peer: PeerId, sweep: EndOfRibSweep) {
        self.finish_paged_retention(peer);
        if sweep.expiry {
            self.finish_llgr_expiry(peer, false);
        } else {
            self.settle_resolved_family(peer, sweep.family, sweep.gr, !sweep.llgr);
        }
    }

    /// Lift the RFC 5291 §6 initial-advertisement gate for one family and
    /// drop the peer's entry once no family remains gated. Some readers
    /// check the key rather than the set (`clean_policy_transition_peer_ready`),
    /// so an empty entry would keep reporting the peer as gated for the
    /// rest of the session.
    pub(super) fn lift_orf_gate(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if remove_family_drop_empty(&mut self.peer_orf_pending, peer, family) {
            self.advance_export_settings();
            self.refresh_eor_retry(peer);
        }
    }

    /// Transfer requests once registration publishes a sender. A plain refresh
    /// can outlive the selection sweep if that sweep ran before registration.
    pub(super) fn resume_registration_unicast_refresh(
        &mut self,
        peer: PeerId,
        orf_refresh: [bool; 2],
    ) {
        for (afi, requested) in [Afi::Ipv4, Afi::Ipv6].into_iter().zip(orf_refresh) {
            let family = (afi, Safi::Unicast);
            if !requested && !self.selection_deferred_refresh.contains_key(&family) {
                continue;
            }
            if self.selection_peer_convergence_held(peer, family) {
                if requested {
                    self.selection_deferred_refresh
                        .entry(family)
                        .or_default()
                        .insert(peer);
                }
            } else if self.take_selection_refresh(peer, family) || requested {
                if requested {
                    self.lift_orf_gate(peer, family);
                }
                self.defer_refresh_answer(peer, family, false);
            }
        }
    }

    pub(super) fn handle_route_refresh_request(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        debug!(%peer, ?afi, ?safi, "handling route refresh request");
        let family = (afi, safi);
        if !self.outbound_peers.contains_key(&peer)
            && matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))
            && let Some(record) = self
                .live_sessions
                .get_mut(&peer)
                .and_then(|sessions| sessions.last_mut())
            && record.negotiated_orf_recv.contains(&family)
        {
            record.registration_orf_refresh[usize::from(afi == Afi::Ipv6)] = true;
            if !self.selection_peer_convergence_held(peer, family) {
                self.lift_orf_gate(peer, family);
            }
            return;
        }
        // The leader's dispatch has already released its queued flag and
        // checked its session. One readiness owner covers admission, the
        // shared inventory and every per-member commit; mutations stay queued.
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                let kind = FamilyReplayKind::PeerRefresh {
                    suppress_eor: false,
                };
                if let Some((gid, peers)) = manager.take_refresh_cohort(peer, (afi, safi)) {
                    let mut replay = manager.build_group_replay(gid, Some((afi, safi)));
                    for peer in peers {
                        let cohort = replay.has_routes_for(peer).then_some(&mut replay);
                        manager.send_route_refresh_response_with_readiness(
                            peer, afi, safi, kind, cohort, None,
                        );
                    }
                } else {
                    manager.send_route_refresh_response_with_readiness(
                        peer, afi, safi, kind, None, None,
                    );
                }
            });
        });
    }

    /// Take only a compatible prefix of the primary FIFO, never crossing a
    /// mutation or moving an incompatible request out of its queue position.
    /// Unlike deferred joins, refreshes already have live registrations and
    /// prior advertised state. Late arrivals and a repeated peer need a later
    /// replay, even if the leader's released flag lets them enqueue now.
    fn take_refresh_cohort(
        &mut self,
        leader: PeerId,
        family: (Afi, Safi),
    ) -> Option<(usize, Vec<PeerId>)> {
        let queued = self.primary_backlog().min(MAX_JOIN_COHORT - 1);
        if queued == 0
            || !matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))
            || self.is_initial_member_replay(leader)
            || self.selection_peer_convergence_held(leader, family)
            || self.test_ingest_stall.is_some()
            || !self.pending_route_batches.is_empty()
            || !self.outbound_session_ids.contains_key(&leader)
        {
            return None;
        }
        let gid = self.grouped_member_of(leader)?;
        if self.group_ribs.get(&gid)?.per_client_best {
            return None;
        }
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::replacement_readiness_checkpoint_at(&readiness, "refresh", false);
        };
        let mut tags = None;
        let mut peers = vec![leader];
        for _ in 0..queued {
            if self.primary_read_ahead_cutoff_reached() {
                break;
            }
            self.parked.peek(&mut self.rx);
            if !self.first_group_allows_lookahead() || !self.parked_head_applies() {
                break;
            }
            let Some(RibUpdate::RouteRefreshRequest {
                peer,
                session_id,
                afi,
                safi,
                ..
            }) = self.parked.head()
            else {
                break;
            };
            if (*afi, *safi) != family
                || peers.contains(peer)
                || self.is_initial_member_replay(*peer)
                || self.release_marker_pending(*peer, family)
                || self.outbound_session_ids.get(peer) != Some(session_id)
                || self.grouped_member_of(*peer) != Some(gid)
            {
                break;
            }
            let group = self.group_ribs.get(&gid).expect("refresh group exists");
            if !group_replay_rs_inert(
                group,
                self.peer_rs_control.get(&leader).copied(),
                &mut tags,
                &mut checkpoint,
            ) || !group_replay_rs_inert(
                group,
                self.peer_rs_control.get(peer).copied(),
                &mut tags,
                &mut checkpoint,
            ) {
                break;
            }
            let update = self.parked.take().expect("refresh admitted above");
            self.charge_primary_admission();
            self.advance_route_pages_for_update(&update);
            let RibUpdate::RouteRefreshRequest {
                peer,
                session_id,
                queued,
                ..
            } = update
            else {
                unreachable!("refresh admitted above");
            };
            queued.store(false, std::sync::atomic::Ordering::Release);
            if !self.stale_session_message(peer, session_id, "RouteRefreshRequest", super::Refresh)
            {
                self.advance_advertised_pages();
                debug!(%peer, afi = ?family.0, safi = ?family.1, "handling route refresh request");
                peers.push(peer);
            }
        }
        (peers.len() > 1).then_some((gid, peers))
    }

    pub(super) fn handle_begin_route_refresh(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.begin_route_refresh_with_readiness(peer, afi, safi);
            });
        });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "snapshot dispatch keeps all seven family exclusions and retirement checkpoints together"
    )]
    fn begin_route_refresh_with_readiness(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        debug!(%peer, ?afi, ?safi, "beginning enhanced route refresh");
        let family = (afi, safi);
        let opened = (self.refresh_in_progress.entry(peer).or_default()).insert(family);
        let before = self.refresh_stale_counts.get(&(peer, afi, safi));
        let before = (!opened).then(|| before.copied().unwrap_or(0));
        self.refresh_deadlines.insert(
            (peer, afi, safi),
            tokio::time::Instant::now() + ERR_REFRESH_TIMEOUT,
        );
        let started_at = Instant::now();
        // RFC 7313 §4 refresh-stale snapshot, kept distinct from GR/LLGR
        // retention. Transport rejects a GR-capable peer's BoRR until
        // this family has received End-of-RIB, so a conforming current session
        // cannot open a refresh window while its initial GR replay is pending.
        // The GR/LLGR exclusions below remain defensive for retained state from
        // an older session or direct RIB test/control senders. At EoRR:
        //   1. snapshotted, not GR/LLGR-stale, not re-advertised → purged
        //      (RFC 7313 §4: not re-advertised between BoRR and EoRR).
        //   2. re-advertised inside the window → kept; the insert removed
        //      the snapshot key and cleared any GR/LLGR staleness
        //      (implicit-replace, RFC 4724 §4.1).
        //   3. defensive GR/LLGR-stale state at BoRR is not snapshotted, so its
        //      RFC 4724/RFC 9494 lifecycle remains authoritative.
        //   4. GR/LLGR-stale acquired DURING the window is unreachable — GR
        //      entry is session-down, which drops every refresh window for
        //      the peer (`clear_peer_refresh_state`).
        let readiness = self.replacement_readiness.clone();
        let visit =
            || super::replacement_readiness_checkpoint_at(&readiness, "borr_snapshot", false);
        let retire =
            || super::replacement_readiness_checkpoint_at(&readiness, "borr_retirement", false);
        let mut stale_count = 0;
        if let Some(rib) = self.ribs.get(&peer) {
            stale_count = if matches!(safi, Safi::FlowSpec | Safi::FlowSpecVpn) {
                let live = |route: &&crate::route::FlowSpecRoute| {
                    route.family() == family && !route.is_stale && !route.is_llgr_stale
                };
                self.refresh_stale_flowspec.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_flowspec()
                        .inspect(|_| visit())
                        .filter(live)
                        .map(crate::route::FlowSpecRoute::key),
                    |key| rib.get_flowspec(key).as_ref().is_some_and(live),
                    |key| key.family() == family,
                    retire,
                )
            } else if let Some(bgpls_family) = BgpLsFamily::from_afi_safi(afi, safi) {
                let live = |route: &&crate::route::BgpLsRibRoute| {
                    route.family == bgpls_family && !route.is_stale && !route.is_llgr_stale
                };
                self.refresh_stale_bgpls.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_bgpls()
                        .inspect(|_| visit())
                        .filter(live)
                        .map(crate::route::BgpLsRibRoute::key),
                    |key| rib.get_bgpls(key).as_ref().is_some_and(live),
                    |key| key.family == bgpls_family,
                    retire,
                )
            } else if safi == Safi::MplsVpn {
                let live = |route: &&crate::route::VpnRibRoute| {
                    route.afi_safi() == family && !route.is_stale && !route.status.is_llgr_stale()
                };
                self.refresh_stale_vpn.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_vpn_slots()
                        .inspect(|_| visit())
                        .flatten()
                        .filter(live)
                        .map(crate::route::VpnRibRoute::key),
                    |key| rib.get_vpn(key).as_ref().is_some_and(live),
                    |key| key.afi_safi() == family,
                    retire,
                )
            } else if safi == Safi::LabeledUnicast {
                let live = |route: &&crate::route::LabeledRibRoute| {
                    route.afi_safi() == family && !route.is_stale && !route.is_llgr_stale
                };
                self.refresh_stale_labeled.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_labeled_slots()
                        .inspect(|_| visit())
                        .flatten()
                        .filter(live)
                        .map(crate::route::LabeledRibRoute::key),
                    |key| rib.get_labeled(key).as_ref().is_some_and(live),
                    |key| key.afi_safi() == family,
                    retire,
                )
            } else if family == (Afi::L2Vpn, Safi::Evpn) {
                let live =
                    |route: &&crate::route::EvpnRibRoute| !route.is_stale && !route.is_llgr_stale;
                self.refresh_stale_evpn.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_evpn()
                        .inspect(|_| visit())
                        .filter(live)
                        .map(crate::route::EvpnRibRoute::key),
                    |key| rib.get_evpn(key).as_ref().is_some_and(live),
                    |_| true,
                    retire,
                )
            } else if safi == Safi::RtConstrain {
                // RTC has only AFI 1, so no other family shares this inventory.
                let live =
                    |route: &&crate::route::RtcRibRoute| !route.is_stale && !route.is_llgr_stale;
                self.refresh_stale_rtc.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_rtc()
                        .inspect(|_| visit())
                        .filter(live)
                        .map(crate::route::RtcRibRoute::key),
                    |key| rib.get_rtc(key).as_ref().is_some_and(live),
                    |_| true,
                    retire,
                )
            } else {
                let live = |route: &&crate::route::Route| {
                    prefix_family(&route.prefix) == family
                        && !route.is_stale
                        && !route.status.is_llgr_stale()
                };
                self.refresh_stale_routes.entry(peer).or_default().begin(
                    family,
                    before,
                    rib.iter_slots()
                        .inspect(|_| visit())
                        .flatten()
                        .filter(live)
                        .map(|route| (route.prefix, route.path_id)),
                    |key| rib.get(&key.0, key.1).as_ref().is_some_and(live),
                    |(prefix, _)| prefix_family(prefix) == family,
                    retire,
                )
            };
        }
        self.set_refresh_stale_count(peer, afi, safi, stale_count);
        self.update_refresh_metrics(peer, afi, safi);
        self.metrics
            .observe_rib_route_refresh_begin_actor_duration(started_at.elapsed());
    }

    pub(super) fn handle_end_route_refresh(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        self.finish_route_refresh(peer, afi, safi, false);
    }

    /// Schedule a complete explicit unicast replay without changing protocol gates.
    ///
    /// The answer goes out before the first replayed table: the session holds
    /// its BMP copies until then, and building a later family can take longer
    /// than sending an earlier one.
    pub(super) fn handle_replay_peer_outbound(
        &mut self,
        peer: PeerId,
        session_id: u64,
        families: Vec<(Afi, Safi)>,
        replay: &std::sync::Arc<rustbgpd_bmp::BmpReplay>,
        answer: tokio::sync::oneshot::Sender<Result<(), crate::RibCommandError>>,
    ) {
        match self.admit_peer_replay(peer, session_id, &families, replay) {
            Ok(operation) => {
                if answer.send(Ok(())).is_err() {
                    replay.cancel();
                }
                // Owed rows are published before the first table. Keep both
                // phases under one readiness owner through the terminal.
                let published = super::with_executor_handoff(|| {
                    self.with_replacement_readiness(|manager| {
                        manager.publish_peer_replay(peer, families, replay, operation)
                    })
                });
                if !published {
                    replay.cancel();
                }
            }
            Err(error) => {
                replay.cancel();
                let _ = answer.send(Err(error));
            }
        }
    }

    fn admit_peer_replay(
        &mut self,
        peer: PeerId,
        session_id: u64,
        families: &[(Afi, Safi)],
        replay: &rustbgpd_bmp::BmpReplay,
    ) -> Result<OutboundOperation, crate::RibCommandError> {
        use crate::RibCommandError;
        if self.outbound_session_ids.get(&peer) != Some(&session_id) {
            return Err(RibCommandError::not_found(
                "outbound session changed before replay",
            ));
        }
        if families.is_empty()
            || self.family_replay_waits_for_member(peer)
            || !replay.is_valid()
            || families.iter().any(|&(afi, safi)| {
                !matches!((afi, safi), (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))
                    // The replay terminates in a wire End-of-RIB, so every
                    // hold that withholds one refuses it, including the
                    // restart grace window.
                    || self.eor_withheld(peer, (afi, safi))
                    || self.check_owed_absorption(peer, (afi, safi)).is_err()
                    || self
                        .peer_orf_pending
                        .get(&peer)
                        .is_some_and(|pending| pending.contains(&(afi, safi)))
            })
        {
            return Err(RibCommandError::internal(
                "outbound replay unavailable while a family is gated or the operation expired",
            ));
        }
        // The one acceptance point. The gates above, the session, the token,
        // the export encoder and room for every family's envelope and the
        // terminal are checked once, before anything is published; after it
        // the families and terminal are published without another admission
        // check or token re-check. A token that expires after acceptance
        // only blocks the transport's certification of the terminal
        // (`transport/src/session/replay.rs`), never half-publishes.
        if !self.peer_export_encoders.contains_key(&peer) {
            return Err(RibCommandError::internal(
                "outbound replay could not admit a complete family",
            ));
        }
        // One envelope per family, one per family whose owed keys are
        // absorbed ahead of it (`outbound_owing`), one for the End-of-RIB
        // the session still owes for a replayed family, and the terminal.
        let absorbed = self.owed_absorptions(peer, families);
        let owed_marker = families.iter().any(|&family| self.eor.owes(peer, family));
        let envelopes = families.len() + absorbed + usize::from(owed_marker) + 1;
        self.begin_outbound_operation(peer, envelopes)
            .and_then(|operation| {
                if operation.reserved() == envelopes {
                    Ok(operation)
                } else {
                    Err(OutboundCommitFailure::WriterUnavailable)
                }
            })
            .map_err(|failure| {
                let _ = self.outbound_commit_failed(peer, failure);
                RibCommandError::internal("outbound replay could not admit a complete family")
            })
    }

    /// Publish an accepted replay. `false` means its terminal was not sent.
    fn publish_peer_replay(
        &mut self,
        peer: PeerId,
        families: Vec<(Afi, Safi)>,
        replay: &std::sync::Arc<rustbgpd_bmp::BmpReplay>,
        mut operation: OutboundOperation,
    ) -> bool {
        // Fault injection: with a channel exactly the size of the reservation,
        // hold back slots so a later publication fails after acceptance.
        #[cfg(test)]
        let _held = self.test_replay_slots_after_accept.take().map(|keep| {
            (keep..operation.reserved())
                .map(|_| operation.slot().unwrap())
                .collect::<Vec<_>>()
        });
        // Absorption publishes too. Answer before any of it, and withhold
        // the terminal if a reserved write fails, just as for the tables.
        for &family in &families {
            if self
                .absorb_owed_family(peer, family, &mut operation)
                .is_err()
            {
                return false;
            }
        }
        for &(afi, safi) in &families {
            if self.send_route_refresh_response_with_readiness(
                peer,
                afi,
                safi,
                FamilyReplayKind::OperatorReplay,
                None,
                Some(&mut operation),
            ) != FamilyReplayOutcome::Committed
            {
                return false;
            }
        }
        // The replayed tables, owed keys included, are what an End-of-RIB
        // the session still owed was waiting for. It goes out as an ordinary
        // marker on this operation: the session writes the terminal's own
        // End-of-RIB only while the replay token is valid, so the terminal
        // cannot stand in for it. A family the replay did not cover keeps
        // its marker.
        self.settle_eor_of(peer, &families, EorTrigger::Table(&mut operation));
        let Some(slot) = operation.slot() else {
            return false;
        };
        slot.send(OutboundRouteUpdate {
            end_of_rib: families,
            replay: Some(std::sync::Arc::clone(replay)),
            ..OutboundRouteUpdate::default()
        });
        true
    }

    /// Re-advertise the Loc-RIB for a given family to a peer, followed by `EoR`.
    /// Called when a peer sends ROUTE-REFRESH (RFC 2918); tests drive it directly.
    #[cfg(test)]
    pub(super) fn send_route_refresh_response(&mut self, peer: PeerId, afi: Afi, safi: Safi) {
        let _ = self.send_route_refresh_response_inner(
            peer,
            afi,
            safi,
            FamilyReplayKind::PeerRefresh {
                suppress_eor: false,
            },
        );
    }

    /// Re-derive one family through the common export and exact-export body.
    ///
    /// Only [`FamilyReplayKind::PeerRefresh`] participates in the protocol
    /// state machine: selection-deferred refreshes, RFC 5291 gate release,
    /// deferred GR `EoR`, RFC 2918 `EoR`, RFC 7313 markers, and generic refresh
    /// retries. Prefix-limit recovery observes those gates but owns its own
    /// queue and retry semantics.
    ///
    /// A full-table replay only changes outbound state, so it services the
    /// readiness lane at its interior checkpoints with the Loc-RIB count held
    /// exact, as initial export does. Ordinary queries and mutations stay
    /// queued; a nested call keeps the enclosing owner's context and age.
    pub(super) fn send_route_refresh_response_inner(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        replay_kind: FamilyReplayKind,
    ) -> FamilyReplayOutcome {
        self.send_route_refresh_response_in(peer, afi, safi, replay_kind, None)
    }

    /// [`Self::send_route_refresh_response_inner`] as part of `operation`
    /// (an operator replay, or a refresh retried behind the resync that
    /// owes it), or as its own whole-table operation when `None`.
    pub(super) fn send_route_refresh_response_in(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        replay_kind: FamilyReplayKind,
        operation: Option<&mut OutboundOperation>,
    ) -> FamilyReplayOutcome {
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.send_route_refresh_response_with_readiness(
                    peer,
                    afi,
                    safi,
                    replay_kind,
                    None,
                    operation,
                )
            })
        })
    }

    /// A failed page hands the replay's admission proof to the dirty resync.
    /// It can be the only record of withdrawals in the *other* family after
    /// a policy move. A single-family send may free the entire proof on a
    /// reservation refusal, so wait for the full resync to consume it first.
    /// Do not wait for one that is only still owed for a held family: until
    /// the release, the send keeps what the proof says about that family.
    fn family_replay_waits_for_member(&self, peer: PeerId) -> bool {
        self.is_initial_member_replay(peer)
            || (self.dirty_peers.contains(&peer)
                && !self.selection_partial_caught_up(peer)
                && self
                    .pending_group_admitted
                    .initial_replay_sparse_len(peer)
                    .is_some())
    }

    /// A proofless resync draws its withdrawals from these candidates: the
    /// grouped arms in `assemble_group_resync` and `assemble_group_vpn_resync`,
    /// and the per-peer arm from the extras a dirty leaver carried out of its
    /// group. Keyed lookups only; a clean peer leaves at the first.
    pub(super) fn refresh_waits_for_group_withdrawals(&self, peer: PeerId, safi: Safi) -> bool {
        // A resync that has caught up sent them, but for a held family.
        if !self.refresh_rides_resync(peer) || self.pending_group_admitted.contains_key(&peer) {
            return false;
        }
        let group = self
            .grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid));
        let baseline = self.pending_regroup_baseline.get(&peer);
        let extras = self.pending_extra_withdraws.get(&peer);
        match safi {
            Safi::Unicast => {
                group.is_some_and(|group| {
                    !group.tombstones.is_empty()
                        // A suppressed route-server slot can itself be a candidate.
                        || self.peer_rs_control.contains_key(&peer)
                }) || baseline.is_some_and(|base| !base.unicast.is_empty())
                    || extras.is_some_and(|extra| !extra.unicast.is_empty())
            }
            // Only a group that stages VPN holds VPN tombstones.
            Safi::MplsVpn => {
                group.is_some_and(|group| !group.vpn_tombstones.is_empty())
                    || baseline.is_some_and(|base| !base.vpn.is_empty())
                    || extras.is_some_and(|extra| !extra.vpn.is_empty())
            }
            _ => false,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "route-refresh replay keeps family staging, ORF gating, and EoR together"
    )]
    fn send_route_refresh_response_with_readiness(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        replay_kind: FamilyReplayKind,
        cohort: Option<&mut GroupReplay>,
        operation: Option<&mut OutboundOperation>,
    ) -> FamilyReplayOutcome {
        self.replacement_checkpoint(true);
        let family = (afi, safi);
        let (suppress_eor, deferred_eor) = match replay_kind {
            FamilyReplayKind::PeerRefresh { suppress_eor } => {
                // A first ORF refresh unlocks the initial table. If the cap
                // released its EoR into another hold, keep it behind that
                // table even when selection or a full writer defers the flood.
                if self.eor.owes(peer, family)
                    && self
                        .peer_orf_pending
                        .get(&peer)
                        .is_some_and(|gated| gated.contains(&family))
                    && self
                        .peer_sendable_families
                        .get(&peer)
                        .is_some_and(|sendable| sendable.contains(&family))
                {
                    self.owe_eor_behind_orf_table(peer, family);
                }
                // A refresh-only owner can still be queued behind earlier
                // visits after the family-wide convergence hold has opened.
                if self.selection_peer_convergence_held(peer, family)
                    || self
                        .selection_deferred_refresh
                        .get(&family)
                        .is_some_and(|peers| peers.contains(&peer))
                {
                    self.selection_deferred_refresh
                        .entry(family)
                        .or_default()
                        .insert(peer);
                    debug!(%peer, ?afi, ?safi, "route-refresh response deferred behind RFC 4724 convergence gate");
                    return FamilyReplayOutcome::Deferred;
                }
                // RFC 5291 §6: a peer ROUTE-REFRESH lifts the initial-
                // advertisement gate. Internal recovery may only observe it.
                self.lift_orf_gate(peer, family);
                if self.family_replay_waits_for_member(peer) {
                    self.defer_refresh_answer(peer, family, suppress_eor);
                    return FamilyReplayOutcome::Deferred;
                }
                // Without an admitted proof, the resync owns the tombstone
                // and regroup withdrawals. Let it commit them before BoRR,
                // while the receiver still holds those routes.
                if self.refresh_waits_for_group_withdrawals(peer, safi)
                    || self.owed_row_evicted.contains(&peer)
                    || super::outbound_owing::OwedFamily::of(family)
                        .is_some_and(|owed| self.owes_held_rebuild(peer, owed))
                {
                    self.defer_refresh_answer(peer, family, suppress_eor);
                    return FamilyReplayOutcome::Failed(PacedFallbackCause::MissingProof);
                }
                (suppress_eor, self.eor.behind_orf_table(peer, family))
            }
            FamilyReplayKind::PrefixLimitRecovery
            | FamilyReplayKind::OperatorReplay
            | FamilyReplayKind::SelectionRelease => {
                if self.family_replay_waits_for_member(peer) {
                    if matches!(replay_kind, FamilyReplayKind::SelectionRelease)
                        && self.is_initial_member_replay(peer)
                    {
                        self.recover_initial_member_replay(
                            peer,
                            PacedFallbackCause::SelectionRelease,
                        );
                    }
                    return FamilyReplayOutcome::Deferred;
                }
                let orf_pending = self
                    .peer_orf_pending
                    .get(&peer)
                    .is_some_and(|pending| pending.contains(&family));
                // A sealed collision Stage can admit its late member's missing
                // rows even while the survivor still holds the protocol marker.
                let staged_initial = matches!(replay_kind, FamilyReplayKind::SelectionRelease)
                    && safi == Safi::Unicast
                    && !self.initial_selection_deferred(family);
                if (self.selection_peer_convergence_held(peer, family) && !staged_initial)
                    || orf_pending
                {
                    return FamilyReplayOutcome::Deferred;
                }
                (true, false)
            }
        };
        if matches!(replay_kind, FamilyReplayKind::SelectionRelease) {
            // Only a unicast or VPN group member replays here. A family the
            // peer holds in its own Adj-RIB-Out is owed at release and sent
            // by the owed-key drain.
            let grouped = match family.1 {
                Safi::Unicast => self.grouped_member_of(peer).is_some(),
                Safi::MplsVpn => self.vpn_grouped_member_of(peer).is_some(),
                _ => false,
            };
            if !grouped {
                return FamilyReplayOutcome::NoReleaseRows;
            }
            if !self.pending_group_admitted.contains_key(&peer) {
                if !self.retain_initial_group_admitted(peer) {
                    return FamilyReplayOutcome::NoReleaseRows;
                }
                self.mark_release_resync(peer, PacedFallbackCause::MissingProof);
                return FamilyReplayOutcome::Failed(PacedFallbackCause::MissingProof);
            }
        }
        // A refresh or replay response is one whole-table operation, with
        // room for the initial End-of-RIB it may complete, admitted before
        // anything (a complete EVPN feed included) is built for it. A
        // selection release is the diff of a family whose ordinary changes
        // were frozen: an ordinary envelope, admitted against credit.
        let mut own_operation = None;
        let mut admission_failure = OutboundCommitFailure::WriterUnavailable;
        let latched =
            operation.is_some() || !matches!(replay_kind, FamilyReplayKind::SelectionRelease);
        let operation = match operation {
            Some(operation) => Some(operation),
            None if !latched => None,
            None => match self.begin_outbound_operation(
                peer,
                1 + usize::from(self.eor.owes(peer, family))
                    + usize::from(
                        matches!(replay_kind, FamilyReplayKind::PeerRefresh { .. })
                            && self.owes(peer, family),
                    ),
            ) {
                Ok(operation) => Some(own_operation.insert(operation)),
                Err(failure) => {
                    admission_failure = failure;
                    let _ = self.outbound_commit_failed(peer, failure);
                    None
                }
            },
        };
        let admitted = match operation {
            // Spent credit refuses the release's ordinary envelope: stage
            // nothing, and the caller leaves the peer dirty.
            None if !latched => {
                if self.outbound_credit_exhausted(peer) {
                    admission_failure = super::outbound_credit::CREDIT_REFUSAL;
                    self.refuse_outbound_for_credit(peer);
                    None
                } else {
                    Some((None, None))
                }
            }
            None => None,
            // A peer refresh's markers follow its family's owed keys: they
            // are absorbed into this operation ahead of the table. A refusal
            // leaves them owed and defers the answer.
            Some(operation) => {
                let refresh = matches!(replay_kind, FamilyReplayKind::PeerRefresh { .. });
                let owed = refresh && self.owes(peer, family);
                if refresh && let Err(failure) = self.absorb_owed_family(peer, family, operation) {
                    admission_failure = failure;
                    None
                } else {
                    // The absorbed keys were the rest of the family's initial
                    // table (all of it after a selection release), so an
                    // End-of-RIB that waited only for them goes out here,
                    // ahead of the answer: RFC 7313 section 4 allows no BoRR
                    // before it, and the answer then carries its markers.
                    if owed && self.eor.owes(peer, family) {
                        self.settle_free_family_eor(peer, family, Some(operation));
                    }
                    if let Some(slot) = operation.slot() {
                        Some((Some(operation), Some(slot)))
                    } else {
                        // The absorption took the last slot, and the answer
                        // is deferred with no resync. A marker that waited
                        // only for those keys is offered now; a full writer
                        // leaves it to the marker retry, as the deferral
                        // leaves the answer.
                        if refresh {
                            self.settle_free_eor(peer);
                        }
                        None
                    }
                }
            }
        };
        let Some((operation, slot)) = admitted else {
            match replay_kind {
                FamilyReplayKind::PeerRefresh { .. } => {
                    // Nothing was built and nothing is owed but this response:
                    // the resync timer retries it once the peer's live
                    // operation drains (`retry_deferred_refreshes`), without a
                    // resync of its own that would take the room it needs.
                    debug!(%peer, ?family, "route refresh response deferred: a whole-table update is still live or the channel is full");
                    self.defer_refresh_answer(peer, family, suppress_eor);
                }
                FamilyReplayKind::PrefixLimitRecovery
                | FamilyReplayKind::OperatorReplay
                | FamilyReplayKind::SelectionRelease => {
                    debug!(%peer, ?family, "outbound replay deferred: outbound credit or capacity unavailable");
                }
            }
            return FamilyReplayOutcome::Failed(admission_failure.paced_fallback_cause());
        };
        // RFC 7313 §4: once any owed rows have been absorbed, an ordinary
        // answer may start only if the initial EoR has actually been admitted.
        // The first ORF flood is the table its marker is still waiting for.
        if matches!(replay_kind, FamilyReplayKind::PeerRefresh { .. })
            && !deferred_eor
            && self.eor.owes(peer, family)
        {
            // An EVPN marker held by its feed waits for a build of the feed,
            // which this answer no longer is. A clean peer has none coming:
            // its resync builds the feed, sends the marker and then answers.
            if self.eor_waits_for_evpn_feed(peer, family) && !self.dirty_peers.contains(&peer) {
                self.mark_outbound_dirty(peer);
            }
            self.defer_refresh_answer(peer, family, suppress_eor);
            return FamilyReplayOutcome::Failed(PacedFallbackCause::WriterUnavailable);
        }
        if !latched {
            self.note_outbound_staging(peer);
        }
        let orf_filter = self
            .peer_orf_filters
            .get(&peer)
            .and_then(|m| m.get(&family))
            .cloned();
        let owned_evpn = (family == (Afi::L2Vpn, Safi::Evpn))
            .then(|| self.evpn_grouped_member_of(peer))
            .flatten();
        // A peer refresh of a clean member replays its projection with no
        // proof; the tail captures one only if a terminal marker stays owed.
        let clean_evpn_feed = (owned_evpn.is_some()
            && matches!(replay_kind, FamilyReplayKind::PeerRefresh { .. }))
        .then(|| self.clean_evpn_refresh_feed(peer))
        .flatten();
        let owned_evpn_feed = if clean_evpn_feed.is_some() {
            clean_evpn_feed
        } else if let Some(gid) = owned_evpn {
            if !self.capture_shared_evpn_admitted(peer) {
                return FamilyReplayOutcome::Failed(PacedFallbackCause::MissingProof);
            }
            let Some(feed) = self.prepare_complete_evpn_feed(peer, gid, None, false) else {
                if let Some(handle) = self.evpn_recovery_handle(peer) {
                    self.evpn_recovery.fail_admission(handle);
                }
                self.mark_outbound_dirty_inner(peer, false);
                self.retry_evpn_recovery_reset(peer);
                return FamilyReplayOutcome::Failed(PacedFallbackCause::ProofState);
            };
            Some(feed)
        } else {
            None
        };
        // A grouped member answers from its owned feed above, even while a
        // private hand-off receipt from before its rejoin is still held.
        let private_evpn_recovery = (family == (Afi::L2Vpn, Safi::Evpn)
            && owned_evpn.is_none()
            && self.has_private_evpn_handoff(peer))
        .then(|| self.evpn_recovery_handle(peer))
        .flatten();
        let private_evpn_feed =
            private_evpn_recovery.and_then(|_| self.private_evpn_feed_seal(peer));
        if private_evpn_recovery.is_some() && private_evpn_feed.is_none() {
            if let Some(handle) = private_evpn_recovery {
                self.evpn_recovery.fail_admission(handle);
            }
            self.mark_outbound_dirty_inner(peer, false);
            self.retry_evpn_recovery_reset(peer);
            return FamilyReplayOutcome::Failed(PacedFallbackCause::ProofState);
        }
        let mut evpn_complete_feed = None;
        let mut unicast = super::distribution::UnicastDistributionResult::default();
        let mut fs_announce = Vec::new();
        let mut fs_withdraw = Vec::new();
        let mut evpn_announce = Vec::new();
        let mut evpn_withdraw = Vec::new();
        let mut bgpls_announce = Vec::new();
        let mut bgpls_withdraw = Vec::new();
        let mut vpn_announce = Vec::new();
        let mut vpn_withdraw = Vec::new();
        let mut labeled_announce = Vec::new();
        let mut labeled_withdraw = Vec::new();
        let mut stale_refusals = Vec::new();
        let mut rtc_announce = Vec::new();
        let mut rtc_withdraw = Vec::new();
        let export_pol = self
            .export_policy_for(peer)
            .map(rustbgpd_policy::PolicyChain::share);
        let conditional = if family.1 == Safi::Unicast {
            self.conditional_gate(peer, false, export_pol.as_ref())
        } else {
            None
        };
        let sendable = self.peer_sendable_families.get(&peer).cloned();
        let llgr = self.peer_advertised_llgr_families.get(&peer).cloned();
        let rtc_filter = self.rtc_export_filter(peer, sendable.as_ref());
        let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
        let interpret_rfc1997 = self.rfc1997_export(peer);
        let rs_control_asn = self.peer_rs_control.get(&peer).copied();
        let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
        let target_peer_asn = self.peer_asn.get(&peer).copied();
        let target_peer_group = self.peer_group.get(&peer).map(String::as_str);
        let cluster_id = self.cluster_id;
        let peer_add_path_send_limits = self
            .peer_add_path_send_limits
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let peer_add_path_send_families = self
            .peer_add_path_send_families
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        // RFC 9107 ORR: the refresh replay re-derives the same
        // per-vantage best the live distribution path would send; an
        // unresolved vantage falls back to the standard single-best.
        let orr_ctx = self
            .peer_orr_vantage
            .get(&peer)
            .and_then(|vantage| self.orr.spf.get(vantage))
            .map(|spf| (&self.orr.topology, spf));
        let per_client_best = self.peer_per_client_best.contains(&peer);
        let loc_rib = &self.loc_rib;
        let target_peer_label = peer.label();
        let metrics = self.metrics.clone();
        let member_of = self.grouped_member_of(peer);
        // Resolved before the `policy_stats` borrow below (whole-`self`
        // method call).
        let vpn_member_of = self.vpn_grouped_member_of(peer);
        // The unicast prefix inventory the replay reconciles against. Any
        // other family's set is empty, so it is not walked. A grouped member
        // replays the group table, so its scope is the group and peer residue
        // (as for a grouped join) rather than the Loc-RIB plus every
        // Adj-RIB-In. Either way the peer's own OTC-blocked keys are added
        // afterwards without an inventory check, so a stale block at a prefix
        // no RIB holds is still cleared.
        let unicast_family = matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast));
        // A capacity recovery offers only what the peer was not sent, until
        // it finds a route more than the `room` that the maximum leaves.
        let room = matches!(replay_kind, FamilyReplayKind::PrefixLimitRecovery)
            .then(|| self.recovery_room(peer, afi))
            .flatten();
        let mut offered = 0;
        let mut stopped = None;
        let mut all_prefixes: HashSet<Prefix> = if !unicast_family || room.is_some() {
            HashSet::new()
        } else if let Some(group) = member_of.and_then(|gid| self.group_ribs.get(&gid)) {
            let mut scope = self.grouped_join_prefix_scope(peer, group, &mut || {
                super::replacement_readiness_checkpoint_at(
                    &self.replacement_readiness,
                    "refresh",
                    false,
                );
            });
            scope.retain(|p| prefix_family(p) == family);
            scope
        } else {
            let mut all_prefixes: HashSet<Prefix> = self
                .loc_rib
                .iter()
                .inspect(|_| {
                    super::replacement_readiness_checkpoint_at(
                        &self.replacement_readiness,
                        "refresh",
                        false,
                    );
                })
                .map(|r| r.prefix)
                .filter(|p| prefix_family(p) == family)
                .collect();
            let family_add_path_send_max = if peer_add_path_send_families.contains(&family) {
                peer_add_path_send_limits.get(&family).copied().unwrap_or(0)
            } else {
                0
            };
            if family_add_path_send_max > 0 || per_client_best || orr_ctx.is_some() {
                for rib in self.ribs.values() {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    all_prefixes.extend(
                        rib.iter_slots()
                            .inspect(|_| {
                                #[cfg(test)]
                                super::grouped_move_work::count("refresh adj-rib-in slots", 1);
                                super::replacement_readiness_checkpoint(
                                    &self.replacement_readiness,
                                    false,
                                );
                            })
                            .flatten()
                            .map(|r| r.prefix)
                            .filter(|p| prefix_family(p) == family),
                    );
                }
            }
            all_prefixes
        };
        if room.is_none()
            && let Some(blocked) = self.peer_otc_blocked.get(&peer)
        {
            all_prefixes.extend(
                blocked
                    .keys()
                    .inspect(|_| {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    })
                    .filter(|prefix| prefix_family(prefix) == family)
                    .copied(),
            );
        }
        let mut export_tally = crate::update::NeighborPolicyStats::default();
        let policy_stats = &mut export_tally;

        // Stage by force against what the peer was sent. ROUTE-REFRESH then
        // re-advertises the whole export set of this family, and withdraws
        // each row the export gates no longer pass: a dataset may have
        // changed before the RIB evaluated this peer again, and the peer
        // drops at EoRR what the answer leaves out (RFC 7313 §4).
        let unsent = AdjRibOut::new(peer);
        let rib_out = self.adj_ribs_out.get(&peer).unwrap_or(&unsent);
        let mut current_policy_filtered_routes: HashSet<PolicyFilteredRouteKey> = HashSet::new();
        let mut grouped_otc_blocked = Vec::new();

        if matches!(safi, Safi::FlowSpec | Safi::FlowSpecVpn) {
            let mut flow_rules: HashSet<FlowSpecKey> = self
                .loc_rib
                .iter_flowspec()
                .inspect(|_| {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                })
                .filter(|route| route.family() == (afi, safi))
                .map(FlowSpecRoute::selection_key)
                .collect();
            let mut export_memo = super::distribution::ExportMemo::default();
            if !flow_rules.is_empty() {
                stale_refusals = Self::stage_flowspec_rules_with_checkpoint(
                    loc_rib,
                    rib_out,
                    &self.peer_is_rr_client,
                    &flow_rules,
                    peer,
                    target_peer_asn,
                    target_peer_group,
                    target_is_ebgp,
                    interpret_rfc1997,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    &metrics,
                    policy_stats,
                    &target_peer_label,
                    &mut fs_announce,
                    &mut fs_withdraw,
                    &mut export_memo,
                    self.peer_unexportable.get(&peer),
                    &mut || {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    },
                );
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            // One memo entry per distinct source set: retire it entry by
            // entry, as the unicast replay below does.
            export_memo.retire_with(&mut || {
                super::replacement_readiness_checkpoint_at(
                    &self.replacement_readiness,
                    "refresh_flowspec_memo",
                    false,
                );
            });
            super::retire_hash_set(&mut flow_rules, &mut || {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        } else if (afi, safi) == (Afi::L2Vpn, Safi::Evpn) {
            // Only private staging reads this inventory; an owned feed is
            // already complete.
            let mut evpn_keys: HashSet<EvpnRouteKey> = if owned_evpn_feed.is_some() {
                HashSet::new()
            } else {
                self.loc_rib
                    .iter_evpn()
                    .inspect(|_| {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    })
                    .map(crate::route::EvpnRibRoute::key)
                    .collect()
            };
            if let Some(handle) = private_evpn_recovery
                && let Ok(Some(proof)) = self.evpn_recovery.proof(handle)
            {
                evpn_keys.extend(proof.iter_with_checkpoint(|force| {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, force);
                }));
            }
            if let Some(feed) = owned_evpn_feed {
                evpn_announce = feed.announce;
                evpn_withdraw = feed.withdraw;
                evpn_complete_feed = Some(feed.seal);
            } else if !evpn_keys.is_empty() {
                Self::stage_evpn_routes_with_checkpoint(
                    loc_rib,
                    rib_out,
                    &self.peer_is_rr_client,
                    &evpn_keys,
                    &mut crate::manager::distribution::ExportTarget::Peer {
                        peer,
                        peer_asn: target_peer_asn,
                        peer_group: target_peer_group,
                        metrics: &metrics,
                        policy_stats,
                        peer_label: &target_peer_label,
                    },
                    target_is_ebgp,
                    interpret_rfc1997,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    rtc_filter.as_ref(),
                    &mut evpn_announce,
                    &mut evpn_withdraw,
                    true, // a refresh re-emits unchanged rows
                    Some((&mut self.attr_intern, &mut self.export_admission)),
                    &mut || {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    },
                );
                if let Some(handle) = private_evpn_recovery
                    && let Ok(Some(proof)) = self.evpn_recovery.proof(handle)
                {
                    Self::append_private_evpn_proof_withdrawals(
                        proof,
                        rib_out,
                        &mut evpn_announce,
                        &mut evpn_withdraw,
                        &mut |force| {
                            super::replacement_readiness_checkpoint(
                                &self.replacement_readiness,
                                force,
                            );
                        },
                    );
                }
            }
            if evpn_complete_feed.is_none() {
                evpn_complete_feed = private_evpn_feed;
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_hash_set(&mut evpn_keys, &mut || {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        } else if let Some(bgpls_family) = BgpLsFamily::from_afi_safi(afi, safi) {
            let mut bgpls_keys: HashSet<crate::route::BgpLsRouteKey> = self
                .loc_rib
                .iter_bgpls()
                .inspect(|_| {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                })
                .filter(|route| route.family == bgpls_family)
                .map(crate::route::BgpLsRibRoute::key)
                .collect();
            if !bgpls_keys.is_empty() {
                stale_refusals = Self::stage_bgpls_routes_with_checkpoint(
                    loc_rib,
                    rib_out,
                    &self.peer_is_rr_client,
                    &bgpls_keys,
                    peer,
                    target_peer_asn,
                    target_peer_group,
                    target_is_ebgp,
                    interpret_rfc1997,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    &metrics,
                    policy_stats,
                    &target_peer_label,
                    &mut bgpls_announce,
                    &mut bgpls_withdraw,
                    true, // a refresh re-emits unchanged rows
                    &mut self.export_intern,
                    self.peer_unexportable.get(&peer),
                    &mut || {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    },
                );
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_hash_set(&mut bgpls_keys, &mut || {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        } else if safi == Safi::MplsVpn {
            // A member of a VPN-staging group replays the refreshed
            // family from the group table — own-sourced excluded,
            // Φ-filtered (the RFC 4684 gate the per-peer refresh would
            // have applied; RFC 7313 refresh under heterogeneous
            // memberships stays per-member exact), NO policy
            // re-evaluation (same shape as the unicast grouped arm
            // below).
            if let Some(gid) = vpn_member_of {
                if let Some(group) = self.group_ribs.get(&gid) {
                    for route in group.table.iter_vpn().inspect(|_| {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    }) {
                        if route.peer == peer
                            || route.afi_safi() != family
                            || !super::update_groups::rt_passes(
                                rtc_filter.as_ref(),
                                group.vpn_rt_ecs(route),
                            )
                        {
                            continue;
                        }
                        vpn_announce.push(route.clone());
                    }
                }
                // Export counters for the replayed family, from the
                // group's staged residue (per-peer refresh re-eval
                // parity).
                self.apply_group_join_counters(peer, gid, Some(family));
            } else {
                let mut vpn_keys: HashSet<rustbgpd_wire::VpnRouteKey> = self
                    .loc_rib
                    .iter_vpn()
                    .inspect(|_| {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    })
                    .filter(|route| route.afi_safi() == family)
                    .map(|route| route.nlri.key())
                    .collect();
                // An Add-Path-send refresh re-emits the staged top-N, which
                // draws from every Adj-RIB-In identity of the family.
                if self.add_path_send_max_for_family(peer, family) > 0 {
                    for rib in self.ribs.values() {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                        vpn_keys.extend(
                            rib.iter_vpn_slots()
                                .inspect(|_| {
                                    super::replacement_readiness_checkpoint(
                                        &self.replacement_readiness,
                                        false,
                                    );
                                })
                                .flatten()
                                .filter(|route| route.afi_safi() == family)
                                .map(|route| route.nlri.key()),
                        );
                    }
                }
                if !vpn_keys.is_empty() {
                    let context = super::VpnLabeledStagingContext {
                        loc_rib,
                        ribs: super::StagingRibs::new(&self.ribs),
                        rib_out,
                        peer_is_rr_client: &self.peer_is_rr_client,
                        target_is_ebgp,
                        interpret_rfc1997,
                        target_is_rr_client,
                        cluster_id,
                        sendable: sendable.as_ref(),
                        llgr: llgr.as_ref(),
                        orr_ctx,
                        add_path_send_limits: self.peer_add_path_send_limits.get(&peer),
                        add_path_send_families: &peer_add_path_send_families,
                        export_pol: export_pol.as_ref(),
                        force: true, // a refresh re-emits unchanged rows
                    };
                    let mut target = super::distribution::ExportTarget::Peer {
                        peer,
                        peer_asn: target_peer_asn,
                        peer_group: target_peer_group,
                        metrics: &metrics,
                        policy_stats: &mut *policy_stats,
                        peer_label: &target_peer_label,
                    };
                    stale_refusals = Self::stage_vpn_routes_with_checkpoint(
                        &context,
                        &vpn_keys,
                        &mut target,
                        rtc_filter.as_ref(),
                        &mut vpn_announce,
                        &mut vpn_withdraw,
                        (self.peer_unexportable.get(&peer))
                            .map(|keys| (keys, self.refused_labeled_path_id_max)),
                        Some(&mut self.export_intern),
                        &mut || {
                            super::replacement_readiness_checkpoint(
                                &self.replacement_readiness,
                                false,
                            );
                        },
                    );
                }
                super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
                super::retire_hash_set(&mut vpn_keys, &mut || {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                });
                super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            }
        } else if safi == Safi::LabeledUnicast {
            let mut labeled_keys: HashSet<Prefix> = self
                .loc_rib
                .iter_labeled()
                .inspect(|_| {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                })
                .filter(|route| route.afi_safi() == family)
                .map(|route| route.nlri.key())
                .collect();
            // An Add-Path-send refresh re-emits the staged top-N, which
            // draws from every Adj-RIB-In identity of the family.
            if self.add_path_send_max_for_family(peer, family) > 0 {
                for rib in self.ribs.values() {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    labeled_keys.extend(
                        rib.iter_labeled_slots()
                            .inspect(|_| {
                                super::replacement_readiness_checkpoint(
                                    &self.replacement_readiness,
                                    false,
                                );
                            })
                            .flatten()
                            .filter(|route| route.afi_safi() == family)
                            .map(|route| route.nlri.key()),
                    );
                }
            }
            if !labeled_keys.is_empty() {
                let context = super::VpnLabeledStagingContext {
                    loc_rib,
                    ribs: super::StagingRibs::new(&self.ribs),
                    rib_out,
                    peer_is_rr_client: &self.peer_is_rr_client,
                    target_is_ebgp,
                    interpret_rfc1997,
                    target_is_rr_client,
                    cluster_id,
                    sendable: sendable.as_ref(),
                    llgr: llgr.as_ref(),
                    orr_ctx,
                    add_path_send_limits: self.peer_add_path_send_limits.get(&peer),
                    add_path_send_families: &peer_add_path_send_families,
                    export_pol: export_pol.as_ref(),
                    force: true, // a refresh re-emits unchanged rows
                };
                let mut target = super::distribution::ExportTarget::Peer {
                    peer,
                    peer_asn: target_peer_asn,
                    peer_group: target_peer_group,
                    metrics: &metrics,
                    policy_stats: &mut *policy_stats,
                    peer_label: &target_peer_label,
                };
                stale_refusals = Self::stage_labeled_routes_with_checkpoint(
                    &context,
                    &labeled_keys,
                    &mut target,
                    &mut labeled_announce,
                    &mut labeled_withdraw,
                    (self.peer_unexportable.get(&peer))
                        .map(|keys| (keys, self.refused_labeled_path_id_max)),
                    Some(&mut self.export_intern),
                    &mut || {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    },
                );
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_hash_set(&mut labeled_keys, &mut || {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        } else if safi == Safi::RtConstrain {
            let mut rtc_keys: HashSet<crate::route::RtcRibRouteKey> = self
                .loc_rib
                .iter_rtc()
                .inspect(|_| {
                    super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                })
                .map(crate::route::RtcRibRoute::key)
                .collect();
            if !rtc_keys.is_empty() {
                stale_refusals = Self::stage_rtc_routes_with_checkpoint(
                    loc_rib,
                    rib_out,
                    &self.peer_is_rr_client,
                    &rtc_keys,
                    peer,
                    target_peer_asn,
                    target_peer_group,
                    target_is_ebgp,
                    interpret_rfc1997,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    &metrics,
                    policy_stats,
                    &target_peer_label,
                    &mut rtc_announce,
                    &mut rtc_withdraw,
                    true, // a refresh re-emits unchanged rows
                    &mut self.export_intern,
                    self.peer_unexportable.get(&peer),
                    &mut || {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    },
                );
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_hash_set(&mut rtc_keys, &mut || {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        } else if let Some(gid) = member_of {
            // A grouped member's refresh replay comes from the group
            // table — family-filtered, the member's derived view — with
            // NO policy re-evaluation: the export tail already ran when
            // the table was staged (same shape as the join replay in
            // `send_initial_table`). BoRR/EoRR markers stay per-peer via
            // the send below. ORF disqualifies from grouping, so the
            // deferred-ORF withdraw sweep in the per-peer arm can never
            // apply to a grouped member.
            let mut verdicts = Vec::new();
            if let Some(group) = self.group_ribs.get(&gid) {
                // LAN-474: same per-target divergence as the join
                // replay — source-suppressed entries skipped, announced
                // tagged entries rewritten per target (prepend from the
                // captured source, scrub post-policy).
                if cohort.is_none() {
                    let rs_control = rs_control_asn.zip(target_peer_asn);
                    let whole = room.is_none().then(|| group.table.iter());
                    let unsent = room.map(|_| self.unsent_prefixes(peer, afi));
                    let rows = (whole.into_iter().flatten().map(|row| ((0, 0), row))).chain(
                        unsent.into_iter().flatten().filter_map(|(place, prefix)| {
                            self.count_recovery_verdicts(group, peer, &prefix, &mut verdicts);
                            group.table.get(&prefix, 0).map(|row| (place, row))
                        }),
                    );
                    for (place, staged) in rows.inspect(|_| {
                        super::replacement_readiness_checkpoint_at(
                            &self.replacement_readiness,
                            "refresh",
                            false,
                        );
                    }) {
                        if prefix_family(&staged.prefix) != family {
                            continue;
                        }
                        // adv(m) resolves the slot ([`GroupRibOut::adv_entry`],
                        // ADR-0126 Decision 4): the staged winner for a
                        // non-source member, the lane runner-up for the
                        // winner's own source, nothing when the lane is
                        // empty. The rs-control decision and the nh residue
                        // come from the RESOLVED entry.
                        let Some(entry) =
                            group.adv_entry_for(peer, &staged.prefix, staged.path_id, rs_control)
                        else {
                            continue;
                        };
                        let (_, source_large_communities) =
                            group.source_control_for_route(entry.route, entry.source_attrs);
                        unicast.next_hop_override.push(entry.nh.cloned());
                        offered += 1;
                        let mut route = entry.route.clone();
                        super::distribution::rs_control::rs_control_route_rewrite(
                            &mut route,
                            source_large_communities,
                            rs_control,
                        );
                        unicast.announce.push(route);
                        if room.is_some_and(|room| offered > room) {
                            stopped = Some(place);
                            break;
                        }
                    }
                }
                // A dirty member's admitted proof names the routes it may still
                // hold; those it no longer retains are owed withdrawals. Send
                // them inside this answer: its EoRR purges them otherwise, and
                // the resync would then withdraw a route the peer no longer
                // holds (RFC 7313 §4). Operator replay, prefix-limit recovery
                // and selection release share this body and settle the same
                // withdrawals (a held family never reaches here).
                if self.dirty_peers.contains(&peer)
                    && let Some(admitted) = self.pending_group_admitted.get(&peer)
                {
                    let rs_control = rs_control_asn.zip(target_peer_asn);
                    unicast.withdraw.extend(
                        admitted
                            .iter_with_checkpoint(|force| {
                                super::replacement_readiness_checkpoint(
                                    &self.replacement_readiness,
                                    force,
                                );
                            })
                            .filter_map(|key| match key {
                                crate::update::ExactExportKey::Unicast(prefix, path_id)
                                    if prefix_family(&prefix) == family
                                        && !group
                                            .member_retains(peer, &prefix, path_id, rs_control) =>
                                {
                                    Some((prefix, path_id))
                                }
                                _ => None,
                            }),
                    );
                }
                grouped_otc_blocked = group.otc_blocked_for_member_with_checkpoint(
                    peer,
                    rs_control_asn.zip(target_peer_asn),
                    Some(&all_prefixes),
                    &mut || {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    },
                );
            }
            // Export counters for the replayed family, or for what a recovery
            // looked at, from the group's staged residue (per-peer refresh
            // re-eval parity).
            if room.is_none() {
                self.apply_group_join_counters(peer, gid, Some(family));
            } else {
                self.bump_export_counters(peer, &verdicts);
            }
        } else {
            // Capacity recovery after the first scan is not a request to
            // resend. Diff Add-Path against the same sent slots as a page.
            // A dirty writer needs a full answer set for the withdrawal
            // sweep below.
            let resend_add_path = replay_kind != FamilyReplayKind::PrefixLimitRecovery
                || self.dirty_peers.contains(&peer)
                || self.force_outbound_peers.contains(&peer)
                || orf_filter.is_some();
            // Pass-scoped export memo: one refresh is a single peer, but
            // routes sharing an inbound attribute set still share the
            // post-modification attributes and AS_PATH match string.
            let mut export_memo = super::distribution::ExportMemo::default();
            let mut read = Vec::new();
            let unsent = room.map(|_| self.unsent_prefixes(peer, afi));
            let whole = all_prefixes.iter().map(|prefix| ((0, 0), *prefix));
            for (place, prefix) in whole.chain(unsent.into_iter().flatten()) {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                let prefix = &prefix;
                let rows = unicast.announce.len();
                let prefix_family = prefix_family(prefix);
                let prefix_send_max = if peer_add_path_send_families.contains(&prefix_family) {
                    peer_add_path_send_limits
                        .get(&prefix_family)
                        .copied()
                        .unwrap_or(0)
                } else {
                    0
                };
                if prefix_send_max > 0 {
                    Self::distribute_multipath_prefix_with_checkpoint(
                        &self.ribs,
                        &self.unicast_prefix_peers,
                        self.loc_rib.validation_ranking(),
                        rib_out,
                        rib_out,
                        self.peer_export_encoders.get(&peer).map(AsRef::as_ref),
                        self.peer_local_roles.get(&peer).copied().flatten(),
                        &self.peer_is_rr_client,
                        prefix,
                        self.selection_deferral.as_ref().is_some_and(|deferral| {
                            deferral
                                .selection_deferred(crate::manager::helpers::prefix_family(prefix))
                        }),
                        peer,
                        target_peer_asn,
                        target_peer_group,
                        prefix_send_max,
                        false,
                        target_is_ebgp,
                        interpret_rfc1997,
                        rs_control_asn,
                        target_is_rr_client,
                        cluster_id,
                        sendable.as_ref(),
                        llgr.as_ref(),
                        export_pol.as_ref(),
                        orf_filter.as_ref(),
                        conditional.as_ref(),
                        orr_ctx,
                        &mut export_memo,
                        &metrics,
                        policy_stats,
                        &target_peer_label,
                        &mut unicast,
                        resend_add_path,
                        &mut || {
                            super::replacement_readiness_checkpoint(
                                &self.replacement_readiness,
                                false,
                            );
                        },
                    );
                } else if per_client_best {
                    // RFC 7947 §2.3.2 per-client best-path: the refresh
                    // replay re-derives the same filtered best the live
                    // distribution path stages (path_id 0). See the
                    // `send_initial_table` arm for the mode-precedence
                    // notes (Add-Path outranks; ORR cannot coexist).
                    debug_assert!(orr_ctx.is_none(), "ORR vantage on a per-client-best peer");
                    Self::distribute_multipath_prefix_with_checkpoint(
                        &self.ribs,
                        &self.unicast_prefix_peers,
                        self.loc_rib.validation_ranking(),
                        rib_out,
                        rib_out,
                        self.peer_export_encoders.get(&peer).map(AsRef::as_ref),
                        self.peer_local_roles.get(&peer).copied().flatten(),
                        &self.peer_is_rr_client,
                        prefix,
                        self.selection_deferral.as_ref().is_some_and(|deferral| {
                            deferral
                                .selection_deferred(crate::manager::helpers::prefix_family(prefix))
                        }),
                        peer,
                        target_peer_asn,
                        target_peer_group,
                        1,
                        true,
                        target_is_ebgp,
                        interpret_rfc1997,
                        rs_control_asn,
                        target_is_rr_client,
                        cluster_id,
                        sendable.as_ref(),
                        llgr.as_ref(),
                        export_pol.as_ref(),
                        orf_filter.as_ref(),
                        conditional.as_ref(),
                        None,
                        &mut export_memo,
                        &metrics,
                        policy_stats,
                        &target_peer_label,
                        &mut unicast,
                        true, // a refresh re-emits unchanged rows
                        &mut || {
                            super::replacement_readiness_checkpoint(
                                &self.replacement_readiness,
                                false,
                            );
                        },
                    );
                } else if let Some((orr_topology, orr_spf)) = orr_ctx {
                    // ORR peer with a resolved vantage: per-vantage best.
                    Self::distribute_orr_best_prefix_with_checkpoint(
                        &self.ribs,
                        &self.unicast_prefix_peers,
                        self.loc_rib.validation_ranking(),
                        rib_out,
                        &self.peer_is_rr_client,
                        orr_topology,
                        orr_spf,
                        prefix,
                        self.selection_deferral.as_ref().is_some_and(|deferral| {
                            deferral
                                .selection_deferred(crate::manager::helpers::prefix_family(prefix))
                        }),
                        peer,
                        target_peer_asn,
                        target_peer_group,
                        target_is_ebgp,
                        interpret_rfc1997,
                        rs_control_asn,
                        target_is_rr_client,
                        cluster_id,
                        sendable.as_ref(),
                        llgr.as_ref(),
                        export_pol.as_ref(),
                        orf_filter.as_ref(),
                        conditional.as_ref(),
                        &mut export_memo,
                        &metrics,
                        policy_stats,
                        &target_peer_label,
                        &mut unicast,
                        true, // a refresh re-emits unchanged rows
                        &mut || {
                            super::replacement_readiness_checkpoint(
                                &self.replacement_readiness,
                                false,
                            );
                        },
                    );
                } else {
                    let mut target = super::distribution::ExportTarget::Peer {
                        peer,
                        peer_asn: target_peer_asn,
                        peer_group: target_peer_group,
                        metrics: &metrics,
                        policy_stats: &mut *policy_stats,
                        peer_label: &target_peer_label,
                    };
                    Self::distribute_single_best_prefix_with_checkpoint(
                        loc_rib,
                        rib_out,
                        &self.peer_is_rr_client,
                        prefix,
                        self.selection_deferral.as_ref().is_some_and(|deferral| {
                            deferral
                                .selection_deferred(crate::manager::helpers::prefix_family(prefix))
                        }),
                        &mut target,
                        target_is_ebgp,
                        interpret_rfc1997,
                        rs_control_asn,
                        target_is_rr_client,
                        cluster_id,
                        sendable.as_ref(),
                        llgr.as_ref(),
                        export_pol.as_ref(),
                        orf_filter.as_ref(),
                        conditional.as_ref(),
                        &mut export_memo,
                        &mut unicast,
                        true, // a refresh re-emits unchanged rows
                        &mut || {
                            super::replacement_readiness_checkpoint(
                                &self.replacement_readiness,
                                false,
                            );
                        },
                    );
                }
                super::extend_policy_filtered_routes_with_readiness(
                    &mut current_policy_filtered_routes,
                    unicast.policy_filtered.drain(..),
                    &self.replacement_readiness,
                );
                if let Some(room) = room {
                    read.push(*prefix);
                    offered += usize::from(unicast.announce.len() > rows);
                    if offered > room {
                        stopped = Some(place);
                        break;
                    }
                }
            }
            all_prefixes.extend(read);
            // Staging visits the prefixes the RIB still has. A dirty peer can
            // owe the withdrawal of any other, and its EoRR purges the route:
            // a later resync would withdraw a route the peer no longer holds
            // (RFC 7313 §4). Send it inside this answer too. The owed keys are
            // the peer's Adj-RIB-Out rows and, for a dirty member that left
            // its group, the admitted proof it kept (its Adj-RIB-Out was
            // never seeded). As in the grouped arm, every replay kind sharing
            // this body settles them.
            if self.dirty_peers.contains(&peer) {
                let proof = self.pending_group_admitted.get(&peer);
                sweep_owed_withdrawals(
                    unicast
                        .announce
                        .iter()
                        .map(|route| (route.prefix, route.path_id)),
                    &mut unicast.withdraw,
                    rib_out
                        .iter()
                        .map(|route| (route.prefix, route.path_id))
                        .chain(proof.into_iter().flat_map(|proof| {
                            proof
                                .iter_with_checkpoint(|force| {
                                    super::replacement_readiness_checkpoint(
                                        &self.replacement_readiness,
                                        force,
                                    );
                                })
                                .filter_map(|key| match key {
                                    crate::update::ExactExportKey::Unicast(prefix, path_id) => {
                                        Some((prefix, path_id))
                                    }
                                    _ => None,
                                })
                        }))
                        .inspect(|_| {
                            super::replacement_readiness_checkpoint_at(
                                &self.replacement_readiness,
                                "refresh_owed_sweep",
                                false,
                            );
                        })
                        .filter(|(prefix, _)| prefix_family(prefix) == family),
                    &mut |force| {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, force);
                    },
                );
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            #[cfg(feature = "bench-internals")]
            export_memo.record_replacement_capacities(self);
            export_memo.retire_with(&mut || {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        }
        // The same owed withdrawals of the other families go inside this
        // answer: the peer's Adj-RIB-Out rows of the family that the answer
        // does not cover, and a grouped VPN member's proof keys (RFC 7313
        // §4). An owned EVPN member's complete feed carries its own
        // withdrawals.
        if self.dirty_peers.contains(&peer) {
            let rib_out = self.adj_ribs_out.get(&peer).unwrap_or(&unsent);
            let checkpoint = &mut |force| {
                super::replacement_readiness_checkpoint(&self.replacement_readiness, force);
            };
            if matches!(safi, Safi::FlowSpec | Safi::FlowSpecVpn) {
                sweep_owed_withdrawals(
                    fs_announce.iter().map(FlowSpecRoute::selection_key),
                    &mut fs_withdraw,
                    rib_out
                        .iter_flowspec()
                        .inspect(|_| {
                            super::replacement_readiness_checkpoint_at(
                                &self.replacement_readiness,
                                "refresh_owed_sweep",
                                false,
                            );
                        })
                        .filter(|route| route.family() == (afi, safi))
                        .map(FlowSpecRoute::selection_key),
                    checkpoint,
                );
            } else if family == (Afi::L2Vpn, Safi::Evpn) && owned_evpn.is_none() {
                sweep_owed_withdrawals(
                    evpn_announce.iter().map(crate::route::EvpnRibRoute::key),
                    &mut evpn_withdraw,
                    rib_out.iter_evpn().map(crate::route::EvpnRibRoute::key),
                    checkpoint,
                );
            } else if let Some(bgpls_family) = BgpLsFamily::from_afi_safi(afi, safi) {
                sweep_owed_withdrawals(
                    bgpls_announce.iter().map(crate::route::BgpLsRibRoute::key),
                    &mut bgpls_withdraw,
                    rib_out
                        .iter_bgpls()
                        .inspect(|_| {
                            super::replacement_readiness_checkpoint_at(
                                &self.replacement_readiness,
                                "refresh_owed_sweep",
                                false,
                            );
                        })
                        .filter(|route| route.family == bgpls_family)
                        .map(crate::route::BgpLsRibRoute::key),
                    checkpoint,
                );
            } else if safi == Safi::MplsVpn {
                let proof = self.pending_group_admitted.get(&peer);
                sweep_owed_withdrawals(
                    vpn_announce.iter().map(crate::route::VpnRibRoute::key),
                    &mut vpn_withdraw,
                    rib_out
                        .iter_vpn()
                        .map(crate::route::VpnRibRoute::key)
                        .chain(proof.into_iter().flat_map(|proof| {
                            proof
                                .iter_with_checkpoint(|force| {
                                    super::replacement_readiness_checkpoint(
                                        &self.replacement_readiness,
                                        force,
                                    );
                                })
                                .filter_map(|key| match key {
                                    crate::update::ExactExportKey::Vpn(key) => Some(key),
                                    _ => None,
                                })
                        }))
                        .inspect(|_| {
                            super::replacement_readiness_checkpoint_at(
                                &self.replacement_readiness,
                                "refresh_owed_sweep",
                                false,
                            );
                        })
                        .filter(|key| key.afi_safi() == family),
                    checkpoint,
                );
            } else if safi == Safi::LabeledUnicast {
                sweep_owed_withdrawals(
                    labeled_announce
                        .iter()
                        .map(crate::route::LabeledRibRoute::key),
                    &mut labeled_withdraw,
                    rib_out
                        .iter_labeled()
                        .inspect(|_| {
                            super::replacement_readiness_checkpoint_at(
                                &self.replacement_readiness,
                                "refresh_owed_sweep",
                                false,
                            );
                        })
                        .filter(|route| route.afi_safi() == family)
                        .map(crate::route::LabeledRibRoute::key),
                    checkpoint,
                );
            } else if safi == Safi::RtConstrain {
                sweep_owed_withdrawals(
                    rtc_announce.iter().map(crate::route::RtcRibRoute::key),
                    &mut rtc_withdraw,
                    rib_out.iter_rtc().map(crate::route::RtcRibRoute::key),
                    checkpoint,
                );
            }
        }

        crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);
        self.replacement_checkpoint(true);
        if member_of.is_some() {
            self.reconcile_peer_otc_blocked(peer, &all_prefixes, grouped_otc_blocked);
        } else if unicast_family {
            // The answer covers the whole family: a refused route that it does
            // not offer is no longer refused.
            stale_refusals = super::distribution::stale_refusals(
                (self.peer_unexportable.get(&peer)).map(|keys| (keys, self.refused_path_id_max)),
                self.peer_add_path_send_limits.get(&peer),
                (all_prefixes.iter()).map(|&prefix| {
                    let key_at =
                        move |path_id| crate::update::ExactExportKey::Unicast(prefix, path_id);
                    (family, key_at)
                }),
                |key| {
                    matches!(key, crate::update::ExactExportKey::Unicast(prefix, _)
                        if prefix_family(prefix) == family
                            && (room.is_none() || all_prefixes.contains(prefix)))
                },
                (unicast.announce.iter())
                    .map(|row| crate::update::ExactExportKey::Unicast(row.prefix, row.path_id)),
                &mut || self.replacement_checkpoint(false),
            );
        }

        if !self.outbound_peers.contains_key(&peer) {
            self.replacement_checkpoint(true);
            unicast.retire_with(&mut || self.replacement_checkpoint(false));
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut fs_announce, &mut || self.replacement_checkpoint(false));
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut fs_withdraw, &mut || self.replacement_checkpoint(false));
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut evpn_announce, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut evpn_withdraw, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut bgpls_announce, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut bgpls_withdraw, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut vpn_announce, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut vpn_withdraw, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut labeled_announce, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut labeled_withdraw, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut rtc_announce, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_vec(&mut rtc_withdraw, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_hash_set(&mut all_prefixes, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_policy_filtered_routes_with_readiness(
                &mut current_policy_filtered_routes,
                &self.replacement_readiness,
            );
            self.replacement_checkpoint(true);
            return FamilyReplayOutcome::Failed(PacedFallbackCause::WriterUnavailable);
        }
        if matches!(replay_kind, FamilyReplayKind::SelectionRelease) {
            // Ordinary release already committed every changed slot; only
            // unchanged rows omitted from the held initial dump can still
            // be missing from this exact member's proof.
            let proof = self.pending_group_admitted.get(&peer);
            let admitted = |key: crate::update::ExactExportKey| {
                proof.as_ref().is_some_and(|proof| proof.contains(&key))
            };
            unicast.retain_unicast(|route| {
                self.replacement_checkpoint(false);
                !admitted(crate::update::ExactExportKey::Unicast(
                    route.prefix,
                    route.path_id,
                ))
            });
            unicast.withdraw.retain(|(prefix, path_id)| {
                self.replacement_checkpoint(false);
                admitted(crate::update::ExactExportKey::Unicast(*prefix, *path_id))
            });
            vpn_announce.retain(|route| {
                self.replacement_checkpoint(false);
                !admitted(crate::update::ExactExportKey::Vpn(route.key()))
            });
            vpn_withdraw.retain(|key| {
                self.replacement_checkpoint(false);
                admitted(crate::update::ExactExportKey::Vpn(key.clone()))
            });
        }
        // Only this shape preserves the current advertised view until the
        // exact probe: withdrawals can retire rejection-overlay entries,
        // per-client-best can add OTC withdrawals, and prefix-limit recovery
        // changes blocking state below. Keep their eager snapshot.
        let defer_grouped_refresh_prior = (unicast_family
            || (safi == Safi::MplsVpn && vpn_member_of.is_some()))
            && matches!(replay_kind, FamilyReplayKind::PeerRefresh { .. })
            && unicast.withdraw.is_empty()
            && vpn_withdraw.is_empty()
            && member_of
                .and_then(|gid| self.group_ribs.get(&gid))
                .is_some_and(|group| !group.per_client_best);
        let mut group_prior = crate::fast_hash::FastSet::default();
        // An admitted proof replaces the unicast prior at every commit read
        // (a refused proof falls back conservatively), so skip the clone.
        if !defer_grouped_refresh_prior
            && room.is_none()
            && !matches!(replay_kind, FamilyReplayKind::SelectionRelease)
            && member_of.is_some()
            && !self.pending_group_admitted.contains_key(&peer)
            && let Some(routes) = self.grouped_advertised_routes(peer)
        {
            group_prior.extend(routes.into_iter().map(|route| {
                self.replacement_checkpoint(false);
                crate::update::ExactExportKey::Unicast(route.prefix, route.path_id)
            }));
        }
        if !defer_grouped_refresh_prior
            && !matches!(replay_kind, FamilyReplayKind::SelectionRelease)
            && let Some(gid) = vpn_member_of
            && let Some(group) = self.group_ribs.get(&gid)
        {
            let filter = self.member_rt_filter(peer);
            let rejected = self.peer_unexportable.get(&peer);
            group_prior.extend(
                group
                    .table
                    .iter_vpn()
                    .inspect(|_| {
                        super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
                    })
                    .filter_map(|route| {
                        let key = crate::update::ExactExportKey::Vpn(route.key());
                        (route.peer != peer
                            && crate::manager::update_groups::rt_passes(
                                filter.as_ref(),
                                group.vpn_rt_ecs(route),
                            )
                            && !rejected.is_some_and(|keys| keys.contains(&key)))
                        .then_some(key)
                    }),
            );
        }
        let lifted = matches!(replay_kind, FamilyReplayKind::PrefixLimitRecovery)
            .then(|| self.lift_for_limit_recovery(peer, afi))
            .flatten();
        // A refresh offers the whole family, as a resync does, so it also
        // decides whether the maximum still withholds a route.
        if unicast_family
            && matches!(
                replay_kind,
                FamilyReplayKind::PeerRefresh { .. } | FamilyReplayKind::OperatorReplay
            )
        {
            self.begin_family_recheck(peer, afi);
        }
        // An ORF-deferred or backpressured initial dump still owes its first
        // EoR. RFC 7313 §4 forbids BoRR before that marker reaches the queue.
        let initial_eor_owed = deferred_eor || self.eor.owes(peer, family);
        let (mut end_of_rib, mut refresh_markers) = match replay_kind {
            FamilyReplayKind::PeerRefresh { .. } => (
                if initial_eor_owed || suppress_eor {
                    vec![]
                } else {
                    vec![family]
                },
                if initial_eor_owed {
                    vec![]
                } else {
                    vec![
                        (afi, safi, RouteRefreshSubtype::BoRR),
                        (afi, safi, RouteRefreshSubtype::EoRR),
                    ]
                },
            ),
            FamilyReplayKind::PrefixLimitRecovery
            | FamilyReplayKind::OperatorReplay
            | FamilyReplayKind::SelectionRelease => (vec![], vec![]),
        };
        if let Some(seal) = evpn_complete_feed.as_mut() {
            // Full data admission establishes coverage before the ordered
            // terminal markers can be retried on this exact sender.
            seal.required_markers |= Self::evpn_admitted_marker_bits(&end_of_rib, &refresh_markers);
            end_of_rib.retain(|family| *family != (Afi::L2Vpn, Safi::Evpn));
            refresh_markers.retain(|&(afi, safi, subtype)| {
                (afi, safi) != (Afi::L2Vpn, Safi::Evpn) || subtype != RouteRefreshSubtype::EoRR
            });
        }
        self.replacement_checkpoint(true);
        let announce = cohort.as_deref().map_or_else(
            || unicast.announce.into(),
            |shared| std::sync::Arc::clone(&shared.announce),
        );
        self.replacement_checkpoint(true);
        let next_hop_override = cohort.as_deref().map_or_else(
            || unicast.next_hop_override.into(),
            |shared| std::sync::Arc::clone(&shared.next_hop_override),
        );
        self.replacement_checkpoint(true);
        super::retire_vec(&mut unicast.policy_filtered, &mut || {
            self.replacement_checkpoint(false);
        });
        super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        // Same plain-group proof as the existing join cohort. Refresh keeps
        // its current-view lazy prior; the join's empty delta prior is wrong.
        let unicast_otc_prechecked = cohort.is_some();
        let announce_source_exclusion = cohort.is_some().then_some(peer);
        let shared_group_encode = cohort
            .as_deref()
            .map(|shared| std::sync::Arc::clone(&shared.encode));
        let shared_unicast_precommit =
            cohort.map(|shared| super::distribution::SharedUnicastPrecommit {
                group_id: shared.gid,
                probe_cache: &mut shared.probe_cache,
                lazy_group_prior: None,
                paced_job: match replay_kind {
                    FamilyReplayKind::SelectionRelease => {
                        super::initial_member_replay::PacedJob::ReleaseFanout
                    }
                    _ => super::initial_member_replay::PacedJob::GroupedResync,
                },
            });
        let selection_noop = matches!(replay_kind, FamilyReplayKind::SelectionRelease)
            && unicast.pcb_otc_blocked.is_empty()
            && announce.is_empty()
            && unicast.withdraw.is_empty()
            && fs_announce.is_empty()
            && fs_withdraw.is_empty()
            && evpn_announce.is_empty()
            && evpn_withdraw.is_empty()
            && bgpls_announce.is_empty()
            && bgpls_withdraw.is_empty()
            && vpn_announce.is_empty()
            && vpn_withdraw.is_empty()
            && labeled_announce.is_empty()
            && labeled_withdraw.is_empty()
            && rtc_announce.is_empty()
            && rtc_withdraw.is_empty();
        let admission = if selection_noop {
            if member_of.is_none()
                && self.private_per_client_best(peer)
                && self.peer_otc_blocked.contains_key(&peer)
            {
                self.reconcile_peer_otc_blocked(peer, &all_prefixes, Vec::new());
            }
            super::retire_hash_set(&mut group_prior, &mut || self.replacement_checkpoint(false));
            Ok(false)
        } else {
            self.try_send_and_commit_outbound_update_with_group_prior_and_otc_scope(
                peer,
                OutboundCommitBatch {
                    local_sources: unicast.local_sources,
                    complete: (room.is_none())
                        .then(|| [Afi::Ipv4, Afi::Ipv6].map(|afi| family == (afi, Safi::Unicast))),
                    otc_blocked: unicast.pcb_otc_blocked,
                    force_unicast_replay: !matches!(
                        replay_kind,
                        FamilyReplayKind::SelectionRelease
                    ),
                    defer_grouped_refresh_prior,
                    unicast_otc_prechecked,
                    announce_source_exclusion,
                    shared_group_encode,
                    exact_export_snapshot: unicast.exact_export_snapshot,
                    withdraw: unicast.withdraw,
                    end_of_rib,
                    refresh_markers,
                    flowspec_announce: fs_announce,
                    flowspec_withdraw: fs_withdraw,
                    evpn_announce: evpn_announce.into(),
                    evpn_withdraw,
                    evpn_complete_feed,
                    bgpls_announce,
                    bgpls_withdraw,
                    vpn_announce: vpn_announce.into(),
                    vpn_withdraw,
                    labeled_announce,
                    labeled_withdraw,
                    rtc_announce,
                    rtc_withdraw,
                    slot,
                    ..OutboundCommitBatch::with_unicast_and_sources(
                        announce,
                        next_hop_override,
                        unicast.received_source_path_ids,
                    )
                },
                group_prior,
                shared_unicast_precommit,
                member_of.is_none().then_some(&all_prefixes),
                None,
                None,
            )
        };
        if let Err(failure) = admission {
            if let Some(lifted) = lifted {
                self.restore_after_limit_recovery(peer, afi, lifted);
            }
            match replay_kind {
                FamilyReplayKind::PeerRefresh { .. } => {
                    warn!(%peer, ?family, reason = failure.as_str(), "route refresh response not sent");
                    self.defer_refresh_answer(peer, family, suppress_eor);
                    self.mark_outbound_dirty(peer);
                }
                FamilyReplayKind::PrefixLimitRecovery => {
                    warn!(%peer, ?family, reason = failure.as_str(), "prefix-limit recovery replay not sent");
                }
                FamilyReplayKind::OperatorReplay | FamilyReplayKind::SelectionRelease => {
                    warn!(%peer, ?family, reason = failure.as_str(), "explicit outbound replay not sent");
                }
            }
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_hash_set(&mut all_prefixes, &mut || {
                self.replacement_checkpoint(false);
            });
            super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
            super::retire_policy_filtered_routes_with_readiness(
                &mut current_policy_filtered_routes,
                &self.replacement_readiness,
            );
            self.replacement_checkpoint(true);
            return FamilyReplayOutcome::Failed(failure.paced_fallback_cause());
        }
        if let Some(place) = stopped {
            self.stop_limit_recovery(peer, afi, place);
        }
        if safi == Safi::Unicast
            && self.outbound_prefix_limits.contains_key(&peer)
            && !self.refresh_waits_for_group_withdrawals(peer, safi)
        {
            self.settle_limit_inventory(peer, Some(afi));
        }
        self.update_policy_filtered_routes_for_prefixes(
            peer,
            &all_prefixes,
            &current_policy_filtered_routes,
        );
        if safi == Safi::MplsVpn
            && let Some(group) = vpn_member_of.and_then(|gid| self.group_ribs.get(&gid))
        {
            self.stale_grouped_vpn_rejections(
                group,
                peer,
                rtc_filter.as_ref(),
                &mut stale_refusals,
            );
            stale_refusals.retain(
                |key| matches!(key, crate::update::ExactExportKey::Vpn(key) if key.afi_safi() == family),
            );
        }
        self.clear_exact_export_rejections(peer, stale_refusals);
        if matches!(replay_kind, FamilyReplayKind::PeerRefresh { .. }) {
            // Same key-checked reader as `lift_orf_gate`: a completed
            // response must not leave (or create) an empty entry.
            remove_family_drop_empty(&mut self.pending_refresh, peer, family);
            self.pending_refresh_suppress_eor.remove(&(peer, family));
            // The flood above is the table an ORF-held initial marker
            // waited for, and completes one owed through selection deferral.
            // A peer still dirty keeps its markers for the resync.
            if initial_eor_owed {
                let trigger = if self.dirty_peers.contains(&peer) {
                    EorTrigger::Release
                } else {
                    EorTrigger::behind(operation)
                };
                self.release_eor_orf_table(peer, deferred_eor.then_some(family), trigger);
            }
            if family == (Afi::L2Vpn, Safi::Evpn) {
                self.send_evpn_refresh_markers(peer);
            }
        }
        super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        super::retire_hash_set(&mut all_prefixes, &mut || {
            self.replacement_checkpoint(false);
        });
        super::replacement_readiness_checkpoint(&self.replacement_readiness, true);
        super::retire_policy_filtered_routes_with_readiness(
            &mut current_policy_filtered_routes,
            &self.replacement_readiness,
        );
        self.replacement_checkpoint(true);
        if matches!(replay_kind, FamilyReplayKind::SelectionRelease) {
            self.complete_initial_selection_replay(peer);
            self.retire_completed_initial_group_admitted(peer);
            if matches!(admission, Ok(false)) {
                return FamilyReplayOutcome::NoReleaseRows;
            }
        }
        FamilyReplayOutcome::Committed
    }

    /// Owe `peer` the answer to its ROUTE-REFRESH for `family`, keeping
    /// whether it must carry no End-of-RIB of its own. Merging a plain refresh
    /// (`!suppress_eor`) after the initial End-of-RIB is out restores the
    /// trailing End-of-RIB for non-ERR peers.
    pub(super) fn defer_refresh_answer(
        &mut self,
        peer: PeerId,
        family: (Afi, Safi),
        suppress_eor: bool,
    ) {
        let newly_queued = self.pending_refresh.entry(peer).or_default().insert(family);
        if newly_queued {
            if suppress_eor {
                self.pending_refresh_suppress_eor.insert((peer, family));
            }
        } else if !suppress_eor && !self.eor.owes(peer, family) {
            self.pending_refresh_suppress_eor.remove(&(peer, family));
        }
    }

    /// Retry any deferred enhanced route refresh responses for a peer.
    pub(super) fn retry_pending_refresh(&mut self, peer: PeerId) {
        self.retry_pending_refresh_in(peer, None);
    }

    /// Retry deferred responses as part of `operation`, the resync that owed
    /// them: they join its latch instead of waiting for it. Without one, every
    /// owed family is answered in one whole-table operation, with room for
    /// the End-of-RIB markers they complete; refused, the debt is kept.
    pub(super) fn retry_pending_refresh_in(
        &mut self,
        peer: PeerId,
        operation: Option<&mut OutboundOperation>,
    ) {
        self.replacement_checkpoint(true);
        if self.is_initial_member_replay(peer) {
            return;
        }
        let Some(families) = self.pending_refresh.remove(&peer) else {
            return;
        };
        let mut own_operation = None;
        let mut operation = if let Some(operation) = operation {
            Some(operation)
        } else {
            let markers = families
                .iter()
                .filter(|&&family| self.eor.owes(peer, family))
                .count();
            let families_owed: Vec<_> = families.iter().copied().collect();
            let absorbed = self.owed_absorptions(peer, &families_owed);
            match self.begin_outbound_operation(peer, families.len() + markers + absorbed) {
                Ok(operation) => Some(own_operation.insert(operation)),
                Err(failure) => {
                    let _ = self.outbound_commit_failed(peer, failure);
                    debug!(%peer, ?families, "route refresh responses still deferred");
                    self.pending_refresh.insert(peer, families);
                    return;
                }
            }
        };
        for (afi, safi) in families {
            self.replacement_checkpoint(false);
            let suppress_eor = self
                .pending_refresh_suppress_eor
                .remove(&(peer, (afi, safi)));
            let _ = self.send_route_refresh_response_in(
                peer,
                afi,
                safi,
                FamilyReplayKind::PeerRefresh { suppress_eor },
                operation.as_deref_mut(),
            );
            self.replacement_checkpoint(true);
        }
    }

    /// A current session can request a refresh before its outbound sender is
    /// installed. Replacement and teardown clear that session's refresh debt.
    pub(super) fn refresh_waits_for_registration(&self, peer: PeerId) -> bool {
        self.live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .is_some_and(|session| {
                session.registration_wait_since.is_some() && !session.outbound_tx.is_closed()
            })
    }

    /// Whether a resync of `peer` still has to run and will answer its deferred
    /// refreshes. One that has caught up is dirty only for a family its
    /// selection gate holds, whose own refreshes wait for that gate apart.
    pub(super) fn refresh_rides_resync(&self, peer: PeerId) -> bool {
        self.dirty_peers.contains(&peer) && !self.selection_partial_caught_up(peer)
    }

    /// Retry the refresh responses of peers no resync owns once their live
    /// whole-table operation has drained and their channel has room. A
    /// response deferred behind a dirty resync rides that resync instead.
    ///
    /// Round-robin from [`Self::deferred_refresh_cursor`] under the poll
    /// budget that started at `poll_start`: after each peer answered, an
    /// elapsed budget stops the slice and the remainder waits for the next
    /// tick, so a release of many latches never stages every owed table in
    /// one actor turn. Returns whether retryable work was left for it.
    pub(super) fn retry_deferred_refreshes(&mut self, poll_start: std::time::Instant) -> bool {
        let mut peers: Vec<PeerId> = self.pending_refresh.keys().copied().collect();
        peers.sort_unstable();
        if let Some(cursor) = self.deferred_refresh_cursor {
            let after = peers.partition_point(|peer| *peer <= cursor);
            peers.rotate_left(after);
        }
        for (index, peer) in peers.iter().copied().enumerate() {
            self.replacement_checkpoint(false);
            if self.outbound_channel_gone(peer) {
                if self.refresh_waits_for_registration(peer) {
                    continue;
                }
                self.pending_refresh.remove(&peer);
                self.pending_refresh_suppress_eor
                    .retain(|(owed, _)| *owed != peer);
            } else if !self.refresh_rides_resync(peer)
                && !self.is_initial_member_replay(peer)
                && !self.outbound_operation_live(peer)
                && !self.outbound_channel_full(peer)
            {
                self.deferred_refresh_cursor = Some(peer);
                self.retry_pending_refresh(peer);
                if self.poll_budget_spent(poll_start) {
                    return peers[index + 1..]
                        .iter()
                        .any(|peer| self.pending_refresh.contains_key(peer));
                }
            }
        }
        false
    }

    /// Whether a deferred refresh response waits for the resync timer.
    pub(super) fn deferred_refresh_pending(&self) -> bool {
        self.pending_refresh.keys().any(|peer| {
            !self.refresh_rides_resync(*peer)
                && !self.is_initial_member_replay(*peer)
                && !self.refresh_waits_for_registration(*peer)
        })
    }

    /// Finish an active inbound enhanced route refresh window for a peer/family.
    ///
    /// When `timed_out` is true, treats the timeout as an implicit end-of-
    /// refresh sweep and logs a warning before cleaning up unreplaced state.
    pub(super) fn finish_route_refresh(
        &mut self,
        peer: PeerId,
        afi: Afi,
        safi: Safi,
        timed_out: bool,
    ) {
        self.refresh_deadlines.remove(&(peer, afi, safi));

        let active = self
            .refresh_in_progress
            .get(&peer)
            .is_some_and(|families| families.contains(&(afi, safi)));
        if !active {
            debug!(%peer, ?afi, ?safi, "End-of-RIB-Refresh without active refresh state, ignoring");
            return;
        }
        let started_at = Instant::now();
        // Timeout completion reaches this method directly from the timer arm;
        // ordinary End-of-RIB-Refresh is already fenced by `handle_update`.
        // Advancing here covers both without relying on a later distribution.
        self.advance_all_route_pages();
        if timed_out {
            warn!(
                %peer,
                ?afi,
                ?safi,
                timeout_secs = ERR_REFRESH_TIMEOUT.as_secs(),
                "enhanced route refresh timed out — sweeping unreplaced routes"
            );
        }
        self.with_selection_readiness(|manager| {
            manager.finish_route_refresh_with_readiness(peer, (afi, safi));
        });
        self.metrics
            .observe_rib_route_refresh_finish_actor_duration(timed_out, started_at.elapsed());
    }

    /// Withdraw the routes of `family` the peer did not re-advertise inside
    /// its refresh window, close the window, then reselect and distribute,
    /// under the changing-count readiness owner the caller holds. Key
    /// collection, each withdrawal and the intern cleanup checkpoint per
    /// entry; the affected sets are reserved from the collected keys.
    #[expect(
        clippy::too_many_lines,
        reason = "refresh finisher sweeps the unreplaced routes of all seven route tables and clears per-family tracking state"
    )]
    fn finish_route_refresh_with_readiness(&mut self, peer: PeerId, family: (Afi, Safi)) {
        let (afi, safi) = family;
        let readiness = self.replacement_readiness.clone();
        let mut inventory =
            || super::replacement_readiness_checkpoint_at(&readiness, "eorr_inventory", false);
        let sweep = || super::replacement_readiness_checkpoint_at(&readiness, "eorr_sweep", false);

        let mut stale_route_keys = take_refresh_stale(
            &mut self.refresh_stale_routes,
            peer,
            family,
            |(prefix, _)| prefix_family(prefix) == family,
            &mut inventory,
        );
        let mut stale_flowspec_keys = take_refresh_stale(
            &mut self.refresh_stale_flowspec,
            peer,
            family,
            |key| key.family() == family,
            &mut inventory,
        );
        let mut stale_evpn_keys = if family == (Afi::L2Vpn, Safi::Evpn) {
            take_refresh_stale(
                &mut self.refresh_stale_evpn,
                peer,
                family,
                |_| true,
                &mut inventory,
            )
        } else {
            Vec::new()
        };
        let mut stale_bgpls_keys = if let Some(bgpls_family) = BgpLsFamily::from_afi_safi(afi, safi)
        {
            take_refresh_stale(
                &mut self.refresh_stale_bgpls,
                peer,
                family,
                |key| key.family == bgpls_family,
                &mut inventory,
            )
        } else {
            Vec::new()
        };
        let mut stale_l3vpn_keys = if safi == Safi::MplsVpn {
            take_refresh_stale(
                &mut self.refresh_stale_vpn,
                peer,
                family,
                |key| key.afi_safi() == family,
                &mut inventory,
            )
        } else {
            Vec::new()
        };
        let bmp_in_post_unicast_keys = if self.bmp_in_post_wanted() {
            stale_route_keys.clone()
        } else {
            Vec::new()
        };
        let bmp_in_post_vpn_keys = if self.bmp_in_post_wanted() {
            stale_l3vpn_keys.clone()
        } else {
            Vec::new()
        };
        let mut stale_labeled_keys = if safi == Safi::LabeledUnicast {
            take_refresh_stale(
                &mut self.refresh_stale_labeled,
                peer,
                family,
                |key| key.afi_safi() == family,
                &mut inventory,
            )
        } else {
            Vec::new()
        };
        let mut stale_rtc_keys = if safi == Safi::RtConstrain {
            take_refresh_stale(
                &mut self.refresh_stale_rtc,
                peer,
                family,
                |_| true,
                &mut inventory,
            )
        } else {
            Vec::new()
        };

        let mut affected = HashSet::with_capacity(stale_route_keys.len());
        inventory();
        let mut fs_affected = HashSet::with_capacity(stale_flowspec_keys.len());
        inventory();
        let mut evpn_affected: HashSet<EvpnRouteKey> =
            HashSet::with_capacity(stale_evpn_keys.len());
        inventory();
        let mut bgpls_affected: HashSet<crate::route::BgpLsRouteKey> =
            HashSet::with_capacity(stale_bgpls_keys.len());
        inventory();
        let mut vpn_affected: HashSet<crate::route::VpnRibRouteKey> =
            HashSet::with_capacity(stale_l3vpn_keys.len());
        inventory();
        let mut labeled_affected: HashSet<crate::route::LabeledRibRouteKey> =
            HashSet::with_capacity(stale_labeled_keys.len());
        inventory();
        let mut rtc_affected: HashSet<crate::route::RtcRibRouteKey> =
            HashSet::with_capacity(stale_rtc_keys.len());
        inventory();
        if let Some(rib) = self.ribs.get_mut(&peer) {
            for (prefix, path_id) in stale_route_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw(&prefix, path_id) {
                    affected.insert(prefix);
                }
            }
            if !affected.is_empty() {
                // `finish_route_refresh` advanced the table version first.
                rib.last_unicast_write = self.route_page_table_version;
            }
            for key in stale_flowspec_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw_flowspec(&key) {
                    fs_affected.insert(FlowSpecKey {
                        afi: key.afi,
                        rd: key.rd,
                        rule: key.rule,
                    });
                }
            }
            for key in stale_evpn_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw_evpn(&key) {
                    evpn_affected.insert(key);
                }
            }
            for key in stale_bgpls_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw_bgpls(&key) {
                    bgpls_affected.insert(key);
                }
            }
            for key in stale_l3vpn_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw_vpn(&key) {
                    vpn_affected.insert(key);
                }
            }
            for key in stale_labeled_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw_labeled(&key) {
                    labeled_affected.insert(key);
                }
            }
            for key in stale_rtc_keys.drain(..).inspect(|_| sweep()) {
                if rib.withdraw_rtc(&key) {
                    rtc_affected.insert(key);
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
        self.emit_bmp_in_post_changes(peer, &bmp_in_post_unicast_keys, &bmp_in_post_vpn_keys);
        // A missing Adj-RIB-In leaves the keys undrained; release them, and
        // the drained buffers, between checkpoints.
        super::retire_vec(&mut stale_route_keys, &mut inventory);
        super::retire_vec(&mut stale_flowspec_keys, &mut inventory);
        super::retire_vec(&mut stale_evpn_keys, &mut inventory);
        super::retire_vec(&mut stale_bgpls_keys, &mut inventory);
        super::retire_vec(&mut stale_l3vpn_keys, &mut inventory);
        super::retire_vec(&mut stale_labeled_keys, &mut inventory);
        super::retire_vec(&mut stale_rtc_keys, &mut inventory);

        self.refresh_stale_counts.remove(&(peer, afi, safi));
        remove_family_drop_empty(&mut self.refresh_in_progress, peer, family);
        self.update_refresh_metrics(peer, afi, safi);

        let any_affected = !affected.is_empty()
            || !fs_affected.is_empty()
            || !evpn_affected.is_empty()
            || !bgpls_affected.is_empty()
            || !vpn_affected.is_empty()
            || !labeled_affected.is_empty()
            || !rtc_affected.is_empty();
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
        if any_affected {
            // After every recompute: a withdrawn route's attribute set stays
            // alive in the Loc-RIB clone until its family is reselected, and
            // the collector only frees a set the intern table alone holds.
            self.begin_peer_attribute_gc_round();
        }
        if !rtc_affected.is_empty() {
            // The sweep just mutated this peer's RTC Adj-RIB-In — its RT
            // membership shrank, so VPN routes no longer covered must be
            // withdrawn from this peer's Adj-RIB-Out.
            self.rebuild_rtc_membership_and_restage_vpn(peer);
        }
        let retired = if any_affected && !self.peer_unexportable.is_empty() {
            use crate::update::ExactExportKey;

            affected
                .iter()
                .copied()
                .map(|p| ExactExportKey::Unicast(p, 0))
                .chain(fs_affected.iter().cloned().map(ExactExportKey::FlowSpec))
                .chain(evpn_affected.iter().copied().map(ExactExportKey::Evpn))
                .chain(bgpls_affected.iter().cloned().map(ExactExportKey::BgpLs))
                .chain(vpn_affected.iter().cloned().map(ExactExportKey::Vpn))
                .chain(
                    labeled_affected
                        .iter()
                        .copied()
                        .map(ExactExportKey::Labeled),
                )
                .chain(rtc_affected.iter().cloned().map(ExactExportKey::Rtc))
                .inspect(|_| inventory())
                .collect()
        } else {
            Vec::new()
        };
        super::retire_hash_set(&mut affected, &mut inventory);
        super::retire_hash_set(&mut fs_affected, &mut inventory);
        super::retire_hash_set(&mut evpn_affected, &mut inventory);
        super::retire_hash_set(&mut bgpls_affected, &mut inventory);
        super::retire_hash_set(&mut vpn_affected, &mut inventory);
        super::retire_hash_set(&mut labeled_affected, &mut inventory);
        super::retire_hash_set(&mut rtc_affected, &mut inventory);
        if !retired.is_empty() {
            self.retire_exact_export_rejections(retired);
        }
    }
}
