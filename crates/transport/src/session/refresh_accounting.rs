use std::collections::{HashMap, HashSet};
use std::pin::Pin;

use rustbgpd_rib::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FlowSpecKey, FlowSpecRoute,
    LabeledRibRoute, LabeledRibRouteKey, Route, RtcRibRoute, RtcRibRouteKey, VpnRibRoute,
    VpnRibRouteKey,
};
use rustbgpd_wire::{Afi, EvpnRouteKey, Prefix, Safi};
use tokio::time::{Instant, Sleep};

use super::PeerSession;
use super::import_decision_cache::ImportDecisionKey;
use super::validation_retention::ValidationRetention;

type Family = (Afi, Safi);

#[cfg(test)]
thread_local! {
    /// Scans of the held-message backlog by a closed drain, so a test can
    /// pin that a session with no open window and no negotiated enhanced
    /// refresh — which can never hold a boundary — pays no scan at all.
    pub(super) static HELD_REFRESH_END_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Transport-owned RFC 7313 windows. These exist only while an inbound
/// enhanced refresh is active; the ordinary no-refresh UPDATE path pays one
/// `is_empty` branch and retains no per-route generation state.
#[derive(Default)]
pub(super) struct RefreshMaxPrefixAccounting {
    windows: HashMap<Family, RefreshMaxPrefixWindow>,
}

struct RefreshMaxPrefixWindow {
    deadline: Instant,
    stale: RefreshStaleIdentities,
    /// Rejected unicast identities announced before `BoRR` and not yet
    /// re-announced in this window (plain families use path ID 0). Only
    /// populated while the family's `max_prefixes_received_*` bound is set;
    /// swept through `forget_rejected_path` at the boundary.
    stale_rejected: HashSet<(Prefix, u32)>,
    /// Rejected-route store identities of this unicast family retained
    /// before `BoRR` and not re-rejected in this window. At the boundary
    /// (`EoRR` or the admitted timeout) the peer no longer announces them,
    /// so they leave the store with the accepted stale set. An identity
    /// accepted or withdrawn in the window already left the store.
    stale_retained: HashSet<ImportDecisionKey>,
    /// The window's `RouteRefreshTimeout` is queued behind held messages and
    /// the RIB has not admitted it: its correction is pending, and the
    /// window is not timed out again until the RIB admits it (which closes
    /// the window).
    timeout_held: bool,
}

enum RefreshStaleIdentities {
    UnicastPlain(HashSet<Prefix>),
    UnicastAddPath(HashSet<(Prefix, u32)>),
    FlowSpec(HashSet<FlowSpecKey>),
    Evpn(HashSet<EvpnRouteKey>),
    BgpLs(HashSet<BgpLsRouteKey>),
    Vpn(HashSet<VpnRibRouteKey>),
    Labeled(HashSet<LabeledRibRouteKey>),
    Rtc(HashSet<RtcRibRouteKey>),
    Uncounted,
}

/// Identities whose corresponding RIB update was accepted by the actor
/// channel. Applying the delta after the send is what prevents an import-policy
/// denial or failed RIB enqueue from falsely marking a stale route as replayed.
#[derive(Default)]
pub(super) struct RefreshAccountingDelta {
    unicast: Vec<(Prefix, u32)>,
    flowspec: Vec<FlowSpecKey>,
    evpn: Vec<EvpnRouteKey>,
    bgpls: Vec<BgpLsRouteKey>,
    vpn: Vec<VpnRibRouteKey>,
    labeled: Vec<LabeledRibRouteKey>,
    rtc: Vec<RtcRibRouteKey>,
}

impl PeerSession {
    /// Open or replace the exact family window after `BeginRouteRefresh` has
    /// been accepted by the RIB channel. A duplicate `BoRR` deliberately takes a
    /// fresh snapshot and deadline.
    pub(super) fn begin_refresh_accounting(&mut self, afi: Afi, safi: Safi) {
        let family = (afi, safi);
        if safi == Safi::Unicast
            && let Some(retention) = self.validation_retention.as_mut()
        {
            retention.begin_refresh(afi);
        }
        let stale_rejected = match family {
            (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) if self.receives_add_path_for_family(family) => {
                self.rejected_paths
                    .iter()
                    .copied()
                    .filter(|(prefix, _)| unicast_family(*prefix) == family)
                    .collect()
            }
            (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) => self
                .rejected_plain_prefixes
                .iter()
                .filter(|prefix| unicast_family(**prefix) == family)
                .map(|prefix| (*prefix, 0))
                .collect(),
            _ => HashSet::new(),
        };
        let stale_retained = match family {
            (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) => self.rejected_routes.family_keys(afi, safi),
            _ => HashSet::new(),
        };
        let stale = match family {
            (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) if self.receives_add_path_for_family(family) => {
                RefreshStaleIdentities::UnicastAddPath(
                    self.known_paths
                        .iter()
                        .copied()
                        .filter(|(prefix, _)| unicast_family(*prefix) == family)
                        .collect(),
                )
            }
            (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) => RefreshStaleIdentities::UnicastPlain(
                self.known_plain_prefixes
                    .iter()
                    .copied()
                    .filter(|prefix| unicast_family(*prefix) == family)
                    .collect(),
            ),
            (_, Safi::FlowSpec | Safi::FlowSpecVpn) => RefreshStaleIdentities::FlowSpec(
                self.known_flowspec
                    .iter()
                    .filter(|key| key.family() == family)
                    .cloned()
                    .collect(),
            ),
            (Afi::L2Vpn, Safi::Evpn) => RefreshStaleIdentities::Evpn(self.known_evpn.clone()),
            (Afi::BgpLs, Safi::BgpLs) => RefreshStaleIdentities::BgpLs(
                self.known_bgpls[BgpLsFamily::LinkState as usize].clone(),
            ),
            (Afi::BgpLs, Safi::BgpLsVpn) => RefreshStaleIdentities::BgpLs(
                self.known_bgpls[BgpLsFamily::LinkStateVpn as usize].clone(),
            ),
            (_, Safi::MplsVpn) => RefreshStaleIdentities::Vpn(
                self.known_vpn
                    .iter()
                    .filter(|key| key.afi_safi() == family)
                    .cloned()
                    .collect(),
            ),
            (_, Safi::LabeledUnicast) => RefreshStaleIdentities::Labeled(
                self.known_labeled
                    .iter()
                    .filter(|key| key.afi_safi() == family)
                    .copied()
                    .collect(),
            ),
            (Afi::Ipv4, Safi::RtConstrain) => RefreshStaleIdentities::Rtc(self.known_rtc.clone()),
            _ => RefreshStaleIdentities::Uncounted,
        };
        self.refresh_accounting.windows.insert(
            family,
            RefreshMaxPrefixWindow {
                deadline: self.deadline_now() + rustbgpd_rib::ERR_REFRESH_TIMEOUT,
                stale,
                stale_rejected,
                stale_retained,
                timeout_held: false,
            },
        );
        // A held boundary stops UPDATE decoding. Even when an install
        // overtakes a queued BoRR, no replay row used the earlier policy.
        self.gr_retained_connection
            .begin_import_replay_window(afi, safi);
        self.arm_refresh_accounting_timer();
    }

    /// Consume an explicit `EoRR` window before sweeping its remaining stale
    /// identities from the live max-prefix authority. A stray `EoRR` is a no-op.
    pub(super) fn end_refresh_accounting(&mut self, afi: Afi, safi: Safi) {
        let Some(window) = self.refresh_accounting.windows.remove(&(afi, safi)) else {
            return;
        };
        // EoRR and the timeout both order the RIB's sweep before a later
        // disconnect. Only a window opened under the changed chain counts.
        self.gr_retained_connection
            .end_import_replay_window(afi, safi);
        if safi == Safi::Unicast && self.validation_retention.is_some() {
            let unicast: Vec<Afi> = self
                .negotiated_families()
                .iter()
                .filter(|&&(afi, safi)| {
                    safi == Safi::Unicast && matches!(afi, Afi::Ipv4 | Afi::Ipv6)
                })
                .map(|&(afi, _)| afi)
                .collect();
            // An `EoRR` still held at the deadline counts as late.
            let timed_out = window.deadline <= self.deadline_now();
            if let Some(retention) = self.validation_retention.as_mut() {
                retention.end_refresh(afi, &unicast, timed_out);
            }
        }
        self.arm_refresh_accounting_timer();
        let swept: Vec<Prefix> = match &window.stale {
            RefreshStaleIdentities::UnicastAddPath(keys)
                if self
                    .validation_retention
                    .as_ref()
                    .is_some_and(ValidationRetention::lists_withheld) =>
            {
                keys.iter().map(|key| key.0).collect()
            }
            _ => Vec::new(),
        };
        self.sweep_refresh_accounting(window.stale);
        for (prefix, path_id) in window.stale_rejected {
            self.forget_rejected_path(prefix, path_id);
        }
        if !window.stale_retained.is_empty() {
            for key in &window.stale_retained {
                self.rejected_routes.remove(key);
            }
            self.metrics
                .set_rejected_routes_retained(&self.peer_label, self.rejected_routes.len());
        }
        self.offer_siblings(swept);
        self.reconcile_max_prefix_modes();
        self.sync_max_prefix_capacity_metrics();
        // This may be what the kept input lacked when a table changed.
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            self.evaluate_with_tables_in_use(afi);
        }
    }

    /// A rejected announcement inside an open window is a replay of that
    /// identity: it must survive the boundary sweep. Rejections never reach
    /// the RIB, so unlike the accepted delta this is applied immediately.
    pub(super) fn refresh_accounting_replay_rejected(&mut self, prefix: Prefix, path_id: u32) {
        let family = unicast_family(prefix);
        if let Some(window) = self.refresh_accounting.windows.get_mut(&family) {
            let path_id = if self.add_path_receive_families.contains(&family) {
                path_id
            } else {
                0
            };
            window.stale_rejected.remove(&(prefix, path_id));
        }
    }

    /// A local replay rejected an accepted route the peer has yet to re-send
    /// in the open window: the rejection leaves with the window unless the
    /// peer still announces the route.
    pub(super) fn refresh_accounting_await_rejected(&mut self, prefix: Prefix, path_id: u32) {
        let (afi, safi) = unicast_family(prefix);
        if let Some(window) = self.refresh_accounting.windows.get_mut(&(afi, safi)) {
            window.stale_rejected.insert((prefix, path_id));
            window.stale_retained.insert(ImportDecisionKey {
                afi,
                safi,
                prefix,
                path_id,
            });
        }
    }

    /// The family's rejected identities are not tracked any more.
    pub(super) fn refresh_accounting_forget_rejected(&mut self, afi: Afi) {
        if let Some(window) = self
            .refresh_accounting
            .windows
            .get_mut(&(afi, Safi::Unicast))
        {
            window.stale_rejected.clear();
        }
    }

    /// A rejection retained inside an open window replays that store
    /// identity, so the boundary sweep keeps it.
    pub(super) fn refresh_accounting_replay_retained(&mut self, key: &ImportDecisionKey) {
        if let Some(window) = self
            .refresh_accounting
            .windows
            .get_mut(&(key.afi, key.safi))
        {
            window.stale_retained.remove(key);
        }
    }

    /// Reconcile every due family. Called before each buffered PDU decode and
    /// from the independent quiet-session run-loop timer.
    ///
    /// The timeout is first enqueued to the RIB as a distinct local boundary so
    /// it is ordered ahead of the next UPDATE from this session without being
    /// mistaken for a peer `EoRR`. Only once the RIB admits it may transport
    /// consume/sweep the matching local window. The RIB's own timer remains an
    /// idempotent safety net.
    pub(super) fn expire_refresh_accounting_windows(&mut self) -> Result<(), ()> {
        if self.refresh_accounting.windows.is_empty() {
            self.refresh_accounting_timer = None;
            return Ok(());
        }

        loop {
            // Recompute after every admitted timeout, which closes its window.
            let now = self.deadline_now();
            let next_due = self
                .refresh_accounting
                .windows
                .iter()
                .filter(|&(&family, window)| {
                    window.deadline <= now
                        && !window.timeout_held
                        && !self.refresh_begin_held(family)
                })
                .min_by_key(|&(&(afi, safi), window)| (window.deadline, afi as u16, safi as u8))
                .map(|(&family, _)| family);
            let Some((afi, safi)) = next_due else {
                self.arm_refresh_accounting_timer();
                return Ok(());
            };

            if self
                .send_to_rib_then(
                    rustbgpd_rib::RibUpdate::RouteRefreshTimeout {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        afi,
                        safi,
                    },
                    super::inbound::OnRibAdmission::EndRefreshAccounting(afi, safi),
                )
                .is_err()
            {
                // Preserve this and every later window. Re-arming an already
                // elapsed deadline would spin the run loop while the RIB is
                // gone; a later inbound decode may retry, and shutdown can win.
                self.refresh_accounting_timer = None;
                tracing::warn!(
                    peer = %self.peer_label,
                    ?afi,
                    ?safi,
                    "RIB manager unavailable — timed-out refresh accounting remains unswept"
                );
                return Err(());
            }

            tracing::warn!(
                peer = %self.peer_label,
                ?afi,
                ?safi,
                timeout_secs = rustbgpd_rib::ERR_REFRESH_TIMEOUT.as_secs(),
                "enhanced route refresh timed out — reconciling max-prefix accounting"
            );
            if !self.rib_backlog.is_empty() {
                // Held: the window closes, and the timer re-arms, once the RIB
                // admits the timeout. Until then it is not timed out again, so
                // repeated expiries behind a long hold queue one marker.
                if let Some(window) = self.refresh_accounting.windows.get_mut(&(afi, safi)) {
                    window.timeout_held = true;
                }
                self.arm_refresh_accounting_timer();
                return Ok(());
            }
        }
    }

    /// The refresh correction before each frame of a connection the peer has
    /// closed. Nothing more is read, so a refresh boundary queued behind
    /// held messages (a due timeout, a peer `EoRR`, or a `BoRR` whose
    /// window would open) is applied to the max-prefix bookkeeping at once,
    /// in backlog order — a `BoRR` before the `EoRR` that ends the window it
    /// opened — not when the RIB admits it. Drained frames would otherwise
    /// be counted against identities the boundary sweeps (a false breach
    /// would turn a TCP failure into a latched shutdown), or into bookkeeping
    /// a `BoRR` is about to replace (an undercount: the sweep would then
    /// forget what the RIB keeps). The RIB still gets each boundary message
    /// in stream order; only the local admission hook is applied early.
    ///
    /// A window that comes due is expired at the top of every pass, before
    /// the boundary check: its end marker is what a pass then applies, so a
    /// timeout that first comes due inside the drain (the refresh timer
    /// stays gated off behind a held backlog) is still applied before the
    /// next drained frame counts. The walk happens per drained frame while
    /// any boundary is held, plus once per boundary applied: a drain is one
    /// read buffer, once per connection.
    pub(super) fn settle_refresh_windows_for_closed_drain(&mut self) -> Result<(), ()> {
        // O(1) precheck before the backlog scan: without enhanced route
        // refresh no `BoRR`/`EoRR` can ever enqueue a boundary (their
        // decode paths are behind the negotiated capability), and with no
        // open window no timeout can be queued either — so a non-refresh
        // session pays no scan per drained frame.
        if self
            .negotiated
            .as_ref()
            .is_none_or(|n| !n.peer_enhanced_route_refresh)
            && self.refresh_accounting.windows.is_empty()
        {
            return Ok(());
        }
        loop {
            self.expire_refresh_accounting_windows()?;
            #[cfg(test)]
            HELD_REFRESH_END_SCANS.with(|scans| scans.set(scans.get() + 1));
            if !self.refresh_boundary_held() {
                return Ok(());
            }
            let mut applied = false;
            for index in 0..self.rib_backlog.len() {
                let then = &mut self.rib_backlog[index].1;
                match *then {
                    super::inbound::OnRibAdmission::BeginRefreshAccounting(afi, safi) => {
                        *then = super::inbound::OnRibAdmission::Nothing;
                        self.begin_refresh_accounting(afi, safi);
                        applied = true;
                    }
                    super::inbound::OnRibAdmission::EndRefreshAccounting(afi, safi) => {
                        *then = super::inbound::OnRibAdmission::Nothing;
                        self.end_refresh_accounting(afi, safi);
                        applied = true;
                    }
                    _ => {}
                }
            }
            if !applied {
                return Ok(());
            }
        }
    }

    /// A peer `BoRR` for `family` is held for the RIB. Once admitted it
    /// replaces the family's window, so that window does not time out
    /// meanwhile: the timeout would queue behind the `BoRR` and end the new
    /// refresh in the RIB.
    fn refresh_begin_held(&self, family: Family) -> bool {
        self.rib_backlog.iter().any(|(_, then)| {
            matches!(
                then,
                super::inbound::OnRibAdmission::BeginRefreshAccounting(afi, safi)
                    if (*afi, *safi) == family
            )
        })
    }

    /// A timed-out window's correction is queued and not yet admitted: an
    /// UPDATE decoded now would be counted against identities the correction
    /// is about to sweep.
    pub(super) fn refresh_correction_held(&self) -> bool {
        self.refresh_accounting
            .windows
            .values()
            .any(|window| window.timeout_held)
    }

    /// A same-session refresh boundary (`BoRR` or `EoRR`) is held for the
    /// RIB. An UPDATE decoded past the hold would be counted before the
    /// boundary's local effect applies in RIB order: against the old
    /// window's identities when a `BoRR` is about to snapshot them (its
    /// sweep would then forget what the RIB keeps), or against identities
    /// an `EoRR` is about to sweep (a false max-prefix trip). Any family:
    /// the pending frame's family is not known before decode, so this is
    /// as conservative as the timed-out-window guard it joins.
    pub(super) fn refresh_boundary_held(&self) -> bool {
        self.rib_backlog.iter().any(|(_, then)| {
            matches!(
                then,
                super::inbound::OnRibAdmission::BeginRefreshAccounting(..)
                    | super::inbound::OnRibAdmission::EndRefreshAccounting(..)
            )
        })
    }

    /// Test-only: every open window's deadline has passed.
    #[cfg(test)]
    pub(super) fn elapse_refresh_windows_for_test(&mut self) {
        let now = Instant::now();
        for window in self.refresh_accounting.windows.values_mut() {
            window.deadline = now;
        }
    }

    #[cfg(test)]
    pub(super) fn refresh_accounting_capacity(&self) -> usize {
        self.refresh_accounting.windows.capacity()
    }

    pub(super) fn clear_refresh_accounting(&mut self) {
        self.refresh_accounting.windows = HashMap::new();
        self.refresh_accounting_timer = None;
        // Held markers of the torn-down connection still reach the RIB in
        // order, but must not reopen or sweep this connection's windows. A
        // held `PeerUp` still registers the session when it is admitted.
        for (_, then) in &mut self.rib_backlog {
            if matches!(
                then,
                super::inbound::OnRibAdmission::BeginRefreshAccounting(..)
                    | super::inbound::OnRibAdmission::EndRefreshAccounting(..)
            ) {
                *then = super::inbound::OnRibAdmission::Nothing;
            }
        }
    }

    fn arm_refresh_accounting_timer(&mut self) {
        self.refresh_accounting_timer = self
            .refresh_accounting
            .windows
            .values()
            .filter(|window| !window.timeout_held)
            .map(|window| window.deadline)
            .min()
            .map(|deadline| Box::pin(tokio::time::sleep_until(deadline)) as Pin<Box<Sleep>>);
    }

    fn sweep_refresh_accounting(&mut self, stale: RefreshStaleIdentities) {
        match stale {
            RefreshStaleIdentities::UnicastPlain(keys) => {
                for prefix in keys {
                    self.forget_known_plain(prefix);
                    if self.import_explain_enabled {
                        self.import_decision_cache
                            .mark_withdrawn(&ImportDecisionKey {
                                afi: super::prefix_afi(prefix),
                                safi: Safi::Unicast,
                                prefix,
                                path_id: 0,
                            });
                    }
                }
            }
            RefreshStaleIdentities::UnicastAddPath(keys) => {
                for (prefix, path_id) in keys {
                    self.forget_known_add_path(prefix, path_id);
                    if self.import_explain_enabled {
                        self.import_decision_cache
                            .mark_withdrawn(&ImportDecisionKey {
                                afi: super::prefix_afi(prefix),
                                safi: Safi::Unicast,
                                prefix,
                                path_id,
                            });
                    }
                }
            }
            RefreshStaleIdentities::FlowSpec(keys) => {
                for key in keys {
                    self.forget_flowspec(&key);
                }
            }
            RefreshStaleIdentities::Evpn(keys) => {
                for key in keys {
                    self.known_evpn.remove(&key);
                }
            }
            RefreshStaleIdentities::BgpLs(keys) => {
                for key in keys {
                    self.forget_bgpls(&key);
                }
            }
            RefreshStaleIdentities::Vpn(keys) => {
                for key in keys {
                    self.forget_vpn(&key);
                }
            }
            RefreshStaleIdentities::Labeled(keys) => {
                for key in keys {
                    self.forget_labeled(&key);
                }
            }
            RefreshStaleIdentities::Rtc(keys) => {
                for key in keys {
                    self.known_rtc.remove(&key);
                }
            }
            RefreshStaleIdentities::Uncounted => {}
        }
    }

    pub(super) fn capture_routes_refresh_delta(
        &self,
        announced: &[Route],
        withdrawn: &[(Prefix, u32)],
        flowspec_announced: &[FlowSpecRoute],
        flowspec_withdrawn: &[FlowSpecKey],
        evpn_announced: &[EvpnRibRoute],
        evpn_withdrawn: &[EvpnRouteKey],
    ) -> Option<RefreshAccountingDelta> {
        if self.refresh_accounting.windows.is_empty() {
            return None;
        }
        let mut delta = RefreshAccountingDelta::default();
        delta.unicast.extend(
            announced
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .chain(withdrawn.iter().copied())
                .filter(|(prefix, _)| {
                    self.refresh_accounting
                        .windows
                        .contains_key(&unicast_family(*prefix))
                }),
        );
        delta.flowspec.extend(
            flowspec_announced
                .iter()
                .map(FlowSpecRoute::selection_key)
                .chain(flowspec_withdrawn.iter().cloned())
                .filter(|key| self.refresh_accounting.windows.contains_key(&key.family())),
        );
        if self
            .refresh_accounting
            .windows
            .contains_key(&(Afi::L2Vpn, Safi::Evpn))
        {
            delta
                .evpn
                .extend(evpn_announced.iter().map(EvpnRibRoute::key));
            delta.evpn.extend(evpn_withdrawn.iter().copied());
        }
        Some(delta)
    }

    pub(super) fn capture_bgpls_refresh_delta(
        &self,
        announced: &[BgpLsRibRoute],
        withdrawn: &[BgpLsRouteKey],
    ) -> Option<RefreshAccountingDelta> {
        if self.refresh_accounting.windows.is_empty() {
            return None;
        }
        let mut delta = RefreshAccountingDelta::default();
        delta.bgpls.extend(
            announced
                .iter()
                .map(BgpLsRibRoute::key)
                .chain(withdrawn.iter().cloned())
                .filter(|key| {
                    self.refresh_accounting
                        .windows
                        .contains_key(&key.family.to_afi_safi())
                }),
        );
        Some(delta)
    }

    pub(super) fn capture_vpn_refresh_delta(
        &self,
        announced: &[VpnRibRoute],
        withdrawn: &[VpnRibRouteKey],
    ) -> Option<RefreshAccountingDelta> {
        if self.refresh_accounting.windows.is_empty() {
            return None;
        }
        let mut delta = RefreshAccountingDelta::default();
        delta.vpn.extend(
            announced
                .iter()
                .map(VpnRibRoute::key)
                .chain(withdrawn.iter().cloned())
                .filter(|key| {
                    self.refresh_accounting
                        .windows
                        .contains_key(&key.afi_safi())
                }),
        );
        Some(delta)
    }

    pub(super) fn capture_labeled_refresh_delta(
        &self,
        announced: &[LabeledRibRoute],
        withdrawn: &[LabeledRibRouteKey],
    ) -> Option<RefreshAccountingDelta> {
        if self.refresh_accounting.windows.is_empty() {
            return None;
        }
        let mut delta = RefreshAccountingDelta::default();
        delta.labeled.extend(
            announced
                .iter()
                .map(LabeledRibRoute::key)
                .chain(withdrawn.iter().copied())
                .filter(|key| {
                    self.refresh_accounting
                        .windows
                        .contains_key(&key.afi_safi())
                }),
        );
        Some(delta)
    }

    pub(super) fn capture_rtc_refresh_delta(
        &self,
        announced: &[RtcRibRoute],
        withdrawn: &[RtcRibRouteKey],
    ) -> Option<RefreshAccountingDelta> {
        if self.refresh_accounting.windows.is_empty() {
            return None;
        }
        let family = RtcRibRouteKey::afi_safi();
        let mut delta = RefreshAccountingDelta::default();
        if self.refresh_accounting.windows.contains_key(&family) {
            delta.rtc.extend(announced.iter().map(RtcRibRoute::key));
            delta.rtc.extend(withdrawn.iter().cloned());
        }
        Some(delta)
    }

    pub(super) fn apply_refresh_accounting_delta(&mut self, delta: RefreshAccountingDelta) {
        for (prefix, path_id) in delta.unicast {
            if let Some(window) = self
                .refresh_accounting
                .windows
                .get_mut(&unicast_family(prefix))
            {
                match &mut window.stale {
                    RefreshStaleIdentities::UnicastPlain(stale) => {
                        stale.remove(&prefix);
                    }
                    RefreshStaleIdentities::UnicastAddPath(stale) => {
                        stale.remove(&(prefix, path_id));
                    }
                    _ => debug_assert!(false, "unicast family has non-unicast ERR snapshot"),
                }
            }
        }
        for key in delta.flowspec {
            if let Some(RefreshMaxPrefixWindow {
                stale: RefreshStaleIdentities::FlowSpec(stale),
                ..
            }) = self.refresh_accounting.windows.get_mut(&key.family())
            {
                stale.remove(&key);
            }
        }
        if let Some(RefreshMaxPrefixWindow {
            stale: RefreshStaleIdentities::Evpn(stale),
            ..
        }) = self
            .refresh_accounting
            .windows
            .get_mut(&(Afi::L2Vpn, Safi::Evpn))
        {
            for key in delta.evpn {
                stale.remove(&key);
            }
        }
        for key in delta.bgpls {
            if let Some(RefreshMaxPrefixWindow {
                stale: RefreshStaleIdentities::BgpLs(stale),
                ..
            }) = self
                .refresh_accounting
                .windows
                .get_mut(&key.family.to_afi_safi())
            {
                stale.remove(&key);
            }
        }
        for key in delta.vpn {
            if let Some(RefreshMaxPrefixWindow {
                stale: RefreshStaleIdentities::Vpn(stale),
                ..
            }) = self.refresh_accounting.windows.get_mut(&key.afi_safi())
            {
                stale.remove(&key);
            }
        }
        for key in delta.labeled {
            if let Some(RefreshMaxPrefixWindow {
                stale: RefreshStaleIdentities::Labeled(stale),
                ..
            }) = self.refresh_accounting.windows.get_mut(&key.afi_safi())
            {
                stale.remove(&key);
            }
        }
        let rtc_family = RtcRibRouteKey::afi_safi();
        if let Some(RefreshMaxPrefixWindow {
            stale: RefreshStaleIdentities::Rtc(stale),
            ..
        }) = self.refresh_accounting.windows.get_mut(&rtc_family)
        {
            for key in delta.rtc {
                stale.remove(&key);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn refresh_accounting_window_count(&self) -> usize {
        self.refresh_accounting.windows.len()
    }

    pub(super) fn refresh_accounting_has_window(&self, family: Family) -> bool {
        self.refresh_accounting.windows.contains_key(&family)
    }

    #[cfg(test)]
    pub(super) fn refresh_accounting_stale_rejected_count(&self, family: Family) -> Option<usize> {
        self.refresh_accounting
            .windows
            .get(&family)
            .map(|window| window.stale_rejected.len())
    }

    #[cfg(test)]
    pub(super) fn refresh_accounting_stale_count(&self, family: Family) -> Option<usize> {
        self.refresh_accounting
            .windows
            .get(&family)
            .map(|window| match &window.stale {
                RefreshStaleIdentities::UnicastPlain(keys) => keys.len(),
                RefreshStaleIdentities::UnicastAddPath(keys) => keys.len(),
                RefreshStaleIdentities::FlowSpec(keys) => keys.len(),
                RefreshStaleIdentities::Evpn(keys) => keys.len(),
                RefreshStaleIdentities::BgpLs(keys) => keys.len(),
                RefreshStaleIdentities::Vpn(keys) => keys.len(),
                RefreshStaleIdentities::Labeled(keys) => keys.len(),
                RefreshStaleIdentities::Rtc(keys) => keys.len(),
                RefreshStaleIdentities::Uncounted => 0,
            })
    }
}

const fn unicast_family(prefix: Prefix) -> Family {
    match prefix {
        Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
        Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
    }
}
